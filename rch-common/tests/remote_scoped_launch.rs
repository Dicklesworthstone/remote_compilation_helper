//! Scope supervisor integration against the compiled production shell constant.
//!
//! Fast tests double ONLY policy discovery and systemd/cgroup operations. Actual
//! shell launch, niceness, V2 records, gates, result parsing, deadlines, process
//! identity, streams, and cancellation/recovery are exercised. These are not live
//! cgroup or SSH/daemon tests. `RCH_TEST_SYSTEMD_SLICE` opts into real systemd tests.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod scoped_launch_lifecycle {
    use std::collections::BTreeMap;
    use std::fs::{self, File, OpenOptions, Permissions};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Output, Stdio};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT as PROTOCOL;
    use rustix::fs::{FlockOperation, flock};
    use rustix::process::{
        Pid, Signal, getpriority_process, kill_process, kill_process_group, setpriority_process,
    };

    const CORE: &str = include_str!("../src/remote_process.sh");
    const LAUNCH: &str = include_str!("../src/remote_scoped_launch.sh");
    const SHELLS: [&str; 2] = ["/bin/sh", "/bin/bash"];

    const SELECT: &str = r#"
rch_policy_select_file() {
    rch_policy_file=$RCH_TEST_POLICY_FILE
    rch_policy_owner=$(id -u)
}
"#;

    // No production launcher functions are replaced. This explicit fake resource
    // backend tracks real, birth-bound groups and registered detached fixture PIDs.
    const MOCK_RESOURCE_BACKEND: &str = r#"
rch_policy_enter_scope() {
    if [ "${RCH_TEST_ADMISSION_WAIT:-0}" = 1 ]; then
        printf '%s\n' "$rch_pgid" > "$RCH_TEST_ROOT/admission"
        sleep 30
    fi
    if [ "${RCH_TEST_CHANGE_POLICY:-0}" = 1 ]; then
        printf 'version=1\nnice=19\n' > "$RCH_TEST_POLICY_FILE"
    fi
    rch_scope_uid=$(id -u)
    rch_scope_manager=$rch_policy_manager
    rch_scope_invocation=0123456789abcdef0123456789abcdef
    rch_scope_namespace=1
    rch_scope_root_id=1.1
    rch_scope_node_id=1.$rch_pgid
    rch_scope_unit="rch-$rch_boot-$rch_pgid-$rch_start.scope"
    rch_scope_cgroup="/fixture/$rch_scope_unit"
    rch_scope_bound=1
    RCH_TEST_SCOPE_KEY=$rch_pgid; export RCH_TEST_SCOPE_KEY
    "$RCH_TEST_HELPER" backend bind "$RCH_TEST_ROOT" "$rch_pgid" "$rch_start"
}
rch_scope_operation() {
    if [ "$1" = state ] && { [ "$0" = rch-build ] || [ "$0" = rch-process-health ]; } &&
        [ "${__sl_admitted:-1}" = 0 ] && [ "${__sl_reason:-}" = setup ] &&
        [ -n "${RCH_TEST_ADMISSION_FAILURES:-}" ]; then
        rch_fixture_attempt=0
        if [ -f "$RCH_TEST_ROOT/admission-attempts" ]; then
            read -r rch_fixture_attempt < "$RCH_TEST_ROOT/admission-attempts"
        fi
        rch_fixture_attempt=$((rch_fixture_attempt + 1))
        printf '%s\n' "$rch_fixture_attempt" > "$RCH_TEST_ROOT/admission-attempts"
        if [ -n "${RCH_TEST_ADMISSION_TICKS:-}" ]; then
            rch_fixture_clock_offset=0
            if [ -f "$RCH_TEST_ROOT/admission-clock-offset" ]; then
                read -r rch_fixture_clock_offset < "$RCH_TEST_ROOT/admission-clock-offset" || return 2
            fi
            printf '%s\n' "$((rch_fixture_clock_offset + RCH_TEST_ADMISSION_TICKS))" \
                > "$RCH_TEST_ROOT/admission-clock-offset" || return 2
        fi
        if [ "${RCH_TEST_ADMISSION_FREEZE:-0}" = 1 ] &&
            [ ! -e "$RCH_TEST_ROOT/admission-frozen-clock" ]; then
            printf '%s\n' "$rch_launch_now" > "$RCH_TEST_ROOT/admission-frozen-clock" || return 2
        fi
        if [ -e "$__sl_control/go" ]; then
            printf 'gate opened before admission proof\n' > "$RCH_TEST_ROOT/unsafe-admission"
        fi
        if [ "$rch_fixture_attempt" -le "$RCH_TEST_ADMISSION_FAILURES" ]; then
            if [ "${RCH_TEST_ADMISSION_CANCEL:-0}" = 1 ]; then kill -TERM "$$"; fi
            if [ "${RCH_TEST_ADMISSION_CORRUPT:-0}" = 1 ]; then
                printf 'invalid record\n' > "$__sl_record"
            fi
            return "${RCH_TEST_ADMISSION_STATE:-2}"
        fi
    fi
    "$RCH_TEST_HELPER" backend "$1" "$RCH_TEST_ROOT" "$rch_pgid" "$rch_start"
    rch_fixture_result=$?
    if [ "$1:$rch_fixture_result" = state:1 ] && [ "${RCH_TEST_ADMISSION_EXPIRE:-0}" = 1 ]; then
        : > "$RCH_TEST_ROOT/admission-observed"
    fi
    return "$rch_fixture_result"
}
"#;

    const SCOPED_FIXTURE_HELPER_C: &str = r#"
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static int stat_process(pid_t pid, char *state_out, long *pgrp_out, unsigned long long *birth_out) {
    char path[128];
    snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    char buf[4096];
    ssize_t total = 0;
    while (total < (ssize_t)(sizeof(buf) - 1)) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1 - (size_t)total);
        if (n <= 0) break;
        total += n;
    }
    close(fd);
    if (total <= 0) return 0;
    buf[total] = '\0';
    char *rp = NULL;
    for (ssize_t i = total - 2; i >= 0; i--) {
        if (buf[i] == ')' && buf[i + 1] == ' ') {
            rp = buf + i + 2;
            break;
        }
    }
    if (!rp) return 0;
    int field = 0;
    char *p = rp;
    int got_state = 0, got_pgrp = 0, got_birth = 0;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\n') p++;
        if (!*p) break;
        char *start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n') p++;
        if (field == 0) {
            *state_out = *start;
            got_state = 1;
        } else if (field == 2) {
            *pgrp_out = strtol(start, NULL, 10);
            got_pgrp = 1;
        } else if (field == 19) {
            *birth_out = strtoull(start, NULL, 10);
            got_birth = 1;
            break;
        }
        field++;
    }
    return got_state && got_pgrp && got_birth;
}

static int is_alive(pid_t pid, int check_birth, unsigned long long birth) {
    char st = 0;
    long pgrp = 0;
    unsigned long long b = 0;
    if (!stat_process(pid, &st, &pgrp, &b)) return 0;
    if (st == 'Z' || st == 'X' || st == 'x') return 0;
    if (check_birth && b != birth) return 0;
    return 1;
}

static int write_atomic(const char *path, const char *data, size_t len) {
    char tmp[4200];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) { close(fd); return -1; }
        off += (size_t)n;
    }
    close(fd);
    return rename(tmp, path);
}

static void write_file_all(const char *path, const char *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) break;
        off += (size_t)n;
    }
    close(fd);
}

static void append_file(const char *path, const char *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return;
    ssize_t r = write(fd, data, len);
    (void)r;
    close(fd);
}

static int cmd_backend(const char *op, const char *root, long pgid, unsigned long long start) {
    char dir[4096], owner_path[4200], members_path[4200], refuse_path[4200], kills_path[4200];
    snprintf(dir, sizeof(dir), "%s/%ld", root, pgid);
    snprintf(owner_path, sizeof(owner_path), "%s/owner", dir);
    if (strcmp(op, "bind") == 0) {
        if (mkdir(dir, 0700) != 0) return 1;
        char sbuf[64];
        int n = snprintf(sbuf, sizeof(sbuf), "%llu", start);
        write_file_all(owner_path, sbuf, (size_t)n);
        return 0;
    }
    struct stat st;
    if (lstat(owner_path, &st) != 0 || !S_ISREG(st.st_mode)) return 3;
    FILE *of = fopen(owner_path, "r");
    if (!of) return 3;
    char obuf[64] = {0};
    size_t on = fread(obuf, 1, sizeof(obuf) - 1, of);
    fclose(of);
    obuf[on] = '\0';
    char expected[64];
    snprintf(expected, sizeof(expected), "%llu", start);
    if (strcmp(obuf, expected) != 0) return 3;

    char ost = 0;
    long opgrp = 0;
    unsigned long long obirth = 0;
    if (stat_process((pid_t)pgid, &ost, &opgrp, &obirth) && obirth != start) return 3;

    pid_t live_pids[256];
    unsigned long long live_births[256];
    int n_live = 0;
    snprintf(members_path, sizeof(members_path), "%s/members", dir);
    FILE *mf = fopen(members_path, "r");
    if (mf) {
        char line[128];
        while (fgets(line, sizeof(line), mf)) {
            long mpid = 0;
            unsigned long long mbirth = 0;
            if (sscanf(line, "%ld:%llu", &mpid, &mbirth) == 2) {
                if (is_alive((pid_t)mpid, 1, mbirth) && n_live < 256) {
                    live_pids[n_live] = (pid_t)mpid;
                    live_births[n_live] = mbirth;
                    n_live++;
                }
            }
        }
        fclose(mf);
    }

    if (strcmp(op, "state") == 0) {
        int group_live = 0;
        DIR *dp = opendir("/proc");
        if (dp) {
            struct dirent *de;
            while ((de = readdir(dp)) != NULL) {
                const char *s = de->d_name;
                int all_dig = (*s != '\0');
                for (; *s; s++) {
                    if (!isdigit((unsigned char)*s)) { all_dig = 0; break; }
                }
                if (!all_dig) continue;
                pid_t epid = (pid_t)strtol(de->d_name, NULL, 10);
                char est = 0;
                long epgrp = 0;
                unsigned long long ebirth = 0;
                if (stat_process(epid, &est, &epgrp, &ebirth)) {
                    if (epgrp == pgid && est != 'Z' && est != 'X' && est != 'x') {
                        group_live = 1;
                    }
                }
            }
            closedir(dp);
        }
        return (group_live || n_live > 0) ? 1 : 0;
    }
    if (strcmp(op, "probe") == 0) return 0;
    snprintf(refuse_path, sizeof(refuse_path), "%s/refuse-kill", root);
    if (strcmp(op, "kill") != 0 || access(refuse_path, F_OK) == 0) return 2;

    snprintf(kills_path, sizeof(kills_path), "%s/kills", dir);
    char kbuf[64];
    int kn = snprintf(kbuf, sizeof(kbuf), "%ld\n", (long)getpid());
    append_file(kills_path, kbuf, (size_t)kn);
    for (int i = 0; i < n_live; i++) {
        if (is_alive(live_pids[i], 1, live_births[i])) {
            kill(live_pids[i], SIGKILL);
        }
    }
    kill(-(pid_t)pgid, SIGKILL);
    return 0;
}

static int cmd_child_scoped(const char *child_path, const char *beats_path) {
    signal(SIGTERM, SIG_IGN);
    char st = 0;
    long pgrp = 0;
    unsigned long long birth = 0;
    if (!stat_process(getpid(), &st, &pgrp, &birth)) return 10;
    char idbuf[64];
    int n = snprintf(idbuf, sizeof(idbuf), "%ld:%llu", (long)getpid(), birth);
    if (write_atomic(child_path, idbuf, (size_t)n) != 0) return 11;
    struct timespec ts = {0, 50000000};
    for (;;) {
        append_file(beats_path, "tick\n", 5);
        nanosleep(&ts, NULL);
    }
}

static int cmd_child_group(const char *job) {
    signal(SIGTERM, SIG_IGN);
    char lock_path[4200], child_path[4200], beats_path[4200];
    snprintf(lock_path, sizeof(lock_path), "%s/held.lock", job);
    snprintf(child_path, sizeof(child_path), "%s/child", job);
    snprintf(beats_path, sizeof(beats_path), "%s/beats", job);
    int lfd = open(lock_path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (lfd < 0 || flock(lfd, LOCK_EX) != 0) return 12;
    close(0);
    close(1);
    close(2);
    char st = 0;
    long pgrp = 0;
    unsigned long long birth = 0;
    if (!stat_process(getpid(), &st, &pgrp, &birth)) return 13;
    char idbuf[64];
    int n = snprintf(idbuf, sizeof(idbuf), "%ld:%llu", (long)getpid(), birth);
    if (write_atomic(child_path, idbuf, (size_t)n) != 0) return 14;
    struct timespec ts = {0, 20000000};
    for (;;) {
        append_file(beats_path, "tick\n", 5);
        nanosleep(&ts, NULL);
    }
}

static void write_observation(const char *job, int is_group) {
    char nice_path[4200], cwd_path[4200], extra_path[4200];
    snprintf(nice_path, sizeof(nice_path), "%s/obs_nice", job);
    snprintf(cwd_path, sizeof(cwd_path), "%s/obs_cwd", job);
    errno = 0;
    int prio = getpriority(PRIO_PROCESS, 0);
    char nbuf[32];
    int nn = snprintf(nbuf, sizeof(nbuf), "%d", prio);
    write_file_all(nice_path, nbuf, (size_t)nn);
    char cwd[4096];
    if (getcwd(cwd, sizeof(cwd))) {
        write_file_all(cwd_path, cwd, strlen(cwd));
    }
    if (is_group) {
        snprintf(extra_path, sizeof(extra_path), "%s/obs_group", job);
        char gbuf[32];
        int gn = snprintf(gbuf, sizeof(gbuf), "%ld", (long)getpgrp());
        write_file_all(extra_path, gbuf, (size_t)gn);
    } else {
        snprintf(extra_path, sizeof(extra_path), "%s/obs_cgroup", job);
        int cfd = open("/proc/self/cgroup", O_RDONLY);
        if (cfd >= 0) {
            char cbuf[4096];
            ssize_t cn = read(cfd, cbuf, sizeof(cbuf));
            close(cfd);
            if (cn > 0) write_file_all(extra_path, cbuf, (size_t)cn);
        }
    }
}

static int cmd_workload(const char *self_exe, const char *job, const char *mode, int code) {
    char exec_path[4200], child_path[4200], beats_path[4200], ready_path[4200], rel_path[4200], art_path[4200];
    snprintf(exec_path, sizeof(exec_path), "%s/executions", job);
    snprintf(child_path, sizeof(child_path), "%s/child", job);
    snprintf(beats_path, sizeof(beats_path), "%s/beats", job);
    snprintf(ready_path, sizeof(ready_path), "%s/ready", job);
    snprintf(rel_path, sizeof(rel_path), "%s/release", job);
    snprintf(art_path, sizeof(art_path), "%s/artifact", job);

    char pbuf[32];
    int pn = snprintf(pbuf, sizeof(pbuf), "%ld\n", (long)getpid());
    append_file(exec_path, pbuf, (size_t)pn);

    pid_t pid = fork();
    if (pid < 0) return 20;
    if (pid == 0) {
        setsid();
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            dup2(dn, 0);
            dup2(dn, 1);
            dup2(dn, 2);
            if (dn > 2) close(dn);
        }
        execl(self_exe, self_exe, "child-scoped", child_path, beats_path, (char *)NULL);
        _exit(127);
    }
    struct timespec poll_ts = {0, 10000000};
    while (access(child_path, F_OK) != 0 || access(beats_path, F_OK) != 0) {
        nanosleep(&poll_ts, NULL);
    }
    const char *key = getenv("RCH_TEST_SCOPE_KEY");
    const char *troot = getenv("RCH_TEST_ROOT");
    if (key && *key && troot && *troot) {
        FILE *cf = fopen(child_path, "r");
        if (cf) {
            char cbuf[128] = {0};
            size_t cn = fread(cbuf, 1, sizeof(cbuf) - 2, cf);
            fclose(cf);
            cbuf[cn] = '\n';
            cbuf[cn + 1] = '\0';
            char mpath[4200];
            snprintf(mpath, sizeof(mpath), "%s/%s/members", troot, key);
            append_file(mpath, cbuf, cn + 1);
        }
    }
    write_observation(job, 0);
    write_file_all(ready_path, "ready", 5);
    fputs("streamed-stdout\n", stdout);
    fflush(stdout);
    fputs("streamed-stderr\n", stderr);
    fflush(stderr);
    if (strcmp(mode, "hold") == 0) {
        struct timespec hold_ts = {0, 50000000};
        while (access(rel_path, F_OK) != 0) {
            nanosleep(&hold_ts, NULL);
        }
    }
    write_file_all(art_path, "artifact-evidence", 17);
    return code;
}

static int cmd_group_workload(const char *self_exe, const char *job, const char *mode, int code) {
    char child_path[4200], beats_path[4200], ready_path[4200], rel_path[4200], art_path[4200];
    snprintf(child_path, sizeof(child_path), "%s/child", job);
    snprintf(beats_path, sizeof(beats_path), "%s/beats", job);
    snprintf(ready_path, sizeof(ready_path), "%s/ready", job);
    snprintf(rel_path, sizeof(rel_path), "%s/release", job);
    snprintf(art_path, sizeof(art_path), "%s/artifact", job);

    pid_t pid = fork();
    if (pid < 0) return 21;
    if (pid == 0) {
        execl(self_exe, self_exe, "child-group", job, (char *)NULL);
        _exit(127);
    }
    struct timespec poll_ts = {0, 10000000};
    while (access(child_path, F_OK) != 0 || access(beats_path, F_OK) != 0) {
        nanosleep(&poll_ts, NULL);
    }
    write_observation(job, 1);
    const unsigned char out_bytes[16] = {
        'b','y','t','e','s','-','s','t','d','o','u','t',':',0x00,0xff,'\n'
    };
    const unsigned char err_bytes[16] = {
        'b','y','t','e','s','-','s','t','d','e','r','r',':',0x00,0xfe,'\n'
    };
    ssize_t r1 = write(1, out_bytes, sizeof(out_bytes));
    ssize_t r2 = write(2, err_bytes, sizeof(err_bytes));
    (void)r1;
    (void)r2;
    write_file_all(ready_path, "ready", 5);
    if (strcmp(mode, "hold") == 0) {
        struct timespec hold_ts = {0, 20000000};
        while (access(rel_path, F_OK) != 0) {
            nanosleep(&hold_ts, NULL);
        }
    }
    write_file_all(art_path, "artifact-evidence", 17);
    return code;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "backend") == 0 && argc == 6) {
        return cmd_backend(argv[2], argv[3], strtol(argv[4], NULL, 10), strtoull(argv[5], NULL, 10));
    }
    if (strcmp(argv[1], "child-scoped") == 0 && argc == 4) {
        return cmd_child_scoped(argv[2], argv[3]);
    }
    if (strcmp(argv[1], "child-group") == 0 && argc == 3) {
        return cmd_child_group(argv[2]);
    }
    if (strcmp(argv[1], "workload") == 0 && argc == 5) {
        return cmd_workload(argv[0], argv[2], argv[3], atoi(argv[4]));
    }
    if (strcmp(argv[1], "group-workload") == 0 && argc == 5) {
        return cmd_group_workload(argv[0], argv[2], argv[3], atoi(argv[4]));
    }
    return 2;
}
"#;

    fn neutral_scheduling() {
        if let Ok(prio) = getpriority_process(None)
            && prio > 0
        {
            let _ = setpriority_process(None, 0);
        }
    }

    fn compiled_helper() -> &'static Path {
        static BIN: OnceLock<PathBuf> = OnceLock::new();
        BIN.get_or_init(|| {
            let dir = tempfile::Builder::new()
                .prefix("rch-scoped-fixture-helper-")
                .disable_cleanup(true)
                .tempdir()
                .expect("create scoped helper build dir");
            let src = dir.path().join("helper.c");
            // Neutral comm name avoids any fleet ananicy rule matching common tool names.
            let bin = dir.path().join("rchscopedhelper");
            fs::write(&src, SCOPED_FIXTURE_HELPER_C).expect("write helper.c");
            let out = Command::new("cc")
                .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-o"])
                .arg(&bin)
                .arg(&src)
                .output()
                .expect("compile scoped fixture helper with cc");
            assert!(
                out.status.success(),
                "cc failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            bin
        })
    }

    fn neutral_shell(shell: &str) -> String {
        // Alias bash under a name no ananicy rule matches (bash -> nice -4 on
        // the fleet). Plain sh keeps its name so POSIX mode is preserved.
        if Path::new(shell).file_name().and_then(|n| n.to_str()) == Some("sh") {
            return shell.to_owned();
        }
        static ALIAS_BASH: OnceLock<String> = OnceLock::new();
        ALIAS_BASH
            .get_or_init(|| {
                let dir = tempfile::Builder::new()
                    .prefix("rch-test-shell-")
                    .disable_cleanup(true)
                    .tempdir()
                    .expect("create shell alias dir");
                let alias = dir.path().join("rchtestbash");
                symlink(shell, &alias).expect("symlink bash alias");
                alias.to_string_lossy().into_owned()
            })
            .clone()
    }

    fn quote_protocol_source(source: &str) -> String {
        let mut out = String::with_capacity(source.len());
        for ch in source.chars() {
            match ch {
                '!' => out.push_str("${rch_literal_bang}"),
                '\\' | '"' | '$' | '`' => {
                    out.push('\\');
                    out.push(ch);
                }
                _ => out.push(ch),
            }
        }
        out
    }

    fn replace_protocol_source(protocol: &str, before: &str, after: &str) -> String {
        let encoded = quote_protocol_source(before);
        assert_eq!(
            protocol.matches(&encoded).count(),
            1,
            "expected exactly one quoted production source fragment"
        );
        protocol.replacen(&encoded, &quote_protocol_source(after), 1)
    }

    fn protocol(fixture: bool) -> String {
        let injection = if fixture {
            format!("{CORE}{SELECT}{MOCK_RESOURCE_BACKEND}")
        } else {
            format!("{CORE}{SELECT}")
        };
        replace_protocol_source(PROTOCOL, CORE, &injection)
    }

    fn transport_quote(value: &str) -> String {
        let is_safe = !value.is_empty()
            && value.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'-' | b'_' | b'=' | b'/' | b',' | b'.' | b'+')
            });
        if is_safe {
            return value.to_owned();
        }
        let mut out = String::with_capacity(value.len() + 2);
        out.push('\'');
        for ch in value.chars() {
            if matches!(ch, '\'' | '!') {
                out.push('\'');
                out.push('\\');
                out.push(ch);
                out.push('\'');
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
        out
    }

    fn posix_quote(value: &str) -> String {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('\'');
        for ch in value.chars() {
            if ch == '\'' {
                out.push_str("'\\''");
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
        out
    }

    fn nest_transport(shell: &str, mut script: String, layers: usize) -> String {
        let q_shell = posix_quote(shell);
        for _ in 0..layers {
            script = format!(
                "exec {q_shell} -c {} rch-transport \"$@\"",
                transport_quote(&script)
            );
        }
        script
    }

    fn stat_process(pid: u32) -> Option<(u8, u32, u64)> {
        let raw = fs::read(format!("/proc/{pid}/stat")).ok()?;
        let pos = raw.windows(2).rposition(|w| w == b") ")?;
        let tail = std::str::from_utf8(&raw[pos + 2..]).ok()?;
        let fields: Vec<&str> = tail.split_whitespace().collect();
        if fields.len() <= 19 {
            return None;
        }
        let state = *fields[0].as_bytes().first()?;
        let pgrp: u32 = fields[2].parse().ok()?;
        let birth: u64 = fields[19].parse().ok()?;
        Some((state, pgrp, birth))
    }

    fn alive(pid: u32, birth: Option<u64>) -> bool {
        let Some((state, _, observed_birth)) = stat_process(pid) else {
            return false;
        };
        !matches!(state, b'Z' | b'X' | b'x') && birth.is_none_or(|b| observed_birth == b)
    }

    fn parse_pid_birth(path: &Path) -> (u32, u64) {
        let text = fs::read_to_string(path).expect("read pid:birth");
        let (p, b) = text.trim().split_once(':').expect("pid:birth separator");
        (p.parse().expect("pid"), b.parse().expect("birth"))
    }

    struct StartOpts<'a> {
        name: &'a str,
        mode: &'a str,
        code: i32,
        limit: u32,
        fixture: bool,
        env_overrides: Vec<(&'a str, String)>,
        script: Option<String>,
        transport_layers: usize,
        group_mode: bool,
    }

    impl<'a> StartOpts<'a> {
        fn scoped(name: &'a str) -> Self {
            Self {
                name,
                mode: "exit",
                code: 0,
                limit: 10,
                fixture: true,
                env_overrides: Vec::new(),
                script: None,
                transport_layers: 0,
                group_mode: false,
            }
        }

        fn group(name: &'a str) -> Self {
            Self {
                name,
                mode: "exit",
                code: 0,
                limit: 10,
                fixture: false,
                env_overrides: vec![("RCH_TEST_POLICY_FILE", String::new())],
                script: None,
                transport_layers: 0,
                group_mode: true,
            }
        }
    }

    struct Fixture {
        _temp: tempfile::TempDir,
        root: PathBuf,
        policy: PathBuf,
        shell: String,
        worker: PathBuf,
        helper: PathBuf,
        env: BTreeMap<String, String>,
        children: Vec<Child>,
        owned_groups: Vec<(u32, u64)>,
        group_lane: bool,
    }

    impl Fixture {
        fn new(raw_shell: &str, group_lane: bool) -> Self {
            neutral_scheduling();
            let temp = tempfile::Builder::new()
                .prefix("rch-scoped-launch-")
                .tempdir()
                .expect("create scoped launch fixture");
            let root = temp.path().to_path_buf();
            let shell = neutral_shell(raw_shell);
            let worker = rch_common::testing::worker_binary();
            let helper = compiled_helper().to_path_buf();
            let policy = root.join("policy");
            let nice = getpriority_process(None).unwrap_or(0).max(10);
            fs::write(
                &policy,
                format!("version=1\nnice={nice}\nsystemd_slice=jobs.slice\n"),
            )
            .unwrap();
            fs::set_permissions(&policy, Permissions::from_mode(0o600)).unwrap();
            let mut env: BTreeMap<String, String> = std::env::vars().collect();
            env.insert(
                "RCH_TEST_POLICY_FILE".into(),
                policy.to_string_lossy().into_owned(),
            );
            env.insert("RCH_TEST_ROOT".into(), root.to_string_lossy().into_owned());
            env.insert(
                "RCH_TEST_HELPER".into(),
                helper.to_string_lossy().into_owned(),
            );
            env.insert("RCH_WKR_BIN".into(), worker.to_string_lossy().into_owned());
            // rch exports the dispatcher's timing scale into remote builds
            // (timing::shell_prefix). The waits here are fixed, so run the
            // protocol unscaled; tests of scaling set it via env_overrides.
            env.insert("RCH_TIMING_SCALE".into(), "1".into());
            Self {
                _temp: temp,
                root,
                policy,
                shell,
                worker,
                helper,
                env,
                children: Vec::new(),
                owned_groups: Vec::new(),
                group_lane,
            }
        }

        fn wait_for(&self, mut predicate: impl FnMut() -> bool, secs: u64) {
            let deadline = Instant::now() + Duration::from_secs(secs);
            while Instant::now() < deadline {
                if predicate() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(predicate(), "condition did not become true within {secs}s");
        }

        fn start(&mut self, opts: StartOpts<'_>) -> (usize, PathBuf, PathBuf) {
            let job = self.root.join(format!("job-{}", opts.name));
            fs::create_dir(&job).expect("create job dir");
            let record = self.root.join(format!("{}.pgid", opts.name));
            let out = File::create(job.join("stdout")).expect("create stdout");
            let err = File::create(job.join("stderr")).expect("create stderr");
            let body = opts.script.unwrap_or_else(|| protocol(opts.fixture));
            let inner = format!("{body}\necho UNCONFINED; exit 97");
            let mut command = format!(
                "exec {} -c {} rch-build \"$@\" 3>&2",
                posix_quote(&self.shell),
                transport_quote(&inner)
            );
            command = nest_transport(&self.shell, command, opts.transport_layers);
            let mut env = self.env.clone();
            for (k, v) in opts.env_overrides {
                env.insert(k.to_owned(), v);
            }
            let workload_cmd = if opts.group_mode {
                "group-workload"
            } else {
                "workload"
            };
            let child = Command::new(&self.worker)
                .args([
                    "setsid",
                    "--",
                    "/bin/sh",
                    "-c",
                    &command,
                    "scope-fixture",
                    record.to_str().unwrap(),
                    &opts.limit.to_string(),
                    "RCH_TEST_DEADLINE",
                    opts.name,
                    self.helper.to_str().unwrap(),
                    workload_cmd,
                    job.to_str().unwrap(),
                    opts.mode,
                    &opts.code.to_string(),
                ])
                .current_dir(&job)
                .env_clear()
                .envs(&env)
                .stdin(Stdio::null())
                .stdout(Stdio::from(out))
                .stderr(Stdio::from(err))
                .spawn()
                .expect("spawn scoped launch");
            let idx = self.children.len();
            self.children.push(child);
            (idx, job, record)
        }

        fn wait_child(&mut self, idx: usize, secs: u64) -> i32 {
            let deadline = Instant::now() + Duration::from_secs(secs);
            loop {
                if let Some(st) = self.children[idx].try_wait().unwrap() {
                    return st.code().unwrap_or(-1);
                }
                if Instant::now() >= deadline {
                    let _ = self.children[idx].kill();
                    let _ = self.children[idx].wait();
                    panic!("child {idx} timed out after {secs}s");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        fn finish(&mut self, idx: usize, job: &Path, expected: i32) {
            let code = self.wait_child(idx, 15);
            let stderr = fs::read(job.join("stderr")).unwrap_or_default();
            assert_eq!(
                code,
                expected,
                "stderr={}",
                String::from_utf8_lossy(&stderr)
            );
            let stdout = fs::read(job.join("stdout")).unwrap_or_default();
            assert!(
                !stdout
                    .windows(b"UNCONFINED".len())
                    .any(|w| w == b"UNCONFINED"),
                "UNCONFINED in stdout"
            );
            if self.group_lane {
                let (pid, birth) = parse_pid_birth(&job.join("child"));
                assert!(
                    !alive(pid, Some(birth)),
                    "live descendant after terminal return"
                );
                let before = fs::read(job.join("beats")).unwrap();
                std::thread::sleep(Duration::from_millis(100));
                assert_eq!(fs::read(job.join("beats")).unwrap(), before);
                let lock = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(job.join("held.lock"))
                    .unwrap();
                flock(&lock, FlockOperation::NonBlockingLockExclusive)
                    .expect("group descendant still holds file lock");
            } else if job.join("child").exists() {
                let (pid, birth) = parse_pid_birth(&job.join("child"));
                assert!(
                    !alive(pid, Some(birth)),
                    "detached descendant survived reported completion"
                );
                let before = fs::read(job.join("beats")).unwrap();
                std::thread::sleep(Duration::from_millis(120));
                assert_eq!(fs::read(job.join("beats")).unwrap(), before);
            }
        }

        fn recover(&self, record: &Path) -> Output {
            let script = format!(
                "{}\nrch_remote_cancel \"$1\" \"$2\" \"$3\"\n",
                protocol(!self.group_lane)
            );
            let stem = record.file_stem().unwrap().to_str().unwrap();
            Command::new(&self.shell)
                .args([
                    "-c",
                    &script,
                    "rch-recover",
                    record.to_str().unwrap(),
                    stem,
                    "kill",
                ])
                .env_clear()
                .envs(&self.env)
                .stdin(Stdio::null())
                .output()
                .expect("run recover")
        }

        fn admission_clock_protocol(&self) -> String {
            assert_eq!(LAUNCH.matches("rch_scope_launch_clock() {").count(), 1);
            let adapted = format!(
                "{}{}",
                LAUNCH.replace("rch_scope_launch_clock() {", "rch_fixture_launch_clock() {"),
                r#"
rch_scope_launch_clock() {
    rch_fixture_launch_clock || return 1
    case "$0" in
        rch-build|rch-process-health)
            if [ -f "$RCH_TEST_ROOT/admission-frozen-clock" ]; then
                read -r rch_launch_now < "$RCH_TEST_ROOT/admission-frozen-clock" || return 1
            elif [ -f "$RCH_TEST_ROOT/admission-clock-offset" ]; then
                read -r rch_fixture_clock_offset < "$RCH_TEST_ROOT/admission-clock-offset" || return 1
                rch_launch_now=$((rch_launch_now + rch_fixture_clock_offset))
            fi;;
    esac
}
"#
            );
            replace_protocol_source(&protocol(true), LAUNCH, &adapted)
        }

        fn health_probe(&self, env_overrides: &[(&str, String)], script: Option<String>) -> Output {
            let source = script.unwrap_or_else(|| protocol(true));
            let mut env = self.env.clone();
            env.insert("TMPDIR".into(), self.root.to_string_lossy().into_owned());
            for (k, v) in env_overrides {
                env.insert((*k).to_owned(), v.clone());
            }
            Command::new(&self.shell)
                .args([
                    "-c",
                    &format!("{source}\nrch_process_health_probe\n"),
                    "rch-health-observer",
                ])
                .env_clear()
                .envs(&env)
                .stdin(Stdio::null())
                .output()
                .expect("run health probe")
        }

        fn health_probe_dirs(&self) -> Vec<PathBuf> {
            fs::read_dir(&self.root)
                .unwrap()
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("rch-process-health."))
                })
                .collect()
        }

        fn check_admitted_receipt_change(&mut self, mutation: &str, index: usize) {
            let name1 = format!("{}", 600 + index);
            let name2 = format!("{}", 700 + index);
            let mut opts1 = if self.group_lane {
                StartOpts::group(&name1)
            } else {
                StartOpts::scoped(&name1)
            };
            opts1.mode = "hold";
            opts1.limit = 0;
            let mut opts2 = if self.group_lane {
                StartOpts::group(&name2)
            } else {
                StartOpts::scoped(&name2)
            };
            opts2.mode = "hold";
            opts2.limit = 0;

            let (proc1, job, record) = self.start(opts1);
            let (other, other_job, other_record) = self.start(opts2);
            self.wait_for(
                || job.join("ready").exists() && other_job.join("ready").exists(),
                5,
            );
            let original = fs::read(&record).unwrap();
            let other_original = fs::read(&other_record).unwrap();
            let fields: Vec<String> = std::str::from_utf8(&original)
                .unwrap()
                .trim()
                .split(':')
                .map(ToOwned::to_owned)
                .collect();
            let other_fields: Vec<String> = std::str::from_utf8(&other_original)
                .unwrap()
                .trim()
                .split(':')
                .map(ToOwned::to_owned)
                .collect();
            let leader: u32 = fields[3].parse().unwrap();
            let birth: u64 = fields[4].parse().unwrap();
            self.owned_groups.push((leader, birth));
            self.owned_groups.push((
                other_fields[3].parse().unwrap(),
                other_fields[4].parse().unwrap(),
            ));

            assert!(alive(leader, Some(birth)));
            kill_process_group(Pid::from_raw(leader as i32).unwrap(), Signal::STOP).unwrap();
            self.wait_for(
                || stat_process(leader).is_some_and(|(st, _, _)| st == b'T'),
                5,
            );
            let retained = record.with_extension("before");
            fs::rename(&record, &retained).unwrap();

            let mut replacement_bytes: Option<Vec<u8>> = None;
            match mutation {
                "missing" => {}
                "symlink" => symlink(&other_record, &record).unwrap(),
                _ => {
                    let repl = match mutation {
                        "truncated" => original[..original.len() - 1].to_vec(),
                        "foreign" => other_original.clone(),
                        _ => {
                            let mut changed = fields.clone();
                            match mutation {
                                "build" => changed[1] = "another-build".into(),
                                "birth" => changed[4] = (birth + 1).to_string(),
                                "boot" => {
                                    changed[2] = "11111111-1111-1111-1111-111111111111".into()
                                }
                                "manager" => changed[6] = "system".into(),
                                "invocation" => {
                                    changed[7] = "abcdef0123456789abcdef0123456789".into()
                                }
                                "inode" => changed[10] = "1.999999".into(),
                                "downgrade" => {
                                    changed = vec![
                                        "RCH_REMOTE_PROCESS_V1".into(),
                                        fields[1].clone(),
                                        fields[2].clone(),
                                        fields[3].clone(),
                                        fields[4].clone(),
                                    ];
                                }
                                other_m => panic!("unknown mutation {other_m}"),
                            }
                            format!("{}\n", changed.join(":")).into_bytes()
                        }
                    };
                    fs::write(&record, &repl).unwrap();
                    fs::set_permissions(&record, Permissions::from_mode(0o600)).unwrap();
                    replacement_bytes = Some(repl);
                }
            }

            let proc1_pid = Pid::from_child(&self.children[proc1]);
            kill_process(proc1_pid, Signal::TERM).unwrap();
            self.finish(proc1, &job, 255);
            let err_bytes = fs::read(job.join("stderr")).unwrap();
            assert!(
                err_bytes
                    .windows(b"RCH_SCOPED_COMPLETION_UNCONFIRMED".len())
                    .any(|w| w == b"RCH_SCOPED_COMPLETION_UNCONFIRMED"),
                "mutation={mutation}: stderr={}",
                String::from_utf8_lossy(&err_bytes)
            );
            assert!(
                !err_bytes
                    .windows(b"IDENTITY_UNAVAILABLE".len())
                    .any(|w| w == b"IDENTITY_UNAVAILABLE")
            );
            assert_eq!(fs::read(&retained).unwrap(), original);
            assert_eq!(fs::read(&other_record).unwrap(), other_original);
            match mutation {
                "missing" => assert!(!record.exists()),
                "symlink" => assert_eq!(fs::read_link(&record).unwrap(), other_record),
                _ => assert_eq!(fs::read(&record).unwrap(), replacement_bytes.unwrap()),
            }
            assert!(self.children[other].try_wait().unwrap().is_none());
            let (sibling_pid, sibling_birth) = parse_pid_birth(&other_job.join("child"));
            assert!(alive(sibling_pid, Some(sibling_birth)));
            let before = fs::metadata(other_job.join("beats")).unwrap().len();
            self.wait_for(
                || fs::metadata(other_job.join("beats")).unwrap().len() > before,
                5,
            );
            fs::write(other_job.join("release"), b"").unwrap();
            self.finish(other, &other_job, 0);
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            for &(pid, birth) in &self.owned_groups {
                if alive(pid, Some(birth))
                    && let Some(p) = Pid::from_raw(pid as i32)
                {
                    let _ = kill_process_group(p, Signal::KILL);
                }
            }
            if let Ok(entries) = fs::read_dir(&self.root) {
                for entry in entries.flatten() {
                    let child_file = entry.path().join("child");
                    if child_file.is_file()
                        && let Ok(text) = fs::read_to_string(&child_file)
                        && let Some((p, b)) = text.trim().split_once(':')
                        && let (Ok(pid), Ok(birth)) = (p.parse::<u32>(), b.parse::<u64>())
                        && alive(pid, Some(birth))
                        && let Some(raw_pid) = Pid::from_raw(pid as i32)
                    {
                        let _ = kill_process(raw_pid, Signal::KILL);
                    }
                    let owner_file = entry.path().join("owner");
                    if owner_file.is_file()
                        && let Some(pgid) = entry.file_name().to_str()
                        && let Ok(start) = fs::read_to_string(&owner_file)
                    {
                        let _ = Command::new(&self.helper)
                            .args([
                                "backend",
                                "kill",
                                self.root.to_str().unwrap(),
                                pgid,
                                start.trim(),
                            ])
                            .status();
                    }
                }
            }
            for child in &mut self.children {
                if child.try_wait().ok().flatten().is_none() {
                    let _ = child.kill();
                }
                let _ = child.wait();
            }
        }
    }

    #[test]
    fn linux_child_stat_races_preserve_liveness_and_refusal() {
        // Intercept only read, after the shell opened a real /proc/PID/stat.
        // A pipe gates the child's exit so the race needs no scheduler luck.
        let probe = replace_protocol_source(
            PROTOCOL,
            "IFS= read -r rch_launch_stat",
            "IFS= fixture_read -r rch_launch_stat",
        );
        let cases = r#"
fixture_read() {
    observations=$((observations + 1))
    case "$fault:$observations" in
        vanish:1)
            printf 'exit\n' >&6 || exit 80
            wait "$child"; result=$?
            [ "$result" = 125 ] && [ ! -d "/proc/$child" ] || exit 81
            return 1;;
        short:1|broken:*) rch_launch_stat="$child (worker) R 2"; return 0;;
        badbirth:*)
            rch_launch_stat="$child (worker) R 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 x"
            return 0;;
        unreadable:*) return 1;;
    esac
    command read "$@"
}
mkfifo "$1/gate" || exit 82
( read -r release < "$1/gate" && exit 125; exit 98 ) &
child=$!
exec 6>"$1/gate" || exit 87
fault=none observations=0
rch_scope_launch_process "$child" || exit 83
identity="$rch_launch_group:$rch_launch_birth"
[ "$observations" = 1 ] && [ -n "$rch_launch_birth" ] || exit 84
# A successful retry cannot authorize a different birth of the same PID.
__sl_parent=$child __sl_parent_start=0 fault=short observations=0
rch_scope_launch_parent_alive && exit 88
[ "$observations" = 2 ] && [ "$rch_launch_group:$rch_launch_birth" = "$identity" ] || exit 89
for fault in short broken badbirth unreadable vanish; do
    observations=0
    rch_scope_launch_process "$child"
    code=$?
    printf '%s %s %s\n' "$fault" "$code" "$observations"
    if [ "$code" = 0 ]; then
        [ "$rch_launch_group:$rch_launch_birth" = "$identity" ] || exit 85
    else
        [ -z "$rch_launch_group$rch_launch_birth" ] || exit 86
    fi
done
"#;
        for mut shell in [Command::new("/bin/sh"), Command::new("/bin/bash")] {
            let dir = tempfile::Builder::new()
                .prefix("rch-launch-stat-")
                .disable_cleanup(true)
                .tempdir()
                .expect("create the private stat probe directory");
            let script = dir.path().join("probe.sh");
            fs::write(&script, format!("{probe}\n{cases}")).expect("write the stat probe");
            let output = shell
                .arg(script)
                .arg(dir.path())
                .output()
                .expect("exercise the Linux process probe");
            assert!(output.status.success(), "{shell:?}: {output:?}");
            assert_eq!(
                String::from_utf8_lossy(&output.stdout),
                "short 0 2\nbroken 2 2\nbadbirth 2 2\nunreadable 2 2\nvanish 1 1\n",
                "{shell:?}: {output:?}"
            );
        }
    }

    #[test]
    fn scoped_normal_status_waits_for_detached_descendants() {
        for shell in SHELLS {
            let mut f = Fixture::new(shell, false);
            for code in [0, 23, 125] {
                let name = format!("{}", code + 1);
                let mut opts = StartOpts::scoped(&name);
                opts.code = code;
                let (proc_idx, job, record) = f.start(opts);
                f.finish(proc_idx, &job, code);
                assert_eq!(
                    fs::read_to_string(job.join("artifact")).unwrap(),
                    "artifact-evidence"
                );
                assert!(
                    fs::read_to_string(&record)
                        .unwrap()
                        .starts_with("RCH_REMOTE_PROCESS_V2:")
                );
                assert!(
                    !fs::read_to_string(job.join("stderr"))
                        .unwrap()
                        .contains("IDENTITY_UNAVAILABLE")
                );
            }
        }
    }

    #[test]
    fn scoped_transient_unknown_admission_retries_before_running_payload_once() {
        for shell in SHELLS {
            let mut f = Fixture::new(shell, false);
            for failures in [2, 4] {
                fs::write(f.root.join("admission-attempts"), "0\n").unwrap();
                let name = format!("{}", 40 + failures);
                let mut opts = StartOpts::scoped(&name);
                opts.code = 23;
                opts.env_overrides = vec![
                    ("RCH_TIMING_SCALE", "1".into()),
                    ("RCH_TEST_ADMISSION_FAILURES", failures.to_string()),
                ];
                let (proc_idx, job, record) = f.start(opts);
                f.finish(proc_idx, &job, 23);
                assert!(!f.root.join("unsafe-admission").exists());
                assert_eq!(
                    fs::read_to_string(job.join("executions"))
                        .unwrap()
                        .lines()
                        .count(),
                    1
                );
                assert_eq!(
                    fs::read_to_string(job.join("artifact")).unwrap(),
                    "artifact-evidence"
                );
                assert!(
                    fs::read_to_string(&record)
                        .unwrap()
                        .starts_with("RCH_REMOTE_PROCESS_V2:")
                );
                assert_eq!(f.recover(&record).status.code(), Some(0));
            }
        }
    }

    #[test]
    fn scoped_persistent_unknown_admission_is_bounded_and_never_runs_payload() {
        for shell in SHELLS {
            let mut f = Fixture::new(shell, false);
            let mut opts = StartOpts::scoped("42");
            opts.script = Some(f.admission_clock_protocol());
            opts.env_overrides = vec![
                ("RCH_TIMING_SCALE", "1".into()),
                ("RCH_TEST_ADMISSION_FAILURES", "99".into()),
                ("RCH_TEST_ADMISSION_TICKS", "1200".into()),
            ];
            let (proc_idx, job, record) = f.start(opts);
            f.finish(proc_idx, &job, 255);
            assert_eq!(
                fs::read_to_string(f.root.join("admission-clock-offset")).unwrap(),
                "6000\n"
            );
            assert!(!f.root.join("unsafe-admission").exists());
            assert!(!PathBuf::from(format!("{}.supervisor.v1/go", record.display())).exists());
            assert!(!job.join("executions").exists());
            assert!(!job.join("artifact").exists());
            let stderr = fs::read_to_string(job.join("stderr")).unwrap();
            assert!(
                stderr.contains("RCH_SCOPED_COMPLETION_UNCONFIRMED"),
                "{stderr}"
            );
            assert!(!stderr.contains("IDENTITY_UNAVAILABLE"), "{stderr}");
            let before = fs::read(&record).unwrap();
            assert_eq!(f.recover(&record).status.code(), Some(0));
            assert_eq!(fs::read(&record).unwrap(), before);
            let replay = Command::new(&f.shell)
                .args([
                    "-c",
                    &protocol(true),
                    "rch-build",
                    record.to_str().unwrap(),
                    "0",
                    "RCH_TEST_DEADLINE",
                    record.file_stem().unwrap().to_str().unwrap(),
                    &f.shell,
                    "-c",
                    "printf unsafe-replay",
                ])
                .env_clear()
                .envs(&f.env)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(replay.status.code(), Some(255), "{replay:?}");
            assert!(replay.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&replay.stderr).contains("RCH_SCOPED_LAUNCH_ALREADY_OWNED")
            );
        }
    }

    #[test]
    fn scoped_scaled_unknown_admission_expires_without_opening_gate() {
        for shell in SHELLS {
            let mut f = Fixture::new(shell, false);
            for (idx, (scale, ticks, expected_offset)) in
                [("2", "2400", "12000\n"), ("10", "12000", "60000\n")]
                    .into_iter()
                    .enumerate()
            {
                fs::write(f.root.join("admission-attempts"), "0\n").unwrap();
                fs::write(f.root.join("admission-clock-offset"), "0\n").unwrap();
                let name = format!("{}", 201 + idx);
                let mut opts = StartOpts::scoped(&name);
                opts.script = Some(f.admission_clock_protocol());
                opts.env_overrides = vec![
                    ("RCH_TIMING_SCALE", scale.into()),
                    ("RCH_TEST_ADMISSION_FAILURES", "99".into()),
                    ("RCH_TEST_ADMISSION_TICKS", ticks.into()),
                ];
                let (proc_idx, job, record) = f.start(opts);
                f.finish(proc_idx, &job, 255);
                assert_eq!(
                    fs::read_to_string(f.root.join("admission-clock-offset")).unwrap(),
                    expected_offset
                );
                assert!(!f.root.join("unsafe-admission").exists());
                assert!(!PathBuf::from(format!("{}.supervisor.v1/go", record.display())).exists());
                assert!(!job.join("executions").exists());
                assert!(!job.join("artifact").exists());
                let before = (
                    fs::metadata(&record).unwrap().ino(),
                    fs::read(&record).unwrap(),
                );
                assert_eq!(f.recover(&record).status.code(), Some(0));
                assert_eq!(
                    (
                        fs::metadata(&record).unwrap().ino(),
                        fs::read(&record).unwrap()
                    ),
                    before
                );
            }
        }
    }

    #[test]
    fn scoped_frozen_admission_clock_cannot_wait_or_open_gate() {
        for shell in SHELLS {
            let mut f = Fixture::new(shell, false);
            let mut opts = StartOpts::scoped("42");
            opts.script = Some(f.admission_clock_protocol());
            opts.env_overrides = vec![
                ("RCH_TIMING_SCALE", "10".into()),
                ("RCH_TEST_ADMISSION_FAILURES", "99".into()),
                ("RCH_TEST_ADMISSION_FREEZE", "1".into()),
            ];
            let (proc_idx, job, record) = f.start(opts);
            f.finish(proc_idx, &job, 255);
            assert_eq!(
                fs::read_to_string(f.root.join("admission-attempts")).unwrap(),
                "1\n"
            );
            assert!(f.root.join("admission-frozen-clock").exists());
            assert!(!f.root.join("unsafe-admission").exists());
            assert!(!PathBuf::from(format!("{}.supervisor.v1/go", record.display())).exists());
            assert!(!job.join("executions").exists());
            assert!(!job.join("artifact").exists());
            let before = (
                fs::metadata(&record).unwrap().ino(),
                fs::read(&record).unwrap(),
            );
            assert_eq!(f.recover(&record).status.code(), Some(0));
            assert_eq!(
                (
                    fs::metadata(&record).unwrap().ino(),
                    fs::read(&record).unwrap()
                ),
                before
            );
        }
    }

    #[test]
    fn scoped_admission_edge_cases_known_empty_cancel_corrupt_and_clock_faults() {
        for shell in SHELLS {
            // known empty
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.env_overrides = vec![
                    ("RCH_TEST_ADMISSION_FAILURES", "99".into()),
                    ("RCH_TEST_ADMISSION_STATE", "0".into()),
                ];
                let (proc_idx, job, record) = f.start(opts);
                f.finish(proc_idx, &job, 255);
                assert_eq!(
                    fs::read_to_string(f.root.join("admission-attempts")).unwrap(),
                    "1\n"
                );
                assert!(!job.join("executions").exists());
                assert!(!PathBuf::from(format!("{}.supervisor.v1/go", record.display())).exists());
            }
            // cancellation between admission retries
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.env_overrides = vec![
                    ("RCH_TEST_ADMISSION_FAILURES", "1".into()),
                    ("RCH_TEST_ADMISSION_CANCEL", "1".into()),
                ];
                let (proc_idx, job, record) = f.start(opts);
                f.finish(proc_idx, &job, 143);
                assert_eq!(
                    fs::read_to_string(f.root.join("admission-attempts")).unwrap(),
                    "1\n"
                );
                assert!(!job.join("executions").exists());
                assert!(!PathBuf::from(format!("{}.supervisor.v1/go", record.display())).exists());
                assert_eq!(f.recover(&record).status.code(), Some(0));
            }
            // admission retry revalidates receipt before opening gate
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.env_overrides = vec![
                    ("RCH_TEST_ADMISSION_FAILURES", "1".into()),
                    ("RCH_TEST_ADMISSION_CORRUPT", "1".into()),
                ];
                let (proc_idx, job, record) = f.start(opts);
                f.finish(proc_idx, &job, 255);
                assert_eq!(
                    fs::read_to_string(f.root.join("admission-attempts")).unwrap(),
                    "1\n"
                );
                assert!(!job.join("executions").exists());
                assert!(!PathBuf::from(format!("{}.supervisor.v1/go", record.display())).exists());
                assert_eq!(fs::read_to_string(&record).unwrap(), "invalid record\n");
                assert_ne!(f.recover(&record).status.code(), Some(0));
            }
            // successful observation after setup deadline cannot open gate
            {
                let mut f = Fixture::new(shell, false);
                let adapted = format!(
                    "{}{}",
                    LAUNCH.replace("rch_scope_launch_clock() {", "rch_fixture_launch_clock() {"),
                    r#"
rch_scope_launch_clock() {
    rch_fixture_launch_clock || return 1
    if [ "$0" = rch-build ] && [ -e "$RCH_TEST_ROOT/admission-observed" ]; then
        rch_launch_now=$((rch_launch_now + 6100))
    fi
}
"#
                );
                let mut opts = StartOpts::scoped("42");
                opts.script = Some(replace_protocol_source(&protocol(true), LAUNCH, &adapted));
                opts.env_overrides = vec![("RCH_TEST_ADMISSION_EXPIRE", "1".into())];
                let (proc_idx, job, record) = f.start(opts);
                f.finish(proc_idx, &job, 255);
                assert!(f.root.join("admission-observed").exists());
                assert!(!job.join("executions").exists());
                assert!(!PathBuf::from(format!("{}.supervisor.v1/go", record.display())).exists());
                assert_eq!(f.recover(&record).status.code(), Some(0));
            }
            // backward clock after successful observation cannot open gate
            {
                let mut f = Fixture::new(shell, false);
                let adapted = format!(
                    "{}{}",
                    LAUNCH.replace("rch_scope_launch_clock() {", "rch_fixture_launch_clock() {"),
                    r#"
rch_scope_launch_clock() {
    rch_fixture_launch_clock || return 1
    if [ "$0" = rch-build ] && [ -e "$RCH_TEST_ROOT/admission-observed" ]; then
        rch_launch_now=$((__sl_setup_started - 1))
    fi
}
"#
                );
                let mut opts = StartOpts::scoped("42");
                opts.script = Some(replace_protocol_source(&protocol(true), LAUNCH, &adapted));
                opts.env_overrides = vec![("RCH_TEST_ADMISSION_EXPIRE", "1".into())];
                let (proc_idx, job, record) = f.start(opts);
                f.finish(proc_idx, &job, 255);
                assert!(f.root.join("admission-observed").exists());
                assert!(!job.join("executions").exists());
                assert!(!PathBuf::from(format!("{}.supervisor.v1/go", record.display())).exists());
                let before = (
                    fs::metadata(&record).unwrap().ino(),
                    fs::read(&record).unwrap(),
                );
                assert!(before.1.starts_with(b"RCH_REMOTE_PROCESS_V2:"));
                assert_eq!(f.recover(&record).status.code(), Some(0));
                assert_eq!(
                    (
                        fs::metadata(&record).unwrap().ino(),
                        fs::read(&record).unwrap()
                    ),
                    before
                );
            }
        }
    }

    #[test]
    fn scoped_health_probe_contracts() {
        for shell in SHELLS {
            // real admission, execution, completion
            {
                let f = Fixture::new(shell, false);
                let res = f.health_probe(&[], None);
                assert_eq!(res.status.code(), Some(0), "{res:?}");
                assert_eq!(res.stdout, b"RCH_PROCESS_HEALTH_V1\n");
                assert!(f.health_probe_dirs().is_empty());
            }
            // survives unavailable first child observations
            {
                let f = Fixture::new(shell, false);
                let adapted = format!(
                    "{}{}",
                    LAUNCH.replace(
                        "rch_scope_launch_process() {",
                        "rch_fixture_launch_process() {"
                    ),
                    r#"
rch_fixture_unavailable=3
rch_scope_launch_process() {
    if [ "$0" = rch-process-health ] && [ "$1" = "${__sl_child:-}" ] &&
        [ -z "${__sl_child_start:-}" ] && [ "$rch_fixture_unavailable" -gt 0 ]; then
        rch_fixture_unavailable=$((rch_fixture_unavailable - 1))
        printf '%s\n' "$rch_fixture_unavailable" > "$RCH_TEST_ROOT/unavailable-left"
        rch_launch_group= rch_launch_birth=
        return 2
    fi
    rch_fixture_launch_process "$@"
}
"#
                );
                let res = f.health_probe(
                    &[],
                    Some(replace_protocol_source(&protocol(true), LAUNCH, &adapted)),
                );
                assert_eq!(res.status.code(), Some(0), "{res:?}");
                assert_eq!(res.stdout, b"RCH_PROCESS_HEALTH_V1\n");
                assert_eq!(
                    fs::read_to_string(f.root.join("unavailable-left")).unwrap(),
                    "0\n"
                );
                assert!(f.health_probe_dirs().is_empty());
            }
            // does not restore capacity after failed admission
            {
                let f = Fixture::new(shell, false);
                let res = f.health_probe(
                    &[
                        ("RCH_TIMING_SCALE", "1".into()),
                        ("RCH_TEST_ADMISSION_FAILURES", "99".into()),
                        ("RCH_TEST_ADMISSION_TICKS", "1200".into()),
                    ],
                    Some(f.admission_clock_protocol()),
                );
                assert_ne!(res.status.code(), Some(0));
                assert!(!String::from_utf8_lossy(&res.stdout).contains("RCH_PROCESS_HEALTH_V1"));
                assert_eq!(
                    fs::read_to_string(f.root.join("admission-clock-offset")).unwrap(),
                    "6000\n"
                );
                let retained: Vec<PathBuf> = f
                    .health_probe_dirs()
                    .into_iter()
                    .map(|d| d.join("receipt"))
                    .filter(|p| p.exists())
                    .collect();
                assert_eq!(retained.len(), 1);
                assert!(
                    !PathBuf::from(format!("{}.supervisor.v1/go", retained[0].display())).exists()
                );
            }
            // retains unknown completion until fresh recovery
            {
                let f = Fixture::new(shell, false);
                let binaries = f.root.join("fault-bin");
                fs::create_dir(&binaries).unwrap();
                let ps = binaries.join("ps");
                fs::write(
                    &ps,
                    "#!/bin/sh\ncase \"$1\" in -e|-L) exit 124;; esac\nexec /bin/ps \"$@\"\n",
                )
                .unwrap();
                fs::set_permissions(&ps, Permissions::from_mode(0o700)).unwrap();
                let old_path = f.env.get("PATH").cloned().unwrap_or_default();
                let res = f.health_probe(
                    &[("PATH", format!("{}:{old_path}", binaries.display()))],
                    None,
                );
                assert_ne!(res.status.code(), Some(0));
                assert!(!String::from_utf8_lossy(&res.stdout).contains("RCH_PROCESS_HEALTH_V1"));
                assert!(
                    String::from_utf8_lossy(&res.stderr)
                        .contains("RCH_SCOPED_COMPLETION_UNCONFIRMED")
                );
                let retained: Vec<PathBuf> = f
                    .health_probe_dirs()
                    .into_iter()
                    .map(|d| d.join("receipt"))
                    .filter(|p| p.exists())
                    .collect();
                assert_eq!(retained.len(), 1);
                let control = PathBuf::from(format!("{}.supervisor.v1", retained[0].display()));
                assert!(control.join("go").exists(), "probe must reach execution");
                assert!(
                    control.join("result").exists(),
                    "payload status alone is not completion"
                );
                let before = fs::read(&retained[0]).unwrap();
                let recovery = Command::new(&f.shell)
                    .args([
                        "-c",
                        &format!("{}\nrch_remote_cancel \"$1\" 0 kill\n", protocol(true)),
                        "rch-recovery",
                        retained[0].to_str().unwrap(),
                    ])
                    .env_clear()
                    .envs(&f.env)
                    .stdin(Stdio::null())
                    .output()
                    .unwrap();
                assert_eq!(recovery.status.code(), Some(0), "{recovery:?}");
                assert_eq!(fs::read(&retained[0]).unwrap(), before);
                assert_eq!(f.health_probe(&[], None).stdout, b"RCH_PROCESS_HEALTH_V1\n");
            }
        }
    }

    #[test]
    fn scoped_streams_transport_deadline_cancel_and_concurrency() {
        for shell in SHELLS {
            // streams, cwd, priority
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.mode = "hold";
                let (proc_idx, job, _) = f.start(opts);
                f.wait_for(|| job.join("ready").exists(), 5);
                f.wait_for(
                    || {
                        fs::read_to_string(job.join("stdout"))
                            .is_ok_and(|s| s.contains("streamed-stdout"))
                    },
                    5,
                );
                assert!(
                    f.children[proc_idx].try_wait().unwrap().is_none(),
                    "stdout must arrive before completion"
                );
                assert_eq!(
                    fs::read_to_string(job.join("obs_cwd")).unwrap(),
                    job.to_string_lossy()
                );
                let expected_nice = getpriority_process(None).unwrap_or(0).max(10);
                assert_eq!(
                    fs::read_to_string(job.join("obs_nice"))
                        .unwrap()
                        .parse::<i32>()
                        .unwrap(),
                    expected_nice
                );
                fs::write(job.join("release"), b"").unwrap();
                f.finish(proc_idx, &job, 0);
                assert!(
                    fs::read_to_string(job.join("stderr"))
                        .unwrap()
                        .contains("streamed-stderr")
                );
            }
            // nested transport
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.code = 23;
                opts.transport_layers = 3;
                let (proc_idx, job, record) = f.start(opts);
                f.finish(proc_idx, &job, 23);
                assert!(
                    fs::read_to_string(&record)
                        .unwrap()
                        .starts_with("RCH_REMOTE_PROCESS_V2:")
                );
                assert_eq!(
                    fs::read_to_string(job.join("artifact")).unwrap(),
                    "artifact-evidence"
                );
            }
            // deadline
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.mode = "hold";
                opts.limit = 1;
                let (proc_idx, job, _) = f.start(opts);
                f.finish(proc_idx, &job, 137);
                assert!(
                    fs::read_to_string(job.join("stderr"))
                        .unwrap()
                        .contains("RCH_TEST_DEADLINE")
                );
            }
            // supervisor cancellation
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.mode = "hold";
                let (proc_idx, job, _) = f.start(opts);
                f.wait_for(|| job.join("ready").exists(), 5);
                let pid = Pid::from_child(&f.children[proc_idx]);
                kill_process(pid, Signal::TERM).unwrap();
                f.finish(proc_idx, &job, 143);
            }
            // concurrent jobs do not cancel each other
            {
                let mut f = Fixture::new(shell, false);
                let mut opts1 = StartOpts::scoped("41");
                opts1.mode = "hold";
                let mut opts2 = StartOpts::scoped("42");
                opts2.mode = "hold";
                opts2.code = 17;
                let (one, first, _) = f.start(opts1);
                let (two, second, _) = f.start(opts2);
                f.wait_for(
                    || first.join("ready").exists() && second.join("ready").exists(),
                    5,
                );
                let one_pid = Pid::from_child(&f.children[one]);
                kill_process(one_pid, Signal::TERM).unwrap();
                f.finish(one, &first, 143);
                assert!(f.children[two].try_wait().unwrap().is_none());
                fs::write(second.join("release"), b"").unwrap();
                f.finish(two, &second, 17);
            }
        }
    }

    #[test]
    fn scoped_admitted_receipt_loss_replacement_and_downgrade_mutations() {
        for shell in SHELLS {
            for (index, mutation) in [
                "missing",
                "truncated",
                "foreign",
                "symlink",
                "build",
                "birth",
                "boot",
                "manager",
                "invocation",
                "inode",
                "downgrade",
            ]
            .into_iter()
            .enumerate()
            {
                let mut f = Fixture::new(shell, false);
                f.check_admitted_receipt_change(mutation, index);
            }
        }
    }

    #[test]
    fn scoped_recovery_sigkill_policy_and_result_integrity() {
        for shell in SHELLS {
            // fresh channel cancellation and repeated recovery
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.mode = "hold";
                let (proc_idx, job, record) = f.start(opts);
                f.wait_for(|| job.join("ready").exists(), 5);
                let before = fs::read(&record).unwrap();
                let res = f.recover(&record);
                assert_eq!(res.status.code(), Some(0), "{res:?}");
                f.finish(proc_idx, &job, 137);
                assert_eq!(fs::read(&record).unwrap(), before);
                assert_eq!(f.recover(&record).status.code(), Some(0));
            }
            // supervisor SIGKILL cannot strand workload with no deadline
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.mode = "hold";
                opts.limit = 0;
                let (proc_idx, job, _) = f.start(opts);
                f.wait_for(|| job.join("ready").exists(), 5);
                f.children[proc_idx].kill().unwrap();
                f.wait_child(proc_idx, 3);
                let (pid, birth) = parse_pid_birth(&job.join("child"));
                f.wait_for(|| !alive(pid, Some(birth)), 5);
            }
            // unconfirmed cleanup retains receipt for recovery
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.mode = "hold";
                opts.limit = 0;
                let (proc_idx, job, record) = f.start(opts);
                f.wait_for(|| job.join("ready").exists(), 5);
                fs::write(f.root.join("refuse-kill"), b"").unwrap();
                fs::write(job.join("release"), b"").unwrap();
                assert_eq!(f.wait_child(proc_idx, 8), 255);
                assert!(
                    fs::read_to_string(job.join("stderr"))
                        .unwrap()
                        .contains("RCH_SCOPED_COMPLETION_UNCONFIRMED")
                );
                let before = fs::read(&record).unwrap();
                fs::rename(f.root.join("refuse-kill"), f.root.join("refusal-resolved")).unwrap();
                assert_eq!(f.recover(&record).status.code(), Some(0));
                assert_eq!(fs::read(&record).unwrap(), before);
            }
            // policy snapshot cannot be downgraded during launch
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.env_overrides = vec![("RCH_TEST_CHANGE_POLICY", "1".into())];
                let (proc_idx, job, record) = f.start(opts);
                f.finish(proc_idx, &job, 0);
                assert!(
                    !fs::read_to_string(&f.policy)
                        .unwrap()
                        .contains("systemd_slice")
                );
                assert!(
                    fs::read_to_string(&record)
                        .unwrap()
                        .starts_with("RCH_REMOTE_PROCESS_V2:")
                );
                let expected_nice = getpriority_process(None).unwrap_or(0).max(10);
                assert_eq!(
                    fs::read_to_string(job.join("obs_nice"))
                        .unwrap()
                        .parse::<i32>()
                        .unwrap(),
                    expected_nice
                );
            }
            // cancellation during admission starts no workload
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.env_overrides = vec![("RCH_TEST_ADMISSION_WAIT", "1".into())];
                let (proc_idx, job, record) = f.start(opts);
                f.wait_for(|| f.root.join("admission").exists(), 5);
                let pid = Pid::from_child(&f.children[proc_idx]);
                kill_process(pid, Signal::TERM).unwrap();
                f.finish(proc_idx, &job, 143);
                assert!(!job.join("ready").exists());
                assert!(!record.exists());
            }
            // invalid result is not reported as compiler success
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.mode = "hold";
                opts.limit = 0;
                let (proc_idx, job, record) = f.start(opts);
                f.wait_for(|| job.join("ready").exists(), 5);
                let pid = Pid::from_child(&f.children[proc_idx]);
                kill_process(pid, Signal::STOP).unwrap();
                fs::write(job.join("release"), b"").unwrap();
                let result_path =
                    PathBuf::from(format!("{}.supervisor.v1/result", record.display()));
                f.wait_for(|| result_path.exists(), 5);
                fs::write(&result_path, "RCH_SCOPED_RESULT_V1:wrong:0:0:0\n").unwrap();
                kill_process(pid, Signal::CONT).unwrap();
                f.finish(proc_idx, &job, 255);
                assert_eq!(f.recover(&record).status.code(), Some(0));
            }
            // missing real systemd prerequisites never fall through
            {
                let mut f = Fixture::new(shell, false);
                fs::write(
                    &f.policy,
                    "version=1\nsystemd_slice=rch-test-definitely-missing-104.slice\n",
                )
                .unwrap();
                let mut opts = StartOpts::scoped("42");
                opts.fixture = false;
                let (proc_idx, job, record) = f.start(opts);
                f.finish(proc_idx, &job, 125);
                assert!(!job.join("ready").exists());
                assert!(!record.exists());
                assert!(
                    fs::read_to_string(job.join("stderr"))
                        .unwrap()
                        .contains("RCH_WORKER_POLICY_REFUSED")
                );
            }
            // requested scope cannot accept a v1 receipt
            {
                let mut f = Fixture::new(shell, false);
                let mut opts = StartOpts::scoped("42");
                opts.mode = "hold";
                opts.limit = 0;
                let (proc_idx, job, record) = f.start(opts);
                f.wait_for(|| job.join("ready").exists(), 5);
                let original = fs::read_to_string(&record).unwrap();
                let v1 = original
                    .trim()
                    .split(':')
                    .take(5)
                    .collect::<Vec<_>>()
                    .join(":")
                    .replace("RCH_REMOTE_PROCESS_V2:", "RCH_REMOTE_PROCESS_V1:");
                fs::write(&record, format!("{v1}\n")).unwrap();
                fs::write(job.join("release"), b"").unwrap();
                assert_eq!(f.wait_child(proc_idx, 8), 255);
                assert!(
                    fs::read_to_string(job.join("stderr"))
                        .unwrap()
                        .contains("RCH_SCOPED_COMPLETION_UNCONFIRMED")
                );
                fs::write(&record, &original).unwrap();
                assert_eq!(f.recover(&record).status.code(), Some(0));
            }
            // recovery entry does not parse current policy
            {
                let f = Fixture::new(shell, false);
                fs::write(&f.policy, "invalid current policy").unwrap();
                let res = Command::new(&f.shell)
                    .args([
                        "-c",
                        &format!("{}\nprintf loaded", protocol(true)),
                        "rch-recover",
                    ])
                    .env_clear()
                    .envs(&f.env)
                    .stdin(Stdio::null())
                    .output()
                    .unwrap();
                assert_eq!(res.status.code(), Some(0), "{res:?}");
                assert_eq!(res.stdout, b"loaded");
            }
        }
    }

    #[test]
    fn process_group_launch_contracts() {
        for shell in SHELLS {
            // no policy reaps closed-pipe descendants before preserving status
            {
                let mut f = Fixture::new(shell, true);
                for code in [0, 23, 125] {
                    let name = format!("{}", code + 1);
                    let mut opts = StartOpts::group(&name);
                    opts.code = code;
                    let (proc_idx, job, record) = f.start(opts);
                    f.finish(proc_idx, &job, code);
                    assert!(
                        fs::read(&record)
                            .unwrap()
                            .starts_with(b"RCH_REMOTE_PROCESS_V1:")
                    );
                    assert_eq!(
                        fs::read_to_string(job.join("artifact")).unwrap(),
                        "artifact-evidence"
                    );
                    assert_eq!(
                        fs::read(job.join("stdout")).unwrap(),
                        b"bytes-stdout:\x00\xff\n"
                    );
                    let err = fs::read(job.join("stderr")).unwrap();
                    assert!(err.windows(16).any(|w| w == b"bytes-stderr:\x00\xfe\n"));
                    assert!(
                        !err.windows(b"IDENTITY_UNAVAILABLE".len())
                            .any(|w| w == b"IDENTITY_UNAVAILABLE")
                    );
                }
            }
            // nice-only enforces priority without requiring systemd
            {
                let mut f = Fixture::new(shell, true);
                let nice = getpriority_process(None).unwrap_or(0).max(10);
                fs::write(&f.policy, format!("version=1\nnice={nice}\n")).unwrap();
                let mut opts = StartOpts::group("42");
                opts.env_overrides = vec![(
                    "RCH_TEST_POLICY_FILE",
                    f.policy.to_string_lossy().into_owned(),
                )];
                let (proc_idx, job, record) = f.start(opts);
                f.finish(proc_idx, &job, 0);
                assert_eq!(
                    fs::read_to_string(job.join("obs_nice"))
                        .unwrap()
                        .parse::<i32>()
                        .unwrap(),
                    nice
                );
                assert_eq!(
                    fs::read_to_string(job.join("obs_cwd")).unwrap(),
                    job.to_string_lossy()
                );
                assert!(
                    fs::read(&record)
                        .unwrap()
                        .starts_with(b"RCH_REMOTE_PROCESS_V1:")
                );
            }
            // deadline stops group and keeps deadline evidence
            {
                let mut f = Fixture::new(shell, true);
                let started = Instant::now();
                let mut opts = StartOpts::group("42");
                opts.mode = "hold";
                opts.limit = 1;
                let (proc_idx, job, _) = f.start(opts);
                f.finish(proc_idx, &job, 137);
                assert!(started.elapsed() >= Duration::from_secs(1));
                let err = fs::read(job.join("stderr")).unwrap();
                assert!(
                    err.windows(b"RCH_TEST_DEADLINE".len())
                        .any(|w| w == b"RCH_TEST_DEADLINE")
                );
            }
            // supervisor TERM stops group with unlimited runtime
            {
                let mut f = Fixture::new(shell, true);
                let mut opts = StartOpts::group("42");
                opts.mode = "hold";
                opts.limit = 0;
                let (proc_idx, job, _) = f.start(opts);
                f.wait_for(|| job.join("ready").exists(), 5);
                assert!(f.children[proc_idx].try_wait().unwrap().is_none());
                assert_eq!(
                    fs::read(job.join("stdout")).unwrap(),
                    b"bytes-stdout:\x00\xff\n"
                );
                let pid = Pid::from_child(&f.children[proc_idx]);
                kill_process(pid, Signal::TERM).unwrap();
                f.finish(proc_idx, &job, 143);
            }
            // supervisor SIGKILL triggers birth-fenced in-group watchdog
            {
                let mut f = Fixture::new(shell, true);
                let mut opts = StartOpts::group("42");
                opts.mode = "hold";
                opts.limit = 0;
                let (proc_idx, job, record) = f.start(opts);
                f.wait_for(|| job.join("ready").exists(), 5);
                f.children[proc_idx].kill().unwrap();
                f.wait_child(proc_idx, 3);
                let (pid, birth) = parse_pid_birth(&job.join("child"));
                f.wait_for(|| !alive(pid, Some(birth)), 5);
                assert_eq!(f.recover(&record).status.code(), Some(0));
            }
            // concurrent groups remain independent
            {
                let mut f = Fixture::new(shell, true);
                let mut opts1 = StartOpts::group("41");
                opts1.mode = "hold";
                opts1.limit = 0;
                let mut opts2 = StartOpts::group("42");
                opts2.mode = "hold";
                opts2.code = 17;
                opts2.limit = 0;
                let (one, first, _) = f.start(opts1);
                let (two, second, _) = f.start(opts2);
                f.wait_for(
                    || first.join("ready").exists() && second.join("ready").exists(),
                    5,
                );
                let one_pid = Pid::from_child(&f.children[one]);
                kill_process(one_pid, Signal::TERM).unwrap();
                f.finish(one, &first, 143);
                assert!(f.children[two].try_wait().unwrap().is_none());
                fs::write(second.join("release"), b"").unwrap();
                f.finish(two, &second, 17);
            }
            // fresh channel cancellation and repeated recovery preserve record
            {
                let mut f = Fixture::new(shell, true);
                let mut opts = StartOpts::group("42");
                opts.mode = "hold";
                opts.limit = 0;
                let (proc_idx, job, record) = f.start(opts);
                f.wait_for(|| job.join("ready").exists(), 5);
                let before = fs::read(&record).unwrap();
                let res = f.recover(&record);
                assert_eq!(res.status.code(), Some(0), "{res:?}");
                f.finish(proc_idx, &job, 137);
                assert_eq!(f.recover(&record).status.code(), Some(0));
                assert_eq!(fs::read(&record).unwrap(), before);
            }
            // nested transport keeps group ownership
            {
                let mut f = Fixture::new(shell, true);
                let mut opts = StartOpts::group("42");
                opts.code = 23;
                opts.transport_layers = 3;
                let (proc_idx, job, _) = f.start(opts);
                f.finish(proc_idx, &job, 23);
            }
        }
    }

    #[test]
    fn process_group_admitted_receipt_loss_and_replacement() {
        for shell in SHELLS {
            for (index, mutation) in [
                "missing",
                "truncated",
                "foreign",
                "symlink",
                "build",
                "birth",
                "boot",
            ]
            .into_iter()
            .enumerate()
            {
                let mut f = Fixture::new(shell, true);
                f.check_admitted_receipt_change(mutation, index);
            }
        }
    }

    #[test]
    fn live_systemd_completion_timeout_cancellation_and_supervisor_loss_when_selected() {
        let Ok(slice) = std::env::var("RCH_TEST_SYSTEMD_SLICE") else {
            return;
        };
        if slice.is_empty() {
            return;
        }
        for shell in SHELLS {
            let mut f = Fixture::new(shell, false);
            fs::write(
                &f.policy,
                format!("version=1\nnice=10\nsystemd_slice={slice}\n"),
            )
            .unwrap();
            for (index, mode) in ["normal", "deadline", "cancel", "lost-parent"]
                .into_iter()
                .enumerate()
            {
                let name = format!("{}", 200 + index);
                let mut opts = StartOpts::scoped(&name);
                opts.mode = if mode == "normal" { "exit" } else { "hold" };
                opts.limit = if mode == "deadline" { 1 } else { 0 };
                opts.fixture = false;
                let (proc_idx, job, _) = f.start(opts);
                f.wait_for(|| job.join("ready").exists(), 5);
                assert!(
                    fs::read_to_string(job.join("obs_cgroup"))
                        .unwrap()
                        .contains(&slice)
                );
                assert_eq!(
                    fs::read_to_string(job.join("obs_nice"))
                        .unwrap()
                        .parse::<i32>()
                        .unwrap(),
                    10
                );
                if mode == "lost-parent" {
                    f.children[proc_idx].kill().unwrap();
                    f.wait_child(proc_idx, 3);
                    let (pid, birth) = parse_pid_birth(&job.join("child"));
                    f.wait_for(|| !alive(pid, Some(birth)), 12);
                } else {
                    if mode == "cancel" {
                        let pid = Pid::from_child(&f.children[proc_idx]);
                        kill_process(pid, Signal::TERM).unwrap();
                    }
                    let expected = match mode {
                        "normal" => 0,
                        "deadline" => 137,
                        "cancel" => 143,
                        _ => unreachable!(),
                    };
                    f.finish(proc_idx, &job, expected);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod native_transport {
    use std::fs::File;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::{Command, Output, Stdio};
    use std::time::{Duration, Instant};

    use rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT as PROTOCOL;

    const SHELLS: [&str; 2] = ["/bin/sh", "/bin/bash"];

    fn fixture() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("scoped-launch-transport-")
            .disable_cleanup(true)
            .tempdir()
            .expect("transport fixture directory")
    }

    fn invoke(shell: &str, script: &str) -> Command {
        // The fixture's outside deadline bounds a broken protocol as well as
        // its inherited pipe holders. Production leaf deadlines remain inside
        // it and are independently asserted by the timing cases below.
        let mut command = Command::new("/usr/bin/timeout");
        command
            .args(["--signal=KILL", "10s", shell, "-c", script, "rch-observer"])
            .env_remove("RCH_TIMING_SCALE")
            .env("RCH_WKR_BIN", rch_common::testing::worker_binary());
        command
    }

    fn assert_success(output: &Output, expected: &[u8]) {
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, expected, "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
    }

    fn quote_source(source: &str) -> String {
        let mut quoted = String::new();
        for character in source.chars() {
            match character {
                '!' => quoted.push_str("${rch_literal_bang}"),
                '\\' | '"' | '$' | '`' => {
                    quoted.push('\\');
                    quoted.push(character);
                }
                _ => quoted.push(character),
            }
        }
        quoted
    }

    #[test]
    fn worker_scale_validates_fractional_caps_and_default() {
        let script = format!(
            "{PROTOCOL}\nrch_timing_budget 5; printf '%s:' \"$rch_timing_scaled\"\n\
             rch_timing_budget 200; printf '%s\\n' \"$rch_timing_scaled\"\n"
        );
        for shell in SHELLS {
            for (scale, expected) in [
                (None, b"5:200\n".as_slice()),
                (Some("1"), b"5:200\n"),
                (Some("2"), b"10:400\n"),
                (Some("1.25"), b"7:250\n"),
                (Some("10"), b"50:2000\n"),
            ] {
                let mut command = invoke(shell, &script);
                if let Some(scale) = scale {
                    command.env("RCH_TIMING_SCALE", scale);
                }
                let output = command.output().expect("observe scaled shell budgets");
                assert_success(&output, expected);
            }
        }
    }

    #[test]
    fn invalid_worker_scale_refuses_before_command_evaluation() {
        let script = format!("{PROTOCOL}\nprintf UNEXPECTED\n");
        for shell in SHELLS {
            for scale in [
                "",
                "0",
                "0.99",
                "-1",
                "10.1",
                "NaN",
                "inf",
                "-inf",
                "1e9999",
                "1e-9999",
                " 2",
                "2 ",
                "1_0",
                "1;printf INJECTED",
                "$(printf INJECTED)",
            ] {
                let output = invoke(shell, &script)
                    .env("RCH_TIMING_SCALE", scale)
                    .output()
                    .expect("reject malformed shell timing scale");
                assert_eq!(output.status.code(), Some(125), "{scale:?}: {output:?}");
                assert!(output.stdout.is_empty(), "{scale:?}: {output:?}");
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(error.contains("invalid RCH_TIMING_SCALE"), "{error}");
                assert!(!error.contains("INJECTED"), "{error}");
            }
        }
    }

    #[test]
    fn scaled_control_capture_admits_delayed_success() {
        let script =
            format!("{PROTOCOL}\nrch_control_capture 1s /bin/sh -c 'sleep 1.4; printf ready'\n");
        for shell in SHELLS {
            for (scale, succeeds) in [("1", false), ("2", true), ("1.25", true)] {
                let started = Instant::now();
                let output = invoke(shell, &script)
                    .env("RCH_TIMING_SCALE", scale)
                    .output()
                    .expect("observe delayed capture within the scaled budget");
                assert!(started.elapsed() < Duration::from_secs(5), "{output:?}");
                assert_eq!(output.status.success(), succeeds, "{output:?}");
                assert_eq!(
                    output.stdout,
                    if succeeds { b"ready".as_slice() } else { b"" },
                    "{output:?}"
                );
            }
        }
    }

    #[test]
    fn scaled_capture_cannot_disable_near_exhausted_deadline() {
        let script = format!(
            "{PROTOCOL}\n\
             rch_observation_clock_checked || exit 99\n\
             rch_observation_deadline=$((rch_observation_now + 50))\n\
             rch_control_capture 1s /bin/sh -c 'printf UNEXPECTED'\n"
        );
        for shell in SHELLS {
            for scale in ["1", "2", "1.25", "10"] {
                let output = invoke(shell, &script)
                    .env("RCH_TIMING_SCALE", scale)
                    .output()
                    .expect("refuse a subsecond remaining control budget");
                assert_eq!(output.status.code(), Some(125), "{output:?}");
                assert!(output.stdout.is_empty(), "{output:?}");
            }
        }
    }

    #[test]
    fn losing_the_first_postfork_clock_reaps_the_setup_child() {
        let fault = r#"
rch_policy_select_file() { rch_policy_file=; }
rch_scope_launch_clock() {
    [ -z "${__sl_child:-}" ] || return 1
    rch_observation_clock || return 1
    rch_launch_now=$rch_observation_now
}
# Hold a real direct child before it can publish a record or run the payload.
rch_scope_launch_exec() { exec /bin/sleep 6; }
rch_scope_launch_supervise "$1/receipt" 0 RCH_SETUP_TEST 1 /bin/true 3>&2
status=$?
[ "$status" = 255 ] && [ -n "${__sl_child:-}" ] || exit 90
rch_scope_launch_process "$__sl_child"
case $? in
    1) exit 0;;
    *) wait "$__sl_child"; exit 91;;
esac
"#;
        let script = format!("{PROTOCOL}\n{fault}");
        for shell in SHELLS {
            let directory = fixture();
            let output = invoke(shell, &script)
                .arg(directory.path())
                .output()
                .expect("observe setup after the clock fails");
            assert!(output.status.success(), "{shell}: {output:?}");
            assert!(!directory.path().join("receipt.supervisor.v1/go").exists());
        }
    }

    #[test]
    fn a_live_parent_cannot_hold_or_open_an_expired_setup_gate() {
        // The parent stays alive but never runs the admission loop. The child
        // publishes a real receipt in its own session and checks the gate.
        let observer = r#"
rch_scope_launch_process "$$" || exit 90
if [ "$RCH_GATE_CASE" = late ]; then : > "$2/go"; fi
setsid "$1" -c "$rch_launch_source
$RCH_GATE_HOOK" rch-gate-child "$2/receipt" "$2" RCH_GATE_TEST 42 \
    "$$" "$rch_launch_birth" 0 "" "" user 6001 /bin/sh -c 'echo ran > "$1"' sh "$2/payload"
status=$?
[ "$status" = 137 ] && [ -f "$2/receipt" ] && [ ! -e "$2/payload" ]
"#;
        // Only the child's clock is synthetic. After recording its identity it
        // sees the absolute deadline or repeatedly reads the same tick.
        let child = r#"
rch_observation_clock() {
    rch_observation_now=100
    if [ -f "$__sl_record" ]; then
        case "$RCH_GATE_CASE" in
            frozen) rch_observation_now=101;;
            *) rch_observation_now=6001;;
        esac
    fi
}
rch_scope_launch_child "$@"
"#;
        let script = format!("{PROTOCOL}\n{observer}");
        for shell in SHELLS {
            for case in ["closed", "late", "frozen"] {
                let directory = fixture();
                let output = invoke(shell, &script)
                    .arg(shell)
                    .arg(directory.path())
                    .env("RCH_GATE_CASE", case)
                    .env("RCH_GATE_HOOK", child)
                    .output()
                    .expect("observe child admission with a live waiting parent");
                assert!(output.status.success(), "{shell}, {case}: {output:?}");
            }
        }
    }

    #[test]
    fn one_literal_hydrates_the_exact_child_program() {
        let fragments = [
            rch_common::wkr_locate::WKR_LOCATE_SHELL,
            include_str!("../src/remote_process.sh"),
            include_str!("../src/remote_scoped_launch.sh"),
        ];
        for source in fragments {
            assert_eq!(PROTOCOL.matches(&quote_source(source)).count(), 1);
        }
        let expected = fragments.join("\n");
        let script = format!("{PROTOCOL}\nprintf '%s' \"$rch_launch_source\"\n");
        for shell in SHELLS {
            let output = invoke(shell, &script)
                .output()
                .expect("hydrate the compiled child source");
            assert_success(&output, expected.as_bytes());
        }
    }

    #[test]
    fn hydration_preserves_binary_stdin_and_literal_arguments() {
        let directory = fixture();
        let input = directory.path().join("binary-stdin");
        let payload: Vec<u8> = (0..64).flat_map(|_| 0_u8..=255).collect();
        std::fs::write(&input, &payload).expect("write binary stdin fixture");
        let arguments = [
            "",
            "quote'!\\",
            "$(printf INJECTED)",
            "line\nRCH_SCOPED_LAUNCH_SOURCE_104\nend",
        ];
        let mut expected = Vec::new();
        for argument in arguments {
            expected.extend_from_slice(argument.as_bytes());
            expected.push(0);
        }
        expected.extend_from_slice(&payload);
        let script = format!("{PROTOCOL}\nprintf '%s\\0' \"$@\"; command cat\n");
        for shell in SHELLS {
            let output = invoke(shell, &script)
                .args(arguments)
                .env("rch_launch_source", "printf INJECTED >&2; exit 99")
                .stdin(Stdio::from(File::open(&input).expect("open binary stdin")))
                .output()
                .expect("hydrate source without consuming payload stdin");
            assert_success(&output, &expected);
        }
    }

    #[test]
    fn four_quoted_transports_reach_the_protocol() {
        for shell in SHELLS {
            let mut script =
                format!("{PROTOCOL}\nrch_valid_pgid 42 || exit 90; printf '%s' \"$1\"\n");
            for _ in 0..4 {
                script = format!(
                    "exec {shell} -c {} rch-transport \"$@\"",
                    shell_escape::unix::escape(script.into())
                );
            }
            assert!(script.len() < 110_000, "{} transport bytes", script.len());
            let output = invoke(shell, &script)
                .arg("reached'!$()\\")
                .output()
                .expect("execute four enclosing transport layers");
            assert_success(&output, b"reached'!$()\\");
        }
    }

    #[test]
    fn bootstrap_does_not_execute_a_path_supplied_source_reader() {
        let directory = fixture();
        let fake_reader = directory.path().join("cat");
        std::fs::write(
            &fake_reader,
            "#!/bin/sh\nprintf 'printf INJECTED; exit 0\\n'\nexit 1\n",
        )
        .expect("write hostile source reader fixture");
        std::fs::set_permissions(&fake_reader, std::fs::Permissions::from_mode(0o700))
            .expect("make source reader executable");
        let script = format!("{PROTOCOL}\nprintf AFTER\n");
        for shell in SHELLS {
            let output = invoke(shell, &script)
                .env("PATH", directory.path())
                .output()
                .expect("load literal protocol without external source reader");
            assert_success(&output, b"AFTER");
        }
    }
}

#[cfg(target_os = "linux")]
mod native_result_recovery {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT as PROTOCOL;

    // These tests launch and drain real process groups. They fault one
    // observation or kill the group after the real leader publishes its result.
    // The child receives the unchanged production protocol and no test hooks.
    fn alias(source: &str, name: &str, replacement: &str) -> String {
        let declaration = format!("{name}() ");
        assert_eq!(source.matches(&declaration).count(), 1);
        let (_, definition) = source.split_once(&declaration).unwrap();
        let closing = if definition.starts_with('{') {
            "\n}"
        } else {
            assert!(definition.starts_with('('));
            "\n)"
        };
        let end = definition.find(closing).unwrap() + closing.len();
        format!("{replacement}() {}\n", &definition[..end])
    }

    const OBSERVATION_FAULT: &str = r#"
# Isolate optional host policy; all process identity and cleanup remain real.
rch_policy_select_file() { rch_policy_file=; }
rch_fixture_fault() {
    [ "$RCH_RESULT_TEST_MODE" != control ] || return 1
    [ ! -e "$RCH_RESULT_TEST_ROOT/injected" ] || return 1
    rch_fixture_mode=${RCH_RESULT_TEST_MODE#exited-}
    if [ "$rch_fixture_mode" = before-admission ]; then
        [ "${__sl_admitted:-0}" = 0 ] && [ -n "${__sl_child_start:-}" ] || return 1
        rch_fixture_attempt=0
        while [ ! -f "$__sl_record" ]; do
            rch_fixture_attempt=$((rch_fixture_attempt + 1))
            [ "$rch_fixture_attempt" -lt 500 ] || exit 98
            sleep 0.01 || exit 98
        done
        (umask 077; printf 'RCH_SCOPED_RESULT_V1:%s:%s:%s:0\n' \
            "$__sl_build" "$__sl_child" "$__sl_child_start" > "$__sl_control/result") || exit 98
    else
        [ "${__sl_admitted:-0}" = 1 ] || return 1
        rch_fixture_ready="$__sl_control/result"
        case "$rch_fixture_mode" in
            missing|slow|stuck) rch_fixture_ready="$RCH_RESULT_TEST_ROOT/started";;
        esac
        rch_fixture_attempt=0
        while [ ! -f "$rch_fixture_ready" ]; do
            rch_fixture_attempt=$((rch_fixture_attempt + 1))
            [ "$rch_fixture_attempt" -lt 500 ] || exit 98
            sleep 0.01 || exit 98
        done
    fi
    : > "$RCH_RESULT_TEST_ROOT/injected" || exit 98
    case "$rch_fixture_mode" in
        wrong-build)
            printf 'RCH_SCOPED_RESULT_V1:4243:%s:%s:0\n' \
                "$__sl_child" "$__sl_child_start" > "$__sl_control/result";;
        wrong-birth)
            printf 'RCH_SCOPED_RESULT_V1:%s:%s:%s:0\n' \
                "$__sl_build" "$__sl_child" "$((__sl_child_start + 1))" > "$__sl_control/result";;
        malformed) printf 'extra\n' >> "$__sl_control/result";;
        mode) chmod 644 "$__sl_control/result";;
        hardlink) ln "$__sl_control/result" "$RCH_RESULT_TEST_ROOT/result-alias";;
        record) printf 'damaged record\n' > "$__sl_record";;
        deadline) printf 'deadline\n' > "$__sl_control/deadline";;
        cancelled) kill -TERM "$$";;
    esac
    return 0
}
rch_fixture_payload_running() {
    [ "${__sl_admitted:-0}" = 1 ] && [ -f "$RCH_RESULT_TEST_ROOT/started" ] || return 1
    : > "$RCH_RESULT_TEST_ROOT/injected" || exit 98
}
rch_scope_launch_clock() {
    case "$RCH_RESULT_TEST_MODE" in
        # With a deadline, a clock that stays unreadable still ends the run.
        clock-stuck) if rch_fixture_payload_running; then return 1; fi;;
        process|exited|exited-*|missing) ;;
        *) if rch_fixture_fault; then return 1; fi;;
    esac
    rch_fixture_clock
}
rch_scope_launch_process() {
    if [ "$1" = "${__sl_child:-}" ] && [ "$RCH_RESULT_TEST_MODE" = process ] &&
        rch_fixture_fault; then return 2; fi
    # No result and no evidence: only a run of failed observations ends the
    # wait for a running payload (GH #166); one failure is tolerated.
    if [ "$1" = "${__sl_child:-}" ] && [ "$RCH_RESULT_TEST_MODE" = missing ] &&
        rch_fixture_payload_running; then return 2; fi
    case "$RCH_RESULT_TEST_MODE" in
        exited|exited-*)
            if [ "$1" = "${__sl_child:-}" ] && rch_fixture_fault; then
                # Stop the real group after result publication (or the started
                # marker for the missing-result control). Recheck the fixture's
                # leader identity before signalling; observe actual death.
                rch_fixture_process "$__sl_child" &&
                    [ "$rch_launch_group" = "$__sl_child" ] &&
                    [ "$rch_launch_birth" = "$__sl_child_start" ] || exit 98
                case "$RCH_RESULT_TEST_MODE" in
                    exited-slow|exited-stuck)
                        # A killed compiler that waits for its disk stays in
                        # the group after its leader. No test can hold a killed
                        # process, so spare the payload. The leader goes last:
                        # its watchdog would stop the payload as well.
                        rch_fixture_member=$(cat "$RCH_RESULT_TEST_ROOT/member") || exit 98
                        for rch_fixture_pid in $(ps -e -o pid= -o pgid= |
                            awk -v group="$__sl_child" -v member="$rch_fixture_member" \
                                '$2 == group && $1 != group && $1 != member { print $1 }'); do
                            kill -KILL "$rch_fixture_pid" 2>/dev/null
                        done
                        kill -KILL "$__sl_child" || exit 98;;
                    *) kill -KILL -"$__sl_child" || exit 98;;
                esac
                rch_fixture_attempt=0
                while :; do
                    rch_fixture_process "$__sl_child"
                    rch_fixture_liveness=$?
                    [ "$rch_fixture_liveness" != 1 ] || return 1
                    [ "$rch_fixture_liveness" = 0 ] || exit 98
                    rch_fixture_attempt=$((rch_fixture_attempt + 1))
                    [ "$rch_fixture_attempt" -lt 500 ] || exit 98
                    sleep 0.01 || exit 98
                done
            fi;;
    esac
    rch_fixture_process "$@"
}
rch_remote_cancel_loaded() {
    rch_fixture_cancel "$@"
    rch_fixture_cleanup=$?
    # Simulate unavailable final evidence only after actually draining the
    # owned group, so even the negative control leaves no live fixture work.
    if [ "${RCH_RESULT_TEST_MODE#exited-}:$rch_fixture_cleanup" = cleanup:0 ]; then return 44; fi
    return "$rch_fixture_cleanup"
}
exec 3>&2
rch_scope_launch_supervise "$RCH_RESULT_TEST_ROOT/receipt" "$RCH_RESULT_TEST_LIMIT" \
    RCH_RESULT_TEST_DEADLINE 4242 /bin/sh -c '
        printf "PAYLOAD_START\n"
        printf "%s\n" "$$" > "$RCH_RESULT_TEST_ROOT/member"
        : > "$RCH_RESULT_TEST_ROOT/started"
        case "${RCH_RESULT_TEST_MODE#exited-}" in
            missing|clock-stuck) sleep 30;;
            slow) exec sleep 5 > /dev/null 2>&1;;
            stuck) exec sleep 60 > /dev/null 2>&1;;
        esac
        printf "PAYLOAD_DONE\n"
        exit "$RCH_RESULT_TEST_STATUS"
    '
"#;

    fn run(shell: &str, mode: &str, payload_status: i32) -> (tempfile::TempDir, Output) {
        let directory = tempfile::Builder::new()
            .prefix("scoped-result-recovery-")
            .disable_cleanup(true)
            .tempdir()
            .expect("result recovery fixture directory");
        let launch = include_str!("../src/remote_scoped_launch.sh");
        let process = include_str!("../src/remote_process.sh");
        let script = format!(
            "{PROTOCOL}\n{}{}{}{OBSERVATION_FAULT}",
            alias(launch, "rch_scope_launch_clock", "rch_fixture_clock"),
            alias(launch, "rch_scope_launch_process", "rch_fixture_process"),
            alias(process, "rch_remote_cancel_loaded", "rch_fixture_cancel"),
        );
        // timeout owns a separate observer group even inside PID namespaces.
        // Its guard is outside the production deadlines being exercised.
        let output = Command::new("/usr/bin/timeout")
            .args([
                "--signal=KILL",
                if matches!(mode, "exited-slow" | "exited-stuck") {
                    "45s"
                } else {
                    "15s"
                },
                shell,
                "-c",
                &script,
                "rch-result-observer",
            ])
            .env_remove("RCH_TIMING_SCALE")
            .env("RCH_WKR_BIN", rch_common::testing::worker_binary())
            .env("RCH_RESULT_TEST_ROOT", directory.path())
            .env("RCH_RESULT_TEST_MODE", mode)
            .env("RCH_RESULT_TEST_STATUS", payload_status.to_string())
            .env(
                "RCH_RESULT_TEST_LIMIT",
                if mode == "clock-stuck" { "60" } else { "0" },
            )
            .output()
            .expect("run the real supervisor with a single observation fault");
        assert_eq!(
            directory.path().join("injected").exists(),
            mode != "control",
            "fault did not reach its intended boundary: {shell}, {mode}: {output:?}",
        );
        (directory, output)
    }

    #[test]
    fn finished_payload_keeps_its_status_after_a_failed_observation() {
        for shell in ["/bin/sh", "/bin/bash"] {
            for mode in ["control", "clock", "process"] {
                for status in [0, 37] {
                    let (directory, output) = run(shell, mode, status);
                    assert_eq!(output.status.code(), Some(status), "{mode}: {output:?}");
                    assert_eq!(output.stdout, b"PAYLOAD_START\nPAYLOAD_DONE\n");
                    assert!(output.stderr.is_empty(), "{mode}: {output:?}");
                    let result = std::fs::read_to_string(
                        directory.path().join("receipt.supervisor.v1/result"),
                    )
                    .unwrap();
                    assert!(result.starts_with("RCH_SCOPED_RESULT_V1:4242:"));
                    assert!(result.ends_with(&format!(":{status}\n")));
                }
            }
        }
    }

    #[test]
    fn finished_payload_keeps_its_status_after_its_leader_exits() {
        for shell in ["/bin/sh", "/bin/bash"] {
            for status in [0, 37, 101] {
                let (directory, output) = run(shell, "exited", status);
                assert_eq!(output.status.code(), Some(status), "{output:?}");
                assert_eq!(output.stdout, b"PAYLOAD_START\nPAYLOAD_DONE\n");
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(!error.contains("RCH_SCOPED_COMPLETION_UNCONFIRMED"));
                assert!(!error.contains("RCH_RESULT_TEST_DEADLINE"));
                let result =
                    std::fs::read_to_string(directory.path().join("receipt.supervisor.v1/result"))
                        .unwrap();
                assert!(result.starts_with("RCH_SCOPED_RESULT_V1:4242:"));
                assert!(result.ends_with(&format!(":{status}\n")));
            }
        }
    }

    #[test]
    fn exited_leader_cannot_authorize_an_invalid_payload_result() {
        for shell in ["/bin/sh", "/bin/bash"] {
            for mode in [
                "exited-missing",
                "exited-wrong-build",
                "exited-wrong-birth",
                "exited-malformed",
                "exited-mode",
                "exited-hardlink",
            ] {
                let (directory, output) = run(shell, mode, 0);
                assert_eq!(output.status.code(), Some(137), "{mode}: {output:?}");
                assert_eq!(
                    output.stdout,
                    if mode == "exited-missing" {
                        b"PAYLOAD_START\n".as_slice()
                    } else {
                        b"PAYLOAD_START\nPAYLOAD_DONE\n".as_slice()
                    },
                    "{mode}: {output:?}",
                );
                assert!(
                    !String::from_utf8_lossy(&output.stderr)
                        .contains("RCH_SCOPED_COMPLETION_UNCONFIRMED"),
                    "{mode}: {output:?}",
                );
                if mode == "exited-missing" {
                    assert!(
                        !directory
                            .path()
                            .join("receipt.supervisor.v1/result")
                            .exists()
                    );
                }
            }
        }
    }

    /// When rch stops a build (disk budget, time limit), the leader dies with
    /// its group, and a compiler that waits for the disk can need seconds
    /// longer. The build then ended as "completion unconfirmed" instead of
    /// with its reason, and its worker was suspended.
    #[test]
    fn a_stopped_build_waits_for_a_member_that_exits_late() {
        for shell in ["/bin/sh", "/bin/bash"] {
            let (_, output) = run(shell, "exited-slow", 0);
            assert_eq!(output.status.code(), Some(137), "{output:?}");
            assert_eq!(output.stdout, b"PAYLOAD_START\n");
            assert!(
                !String::from_utf8_lossy(&output.stderr)
                    .contains("RCH_SCOPED_COMPLETION_UNCONFIRMED"),
                "{output:?}"
            );
        }
    }

    /// The wait has an end, and it never signals a group without its leader.
    #[test]
    fn a_member_that_never_exits_leaves_the_completion_unconfirmed() {
        let started = std::time::Instant::now();
        let (directory, output) = run("/bin/sh", "exited-stuck", 0);
        assert!(started.elapsed().as_secs() < 45, "{output:?}");
        let member = std::fs::read_to_string(directory.path().join("member")).unwrap();
        let member = member.trim();
        let command = std::fs::read(format!("/proc/{member}/cmdline")).unwrap_or_default();
        assert_eq!(command, b"sleep\x0060\0", "the member was signalled");
        assert!(Command::new("kill").arg(member).status().unwrap().success());
        assert_eq!(output.status.code(), Some(255), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("RCH_SCOPED_COMPLETION_UNCONFIRMED"));
        assert!(
            error.contains("reason=exited,admitted=1,cleanup=43"),
            "{output:?}"
        );
    }

    #[test]
    fn exited_leader_result_still_requires_cleanup_and_an_intact_record() {
        for shell in ["/bin/sh", "/bin/bash"] {
            for mode in ["exited-record", "exited-cleanup"] {
                let (directory, output) = run(shell, mode, 0);
                assert_eq!(output.status.code(), Some(255), "{mode}: {output:?}");
                assert_eq!(output.stdout, b"PAYLOAD_START\nPAYLOAD_DONE\n");
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(error.contains("RCH_SCOPED_COMPLETION_UNCONFIRMED"));
                assert!(error.contains("reason=exited,admitted=1"));
                assert!(
                    directory
                        .path()
                        .join("receipt.supervisor.v1/result")
                        .is_file()
                );
            }
        }
    }

    #[test]
    fn result_recovery_keeps_admission_identity_and_cleanup_requirements() {
        for shell in ["/bin/sh", "/bin/bash"] {
            for mode in [
                "before-admission",
                "missing",
                "wrong-build",
                "wrong-birth",
                "malformed",
                "mode",
                "hardlink",
                "record",
                "cleanup",
                "clock-stuck",
            ] {
                let (directory, output) = run(shell, mode, 0);
                assert_eq!(output.status.code(), Some(255), "{mode}: {output:?}");
                assert!(
                    String::from_utf8_lossy(&output.stderr)
                        .contains("RCH_SCOPED_COMPLETION_UNCONFIRMED"),
                    "{mode}: {output:?}",
                );
                assert!(directory.path().join("receipt.supervisor.v1").is_dir());
                if mode == "before-admission" {
                    assert!(output.stdout.is_empty(), "{output:?}");
                    assert!(!directory.path().join("receipt.supervisor.v1/go").exists());
                } else if mode == "missing" || mode == "clock-stuck" {
                    assert_eq!(output.stdout, b"PAYLOAD_START\n");
                    assert!(
                        !directory
                            .path()
                            .join("receipt.supervisor.v1/result")
                            .exists()
                    );
                }
            }
        }
    }

    #[test]
    fn deadline_and_cancellation_still_override_a_finished_payload() {
        for shell in ["/bin/sh", "/bin/bash"] {
            for (mode, expected) in [
                ("deadline", 137),
                ("cancelled", 143),
                ("exited-deadline", 137),
                ("exited-cancelled", 143),
            ] {
                let (_, output) = run(shell, mode, 0);
                assert_eq!(output.status.code(), Some(expected), "{mode}: {output:?}");
                assert_eq!(output.stdout, b"PAYLOAD_START\nPAYLOAD_DONE\n");
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(!error.contains("RCH_SCOPED_COMPLETION_UNCONFIRMED"));
                assert_eq!(
                    error.contains("RCH_RESULT_TEST_DEADLINE"),
                    matches!(mode, "deadline" | "exited-deadline")
                );
            }
        }
    }

    // A faulted observation answers as a late or failed helper call does:
    // "no evidence" (2) for a process, failure for the clock. The injected
    // file counts faults; RCH_WATCHDOG_TEST_FAULTS bounds them or is `always`.
    const WATCHDOG_FAULT: &str = r#"
rch_fixture_watchdog_fault() {
    [ "$RCH_WATCHDOG_TEST_MODE" = "$1" ] && [ -f "$RCH_WATCHDOG_TEST_ROOT/armed" ] || return 1
    rch_fixture_faults=0
    if [ -f "$RCH_WATCHDOG_TEST_ROOT/injected" ]; then
        read -r rch_fixture_faults < "$RCH_WATCHDOG_TEST_ROOT/injected" || exit 98
    fi
    [ "$RCH_WATCHDOG_TEST_FAULTS" = always ] ||
        [ "$rch_fixture_faults" -lt "$RCH_WATCHDOG_TEST_FAULTS" ] || return 1
    printf '%s\n' "$((rch_fixture_faults + 1))" > "$RCH_WATCHDOG_TEST_ROOT/injected" || exit 98
}
rch_scope_launch_process() {
    if [ "$1" = "${__sl_parent:-}" ] && rch_fixture_watchdog_fault parent; then return 2; fi
    rch_fixture_process "$@"
}
rch_remote_leader_state() {
    if rch_fixture_watchdog_fault leader; then return 2; fi
    rch_fixture_leader_state
}
rch_scope_launch_clock() {
    if rch_fixture_watchdog_fault clock; then return 1; fi
    rch_fixture_clock
}
"#;

    fn run_watchdog(shell: &str, mode: &str, limit: &str, faults: &str) -> (PathBuf, Output) {
        let directory = tempfile::Builder::new()
            .prefix("scoped-watchdog-diagnostic-")
            .disable_cleanup(true)
            .tempdir()
            .expect("watchdog diagnostic fixture directory");
        let launch = include_str!("../src/remote_scoped_launch.sh");
        let process = include_str!("../src/remote_process.sh");
        let child_hooks = format!(
            "\n{}{}{}{WATCHDOG_FAULT}",
            alias(launch, "rch_scope_launch_process", "rch_fixture_process"),
            alias(
                process,
                "rch_remote_leader_state",
                "rch_fixture_leader_state"
            ),
            alias(launch, "rch_scope_launch_clock", "rch_fixture_clock"),
        );
        // Fault only the in-group watchdog, after the actual payload starts.
        // The outside supervisor retains all of its production observations.
        let script = format!(
            r#"{PROTOCOL}
rch_policy_select_file() {{ rch_policy_file=; }}
rch_launch_source="$rch_launch_source"{}
exec 3>&2
rch_scope_launch_supervise "$RCH_WATCHDOG_TEST_ROOT/receipt" "$RCH_WATCHDOG_TEST_LIMIT" \
    RCH_WATCHDOG_TEST_DEADLINE 4343 /bin/sh -c '
        printf "PAYLOAD_START\n"
        : > "$RCH_WATCHDOG_TEST_ROOT/armed"
        case "$RCH_WATCHDOG_TEST_MODE" in
            signal) kill -KILL "$$";;
            control) sleep 0.5;;
            *) sleep 3;;
        esac
        printf "PAYLOAD_DONE\n"
    '
"#,
            shell_escape::unix::escape(child_hooks.into()),
        );
        let output = Command::new("/usr/bin/timeout")
            .args([
                "--signal=KILL",
                "15s",
                shell,
                "-c",
                &script,
                "rch-watchdog-observer",
            ])
            .env_remove("RCH_TIMING_SCALE")
            .env("RCH_WKR_BIN", rch_common::testing::worker_binary())
            .env("RCH_WATCHDOG_TEST_ROOT", directory.path())
            .env("RCH_WATCHDOG_TEST_MODE", mode)
            .env("RCH_WATCHDOG_TEST_LIMIT", limit)
            .env("RCH_WATCHDOG_TEST_FAULTS", faults)
            .output()
            .expect("run the real watchdog with faulted checks");
        (directory.keep(), output)
    }

    fn injected_faults(directory: &Path) -> Option<String> {
        std::fs::read_to_string(directory.join("injected")).ok()
    }

    /// A check that stays without evidence still stops the build, and names
    /// itself. The clock is read only for a deadline, so that case sets one.
    #[test]
    fn watchdog_reports_the_failed_check_without_changing_exit_status() {
        for shell in ["/bin/sh", "/bin/bash"] {
            for (mode, limit) in [("parent", "0"), ("leader", "0"), ("clock", "60")] {
                let (directory, output) = run_watchdog(shell, mode, limit, "always");
                assert!(injected_faults(&directory).is_some(), "{mode}: {output:?}");
                assert_eq!(output.status.code(), Some(137), "{mode}: {output:?}");
                assert_eq!(output.stdout, b"PAYLOAD_START\n", "{output:?}");
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(
                    error.contains(&format!(
                        "RCH_SCOPED_COMPLETION_DETAIL:reason=watchdog-{mode}"
                    )),
                    "{mode}: {output:?}",
                );
                assert!(!error.contains("RCH_WATCHDOG_TEST_DEADLINE"));
                assert!(!error.contains("RCH_SCOPED_COMPLETION_UNCONFIRMED"));
            }
        }
    }

    #[test]
    fn ordinary_payload_exit_and_deadline_are_not_reported_as_watchdog_faults() {
        for shell in ["/bin/sh", "/bin/bash"] {
            for mode in ["control", "signal", "deadline"] {
                let limit = if mode == "deadline" { "1" } else { "0" };
                let (directory, output) = run_watchdog(shell, mode, limit, "always");
                assert!(injected_faults(&directory).is_none(), "{mode}: {output:?}");
                assert_eq!(
                    output.status.code(),
                    Some(if mode == "control" { 0 } else { 137 }),
                    "{mode}: {output:?}",
                );
                assert_eq!(
                    output.stdout,
                    if mode == "control" {
                        b"PAYLOAD_START\nPAYLOAD_DONE\n".as_slice()
                    } else {
                        b"PAYLOAD_START\n".as_slice()
                    },
                );
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(!error.contains("reason=watchdog-"), "{mode}: {output:?}");
                assert_eq!(
                    error.contains("RCH_WATCHDOG_TEST_DEADLINE"),
                    mode == "deadline",
                    "{mode}: {output:?}",
                );
            }
        }
    }

    // Records every pause of the two polling loops, then really sleeps it.
    // Each pass counts as 100, so a short payload crosses both steps. One
    // parent check fails once the watchdog polls at its slowest rate.
    const POLL_RECORDER: &str = r#"
rch_scope_launch_pause() {
    rch_fixture_polled=$1
    rch_fixture_pause "$1" "$(($2 * 100))"
}
sleep() {
    [ -z "${rch_fixture_polled:-}" ] ||
        printf '%s\n' "$1" >> "$RCH_POLL_TEST_ROOT/polls-$rch_fixture_polled" || exit 98
    command sleep "$1"
}
rch_scope_launch_process() {
    if [ "$1" = "${__sl_parent:-}" ] && [ "${rch_fixture_polled:-}" = 0.2 ] &&
        [ "$__sl_pause" = 1 ] && [ ! -e "$RCH_POLL_TEST_ROOT/injected" ]; then
        : > "$RCH_POLL_TEST_ROOT/injected"
        return 2
    fi
    rch_fixture_process "$@"
}
"#;

    /// bd-o9wqe: both loops kept their first rate for a whole build, which
    /// cost its worker about a fifth of a CPU for hours.
    #[test]
    fn polling_slows_as_a_build_ages_and_a_failed_check_restores_the_first_rate() {
        let launch = include_str!("../src/remote_scoped_launch.sh");
        let hooks = format!(
            "\n{}{}{POLL_RECORDER}",
            alias(launch, "rch_scope_launch_pause", "rch_fixture_pause"),
            alias(launch, "rch_scope_launch_process", "rch_fixture_process"),
        );
        let script = format!(
            r#"{PROTOCOL}
rch_policy_select_file() {{ rch_policy_file=; }}
for rch_fixture_pass in 1 499 500 1099 1100 90000; do
    rch_scope_launch_pause 0.1 "$rch_fixture_pass"
    printf '%s\n' "$__sl_pause" >> "$RCH_POLL_TEST_ROOT/steps"
done
rch_launch_source="$rch_launch_source"{}{hooks}
exec 3>&2
rch_scope_launch_supervise "$RCH_POLL_TEST_ROOT/receipt" 0 RCH_POLL_TEST_DEADLINE 4344 \
    /bin/sh -c '
        tries=0
        until [ "$(wc -l < "$RCH_POLL_TEST_ROOT/polls-0.2")" -ge 13 ]; do
            tries=$((tries + 1)); [ "$tries" -lt 150 ] || exit 97
            sleep 0.1
        done 2>/dev/null
        printf "PAYLOAD_DONE\n"
    '
"#,
            shell_escape::unix::escape(hooks.as_str().into()),
        );
        std::thread::scope(|scope| {
            for shell in ["/bin/sh", "/bin/bash"] {
                let script = &script;
                scope.spawn(move || {
                    let directory = tempfile::tempdir().expect("poll fixture directory");
                    let output = Command::new("/usr/bin/timeout")
                        .args(["--signal=KILL", "40s", shell, "-c", script, "rch-polls"])
                        .env_remove("RCH_TIMING_SCALE")
                        .env("RCH_WKR_BIN", rch_common::testing::worker_binary())
                        .env("RCH_POLL_TEST_ROOT", directory.path())
                        .output()
                        .expect("run the real loops with recorded pauses");
                    assert_eq!(output.status.code(), Some(0), "{shell}: {output:?}");
                    assert_eq!(output.stdout, b"PAYLOAD_DONE\n", "{shell}: {output:?}");
                    let recorded = |name: &str| {
                        std::fs::read_to_string(directory.path().join(name))
                            .unwrap_or_else(|error| panic!("{shell}, {name}: {error}"))
                            .lines()
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                    };
                    assert_eq!(recorded("steps"), ["0.1", "0.1", "0.5", "0.5", "1", "1"]);
                    let aged = |first: &str| {
                        let mut pauses = vec![first.to_owned(); 4];
                        pauses.extend(vec!["0.5".to_owned(); 6]);
                        pauses.push("1".to_owned());
                        pauses
                    };
                    let supervisor = recorded("polls-0.1");
                    assert!(
                        supervisor.starts_with(&aged("0.1")),
                        "{shell}: {supervisor:?}"
                    );
                    let mut expected = aged("0.2");
                    expected.extend(["0.2".to_owned(), "1".to_owned()]);
                    let watchdog = recorded("polls-0.2");
                    assert!(watchdog.starts_with(&expected), "{shell}: {watchdog:?}");
                });
            }
        });
    }

    /// GH #166: one or two observations that fail or answer late are no
    /// evidence that the build should stop; a healthy payload finishes. With
    /// no deadline the clock is never read, so its failure cannot stop it.
    #[test]
    fn watchdog_rides_out_a_short_observation_gap_gh166() {
        for shell in ["/bin/sh", "/bin/bash"] {
            for (mode, limit, faults, injected) in [
                ("parent", "0", "2", Some("2\n")),
                ("leader", "0", "2", Some("2\n")),
                ("clock", "60", "2", Some("2\n")),
                ("clock", "0", "always", None),
            ] {
                let (directory, output) = run_watchdog(shell, mode, limit, faults);
                assert_eq!(
                    injected_faults(&directory).as_deref(),
                    injected,
                    "{mode}: {output:?}"
                );
                assert_eq!(output.status.code(), Some(0), "{mode}: {output:?}");
                assert_eq!(output.stdout, b"PAYLOAD_START\nPAYLOAD_DONE\n");
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(!error.contains("reason=watchdog-"), "{mode}: {output:?}");
                assert!(!error.contains("RCH_SCOPED_COMPLETION_UNCONFIRMED"));
            }
        }
    }
}
