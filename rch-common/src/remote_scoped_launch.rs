//! Linux and Darwin share the `rch-build` owned-group supervisor.
//! Configured scopes add cgroup containment without changing the receipt ABI.
//! Other protocol users (cancellation, recovery, GC) only load functions.
//!
//! A scoped child needs the same identity/policy implementation as its parent.
//! A quoted assignment passes these exact sources as data, without installing
//! a launcher or requiring temporary-file space on a full worker. Load that
//! single literal copy for the supervisor and pass the same bytes to the child.
//! Duplicating it inline exhausts Linux's per-argument limit after the surrounding
//! execution/ownership/SSH layers quote the launch program.

// Keep these inputs literal: the native shell suites reconstruct their exact
// expansion and compare it with the compiled constant when Cargo supplies it.
const LAUNCH_SOURCE: &str = concat!(
    include_str!("wkr_locate.sh"),
    "\n",
    include_str!("remote_process.sh"),
    "\n",
    include_str!("remote_scoped_launch.sh"),
);
const BOOTSTRAP_PREFIX: &str = "rch_literal_bang=\"!\"\nrch_launch_source=\"";
const BANG_EXPANSION: &str = "${rch_literal_bang}";
const BOOTSTRAP_SUFFIX: &str = concat!(
    "\"\n",
    "unset rch_literal_bang\n",
    "command eval \"$rch_launch_source\" || exit 125\n",
    "\nif [ \"$0\" = rch-build ]; then\n",
    "    rch_launch_platform=$(uname -s) || { printf '\\n%s_IDENTITY_UNAVAILABLE\\n' \"$3\" >&2; exit 125; }\n",
    "    case \"$rch_launch_platform\" in Linux|Darwin) ;; *) rch_scope_launch_message \"$3\" setup >&2; exit 125;; esac\n",
    "    rch_scope_launch_supervise \"$@\"\n",
    "    exit $?\n",
    "fi\n",
);

const fn protocol_length() -> usize {
    let source = LAUNCH_SOURCE.as_bytes();
    let mut length = BOOTSTRAP_PREFIX.len() + source.len() + BOOTSTRAP_SUFFIX.len();
    let mut index = 0;
    while index < source.len() {
        if source[index] == b'!' {
            length += BANG_EXPANSION.len() - 1;
        } else if matches!(source[index], b'\\' | b'"' | b'$' | b'`') {
            length += 1;
        }
        index += 1;
    }
    length
}

const PROTOCOL_LENGTH: usize = protocol_length();

const fn compile_protocol() -> [u8; PROTOCOL_LENGTH] {
    let source = LAUNCH_SOURCE.as_bytes();
    let mut output = [0; PROTOCOL_LENGTH];
    let mut written = 0;
    let mut index = 0;
    while index < BOOTSTRAP_PREFIX.len() {
        output[written] = BOOTSTRAP_PREFIX.as_bytes()[index];
        written += 1;
        index += 1;
    }
    index = 0;
    while index < source.len() {
        let byte = source[index];
        if byte == b'!' {
            let mut bang_index = 0;
            while bang_index < BANG_EXPANSION.len() {
                output[written] = BANG_EXPANSION.as_bytes()[bang_index];
                written += 1;
                bang_index += 1;
            }
        } else {
            if matches!(byte, b'\\' | b'"' | b'$' | b'`') {
                output[written] = b'\\';
                written += 1;
            }
            output[written] = byte;
            written += 1;
        }
        index += 1;
    }
    index = 0;
    while index < BOOTSTRAP_SUFFIX.len() {
        output[written] = BOOTSTRAP_SUFFIX.as_bytes()[index];
        written += 1;
        index += 1;
    }
    output
}

static PROTOCOL_BYTES: [u8; PROTOCOL_LENGTH] = compile_protocol();

/// Bootstrap from literal bytes without a disk-backed heredoc. Bash can spill
/// even a quoted heredoc to /tmp, regardless of an unavailable TMPDIR, so the
/// old bootstrap prevented cancellation before its diskless census could run.
/// Double quoting keeps nested transport below the existing argument budget;
/// escaping every expansion character prevents any source from running early.
/// A fixed internal variable supplies `!` bytes, whose shell-escape transport
/// encoding would otherwise amplify beyond that budget after four layers.
/// Only the compile-time literal is evaluated. Policy, environment, arguments
/// and stdin never supply program text to the bootstrap.
pub const REMOTE_PROCESS_IDENTITY_SCRIPT: &str = match std::str::from_utf8(&PROTOCOL_BYTES) {
    Ok(protocol) => protocol,
    Err(_) => panic!("quoted worker protocol must remain UTF-8"),
};

#[cfg(test)]
mod tests {
    use super::{LAUNCH_SOURCE, REMOTE_PROCESS_IDENTITY_SCRIPT};

    /// Workers run this under their own `sh`: dash on Linux, bash 3.2 on
    /// macOS. A parse error here breaks every remote launch, cancellation,
    /// recovery and cleanup script on that worker.
    #[test]
    fn protocol_parses_under_the_system_sh() {
        let output = std::process::Command::new("/bin/sh")
            .args(["-n", "-c", REMOTE_PROCESS_IDENTITY_SCRIPT])
            .output()
            .expect("run /bin/sh -n");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn quoted_protocol_fits_linux_single_argument_limit() {
        // TransferPipeline shell-quotes this script and adds its legacy tail.
        // Keep space for that tail, the payload, and enclosing launch wrappers.
        let quoted = shell_escape::escape(REMOTE_PROCESS_IDENTITY_SCRIPT.into());
        assert!(quoted.len() < 110_000);
    }

    #[test]
    fn bootstrap_preserves_the_complete_literal_source() {
        let output = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                &format!("{REMOTE_PROCESS_IDENTITY_SCRIPT}\nprintf '%s' \"$rch_launch_source\""),
            ])
            .output()
            .expect("read the quoted protocol source");
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(output.stdout, LAUNCH_SOURCE.as_bytes());
    }

    #[test]
    fn nested_transport_quoting_keeps_room_for_the_payload() {
        // The tracked command is nested under durable execution, source
        // activity and the login shell. A one-quote check misses amplification
        // of quotes and backslashes before exec reaches the worker protocol.
        let mut script = REMOTE_PROCESS_IDENTITY_SCRIPT.to_owned();
        for _ in 0..4 {
            script = format!(
                "exec /bin/sh -c {} rch-transport",
                shell_escape::unix::escape(script.into())
            );
        }
        assert!(
            script.len() < 110_000,
            "nested script is {} bytes",
            script.len()
        );
    }

    #[test]
    fn protocol_contains_no_heredocs_that_can_spill_to_tmp() {
        // bd-fwc2h: bash/dash can back heredocs with a temporary file in /tmp,
        // breaking remote cancellation on a worker filled to 0 bytes free.
        assert!(
            !LAUNCH_SOURCE.contains("<<"),
            "worker protocol must not contain heredocs that can spill to /tmp under ENOSPC"
        );
        assert!(
            !REMOTE_PROCESS_IDENTITY_SCRIPT.contains("<<"),
            "compiled worker protocol must not contain heredocs"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scope_record_and_snapshot_parse_without_heredocs_or_writable_tmpdir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid_out = std::process::Command::new("id")
            .arg("-u")
            .output()
            .expect("id -u");
        assert!(uid_out.status.success());
        let uid = String::from_utf8_lossy(&uid_out.stdout).trim().to_owned();
        let boot = "01234567-89ab-cdef-0123-456789abcdef";
        let inv = "fedcba9876543210fedcba9876543210";
        let unit = format!("rch-{boot}-4242-99.scope");
        let cgroup = format!("/user.slice/user-{uid}.slice/{unit}");
        let record_path = dir.path().join("scope.pgid");
        let record_line = format!(
            "RCH_REMOTE_PROCESS_V2:77:{boot}:4242:99:{uid}:user:{inv}:4026531835:0.25:0.9001:{cgroup}\n"
        );
        std::fs::write(&record_path, &record_line).expect("write record");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&record_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 600");

        // Run with an unwritable/nonexistent TMPDIR so any /tmp spill would fail.
        let unwritable_tmp = dir.path().join("no-such-tmp/enospc");
        let script = format!(
            r#"{REMOTE_PROCESS_IDENTITY_SCRIPT}
rch_read_record "$1" 77 || exit 11
[ "$rch_identified" = 1 ] && [ "$rch_scope_bound" = 1 ] || exit 12
[ "$rch_scope_unit" = "$2" ] && [ "$rch_scope_cgroup" = "$3" ] || exit 13
rch_read_record "$1" 78; [ "$?" -eq 43 ] || exit 14

rch_control_capture() {{
    printf '%s\n' \
        'LoadState=loaded' \
        'ActiveState=inactive' \
        'InvocationID={inv}' \
        'ControlGroup=/user.slice/user-{uid}.slice/rch\x2dtest.scope'
}}
rch_scope_manager=user
rch_scope_unit="$2"
rch_scope_snapshot || exit 21
[ "$rch_scope_load" = loaded ] && [ "$rch_scope_active" = inactive ] || exit 22
[ "$rch_scope_observed_invocation" = "{inv}" ] || exit 23
[ "$rch_scope_observed_cgroup" = '/user.slice/user-{uid}.slice/rch\x2dtest.scope' ] || exit 24

# Duplicate key must fail closed (exit 2).
rch_control_capture() {{
    printf '%s\n' \
        'LoadState=loaded' \
        'LoadState=loaded' \
        'ActiveState=inactive' \
        'InvocationID={inv}' \
        'ControlGroup=/x'
}}
rch_scope_snapshot; [ "$?" -eq 2 ] || exit 25

# GC'd scope with empty InvocationID= and ControlGroup= must parse cleanly.
rch_control_capture() {{
    printf '%s\n' \
        'LoadState=not-found' \
        'ActiveState=inactive' \
        'InvocationID=' \
        'ControlGroup='
}}
rch_scope_snapshot || exit 27
[ "$rch_scope_load" = not-found ] && [ "$rch_scope_active" = inactive ] || exit 28
[ -z "$rch_scope_observed_invocation" ] && [ -z "$rch_scope_observed_cgroup" ] || exit 29

# Empty output must fail closed (exit 2).
rch_control_capture() {{ :; }}
rch_scope_snapshot; [ "$?" -eq 2 ] || exit 26
"#
        );
        let output = std::process::Command::new("/bin/sh")
            .env("TMPDIR", &unwritable_tmp)
            .args([
                "-c",
                &script,
                "bd-fwc2h",
                record_path.to_str().expect("utf8 path"),
                &unit,
                &cgroup,
            ])
            .output()
            .expect("run /bin/sh diskless scope test");
        assert!(
            output.status.success(),
            "diskless scope parser failed (status={:?}): stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
