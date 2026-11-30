//! Opt-in Landlock filesystem confinement for canonical commands.
//!
//! The existing bubblewrap builder remains the mount, network and read-only
//! input authority. This additional profile runs the absolute util-linux
//! setpriv helper INSIDE that namespace, after every mount is established and
//! before the original command starts. Failure to install any requested rule
//! stops the helper; there is no unrestricted retry.
//! The helper environment must be empty. The worker's existing jobserver
//! launcher restores the exact workload environment only after confinement;
//! loader-control variables must never reach setpriv before it restricts itself.
//!
//! The profile names the exact filesystem rights introduced through ABI 3.
//! util-linux v2.41.1 passes that explicit mask unchanged to the kernel;
//! unsupported rights fail rather than being dropped. Newer util-linux also
//! rejects unsupported explicit rights. We deliberately never use its generic
//! "fs" selector, whose scope depends on the helper/kernel version.
//!
//! Capability is measured with successful and denied reads, truncations and
//! cross-directory renames. GNU mv --no-copy prevents a denied rename from
//! silently turning into copy-and-delete. Missing helpers, insufficient
//! kernels, unexpected statuses and failed controls all mean unsupported.
//!
//! This is NOT an input observer. ABI 3 does not mediate every metadata,
//! stat/readlink operation or the contents of already inherited descriptors.
//! Host /usr remains visible read-only and still needs its existing runtime
//! epoch binding; this profile does not manufacture a closed runtime or change
//! NamespaceBoundary's strict-hermetic claim. Read-only mounts remain necessary
//! when a writable parent contains a more restrictive input bind.

use crate::canonical_namespace::{
    CanonicalNamespaceSpec, HostIsolationSupport, IsolationError, NamespaceLaunch,
};

/// Explicit filesystem profile. This is a required policy, not a claim that a
/// workload completed successfully or that all of its inputs were observed.
pub const PROFILE: &str = "landlock-fs-abi3-v1";

/// Fixed helper identity: neither PATH nor a command environment selects it.
pub const SETPRIV_PATH: &str = "/usr/bin/setpriv";

/// Result of actual helper/kernel enforcement probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockSupport {
    reason: Option<String>,
}

impl LandlockSupport {
    /// Whether every positive and negative enforcement control succeeded.
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        self.reason.is_none()
    }

    /// Why the profile is unavailable. Presence in an LSM list is not enough.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            reason: Some(reason.into()),
        }
    }

    fn require(&self) -> Result<(), IsolationError> {
        match &self.reason {
            None => Ok(()),
            Some(reason) => Err(IsolationError::UnsupportedHost {
                missing: vec![format!("{PROFILE}: {reason}")],
            }),
        }
    }
}

/// Measure this profile without restricting the calling process.
///
/// The fixed helper and fixed probe programs run with only the C locale,
/// null stdio and one overall deadline. All mutated files belong to a fresh
/// private temporary directory. A timed-out child is killed and reaped.
#[must_use]
pub fn probe() -> LandlockSupport {
    #[cfg(target_os = "linux")]
    {
        linux::probe_with_helper(std::path::Path::new(SETPRIV_PATH))
    }
    #[cfg(not(target_os = "linux"))]
    {
        LandlockSupport::unavailable("Linux is required")
    }
}

/// Build a canonical command that requires measured ABI-3 filesystem
/// confinement. The ordinary builder remains unchanged and default-disabled.
///
/// The helper spec's environment MUST be empty. Callers that need a workload
/// environment must restore it after confinement, as the worker's existing
/// jobserver launcher does. This avoids loading project code through loader
/// environment variables before setpriv installs its restrictions.
///
/// The returned argv preserves the exact program, arguments, mounts and
/// original NamespaceBoundary. The additional required profile is identified
/// by PROFILE; it does not upgrade that boundary's input evidence.
///
/// # Errors
/// Unsupported helper/kernel, invalid policy paths, or ordinary namespace
/// admission errors. No error returns an unrestricted launch.
pub fn build_canonical_argv_required(
    spec: &CanonicalNamespaceSpec,
    support: &HostIsolationSupport,
    program: &str,
    args: &[String],
) -> Result<NamespaceLaunch, IsolationError> {
    require_empty_helper_environment(spec)?;
    let launch = crate::canonical_namespace::build_canonical_argv(spec, support, program, args)?;
    #[cfg(target_os = "linux")]
    {
        let args: Vec<std::ffi::OsString> = args.iter().map(std::ffi::OsString::from).collect();
        linux::confine(launch, spec, std::ffi::OsStr::new(program), &args, &probe())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = launch;
        probe().require()?;
        unreachable!("non-Linux cannot support this profile")
    }
}

/// Byte-preserving sibling of build_canonical_argv_required.
///
/// # Errors
/// The same admission failures as the UTF-8 builder. Paths and arguments are
/// never converted through a lossy string or evaluated by a shell.
#[cfg(unix)]
pub fn build_canonical_argv_required_raw(
    spec: &CanonicalNamespaceSpec,
    support: &HostIsolationSupport,
    program: &rabs_protocol::raw_bytes::RawBytes,
    args: &[rabs_protocol::raw_bytes::RawBytes],
) -> Result<NamespaceLaunch, IsolationError> {
    require_empty_helper_environment(spec)?;
    let launch =
        crate::canonical_namespace::build_canonical_argv_raw(spec, support, program, args)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::ffi::OsStringExt;
        let args: Vec<std::ffi::OsString> = args
            .iter()
            .map(|arg| std::ffi::OsString::from_vec(arg.as_bytes().to_vec()))
            .collect();
        linux::confine(
            launch,
            spec,
            std::ffi::OsStr::from_bytes(program.as_bytes()),
            &args,
            &probe(),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = launch;
        probe().require()?;
        unreachable!("non-Linux cannot support this profile")
    }
}

fn require_empty_helper_environment(spec: &CanonicalNamespaceSpec) -> Result<(), IsolationError> {
    if spec.env.is_empty() {
        Ok(())
    } else {
        Err(IsolationError::InvalidSpec {
            reason: format!(
                "{PROFILE}: helper environment must be empty; restore workload environment after confinement"
            ),
        })
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::layout;
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::time::{Duration, Instant};

    // Stable ABI-3 handled rights, including REFER and TRUNCATE. The writable
    // grants below deliberately exclude creation of character/block devices.
    const HANDLED: &str = "execute,write-file,read-file,read-dir,remove-dir,remove-file,make-char,make-dir,make-reg,make-sock,make-fifo,make-block,make-sym,refer,truncate";
    const READ_DIR: &str = "execute,read-file,read-dir";
    const READ_FILE: &str = "execute,read-file";
    const WRITE_DIR: &str = "execute,write-file,read-file,read-dir,remove-dir,remove-file,make-dir,make-reg,make-sock,make-fifo,make-sym,refer,truncate";
    const WRITE_FILE: &str = "execute,write-file,read-file,truncate";
    const WRITE_WITHOUT_TRUNCATE: &str = "execute,write-file,read-file";
    const WRITE_WITHOUT_REFER: &str = "execute,write-file,read-file,read-dir,remove-dir,remove-file,make-dir,make-reg,make-sock,make-fifo,make-sym,truncate";
    const DEVICE_IO: &str = "read-file,read-dir,write-file,truncate";
    const MAX_RULES: usize = 4096;
    const MAX_POLICY_BYTES: usize = 1024 * 1024;
    const PROBE_BUDGET: Duration = Duration::from_secs(3);
    const SENTINEL: &[u8] = b"rabs-landlock-probe\n";

    #[derive(Clone)]
    struct Rule {
        path: PathBuf,
        access: &'static str,
    }

    impl Rule {
        fn new(path: impl Into<PathBuf>, access: &'static str) -> Self {
            Self {
                path: path.into(),
                access,
            }
        }

        fn argument(&self) -> OsString {
            // setpriv splits the first two colons only. Everything after the
            // second is the raw path, including colons, whitespace and non-UTF8.
            let mut argument = OsString::from(format!("path-beneath:{}:", self.access));
            argument.push(self.path.as_os_str());
            argument
        }
    }

    fn invalid(reason: impl Into<String>) -> IsolationError {
        IsolationError::InvalidSpec {
            reason: format!("{PROFILE}: {}", reason.into()),
        }
    }

    fn ordinary_absolute(path: &Path) -> bool {
        let bytes = path.as_os_str().as_bytes();
        bytes.starts_with(b"/")
            && bytes.len() > 1
            && !bytes.contains(&0)
            && bytes[1..]
                .split(|byte| *byte == b'/')
                .all(|part| !part.is_empty() && part != b"." && part != b"..")
    }

    fn optional_rule(
        rules: &mut Vec<Rule>,
        path: &str,
        directory_access: &'static str,
        file_access: &'static str,
    ) -> io::Result<()> {
        match fs::metadata(path) {
            Ok(metadata) if metadata.is_dir() => {
                rules.push(Rule::new(path, directory_access));
                Ok(())
            }
            Ok(metadata) if metadata.is_file() => {
                rules.push(Rule::new(path, file_access));
                Ok(())
            }
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "policy root is neither a directory nor a regular file",
            )),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn canonical_rules(spec: &CanonicalNamespaceSpec) -> Result<Vec<Rule>, IsolationError> {
        let mut rules = vec![
            Rule::new("/usr", READ_DIR),
            Rule::new("/proc", READ_DIR),
            Rule::new("/dev", DEVICE_IO),
            Rule::new(layout::TMP, WRITE_DIR),
        ];
        // These exactly mirror the optional host mounts in push_host_usr.
        // Do not grant all of /etc merely to cover two specific runtime paths.
        optional_rule(&mut rules, "/etc/ld.so.cache", READ_DIR, READ_FILE)
            .and_then(|()| optional_rule(&mut rules, "/etc/alternatives", READ_DIR, READ_FILE))
            .map_err(|error| invalid(format!("host runtime rules: {error}")))?;
        for (bind, writable) in spec
            .ro_binds
            .iter()
            .map(|bind| (bind, false))
            .chain(spec.rw_binds.iter().map(|bind| (bind, true)))
        {
            if !ordinary_absolute(&bind.visible) {
                return Err(invalid(
                    "visible rule path is not an ordinary absolute path",
                ));
            }
            let metadata = fs::metadata(&bind.backing)
                .map_err(|error| invalid(format!("cannot inspect bind backing: {error}")))?;
            let access = match (metadata.is_dir(), metadata.is_file(), writable) {
                (true, _, true) => WRITE_DIR,
                (true, _, false) => READ_DIR,
                (_, true, true) => WRITE_FILE,
                (_, true, false) => READ_FILE,
                _ => return Err(invalid("bind backing is not a directory or regular file")),
            };
            rules.push(Rule::new(bind.visible.clone(), access));
        }
        rules.sort_by(|left, right| {
            left.path
                .cmp(&right.path)
                .then_with(|| left.access.cmp(right.access))
        });
        rules.dedup_by(|left, right| left.path == right.path && left.access == right.access);
        Ok(rules)
    }

    fn prefix(helper: &Path, rules: &[Rule]) -> Result<Vec<OsString>, IsolationError> {
        if rules.len() > MAX_RULES {
            return Err(invalid("filesystem rule count exceeds the profile bound"));
        }
        let mut argv = vec![
            helper.as_os_str().to_owned(),
            "--no-new-privs".into(),
            "--landlock-access".into(),
            format!("fs:{HANDLED}").into(),
        ];
        let mut bytes = argv.iter().map(|arg| arg.as_bytes().len()).sum::<usize>();
        for rule in rules {
            if !ordinary_absolute(&rule.path) {
                return Err(invalid("filesystem rule path is not ordinary and absolute"));
            }
            let argument = rule.argument();
            bytes = bytes
                .checked_add(argument.as_bytes().len() + "--landlock-rule".len())
                .ok_or_else(|| invalid("filesystem policy size overflow"))?;
            if bytes > MAX_POLICY_BYTES {
                return Err(invalid("filesystem policy exceeds the byte bound"));
            }
            argv.push("--landlock-rule".into());
            argv.push(argument);
        }
        argv.push("--".into());
        Ok(argv)
    }

    pub(super) fn confine(
        mut launch: NamespaceLaunch,
        spec: &CanonicalNamespaceSpec,
        program: &OsStr,
        args: &[OsString],
        measured: &LandlockSupport,
    ) -> Result<NamespaceLaunch, IsolationError> {
        require_empty_helper_environment(spec)?;
        measured.require()?;
        if !launch.boundary.host_usr_ro {
            return Err(invalid("this profile requires the canonical host runtime"));
        }
        if program.as_bytes().contains(&0) || args.iter().any(|arg| arg.as_bytes().contains(&0)) {
            return Err(invalid("program or argument contains NUL"));
        }
        // The public entrypoints have JUST constructed this launch from the
        // same spec/program/arguments. Locate its known tail by length, then
        // check every byte and its separator. Searching for "--" would mistake
        // a command argument for bubblewrap's boundary.
        let at = launch
            .argv
            .len()
            .checked_sub(args.len() + 1)
            .ok_or_else(|| invalid("canonical command tail is missing"))?;
        if at == 0
            || launch.argv[at - 1] != OsStr::new("--")
            || launch.argv[at] != program
            || launch.argv[at + 1..] != *args
        {
            return Err(invalid("canonical command tail changed"));
        }
        let helper = prefix(Path::new(SETPRIV_PATH), &canonical_rules(spec)?)?;
        launch.argv.splice(at..at, helper);
        Ok(launch)
    }

    struct ProbeChild(Child);

    impl Drop for ProbeChild {
        fn drop(&mut self) {
            if !matches!(self.0.try_wait(), Ok(Some(_))) {
                // Fixed setpriv/coreutils commands do not spawn an untrusted
                // workload. Never detach a timed-out or failed probe process.
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    fn bounded_status(mut command: Command, deadline: Instant) -> Result<ExitStatus, String> {
        if Instant::now() >= deadline {
            return Err("enforcement probe deadline expired".into());
        }
        command
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = ProbeChild(
            command
                .spawn()
                .map_err(|error| format!("enforcement helper could not start: {error}"))?,
        );
        loop {
            match child.0.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) => {}
                Err(error) => return Err(format!("enforcement helper wait failed: {error}")),
            }
            if Instant::now() >= deadline {
                return Err("enforcement probe deadline expired".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn run_probe(
        helper: &Path,
        rules: &[Rule],
        program: &str,
        args: &[OsString],
        deadline: Instant,
    ) -> Result<ExitStatus, String> {
        let prefix = prefix(helper, rules).map_err(|error| format!("{error:?}"))?;
        let mut command = Command::new(&prefix[0]);
        command.args(&prefix[1..]).arg(program).args(args);
        bounded_status(command, deadline)
    }

    fn expect_status(status: ExitStatus, expected: i32, operation: &str) -> Result<(), String> {
        if status.code() == Some(expected) {
            Ok(())
        } else {
            Err(format!(
                "{operation} enforcement control returned {status}, expected exit {expected}"
            ))
        }
    }

    fn unchanged(path: &Path) -> Result<(), String> {
        match fs::read(path) {
            Ok(bytes) if bytes == SENTINEL => Ok(()),
            Ok(_) => Err("denied operation changed protected probe bytes".into()),
            Err(error) => Err(format!("protected probe bytes became unavailable: {error}")),
        }
    }

    fn probe_checks(helper: &Path) -> Result<(), String> {
        let deadline = Instant::now() + PROBE_BUDGET;
        let temporary = tempfile::Builder::new()
            .prefix("rabs-landlock-probe-")
            .tempdir_in("/tmp")
            .map_err(|error| format!("cannot create private enforcement probe: {error}"))?;
        let input = temporary.path().join("input");
        fs::write(&input, SENTINEL).map_err(|error| error.to_string())?;
        let mut runtime = Vec::new();
        // The probe runs outside bubblewrap. Cover merged and unmerged /usr
        // installations without granting ambient access to the private input.
        for path in [
            "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32",
        ] {
            optional_rule(&mut runtime, path, READ_DIR, READ_FILE)
                .map_err(|error| format!("probe runtime: {error}"))?;
        }
        optional_rule(&mut runtime, "/etc/ld.so.cache", READ_DIR, READ_FILE)
            .map_err(|error| format!("probe loader cache: {error}"))?;

        let mut read_allowed = runtime.clone();
        read_allowed.push(Rule::new(&input, READ_FILE));
        let read_args = [OsString::from("--"), input.as_os_str().to_owned()];
        expect_status(
            run_probe(helper, &read_allowed, "/usr/bin/cat", &read_args, deadline)?,
            0,
            "allowed read and exec",
        )?;
        expect_status(
            run_probe(helper, &runtime, "/usr/bin/cat", &read_args, deadline)?,
            1,
            "denied read",
        )?;
        unchanged(&input)?;

        let truncate_args = [
            OsString::from("--no-create"),
            OsString::from("--size=0"),
            OsString::from("--"),
            input.as_os_str().to_owned(),
        ];
        let mut write_allowed = runtime.clone();
        write_allowed.push(Rule::new(&input, WRITE_FILE));
        expect_status(
            run_probe(
                helper,
                &write_allowed,
                "/usr/bin/truncate",
                &truncate_args,
                deadline,
            )?,
            0,
            "allowed truncate",
        )?;
        if fs::metadata(&input)
            .map_err(|error| error.to_string())?
            .len()
            != 0
        {
            return Err("allowed truncate did not execute".into());
        }
        fs::write(&input, SENTINEL).map_err(|error| error.to_string())?;
        let mut no_truncate = runtime.clone();
        no_truncate.push(Rule::new(&input, WRITE_WITHOUT_TRUNCATE));
        expect_status(
            run_probe(
                helper,
                &no_truncate,
                "/usr/bin/truncate",
                &truncate_args,
                deadline,
            )?,
            1,
            "denied ABI-3 truncate with write-file allowed",
        )?;
        unchanged(&input)?;

        let from = temporary.path().join("from");
        let to = temporary.path().join("to");
        fs::create_dir(&from).map_err(|error| error.to_string())?;
        fs::create_dir(&to).map_err(|error| error.to_string())?;
        let source = from.join("entry");
        let target = to.join("entry");
        fs::write(&source, SENTINEL).map_err(|error| error.to_string())?;
        let rename_args = [
            OsString::from("--no-copy"),
            OsString::from("--no-target-directory"),
            OsString::from("--"),
            source.as_os_str().to_owned(),
            target.as_os_str().to_owned(),
        ];
        let mut rename_allowed = runtime.clone();
        rename_allowed.push(Rule::new(&from, WRITE_DIR));
        rename_allowed.push(Rule::new(&to, WRITE_DIR));
        expect_status(
            run_probe(
                helper,
                &rename_allowed,
                "/usr/bin/mv",
                &rename_args,
                deadline,
            )?,
            0,
            "allowed cross-directory rename",
        )?;
        unchanged(&target)?;
        if source.try_exists().map_err(|error| error.to_string())? {
            return Err("allowed rename retained its old source".into());
        }
        fs::rename(&target, &source).map_err(|error| error.to_string())?;
        let mut no_refer = runtime;
        no_refer.push(Rule::new(&from, WRITE_WITHOUT_REFER));
        no_refer.push(Rule::new(&to, WRITE_WITHOUT_REFER));
        expect_status(
            run_probe(helper, &no_refer, "/usr/bin/mv", &rename_args, deadline)?,
            1,
            "denied cross-directory rename without REFER",
        )?;
        unchanged(&source)?;
        if target.try_exists().map_err(|error| error.to_string())? {
            return Err("denied rename created its target".into());
        }
        Ok(())
    }

    pub(super) fn probe_with_helper(helper: &Path) -> LandlockSupport {
        match probe_checks(helper) {
            Ok(()) => LandlockSupport { reason: None },
            Err(reason) => LandlockSupport::unavailable(reason),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::canonical_namespace::{Bind, build_canonical_argv, command_for};
        use std::os::unix::ffi::OsStringExt;

        fn support() -> HostIsolationSupport {
            HostIsolationSupport {
                bubblewrap: Some("fixture builder support".into()),
                unprivileged_userns: true,
                overlayfs: false,
                cgroup_v2: false,
                landlock: false,
            }
        }

        fn fixture() -> (tempfile::TempDir, CanonicalNamespaceSpec) {
            let root = tempfile::tempdir().unwrap();
            let source = root.path().join("source");
            let output = root.path().join("output");
            fs::create_dir(&source).unwrap();
            fs::create_dir(&output).unwrap();
            let mut spec = CanonicalNamespaceSpec::new();
            spec.ro_binds
                .push(Bind::new(source, "/__rabs/repos/inputs"));
            spec.rw_binds.push(Bind::new(output, layout::WORKSPACE));
            (root, spec)
        }

        #[test]
        fn prefix_preserves_raw_command_paths_and_namespace_boundary() {
            let (_root, mut spec) = fixture();
            spec.ro_binds[0].visible = PathBuf::from(OsString::from_vec(
                b"/__rabs/repos/inputs :\xff;$(literal)".to_vec(),
            ));
            let program = OsStr::from_bytes(b"/usr/bin/program-\xfe");
            let args = vec![
                OsString::from("--"),
                OsString::from_vec(b"arg\xff;$()".to_vec()),
                OsString::from(SETPRIV_PATH),
            ];
            let raw_program = rabs_protocol::raw_bytes::RawBytes::from(program.as_bytes());
            let raw_args: Vec<_> = args
                .iter()
                .map(|arg| rabs_protocol::raw_bytes::RawBytes::from(arg.as_bytes()))
                .collect();
            let original = crate::canonical_namespace::build_canonical_argv_raw(
                &spec,
                &support(),
                &raw_program,
                &raw_args,
            )
            .unwrap();
            let at = original.argv.len() - args.len() - 1;
            let confined = confine(
                original.clone(),
                &spec,
                program,
                &args,
                &LandlockSupport { reason: None },
            )
            .unwrap();
            assert_eq!(confined.boundary, original.boundary);
            assert!(!confined.boundary.satisfies_strict_hermetic_linux());
            assert_eq!(&confined.argv[..at], &original.argv[..at]);
            assert_eq!(confined.argv[at], OsStr::new(SETPRIV_PATH));
            let target = confined.argv.len() - args.len() - 1;
            assert_eq!(&confined.argv[target..], &original.argv[at..]);
            assert_eq!(confined.argv[target - 1], OsStr::new("--"));
            let expected_rule = Rule::new(spec.ro_binds[0].visible.clone(), READ_DIR).argument();
            assert!(confined.argv.contains(&expected_rule));
        }

        #[test]
        fn failed_measurement_cannot_return_an_unrestricted_launch() {
            let (_root, spec) = fixture();
            let original = build_canonical_argv(&spec, &support(), "/usr/bin/true", &[]).unwrap();
            assert!(matches!(
                confine(
                    original,
                    &spec,
                    OsStr::new("/usr/bin/true"),
                    &[],
                    &LandlockSupport::unavailable("injected missing truncate enforcement"),
                ),
                Err(IsolationError::UnsupportedHost { missing })
                    if missing[0].contains(PROFILE) && missing[0].contains("truncate")
            ));
        }

        #[test]
        fn changed_tail_is_refused_even_when_other_arguments_contain_separators() {
            let (_root, spec) = fixture();
            let mut launch =
                build_canonical_argv(&spec, &support(), "/usr/bin/true", &["--".into()]).unwrap();
            *launch.argv.last_mut().unwrap() = "different".into();
            assert!(
                confine(
                    launch,
                    &spec,
                    OsStr::new("/usr/bin/true"),
                    &[OsString::from("--")],
                    &LandlockSupport { reason: None },
                )
                .is_err()
            );
        }

        #[test]
        fn every_nonempty_helper_environment_is_refused_before_probing() {
            let (_root, mut spec) = fixture();
            for name in ["LD_PRELOAD", "GCONV_PATH", "LANG", "SEPARATOR"] {
                spec.env = vec![(name.into(), "--".into())];
                assert!(matches!(
                    build_canonical_argv_required(&spec, &support(), "/usr/bin/true", &[]),
                    Err(IsolationError::InvalidSpec { reason })
                        if reason.contains("helper environment must be empty")
                ));
                assert!(matches!(
                    build_canonical_argv_required_raw(
                        &spec,
                        &support(),
                        &rabs_protocol::raw_bytes::RawBytes::from("/usr/bin/true"),
                        &[],
                    ),
                    Err(IsolationError::InvalidSpec { reason })
                        if reason.contains("helper environment must be empty")
                ));
            }
        }

        #[test]
        fn file_mounts_get_file_rights_and_no_ambient_parent_grant() {
            let (root, mut spec) = fixture();
            let input = root.path().join("input-file");
            let output = root.path().join("output-file");
            fs::write(&input, b"input").unwrap();
            fs::write(&output, b"output").unwrap();
            spec.ro_binds
                .push(Bind::new(input, "/__rabs/out/unit/input.rmeta"));
            spec.rw_binds
                .push(Bind::new(output, "/__rabs/out/unit/output.rmeta"));
            let rules = canonical_rules(&spec).unwrap();
            assert!(rules.iter().any(|rule| {
                rule.path == Path::new("/__rabs/out/unit/input.rmeta") && rule.access == READ_FILE
            }));
            assert!(rules.iter().any(|rule| {
                rule.path == Path::new("/__rabs/out/unit/output.rmeta") && rule.access == WRITE_FILE
            }));
            assert!(!rules.iter().any(|rule| {
                ["/", "/etc", "/__rabs", "/__rabs/out", "/__rabs/out/unit"]
                    .iter()
                    .any(|path| rule.path == Path::new(path))
            }));
        }

        #[test]
        fn rule_paths_cannot_use_traversal_or_nul_to_widen_the_policy() {
            let (_root, mut spec) = fixture();
            for invalid_path in [
                b"/__rabs/inputs/../../usr".as_slice(),
                b"/__rabs//inputs",
                b"/__rabs/./inputs",
                b"/__rabs/inputs\0suffix",
            ] {
                spec.ro_binds[0].visible = PathBuf::from(OsString::from_vec(invalid_path.to_vec()));
                assert!(canonical_rules(&spec).is_err());
            }
        }

        #[test]
        fn an_unrestricting_helper_cannot_pass_the_negative_controls() {
            let report = probe_with_helper(Path::new("/usr/bin/true"));
            assert!(!report.is_supported());
            assert!(report.reason().unwrap().contains("denied read"));
        }

        #[test]
        fn missing_helper_and_expired_probe_are_refusals() {
            let temporary = tempfile::tempdir().unwrap();
            assert!(!probe_with_helper(&temporary.path().join("missing-helper")).is_supported());
            let command = Command::new("/usr/bin/true");
            assert!(
                bounded_status(command, Instant::now() - Duration::from_secs(1))
                    .unwrap_err()
                    .contains("deadline")
            );
        }

        #[test]
        fn native_kernel_controls_report_unsupported_explicitly() {
            let report = probe();
            if !report.is_supported() {
                eprintln!(
                    "UNSUPPORTED {PROFILE}: {}; no positive kernel enforcement claim",
                    report.reason().unwrap()
                );
                assert!(matches!(
                    report.require(),
                    Err(IsolationError::UnsupportedHost { .. })
                ));
                return;
            }
            assert!(report.reason().is_none());
        }

        #[test]
        fn supported_canonical_namespace_reads_writes_and_denies_root_enumeration() {
            let report = probe();
            let host = HostIsolationSupport::probe();
            if !report.is_supported() || !host.missing_for_canonical().is_empty() {
                eprintln!(
                    "UNSUPPORTED native Landlock namespace: landlock={:?}, namespace={:?}; \
                     no positive kernel enforcement claim",
                    report.reason(),
                    host.missing_for_canonical()
                );
                return;
            }
            let (root, spec) = fixture();
            fs::write(root.path().join("source/input"), SENTINEL).unwrap();
            let deadline = Instant::now() + PROBE_BUDGET;
            let read = build_canonical_argv_required(
                &spec,
                &host,
                "/usr/bin/cat",
                &["--".into(), "/__rabs/repos/inputs/input".into()],
            )
            .unwrap();
            assert!(
                bounded_status(command_for(&read), deadline)
                    .unwrap()
                    .success()
            );
            let write = build_canonical_argv_required(
                &spec,
                &host,
                "/usr/bin/truncate",
                &[
                    "--size=7".into(),
                    "--".into(),
                    format!("{}/result", layout::WORKSPACE),
                ],
            )
            .unwrap();
            assert!(
                bounded_status(command_for(&write), Instant::now() + PROBE_BUDGET,)
                    .unwrap()
                    .success()
            );
            assert_eq!(
                fs::metadata(root.path().join("output/result"))
                    .unwrap()
                    .len(),
                7
            );

            // The root directory is visible in the SAME namespace. The plain
            // launcher can enumerate it, but it has no Landlock read-dir grant.
            // This distinguishes actual Landlock denial from a missing mount.
            let args = ["--".into(), "/".into()];
            let ordinary = build_canonical_argv(&spec, &host, "/usr/bin/ls", &args).unwrap();
            assert!(
                bounded_status(command_for(&ordinary), Instant::now() + PROBE_BUDGET,)
                    .unwrap()
                    .success()
            );
            let confined =
                build_canonical_argv_required(&spec, &host, "/usr/bin/ls", &args).unwrap();
            assert_eq!(
                bounded_status(command_for(&confined), Instant::now() + PROBE_BUDGET)
                    .unwrap()
                    .code(),
                Some(2),
            );
        }
    }
}
