//! `rch exec --detach`: a build that outlives the command that started it
//! (bd-883fd).
//!
//! The caller's process starts `rch` once more with the same arguments and
//! returns the job's ID. The new process, the keeper, leaves the caller's
//! session, runs the ordinary client as its child and records how that ended.
//! For the daemon and the worker the client is one like any other, with its own
//! heartbeats and time limits. `rch jobs attach` shows the recorded output and
//! ends with the recorded exit code.

use super::jobs::{JobOutputFailure, wait_for_job_poll};
use crate::state::primitives::atomic_write_private;
use crate::ui::context::OutputContext;
use anyhow::{Context, Result};
use rch_common::job_identity::{
    canonical_wrapper, default_job_lease_directory, default_state_root, new_local_wrapper_id,
};
use serde_json::json;
use std::ffi::OsStr;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

/// Tells a process started by `--detach` what it is: `keeper ID` or `client ID`.
const ROLE_ENV: &str = "RCH_DETACHED_ROLE";

/// The client records its job before it asks for a worker. Until then it reads
/// the configuration and prepares the source.
const START_TIMEOUT: Duration = Duration::from_secs(60);

/// How long the output of a finished run is kept. Every new run removes older ones.
const KEEP_FINISHED: Duration = Duration::from_secs(7 * 24 * 3600);

static CLIENT_ID: OnceLock<String> = OnceLock::new();

/// The job ID that the caller of `--detach` was given, if this is its client.
pub(crate) fn client_id() -> Option<&'static str> {
    CLIENT_ID.get().map(String::as_str)
}

#[derive(Debug, PartialEq, Eq)]
enum Role {
    Caller,
    Keeper(String),
    Client(String),
}

impl Role {
    fn parse(value: Option<&OsStr>) -> Result<Self> {
        let Some(value) = value else {
            return Ok(Self::Caller);
        };
        match value.to_str().and_then(|value| value.split_once(' ')) {
            Some(("keeper", id)) if canonical_wrapper(id) => Ok(Self::Keeper(id.to_owned())),
            Some(("client", id)) if canonical_wrapper(id) => Ok(Self::Client(id.to_owned())),
            _ => anyhow::bail!("{ROLE_ENV} is set by `rch exec --detach` itself; unset it"),
        }
    }
}

/// Take this process's part in `rch exec --detach -- COMMAND`. True: it is the
/// client and goes on to run the command.
pub(crate) async fn enter(ctx: &OutputContext, command: &[String]) -> Result<bool> {
    match Role::parse(std::env::var_os(ROLE_ENV).as_deref())? {
        Role::Caller => {
            let id = launch().await?;
            announce(ctx, &id, &crate::hook::join_exec_command(command))?;
            Ok(false)
        }
        Role::Keeper(id) => {
            // The caller's terminal, process group and session no longer reach
            // this process. Its parent ends by itself.
            rustix::process::setsid().context("leave the caller's session")?;
            let mut client = same_command(&format!("client {id}"))?;
            std::process::exit(Run::named(&runs_directory(), &id).keep(&mut client)?)
        }
        Role::Client(id) => {
            let _ = CLIENT_ID.set(id);
            Ok(true)
        }
    }
}

/// This invocation again, in another role.
fn same_command(role: &str) -> Result<Command> {
    let mut command = Command::new(std::env::current_exe().context("find the rch program")?);
    command
        .args(std::env::args_os().skip(1))
        .env(ROLE_ENV, role)
        .stdin(Stdio::null());
    Ok(command)
}

fn runs_directory() -> PathBuf {
    default_state_root().join("detached")
}

/// Start the build and return its job ID, or end as it ended if it was refused
/// before it became a job.
async fn launch() -> Result<String> {
    let runs = runs_directory();
    private_directory()
        .recursive(true)
        .create(&runs)
        .with_context(|| format!("create {}", runs.display()))?;
    remove_old_runs(&runs, SystemTime::now());

    let id = new_local_wrapper_id();
    let run = Run::named(&runs, &id);
    let mut keeper = same_command(&format!("keeper {id}"))?;
    run.create(&mut keeper)
        .with_context(|| format!("create {}", run.directory.display()))?;
    let mut keeper = keeper.spawn().context("start the detached client")?;

    let journal = default_job_lease_directory().join(format!("{id}.json"));
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        // First the keeper: whatever it did, it did before it ended.
        let ended = keeper.try_wait()?.is_some();
        if journal.exists() {
            break;
        }
        if ended {
            let errors = run.file(ERR);
            let code = run.exit_code().with_context(|| {
                format!(
                    "the detached client left no result; see {}",
                    errors.display()
                )
            })?;
            run.output()?.show()?;
            std::process::exit(code);
        }
        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(id)
}

fn announce(ctx: &OutputContext, id: &str, command: &str) -> Result<()> {
    if ctx.is_json() {
        let receipt = json!({
            "api_version": "1.0",
            "command": command,
            "outcome": "detached",
            "location": "remote",
            "local_wrapper_id": id,
        });
        return super::jobs::emit_envelope(ctx, &receipt);
    }
    let _ = writeln!(
        std::io::stderr().lock(),
        "[RCH] detached; the build goes on without this command\n\
         [RCH] output and exit code: rch jobs attach {id} --timeout-secs 3600\n\
         [RCH] stop it: rch jobs cancel {id}"
    );
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{id}").map_err(JobOutputFailure::from)?;
    stdout.flush().map_err(JobOutputFailure::from)?;
    Ok(())
}

fn private_directory() -> DirBuilder {
    let mut builder = DirBuilder::new();
    builder.mode(0o700);
    builder
}

const OUT: &str = "out";
const ERR: &str = "err";
/// The exit code, written after everything else.
const EXIT: &str = "exit";
/// Locked as long as the keeper lives.
const KEEPER: &str = "keeper";

/// The folder of one detached run.
pub(super) struct Run {
    directory: PathBuf,
}

/// Both streams of a run, each read up to where it was last shown.
struct Shown {
    out: File,
    err: File,
}

impl Run {
    fn named(runs: &Path, id: &str) -> Self {
        Self {
            directory: runs.join(id),
        }
    }

    /// The detached run with this job ID, if there is one here.
    pub(super) fn find(id: &str) -> Option<Self> {
        let run = Self::named(&runs_directory(), id);
        (canonical_wrapper(id) && run.directory.is_dir()).then_some(run)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    fn open(&self, name: &str) -> Result<File> {
        let path = self.file(name);
        File::open(&path).with_context(|| format!("open {}", path.display()))
    }

    /// Make the folder and connect the keeper to it.
    fn create(&self, keeper: &mut Command) -> Result<()> {
        private_directory().create(&self.directory)?;
        let file = |name| {
            OpenOptions::new()
                .append(true)
                .create_new(true)
                .mode(0o600)
                .open(self.file(name))
        };
        // The lock belongs to the open file, which the keeper inherits. So it is
        // held from here on until the keeper ends, however that happens.
        let lock = file(KEEPER)?;
        lock.try_lock()?;
        keeper.stdin(lock).stdout(file(OUT)?).stderr(file(ERR)?);
        Ok(())
    }

    /// Run the client to its end and record its exit code.
    fn keep(&self, client: &mut Command) -> Result<i32> {
        let status = client.status().context("start the client")?;
        let code = status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or_default());
        atomic_write_private(&self.file(EXIT), format!("{code}\n").as_bytes())
            .context("record the exit code")?;
        Ok(code)
    }

    fn exit_code(&self) -> Option<i32> {
        std::fs::read_to_string(self.file(EXIT))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// Other readers test the lock too, so ask for a shared one.
    fn keeper_is_gone(&self) -> Result<bool> {
        match self.open(KEEPER)?.try_lock_shared() {
            Ok(()) => Ok(true),
            Err(std::fs::TryLockError::WouldBlock) => Ok(false),
            Err(std::fs::TryLockError::Error(error)) => {
                Err(error).context("test whether the detached client lives")
            }
        }
    }

    fn output(&self) -> Result<Shown> {
        Ok(Shown {
            out: self.open(OUT)?,
            err: self.open(ERR)?,
        })
    }

    /// Follow the run to its end and return its exit code. `None`: its keeper
    /// was killed, so only the job's journal can tell what became of it.
    pub(super) async fn follow(&self, show: bool, deadline: Instant) -> Result<Option<i32>> {
        let mut output = self.output()?;
        loop {
            // In this order: the output is complete before the code is written,
            // and the code is written before the keeper ends.
            let gone = self.keeper_is_gone()?;
            let code = self.exit_code();
            if show {
                output.show()?;
            }
            if gone || code.is_some() {
                return Ok(code);
            }
            wait_for_job_poll(deadline).await?;
        }
    }
}

impl Shown {
    /// Pass on what was written since the last call.
    fn show(&mut self) -> Result<()> {
        let mut stderr = std::io::stderr().lock();
        std::io::copy(&mut self.err, &mut stderr).map_err(JobOutputFailure::from)?;
        let mut stdout = std::io::stdout().lock();
        std::io::copy(&mut self.out, &mut stdout).map_err(JobOutputFailure::from)?;
        stdout.flush().map_err(JobOutputFailure::from)?;
        Ok(())
    }
}

/// Remove runs that ended long ago. A run whose keeper lives is never touched.
fn remove_old_runs(runs: &Path, now: SystemTime) {
    let Ok(entries) = std::fs::read_dir(runs) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_str().is_some_and(canonical_wrapper)
            || !entry.file_type().is_ok_and(|kind| kind.is_dir())
        {
            continue;
        }
        let run = Run {
            directory: entry.path(),
        };
        // The folder changes for the last time when the exit code is put there.
        let old = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .is_ok_and(|modified| {
                now.duration_since(modified)
                    .is_ok_and(|age| age >= KEEP_FINISHED)
            });
        if old
            && run.keeper_is_gone().unwrap_or(false)
            && let Err(error) = std::fs::remove_dir_all(&run.directory)
        {
            tracing::debug!("old detached run kept: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(20)
    }

    /// A run in `runs` whose keeper is `sh -c script`.
    fn started(runs: &Path, script: &str) -> (Run, std::process::Child) {
        let run = Run::named(runs, &new_local_wrapper_id());
        let mut keeper = shell(script);
        run.create(&mut keeper).unwrap();
        let child = keeper.spawn().unwrap();
        (run, child)
    }

    #[test]
    fn a_role_is_only_what_this_program_wrote() {
        let id = new_local_wrapper_id();
        assert_eq!(Role::parse(None).unwrap(), Role::Caller);
        for (name, role) in [
            ("keeper", Role::Keeper(id.clone())),
            ("client", Role::Client(id.clone())),
        ] {
            let value = format!("{name} {id}");
            assert_eq!(Role::parse(Some(OsStr::new(&value))).unwrap(), role);
        }
        for value in ["", "keeper", "client ../../x", "owner x", &id] {
            assert!(Role::parse(Some(OsStr::new(value))).is_err(), "{value:?}");
        }
    }

    #[test]
    fn a_run_records_how_its_client_ended() {
        let runs = tempfile::tempdir().unwrap();
        for (script, code) in [("exit 0", 0), ("exit 101", 101), ("kill -KILL $$", 137)] {
            let run = Run::named(runs.path(), &new_local_wrapper_id());
            run.create(&mut shell("true")).unwrap();
            assert_eq!(run.exit_code(), None);
            assert_eq!(run.keep(&mut shell(script)).unwrap(), code, "{script}");
            assert_eq!(run.exit_code(), Some(code), "{script}");
        }
    }

    #[tokio::test]
    async fn following_waits_for_the_code_and_notices_a_killed_keeper() {
        let runs = tempfile::tempdir().unwrap();
        // It ends normally: the code appears while somebody follows.
        let (run, mut keeper) = started(runs.path(), "exec sleep 30");
        assert!(!run.keeper_is_gone().unwrap());
        let error = run.follow(false, Instant::now()).await.unwrap_err();
        assert!(error.to_string().contains("still pending"), "{error:#}");
        let exit = run.file(EXIT);
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            atomic_write_private(&exit, b"7\n").unwrap();
        });
        assert_eq!(run.follow(false, soon()).await.unwrap(), Some(7));
        writer.join().unwrap();
        // Everybody who asks later gets the same answer.
        assert_eq!(run.follow(false, soon()).await.unwrap(), Some(7));

        // Its keeper is killed before it wrote a code.
        let (lost, mut killed) = started(runs.path(), "exec sleep 30");
        killed.kill().unwrap();
        killed.wait().unwrap();
        assert_eq!(lost.follow(false, soon()).await.unwrap(), None);
        keeper.kill().unwrap();
        keeper.wait().unwrap();
    }

    #[test]
    fn output_is_passed_on_once() {
        use std::io::Read;
        let runs = tempfile::tempdir().unwrap();
        let (run, mut keeper) = started(runs.path(), "echo result; echo note >&2");
        keeper.wait().unwrap();
        let mut output = run.output().unwrap();
        let mut text = String::new();
        output.out.read_to_string(&mut text).unwrap();
        output.err.read_to_string(&mut text).unwrap();
        assert_eq!(text, "result\nnote\n");
        text.clear();
        output.out.read_to_string(&mut text).unwrap();
        assert_eq!(text, "");
    }

    #[test]
    fn only_old_runs_without_a_keeper_are_removed() {
        let runs = tempfile::tempdir().unwrap();
        let (ended, mut done) = started(runs.path(), "exit 0");
        done.wait().unwrap();
        // A process that another test starts holds every open file for a moment.
        while !ended.keeper_is_gone().unwrap() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let (alive, mut keeper) = started(runs.path(), "exec sleep 30");
        let other = runs.path().join("notes");
        std::fs::create_dir(&other).unwrap();

        remove_old_runs(runs.path(), SystemTime::now());
        assert!(ended.directory.is_dir(), "a run that has just ended");

        let later = SystemTime::now() + KEEP_FINISHED + Duration::from_secs(60);
        remove_old_runs(runs.path(), later);
        assert!(!ended.directory.exists());
        assert!(alive.directory.is_dir(), "its keeper lives");
        assert!(other.is_dir(), "not a run");
        keeper.kill().unwrap();
        keeper.wait().unwrap();
    }
}
