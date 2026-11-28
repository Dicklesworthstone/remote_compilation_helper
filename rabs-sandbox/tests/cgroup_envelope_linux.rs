//! E004 acceptance: the resource envelope is ENFORCED in a fixture, and
//! an OOM inside the cgroup is classified `OomKilled` — never a
//! deterministic failure (I16).
//!
//! slice distributes `memory`/`cpu`; hardened uid-1000 hosts skip
//! honestly). The OOM proof spawns a self-staged memory hog attached to a
//! 32 MiB envelope with swap pinned to 0 (so the kernel cannot quietly
//! swap instead of enforcing), waits for the kernel's SIGKILL, reads the
//! advanced `oom_kill` counter, and classifies. A hog that SURVIVES means
//! the envelope did not enforce — loud failure, never a pass.

#![cfg(target_os = "linux")]
use rabs_sandbox::cgroup_envelope::{
    AppliedEnvelope, Delegation, ResourceEnvelope, Termination, attach, classify_termination,
    cleanup_best_effort, create_envelope, oom_kill_count, pids_max_count, probe_delegation,
    probe_delegation_for,
};
use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;

fn supported() -> Option<Delegation> {
    match probe_delegation() {
        Ok(delegation) => Some(delegation),
        Err(refusal) => {
            eprintln!("skipping E004 live fixtures: {refusal} (measured, not assumed)");
            None
        }
    }
}

fn unique_name(tag: &str) -> String {
    format!(
        "rabs-e004-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos()
    )
}

/// In-hog body. On the host (env unset) this test is a no-op so ordinary
/// runs pass; the fixture sets the marker and attaches THIS binary to a
/// 32 MiB envelope before re-executing it here.
#[test]
fn e004_memory_hog() {
    if std::env::var("RABS_E004_HOG").as_deref() != Ok("1") {
        return;
    }
    // Deterministic handshake: block on stdin until the parent has
    // ATTACHED us to the envelope and writes one byte. No fixed sleep —
    // allocation cannot begin outside the cgroup no matter how loaded
    // the host is.
    let mut go = [0u8; 1];
    std::io::stdin()
        .read_exact(&mut go)
        .expect("parent handshake byte");
    let mut hog = vec![0u8; 256 * 1024 * 1024];
    for page in hog.chunks_mut(4096) {
        page[0] = 1;
    }
    // Surviving to here means the kernel never enforced memory.max.
    println!("E004 hog: allocated and touched 256MiB without being killed");
}

#[test]
fn envelope_bounds_round_trip_and_clean_up() {
    let Some(delegation) = supported() else {
        return;
    };
    let name = unique_name("roundtrip");
    let envelope = ResourceEnvelope {
        memory_max_bytes: Some(64 * 1024 * 1024),
        memory_swap_max_bytes: Some(0),
        cpu_weight: Some(42),
        pids_max: None,
        io_max: Vec::new(),
    };

    let applied = create_envelope(&delegation, &name, &envelope)
        .expect("envelope creation on delegated host");

    // Read-back facts: what the kernel reports AFTER our writes.
    let mem = applied
        .enforced
        .iter()
        .find(|b| b.file == "memory.max")
        .expect("memory.max enforced");
    assert_eq!(mem.value, (64 * 1024 * 1024).to_string());
    let weight = applied
        .enforced
        .iter()
        .find(|b| b.file == "cpu.weight")
        .expect("cpu.weight enforced");
    assert_eq!(weight.value, "42");
    assert!(applied.memory_enforced());

    // Empty subgroup removes cleanly; no janitorial surprises.
    let notes = cleanup_best_effort(&applied);
    assert!(
        notes.is_empty(),
        "cleanup of an empty envelope must be silent: {notes:?}"
    );
}

#[test]
fn oom_inside_cgroup_classified_oom_killed() {
    let Some(delegation) = supported() else {
        return;
    };
    let name = unique_name("oom");
    let envelope = ResourceEnvelope {
        memory_max_bytes: Some(32 * 1024 * 1024),
        // Pin swap to zero: otherwise the kernel may satisfy the hog from
        // swap and the proof becomes a swapping benchmark, not an OOM.
        memory_swap_max_bytes: Some(0),
        cpu_weight: None,
        pids_max: None,
        io_max: Vec::new(),
    };
    let applied = create_envelope(&delegation, &name, &envelope)
        .expect("envelope creation on delegated host");
    assert!(applied.memory_enforced());
    // The proof is only valid when the swap pin is a VERIFIED fact — on
    // hosts without swap accounting the kernel could satisfy the hog from
    // unpinned swap and we would misattribute that to the envelope.
    assert!(
        !applied.skipped.iter().any(|s| s.facet == "memory.swap.max"),
        "swap accounting unavailable; the no-swap-escape precondition of \
         this OOM proof cannot be established — skipping honestly"
    );

    let before = oom_kill_count(&applied).expect("memory.events readable");

    // Stage the probe binary INSIDE nothing special — plain host spawn,
    // then attach its pid to the envelope.
    let exe = std::env::current_exe().expect("test binary path");
    let staging = tempfile::tempdir().expect("staging tempdir");
    let staged = staging.path().join("e004-self");
    std::fs::copy(&exe, &staged).expect("stage hog binary");

    let mut child = std::process::Command::new(&staged)
        .args([
            "--exact".to_string(),
            "e004_memory_hog".to_string(),
            "--nocapture".to_string(),
        ])
        .env("RABS_E004_HOG", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn hog");

    // Deterministic ordering: attach FIRST, then release the hog. The
    // child blocks reading one stdin byte, so allocation cannot begin
    // outside the cgroup regardless of host load (no sleep race).
    attach(&applied, child.id()).expect("attach hog pid to envelope");
    child
        .stdin
        .as_mut()
        .expect("stdin piped")
        .write_all(b"go")
        .expect("release hog handshake");
    drop(child.stdin.take());

    let output = child.wait().expect("wait hog");
    let signal = output.signal();
    let code = output.code();
    let after = oom_kill_count(&applied).expect("memory.events readable after run");
    let delta = after.saturating_sub(before);

    // Survived: the envelope did NOT enforce — acceptance fails loudly.
    if code == Some(0) {
        let janitor = cleanup_best_effort(&applied);
        panic!(
            "ENVELOPE NOT ENFORCED: memory hog survived a 32MiB memory.max \
             (oom_kill delta={delta}, cleanup={janitor:?})"
        );
    }

    assert!(
        delta >= 1,
        "expected the cgroup oom_kill counter to advance"
    );
    assert_eq!(
        classify_termination(code, signal, delta, 0),
        Termination::OomKilled,
        "SIGKILL under an advancing oom_kill counter must classify OomKilled \
         (never a deterministic failure, I16)"
    );

    // Process is gone; teardown must be silent.
    let notes = cleanup_best_effort(&applied);
    assert!(notes.is_empty(), "cleanup after OOM: {notes:?}");
}

/// The live task-limit fixture reports readiness before attachment, ensuring
/// the test harness has created its own threads outside the constrained group.
#[test]
fn e004_task_limit_probe() {
    if std::env::var("RABS_E004_PIDS_PROBE").as_deref() != Ok("1") {
        return;
    }
    println!("RABS_E004_PIDS_READY");
    std::io::stdout().flush().expect("flush readiness");
    let mut go = [0; 1];
    std::io::stdin()
        .read_exact(&mut go)
        .expect("parent release");
    match std::thread::Builder::new().spawn(|| ()) {
        Ok(thread) => {
            thread.join().expect("unbounded probe thread");
            panic!("pids.max failed to prevent a new task");
        }
        Err(error) => {
            assert_eq!(error.raw_os_error(), Some(11), "expected kernel EAGAIN");
        }
    }
    // A handled fork/clone failure can leave the outer compiler at exit zero.
    println!("RABS_E004_PIDS_DENIED");
}

struct PidsEnvelopeFixture(AppliedEnvelope);

impl Drop for PidsEnvelopeFixture {
    fn drop(&mut self) {
        let notes = cleanup_best_effort(&self.0);
        if !notes.is_empty() {
            eprintln!("pids fixture cleanup: {notes:?}");
        }
    }
}

struct PidsProbeChild(std::process::Child);

impl Drop for PidsProbeChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run_task_limit_probe(envelope: &AppliedEnvelope) -> Result<std::process::ExitStatus, String> {
    use std::io::BufRead;
    use std::time::{Duration, Instant};

    let binary = std::env::current_exe().map_err(|error| error.to_string())?;
    let mut child = PidsProbeChild(
        std::process::Command::new(binary)
            .args([
                "--exact",
                "e004_task_limit_probe",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("RABS_E004_PIDS_PROBE", "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .map_err(|error| error.to_string())?,
    );
    let stdout = child.0.stdout.take().ok_or("probe stdout missing")?;
    let (ready_send, ready_receive) = std::sync::mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || -> Result<String, String> {
        let mut reader = std::io::BufReader::new(stdout.take(64 * 1024 + 1));
        let mut captured = String::new();
        let mut announced = false;
        loop {
            let mut line = String::new();
            if reader
                .read_line(&mut line)
                .map_err(|error| error.to_string())?
                == 0
            {
                break;
            }
            if !announced && line.contains("RABS_E004_PIDS_READY") {
                ready_send.send(()).map_err(|error| error.to_string())?;
                announced = true;
            }
            captured.push_str(&line);
            if captured.len() > 64 * 1024 {
                return Err("task probe output exceeded fixture bound".to_owned());
            }
        }
        Ok(captured)
    });
    let status = (|| {
        ready_receive
            .recv_timeout(Duration::from_secs(10))
            .map_err(|error| format!("task probe readiness: {error}"))?;
        attach(envelope, child.0.id()).map_err(|error| error.to_string())?;
        child
            .0
            .stdin
            .take()
            .ok_or("probe stdin missing")?
            .write_all(b"go")
            .map_err(|error| error.to_string())?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.0.try_wait().map_err(|error| error.to_string())? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err("task probe did not terminate within 10 seconds".to_owned());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if status.is_err() {
        let _ = child.0.kill();
        let _ = child.0.wait();
    }
    let captured = reader
        .join()
        .map_err(|_| "task probe stdout reader panicked".to_owned())??;
    let status = status?;
    if !status.success() || !captured.contains("RABS_E004_PIDS_DENIED") {
        return Err(format!("task probe failed: {status}; stdout={captured:?}"));
    }
    Ok(status)
}

#[test]
fn task_limit_is_enforced_and_handled_exhaustion_is_not_a_reusable_success() {
    let requested = ResourceEnvelope {
        pids_max: Some(1),
        ..ResourceEnvelope::default()
    };
    let delegation = match probe_delegation_for(&requested) {
        Ok(delegation) => delegation,
        Err(refusal) => {
            eprintln!("skipping live pids fixture: {refusal} (measured, not assumed)");
            return;
        }
    };
    let fixture = PidsEnvelopeFixture(
        create_envelope(&delegation, &unique_name("pids-leaf"), &requested)
            .expect("create finite task envelope"),
    );
    assert!(fixture.0.pids_enforced());
    assert_eq!(
        std::fs::read_to_string(fixture.0.path.join("pids.max"))
            .unwrap()
            .trim(),
        "1"
    );
    let before = pids_max_count(&fixture.0).expect("baseline task counter");
    let status = run_task_limit_probe(&fixture.0).expect("kernel denies an additional task");
    let delta = pids_max_count(&fixture.0)
        .unwrap()
        .checked_sub(before)
        .expect("task counter must not regress");
    assert!(delta > 0, "kernel must report the denied task");
    assert_eq!(
        classify_termination(status.code(), status.signal(), 0, delta),
        Termination::ProcessLimitExceeded
    );
}

#[test]
fn a_stricter_ancestor_task_limit_is_observed_in_either_kernel_event_mode() {
    let parent_requested = ResourceEnvelope {
        pids_max: Some(1),
        ..ResourceEnvelope::default()
    };
    let delegation = match probe_delegation_for(&parent_requested) {
        Ok(delegation) => delegation,
        Err(refusal) => {
            eprintln!("skipping live ancestor pids fixture: {refusal} (measured, not assumed)");
            return;
        }
    };
    let parent = PidsEnvelopeFixture(
        create_envelope(&delegation, &unique_name("pids-parent"), &parent_requested)
            .expect("create finite ancestor task envelope"),
    );
    let controllers = std::fs::read_to_string(parent.0.path.join("cgroup.controllers")).unwrap();
    let enabled = std::fs::read_to_string(parent.0.path.join("cgroup.subtree_control")).unwrap();
    let child_delegation = Delegation {
        root: parent.0.path.clone(),
        available: controllers.split_whitespace().map(str::to_owned).collect(),
        enabled: enabled.split_whitespace().map(str::to_owned).collect(),
    };
    let leaf = PidsEnvelopeFixture(
        create_envelope(
            &child_delegation,
            &unique_name("pids-child"),
            &ResourceEnvelope {
                pids_max: Some(64),
                ..ResourceEnvelope::default()
            },
        )
        .expect("create leaf with a less restrictive task limit"),
    );
    let before_leaf = pids_max_count(&leaf.0).unwrap();
    let before_parent = pids_max_count(&parent.0).unwrap();
    let status = run_task_limit_probe(&leaf.0).expect("ancestor denies an additional task");
    let leaf_delta = pids_max_count(&leaf.0)
        .unwrap()
        .checked_sub(before_leaf)
        .unwrap();
    let parent_delta = pids_max_count(&parent.0)
        .unwrap()
        .checked_sub(before_parent)
        .unwrap();
    // Current default v2 counts at the limiting ancestor; pids_localevents
    // counts at the forking leaf. Either mode must invalidate reuse.
    let delta = leaf_delta.max(parent_delta);
    assert!(
        delta > 0,
        "ancestor exhaustion requires visible kernel evidence"
    );
    assert_eq!(
        classify_termination(status.code(), status.signal(), 0, delta),
        Termination::ProcessLimitExceeded
    );
    drop(leaf);
    drop(parent);
}
