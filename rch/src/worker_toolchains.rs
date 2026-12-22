//! `rch workers toolchains` (bd-39sk8): a read-only report of the rustup
//! toolchains on each Linux worker, and of those that nothing still needs.
//!
//! Workers never retire a toolchain, and each new release a dispatcher builds
//! on (bd-g4ho1) adds one, so they pile up: 15 to 33 per worker, about 14 GB
//! on one. This report measures and explains. It removes nothing and has no
//! flag that would: what to remove, and the retention policy, are the owner's
//! decision.
//!
//! A toolchain's last compile is when a build last read its `libstd` or
//! `libcore`. Its `bin/rustc` says nothing: the capability probe runs
//! `rustup run <toolchain> rustc -vV` for every toolchain, which reads the
//! compiler but neither library. Linux updates read times at most once a day
//! under `relatime`, and never under `noatime`, where every toolchain is kept.
//! Other dispatchers' exact releases are protected only by that recent use.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::Path;

use anyhow::Result;
use rch_common::{ApiError, ApiResponse, ErrorCode, ToolchainInfo, WorkerConfig};

use crate::toolchain::toolchain_file_channel;
use crate::ui::OutputContext;

const HEADER: &str = "RCH_WORKER_TOOLCHAINS_V1";
const FOOTER: &str = "RCH_WORKER_TOOLCHAINS_END";
/// Toolchain files are a few lines; a longer one is read only this far.
const MAX_PIN_BYTES: u64 = 4096;
/// How deep below a project root toolchain files are looked for: the root's
/// projects and up to two levels of nested crates.
const PIN_SEARCH_DEPTH: usize = 4;
const FLOATING: [&str; 3] = ["stable", "beta", "nightly"];
const DAY_SECS: i64 = 86_400;

/// Build output, VCS and rch's own pooled directories hold no project's
/// toolchain file.
fn skipped_dir(name: &str) -> bool {
    matches!(name, "target" | ".git" | "node_modules") || name.starts_with(".rch-")
}

/// The POSIX shell report run on a Linux worker. Fields that could hold any
/// bytes are hex-encoded, and the output is framed so that a truncated report
/// is refused rather than read as a short one.
fn inventory_script(mirror_root: &str) -> String {
    let root = shell_escape::escape(mirror_root.into());
    let depth = PIN_SEARCH_DEPTH;
    let max = MAX_PIN_BYTES;
    format!(
        r#"set -u
hex() {{ od -An -tx1 -v | tr -d ' \n'; }}
home=${{RUSTUP_HOME:-$HOME/.rustup}}
rustup=$(command -v rustup 2>/dev/null || printf '%s' "$HOME/.cargo/bin/rustup")
printf '%s\n' {HEADER}
printf 'now\t%s\n' "$(date +%s)"
printf 'arch\t%s\n' "$(uname -m)"
printf 'home\t%s\n' "$(printf '%s' "$home" | hex)"
printf 'mount\t%s\n' "$(findmnt -no OPTIONS -T "$home/toolchains" 2>/dev/null | head -n 1 | hex)"
if d=$("$rustup" default 2>/dev/null); then printf 'default\t%s\n' "$(printf '%s' "$d" | hex)"; fi
if o=$("$rustup" override list 2>/dev/null); then printf 'overrides\t%s\n' "$(printf '%s' "$o" | hex)"; fi
for dir in "$home"/toolchains/*; do
  name=${{dir##*/}}
  case $name in ''|*[!A-Za-z0-9._-]*) continue;; esac
  if [ -L "$dir" ]; then printf 'toolchain\t%s\tlink\t\t\n' "$name"; continue; fi
  [ -d "$dir" ] || continue
  kib=$(du -sxk "$dir" 2>/dev/null | cut -f1)
  used=$(stat -c %X "$dir"/lib/rustlib/*/lib/libstd-*.rlib "$dir"/lib/rustlib/*/lib/libcore-*.rlib 2>/dev/null | sort -n | tail -n 1)
  printf 'toolchain\t%s\tdir\t%s\t%s\n' "$name" "$kib" "$used"
done
root={root}
if [ ! -d "$root" ]; then
  printf 'pins\tno-root\n'
elif find "$root" -mindepth 1 -maxdepth {depth} \( -name target -o -name .git -o -name node_modules -o -name '.rch-*' \) -prune -o \( -name rust-toolchain -o -name rust-toolchain.toml \) -type f -exec sh -c 'for f; do printf "pin\t%s\t%s\n" "$(printf "%s" "$f" | od -An -tx1 -v | tr -d " \n")" "$(head -c {max} "$f" | od -An -tx1 -v | tr -d " \n")"; done' sh {{}} +; then
  printf 'pins\tcomplete\n'
else
  printf 'pins\tincomplete\n'
fi
printf '%s\n' {FOOTER}
"#
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Installed {
    name: String,
    linked: bool,
    kib: Option<u64>,
    /// Epoch seconds a build last read this toolchain's std or core library.
    last_compile: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum PinSearch {
    Complete,
    Incomplete,
    /// The worker has no mirror root, so no mirrored project pins anything.
    NoRoot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkerInventory {
    now: i64,
    arch: String,
    home: String,
    mount_options: Option<String>,
    default: String,
    overrides: Vec<String>,
    toolchains: Vec<Installed>,
    /// (path, content) of each toolchain file in the worker's project mirror.
    pins: Vec<(String, String)>,
    pin_search: PinSearch,
}

fn unhex(field: &str) -> std::result::Result<String, String> {
    if !field.len().is_multiple_of(2) {
        return Err(format!("odd-length hex field ({} chars)", field.len()));
    }
    let bytes = (0..field.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&field[at..at + 2], 16))
        .collect::<std::result::Result<Vec<u8>, _>>()
        .map_err(|error| format!("bad hex field: {error}"))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn parse_inventory(stdout: &str) -> std::result::Result<WorkerInventory, String> {
    let mut lines = stdout.lines().skip_while(|line| *line != HEADER);
    if lines.next().is_none() {
        return Err("no toolchain report in the worker's output".into());
    }
    let (mut now, mut arch, mut home, mut mount, mut default, mut overrides) =
        (None, None, None, None, None, None);
    let mut toolchains = Vec::new();
    let mut pins = Vec::new();
    let mut pin_search = None;
    let mut ended = false;
    for line in lines.by_ref() {
        if line == FOOTER {
            ended = true;
            break;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.as_slice() {
            ["now", value] => {
                now = Some(value.parse::<i64>().map_err(|e| format!("now: {e}"))?);
            }
            ["arch", value] => arch = Some((*value).to_owned()),
            ["home", value] => home = Some(unhex(value)?),
            ["mount", value] => mount = Some(unhex(value)?),
            ["default", value] => default = Some(unhex(value)?),
            ["overrides", value] => overrides = Some(unhex(value)?),
            ["toolchain", name, kind, kib, used] => toolchains.push(Installed {
                name: (*name).to_owned(),
                linked: *kind == "link",
                kib: kib.parse().ok(),
                last_compile: used.parse().ok(),
            }),
            ["pin", path, content] => pins.push((unhex(path)?, unhex(content)?)),
            ["pins", "complete"] => pin_search = Some(PinSearch::Complete),
            ["pins", "incomplete"] => pin_search = Some(PinSearch::Incomplete),
            ["pins", "no-root"] => pin_search = Some(PinSearch::NoRoot),
            _ => return Err(format!("unexpected report line: {line:?}")),
        }
    }
    if !ended {
        return Err("toolchain report was cut short".into());
    }
    let default = default
        .as_deref()
        .and_then(|output| output.split_whitespace().next())
        .ok_or("`rustup default` failed or named no toolchain")?
        .to_owned();
    // `rustup override list` prints a padded "<path>\t<toolchain>" line per
    // override, or "no overrides", and a tab-free hint after any override
    // whose directory is gone.
    let overrides = overrides
        .ok_or("`rustup override list` failed")?
        .lines()
        .filter_map(|line| line.rsplit_once('\t'))
        .map(|(_, toolchain)| toolchain.trim())
        .filter(|toolchain| !toolchain.is_empty())
        .map(str::to_owned)
        .collect();
    Ok(WorkerInventory {
        now: now.ok_or("report has no time")?,
        arch: arch.filter(|a| !a.is_empty()).ok_or("report has no arch")?,
        home: home.ok_or("report has no rustup home")?,
        mount_options: mount
            .map(|options| options.trim().to_owned())
            .filter(|options| !options.is_empty()),
        default,
        overrides,
        toolchains,
        pins,
        pin_search: pin_search.ok_or("report has no project pin search result")?,
    })
}

/// What this dispatcher's builds still name on a worker.
#[derive(Debug, Default)]
struct DispatcherKeep {
    /// This dispatcher's exact release (its rustup name) of each floating
    /// channel installed here, which bd-g4ho1 builds those channels on.
    releases: BTreeMap<String, String>,
    /// Channel named by a toolchain file under this dispatcher's project
    /// root, with the first file that names it.
    pins: BTreeMap<String, String>,
    root: String,
    pins_complete: bool,
}

impl DispatcherKeep {
    fn scan(root: &Path) -> Self {
        let mut releases = BTreeMap::new();
        for channel in FLOATING {
            let info =
                crate::toolchain::with_local_release(ToolchainInfo::new(channel, None, channel));
            if let Some(release) = info.exact_release() {
                releases.insert(release.toolchain.clone(), channel.to_owned());
            }
        }
        let mut pins = BTreeMap::new();
        let pins_complete = !root.exists() || find_pins(root, PIN_SEARCH_DEPTH, &mut pins);
        Self {
            releases,
            pins,
            root: root.display().to_string(),
            pins_complete,
        }
    }
}

/// Collect the channel of each toolchain file at most `depth` levels below
/// `dir`, never following a symlinked directory. Returns false when some
/// directory could not be read, so a pin may have been missed.
fn find_pins(dir: &Path, depth: usize, pins: &mut BTreeMap<String, String>) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut complete = true;
    for entry in entries {
        let Ok(entry) = entry else {
            complete = false;
            continue;
        };
        let Ok(kind) = entry.file_type() else {
            complete = false;
            continue;
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_dir() {
            if depth > 1 && !skipped_dir(&name) {
                complete &= find_pins(&entry.path(), depth - 1, pins);
            }
        } else if kind.is_file() && (name == "rust-toolchain" || name == "rust-toolchain.toml") {
            let path = entry.path();
            let mut content = String::new();
            let read = std::fs::File::open(&path)
                .and_then(|file| file.take(MAX_PIN_BYTES).read_to_string(&mut content));
            if read.is_err() {
                complete = false;
            } else if let Ok(channel) = toolchain_file_channel(&content, name == "rust-toolchain") {
                pins.entry(channel)
                    .or_insert_with(|| path.display().to_string());
            }
        }
    }
    complete
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct Decision {
    toolchain: String,
    prunable: bool,
    reason: String,
    bytes: Option<u64>,
    /// Whole days since a build last read this toolchain's std or core.
    idle_days: Option<u64>,
}

/// Keep or prune each installed toolchain. The first reason that applies is
/// reported; a toolchain is prunable only when none does.
fn classify(
    inventory: &WorkerInventory,
    keep: &DispatcherKeep,
    used_within_days: u64,
) -> Vec<Decision> {
    let host = format!("-{}-unknown-linux-gnu", inventory.arch);
    let mount_reason = match inventory.mount_options.as_deref() {
        None => Some("its volume's mount options are unknown".to_owned()),
        Some(options) if options.split(',').any(|option| option == "noatime") => {
            Some("its volume is mounted noatime".to_owned())
        }
        Some(_) => None,
    };
    let pins_incomplete = inventory.pin_search == PinSearch::Incomplete || !keep.pins_complete;
    let worker_pins: Vec<(String, &str)> = inventory
        .pins
        .iter()
        .filter_map(|(path, content)| {
            let legacy = path.rsplit('/').next() == Some("rust-toolchain");
            toolchain_file_channel(content, legacy)
                .ok()
                .map(|channel| (channel, path.as_str()))
        })
        .collect();
    let mut decisions: Vec<Decision> = inventory
        .toolchains
        .iter()
        .map(|installed| {
            let name = installed.name.as_str();
            let idle_days = installed
                .last_compile
                .map(|at| u64::try_from((inventory.now - at).max(0) / DAY_SECS).unwrap_or(0));
            let names = |channel: &str| channel == name || name.strip_suffix(&host) == Some(channel);
            let keep_reason = if installed.linked {
                Some("linked toolchain (rustup toolchain link)".to_owned())
            } else if let Some(channel) = name.strip_suffix(&host) {
                if FLOATING.contains(&channel) {
                    Some("floating channel".to_owned())
                } else if names(&inventory.default) {
                    Some("this worker's rustup default".to_owned())
                } else if inventory.overrides.iter().any(|o| names(o)) {
                    Some("a rustup directory override on this worker names it".to_owned())
                } else if let Some((_, floating)) = keep.releases.iter().find(|(r, _)| names(r)) {
                    Some(format!("this dispatcher builds {floating} on this release"))
                } else if let Some((_, path)) = worker_pins.iter().find(|(c, _)| names(c)) {
                    Some(format!("pinned by {path}"))
                } else if let Some((_, path)) = keep.pins.iter().find(|(c, _)| names(c)) {
                    Some(format!("pinned by {path} on this dispatcher"))
                } else if pins_incomplete {
                    Some("the search for project pins was incomplete".to_owned())
                } else if let Some(why) = &mount_reason {
                    Some(format!("last compile unknown: {why}"))
                } else {
                    match idle_days {
                        None => Some("last compile unknown: no std or core library found".into()),
                        Some(days) if days < used_within_days => {
                            Some(format!("last compile {days} days ago"))
                        }
                        Some(_) => None,
                    }
                }
            } else {
                Some(format!("not this worker's host ({})", &host[1..]))
            };
            let prunable = keep_reason.is_none();
            Decision {
                toolchain: installed.name.clone(),
                prunable,
                reason: keep_reason.unwrap_or_else(|| {
                    format!(
                        "no compile for {} days; no pin, default, override or dispatcher release names it",
                        idle_days.unwrap_or_default()
                    )
                }),
                bytes: installed.kib.map(|kib| kib.saturating_mul(1024)),
                idle_days,
            }
        })
        .collect();
    decisions.sort_by(|a, b| {
        b.prunable
            .cmp(&a.prunable)
            .then_with(|| a.toolchain.cmp(&b.toolchain))
    });
    decisions
}

fn gib(bytes: u64) -> String {
    // Display only; f64 holds any byte count here to far better than 0.1 GiB.
    let value = bytes as f64 / f64::from(1u32 << 30);
    format!("{value:.1} GiB")
}

async fn worker_inventory(
    worker: &WorkerConfig,
    mirror_root: &str,
    deadline: tokio::time::Instant,
) -> Result<WorkerInventory> {
    let mut budget = crate::GC_OUTPUT_LIMIT;
    let script = inventory_script(mirror_root);
    let result = crate::run_gc_surface_command(worker, &script, deadline, &mut budget).await?;
    if !result.success() {
        anyhow::bail!(
            "toolchain report exited {}. {}",
            result.exit_code,
            result.stderr.trim()
        );
    }
    parse_inventory(&result.stdout).map_err(anyhow::Error::msg)
}

pub(crate) async fn handle_worker_toolchains(
    filter: &[String],
    used_within_days: u64,
    worker_timeout: u64,
    ctx: &OutputContext,
) -> Result<()> {
    const COMMAND: &str = "workers toolchains";
    let workers = crate::selected_reap_workers(filter)?;
    let config = crate::config::load_config()?;
    let policy = config.path_topology.to_policy();
    let deadline = crate::gc_deadline(worker_timeout)?;
    let keep = DispatcherKeep::scan(policy.canonical_root());
    // --all covers the Linux workers; naming another is refused below.
    let linux = |worker: &&WorkerConfig| {
        rch_common::declared_os(&worker.tags).is_none_or(|os| os == "linux")
    };
    let (selected, skipped): (Vec<&WorkerConfig>, Vec<&WorkerConfig>) = workers
        .iter()
        .partition(|worker| !filter.is_empty() || linux(worker));
    let tasks = selected.iter().map(|worker| {
        let root = crate::mirror_state_root(worker, &policy, &config.transfer);
        async move { worker_inventory(worker, &root?, deadline).await }
    });
    let results = futures::future::join_all(tasks).await;

    if !ctx.is_json() {
        crate::write_stdout_line(&format!(
            "rch workers toolchains (preview: nothing is removed; a toolchain a build used in the last {used_within_days} days is kept)"
        ))?;
        let releases: Vec<String> = keep
            .releases
            .iter()
            .map(|(release, channel)| format!("{channel} on {release}"))
            .collect();
        crate::write_stdout_line(&format!(
            "this dispatcher builds {}; {} project toolchain pins under {}{}",
            if releases.is_empty() {
                "no floating channel on an exact release".to_owned()
            } else {
                releases.join(", ")
            },
            keep.pins.len(),
            keep.root,
            if keep.pins_complete {
                ""
            } else {
                " (search incomplete)"
            }
        ))?;
        for worker in &skipped {
            crate::write_stdout_line(&format!(
                "{}  skipped: not a Linux worker",
                worker.id.as_str()
            ))?;
        }
    }

    let mut reports = Vec::with_capacity(selected.len());
    let mut failed = Vec::new();
    let mut timeout = false;
    let (mut fleet_count, mut fleet_bytes) = (0usize, 0u64);
    for (worker, result) in selected.iter().zip(results) {
        let id = worker.id.as_str();
        match result {
            Ok(inventory) => {
                let decisions = classify(&inventory, &keep, used_within_days);
                let total: u64 = decisions.iter().filter_map(|d| d.bytes).sum();
                let prunable: Vec<&Decision> = decisions.iter().filter(|d| d.prunable).collect();
                let prunable_bytes: u64 = prunable.iter().filter_map(|d| d.bytes).sum();
                fleet_count += prunable.len();
                fleet_bytes += prunable_bytes;
                if !ctx.is_json() {
                    crate::write_stdout_line(&format!(
                        "{id}  {}  {} toolchains, {}; {} prunable, {}",
                        inventory.home,
                        decisions.len(),
                        gib(total),
                        prunable.len(),
                        gib(prunable_bytes)
                    ))?;
                    for decision in &decisions {
                        crate::write_stdout_line(&format!(
                            "  {:<8} {:>9} {:>6}  {}  {}",
                            if decision.prunable {
                                "prunable"
                            } else {
                                "keep"
                            },
                            decision.bytes.map_or_else(|| "?".to_owned(), gib),
                            decision
                                .idle_days
                                .map_or_else(|| "?".to_owned(), |days| format!("{days}d")),
                            decision.toolchain,
                            decision.reason
                        ))?;
                    }
                }
                reports.push(serde_json::json!({
                    "id": id,
                    "ok": true,
                    "rustup_home": inventory.home,
                    "arch": inventory.arch,
                    "mount_options": inventory.mount_options,
                    "default": inventory.default,
                    "overrides": inventory.overrides,
                    "pin_search": inventory.pin_search,
                    "total_bytes": total,
                    "prunable_count": prunable.len(),
                    "prunable_bytes": prunable_bytes,
                    "toolchains": decisions,
                }));
            }
            Err(error) => {
                let timed_out = error
                    .downcast_ref::<crate::GcCommandError>()
                    .is_some_and(|e| e.timed_out);
                timeout |= timed_out;
                failed.push(id);
                if !ctx.is_json() {
                    use std::io::Write as _;
                    let _ = writeln!(std::io::stderr().lock(), "[rch] {id}: {error}");
                }
                reports.push(serde_json::json!({
                    "id": id, "ok": false, "timed_out": timed_out, "error": error.to_string()
                }));
            }
        }
    }
    if !ctx.is_json() {
        crate::write_stdout_line(&format!(
            "fleet: {fleet_count} prunable toolchains, {} (nothing was removed)",
            gib(fleet_bytes)
        ))?;
    }
    let data = serde_json::json!({
        "preview": true,
        "used_within_days": used_within_days,
        "worker_timeout_secs": worker_timeout,
        "partial": !failed.is_empty(),
        "dispatcher": {
            "releases": keep.releases,
            "project_root": keep.root,
            "project_pins": keep.pins,
            "pin_search_complete": keep.pins_complete,
        },
        "skipped": skipped.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(),
        "prunable_count": fleet_count,
        "prunable_bytes": fleet_bytes,
        "workers": reports,
    });
    if !failed.is_empty() {
        let mut api_error = ApiError::from_code(if timeout {
            ErrorCode::SshTimeout
        } else {
            ErrorCode::WorkerSelfTestFailed
        });
        api_error.message = format!("Toolchain report incomplete on {}", failed.join(", "));
        api_error.remediation = vec![
            "Check each failed worker's error, its rustup installation and mirror root access."
                .into(),
        ];
        return Err(crate::GcFailure {
            command: COMMAND,
            data,
            api_error,
            format: ctx.format(),
        }
        .into());
    }
    if ctx.is_json() {
        ctx.json(&ApiResponse::ok(COMMAND, &data))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "x86_64-unknown-linux-gnu";
    const NOW: i64 = 1_800_000_000;

    fn installed(name: &str, idle_days: Option<i64>) -> Installed {
        Installed {
            name: format!("{name}-{HOST}"),
            linked: false,
            kib: Some(1024 * 1024),
            last_compile: idle_days.map(|days| NOW - days * DAY_SECS),
        }
    }

    fn inventory(toolchains: Vec<Installed>) -> WorkerInventory {
        WorkerInventory {
            now: NOW,
            arch: "x86_64".into(),
            home: "/root/.rustup".into(),
            mount_options: Some("rw,relatime".into()),
            default: format!("nightly-{HOST}"),
            overrides: Vec::new(),
            toolchains,
            pins: Vec::new(),
            pin_search: PinSearch::Complete,
        }
    }

    fn keep() -> DispatcherKeep {
        DispatcherKeep {
            pins_complete: true,
            ..DispatcherKeep::default()
        }
    }

    fn verdict<'a>(decisions: &'a [Decision], name: &str) -> &'a Decision {
        let full = format!("{name}-{HOST}");
        decisions
            .iter()
            .find(|d| d.toolchain == full || d.toolchain == name)
            .unwrap_or_else(|| panic!("no decision for {name}"))
    }

    #[test]
    fn an_old_unnamed_toolchain_is_prunable_and_everything_named_is_kept() {
        let mut worker = inventory(vec![
            installed("nightly-2026-09-21", Some(37)),
            installed("stable", Some(400)),
            installed("nightly", Some(400)),
            installed("1.95.0", Some(400)),
            installed("1.80.0", Some(400)),
            installed("1.81.0", Some(400)),
            installed("nightly-2026-12-17", Some(400)),
            installed("1.70.0", Some(400)),
            installed("nightly-2026-12-12", Some(13)),
            Installed {
                name: "dev".into(),
                linked: true,
                kib: None,
                last_compile: None,
            },
            Installed {
                name: "stable-aarch64-unknown-linux-gnu".into(),
                ..installed("x", Some(400))
            },
        ]);
        worker.default = format!("1.95.0-{HOST}");
        worker.overrides = vec!["1.70.0".into()];
        worker.pins = vec![(
            "/data/projects/a/rust-toolchain.toml".into(),
            "[toolchain]\nchannel = \"1.80.0\"\n".into(),
        )];
        let mut dispatcher = keep();
        dispatcher
            .releases
            .insert("nightly-2026-12-17".into(), "nightly".into());
        dispatcher
            .pins
            .insert("1.81.0".into(), "/data/projects/b/rust-toolchain".into());

        let decisions = classify(&worker, &dispatcher, 14);
        let pruned = verdict(&decisions, "nightly-2026-09-21");
        assert!(pruned.prunable, "{pruned:?}");
        assert_eq!(pruned.idle_days, Some(37));
        assert_eq!(pruned.bytes, Some(1 << 30));
        assert_eq!(
            decisions.iter().filter(|d| d.prunable).count(),
            1,
            "{decisions:#?}"
        );
        assert_eq!(
            decisions[0].toolchain, pruned.toolchain,
            "prunable sorts first"
        );
        for (name, reason) in [
            ("stable", "floating channel"),
            ("nightly", "floating channel"),
            ("1.95.0", "this worker's rustup default"),
            (
                "1.70.0",
                "a rustup directory override on this worker names it",
            ),
            (
                "nightly-2026-12-17",
                "this dispatcher builds nightly on this release",
            ),
            ("1.80.0", "pinned by /data/projects/a/rust-toolchain.toml"),
            (
                "1.81.0",
                "pinned by /data/projects/b/rust-toolchain on this dispatcher",
            ),
            ("nightly-2026-12-12", "last compile 13 days ago"),
            ("dev", "linked toolchain (rustup toolchain link)"),
            (
                "stable-aarch64-unknown-linux-gnu",
                "not this worker's host (x86_64-unknown-linux-gnu)",
            ),
        ] {
            let decision = verdict(&decisions, name);
            assert!(!decision.prunable, "{decision:?}");
            assert_eq!(decision.reason, reason, "{name}");
        }
    }

    #[test]
    fn the_keep_window_is_whole_days_since_the_last_compile() {
        let worker = inventory(vec![
            installed("1.90.0", Some(13)),
            installed("1.91.0", Some(14)),
            Installed {
                // Read 14 days less one second ago: still 13 whole days.
                last_compile: Some(NOW - 14 * DAY_SECS + 1),
                ..installed("1.92.0", None)
            },
        ]);
        let decisions = classify(&worker, &keep(), 14);
        assert!(!verdict(&decisions, "1.90.0").prunable);
        assert!(verdict(&decisions, "1.91.0").prunable);
        assert!(!verdict(&decisions, "1.92.0").prunable);
        let decisions = classify(&worker, &keep(), 15);
        assert!(!verdict(&decisions, "1.91.0").prunable);
    }

    #[test]
    fn untrusted_read_times_or_an_incomplete_pin_search_keep_everything() {
        let toolchains = vec![installed("1.60.0", Some(300)), installed("1.61.0", None)];
        for (mount, expected) in [
            (
                Some("rw,noatime"),
                "last compile unknown: its volume is mounted noatime",
            ),
            (
                None,
                "last compile unknown: its volume's mount options are unknown",
            ),
        ] {
            let mut worker = inventory(toolchains.clone());
            worker.mount_options = mount.map(str::to_owned);
            let decisions = classify(&worker, &keep(), 14);
            assert!(
                decisions
                    .iter()
                    .all(|d| !d.prunable && d.reason == expected)
            );
        }
        let worker = inventory(toolchains.clone());
        let decision = verdict(&classify(&worker, &keep(), 14), "1.61.0").clone();
        assert_eq!(
            decision.reason,
            "last compile unknown: no std or core library found"
        );
        let mut worker = inventory(toolchains.clone());
        worker.pin_search = PinSearch::Incomplete;
        assert!(classify(&worker, &keep(), 14).iter().all(|d| !d.prunable));
        let worker = inventory(toolchains);
        let dispatcher = DispatcherKeep {
            pins_complete: false,
            ..DispatcherKeep::default()
        };
        assert!(
            classify(&worker, &dispatcher, 14)
                .iter()
                .all(|d| d.reason == "the search for project pins was incomplete")
        );
    }

    fn hex(text: &str) -> String {
        text.bytes().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn the_report_must_be_complete_and_well_formed() {
        let body = format!(
            "now\t{NOW}\narch\tx86_64\nhome\t{}\nmount\t{}\ndefault\t{}\noverrides\t{}\n\
             toolchain\tstable-{HOST}\tdir\t2048\t{}\ntoolchain\tdev\tlink\t\t\n\
             toolchain\t1.80.0-{HOST}\tdir\t\t\npin\t{}\t{}\npins\tcomplete\n",
            hex("/root/.rustup"),
            hex("rw,relatime,noatime\n"),
            hex(&format!("nightly-{HOST} (default)\n")),
            hex(
                "/srv/a b (not a directory)\t1.70.0              \n\nyou may remove \
                 overrides for non-existent directories with\n`rustup override unset \
                 --nonexistent`\n"
            ),
            NOW - 5,
            hex("/data/projects/a\tb/rust-toolchain"),
            hex("nightly-2026-01-01\n"),
        );
        let parsed = parse_inventory(&format!("motd line\n{HEADER}\n{body}{FOOTER}\n")).unwrap();
        assert_eq!(parsed.now, NOW);
        assert_eq!(parsed.home, "/root/.rustup");
        assert_eq!(parsed.mount_options.as_deref(), Some("rw,relatime,noatime"));
        assert_eq!(
            verdict(&classify(&parsed, &keep(), 14), "1.80.0").reason,
            "last compile unknown: its volume is mounted noatime"
        );
        assert_eq!(parsed.default, format!("nightly-{HOST}"));
        assert_eq!(parsed.overrides, vec!["1.70.0".to_owned()]);
        assert_eq!(
            parsed.toolchains,
            vec![
                Installed {
                    name: format!("stable-{HOST}"),
                    linked: false,
                    kib: Some(2048),
                    last_compile: Some(NOW - 5),
                },
                Installed {
                    name: "dev".into(),
                    linked: true,
                    kib: None,
                    last_compile: None,
                },
                Installed {
                    name: format!("1.80.0-{HOST}"),
                    linked: false,
                    kib: None,
                    last_compile: None,
                },
            ]
        );
        assert_eq!(
            parsed.pins,
            vec![(
                "/data/projects/a\tb/rust-toolchain".to_owned(),
                "nightly-2026-01-01\n".to_owned()
            )]
        );
        assert_eq!(parsed.pin_search, PinSearch::Complete);

        assert!(
            parse_inventory(&format!("{HEADER}\n{body}")).is_err(),
            "no footer"
        );
        assert!(
            parse_inventory(&format!("{body}{FOOTER}\n")).is_err(),
            "no header"
        );
        let no_default = body.replace("default\t", "dropped\t");
        assert!(parse_inventory(&format!("{HEADER}\n{no_default}{FOOTER}\n")).is_err());
        let no_overrides: String = body
            .lines()
            .filter(|line| !line.starts_with("overrides\t"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(parse_inventory(&format!("{HEADER}\n{no_overrides}{FOOTER}\n")).is_err());
        let bad_hex = body.replace(&hex("/root/.rustup"), "zz");
        assert!(parse_inventory(&format!("{HEADER}\n{bad_hex}{FOOTER}\n")).is_err());
    }

    #[test]
    fn dispatcher_pins_are_found_at_project_depth_outside_build_output() {
        let root = tempfile::tempdir().unwrap();
        let write = |relative: &str, content: &str| {
            let path = root.path().join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        };
        write(
            "a/rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.80.0\"\n",
        );
        write("b/crates/c/rust-toolchain", "nightly-2026-01-01\n");
        write(
            "d/target/rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.1.0\"\n",
        );
        write("e/.rch-target-x/rust-toolchain", "1.2.0\n");
        write("f/g/h/i/rust-toolchain", "1.3.0\n");
        write("j/rust-toolchain.toml", "not toml at all\n");
        let mut pins = BTreeMap::new();
        assert!(find_pins(root.path(), PIN_SEARCH_DEPTH, &mut pins));
        assert_eq!(
            pins.keys().map(String::as_str).collect::<Vec<_>>(),
            ["1.80.0", "nightly-2026-01-01"]
        );
        assert!(!find_pins(&root.path().join("missing"), 4, &mut pins));
    }

    /// Run the real worker script against a fake rustup home and mirror.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_worker_script_reports_toolchains_read_times_and_pins() {
        let base = tempfile::tempdir().unwrap();
        let arch = std::env::consts::ARCH;
        let host = format!("{arch}-unknown-linux-gnu");
        let home = base.path().join("home");
        let toolchains = home.join(".rustup/toolchains");
        let std_lib = |toolchain: &str, file: &str| {
            let dir = toolchains
                .join(toolchain)
                .join(format!("lib/rustlib/{host}/lib"));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(file);
            std::fs::write(&path, vec![0u8; 8192]).unwrap();
            path
        };
        let stable_std = std_lib(&format!("stable-{host}"), "libstd-abc.rlib");
        let nightly_core = std_lib(&format!("nightly-2025-01-01-{host}"), "libcore-def.rlib");
        std::fs::create_dir_all(toolchains.join(format!("1.80.0-{host}/bin"))).unwrap();
        std::fs::create_dir_all(toolchains.join("bad name")).unwrap();
        std::os::unix::fs::symlink(base.path(), toolchains.join("dev")).unwrap();
        for (path, at) in [(&stable_std, "@1700000000"), (&nightly_core, "@1600000000")] {
            let status = std::process::Command::new("touch")
                .args(["-a", "-d", at])
                .arg(path)
                .status()
                .unwrap();
            assert!(status.success());
        }
        let bin = base.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let rustup = bin.join("rustup");
        std::fs::write(
            &rustup,
            format!(
                "#!/bin/sh\ncase $1 in\ndefault) echo 'stable-{host} (default)';;\noverride) printf '%s\\t%s\\n' '/p q' '1.80.0-{host}';;\n*) exit 1;;\nesac\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&rustup, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let mirror = base.path().join("mirror");
        for (relative, content) in [
            (
                "a/rust-toolchain.toml",
                "[toolchain]\nchannel = \"1.80.0\"\n",
            ),
            ("b/rust-toolchain", "nightly-2025-01-01\n"),
            (
                "c/target/rust-toolchain.toml",
                "[toolchain]\nchannel = \"1.1.0\"\n",
            ),
            ("d/e/f/g/rust-toolchain", "1.3.0\n"),
        ] {
            let path = mirror.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }

        let run = |root: &Path| {
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(inventory_script(root.to_str().unwrap()))
                .env_remove("RUSTUP_HOME")
                .env("HOME", &home)
                .env(
                    "PATH",
                    format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
                )
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            parse_inventory(&String::from_utf8(output.stdout).unwrap()).unwrap()
        };
        let report = run(&mirror);
        assert_eq!(report.arch, arch);
        assert_eq!(report.home, format!("{}/.rustup", home.display()));
        assert_eq!(report.default, format!("stable-{host}"));
        assert_eq!(report.overrides, vec![format!("1.80.0-{host}")]);
        let by_name: BTreeMap<&str, &Installed> = report
            .toolchains
            .iter()
            .map(|t| (t.name.as_str(), t))
            .collect();
        assert_eq!(
            by_name.keys().copied().collect::<Vec<_>>(),
            [
                format!("1.80.0-{host}").as_str(),
                "dev",
                format!("nightly-2025-01-01-{host}").as_str(),
                format!("stable-{host}").as_str(),
            ]
        );
        assert_eq!(
            by_name[format!("stable-{host}").as_str()].last_compile,
            Some(1_700_000_000)
        );
        assert_eq!(
            by_name[format!("nightly-2025-01-01-{host}").as_str()].last_compile,
            Some(1_600_000_000)
        );
        assert_eq!(
            by_name[format!("1.80.0-{host}").as_str()].last_compile,
            None
        );
        assert!(by_name["dev"].linked);
        assert!(
            by_name[format!("stable-{host}").as_str()]
                .kib
                .is_some_and(|kib| kib >= 8)
        );
        let mut pins: Vec<(String, String)> = report.pins.clone();
        pins.sort();
        assert_eq!(
            pins,
            vec![
                (
                    format!("{}/a/rust-toolchain.toml", mirror.display()),
                    "[toolchain]\nchannel = \"1.80.0\"\n".to_owned()
                ),
                (
                    format!("{}/b/rust-toolchain", mirror.display()),
                    "nightly-2025-01-01\n".to_owned()
                ),
            ]
        );
        assert_eq!(report.pin_search, PinSearch::Complete);
        assert!((report.now - epoch_now()).abs() < 600);
        assert_eq!(
            run(&base.path().join("absent")).pin_search,
            PinSearch::NoRoot
        );
    }

    #[cfg(target_os = "linux")]
    fn epoch_now() -> i64 {
        i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap()
    }
}
