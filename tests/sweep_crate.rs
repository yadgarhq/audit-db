//! The retention sweep runs through the shared `yadgar-sweep` crate and
//! nowhere else (stage AU5, criterion 15; ADR-1721, ADR-0526).
//!
//! - `yadgar-sweep` is a dependency pinned by tag, and the lock file resolves
//!   it at that tag. v0.1.3 or later: earlier tags record on metrics 0.24
//!   (yaadgaar #1226).
//! - The tree links exactly one `metrics` facade, so the sweep's counters
//!   reach the recorder telemetry installs (`cargo tree -i metrics`).
//! - The boot wiring starts the sweep through `retention::start`, which hands
//!   the spec and the batch to `yadgar_sweep::spawn`.
//! - No file under `src/` schedules anything with `loop`,
//!   `tokio::time::interval` or `sleep` beside the retention statement: no
//!   file that names the statement or the batch holds any of the three.

use std::path::{Path, PathBuf};

fn read(rel: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).expect(rel)
}

/// Rust `text` with its `//` comments removed (whole-line and trailing), so
/// "crash loop" in prose is not a loop. A `//` inside a string (a URL) stays.
fn code(text: &str) -> String {
    text.lines()
        .map(|l| {
            if l.trim_start().starts_with("//") {
                ""
            } else {
                l.split(" // ").next().unwrap_or("")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// TOML `text` with its whole-line `#` comments removed.
fn toml(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

const SWEEP_GIT: &str = "git = \"https://github.com/yadgarhq/sweep.git\"";

/// The lowest `yadgar-sweep` tag the estate accepts (yaadgaar #1226).
const SWEEP_FLOOR: (u64, u64, u64) = (0, 1, 3);

/// `vMAJOR.MINOR.PATCH` as integers. Anything else (a suffix, a missing part)
/// is an error, so a pre-release tag cannot slip past the floor.
fn semver(tag: &str) -> Result<(u64, u64, u64), String> {
    let bad = || format!("not a vMAJOR.MINOR.PATCH tag: {tag}");
    let mut parts = tag.strip_prefix('v').ok_or_else(bad)?.split('.');
    let mut next =
        || -> Result<u64, String> { parts.next().ok_or_else(bad)?.parse().map_err(|_| bad()) };
    let v = (next()?, next()?, next()?);
    if parts.next().is_some() {
        return Err(bad());
    }
    Ok(v)
}

/// The tag a `yadgar-sweep` manifest line pins. Errors when the line is not a
/// git dependency on the sweep repo pinned by `tag`, or names a branch or rev.
fn sweep_tag(line: &str) -> Result<(u64, u64, u64), String> {
    if !line.contains(SWEEP_GIT) {
        return Err(format!("not a git dependency on the sweep repo: {line}"));
    }
    if line.contains("branch") || line.contains("rev") {
        return Err(format!("pinned by branch or rev, not tag: {line}"));
    }
    let tag = line
        .split("tag = \"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .ok_or_else(|| format!("no tag pin: {line}"))?;
    semver(tag)
}

/// `Ok` when `line` pins the sweep by tag at the floor or later.
fn check_sweep_pin(line: &str) -> Result<(u64, u64, u64), String> {
    let v = sweep_tag(line)?;
    if v < SWEEP_FLOOR {
        return Err(format!("below the v0.1.3 floor: {line}"));
    }
    Ok(v)
}

/// The tag a lock-file `source` line resolves the sweep at.
fn lock_tag(entry: &str) -> Result<(u64, u64, u64), String> {
    let tag = entry
        .split("source = \"git+https://github.com/yadgarhq/sweep.git?tag=")
        .nth(1)
        .and_then(|r| r.split('#').next())
        .ok_or_else(|| format!("lock entry has no sweep tag source: {entry}"))?;
    semver(tag)
}

fn dep(tag: &str) -> String {
    format!("yadgar-sweep = {{ git = \"https://github.com/yadgarhq/sweep.git\", tag = \"{tag}\" }}")
}

#[test]
fn the_sweep_floor_accepts_v0_1_3_and_later_and_refuses_the_rest() {
    for tag in ["v0.1.3", "v0.1.4", "v0.1.10", "v0.2.0", "v1.0.0"] {
        assert!(check_sweep_pin(&dep(tag)).is_ok(), "{tag} must pass");
    }
    for tag in ["v0.1.2", "v0.1.0", "v0.0.9"] {
        assert!(check_sweep_pin(&dep(tag)).is_err(), "{tag} must fail");
    }
    // A string compare would put v0.1.10 below v0.1.3.
    assert!(check_sweep_pin(&dep("v0.1.10")).is_ok());
}

#[test]
fn the_sweep_floor_refuses_a_malformed_tag_and_a_non_tag_pin() {
    for tag in ["0.1.4", "v0.1", "v0.1.4-rc1", "v0.1.x", "v0.1.4.1"] {
        assert!(check_sweep_pin(&dep(tag)).is_err(), "{tag} must fail");
    }
    let git = "git = \"https://github.com/yadgarhq/sweep.git\"";
    for line in [
        format!("yadgar-sweep = {{ {git}, branch = \"main\" }}"),
        format!("yadgar-sweep = {{ {git}, rev = \"abc123\" }}"),
        format!("yadgar-sweep = {{ {git}, tag = \"v0.1.4\", rev = \"abc\" }}"),
        format!("yadgar-sweep = {{ {git} }}"),
        "yadgar-sweep = \"0.1.4\"".to_string(),
        "yadgar-sweep = { git = \"https://github.com/other/sweep.git\", tag = \"v0.1.4\" }"
            .to_string(),
    ] {
        assert!(check_sweep_pin(&line).is_err(), "{line} must fail");
    }
}

#[test]
fn the_lock_tag_reads_the_resolved_tag() {
    let e = "source = \"git+https://github.com/yadgarhq/sweep.git?tag=v0.1.4#abc\"";
    assert_eq!(lock_tag(e), Ok((0, 1, 4)));
    assert!(lock_tag("source = \"registry+x\"").is_err());
}

#[test]
fn yadgar_sweep_is_pinned_by_tag_at_v0_1_3_or_later() {
    let manifest = read("Cargo.toml");
    let deps = &manifest[manifest.find("[dependencies]").expect("deps")
        ..manifest.find("[build-dependencies]").expect("build deps")];
    let line = toml(deps)
        .lines()
        .find(|l| l.trim_start().starts_with("yadgar-sweep"))
        .expect("yadgar-sweep is a normal dependency")
        .to_string();
    let pinned = check_sweep_pin(&line).unwrap_or_else(|e| panic!("{e}"));

    let lock = read("Cargo.lock");
    let entry = lock
        .split("[[package]]")
        .find(|p| p.contains("name = \"yadgar-sweep\""))
        .expect("the lock file resolves yadgar-sweep");
    assert_eq!(
        lock_tag(entry).unwrap_or_else(|e| panic!("{e}")),
        pinned,
        "the lock file resolves the tag the manifest pins: {entry}"
    );
    assert_eq!(
        lock.matches("name = \"yadgar-sweep\"").count(),
        1,
        "one yadgar-sweep in the tree"
    );
}

#[test]
fn the_tree_links_exactly_one_metrics_facade() {
    let lock = read("Cargo.lock");
    let versions: Vec<&str> = lock
        .split("[[package]]")
        .filter(|p| p.contains("\nname = \"metrics\"\n"))
        .filter_map(|p| p.lines().find(|l| l.starts_with("version = ")))
        .collect();
    assert_eq!(versions.len(), 1, "metrics versions: {versions:?}");
    assert!(versions[0].contains("\"0.25."), "{versions:?}");
}

#[test]
fn the_boot_wiring_starts_the_sweep_through_the_crate() {
    let retention = code(&read("src/retention.rs"));
    assert!(
        retention.contains("yadgar_sweep::spawn("),
        "retention::start hands the loop to the crate"
    );
    let main = code(&read("src/main.rs"));
    assert!(
        main.contains("sweep::start(pool.clone(), retention.days,"),
        "main starts the sweep with the retention window"
    );
}

fn walk(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            walk(&path, files);
        } else if path.extension().is_some_and(|x| x == "rs") {
            files.push(path);
        }
    }
}

#[test]
fn no_file_under_src_runs_a_sweep_loop_of_its_own() {
    let mut files = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() >= 10, "walked {} files", files.len());
    let mut sweep_files = 0;
    for file in &files {
        let text = code(&std::fs::read_to_string(file).expect("read"));
        let sweeps = [
            "DELETE FROM auth_event",
            "AuthEventBatch",
            "sweep::start",
            "retention::start",
        ]
        .iter()
        .any(|n| text.contains(n));
        if !sweeps {
            continue;
        }
        sweep_files += 1;
        for scheduler in [
            "loop {",
            "loop{",
            "tokio::time::interval",
            "interval(",
            "sleep(",
        ] {
            assert!(
                !text.contains(scheduler),
                "{} names the sweep and holds `{scheduler}`",
                file.display()
            );
        }
    }
    assert!(sweep_files >= 2, "the statement and the wiring were found");
}
