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
    assert!(
        line.contains("git = \"https://github.com/yadgarhq/sweep.git\"")
            && line.contains("tag = \"v0.1.3\""),
        "pinned by tag: {line}"
    );
    assert!(!line.contains("branch") && !line.contains("rev"), "{line}");

    let lock = read("Cargo.lock");
    let entry = lock
        .split("[[package]]")
        .find(|p| p.contains("name = \"yadgar-sweep\""))
        .expect("the lock file resolves yadgar-sweep");
    assert!(
        entry.contains("source = \"git+https://github.com/yadgarhq/sweep.git?tag=v0.1.3#"),
        "{entry}"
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
