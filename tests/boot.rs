//! Boot refuses a bad configuration by name, and the chart states the two
//! values boot needs (stage AU4, criteria 5 and 6).
//!
//! - `DB_HOST`, `DB_NAME` and `DB_USER` are read with `env_required_named`
//!   (`src/boot.rs`). An unset one stops the binary, and the refusal names the
//!   variable AND its chart key, so the operator knows which value to set.
//! - `database.acquireTimeoutSeconds` is 12 in `chart/values.yaml` and bounded
//!   1 to 13 in `chart/values.schema.json` (ADR-1006): the pool wait stays
//!   below the lowest request timeout a caller can set (14s).
//! - `RETENTION_DAYS` is read with `env_required_named` too. Unset, it stops
//!   the binary, naming the variable and its chart key `retention.days`.
//! - `retention.days` follows plan OA2 (a), the plan's recommendation taken
//!   under ADR-1804: a template `required` guard refuses null and `""` at
//!   `helm template`, `values.yaml` ships 90 (ADR-1699), and
//!   `values.schema.json` types it but does not list it in `required`
//!   (ADR-1143 6(b)).
//!
//! No engine is needed: `pool_config` and `retention` refuse before anything
//! connects. The chart tests run the real `helm template`; a missing `helm`
//! fails them, naming helm (ADR-0650): they never skip.

use std::process::Command;

/// Run the real binary with exactly `vars` and return its stderr. A refusal
/// must exit non-zero.
fn refusal(vars: &[(&str, &str)]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_yadgar-audit-db"))
        .env_clear()
        .envs(vars.iter().copied())
        .output()
        .expect("the test rig could not start the binary");
    assert!(
        !out.status.success(),
        "a refused boot must exit non-zero: {:?}",
        out.status
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The environment a case sets: (variable, value) pairs.
type Env = &'static [(&'static str, &'static str)];

/// `pool_config` reads `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER` in that
/// order, so each case sets only the knobs read before the one it unsets.
const CASES: [(&str, &str, Env); 3] = [
    ("DB_HOST", "database.host", &[]),
    (
        "DB_NAME",
        "database.name",
        &[("DB_HOST", "engine.example.invalid"), ("DB_PORT", "3306")],
    ),
    (
        "DB_USER",
        "database.user",
        &[
            ("DB_HOST", "engine.example.invalid"),
            ("DB_PORT", "3306"),
            ("DB_NAME", "audit"),
        ],
    ),
];

#[test]
fn an_unset_database_identity_knob_names_the_variable_and_the_chart_key() {
    for (key, chart_key, set) in CASES {
        let stderr = refusal(set);
        let line = stderr
            .lines()
            .rfind(|l| l.starts_with("Error: "))
            .unwrap_or_else(|| panic!("{key}: no `Error: ` line on stderr: {stderr}"));
        assert!(
            line.contains(key),
            "{key}: the refusal must name it: {line}"
        );
        assert!(
            line.contains(&format!("Set the chart value {chart_key}.")),
            "{key}: the refusal must name the chart key {chart_key}: {line}"
        );
    }
}

/// The value under `database:` named `key` in `chart/values.yaml`.
fn values_database(key: &str) -> String {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/chart/values.yaml"))
        .expect("chart/values.yaml");
    let mut in_database = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.starts_with('#') && !line.is_empty() {
            in_database = line.trim_end() == "database:";
            continue;
        }
        if in_database {
            if let Some(rest) = line.strip_prefix(&format!("  {key}:")) {
                return rest.trim().to_string();
            }
        }
    }
    panic!("database.{key} is not in chart/values.yaml")
}

#[test]
fn acquire_timeout_is_12_in_the_values_and_bounded_1_to_13_in_the_schema() {
    assert_eq!(values_database("acquireTimeoutSeconds"), "12");

    let schema = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/chart/values.schema.json"
    ))
    .expect("chart/values.schema.json");
    let at = schema
        .find("\"acquireTimeoutSeconds\": {")
        .expect("the schema declares database.acquireTimeoutSeconds");
    let body = &schema[at..at + schema[at..].find('}').expect("closing brace")];
    assert!(body.contains("\"type\": \"integer\""), "{body}");
    assert!(body.contains("\"minimum\": 1,"), "{body}");
    assert!(body.contains("\"maximum\": 13,"), "{body}");
}

/// Every knob read before the retention window, set to a value it accepts:
/// the pool, the migration lock, a cleartext listener and its five limits.
/// `configure` reads the retention window right after it builds the server.
const POOL: Env = &[
    ("DB_HOST", "engine.example.invalid"),
    ("DB_PORT", "3306"),
    ("DB_NAME", "audit"),
    ("DB_USER", "audit"),
    ("DB_MAX_CONNECTIONS", "4"),
    ("REPLICAS", "1"),
    ("DB_ENGINE_MAX_CONNECTIONS", "200"),
    ("DB_ENGINE_OPERATOR_RESERVE", "5"),
    ("DB_ACQUIRE_TIMEOUT_SECONDS", "5"),
    ("DB_IDLE_TIMEOUT_SECONDS", "60"),
    ("DB_MAX_LIFETIME_SECONDS", "60"),
    ("DB_SSL_MODE", "disabled"),
    ("DB_MIGRATION_LOCK_TIMEOUT_SECONDS", "60"),
    ("LISTEN_TLS_ENABLED", "0"),
    ("LISTEN_TLS_CLIENT_AUTH", "off"),
    ("LISTEN_MAX_CONCURRENT_STREAMS", "256"),
    ("LISTEN_KEEPALIVE_INTERVAL_SECS", "30"),
    ("LISTEN_KEEPALIVE_TIMEOUT_SECS", "10"),
    ("LISTEN_MAX_HEADER_LIST_BYTES", "16384"),
    ("LISTEN_MAX_CONNECTION_AGE_SECS", "1800"),
];

/// The last `Error: ` line the binary wrote.
fn error_line(stderr: &str) -> &str {
    stderr
        .lines()
        .rfind(|l| l.starts_with("Error: "))
        .unwrap_or_else(|| panic!("no `Error: ` line on stderr: {stderr}"))
}

/// AU4 criterion 6, the binary half: with every other knob set and
/// `RETENTION_DAYS` unset, boot fails naming it and its chart key.
#[test]
fn an_unset_retention_days_names_the_variable_and_the_chart_key() {
    let stderr = refusal(POOL);
    let line = error_line(&stderr);
    assert!(line.contains("RETENTION_DAYS is NOT SET"), "{line}");
    assert!(
        line.contains("Set the chart value retention.days."),
        "{line}"
    );
}

/// `RETENTION_DAYS` set to 0 stops the binary too, naming the range: a
/// window of 0 days would delete every row on the first sweep.
#[test]
fn a_retention_days_of_0_is_refused_by_the_binary() {
    let mut vars: Vec<(&str, &str)> = POOL.to_vec();
    vars.push(("RETENTION_DAYS", "0"));
    let stderr = refusal(&vars);
    let line = error_line(&stderr);
    assert!(line.contains("RETENTION_DAYS is \"0\""), "{line}");
    assert!(line.contains("retention.days"), "{line}");
}

fn chart_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart")
}

/// `helm template` with the chart's own CI override and the extra `args`.
fn helm(args: &[&str]) -> std::process::Output {
    let chart = chart_dir();
    let mut cmd = Command::new("helm");
    cmd.arg("template").arg("audit-db").arg(&chart);
    cmd.arg("-f").arg(chart.join("ci/values.yaml"));
    cmd.args(args);
    cmd.output()
        .unwrap_or_else(|e| panic!("helm must be on PATH for the chart tests (ADR-0650): {e}"))
}

fn render(args: &[&str]) -> String {
    let out = helm(args);
    assert!(
        out.status.success(),
        "render failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf-8 render")
}

/// The value rendered for env var `name`: the `value:` line after its
/// `- name:` line.
fn env_value(render: &str, name: &str) -> Option<String> {
    let mut lines = render.lines().map(str::trim);
    while let Some(line) = lines.next() {
        if line == format!("- name: {name}") {
            return lines
                .next()
                .and_then(|v| v.strip_prefix("value: "))
                .map(|v| v.trim_matches('"').to_string());
        }
    }
    None
}

/// AU4 criterion 6, the chart half: `retention.days` set to null, or to
/// `""`, fails `helm template`, naming the key.
#[test]
fn helm_template_refuses_a_null_or_empty_retention_days_naming_it() {
    for args in [
        &["--set", "retention.days=null"][..],
        &["--set-string", "retention.days="][..],
    ] {
        let out = helm(args);
        assert!(!out.status.success(), "{args:?} must be refused");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("retention.days") || stderr.contains("/retention/days"),
            "{args:?}: the refusal must name retention.days: {stderr}"
        );
    }
}

/// The null case is refused by the template guard, not by the schema: under
/// OA2 (a) the schema does not require the key, so the guard is what holds.
#[test]
fn the_null_refusal_is_the_template_required_guard() {
    let out = helm(&["--set", "retention.days=null"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("retention.days is required"),
        "the template guard's sentence: {stderr}"
    );
}

/// The Deployment renders `RETENTION_DAYS` from `retention.days`: the
/// shipped 90, and any other value set.
#[test]
fn the_deployment_renders_retention_days_from_its_chart_value() {
    assert_eq!(
        env_value(&render(&[]), "RETENTION_DAYS").as_deref(),
        Some("90")
    );
    assert_eq!(
        env_value(&render(&["--set", "retention.days=30"]), "RETENTION_DAYS").as_deref(),
        Some("30")
    );
}

/// The schema refuses a value outside 1 to 3650.
#[test]
fn the_schema_refuses_retention_days_outside_1_to_3650() {
    for value in ["0", "3651"] {
        let out = helm(&["--set", &format!("retention.days={value}")]);
        assert!(
            !out.status.success(),
            "retention.days={value} must be refused"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("days"), "retention.days={value}: {stderr}");
    }
    render(&["--set", "retention.days=1"]);
    render(&["--set", "retention.days=3650"]);
}

/// The value at `block.key` in `chart/values.yaml`.
fn values_at(block: &str, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/chart/values.yaml"))
        .expect("chart/values.yaml");
    let mut inside = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.starts_with('#') && !line.is_empty() {
            inside = line.trim_end() == format!("{block}:");
            continue;
        }
        if inside {
            if let Some(rest) = line.strip_prefix(&format!("  {key}:")) {
                return Some(rest.trim().to_string());
            }
        }
    }
    None
}

/// OA2 (a): `values.yaml` ships `retention.days: 90` (ADR-1699), and the
/// schema types the key as an integer from 1 to 3650 in a closed block but
/// lists it in no `required` (ADR-1143 6(b)), at the block or the root.
#[test]
fn retention_days_ships_90_and_is_typed_but_not_schema_required() {
    assert_eq!(values_at("retention", "days").as_deref(), Some("90"));
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/chart/values.schema.json"
        ))
        .expect("chart/values.schema.json"),
    )
    .expect("the schema is JSON");
    let block = &schema["properties"]["retention"];
    assert_eq!(block["type"], "object");
    assert_eq!(block["additionalProperties"], false, "retention is closed");
    let leaf = &block["properties"]["days"];
    assert_eq!(leaf["type"], "integer");
    assert_eq!(leaf["minimum"], 1);
    assert_eq!(leaf["maximum"], 3650);
    assert!(
        block.get("required").is_none(),
        "retention.days is not schema-required under OA2 (a): {block}"
    );
    let root = schema["required"].as_array().expect("root required");
    assert!(
        root.iter().all(|r| r != "retention"),
        "retention is not root-required under OA2 (a): {root:?}"
    );
    assert!(
        block["properties"].get("tombstoneDays").is_none(),
        "audit-db has no retention.tombstoneDays (plan OA3)"
    );
}
