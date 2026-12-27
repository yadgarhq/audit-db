//! No log line and no telemetry record carries an address or a user id
//! (stage AU5, criterion 14; plan, "Telemetry boundary"; D72; yaadgaar #1247).
//!
//! Two tests, as the plan asks:
//!
//! - **The behavioural test is the gate.** It drives every path with address
//!   `198.51.100.7` and user `u-boundary-7`, captures tracing at `TRACE` and
//!   every telemetry record, and finds neither string in any of them.
//! - **The source walk is a tripwire.** It fails when one macro invocation,
//!   from its opening token to its matching close bracket, names
//!   `source_addr`, `self_asserted_user_id` or `attributed()`. It proves its
//!   matcher on a multi-line fixture and that it walked at least one file.

mod support;

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use support::events::{at, e, fresh_id, list, record, FAILURE, SUCCESS};
use support::World;
use tonic::Request;
use yadgar_audit_db::pb::yadgar::audit::v1::{ListAuthEventsRequest, RecordAuthEventRequest};
use yadgar_audit_db::retention::{self, AuthEventBatch};

const ADDR: &str = "198.51.100.7";
const USER: &str = "u-boundary-7";

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Write for Lines {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lines").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Default)]
struct Records(Arc<Mutex<Vec<String>>>);

impl yadgar_telemetry::record::Sink for Records {
    fn write_record(&self, line: &str) -> std::io::Result<()> {
        self.0.lock().expect("records").push(line.to_string());
        Ok(())
    }
}

/// Every path, on this test's own thread, so the thread-scoped captures see
/// every log line and every record the handlers emit.
#[tokio::test]
async fn no_log_line_or_record_carries_the_address_or_the_user() {
    let w = World::fresh("audit_db_telemetry_boundary").await;
    let lines = Lines::default();
    let records = Records::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    {
        let _log = tracing::subscriber::set_default(subscriber);
        let _sink = yadgar_telemetry::record::set_sink(Arc::new(records.clone()));

        let id = fresh_id();
        let event = e(&id, at(0), SUCCESS, Some(USER), Some(ADDR));
        record(&w.db, event.clone()).await.expect("recorded");
        record(&w.db, event.clone()).await.expect("replayed");
        let mut conflict = event.clone();
        conflict.occurred_at = Some(at(1));
        record(&w.db, conflict).await.expect_err("conflict");
        let mut invalid = event.clone();
        invalid.self_asserted_user_id = Some("u".repeat(161));
        record(&w.db, invalid).await.expect_err("invalid");
        let mut bad_addr = e(&fresh_id(), at(0), FAILURE, None, Some(ADDR));
        bad_addr.kind = 0;
        record(&w.db, bad_addr).await.expect_err("invalid kind");

        let page = list(
            &w.db,
            ListAuthEventsRequest {
                source_addr: Some(ADDR.to_string()),
                self_asserted_user_id: Some(USER.to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("listed");
        assert_eq!(page.events.len(), 1, "the path really returned the event");

        w.db.record_auth_event_as(
            Some("gateway-caller".to_string()),
            Request::new(RecordAuthEventRequest { event: Some(event) }),
        )
        .await
        .expect_err("refused caller");

        sqlx::query("UPDATE auth_event SET occurred_at = NOW(6) - INTERVAL 91 DAY")
            .execute(&w.pool)
            .await
            .expect("age the row");
        let report = yadgar_sweep::run_pass(
            &w.pool,
            &retention::spec(90).expect("spec"),
            &AuthEventBatch,
        )
        .await;
        assert_eq!(report.deleted, 1, "the sweep deleted the event");
    }

    let logged = String::from_utf8(lines.0.lock().expect("lines").clone()).expect("utf-8");
    let recorded = records.0.lock().expect("records").clone();
    assert!(
        logged.lines().count() >= 1,
        "the capture saw no log line, so it proved nothing"
    );
    assert!(
        recorded.len() >= 7,
        "one record per call; saw {}: {recorded:?}",
        recorded.len()
    );
    for needle in [ADDR, USER] {
        assert!(
            !logged.contains(needle),
            "a log line carries {needle}:\n{logged}"
        );
        for r in &recorded {
            assert!(!r.contains(needle), "a record carries {needle}: {r}");
        }
    }
}

/// The tokens that open an invocation whose output leaves the process.
const OPENERS: [&str; 9] = [
    "tracing::",
    "info!",
    "warn!",
    "error!",
    "debug!",
    "trace!",
    "tel(",
    "Call::",
    "Outcome {",
];
/// What no such invocation may name.
const FORBIDDEN: [&str; 3] = ["source_addr", "self_asserted_user_id", "attributed()"];

/// Each invocation in `text`, from its opening token to its matching close
/// bracket, that names a forbidden token.
fn leaks(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for opener in OPENERS {
        let mut from = 0;
        while let Some(at) = text[from..].find(opener) {
            let start = from + at;
            let span = invocation(&text[start..]);
            if FORBIDDEN.iter().any(|f| span.contains(f)) {
                found.push(span.to_string());
            }
            from = start + opener.len();
        }
    }
    found
}

/// The text from the start to the bracket that closes the first one opened.
fn invocation(text: &str) -> &str {
    let mut depth = 0usize;
    let mut opened = false;
    for (i, c) in text.char_indices() {
        match c {
            '(' | '[' | '{' => {
                depth += 1;
                opened = true;
            }
            ')' | ']' | '}' if opened => {
                depth -= 1;
                if depth == 0 {
                    return &text[..=i];
                }
            }
            ';' if !opened => return &text[..i],
            _ => {}
        }
    }
    text
}

#[test]
fn the_matcher_finds_the_multi_line_form_rustfmt_writes() {
    let fixture = "tracing::warn!(\n    source_addr = %a,\n    \"x\"\n)";
    assert!(!leaks(fixture).is_empty());
    let user = "info!(\n    user = %self_asserted_user_id,\n    \"x\"\n);";
    assert!(!leaks(user).is_empty());
    let record = "Outcome {\n    payload: format!(\"{}\", attributed()),\n}";
    assert!(!leaks(record).is_empty());
    let clean = "tracing::warn!(error = %class(&e), \"x\");\nlet source_addr = 1;";
    assert!(leaks(clean).is_empty());
}

fn walk(dir: &Path, files: &mut Vec<std::path::PathBuf>) {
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
fn no_invocation_under_src_names_an_address_or_a_user() {
    let mut files = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() >= 10, "walked {} files", files.len());
    let mut all = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("read");
        for leak in leaks(&text) {
            all.push(format!("{}: {leak}", file.display()));
        }
    }
    assert!(all.is_empty(), "{all:#?}");
}
