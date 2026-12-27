//! The AU5 fixtures: events, the two calls as `audit` makes them, and the
//! clock (`plans/the-audit-module.md` § AU5: "`E(id, t, outcome, user, addr)`
//! is an `AuthEvent` with kind `LOGIN`. `T0` is `2026-12-01T00:00:00Z`").

use std::sync::atomic::{AtomicU64, Ordering};

use prost_types::Timestamp;
use sqlx::MySqlPool;
use tonic::{Request, Status};
use yadgar_audit_db::pb::yadgar::audit::v1::{
    AuthEvent, AuthKind, AuthOutcome, ListAuthEventsRequest, ListAuthEventsResponse,
    RecordAuthEventRequest,
};
use yadgar_audit_db::service::{AuditDb, CALLER};

/// `2026-12-01T00:00:00Z`.
pub const T0: i64 = 1_796_083_200;

pub const SUCCESS: AuthOutcome = AuthOutcome::Success;
pub const FAILURE: AuthOutcome = AuthOutcome::Failure;

/// `T0` plus `seconds`.
pub fn at(seconds: i64) -> Timestamp {
    Timestamp {
        seconds: T0 + seconds,
        nanos: 0,
    }
}

/// A fresh event id, unique in this process: the prefix, then 36 characters
/// of lower-case hex and hyphens in the UUID layout.
pub fn fresh_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(std::process::id());
    format!(
        "yadgar:auth-event:{:08x}-{:04x}-7{:03x}-8{:03x}-{:012x}",
        pid & 0xffff_ffff,
        (n >> 48) & 0xffff,
        (n >> 36) & 0xfff,
        (n >> 24) & 0xfff,
        n & 0xffff_ffff_ffff
    )
}

/// `E(id, t, outcome, user, addr)`: kind `LOGIN`.
pub fn e(
    id: &str,
    t: Timestamp,
    outcome: AuthOutcome,
    user: Option<&str>,
    addr: Option<&str>,
) -> AuthEvent {
    AuthEvent {
        id: id.to_string(),
        occurred_at: Some(t),
        kind: AuthKind::Login as i32,
        outcome: outcome as i32,
        self_asserted_user_id: user.map(str::to_string),
        source_addr: addr.map(str::to_string),
    }
}

/// `RecordAuthEvent` as `audit` calls it.
pub async fn record(db: &AuditDb, event: AuthEvent) -> Result<String, Status> {
    db.record_auth_event_as(
        Some(CALLER.to_string()),
        Request::new(RecordAuthEventRequest { event: Some(event) }),
    )
    .await
    .map(|r| r.into_inner().id)
}

/// `ListAuthEvents` as `audit` calls it.
pub async fn list(
    db: &AuditDb,
    request: ListAuthEventsRequest,
) -> Result<ListAuthEventsResponse, Status> {
    db.list_auth_events_as(Some(CALLER.to_string()), Request::new(request))
        .await
        .map(|r| r.into_inner())
}

/// The table's row count.
pub async fn count(pool: &MySqlPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM auth_event")
        .fetch_one(pool)
        .await
        .expect("count")
}

/// Insert `n` events straight into the table, `occurred_at` being the
/// engine's `NOW(6)` minus `age_seconds` minus the row's sequence number in
/// microseconds, in one statement over the sequence engine. Ids are
/// `yadgar:auth-event:<tag>-...` padded to the pattern.
pub async fn bulk(pool: &MySqlPool, tag: &str, n: u64, age_seconds: i64) {
    assert_eq!(tag.len(), 8, "the tag is eight hex characters");
    let sql = format!(
        "INSERT INTO auth_event (id, occurred_at, kind, outcome)
         SELECT CONCAT('yadgar:auth-event:{tag}-0000-7000-8000-', LOWER(LPAD(HEX(seq), 12, '0'))),
                NOW(6) - INTERVAL {age_seconds} SECOND - INTERVAL seq MICROSECOND, 1, 2
           FROM seq_1_to_{n}"
    );
    // AUDIT: every value is a number or a literal tag from the calling test.
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(pool)
        .await
        .expect("bulk insert");
}

/// Days in seconds.
pub const DAY: i64 = 86_400;
