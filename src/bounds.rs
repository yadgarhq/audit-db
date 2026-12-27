//! The field rules of an `AuthEvent`, the time conversion, and the request
//! bound on the pool (`plans/the-audit-module.md`, "Fields and bounds
//! (`AuthEvent`)" and "Request bounds").
//!
//! **A REFUSAL NAMES THE FIELD, NEVER THE VALUE.** A status message reaches
//! the caller, the telemetry status and, at TRACE, the transport's own logs.
//! The address and the user are what D72 and yaadgaar #1247 keep out of every
//! log, so no message here quotes either.
//!
//! **TIME CROSSES AS MICROSECONDS SINCE THE EPOCH.** sqlx here has neither
//! `chrono` nor `time`, so no Rust type decodes a `DATETIME`. The statements
//! convert with `TIMESTAMPADD(MICROSECOND, ?, '1970-01-01 00:00:00')` on the
//! way in and `TIMESTAMPDIFF(MICROSECOND, '1970-01-01 00:00:00', occurred_at)`
//! on the way out. A
//! `DATETIME` carries no time zone, and neither conversion reads the
//! session's, so the stored text is the UTC instant the caller sent.

use std::net::IpAddr;
use std::time::Duration;

use prost_types::Timestamp;
use sqlx::pool::PoolConnection;
use sqlx::{MySql, MySqlConnection, MySqlPool, Transaction};
use tonic::Status;
use yadgar_dial::Deadline;

use crate::pb::yadgar::audit::v1::{AuthEvent, AuthKind, AuthOutcome};
use crate::sql::status::internal;

/// `^yadgar:auth-event:[0-9a-f-]{36}$` (plan, "Fields and bounds"): the prefix
/// iam-db mints, then 36 characters of lower-case hex and hyphens.
pub const ID_PREFIX: &str = "yadgar:auth-event:";
const ID_TAIL: usize = 36; // ADR-0569-EXCEPTION(CB): the id pattern's length, a contract constant.

/// `self_asserted_user_id` is 1 to 160 bytes (plan; the column is
/// `VARCHAR(160)`).
pub const MAX_USER_BYTES: usize = 160; // ADR-0569-EXCEPTION(CB): the plan's field bound, a contract constant.

/// The first and last microsecond a `DATETIME(6)` holds:
/// `1000-01-01 00:00:00` and `9999-12-31 23:59:59.999999`. An instant outside
/// is refused here, so the engine's range error never becomes an `INTERNAL`.
pub const MIN_MICROS: i64 = -30_610_224_000 * 1_000_000; // ADR-0569-EXCEPTION(CB): the engine's DATETIME range.
pub const MAX_MICROS: i64 = 253_402_300_799 * 1_000_000 + 999_999; // ADR-0569-EXCEPTION(CB): the engine's DATETIME range.

/// One event as the table stores it: every rule below has passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub id: String,
    pub occurred_micros: i64,
    pub kind: i32,
    pub outcome: i32,
    pub user: Option<String>,
    pub source_addr: Option<String>,
}

/// A row as `record` and `list` select it: id, `occurred_at` in
/// microseconds, kind, outcome, user, address.
pub type Stored = (String, i64, u8, u8, Option<String>, Option<String>);

impl From<Stored> for Row {
    fn from((id, occurred_micros, kind, outcome, user, source_addr): Stored) -> Self {
        Row {
            id,
            occurred_micros,
            kind: i32::from(kind),
            outcome: i32::from(outcome),
            user,
            source_addr,
        }
    }
}

impl Row {
    /// The event a reader sees.
    pub fn into_event(self) -> AuthEvent {
        AuthEvent {
            id: self.id,
            occurred_at: Some(timestamp(self.occurred_micros)),
            kind: self.kind,
            outcome: self.outcome,
            self_asserted_user_id: self.user,
            source_addr: self.source_addr,
        }
    }
}

fn invalid(message: &str) -> Status {
    Status::invalid_argument(message.to_string())
}

/// Check every field rule of the plan's table and return the row to store.
pub fn event(event: Option<AuthEvent>) -> Result<Row, Status> {
    let event = event.ok_or_else(|| invalid("event is required"))?;
    id(&event.id)?;
    let occurred_micros = micros(
        event
            .occurred_at
            .as_ref()
            .ok_or_else(|| invalid("event.occurred_at is required"))?,
        "event.occurred_at",
    )?;
    kind(event.kind)?;
    outcome(event.outcome)?;
    match (
        AuthOutcome::try_from(event.outcome),
        &event.self_asserted_user_id,
    ) {
        (Ok(AuthOutcome::Success), None) => {
            return Err(invalid(
                "event.self_asserted_user_id is required when event.outcome is SUCCESS",
            ))
        }
        (Ok(AuthOutcome::Failure), Some(_)) => {
            return Err(invalid(
                "event.self_asserted_user_id must be absent when event.outcome is FAILURE",
            ))
        }
        (_, Some(user)) => self::user(user, "event.self_asserted_user_id")?,
        _ => {}
    }
    if let Some(addr) = &event.source_addr {
        source_addr(addr, "event.source_addr")?;
    }
    Ok(Row {
        id: event.id,
        occurred_micros,
        kind: event.kind,
        outcome: event.outcome,
        user: event.self_asserted_user_id,
        source_addr: event.source_addr,
    })
}

/// The id pattern.
pub fn id(id: &str) -> Result<(), Status> {
    let tail = id.strip_prefix(ID_PREFIX).unwrap_or("");
    let shaped = tail.len() == ID_TAIL
        && tail
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-');
    if shaped {
        Ok(())
    } else {
        Err(invalid(
            "event.id must match ^yadgar:auth-event:[0-9a-f-]{36}$",
        ))
    }
}

/// `LOGIN` or `ENROL`; `UNSPECIFIED` and any unknown number are refused.
fn kind(kind: i32) -> Result<(), Status> {
    match AuthKind::try_from(kind) {
        Ok(AuthKind::Login | AuthKind::Enrol) => Ok(()),
        _ => Err(invalid("event.kind must be LOGIN or ENROL")),
    }
}

/// `SUCCESS` or `FAILURE`; `UNSPECIFIED` and any unknown number are refused.
pub fn outcome(outcome: i32) -> Result<(), Status> {
    match AuthOutcome::try_from(outcome) {
        Ok(AuthOutcome::Success | AuthOutcome::Failure) => Ok(()),
        _ => Err(invalid("outcome must be SUCCESS or FAILURE")),
    }
}

/// 1 to [`MAX_USER_BYTES`] bytes.
pub fn user(user: &str, field: &str) -> Result<(), Status> {
    if (1..=MAX_USER_BYTES).contains(&user.len()) {
        Ok(())
    } else {
        Err(invalid(&format!(
            "{field} must be 1 to {MAX_USER_BYTES} bytes"
        )))
    }
}

/// An address in Rust `IpAddr` display form: parsing it and rendering it
/// again yields the same text. So `""`, `10.0.0.256` and `2001:DB8::1` are
/// refused, and `2001:db8::1` is accepted.
pub fn source_addr(addr: &str, field: &str) -> Result<(), Status> {
    match addr.parse::<IpAddr>() {
        Ok(ip) if ip.to_string() == addr => Ok(()),
        _ => Err(invalid(&format!(
            "{field} must be an IPv4 or IPv6 address in display form (lower-case, \
             shortest), never empty"
        ))),
    }
}

/// A `Timestamp` as microseconds since the epoch, inside the `DATETIME(6)`
/// range.
///
/// **SUB-MICROSECOND PRECISION IS REFUSED, NOT TRUNCATED.** The column holds
/// microseconds. Truncating would store an instant the caller did not send,
/// and a replay of the same event would then compare unequal to its own row.
/// iam-db mints `occurred_at` with `NOW(6)`, which is whole microseconds.
pub fn micros(ts: &Timestamp, field: &str) -> Result<i64, Status> {
    if !(0..1_000_000_000).contains(&ts.nanos) || ts.nanos % 1000 != 0 {
        return Err(invalid(&format!(
            "{field} must have nanos in 0..1000000000 and in whole microseconds"
        )));
    }
    let micros = ts
        .seconds
        .checked_mul(1_000_000)
        .and_then(|m| m.checked_add(i64::from(ts.nanos / 1000)))
        .filter(|m| (MIN_MICROS..=MAX_MICROS).contains(m));
    micros.ok_or_else(|| {
        invalid(&format!(
            "{field} must lie between 1000-01-01 and 9999-12-31 (the DATETIME range)"
        ))
    })
}

/// Microseconds since the epoch as a `Timestamp`.
pub fn timestamp(micros: i64) -> Timestamp {
    Timestamp {
        seconds: micros.div_euclid(1_000_000),
        nanos: (micros.rem_euclid(1_000_000) * 1000) as i32,
    }
}

// ── THE REQUEST BOUND (ADR-1019; plan, "Request bounds") ────────────────────
//
// Ported from task-db `src/txn.rs`. `database.acquireTimeoutSeconds` is a
// CEILING, not the bound: `acquire` waits `min(ceiling, remaining -
// DEADLINE_MARGIN)`, which is `Deadline::bound`. A caller with 300 ms left gets
// `DEADLINE_EXCEEDED` from this module, recorded on its own telemetry, instead
// of being dropped by tonic with nothing said.

/// One connection out of `pool`, waited for no longer than the caller can
/// still use it.
///
/// When the caller's deadline does not bind (none was sent, or more remains
/// than the ceiling), the acquire is sqlx's own, with its own timeout, and a
/// pool that stays full answers `UNAVAILABLE`. Wrapping that case too would
/// race two equal timers and make the status a coin toss.
pub async fn acquire(pool: &MySqlPool, deadline: Deadline) -> Result<Held, Status> {
    let ceiling = pool.options().get_acquire_timeout();
    let bound = deadline.bound(ceiling);
    let conn = if bound >= ceiling {
        pool.acquire().await.map_err(internal)?
    } else if bound.is_zero() {
        return Err(spent(bound));
    } else {
        match tokio::time::timeout(bound, pool.acquire()).await {
            Ok(conn) => conn.map_err(internal)?,
            Err(_) => return Err(spent(bound)),
        }
    };
    Ok(Held { conn, armed: false })
}

fn spent(waited: Duration) -> Status {
    tracing::warn!(
        waited_ms = waited.as_millis() as u64,
        "audit-db pool acquire outlived the caller's deadline"
    );
    Status::deadline_exceeded("the caller's deadline passed before a connection was free")
}

/// A pooled connection that is closed, not returned, if it is dropped while
/// the one-shot isolation level or the `BEGIN` it sent has not answered.
///
/// sqlx counts a transaction only after `BEGIN`'s answer is read, and a
/// `Transaction` dropped at depth zero queues no `ROLLBACK`. A handler future
/// that tonic drops at the deadline in that span would hand the next borrower a
/// connection inside a transaction sqlx believes is idle (task-db
/// `src/txn.rs`, measured there). A `SET TRANSACTION` with no `BEGIN` after it
/// leaves the level pending for the next borrower's transaction. Both spans
/// are armed.
pub struct Held {
    conn: PoolConnection<MySql>,
    armed: bool,
}

impl Held {
    /// `SET TRANSACTION ISOLATION LEVEL READ COMMITTED`, then `BEGIN`.
    ///
    /// The level is set for the next transaction only, never the `SESSION`
    /// (ADR-0513), so the connection goes back to the pool with the engine's
    /// default. Left armed on an error: a failed step says nothing certain
    /// about the session, and a closed connection costs one reconnect.
    pub async fn begin_read_committed(&mut self) -> Result<Transaction<'_, MySql>, Status> {
        self.armed = true;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *self.conn)
            .await
            .map_err(internal)?;
        let tx = sqlx::Acquire::begin(&mut self.conn)
            .await
            .map_err(internal)?;
        self.armed = false;
        Ok(tx)
    }

    /// The connection, for a statement outside any transaction.
    pub fn conn(&mut self) -> &mut MySqlConnection {
        &mut self.conn
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.armed {
            tracing::warn!("audit-db closed a connection whose isolation or BEGIN never answered");
            self.conn.close_on_drop();
        }
    }
}

#[cfg(test)]
mod tests;
