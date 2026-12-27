//! How an engine error becomes a status (ADR-1616).
//!
//! An engine error is never returned to the caller verbatim, AND IT IS NEVER
//! LOGGED VERBATIM. Its message can quote row content: a duplicate entry names
//! its key, and a failed insert can name the value it refused. This store holds
//! addresses and user ids, which D72 and yaadgaar #1247 keep out of every log.
//! So a log line carries the error's class (the engine's number, or the sqlx
//! variant) and nothing else, as the `yadgar-sweep` crate logs its own.
//!
//! The classes a caller can act on:
//!
//! - **1213, a deadlock**, answers the internal marker [`DEADLOCK`] as
//!   `ABORTED`, which never reaches the wire: [`retrying`] runs the whole
//!   transaction again, [`DEADLOCK_RETRIES`] more times at most, and then
//!   answers `UNAVAILABLE`.
//! - **1205, a lock wait timeout**, answers `UNAVAILABLE` at once, with no
//!   retry.
//! - **A pool with nothing to hand out** (`PoolTimedOut`) answers
//!   `UNAVAILABLE`.
//!
//! The classification is `yadgar_store::sqlstate::classify`, made once for the
//! estate, never a match on numbers here.

use sqlx::mysql::MySqlDatabaseError;
use tonic::Status;
use yadgar_store::sqlstate::{classify, Contention};

pub use yadgar_store::sqlstate::DEADLOCK_RETRIES;

/// MariaDB `ER_DUP_ENTRY`: the event id is already stored.
pub const DUPLICATE_KEY: u16 = 1062; // ADR-0569-EXCEPTION(CC): an engine error number.

/// The message of the internal deadlock marker. [`retrying`] matches it, and
/// nothing outside this module sees it.
pub const DEADLOCK: &str = "the transaction deadlocked: retried inside audit-db";

/// The error's class, safe to log: the engine's number or the sqlx variant.
pub fn class(e: &sqlx::Error) -> String {
    match e {
        sqlx::Error::Database(db) => match db.try_downcast_ref::<MySqlDatabaseError>() {
            Some(my) => format!("engine error {}", my.number()),
            None => "engine error".to_string(),
        },
        sqlx::Error::PoolTimedOut => "pool timed out".to_string(),
        sqlx::Error::PoolClosed => "pool closed".to_string(),
        sqlx::Error::Io(_) => "io".to_string(),
        sqlx::Error::Tls(_) => "tls".to_string(),
        sqlx::Error::Protocol(_) => "protocol".to_string(),
        sqlx::Error::RowNotFound => "row not found".to_string(),
        sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_) => "decode".to_string(),
        _ => "other".to_string(),
    }
}

/// Whether `e` is the duplicate-key error on the event id.
pub fn duplicate(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|db| db.try_downcast_ref::<MySqlDatabaseError>())
        .is_some_and(|my| my.number() == DUPLICATE_KEY)
}

/// An engine error as the status the caller gets.
pub fn internal(e: sqlx::Error) -> Status {
    let class = class(&e);
    if matches!(e, sqlx::Error::PoolTimedOut) {
        tracing::warn!(error = %class, "audit-db pool exhausted; the caller may retry");
        return Status::unavailable("no connection was free in time: retry");
    }
    let (status, retried) = match classify(&e) {
        Some(Contention::Deadlock) => (Status::aborted(DEADLOCK), true),
        Some(Contention::LockTimeout) => (
            Status::unavailable("a row this call needs was held too long: retry"),
            false,
        ),
        _ => {
            tracing::error!(error = %class, "audit-db engine error");
            return Status::internal("storage error");
        }
    };
    tracing::warn!(error = %class, retried, "audit-db lock contention");
    status
}

/// Run `attempt` again while it answers the deadlock marker:
/// [`DEADLOCK_RETRIES`] retries at most, then `UNAVAILABLE` (ADR-1616: "a
/// 1213 retries 3 times inside the deadline, then UNAVAILABLE").
///
/// Each attempt acquires and begins afresh inside the same caller deadline:
/// `bounds::acquire` bounds every wait by what remains of it, so a retry never
/// outlives the caller (ADR-1019). Any other answer, 1205's `UNAVAILABLE`
/// included, returns at once.
pub async fn retrying<T, F, Fut>(mut attempt: F) -> Result<T, Status>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, Status>>,
{
    for _ in 0..DEADLOCK_RETRIES {
        match attempt().await {
            Err(status) if deadlocked(&status) => continue,
            answer => return answer,
        }
    }
    match attempt().await {
        Err(status) if deadlocked(&status) => Err(Status::unavailable(
            "the call deadlocked on every attempt audit-db made: retry",
        )),
        answer => answer,
    }
}

fn deadlocked(status: &Status) -> bool {
    status.code() == tonic::Code::Aborted && status.message() == DEADLOCK
}

#[cfg(test)]
mod tests;
