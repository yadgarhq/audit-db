//! The retention sweep: the statement and the spec, and nothing else
//! (`plans/the-audit-module.md`, Behaviour (`audit-db`), "Retention"; ADR-1721).
//!
//! The loop, the isolation, the retry, the metrics and the shutdown are the
//! shared `yadgar-sweep` crate's: a pass on boot, then one every [`INTERVAL`]
//! after the last ends; one READ COMMITTED transaction per batch, so a batch
//! takes no gap lock and holds no concurrent record; a pass stops at a short
//! batch or at [`BATCH_CAP`] batches. This file supplies what the crate cannot
//! know: the table, the index, and the window. It holds no loop, no sleep and
//! no retry of its own (`tests/sweep_crate.rs`).
//!
//! **WHAT IS DELETED.** An event whose `occurred_at` is older than
//! `retention.days` before the engine's `NOW()`, read once per pass. It is the
//! only delete an audit row has (D25: no `deleted_at`, no erasure). Every
//! replica sweeps: the delete is idempotent and needs no lease (ADR-1722
//! BGQ10).
//!
//! **THE CUTOFF IS THE SESSION'S `NOW()`, AND THE SESSION IS UTC.** The crate
//! reads `NOW() - INTERVAL ? DAY`, and sqlx opens every MySQL connection with
//! `time_zone = '+00:00'`, the zone `occurred_at` is stored in
//! (`src/bounds.rs`).

use std::future::Future;
use std::time::Duration;

use sqlx::{MySqlConnection, MySqlPool};
use tokio::task::JoinHandle;
use yadgar_sweep::{Batch, BatchFuture, Cutoff, SpecError, SweepSpec};

/// The `module` and `kind` that name the metrics:
/// `yadgar_auditdb_auth_events_deleted_total`,
/// `yadgar_auditdb_auth_event_sweep_total{outcome}` and
/// `yadgar_auditdb_auth_event_sweep_last_success_timestamp_seconds`.
pub const MODULE: &str = "auditdb";
pub const KIND: &str = "auth_event";

/// Rows one batch deletes at most.
pub const BATCH_SIZE: u32 = 1000; // ADR-0569-EXCEPTION(CB): plan AU5 contract constant.
/// Batches one pass runs at most; the next pass resumes.
pub const BATCH_CAP: u32 = 100; // ADR-0569-EXCEPTION(CB): plan AU5 contract constant.
/// The wait between the end of one pass and the start of the next.
pub const INTERVAL: Duration = Duration::from_secs(3600); // ADR-0569-EXCEPTION(CB): plan AU5 contract constant.

/// The batch statement. `FORCE INDEX` names migration 1's
/// `(occurred_at, id)` index, as task-db's claim sweep names its own: the
/// optimizer does not pick a range index for a `DELETE ... ORDER BY ... LIMIT`
/// reliably, and a table scan would lock every old row rather than 1,000.
pub const STATEMENT: &str = "DELETE FROM auth_event FORCE INDEX (ix_auth_event_occurred) \
     WHERE occurred_at < ? ORDER BY occurred_at LIMIT ?";

/// The sweep's spec, with the window from `retention.days`.
pub fn spec(retention_days: u32) -> Result<SweepSpec, SpecError> {
    SweepSpec::new(
        MODULE,
        KIND,
        retention_days,
        BATCH_SIZE,
        BATCH_CAP,
        INTERVAL,
    )
}

/// Delete up to `limit` events older than `cutoff`, the engine's
/// `YYYY-MM-DD hh:mm:ss` text, on `conn`. An event AT the cutoff stays.
pub async fn delete_older(
    conn: &mut MySqlConnection,
    cutoff: &str,
    limit: u32,
) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(STATEMENT)
        .bind(cutoff)
        .bind(limit)
        .execute(conn)
        .await?;
    Ok(done.rows_affected())
}

/// One batch of the crate's pass.
///
/// A range `DELETE` with `LIMIT` deletes `limit` rows while that many old rows
/// exist, so a short batch means none is left (the crate's `Batch` contract).
pub struct AuthEventBatch;

impl Batch for AuthEventBatch {
    fn run<'a>(
        &'a self,
        conn: &'a mut MySqlConnection,
        cutoff: &'a Cutoff,
        limit: u32,
    ) -> BatchFuture<'a> {
        Box::pin(delete_older(conn, cutoff.as_str(), limit))
    }
}

/// Hand the spec and the batch to the crate's loop. Call it after the
/// migrations: the first pass starts at once.
pub fn start<S>(
    pool: MySqlPool,
    retention_days: u32,
    shutdown: S,
) -> Result<JoinHandle<()>, SpecError>
where
    S: Future<Output = ()> + Send + 'static,
{
    Ok(yadgar_sweep::spawn(
        pool,
        spec(retention_days)?,
        AuthEventBatch,
        shutdown,
    ))
}
