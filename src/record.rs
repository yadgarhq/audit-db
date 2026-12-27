//! `RecordAuthEvent`: one primary-key `INSERT`, with no read before it
//! (`plans/the-audit-module.md`, Behaviour (`audit-db`); ADR-1852).
//!
//! **THE INSERT IS THE CLAIM.** ADR-1852 puts the claim and the row lock
//! before any plain `SELECT` in a write transaction. Here the `INSERT` on the
//! primary key is that claim: it either writes the row or, on 1062, leaves this
//! transaction holding the shared lock the duplicate check took on the stored
//! row. Only then does a plain `SELECT` read the stored row, to compare.
//!
//! **THE READ AFTER 1062 IS PLAIN, NEVER `FOR UPDATE`, NEVER `ON DUPLICATE KEY
//! UPDATE`.** Every loser of a duplicate-key race holds that shared lock, and
//! two losers upgrading it to exclusive cycle into 1213 (measured in iam-db
//! `src/service/key_identity.rs:137-150`, 10 runs in 10; plan, Behaviour). A
//! plain read takes no lock at READ COMMITTED.
//!
//! **READ COMMITTED (ADR-0513).** The loser's `INSERT` waits for the winner's
//! commit, then fails with 1062. At READ COMMITTED its plain read is a fresh
//! snapshot and sees the committed row. At REPEATABLE READ the snapshot could
//! predate the winner's commit and find nothing. `tests/concurrency.rs` races
//! four recorders on one id for six rounds.
//!
//! A replay with the same row answers OK with the id: delivery is at least
//! once, keyed by the id (ADR-1697). A replay with any field different answers
//! `FAILED_PRECONDITION` and changes nothing. `recorded_at` is this engine's
//! clock and is not compared.

use sqlx::{MySqlConnection, MySqlPool};
use tonic::Status;
use yadgar_dial::Deadline;

use crate::bounds::{self, Row, Stored};
use crate::pb::yadgar::audit::v1::{RecordAuthEventRequest, RecordAuthEventResponse};
use crate::sql::status::{duplicate, internal, retrying};

/// Validate the event, then store it once (ADR-1616 retries on 1213).
pub async fn record(
    pool: &MySqlPool,
    deadline: Deadline,
    request: RecordAuthEventRequest,
) -> Result<RecordAuthEventResponse, Status> {
    let row = bounds::event(request.event)?;
    retrying(|| attempt(pool, deadline, &row)).await?;
    Ok(RecordAuthEventResponse { id: row.id })
}

/// One transaction: the `INSERT`, and on 1062 the plain read and the compare.
async fn attempt(pool: &MySqlPool, deadline: Deadline, row: &Row) -> Result<(), Status> {
    let mut held = bounds::acquire(pool, deadline).await?;
    let mut tx = held.begin_read_committed().await?;
    match insert(&mut tx, row).await {
        Ok(()) => {}
        Err(e) if duplicate(&e) => {
            let stored = stored(&mut tx, &row.id).await.map_err(internal)?;
            tx.commit().await.map_err(internal)?;
            return match stored {
                Some(stored) if stored == *row => Ok(()),
                Some(_) => Err(Status::failed_precondition(
                    "event.id is already recorded with different fields; the stored \
                     event is unchanged",
                )),
                // The id was there at the INSERT and gone at the read: the
                // sweep deleted it in between. The caller's retry writes it.
                None => Err(Status::unavailable(
                    "event.id was deleted while this call read it: retry",
                )),
            };
        }
        Err(e) => return Err(internal(e)),
    }
    tx.commit().await.map_err(internal)
}

async fn insert(conn: &mut MySqlConnection, row: &Row) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO auth_event
             (id, occurred_at, kind, outcome, self_asserted_user_id, source_addr)
         VALUES (?, TIMESTAMPADD(MICROSECOND, ?, '1970-01-01 00:00:00'), ?, ?, ?, ?)",
    )
    .bind(&row.id)
    .bind(row.occurred_micros)
    .bind(row.kind)
    .bind(row.outcome)
    .bind(&row.user)
    .bind(&row.source_addr)
    .execute(conn)
    .await
    .map(|_| ())
}

/// The stored row for `id`, by a plain read.
async fn stored(conn: &mut MySqlConnection, id: &str) -> Result<Option<Row>, sqlx::Error> {
    let found: Option<Stored> = sqlx::query_as(
        "SELECT id, TIMESTAMPDIFF(MICROSECOND, '1970-01-01 00:00:00', occurred_at), kind,
                    outcome, self_asserted_user_id, source_addr
               FROM auth_event WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?;
    Ok(found.map(Row::from))
}
