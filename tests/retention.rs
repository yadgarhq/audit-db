//! The retention sweep (stage AU5, criteria 10 to 12, and the cut-off
//! boundary). Each test runs one pass through the crate's own `run_pass`,
//! the function its loop calls on boot and then every interval, with this
//! store's spec and batch.

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sqlx::mysql::MySqlPoolOptions;
use sqlx::{Executor, MySqlPool};
use support::events::{bulk, count, e, fresh_id, record, DAY, FAILURE, T0};
use support::World;
use yadgar_audit_db::retention::{self, AuthEventBatch, BATCH_CAP, BATCH_SIZE, INTERVAL};
use yadgar_sweep::{run_pass, HookFn, Hooks, Outcome};

#[test]
fn the_constants_are_the_plans() {
    assert_eq!(BATCH_SIZE, 1000);
    assert_eq!(BATCH_CAP, 100);
    assert_eq!(INTERVAL, Duration::from_secs(3600));
    let spec = retention::spec(90).expect("spec");
    assert_eq!(
        (spec.retention_days(), spec.batch_size(), spec.batch_cap()),
        (90, 1000, 100)
    );
}

/// `retention.days` 90; 2,500 events older than 90 days and 3 newer. One pass
/// leaves exactly the 3, in 3 `DELETE`s of at most 1,000 rows each.
#[tokio::test]
async fn a_pass_deletes_every_expired_event_in_batches_of_at_most_1000() {
    let w = World::fresh("audit_db_retention_batches").await;
    bulk(&w.pool, "0000a001", 2500, 91 * DAY).await;
    bulk(&w.pool, "0000a002", 3, 89 * DAY).await;

    let remaining = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&remaining);
    let pool = w.pool.clone();
    let after_batch: HookFn = Arc::new(move || {
        let seen = Arc::clone(&seen);
        let pool = pool.clone();
        Box::pin(async move {
            let left = count(&pool).await;
            seen.lock().expect("seen").push(left);
        })
    });
    let spec = retention::spec(90)
        .expect("spec")
        .with_hooks(Hooks::new().after_batch(after_batch));
    let report = run_pass(&w.pool, &spec, &AuthEventBatch).await;

    assert_eq!(report.outcome, Outcome::Ok);
    assert_eq!(report.deleted, 2500);
    assert_eq!(report.batches, 3, "3 DELETE statements");
    assert_eq!(report.attempts, 3);
    assert_eq!(
        *remaining.lock().expect("seen"),
        vec![1503, 503, 3],
        "1,000, 1,000 and 500 rows per statement"
    );
    assert_eq!(count(&w.pool).await, 3);
    let (newest_kept,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM auth_event WHERE id LIKE 'yadgar:auth-event:0000a002-%'",
    )
    .fetch_one(&w.pool)
    .await
    .expect("count");
    assert_eq!(newest_kept, 3, "the 3 newer events are the ones kept");
}

/// 150,000 expired rows: one pass stops after 100 batches, and 50,000 rows
/// remain for the next pass.
#[tokio::test]
async fn a_pass_stops_after_100_batches() {
    let w = World::fresh("audit_db_retention_cap").await;
    bulk(&w.pool, "0000b001", 150_000, 91 * DAY).await;
    let spec = retention::spec(90).expect("spec");
    let report = run_pass(&w.pool, &spec, &AuthEventBatch).await;
    assert_eq!(report.outcome, Outcome::Capped);
    assert_eq!(report.batches, 100);
    assert_eq!(report.deleted, 100_000);
    assert_eq!(count(&w.pool).await, 50_000);

    let next = run_pass(&w.pool, &spec, &AuthEventBatch).await;
    assert_eq!(next.outcome, Outcome::Ok);
    assert_eq!(count(&w.pool).await, 0, "the next pass finishes the rest");
}

/// 1,000 expired rows and no newer one. While a batch is held open after its
/// `DELETE`, a `RecordAuthEvent` of a new event commits within 1 s.
///
/// THE BATCH HELD IS THE ONE THAT REACHES THE END OF THE INDEX. Measured on
/// MariaDB 11.8.9 at REPEATABLE READ: a `DELETE ... LIMIT 1000` over exactly
/// 1,000 old rows stops at its 1,000th row and locks no supremum, so the
/// concurrent insert is not blocked; over 999 rows it scans to the end, locks
/// the supremum, and the insert waits into 1205. So the 1,000-row case holds
/// the pass's SECOND batch (it finds nothing and scans to the end), and the
/// 999-row case holds the first. At READ COMMITTED neither batch takes a gap
/// lock.
async fn a_held_batch_lets_a_record_commit(name: &str, rows: u64, hold_on: usize) {
    let w = Arc::new(World::fresh(name).await);
    bulk(&w.pool, "0000c001", rows, 91 * DAY).await;

    let (held_tx, held_rx) = tokio::sync::oneshot::channel::<()>();
    let held_tx = Arc::new(Mutex::new(Some(held_tx)));
    let calls = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Notify::new());
    let hold: HookFn = {
        let release = Arc::clone(&release);
        Arc::new(move || {
            let release = Arc::clone(&release);
            let this = calls.fetch_add(1, Ordering::SeqCst) + 1;
            let held_tx = if this == hold_on {
                held_tx.lock().expect("held").take()
            } else {
                None
            };
            Box::pin(async move {
                if let Some(tx) = held_tx {
                    let _ = tx.send(());
                    let _ = tokio::time::timeout(Duration::from_secs(10), release.notified()).await;
                }
            })
        })
    };
    let spec = retention::spec(90)
        .expect("spec")
        .with_hooks(Hooks::new().after_statement(hold));
    let pool = w.pool.clone();
    let pass = tokio::spawn(async move { run_pass(&pool, &spec, &AuthEventBatch).await });
    held_rx.await.expect("the batch reached its hold");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;
    let fresh = e(
        &fresh_id(),
        prost_types::Timestamp {
            seconds: now,
            nanos: 0,
        },
        FAILURE,
        None,
        None,
    );
    let started = std::time::Instant::now();
    let recorded = tokio::time::timeout(Duration::from_secs(1), record(&w.db, fresh)).await;
    let waited = started.elapsed();
    release.notify_one();
    let report = pass.await.expect("join");

    recorded
        .unwrap_or_else(|_| panic!("the record waited {waited:?} on the held batch"))
        .expect("recorded");
    assert_eq!(report.deleted, rows);
    assert_eq!(report.batches as usize, hold_on);
    assert_eq!(count(&w.pool).await, 1, "the new event alone remains");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_batch_over_1000_expired_rows_does_not_block_a_record() {
    a_held_batch_lets_a_record_commit("audit_db_retention_supremum", 1000, 2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_short_batch_does_not_block_a_record() {
    a_held_batch_lets_a_record_commit("audit_db_retention_supremum_short", 999, 1).await;
}

/// A pool whose every connection reads `NOW()` as `T0`, so the cutoff a pass
/// reads is exactly `T0 - 90 days`.
async fn frozen_at_t0(pool: &MySqlPool) -> MySqlPool {
    MySqlPoolOptions::new()
        .max_connections(2)
        .after_connect(|conn, _| {
            Box::pin(async move {
                conn.execute(sqlx::AssertSqlSafe(format!("SET timestamp = {T0}")))
                    .await
                    .map(|_| ())
            })
        })
        .connect_with((*pool.connect_options()).clone())
        .await
        .expect("frozen pool")
}

/// THE CUT-OFF BOUNDARY. With the engine's clock at `T0`, a pass deletes the
/// event 1 microsecond older than `T0 - 90 days` and the one a day older, and
/// keeps the event AT the cutoff, 1 microsecond newer, and a day newer.
#[tokio::test]
async fn the_cutoff_is_exactly_retention_days_before_now_and_exclusive() {
    let w = World::fresh("audit_db_retention_boundary").await;
    let frozen = frozen_at_t0(&w.pool).await;
    let (now,): (String,) = sqlx::query_as("SELECT DATE_FORMAT(NOW(6), '%Y-%m-%d %H:%i:%s.%f')")
        .fetch_one(&frozen)
        .await
        .expect("now");
    assert_eq!(
        now, "2026-12-01 00:00:00.000000",
        "the clock is frozen at T0"
    );

    // 2026-12-01 minus 90 days is 2026-09-02.
    let rows = [
        ("0000d001", "2026-09-02 00:00:00.000000", true),
        ("0000d002", "2026-09-01 23:59:59.999999", false),
        ("0000d003", "2026-09-02 00:00:00.000001", true),
        ("0000d004", "2026-09-01 00:00:00.000000", false),
        ("0000d005", "2026-09-03 00:00:00.000000", true),
    ];
    for (tag, at, _) in rows {
        sqlx::query(
            "INSERT INTO auth_event (id, occurred_at, kind, outcome)
             VALUES (CONCAT('yadgar:auth-event:', ?, '-0000-7000-8000-000000000001'), ?, 1, 2)",
        )
        .bind(tag)
        .bind(at)
        .execute(&w.pool)
        .await
        .expect("insert");
    }
    let report = run_pass(
        &frozen,
        &retention::spec(90).expect("spec"),
        &AuthEventBatch,
    )
    .await;
    assert_eq!(report.outcome, Outcome::Ok);
    for (tag, at, kept) in rows {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM auth_event WHERE id LIKE ?")
            .bind(format!("yadgar:auth-event:{tag}-%"))
            .fetch_one(&w.pool)
            .await
            .expect("count");
        assert_eq!(
            n == 1,
            kept,
            "the event at {at} is {}",
            if kept { "kept" } else { "deleted" }
        );
    }
    assert_eq!(report.deleted, 2);
}

/// The statement reads the `(occurred_at, id)` index as a range, so a batch
/// locks the rows it deletes and not the table.
#[tokio::test]
async fn the_batch_statement_is_a_range_scan_on_the_occurred_index() {
    let w = World::fresh("audit_db_retention_explain").await;
    bulk(&w.pool, "0000e001", 2000, 91 * DAY).await;
    let explained = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "EXPLAIN {}",
        retention::STATEMENT
            .replacen('?', "'2026-09-02 00:00:00'", 1)
            .replacen('?', "1000", 1)
    )))
    .fetch_all(&w.pool)
    .await
    .expect("explain");
    use sqlx::Row;
    let row = &explained[0];
    let kind: String = row.try_get("type").expect("type");
    let key: Option<String> = row.try_get("key").expect("key");
    assert_eq!(kind, "range");
    assert_eq!(key.as_deref(), Some("ix_auth_event_occurred"));
}
