//! Recorders racing one id, and how the engine's contention errors map
//! (stage AU5, criterion 6; ADR-1616, ADR-1852).

mod support;

use std::sync::Arc;

use support::events::{at, e, fresh_id, record, SUCCESS};
use support::World;
use tonic::Code;
use yadgar_audit_db::sql::status::{internal, DEADLOCK};

/// Four recorders race the same id with the same event in four connections
/// behind a barrier, for six rounds with a fresh id per round (task-db
/// `tests/concurrency.rs:100-140`). All four answer OK and one row exists
/// per round.
///
/// THE BARRIER AND THE ROUNDS ARE THE TEST. The barrier releases the four
/// `INSERT`s against one absent key together; three of them wait on the
/// winner's lock and then meet 1062. Each loser then holds a shared lock on
/// the stored row, and a read that upgraded it (`FOR UPDATE`, or `ON
/// DUPLICATE KEY UPDATE`) would cycle two losers into 1213. The plain read
/// takes no lock. Six rounds, so one lucky interleaving cannot carry it.
///
/// AND NO DEADLOCK HAPPENED AT ALL. ADR-1616's retry would absorb a 1213 and
/// still answer OK, so "all four answer OK" alone cannot tell the plain read
/// from `FOR UPDATE` (measured: that mutant passes the OK assertions). The
/// engine's own `Innodb_deadlocks` counter must not move across the race.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_recorders_racing_one_id_all_answer_ok_and_store_one_row() {
    const RACERS: usize = 4;
    let w = Arc::new(World::fresh("audit_db_concurrency_race").await);
    let deadlocks_before = deadlocks(&w.pool).await;
    for round in 0..6 {
        let id = fresh_id();
        let event = e(&id, at(round), SUCCESS, Some("u1"), Some("198.51.100.7"));
        let gate = Arc::new(tokio::sync::Barrier::new(RACERS));
        let racers: Vec<_> = (0..RACERS)
            .map(|_| {
                let w = Arc::clone(&w);
                let gate = Arc::clone(&gate);
                let event = event.clone();
                tokio::spawn(async move {
                    gate.wait().await;
                    record(&w.db, event).await
                })
            })
            .collect();
        for racer in racers {
            let answer = racer.await.expect("join");
            assert_eq!(
                answer.unwrap_or_else(|s| panic!("round {round}: every racer answers OK: {s:?}")),
                id
            );
        }
        let (rows,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM auth_event WHERE id = ?")
            .bind(&id)
            .fetch_one(&w.pool)
            .await
            .expect("count");
        assert_eq!(rows, 1, "round {round}");
    }
    assert_eq!(
        deadlocks(&w.pool).await,
        deadlocks_before,
        "the race deadlocked inside the engine; the retry only hid it"
    );
}

/// The engine's count of deadlocks it detected since it started.
async fn deadlocks(pool: &sqlx::MySqlPool) -> u64 {
    let (_, value): (String, String) = sqlx::query_as("SHOW GLOBAL STATUS LIKE 'Innodb_deadlocks'")
        .fetch_one(pool)
        .await
        .expect("status");
    value.parse().expect("a count")
}

/// The engine's own errors, raised with `SIGNAL` so the classification under
/// test is the one a real deadlock takes: 1213 is the internal retry marker,
/// 1205 is `UNAVAILABLE` at once, and any other engine error is an opaque
/// `INTERNAL` that quotes nothing of the engine's message.
#[tokio::test]
async fn the_engines_contention_errors_map_as_adr_1616_rules() {
    let w = World::fresh("audit_db_concurrency_map").await;
    let raise = |sql: &'static str| {
        let pool = w.pool.clone();
        async move {
            sqlx::raw_sql(sql)
                .execute(&pool)
                .await
                .expect_err("the SIGNAL raises")
        }
    };
    let deadlock = internal(
        raise("SIGNAL SQLSTATE '40001' SET MYSQL_ERRNO = 1213, MESSAGE_TEXT = 'deadlock 198.51.100.7'")
            .await,
    );
    assert_eq!(deadlock.code(), Code::Aborted);
    assert_eq!(deadlock.message(), DEADLOCK);

    // 1020 (`ER_CHECKREAD`, a locking read of a row changed after this
    // transaction's snapshot) is the same retryable conflict as 1213, from
    // `yadgar-store` v0.9.3 (yaadgaar 1430).
    let snapshot = internal(
        raise(
            "SIGNAL SQLSTATE 'HY000' SET MYSQL_ERRNO = 1020, MESSAGE_TEXT = 'changed 198.51.100.7'",
        )
        .await,
    );
    assert_eq!(snapshot.code(), Code::Aborted);
    assert_eq!(snapshot.message(), DEADLOCK);

    let wait = internal(
        raise("SIGNAL SQLSTATE 'HY000' SET MYSQL_ERRNO = 1205, MESSAGE_TEXT = 'wait 198.51.100.7'")
            .await,
    );
    assert_eq!(wait.code(), Code::Unavailable);
    assert!(!wait.message().contains("198.51.100.7"));

    let other = internal(
        raise(
            "SIGNAL SQLSTATE '45000' SET MYSQL_ERRNO = 1644, MESSAGE_TEXT = 'other 198.51.100.7'",
        )
        .await,
    );
    assert_eq!(other.code(), Code::Internal);
    assert_eq!(other.message(), "storage error");
}
