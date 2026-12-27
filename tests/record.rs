//! `RecordAuthEvent` against a real store (stage AU5, criteria 1 to 3).
//!
//! Each check reads the table out of band, through the pool, never through
//! `ListAuthEvents` (ADR-0567's consequence: the store is proved by the store).

mod support;

use support::events::{at, count, e, fresh_id, record, FAILURE, SUCCESS};
use support::World;
use tonic::Code;

type Stored = (String, String, u8, u8, Option<String>, Option<String>);

async fn stored(w: &World, id: &str) -> Vec<Stored> {
    sqlx::query_as(
        "SELECT id, DATE_FORMAT(occurred_at, '%Y-%m-%dT%H:%i:%s.%fZ'), kind, outcome,
                self_asserted_user_id, source_addr
           FROM auth_event WHERE id = ?",
    )
    .bind(id)
    .fetch_all(&w.pool)
    .await
    .expect("read the row out of band")
}

/// Named test a, the store: `E(id1, T0, SUCCESS, "u1", "198.51.100.7")` is
/// answered with `id1`, and the row holds exactly those values.
#[tokio::test]
async fn a_recorded_event_is_stored_with_exactly_its_values() {
    let w = World::fresh("audit_db_record_a").await;
    let id1 = fresh_id();
    let answered = record(
        &w.db,
        e(&id1, at(0), SUCCESS, Some("u1"), Some("198.51.100.7")),
    )
    .await
    .expect("recorded");
    assert_eq!(answered, id1);
    assert_eq!(
        stored(&w, &id1).await,
        vec![(
            id1.clone(),
            "2026-12-01T00:00:00.000000Z".to_string(),
            1,
            1,
            Some("u1".to_string()),
            Some("198.51.100.7".to_string()),
        )]
    );
}

/// The microseconds survive, on both sides of the epoch.
#[tokio::test]
async fn occurred_at_keeps_its_microseconds() {
    let w = World::fresh("audit_db_record_micros").await;
    let id = fresh_id();
    let mut t = at(0);
    t.nanos = 123_456_000;
    record(&w.db, e(&id, t, FAILURE, None, None))
        .await
        .expect("recorded");
    assert_eq!(stored(&w, &id).await[0].1, "2026-12-01T00:00:00.123456Z");

    let old = fresh_id();
    let before_epoch = prost_types::Timestamp {
        seconds: -1,
        nanos: 500_000_000,
    };
    record(&w.db, e(&old, before_epoch, FAILURE, None, None))
        .await
        .expect("recorded");
    assert_eq!(stored(&w, &old).await[0].1, "1969-12-31T23:59:59.500000Z");
}

/// Named test b, the store: an absent user and an absent address are SQL
/// `NULL`, not `''`.
#[tokio::test]
async fn an_absent_user_and_address_are_null() {
    let w = World::fresh("audit_db_record_b").await;
    let id2 = fresh_id();
    record(&w.db, e(&id2, at(0), FAILURE, None, None))
        .await
        .expect("recorded");
    let (nulls,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM auth_event
          WHERE id = ? AND self_asserted_user_id IS NULL AND source_addr IS NULL",
    )
    .bind(&id2)
    .fetch_one(&w.pool)
    .await
    .expect("read");
    assert_eq!(nulls, 1);
}

/// The identical event again answers OK with `id1` and leaves one row; the
/// same id with another address answers `FAILED_PRECONDITION` and leaves the
/// row unchanged.
#[tokio::test]
async fn a_replay_is_ok_and_a_conflicting_replay_is_failed_precondition() {
    let w = World::fresh("audit_db_record_replay").await;
    let id1 = fresh_id();
    let event = e(&id1, at(0), SUCCESS, Some("u1"), Some("198.51.100.7"));
    record(&w.db, event.clone()).await.expect("first");
    let before = stored(&w, &id1).await;

    assert_eq!(record(&w.db, event.clone()).await.expect("replay"), id1);
    assert_eq!(stored(&w, &id1).await, before);
    assert_eq!(count(&w.pool).await, 1);

    let mut other = event.clone();
    other.source_addr = Some("192.0.2.44".to_string());
    let refused = record(&w.db, other).await.expect_err("a different row");
    assert_eq!(refused.code(), Code::FailedPrecondition, "{refused:?}");
    assert!(
        !refused.message().contains("192.0.2.44") && !refused.message().contains("198.51.100.7"),
        "the refusal names no address: {}",
        refused.message()
    );
    assert_eq!(stored(&w, &id1).await, before, "the row is unchanged");
    assert_eq!(count(&w.pool).await, 1);
}

/// Every other field differing is a conflict too: the time, the kind, the
/// outcome with its user, and an address added where there was none.
#[tokio::test]
async fn any_field_differing_is_a_conflict() {
    let w = World::fresh("audit_db_record_fields").await;
    let id = fresh_id();
    let event = e(&id, at(0), SUCCESS, Some("u1"), None);
    record(&w.db, event.clone()).await.expect("first");
    let mut later = event.clone();
    later.occurred_at = Some(at(1));
    let mut enrol = event.clone();
    enrol.kind = 2;
    let mut other_user = event.clone();
    other_user.self_asserted_user_id = Some("u2".to_string());
    let failed = e(&id, at(0), FAILURE, None, None);
    let mut with_addr = event.clone();
    with_addr.source_addr = Some("192.0.2.44".to_string());
    for variant in [later, enrol, other_user, failed, with_addr] {
        let refused = record(&w.db, variant.clone()).await.expect_err("conflict");
        assert_eq!(refused.code(), Code::FailedPrecondition, "{variant:?}");
    }
    assert_eq!(count(&w.pool).await, 1);
}
