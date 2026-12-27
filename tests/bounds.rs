//! The field rules of an `AuthEvent` (stage AU5, criteria 4 and 5; plan,
//! "Fields and bounds (`AuthEvent`)"). Each refusal is `INVALID_ARGUMENT`,
//! writes no row, and names the field but never the value.

mod support;

use prost_types::Timestamp;
use support::events::{at, count, e, fresh_id, record, FAILURE, SUCCESS};
use support::World;
use tonic::Code;
use yadgar_audit_db::pb::yadgar::audit::v1::{AuthEvent, AuthKind, AuthOutcome};

/// Every shape criterion 4 names, plus the edges of the same rules.
fn refused_shapes() -> Vec<(&'static str, AuthEvent)> {
    let id = fresh_id();
    let ok = e(&id, at(0), SUCCESS, Some("u1"), Some("198.51.100.7"));
    let with = |f: &dyn Fn(&mut AuthEvent)| {
        let mut ev = ok.clone();
        f(&mut ev);
        ev
    };
    vec![
        (
            "FAILURE with a user",
            e(&id, at(0), FAILURE, Some("u1"), None),
        ),
        ("SUCCESS with no user", e(&id, at(0), SUCCESS, None, None)),
        (
            "kind UNSPECIFIED",
            with(&|ev| ev.kind = AuthKind::Unspecified as i32),
        ),
        ("kind 3", with(&|ev| ev.kind = 3)),
        (
            "outcome UNSPECIFIED",
            with(&|ev| ev.outcome = AuthOutcome::Unspecified as i32),
        ),
        ("outcome 3", with(&|ev| ev.outcome = 3)),
        (
            "source_addr empty",
            with(&|ev| ev.source_addr = Some(String::new())),
        ),
        (
            "source_addr 10.0.0.256",
            with(&|ev| ev.source_addr = Some("10.0.0.256".to_string())),
        ),
        (
            "source_addr ::ffff:1.2.3.4x",
            with(&|ev| ev.source_addr = Some("::ffff:1.2.3.4x".to_string())),
        ),
        (
            "source_addr 2001:DB8::1 (not display form)",
            with(&|ev| ev.source_addr = Some("2001:DB8::1".to_string())),
        ),
        (
            "source_addr 2001:0db8::1 (not display form)",
            with(&|ev| ev.source_addr = Some("2001:0db8::1".to_string())),
        ),
        (
            "id off the pattern",
            with(&|ev| ev.id = "yadgar:auth-event:x".to_string()),
        ),
        (
            "id upper-case",
            with(&|ev| {
                ev.id = "yadgar:auth-event:0000000A-0000-7000-8000-00000000000B".to_string()
            }),
        ),
        ("no occurred_at", with(&|ev| ev.occurred_at = None)),
        (
            "occurred_at sub-microsecond",
            with(&|ev| {
                ev.occurred_at = Some(Timestamp {
                    seconds: 0,
                    nanos: 1,
                })
            }),
        ),
        (
            "occurred_at before 1000-01-01",
            with(&|ev| {
                ev.occurred_at = Some(Timestamp {
                    seconds: -30_610_224_001,
                    nanos: 0,
                })
            }),
        ),
        (
            "user of 161 bytes",
            with(&|ev| ev.self_asserted_user_id = Some("u".repeat(161))),
        ),
        (
            "user empty",
            with(&|ev| ev.self_asserted_user_id = Some(String::new())),
        ),
    ]
}

#[tokio::test]
async fn every_shape_off_the_field_rules_is_invalid_argument_and_writes_nothing() {
    let w = World::fresh("audit_db_bounds_refused").await;
    for (what, event) in refused_shapes() {
        let refused = record(&w.db, event.clone()).await.expect_err(what);
        assert_eq!(refused.code(), Code::InvalidArgument, "{what}: {refused:?}");
        for value in [
            "198.51.100.7",
            "10.0.0.256",
            "1.2.3.4x",
            "DB8",
            "0db8",
            "uuuuuuuu",
        ] {
            assert!(
                !refused.message().contains(value),
                "{what}: the refusal names the field, not the value: {}",
                refused.message()
            );
        }
    }
    assert_eq!(count(&w.pool).await, 0, "no refused event wrote a row");
}

/// No event at all is refused too.
#[tokio::test]
async fn a_request_with_no_event_is_invalid_argument() {
    let w = World::fresh("audit_db_bounds_no_event").await;
    let refused =
        w.db.record_auth_event_as(
            Some(yadgar_audit_db::service::CALLER.to_string()),
            tonic::Request::new(Default::default()),
        )
        .await
        .expect_err("no event");
    assert_eq!(refused.code(), Code::InvalidArgument);
    assert_eq!(count(&w.pool).await, 0);
}

/// Display form is accepted: lower-case and shortest IPv6, dotted IPv4, an
/// IPv4-mapped IPv6, and a 160-byte user. Both ends of the DATETIME range.
#[tokio::test]
async fn display_form_addresses_and_the_range_ends_are_accepted() {
    let w = World::fresh("audit_db_bounds_accepted").await;
    for addr in ["2001:db8::1", "192.0.2.44", "::ffff:1.2.3.4", "::1"] {
        record(&w.db, e(&fresh_id(), at(0), FAILURE, None, Some(addr)))
            .await
            .unwrap_or_else(|s| panic!("{addr}: {s:?}"));
    }
    let long_user = "u".repeat(160);
    record(
        &w.db,
        e(&fresh_id(), at(0), SUCCESS, Some(&long_user), None),
    )
    .await
    .expect("a 160-byte user");
    for t in [
        Timestamp {
            seconds: -30_610_224_000,
            nanos: 0,
        },
        Timestamp {
            seconds: 253_402_300_799,
            nanos: 999_999_000,
        },
    ] {
        record(&w.db, e(&fresh_id(), t, FAILURE, None, None))
            .await
            .unwrap_or_else(|s| panic!("{t:?}: {s:?}"));
    }
    assert_eq!(count(&w.pool).await, 7);
}
