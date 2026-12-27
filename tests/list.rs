//! `ListAuthEvents` (stage AU5, criteria 7 to 9): pages, the token and the
//! filters.

mod support;

use std::collections::HashSet;

use support::events::{at, e, fresh_id, list, record, FAILURE, SUCCESS};
use support::World;
use tonic::Code;
use yadgar_audit_db::pb::yadgar::audit::v1::ListAuthEventsRequest;

/// 250 events at `T0` plus 1 s each. `page_size` 0 returns 100 newest first
/// and a token; following the tokens returns 250 distinct ids, and the last
/// page's token is empty.
#[tokio::test]
async fn pages_of_the_default_size_walk_every_event_newest_first() {
    let w = World::fresh("audit_db_list_pages").await;
    for i in 0..250 {
        record(&w.db, e(&fresh_id(), at(i), FAILURE, None, None))
            .await
            .expect("recorded");
    }
    let first = list(&w.db, ListAuthEventsRequest::default())
        .await
        .expect("first page");
    assert_eq!(first.events.len(), 100);
    assert!(!first.next_page_token.is_empty());
    let times: Vec<i64> = first
        .events
        .iter()
        .map(|ev| ev.occurred_at.expect("time").seconds)
        .collect();
    assert_eq!(times[0], at(249).seconds, "the newest comes first");
    assert!(
        times.windows(2).all(|w| w[0] > w[1]),
        "newest first: {times:?}"
    );

    let mut ids: Vec<String> = first.events.iter().map(|ev| ev.id.clone()).collect();
    let mut sizes = vec![first.events.len()];
    let mut token = first.next_page_token;
    while !token.is_empty() {
        let page = list(
            &w.db,
            ListAuthEventsRequest {
                page_token: token,
                ..Default::default()
            },
        )
        .await
        .expect("next page");
        sizes.push(page.events.len());
        ids.extend(page.events.iter().map(|ev| ev.id.clone()));
        token = page.next_page_token;
    }
    assert_eq!(sizes, vec![100, 100, 50]);
    assert_eq!(ids.len(), 250);
    assert_eq!(
        ids.iter().collect::<HashSet<_>>().len(),
        250,
        "distinct ids"
    );
}

/// Events in one microsecond are ordered by id, descending, and a page
/// boundary inside them loses and repeats nothing.
#[tokio::test]
async fn a_page_boundary_inside_one_instant_is_ordered_by_id() {
    let w = World::fresh("audit_db_list_ties").await;
    let mut ids: Vec<String> = (0..5).map(|_| fresh_id()).collect();
    for id in &ids {
        record(&w.db, e(id, at(0), FAILURE, None, None))
            .await
            .expect("recorded");
    }
    ids.sort();
    ids.reverse();
    let mut seen = Vec::new();
    let mut token = String::new();
    loop {
        let page = list(
            &w.db,
            ListAuthEventsRequest {
                page_size: 2,
                page_token: token,
                ..Default::default()
            },
        )
        .await
        .expect("page");
        seen.extend(page.events.into_iter().map(|ev| ev.id));
        token = page.next_page_token;
        if token.is_empty() {
            break;
        }
    }
    assert_eq!(seen, ids);
}

/// A list returns the events as they were recorded, absent fields absent.
#[tokio::test]
async fn a_listed_event_carries_its_recorded_fields() {
    let w = World::fresh("audit_db_list_fields").await;
    let ok = e(
        &fresh_id(),
        at(0),
        SUCCESS,
        Some("u1"),
        Some("198.51.100.7"),
    );
    let mut failed = e(&fresh_id(), at(-1), FAILURE, None, None);
    failed.occurred_at.as_mut().expect("time").nanos = 5_000;
    record(&w.db, ok.clone()).await.expect("ok");
    record(&w.db, failed.clone()).await.expect("failed");
    let page = list(&w.db, ListAuthEventsRequest::default())
        .await
        .expect("list");
    assert_eq!(page.events, vec![ok, failed]);
    assert!(page.next_page_token.is_empty());
}

/// `page_size` 501, or a `page_token` of `"x"`, is `INVALID_ARGUMENT`; 500 is
/// accepted.
#[tokio::test]
async fn an_oversized_page_or_a_foreign_token_is_invalid_argument() {
    let w = World::fresh("audit_db_list_refused").await;
    for request in [
        ListAuthEventsRequest {
            page_size: 501,
            ..Default::default()
        },
        ListAuthEventsRequest {
            page_token: "x".to_string(),
            ..Default::default()
        },
        ListAuthEventsRequest {
            source_addr: Some("2001:DB8::1".to_string()),
            ..Default::default()
        },
        ListAuthEventsRequest {
            outcome: Some(0),
            ..Default::default()
        },
        ListAuthEventsRequest {
            self_asserted_user_id: Some(String::new()),
            ..Default::default()
        },
    ] {
        let refused = list(&w.db, request.clone()).await.expect_err("refused");
        assert_eq!(refused.code(), Code::InvalidArgument, "{request:?}");
    }
    list(
        &w.db,
        ListAuthEventsRequest {
            page_size: 500,
            ..Default::default()
        },
    )
    .await
    .expect("500 is accepted");
}

fn ids(page: &yadgar_audit_db::pb::yadgar::audit::v1::ListAuthEventsResponse) -> HashSet<String> {
    page.events.iter().map(|ev| ev.id.clone()).collect()
}

/// Each filter returns its events alone: `source_addr`,
/// `self_asserted_user_id`, `outcome`, `since` (inclusive) and `until`
/// (exclusive) at `T0`.
#[tokio::test]
async fn each_filter_returns_only_its_events() {
    let w = World::fresh("audit_db_list_filters").await;
    let a = fresh_id(); // 192.0.2.44, failure, T0 - 1 s
    let b = fresh_id(); // 198.51.100.7, success u1, T0
    let c = fresh_id(); // 198.51.100.7, success u2, T0 + 1 s
    let d = fresh_id(); // no address, failure, T0 - 1 microsecond
    record(&w.db, e(&a, at(-1), FAILURE, None, Some("192.0.2.44")))
        .await
        .expect("a");
    record(
        &w.db,
        e(&b, at(0), SUCCESS, Some("u1"), Some("198.51.100.7")),
    )
    .await
    .expect("b");
    record(
        &w.db,
        e(&c, at(1), SUCCESS, Some("u2"), Some("198.51.100.7")),
    )
    .await
    .expect("c");
    let mut just_before = at(-1);
    just_before.nanos = 999_999_000;
    record(&w.db, e(&d, just_before, FAILURE, None, None))
        .await
        .expect("d");

    let set = |xs: &[&String]| xs.iter().map(|s| s.to_string()).collect::<HashSet<_>>();
    let by = |r: ListAuthEventsRequest| {
        let db = &w.db;
        async move { ids(&list(db, r).await.expect("list")) }
    };
    assert_eq!(
        by(ListAuthEventsRequest {
            source_addr: Some("198.51.100.7".into()),
            ..Default::default()
        })
        .await,
        set(&[&b, &c])
    );
    assert_eq!(
        by(ListAuthEventsRequest {
            source_addr: Some("192.0.2.44".into()),
            ..Default::default()
        })
        .await,
        set(&[&a])
    );
    assert_eq!(
        by(ListAuthEventsRequest {
            self_asserted_user_id: Some("u1".into()),
            ..Default::default()
        })
        .await,
        set(&[&b])
    );
    assert_eq!(
        by(ListAuthEventsRequest {
            outcome: Some(FAILURE as i32),
            ..Default::default()
        })
        .await,
        set(&[&a, &d])
    );
    assert_eq!(
        by(ListAuthEventsRequest {
            since: Some(at(0)),
            ..Default::default()
        })
        .await,
        set(&[&b, &c]),
        "since is inclusive at T0, and T0 - 1 microsecond is out"
    );
    assert_eq!(
        by(ListAuthEventsRequest {
            until: Some(at(0)),
            ..Default::default()
        })
        .await,
        set(&[&a, &d]),
        "until is exclusive at T0, and T0 - 1 microsecond is in"
    );
    assert_eq!(
        by(ListAuthEventsRequest {
            since: Some(at(0)),
            until: Some(at(1)),
            source_addr: Some("198.51.100.7".into()),
            outcome: Some(SUCCESS as i32),
            ..Default::default()
        })
        .await,
        set(&[&b]),
        "filters combine with AND"
    );
}
