//! The caller's deadline bounds the pool wait (stage AU5, criterion 13;
//! ADR-1019; plan, "Request bounds").

mod support;

use std::time::{Duration, Instant};

use support::events::{at, e, fresh_id, FAILURE};
use support::World;
use tonic::{Code, Request};
use yadgar_audit_db::pb::yadgar::audit::v1::{ListAuthEventsRequest, RecordAuthEventRequest};
use yadgar_audit_db::service::CALLER;

/// `deadline.rs` margin: the answer must come within the caller's second plus
/// this much. Generous for a shared runner; the failure it catches is a wait
/// of the pool's own acquire timeout (30 s in the fixture).
const MARGIN: Duration = Duration::from_millis(500);

fn with_timeout<T>(message: T) -> Request<T> {
    let mut request = Request::new(message);
    request.set_timeout(Duration::from_secs(1));
    request
}

/// Every pool connection held: `ListAuthEvents` with a `grpc-timeout` of 1 s
/// answers `DEADLINE_EXCEEDED` within 1 s plus margin, and so does
/// `RecordAuthEvent`.
#[tokio::test]
async fn a_full_pool_answers_deadline_exceeded_inside_the_callers_deadline() {
    let w = World::fresh("audit_db_deadline_full").await;
    assert!(w.pool.options().get_acquire_timeout() > Duration::from_secs(2));
    let mut held = Vec::new();
    for _ in 0..w.pool.options().get_max_connections() {
        held.push(w.pool.acquire().await.expect("hold a connection"));
    }

    let started = Instant::now();
    let listed =
        w.db.list_auth_events_as(
            Some(CALLER.to_string()),
            with_timeout(ListAuthEventsRequest::default()),
        )
        .await;
    let took = started.elapsed();
    let status = listed.expect_err("no connection was free");
    assert_eq!(status.code(), Code::DeadlineExceeded, "{status:?}");
    assert!(took <= Duration::from_secs(1) + MARGIN, "took {took:?}");

    let started = Instant::now();
    let recorded =
        w.db.record_auth_event_as(
            Some(CALLER.to_string()),
            with_timeout(RecordAuthEventRequest {
                event: Some(e(&fresh_id(), at(0), FAILURE, None, None)),
            }),
        )
        .await;
    let took = started.elapsed();
    assert_eq!(
        recorded.expect_err("no connection was free").code(),
        Code::DeadlineExceeded
    );
    assert!(took <= Duration::from_secs(1) + MARGIN, "took {took:?}");
    drop(held);
}
