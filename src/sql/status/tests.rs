//! The retry budget (ADR-1616) at the status level. The engine's own 1213 and
//! 1205, raised with `SIGNAL`, are mapped in `tests/concurrency.rs`.

use std::cell::Cell;

use tonic::{Code, Status};

use super::{internal, retrying, DEADLOCK, DEADLOCK_RETRIES};

/// A deadlock on every attempt: the first try and three retries, then
/// `UNAVAILABLE`, never the internal marker.
#[tokio::test]
async fn a_deadlock_on_every_attempt_is_retried_three_times_then_unavailable() {
    let attempts = Cell::new(0u32);
    let answer: Result<(), Status> = retrying(|| {
        attempts.set(attempts.get() + 1);
        async { Err(Status::aborted(DEADLOCK)) }
    })
    .await;
    assert_eq!(DEADLOCK_RETRIES, 3);
    assert_eq!(attempts.get(), 1 + DEADLOCK_RETRIES);
    let status = answer.expect_err("every attempt deadlocked");
    assert_eq!(status.code(), Code::Unavailable);
    assert_ne!(
        status.message(),
        DEADLOCK,
        "the marker never reaches the wire"
    );
}

/// A deadlock that clears on the last retry is the success it became.
#[tokio::test]
async fn a_deadlock_that_clears_on_the_last_retry_succeeds() {
    let attempts = Cell::new(0u32);
    let answer = retrying(|| {
        attempts.set(attempts.get() + 1);
        let n = attempts.get();
        async move {
            if n <= DEADLOCK_RETRIES {
                Err(Status::aborted(DEADLOCK))
            } else {
                Ok(n)
            }
        }
    })
    .await;
    assert_eq!(answer.expect("the fourth attempt succeeds"), 4);
}

/// Anything else returns at once: 1205's `UNAVAILABLE` is not retried, and an
/// `ABORTED` that is not the marker is not either.
#[tokio::test]
async fn any_other_answer_is_not_retried() {
    for status in [
        Status::unavailable("a row this call needs was held too long: retry"),
        Status::aborted("some other abort"),
        Status::invalid_argument("x"),
    ] {
        let attempts = Cell::new(0u32);
        let code = status.code();
        let answer: Result<(), Status> = retrying(|| {
            attempts.set(attempts.get() + 1);
            let status = status.clone();
            async move { Err(status) }
        })
        .await;
        assert_eq!(attempts.get(), 1, "{code:?} ran once");
        assert_eq!(answer.expect_err("refused").code(), code);
    }
}

#[test]
fn a_pool_timeout_is_unavailable() {
    assert_eq!(
        internal(sqlx::Error::PoolTimedOut).code(),
        Code::Unavailable
    );
}

#[test]
fn any_other_error_is_an_opaque_internal() {
    let status = internal(sqlx::Error::RowNotFound);
    assert_eq!(status.code(), Code::Internal);
    assert_eq!(status.message(), "storage error");
}
