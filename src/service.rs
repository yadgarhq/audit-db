//! `AuditDbService`: the RPC surface, its caller gate and its instrumentation.
//!
//! Stage AU5 of `plans/the-audit-module.md` serves `RecordAuthEvent`
//! (`src/record.rs`) and `ListAuthEvents` (`src/list.rs`). No slice-1 stage
//! serves `QueryAudit` (plan, "Non-goals"): it answers `UNIMPLEMENTED`. Each
//! handler starts a `Call` (D67).
//!
//! THE CALLER GATE RUNS FIRST, INSIDE THE CALL. "At iam-db only iam is
//! admitted; at `audit-db` only `audit`" (plan, "Who can write a row"). mTLS
//! says "one of ours", not "which one": every module's leaf verifies against
//! the same authority, so the handler reads the common name off the verified
//! leaf and admits [`CALLER`] alone. A call with no name (cleartext, or a TLS
//! client that presented no leaf) is refused, fail closed, as ADR-0972 does
//! for iam. The refusal is observed like any other answer, and it comes before
//! the field checks and the pool, so a refused call reaches no table.
//!
//! THE TRAIT METHOD READS THE NAME; THE `*_as` METHOD DOES THE REST. A handler
//! called in-process has no peer certificate, and the telemetry and tracing
//! captures a test installs are thread-scoped, so the suites call the `*_as`
//! methods on their own thread with the name stated. The network reaches them
//! only through the trait, whose name comes from the verified leaf
//! (`tests/caller.rs` proves that wiring over real handshakes).

use sqlx::MySqlPool;
use tonic::{Request, Response, Status};
use yadgar_dial::Deadline;
use yadgar_lifecycle::serve_tls::caller_common_name;
use yadgar_telemetry::estimator::Class;
use yadgar_telemetry::grpc::status_name;
use yadgar_telemetry::observe::{Call, Outcome};
use yadgar_telemetry::pb::yadgar::telemetry::v1::Kind;

use crate::boot::Retention;
use crate::pb::yadgar::audit::v1::audit_db_service_server::AuditDbService;
use crate::pb::yadgar::audit::v1::*;

/// This service's name, on every telemetry record and on the rotation watcher's
/// gauges. ONE spelling, because a dashboard selects on it.
pub const SERVICE: &str = "audit-db";

/// The ONE caller every RPC admits: `audit`'s client leaf, as `platform`
/// issues it (`commonName: <module>-caller`, the shape iam's
/// `GATEWAY_CALLER` reads). Lower-case and exact: a leaf spelled otherwise is
/// not that leaf.
pub const CALLER: &str = "audit-caller";

pub struct AuditDb {
    pub(crate) pool: MySqlPool,
    pub(crate) retention: Retention,
}

impl AuditDb {
    pub fn new(pool: MySqlPool, retention: Retention) -> Self {
        Self { pool, retention }
    }

    /// The pool every RPC runs its one transaction on (D5).
    pub fn pool(&self) -> &MySqlPool {
        &self.pool
    }

    /// The retention window read at boot, which the sweep applies.
    pub fn retention(&self) -> &Retention {
        &self.retention
    }
}

/// Admit [`CALLER`] and refuse every other name, and no name at all.
pub fn admit(caller: Option<&str>) -> Result<(), Status> {
    if caller == Some(CALLER) {
        return Ok(());
    }
    Err(Status::permission_denied(format!(
        "audit-db is callable by `audit` only: the client certificate must name {CALLER:?}, \
         and this call carries {}. Every module's leaf verifies against the same authority, \
         so verification alone admits nobody here",
        caller.map_or_else(
            || "no client-certificate name".to_string(),
            |c| format!("{c:?}")
        )
    )))
}

/// The telemetry scope of a call. Audit requests carry no `Scope` (the record
/// path is a system act, the read path is administrative), so every field is
/// empty: telemetry must never be the thing that fails a request (D67).
fn no_scope() -> yadgar_telemetry::observe::Scope {
    yadgar_telemetry::observe::Scope::default()
}

/// What a handler records on success.
///
/// **NO PAYLOAD TEXT.** A response carries addresses and user ids, which D72
/// and yaadgaar #1247 keep out of telemetry. telemetry v0.3.0 keeps only the
/// features of a payload (bytes, words, a token estimate), and this store does
/// not rely on that: it hands over no text, and the encoded length gives the
/// byte count. `rows` is the events a list returned, or 1 for a record.
fn envelope(rows: u32, encoded_bytes: usize) -> Outcome {
    Outcome {
        status: "OK",
        encoded_bytes: Some(encoded_bytes as u64),
        class: Class::Envelope,
        rows,
        ..Default::default()
    }
}

/// The answer for `QueryAudit`, which no slice-1 stage serves.
pub fn not_in_slice_1<T>(rpc: &str) -> Result<T, Status> {
    Err(Status::unimplemented(format!(
        "{rpc} is not served in slice 1: audit-db stores authentication events only \
         (plans/the-audit-module.md, \"Non-goals\")"
    )))
}

impl AuditDb {
    /// `RecordAuthEvent` for the caller named `caller`: the gate, then
    /// `record::record`.
    pub async fn record_auth_event_as(
        &self,
        caller: Option<String>,
        request: Request<RecordAuthEventRequest>,
    ) -> Result<Response<RecordAuthEventResponse>, Status> {
        let call = Call::start(SERVICE, "RecordAuthEvent", Kind::Write, no_scope());
        let deadline = Deadline::of(&request);
        call.run(
            async move {
                admit(caller.as_deref())?;
                crate::record::record(&self.pool, deadline, request.into_inner()).await
            },
            |r| envelope(1, prost::Message::encoded_len(r)),
            status_name,
        )
        .await
        .map(Response::new)
    }

    /// `ListAuthEvents` for the caller named `caller`: the gate, then
    /// `list::list`.
    pub async fn list_auth_events_as(
        &self,
        caller: Option<String>,
        request: Request<ListAuthEventsRequest>,
    ) -> Result<Response<ListAuthEventsResponse>, Status> {
        let call = Call::start(SERVICE, "ListAuthEvents", Kind::Read, no_scope());
        let deadline = Deadline::of(&request);
        call.run(
            async move {
                admit(caller.as_deref())?;
                crate::list::list(&self.pool, deadline, request.into_inner()).await
            },
            |r| envelope(r.events.len() as u32, prost::Message::encoded_len(r)),
            status_name,
        )
        .await
        .map(Response::new)
    }
}

#[tonic::async_trait]
impl AuditDbService for AuditDb {
    async fn query_audit(
        &self,
        request: Request<QueryAuditRequest>,
    ) -> Result<Response<QueryAuditResponse>, Status> {
        let caller = caller_common_name(&request);
        let call = Call::start(SERVICE, "QueryAudit", Kind::Read, no_scope());
        call.run(
            async move {
                admit(caller.as_deref())?;
                not_in_slice_1("QueryAudit")
            },
            |r: &QueryAuditResponse| envelope(0, prost::Message::encoded_len(r)),
            status_name,
        )
        .await
        .map(Response::new)
    }

    async fn record_auth_event(
        &self,
        request: Request<RecordAuthEventRequest>,
    ) -> Result<Response<RecordAuthEventResponse>, Status> {
        let caller = caller_common_name(&request);
        self.record_auth_event_as(caller, request).await
    }

    async fn list_auth_events(
        &self,
        request: Request<ListAuthEventsRequest>,
    ) -> Result<Response<ListAuthEventsResponse>, Status> {
        let caller = caller_common_name(&request);
        self.list_auth_events_as(caller, request).await
    }
}
