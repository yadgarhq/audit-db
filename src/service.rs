//! `AuditDbService`: the RPC surface, its caller gate and its instrumentation.
//!
//! STAGE AU4: EVERY RPC ANSWERS `UNIMPLEMENTED` (`plans/the-audit-module.md`).
//! Each handler still starts a `Call` (D67), so the stub is observed like the
//! RPC that replaces it. AU5 serves `RecordAuthEvent` and `ListAuthEvents`.
//! No slice-1 stage serves `QueryAudit` (plan, "Non-goals").
//!
//! THE CALLER GATE RUNS FIRST, INSIDE THE CALL. "At iam-db only iam is
//! admitted; at `audit-db` only `audit`" (plan, "Who can write a row"). mTLS
//! says "one of ours", not "which one": every module's leaf verifies against
//! the same authority, so the handler reads the common name off the verified
//! leaf and admits [`CALLER`] alone. A call with no name (cleartext, or a TLS
//! client that presented no leaf) is refused, fail closed, as ADR-0972 does
//! for iam. The refusal is observed like any other answer, and it comes before
//! the stage's body, so a refused call reaches no table.

use sqlx::MySqlPool;
use tonic::{Request, Response, Status};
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

    /// The pool every RPC runs its one transaction on (D5), from AU5 on.
    pub fn pool(&self) -> &MySqlPool {
        &self.pool
    }

    /// The retention window read at boot, which AU5's sweep applies.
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

/// What a handler records on success. No stub succeeds; the RPCs that replace
/// them keep this shape.
fn envelope<T: prost::Message + std::fmt::Debug>(response: &T) -> Outcome {
    Outcome {
        status: "OK",
        payload: format!("{response:?}"),
        encoded_bytes: Some(prost::Message::encoded_len(response) as u64),
        class: Class::Envelope,
        rows: 1,
        ..Default::default()
    }
}

/// The stub's answer for an RPC a later stage serves: `UNIMPLEMENTED`, naming
/// the RPC and that stage.
pub fn not_yet<T>(rpc: &str, stage: &str) -> Result<T, Status> {
    Err(Status::unimplemented(format!(
        "{rpc} is not served yet: audit-db serves it from stage {stage}"
    )))
}

/// The answer for `QueryAudit`, which no slice-1 stage serves.
pub fn not_in_slice_1<T>(rpc: &str) -> Result<T, Status> {
    Err(Status::unimplemented(format!(
        "{rpc} is not served in slice 1: audit-db stores authentication events only \
         (plans/the-audit-module.md, \"Non-goals\")"
    )))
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
            envelope,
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
        let call = Call::start(SERVICE, "RecordAuthEvent", Kind::Write, no_scope());
        call.run(
            async move {
                admit(caller.as_deref())?;
                not_yet("RecordAuthEvent", "AU5")
            },
            envelope,
            status_name,
        )
        .await
        .map(Response::new)
    }

    async fn list_auth_events(
        &self,
        request: Request<ListAuthEventsRequest>,
    ) -> Result<Response<ListAuthEventsResponse>, Status> {
        let caller = caller_common_name(&request);
        let call = Call::start(SERVICE, "ListAuthEvents", Kind::Read, no_scope());
        call.run(
            async move {
                admit(caller.as_deref())?;
                not_yet("ListAuthEvents", "AU5")
            },
            envelope,
            status_name,
        )
        .await
        .map(Response::new)
    }
}
