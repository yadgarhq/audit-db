//! The caller gate and the stubs (stage AU4, criterion 7; plan "Who can write
//! a row": "At iam-db only iam is admitted; at `audit-db` only `audit`").
//!
//! Every RPC reads the caller's common name off the client leaf the listener
//! verified, through `yadgar_lifecycle::serve_tls::caller_common_name`, and
//! answers `PERMISSION_DENIED` unless it is `audit-caller`, the leaf
//! `platform` issues to `audit` (`commonName: <module>-caller`, the ADR-0972
//! shape iam's `GATEWAY_CALLER` reads). The gate runs before anything else in
//! the handler, and the service's pool points at a port nothing listens on: a
//! handler that reached the store would answer from the pool.
//!
//! `audit-caller` passes the gate: `RecordAuthEvent` with no event answers
//! `INVALID_ARGUMENT` (the field check, which runs before the pool), and
//! `ListAuthEvents` reaches the pool, which answers from its dead port. No
//! slice-1 stage serves `QueryAudit`: it answers `UNIMPLEMENTED`.
//!
//! Three shapes of "not `audit`" are refused:
//! - a verifying leaf with another name (`required`);
//! - a TLS connection that presents no leaf (`optional`);
//! - a cleartext connection, which carries no certificate at all.
//!   This is fail closed, as ADR-0972 does for iam.
//!
//! The server under test is the generated `AuditDbServiceServer` around
//! `AuditDb`, the same pair `main` serves, through `boot::server`. The client
//! names each method by its full gRPC path, so the test also holds the paths
//! to the vendored proto (`yadgar.audit.v1`, PROTO_VERSION).

mod mtls;

use mtls::{call, dial, every_rpc, serve_cleartext, serve_tls, Pki};
use tonic::Code;
use yadgar_audit_db::pb::yadgar::audit::v1::{QueryAuditRequest, QueryAuditResponse};
use yadgar_audit_db::service::CALLER;

#[test]
fn the_admitted_caller_is_named_audit_caller() {
    assert_eq!(CALLER, "audit-caller");
}

/// `audit-caller` gets past the gate on every RPC: each answer is the
/// handler's own, never `PERMISSION_DENIED`.
#[tokio::test]
async fn audit_caller_passes_the_gate_on_every_rpc() {
    let pki = Pki::new();
    let (port, _files) = serve_tls("rpcs-admitted", &pki, "required").await;
    let ch = dial(port, &pki, Some(pki.client(CALLER))).await;
    let answers = every_rpc(&ch).await;
    assert_eq!(answers.len(), 3, "AuditDbService declares three RPCs");
    for (method, (code, message)) in answers {
        let expected = match method {
            "RecordAuthEvent" => vec![Code::InvalidArgument],
            "ListAuthEvents" => vec![Code::Internal, Code::Unavailable],
            "QueryAudit" => vec![Code::Unimplemented],
            other => panic!("{other} is not an AuditDbService RPC"),
        };
        assert!(expected.contains(&code), "{method}: {code:?} {message}");
        if method == "QueryAudit" {
            assert!(message.contains("slice 1"), "{message}");
        }
    }
}

/// A method the proto does not declare is refused by the generated router,
/// also as `UNIMPLEMENTED`: the stubs above are the three declared ones, and
/// the router knows no other.
#[tokio::test]
async fn an_undeclared_method_is_unimplemented_too() {
    let pki = Pki::new();
    let (port, _files) = serve_tls("rpcs-undeclared", &pki, "required").await;
    let ch = dial(port, &pki, Some(pki.client(CALLER))).await;
    let (code, _) = call::<_, QueryAuditResponse>(&ch, "Probe", QueryAuditRequest::default()).await;
    assert_eq!(code, Code::Unimplemented);
}

fn assert_every_rpc_denied(who: &str, answers: Vec<(&'static str, (Code, String))>) {
    assert_eq!(answers.len(), 3, "AuditDbService declares three RPCs");
    for (method, (code, message)) in answers {
        assert_eq!(code, Code::PermissionDenied, "{who} on {method}: {message}");
        assert!(
            message.contains("audit-caller"),
            "{who} on {method}: the refusal names the leaf it admits: {message}"
        );
    }
}

/// Every OTHER verifying leaf is refused, on every RPC, before the store.
/// `gateway-caller` calls `audit`, never this store; `iam-caller` relays to
/// `audit` over NATS. The bare module name and a case variant are not the
/// leaf either.
#[tokio::test]
async fn every_other_verifying_leaf_is_refused_on_every_rpc() {
    let pki = Pki::new();
    let (port, _files) = serve_tls("gate-other-leaf", &pki, "required").await;
    for name in [
        "gateway-caller",
        "iam-caller",
        "task-caller",
        "audit",
        "audit-db",
        "Audit-caller",
    ] {
        let ch = dial(port, &pki, Some(pki.client(name))).await;
        let answers = every_rpc(&ch).await;
        for (method, (_, message)) in &answers {
            assert!(
                message.contains(&format!("{name:?}")),
                "{name} on {method}: the refusal names the leaf it got: {message}"
            );
        }
        assert_every_rpc_denied(name, answers);
    }
}

/// A TLS connection that presents no client leaf carries no name.
#[tokio::test]
async fn a_tls_connection_with_no_client_leaf_is_refused_on_every_rpc() {
    let pki = Pki::new();
    let (port, _files) = serve_tls("gate-no-leaf", &pki, "optional").await;
    let ch = dial(port, &pki, None).await;
    assert_every_rpc_denied("no leaf", every_rpc(&ch).await);
}

/// A cleartext connection carries no certificate, so no name: refused.
#[tokio::test]
async fn a_cleartext_connection_is_refused_on_every_rpc() {
    let ch = serve_cleartext().await;
    assert_every_rpc_denied("cleartext", every_rpc(&ch).await);
}
