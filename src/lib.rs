//! `audit-db` — the only writer of the audit store (D4).
//!
//! It holds no business rules. Its job is the boundary: one call is one
//! transaction (D5), identity is enforced here, and the logic service `audit`
//! reaches this store only over gRPC — never by opening a connection of its
//! own.
//!
//! Stage AU4 of `plans/the-audit-module.md` built boot, TLS, the caller gate
//! and the schema. Stage AU5 serves `RecordAuthEvent` and `ListAuthEvents`
//! and runs the retention sweep through `yadgar-sweep`. No slice-1 stage
//! serves `QueryAudit`.

#![forbid(unsafe_code)]

pub mod boot;
pub mod bounds;
pub mod list;
pub mod record;
pub mod retention;
pub mod rotate;
pub mod schema;
pub mod service;

/// Engine errors as statuses (`src/sql/status.rs`).
pub mod sql {
    pub mod status;
}

/// Generated from the vendored contract (D16, D70).
///
/// The module tree MIRRORS the protobuf package path, and has to: generated
/// cross-package references are emitted as `super::super::common::v1::Meta`, so
/// a flattened tree fails to compile with an error that points at generated code
/// rather than at this file.
pub mod pb {
    pub mod yadgar {
        pub mod common {
            pub mod v1 {
                tonic::include_proto!("yadgar.common.v1");
            }
        }
        pub mod audit {
            pub mod v1 {
                tonic::include_proto!("yadgar.audit.v1");
            }
        }
    }
}
