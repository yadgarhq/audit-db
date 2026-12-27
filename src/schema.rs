//! This module's migrations. `yadgar-store` runs them; it never holds them (D7).
//!
//! Migrations are APPENDED, never edited. A store that has applied version 1
//! never applies it again, and `yadgar-store` refuses to boot when an applied
//! migration's bytes changed, so `tests/migrations_frozen.rs` pins each digest.
//!
//! One function each rather than one list of literals: a migration is an
//! independent, immutable unit, and a name puts its reasoning next to its SQL.
//!
//! EACH MIGRATION IS ONE `CREATE TABLE`, a plain string literal: the argocd E4
//! pin audit admits it without a human only as class A (ADR-1099), and a second
//! statement, a `format!` or a table option other than ENGINE, CHARSET, COLLATE
//! and COMMENT is red there. The keys and indexes are inside the `CREATE TABLE`,
//! so no `CREATE INDEX` migration is needed.
//!
//! EVERY TABLE IS `utf8mb4_nopad_bin` (#1107). On MariaDB 11.8 `utf8mb4_bin`
//! is PAD SPACE, so `'a'` and `'a '` would be one key. The id is the
//! idempotency key, and the address and the user are filter keys, so each
//! compares byte for byte. The table default carries the collation to every
//! text column rather than one clause per column.
//!
//! NO `ROW_FORMAT=DYNAMIC` CLAUSE, although D56 names it: the E4 class A
//! grammar refuses the option. MariaDB's default row format is DYNAMIC, and
//! `tests/migration.rs` holds the table to it.

use yadgar_store::migrate::{Migration, MigrationError, MigrationSet};

pub fn migrations() -> Result<MigrationSet, MigrationError> {
    MigrationSet::new(vec![create_auth_event()])
}

/// One row per authentication event (D94, ADR-1700;
/// `plans/the-audit-module.md`, "Schema (`audit-db`, migrations appended,
/// never edited)").
///
/// - `id` is `yadgar:auth-event:<uuidv7>`, minted by iam-db at the outbox
///   insert. It is the primary key and the idempotency key (D25): no
///   idempotency table.
/// - `occurred_at` is iam-db's clock at the outbox insert; `recorded_at` is
///   this engine's clock at the insert here.
/// - `kind` is `audit.v1.AuthKind`: `LOGIN` 1, `ENROL` 2. `outcome` is
///   `audit.v1.AuthOutcome`: `SUCCESS` 1, `FAILURE` 2. `UNSPECIFIED` (0) and
///   any other number are refused by the `CHECK`s, whoever writes the row.
/// - `self_asserted_user_id` is present on `SUCCESS` and absent on `FAILURE`,
///   always (ADR-0569). `source_addr` is absent or an address, never `''`.
///   Both rules are the outbox's two `CHECK`s, repeated here.
/// - NO `version`, NO `deleted_at` (D25): an audit row is never updated, and
///   only the retention sweep deletes it (AU5).
/// - `(occurred_at, id)` is the list order and the sweep's range;
///   `(source_addr, occurred_at)` and `(self_asserted_user_id, occurred_at)`
///   serve the two list filters.
fn create_auth_event() -> Migration {
    Migration {
        version: 1,
        name: "create_auth_event".into(),
        sql: "CREATE TABLE auth_event (
                  id                    VARCHAR(64)      NOT NULL PRIMARY KEY,
                  occurred_at           DATETIME(6)      NOT NULL,
                  recorded_at           DATETIME(6)      NOT NULL DEFAULT NOW(6),
                  kind                  TINYINT UNSIGNED NOT NULL,
                  outcome               TINYINT UNSIGNED NOT NULL,
                  self_asserted_user_id VARCHAR(160)     NULL DEFAULT NULL,
                  source_addr           VARCHAR(45)      NULL DEFAULT NULL,
                  KEY ix_auth_event_occurred (occurred_at, id),
                  KEY ix_auth_event_source (source_addr, occurred_at),
                  KEY ix_auth_event_user (self_asserted_user_id, occurred_at),
                  CONSTRAINT ck_auth_event_kind CHECK (kind IN (1, 2)),
                  CONSTRAINT ck_auth_event_outcome CHECK (outcome IN (1, 2)),
                  CONSTRAINT ck_auth_event_user CHECK (
                      (outcome = 1 AND self_asserted_user_id IS NOT NULL)
                      OR (outcome = 2 AND self_asserted_user_id IS NULL)
                  ),
                  CONSTRAINT ck_auth_event_source CHECK (source_addr IS NULL OR source_addr <> '')
              ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin"
            .into(),
    }
}
