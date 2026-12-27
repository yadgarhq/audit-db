//! A store an OLDER release migrated, meeting this release's image (yaadgaar
//! #1254). Ported from task-db's `tests/upgrade.rs` (yaadgaar #245).
//!
//! **EVERY OTHER SUITE HERE STARTS FROM AN EMPTY DATABASE**, so it can only see
//! the schema today's SQL builds. A migration edited in place after it shipped
//! reaches no store that already applied it: the ledger records the version,
//! never the SQL. `tests/migrations_frozen.rs` catches an in-place edit of a
//! shipped migration; this suite also catches a migration appended later that
//! leaves an upgraded store different from a fresh one. It builds a store the
//! way the oldest release with a migration did, migrates it to this release,
//! and requires the result to match a fresh install.
//!
//! [`V0_1_1`] is v0.1.1's migration set, frozen VERBATIM. v0.1.1 (a52f0a5,
//! stage AU4) is the first tag with a migration: v0.1.0 is the template
//! skeleton, whose set is empty. It is a literal, never read from git at run
//! time: it is history, and history does not change.

mod support;

use support::{lock, World};
use yadgar_store::migrate::{Migration, MigrationSet};

/// v0.1.1's migration 1, SQL byte for byte as that tag carries it.
#[allow(non_snake_case)]
fn V0_1_1() -> Vec<Migration> {
    vec![Migration {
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
    }]
}

/// Every table, column, CHECK, index and foreign key a fresh install has, an
/// upgraded store has, with the same type, nullability, default, collation,
/// position and referential rules. A query is only right against the schema it
/// meets.
#[tokio::test]
async fn an_upgraded_store_has_exactly_the_schema_a_fresh_one_has() {
    let fresh = World::fresh("audit_db_upgrade_parity_fresh").await;

    // Nothing of today's set, then v0.1.1's, then today's over the top.
    let upgraded = World::fresh_at("audit_db_upgrade_parity_old", 0).await;
    let history = MigrationSet::new(V0_1_1()).expect("v0.1.1's set");
    yadgar_store::migrate::apply(&upgraded.pool, &history, &lock())
        .await
        .expect("migrate the history");
    upgraded.migrate_to_head().await;

    assert_eq!(
        shape(&upgraded.pool, "audit_db_upgrade_parity_old").await,
        shape(&fresh.pool, "audit_db_upgrade_parity_fresh").await
    );
}

/// The frozen literal is the one migration 1 still ships: the digest
/// `tests/migrations_frozen.rs` pins. A copy that drifted from the shipped SQL
/// would make the parity test above compare today's schema with itself.
#[test]
fn the_frozen_set_is_the_shipped_digest() {
    assert_eq!(
        V0_1_1()[0].checksum(),
        "aa3485baf406b24dd15f6887c314c23e0d077f50336ebf3df40d060533b52bc7"
    );
}

/// `(table, column, type, nullable, default, collation, position)`.
type Column = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    u64,
);

/// `(table, constraint, column, referenced table, referenced column, on update,
/// on delete)`.
type ForeignKey = (String, String, String, String, String, String, String);

type Shape = (
    Vec<(String, Option<String>, Option<String>)>,
    Vec<Column>,
    Vec<(String, String, String)>,
    Vec<(String, String, String, u64, i64)>,
    Vec<ForeignKey>,
);

/// `information_schema`'s view of one database: tables, columns, CHECKs,
/// indexes and foreign keys. This schema has no foreign key today; comparing
/// them costs nothing and covers the first one added.
async fn shape(pool: &sqlx::MySqlPool, db: &str) -> Shape {
    let tables = sqlx::query_as(
        "SELECT TABLE_NAME, ENGINE, TABLE_COLLATION
           FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?
          ORDER BY TABLE_NAME",
    )
    .bind(db)
    .fetch_all(pool)
    .await
    .expect("tables");
    let columns = sqlx::query_as(
        "SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT,
                COLLATION_NAME, CAST(ORDINAL_POSITION AS UNSIGNED)
           FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ?
          ORDER BY TABLE_NAME, ORDINAL_POSITION",
    )
    .bind(db)
    .fetch_all(pool)
    .await
    .expect("columns");
    let checks = sqlx::query_as(
        "SELECT TABLE_NAME, CONSTRAINT_NAME, CHECK_CLAUSE
           FROM information_schema.CHECK_CONSTRAINTS WHERE CONSTRAINT_SCHEMA = ?
          ORDER BY TABLE_NAME, CONSTRAINT_NAME",
    )
    .bind(db)
    .fetch_all(pool)
    .await
    .expect("checks");
    let indexes = sqlx::query_as(
        "SELECT TABLE_NAME, INDEX_NAME, COLUMN_NAME,
                CAST(SEQ_IN_INDEX AS UNSIGNED), CAST(NON_UNIQUE AS SIGNED)
           FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ?
          ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX",
    )
    .bind(db)
    .fetch_all(pool)
    .await
    .expect("indexes");
    let foreign_keys = sqlx::query_as(
        "SELECT r.TABLE_NAME, r.CONSTRAINT_NAME, k.COLUMN_NAME,
                r.REFERENCED_TABLE_NAME, k.REFERENCED_COLUMN_NAME,
                r.UPDATE_RULE, r.DELETE_RULE
           FROM information_schema.REFERENTIAL_CONSTRAINTS r
           JOIN information_schema.KEY_COLUMN_USAGE k
             ON k.CONSTRAINT_SCHEMA = r.CONSTRAINT_SCHEMA
            AND k.TABLE_NAME = r.TABLE_NAME
            AND k.CONSTRAINT_NAME = r.CONSTRAINT_NAME
          WHERE r.CONSTRAINT_SCHEMA = ?
          ORDER BY r.TABLE_NAME, r.CONSTRAINT_NAME, k.ORDINAL_POSITION",
    )
    .bind(db)
    .fetch_all(pool)
    .await
    .expect("foreign keys");
    (tables, columns, checks, indexes, foreign_keys)
}
