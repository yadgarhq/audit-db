//! The schema of stage AU4 (`plans/the-audit-module.md`, "Schema
//! (`audit-db`, migrations appended, never edited)"): migration 1 and what the
//! engine enforces itself (D82: a contract binds where it is enforced).
//!
//! Every insert here goes straight to the table. AU4 has no RPC that writes a
//! row, and the point is what the ENGINE refuses, whoever the writer is.

mod support;

use sqlx::MySqlPool;
use support::World;

/// `4025` is `ER_CONSTRAINT_FAILED` (a `CHECK`). `1062` is `ER_DUP_ENTRY`.
const CHECK_FAILED: &str = "4025";
const DUPLICATE: &str = "1062";

/// The table `yadgar-store` keeps its migration ledger in.
const LEDGER: &str = "yadgar_schema_migrations";

/// MariaDB's own error number, not the SQLSTATE: `CHECK` and duplicate-key
/// refusals share SQLSTATE `23000`, so only the number tells them apart.
fn code(err: &sqlx::Error) -> String {
    err.as_database_error()
        .and_then(|e| e.try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>())
        .map(|e| e.number().to_string())
        .unwrap_or_else(|| panic!("not a MariaDB refusal: {err}"))
}

/// One column of `information_schema.COLUMNS`, every text field cast to
/// `CHAR` so sqlx decodes it the same way on every engine version.
#[derive(Debug)]
struct Column {
    column_type: String,
    nullable: String,
    collation: Option<String>,
}

async fn column(pool: &MySqlPool, table: &str, name: &str) -> Column {
    let row: (String, String, Option<String>) = sqlx::query_as(
        "SELECT CAST(column_type AS CHAR), CAST(is_nullable AS CHAR), \
         CAST(collation_name AS CHAR) FROM information_schema.columns \
         WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?",
    )
    .bind(table)
    .bind(name)
    .fetch_optional(pool)
    .await
    .expect("columns")
    .unwrap_or_else(|| panic!("{table}.{name} does not exist"));
    Column {
        column_type: row.0,
        nullable: row.1,
        collation: row.2,
    }
}

/// The columns of index `index` on `table`, in key order, and whether it is
/// unique.
async fn index_columns(pool: &MySqlPool, table: &str, index: &str) -> (Vec<String>, bool) {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT CAST(column_name AS CHAR), CAST(non_unique AS SIGNED) \
         FROM information_schema.statistics \
         WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ? \
         ORDER BY seq_in_index",
    )
    .bind(table)
    .bind(index)
    .fetch_all(pool)
    .await
    .expect("statistics");
    let unique = rows.first().is_some_and(|r| r.1 == 0);
    (rows.into_iter().map(|r| r.0).collect(), unique)
}

/// Every index on `table` as (name, columns in key order, unique).
async fn indexes(pool: &MySqlPool, table: &str) -> Vec<(String, Vec<String>, bool)> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT CAST(index_name AS CHAR) FROM information_schema.statistics \
         WHERE table_schema = DATABASE() AND table_name = ? ORDER BY 1",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .expect("index names");
    let mut out = Vec::new();
    for name in names {
        let (columns, unique) = index_columns(pool, table, &name).await;
        out.push((name, columns, unique));
    }
    // BYTE ORDER, sorted here: `information_schema` sorts names under its own
    // case-insensitive collation, which puts `PRIMARY` between `ix_` and `uq_`.
    out.sort();
    out
}

/// AU4 criterion 1: an empty database boots to migration 1, and holds
/// `auth_event` and the migration ledger and no other table.
#[tokio::test]
async fn an_empty_database_boots_to_migration_1_with_auth_event_alone() {
    let w = World::fresh("audit_db_migration_boot").await;
    assert_eq!(w.applied, 1, "migration 1 applies, and no other");
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT CAST(table_name AS CHAR) FROM information_schema.tables \
         WHERE table_schema = DATABASE() ORDER BY table_name",
    )
    .fetch_all(&w.pool)
    .await
    .expect("tables");
    assert_eq!(tables, ["auth_event", LEDGER]);
}

/// The column name, its `column_type`, and whether it may be NULL.
type Planned = (&'static str, &'static str, &'static str);

/// Every column of `table`, in ordinal order, as (name, type, nullable).
async fn columns(pool: &MySqlPool, table: &str) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT CAST(column_name AS CHAR), CAST(column_type AS CHAR), CAST(is_nullable AS CHAR) \
         FROM information_schema.columns \
         WHERE table_schema = DATABASE() AND table_name = ? ORDER BY ordinal_position",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .expect("columns")
}

fn owned(planned: &[Planned]) -> Vec<(String, String, String)> {
    planned
        .iter()
        .map(|(n, t, null)| (n.to_string(), t.to_string(), null.to_string()))
        .collect()
}

/// AU4 criterion 2: `auth_event` has exactly the columns of the Design, in
/// order, with `id` the primary key, and no `version` or `deleted_at` (D25).
#[tokio::test]
async fn auth_event_has_exactly_the_planned_columns() {
    let w = World::fresh("audit_db_migration_columns").await;
    let planned: [Planned; 7] = [
        ("id", "varchar(64)", "NO"),
        ("occurred_at", "datetime(6)", "NO"),
        ("recorded_at", "datetime(6)", "NO"),
        ("kind", "tinyint(3) unsigned", "NO"),
        ("outcome", "tinyint(3) unsigned", "NO"),
        ("self_asserted_user_id", "varchar(160)", "YES"),
        ("source_addr", "varchar(45)", "YES"),
    ];
    let got = columns(&w.pool, "auth_event").await;
    assert_eq!(got, owned(&planned));
    for absent in ["version", "deleted_at"] {
        assert!(
            got.iter().all(|(name, _, _)| name != absent),
            "auth_event must have no {absent} column (D25)"
        );
    }
    let (pk, unique) = index_columns(&w.pool, "auth_event", "PRIMARY").await;
    assert_eq!(pk, ["id"], "id is the primary key");
    assert!(unique);
}

/// `recorded_at` defaults to the engine's clock, to the microsecond.
#[tokio::test]
async fn recorded_at_defaults_to_now_6() {
    let w = World::fresh("audit_db_migration_recorded_at").await;
    insert(&w.pool, "yadgar:auth-event:r", 1, 1, Some("u1"), None)
        .await
        .expect("a valid row");
    let late: i64 = sqlx::query_scalar(
        "SELECT CAST(TIMESTAMPDIFF(SECOND, recorded_at, NOW(6)) AS SIGNED) FROM auth_event",
    )
    .fetch_one(&w.pool)
    .await
    .expect("recorded_at");
    assert!((0..60).contains(&late), "recorded_at is NOW(6): {late}");
}

/// AU4 criterion 3: the three planned indexes exist, besides the primary key.
#[tokio::test]
async fn the_planned_indexes_exist() {
    let w = World::fresh("audit_db_migration_indexes").await;
    let got: Vec<(Vec<String>, bool)> = indexes(&w.pool, "auth_event")
        .await
        .into_iter()
        .map(|(_, columns, unique)| (columns, unique))
        .collect();
    let want: Vec<(Vec<String>, bool)> = [
        (vec!["id"], true),
        (vec!["occurred_at", "id"], false),
        (vec!["self_asserted_user_id", "occurred_at"], false),
        (vec!["source_addr", "occurred_at"], false),
    ]
    .into_iter()
    .map(|(c, u)| (c.into_iter().map(str::to_string).collect(), u))
    .collect();
    let mut got_sorted = got.clone();
    got_sorted.sort();
    let mut want_sorted = want;
    want_sorted.sort();
    assert_eq!(got_sorted, want_sorted, "indexes on auth_event: {got:?}");
}

async fn insert(
    pool: &MySqlPool,
    id: &str,
    kind: u8,
    outcome: u8,
    user: Option<&str>,
    addr: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO auth_event \
         (id, occurred_at, kind, outcome, self_asserted_user_id, source_addr) \
         VALUES (?, '2026-12-01 00:00:00.000000', ?, ?, ?, ?)",
    )
    .bind(id)
    .bind(kind)
    .bind(outcome)
    .bind(user)
    .bind(addr)
    .execute(pool)
    .await
    .map(|_| ())
}

async fn count(pool: &MySqlPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM auth_event")
        .fetch_one(pool)
        .await
        .expect("count")
}

/// One direct insert: (kind, outcome, self_asserted_user_id, source_addr).
type Row = (u8, u8, Option<&'static str>, Option<&'static str>);

/// AU4 criterion 4: the engine refuses a failure with a user, a success
/// without one, kind 3, and an empty address. The valid shapes are accepted,
/// so the refusals are the `CHECK`s and not some other fault.
#[tokio::test]
async fn the_checks_refuse_each_planned_bad_row() {
    let w = World::fresh("audit_db_migration_checks").await;
    let refused: [(&str, Row); 6] = [
        ("failure with a user", (1, 2, Some("u1"), None)),
        ("success with no user", (1, 1, None, None)),
        ("kind 3", (3, 1, Some("u1"), None)),
        ("kind 0", (0, 1, Some("u1"), None)),
        ("outcome 3", (1, 3, None, None)),
        ("empty source_addr", (1, 2, None, Some(""))),
    ];
    for (n, (what, (kind, outcome, user, addr))) in refused.into_iter().enumerate() {
        let err = insert(&w.pool, &format!("bad-{n}"), kind, outcome, user, addr)
            .await
            .expect_err(what);
        assert_eq!(code(&err), CHECK_FAILED, "{what}: {err}");
    }
    assert_eq!(count(&w.pool).await, 0, "no refused row was stored");

    let accepted: [Row; 4] = [
        (1, 1, Some("u1"), Some("198.51.100.7")),
        (2, 1, Some("u1"), None),
        (1, 2, None, None),
        (2, 2, None, Some("2001:db8::1")),
    ];
    for (n, (kind, outcome, user, addr)) in accepted.into_iter().enumerate() {
        insert(&w.pool, &format!("ok-{n}"), kind, outcome, user, addr)
            .await
            .unwrap_or_else(|e| panic!("valid row {n} refused: {e}"));
    }
    assert_eq!(count(&w.pool).await, 4);
}

/// A second row with one id is refused: the id is the key (D25).
#[tokio::test]
async fn the_primary_key_refuses_a_second_row_with_one_id() {
    let w = World::fresh("audit_db_migration_duplicate").await;
    insert(&w.pool, "dup", 1, 2, None, None)
        .await
        .expect("first");
    let err = insert(&w.pool, "dup", 1, 2, None, None)
        .await
        .expect_err("second");
    assert_eq!(code(&err), DUPLICATE, "{err}");
    // NO PAD: an id with a trailing space is another id (#1107).
    insert(&w.pool, "dup ", 1, 2, None, None)
        .await
        .expect("a trailing space makes another id under utf8mb4_nopad_bin");
}

/// Every text column compares byte for byte with no trailing-space padding
/// (#1107): ids and the two filter columns are keys.
#[tokio::test]
async fn every_text_column_is_utf8mb4_nopad_bin() {
    let w = World::fresh("audit_db_migration_collation").await;
    for (name, nullable) in [
        ("id", "NO"),
        ("self_asserted_user_id", "YES"),
        ("source_addr", "YES"),
    ] {
        let c = column(&w.pool, "auth_event", name).await;
        assert!(c.column_type.starts_with("varchar("), "{name}: {c:?}");
        assert_eq!(c.nullable, nullable, "{name}: {c:?}");
        assert_eq!(
            c.collation.as_deref(),
            Some("utf8mb4_nopad_bin"),
            "auth_event.{name}: {c:?}"
        );
    }
}

/// D56's row format, held here because the class A grammar refuses the
/// clause: MariaDB's default is DYNAMIC.
#[tokio::test]
async fn auth_event_is_row_format_dynamic() {
    let w = World::fresh("audit_db_migration_row_format").await;
    let format: String = sqlx::query_scalar(
        "SELECT CAST(row_format AS CHAR) FROM information_schema.tables \
         WHERE table_schema = DATABASE() AND table_name = 'auth_event'",
    )
    .fetch_one(&w.pool)
    .await
    .expect("row format");
    assert_eq!(format, "Dynamic");
}
