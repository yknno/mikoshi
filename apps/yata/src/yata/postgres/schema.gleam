import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/result
import gleam/time/timestamp
import pog

/// Disjoint from `kukuri` `(1_801_545_586, 3)` and `mitama` `(1_835_627_617, 3)`.
const migrate_advisory_lock_class = 2_036_429_921

const migrate_advisory_lock_obj = 3

const purge_advisory_lock_obj = 2

const statement_timeout_ms = 15_000

const ddl_lock_timeout_ms = 15_000

pub type Migration {
  Migration(version: Int, name: String, statements: List(String))
}

pub type AppliedMigration {
  AppliedMigration(version: Int, name: String, applied_at_unix: Int)
}

pub fn migrations() -> List(Migration) {
  [
    Migration(
      version: 1,
      name: "initial_yata_schema",
      statements: v1_ddl_statements(),
    ),
  ]
}

pub fn v1_ddl_statements() -> List(String) {
  [
    "CREATE TABLE IF NOT EXISTS yata_login_attempts (
      id TEXT COLLATE \"C\" PRIMARY KEY,
      flow_id TEXT COLLATE \"C\" NOT NULL,
      state_hash BYTEA NOT NULL CHECK (octet_length(state_hash) = 32),
      cookie_hash BYTEA NOT NULL CHECK (octet_length(cookie_hash) = 32),
      onboarding_ticket_id TEXT COLLATE \"C\",
      onboarding_ticket_ciphertext BYTEA,
      onboarding_ticket_hash BYTEA CHECK (onboarding_ticket_hash IS NULL OR octet_length(onboarding_ticket_hash) = 32),
      created_at BIGINT NOT NULL CHECK (created_at >= 0),
      expires_at BIGINT NOT NULL CHECK (expires_at >= created_at),
      consumed_at BIGINT CHECK (consumed_at IS NULL OR consumed_at >= created_at),
      CONSTRAINT yata_attempts_ticket_chk CHECK (
        (onboarding_ticket_id IS NULL AND onboarding_ticket_ciphertext IS NULL AND onboarding_ticket_hash IS NULL)
        OR (onboarding_ticket_id IS NOT NULL AND onboarding_ticket_ciphertext IS NOT NULL AND onboarding_ticket_hash IS NOT NULL)
      )
    )",
    "CREATE INDEX IF NOT EXISTS yata_login_attempts_expires_idx ON yata_login_attempts (expires_at)",
  ]
}

pub fn migrate(conn: pog.Connection) -> Result(Nil, String) {
  let tx_res =
    pog.transaction(conn, fn(tx) {
      use _ <- result.try(exec_simple(
        tx,
        "SELECT set_config('statement_timeout', '"
          <> int.to_string(statement_timeout_ms)
          <> "', true)",
      ))
      use _ <- result.try(exec_simple(
        tx,
        "SELECT set_config('lock_timeout', '"
          <> int.to_string(ddl_lock_timeout_ms)
          <> "', true)",
      ))
      use _ <- result.try(
        pog.query("SELECT pg_advisory_xact_lock($1, $2)::text")
        |> pog.parameter(pog.int(migrate_advisory_lock_class))
        |> pog.parameter(pog.int(migrate_advisory_lock_obj))
        |> pog.execute(tx)
        |> result.map(fn(_) { Nil })
        |> result.replace_error("advisory_lock_failed"),
      )
      use _ <- result.try(exec_simple(
        tx,
        "CREATE TABLE IF NOT EXISTS yata_schema_migrations (
          version INTEGER PRIMARY KEY CHECK (version >= 1),
          name TEXT NOT NULL,
          applied_at BIGINT NOT NULL CHECK (applied_at >= 0)
        )",
      ))
      use applied <- result.try(list_applied_tx(tx))
      let applied_versions = list.map(applied, fn(a) { a.version })
      let #(now_sec, _ns) =
        timestamp.system_time() |> timestamp.to_unix_seconds_and_nanoseconds
      list.try_each(migrations(), fn(m) {
        case list.contains(applied_versions, m.version) {
          True -> Ok(Nil)
          False -> {
            use _ <- result.try(
              list.try_each(m.statements, fn(stmt) { exec_simple(tx, stmt) }),
            )
            pog.query(
              "INSERT INTO yata_schema_migrations (version, name, applied_at) VALUES ($1, $2, $3)",
            )
            |> pog.parameter(pog.int(m.version))
            |> pog.parameter(pog.text(m.name))
            |> pog.parameter(pog.int(now_sec))
            |> pog.execute(tx)
            |> result.map(fn(_) { Nil })
            |> result.replace_error("migration_record_failed")
          }
        }
      })
    })
  case tx_res {
    Ok(Nil) -> Ok(Nil)
    Error(pog.TransactionRolledBack(msg)) -> Error(msg)
    Error(pog.TransactionQueryError(_)) -> Error("migration_query_error")
  }
}

pub fn purge_advisory_lock_key() -> #(Int, Int) {
  #(migrate_advisory_lock_class, purge_advisory_lock_obj)
}

pub fn truncate_all(conn: pog.Connection) -> Result(Nil, String) {
  pog.query("TRUNCATE TABLE yata_login_attempts")
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.replace_error("truncate_failed")
}

fn list_applied_tx(
  tx: pog.Connection,
) -> Result(List(AppliedMigration), String) {
  pog.query(
    "SELECT version, name, applied_at FROM yata_schema_migrations ORDER BY version ASC",
  )
  |> pog.returning({
    use version <- decode.field(0, decode.int)
    use name <- decode.field(1, decode.string)
    use applied_at <- decode.field(2, decode.int)
    decode.success(AppliedMigration(
      version: version,
      name: name,
      applied_at_unix: applied_at,
    ))
  })
  |> pog.execute(tx)
  |> result.map(fn(r) { r.rows })
  |> result.replace_error("list_migrations_failed")
}

fn exec_simple(tx: pog.Connection, sql: String) -> Result(Nil, String) {
  pog.query(sql)
  |> pog.execute(tx)
  |> result.map(fn(_) { Nil })
  |> result.replace_error("ddl_failed")
}
