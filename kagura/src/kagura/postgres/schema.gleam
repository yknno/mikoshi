import gleam/bit_array
import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/set
import kagura.{type KaguraError, BackendFailure, BackendRetryable}
import kagura/postgres as kagura_pg
import pog

const migrate_advisory_lock_timeout_ms = 30_000

const migrate_tx_timeout_ms = 120_000

const status_tx_timeout_ms = 20_000

const statement_timeout_ms = 15_000

const ddl_lock_timeout_ms = 15_000

const ddl_statement_timeout_ms = 30_000

/// A single versioned, ordered schema migration step.
pub type Migration {
  Migration(version: Int, name: String, statements: List(String))
}

/// Metadata recorded in `kagura_schema_migrations` for an applied migration.
pub type AppliedMigration {
  AppliedMigration(version: Int, name: String, applied_at_unix: Int)
}

/// Read-only snapshot comparing applied DB migrations against compiled `migrations()`.
pub type MigrationStatus {
  MigrationStatus(applied: List(AppliedMigration), pending: List(Migration))
}

/// Returns the ordered PostgreSQL 18 DDL statements for the 3 `kagura` tables
/// (one SQL statement per element, no trailing semicolons).
pub fn ddl_statements() -> List(String) {
  [
    // 1. kagura_jobs: immutable payload & audit history
    "CREATE TABLE IF NOT EXISTS kagura_jobs (
      id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      topic TEXT COLLATE \"C\" NOT NULL
        CHECK (octet_length(topic) BETWEEN 1 AND 128),
      dedup_key TEXT COLLATE \"C\"
        CHECK (dedup_key IS NULL OR octet_length(dedup_key) BETWEEN 1 AND 1024),
      partition_key TEXT COLLATE \"C\" NOT NULL
        CHECK (octet_length(partition_key) BETWEEN 1 AND 512),
      schema_version INTEGER NOT NULL
        CHECK (schema_version >= 1),
      payload_json JSONB NOT NULL,
      created_at BIGINT NOT NULL
        CHECK (created_at >= 0),
      finished_at BIGINT
        CHECK (finished_at IS NULL OR finished_at >= created_at)
    )",
    // Partial unique index avoids bloating the B-tree with (topic, NULL) rows.
    "CREATE UNIQUE INDEX IF NOT EXISTS kagura_jobs_topic_dedup_uniq
      ON kagura_jobs (topic, dedup_key)
      WHERE dedup_key IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS kagura_jobs_topic_finished_purge_idx
      ON kagura_jobs (topic, finished_at ASC, id ASC)
      WHERE finished_at IS NOT NULL",
    "ALTER TABLE kagura_jobs SET (
      autovacuum_vacuum_scale_factor = 0.05,
      autovacuum_analyze_scale_factor = 0.05
    )",
    // 2. kagura_executions: lean hot execution state
    "CREATE TABLE IF NOT EXISTS kagura_executions (
      job_id BIGINT PRIMARY KEY
        REFERENCES kagura_jobs(id) ON DELETE CASCADE,
      topic TEXT COLLATE \"C\" NOT NULL
        CHECK (octet_length(topic) BETWEEN 1 AND 128),
      partition_key TEXT COLLATE \"C\" NOT NULL
        CHECK (octet_length(partition_key) BETWEEN 1 AND 512),
      schema_version INTEGER NOT NULL
        CHECK (schema_version >= 1),
      priority INTEGER NOT NULL DEFAULT 0
        CHECK (priority BETWEEN -1000 AND 1000),
      state TEXT COLLATE \"C\" NOT NULL,
      run_at BIGINT
        CHECK (run_at IS NULL OR run_at >= 0),
      lease_until BIGINT
        CHECK (lease_until IS NULL OR lease_until >= 0),
      lease_token BIGINT NOT NULL DEFAULT 0
        CHECK (lease_token >= 0),
      attempt INTEGER NOT NULL DEFAULT 0,
      max_attempts INTEGER NOT NULL
        CHECK (max_attempts BETWEEN 1 AND 100),
      releases INTEGER NOT NULL DEFAULT 0,
      max_releases INTEGER NOT NULL DEFAULT 10
        CHECK (max_releases BETWEEN 0 AND 1000),
      failed_at BIGINT
        CHECK (failed_at IS NULL OR failed_at >= 0),
      last_error TEXT
        CHECK (last_error IS NULL OR octet_length(last_error) BETWEEN 1 AND 4096),
      CONSTRAINT kagura_executions_attempt_bounds_chk
        CHECK (attempt >= 0 AND attempt <= max_attempts),
      CONSTRAINT kagura_executions_release_bounds_chk
        CHECK (releases >= 0 AND releases <= max_releases),
      CONSTRAINT kagura_executions_state_chk CHECK (
        (
          state = 'ready'
          AND attempt < max_attempts
          AND run_at IS NOT NULL
          AND lease_until IS NULL
          AND failed_at IS NULL
        )
        OR (
          state = 'leased'
          AND attempt >= 1
          AND lease_until IS NOT NULL
          AND lease_token >= 1
          AND run_at IS NULL
          AND failed_at IS NULL
        )
        OR (
          state = 'failed'
          AND failed_at IS NOT NULL
          AND last_error IS NOT NULL
          AND octet_length(last_error) >= 1
          AND run_at IS NULL
          AND lease_until IS NULL
        )
      )
    )",
    "CREATE INDEX IF NOT EXISTS kagura_executions_ready_poll_idx
      ON kagura_executions (topic, priority ASC, run_at ASC, job_id ASC)
      INCLUDE (schema_version)
      WHERE state = 'ready'",
    "CREATE INDEX IF NOT EXISTS kagura_executions_ready_part_idx
      ON kagura_executions (topic, partition_key, priority ASC, run_at ASC, job_id ASC)
      INCLUDE (schema_version)
      WHERE state = 'ready'",
    "CREATE INDEX IF NOT EXISTS kagura_executions_leased_reap_idx
      ON kagura_executions (topic, lease_until ASC, job_id ASC)
      WHERE state = 'leased'",
    // Serves both DLQ listing and the per-topic purge (scanned backwards).
    "CREATE INDEX IF NOT EXISTS kagura_executions_failed_idx
      ON kagura_executions (topic, failed_at DESC, job_id DESC)
      WHERE state = 'failed'",
    // Serves global DLQ listing when topic_filter is None.
    "CREATE INDEX IF NOT EXISTS kagura_executions_failed_all_idx
      ON kagura_executions (failed_at DESC, job_id DESC)
      WHERE state = 'failed'",
    "ALTER TABLE kagura_executions SET (
      fillfactor = 80,
      autovacuum_vacuum_scale_factor = 0.02,
      autovacuum_analyze_scale_factor = 0.02,
      autovacuum_vacuum_cost_delay = 0
    )",
    // 3. kagura_recurring_slots: leaderless recurring task slot deduplication
    "CREATE TABLE IF NOT EXISTS kagura_recurring_slots (
      task_key TEXT COLLATE \"C\" NOT NULL
        CHECK (octet_length(task_key) BETWEEN 1 AND 128),
      slot_unix BIGINT NOT NULL
        CHECK (slot_unix >= 0),
      claimed_by TEXT NOT NULL
        CHECK (octet_length(claimed_by) BETWEEN 1 AND 256),
      claimed_at BIGINT NOT NULL
        CHECK (claimed_at >= 0),
      PRIMARY KEY (task_key, slot_unix)
    )",
    "CREATE INDEX IF NOT EXISTS kagura_recurring_slots_task_claimed_at_idx
      ON kagura_recurring_slots (task_key, claimed_at ASC)",
  ]
}

/// Ordered, versioned `kagura` schema migrations.
pub fn migrations() -> List(Migration) {
  [
    Migration(
      version: 1,
      name: "initial_kagura_schema",
      statements: ddl_statements(),
    ),
  ]
}

/// Applies all pending `kagura` migrations transactionally under a dedicated
/// 1-argument advisory lock (`hashtextextended('kagura:schema:migrate', 0)`),
/// disjoint from `kagura:purge:<topic>` and `kukuri` 2-argument locks.
/// Uses server-side `SET LOCAL lock_timeout` / `SET LOCAL statement_timeout`
/// because `pog.timeout` is ignored inside `pog.transaction`.
pub fn migrate(conn: pog.Connection) -> Result(Nil, KaguraError) {
  let known = migrations()
  use _ <- result.try(validate_migrations(known))
  case
    kagura_pg.transaction_with_timeout(conn, migrate_tx_timeout_ms, fn(tx) {
      use _ <- result.try(exec_sql(
        tx,
        "SET LOCAL lock_timeout = '"
          <> int.to_string(migrate_advisory_lock_timeout_ms)
          <> "ms'",
      ))
      use _ <- result.try(exec_sql(
        tx,
        "SET LOCAL statement_timeout = '"
          <> int.to_string(migrate_advisory_lock_timeout_ms + 5000)
          <> "ms'",
      ))
      use _ <- result.try(require_current_schema(tx))
      use _ <- result.try(
        case
          pog.query(
            "SELECT 1 FROM pg_advisory_xact_lock(hashtextextended('kagura:schema:migrate', 0))",
          )
          |> pog.returning(decode.at([0], decode.int))
          |> pog.execute(tx)
        {
          Ok(_) -> Ok(Nil)
          Error(err) -> Error(map_query_error(err))
        },
      )
      use _ <- result.try(exec_sql(
        tx,
        "SET LOCAL lock_timeout = '"
          <> int.to_string(ddl_lock_timeout_ms)
          <> "ms'",
      ))
      use _ <- result.try(exec_sql(
        tx,
        "SET LOCAL statement_timeout = '"
          <> int.to_string(ddl_statement_timeout_ms)
          <> "ms'",
      ))
      use _ <- result.try(exec_sql(
        tx,
        "CREATE TABLE IF NOT EXISTS kagura_schema_migrations (
          version INTEGER PRIMARY KEY CHECK (version >= 1),
          name TEXT NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 128),
          applied_at BIGINT NOT NULL CHECK (applied_at >= 0)
        )",
      ))
      use applied <- result.try(query_applied_migrations(tx))
      use _ <- result.try(validate_applied_names(applied, known))
      let pending = pending_migrations(applied, known)
      list.try_each(pending, fn(migration) { apply_migration(tx, migration) })
    })
  {
    Ok(Nil) -> Ok(Nil)
    Error(pog.TransactionRolledBack(err)) -> Error(err)
    Error(pog.TransactionQueryError(err)) -> Error(map_query_error(err))
  }
}

/// Read-only inspection of `kagura_schema_migrations` in `current_schema()`.
/// Runs inside a `READ ONLY` transaction with server-side `statement_timeout`.
/// Does not create tables or acquire advisory locks. Fails closed on name
/// mismatches for known versions or an empty `search_path`.
pub fn migration_status(
  conn: pog.Connection,
) -> Result(MigrationStatus, KaguraError) {
  let known = migrations()
  use _ <- result.try(validate_migrations(known))
  case
    kagura_pg.transaction_with_timeout(conn, status_tx_timeout_ms, fn(tx) {
      use _ <- result.try(exec_sql(tx, "SET TRANSACTION READ ONLY"))
      use _ <- result.try(exec_sql(
        tx,
        "SET LOCAL statement_timeout = '"
          <> int.to_string(statement_timeout_ms)
          <> "ms'",
      ))
      use _ <- result.try(require_current_schema(tx))
      use exists <- result.try(
        case
          pog.query(
            "SELECT to_regclass(format('%I.kagura_schema_migrations', current_schema())) IS NOT NULL",
          )
          |> pog.returning(decode.at([0], decode.bool))
          |> pog.execute(tx)
        {
          Ok(pog.Returned(rows: [present, ..], ..)) -> Ok(present)
          Ok(pog.Returned(rows: [], ..)) -> Ok(False)
          Error(err) -> Error(map_query_error(err))
        },
      )
      case exists {
        False -> Ok(MigrationStatus(applied: [], pending: known))
        True -> {
          use applied <- result.try(query_applied_migrations(tx))
          use _ <- result.try(validate_applied_names(applied, known))
          Ok(MigrationStatus(
            applied: applied,
            pending: pending_migrations(applied, known),
          ))
        }
      }
    })
  {
    Ok(status) -> Ok(status)
    Error(pog.TransactionRolledBack(err)) -> Error(err)
    Error(pog.TransactionQueryError(err)) -> Error(map_query_error(err))
  }
}

fn require_current_schema(tx: pog.Connection) -> Result(Nil, KaguraError) {
  case
    pog.query("SELECT current_schema()")
    |> pog.returning(decode.at([0], decode.optional(decode.string)))
    |> pog.execute(tx)
  {
    Ok(pog.Returned(rows: [Some(_), ..], ..)) -> Ok(Nil)
    Ok(pog.Returned(rows: [None, ..], ..)) | Ok(pog.Returned(rows: [], ..)) ->
      Error(BackendFailure("empty_search_path"))
    Error(err) -> Error(map_query_error(err))
  }
}

fn validate_migrations(known: List(Migration)) -> Result(Nil, KaguraError) {
  list.try_fold(known, set.new(), fn(seen, m) {
    let name_bytes = bit_array.byte_size(<<m.name:utf8>>)
    case
      m.version >= 1,
      name_bytes >= 1 && name_bytes <= 128,
      set.contains(seen, m.version)
    {
      False, _, _ -> Error(BackendFailure("invalid_migration_version"))
      _, False, _ -> Error(BackendFailure("invalid_migration_name"))
      _, _, True ->
        Error(BackendFailure(
          "duplicate_migration_version:v" <> int.to_string(m.version),
        ))
      True, True, False -> Ok(set.insert(seen, m.version))
    }
  })
  |> result.replace(Nil)
}

fn exec_sql(tx: pog.Connection, sql: String) -> Result(Nil, KaguraError) {
  case pog.query(sql) |> pog.execute(tx) {
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(map_query_error(err))
  }
}

fn query_applied_migrations(
  conn: pog.Connection,
) -> Result(List(AppliedMigration), KaguraError) {
  let row_decoder = {
    use version <- decode.field(0, decode.int)
    use name <- decode.field(1, decode.string)
    use applied_at_unix <- decode.field(2, decode.int)
    decode.success(AppliedMigration(
      version: version,
      name: name,
      applied_at_unix: applied_at_unix,
    ))
  }
  case
    pog.query(
      "SELECT version, name, applied_at FROM kagura_schema_migrations ORDER BY version ASC",
    )
    |> pog.returning(row_decoder)
    |> pog.execute(conn)
  {
    Ok(pog.Returned(rows:, ..)) -> Ok(rows)
    Error(err) -> Error(map_query_error(err))
  }
}

fn validate_applied_names(
  applied: List(AppliedMigration),
  known: List(Migration),
) -> Result(Nil, KaguraError) {
  list.try_each(applied, fn(row) {
    case list.find(known, fn(m) { m.version == row.version }) {
      Error(Nil) -> Ok(Nil)
      Ok(expected) ->
        case expected.name == row.name {
          True -> Ok(Nil)
          False ->
            Error(BackendFailure(
              "migration_name_mismatch:v" <> int.to_string(row.version),
            ))
        }
    }
  })
}

fn pending_migrations(
  applied: List(AppliedMigration),
  known: List(Migration),
) -> List(Migration) {
  known
  |> list.filter(fn(m) {
    !list.any(applied, fn(row) { row.version == m.version })
  })
  |> list.sort(fn(a, b) { int.compare(a.version, b.version) })
}

fn apply_migration(
  tx: pog.Connection,
  migration: Migration,
) -> Result(Nil, KaguraError) {
  use _ <- result.try(
    list.try_each(migration.statements, fn(sql) { exec_sql(tx, sql) }),
  )
  case
    pog.query(
      "INSERT INTO kagura_schema_migrations (version, name, applied_at)
       VALUES ($1::integer, $2::text, EXTRACT(EPOCH FROM clock_timestamp())::BIGINT)",
    )
    |> pog.parameter(pog.int(migration.version))
    |> pog.parameter(pog.text(migration.name))
    |> pog.execute(tx)
  {
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(map_query_error(err))
  }
}

/// Truncates all `kagura` tables (intended for test isolation).
/// Intentionally preserves `kagura_schema_migrations`.
pub fn truncate_all(conn: pog.Connection) -> Result(Nil, KaguraError) {
  let sql =
    "TRUNCATE TABLE kagura_executions, kagura_jobs, kagura_recurring_slots RESTART IDENTITY CASCADE"
  case
    pog.query(sql) |> pog.timeout(statement_timeout_ms) |> pog.execute(conn)
  {
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(map_query_error(err))
  }
}

fn map_query_error(err: pog.QueryError) -> KaguraError {
  case err {
    pog.PostgresqlError(code: "40001", ..) ->
      BackendRetryable("serialization_failure")
    pog.PostgresqlError(code: "40P01", ..) ->
      BackendRetryable("deadlock_detected")
    pog.PostgresqlError(code: "55P03", ..)
    | pog.PostgresqlError(code: "57P03", ..)
    | pog.PostgresqlError(code: "57P01", ..)
    | pog.PostgresqlError(code: "57P02", ..)
    | pog.PostgresqlError(code: "08000", ..)
    | pog.PostgresqlError(code: "08003", ..)
    | pog.PostgresqlError(code: "08006", ..) ->
      BackendRetryable("pg_transient:" <> err.code)
    pog.QueryTimeout -> BackendRetryable("query_timeout")
    pog.ConnectionUnavailable -> BackendRetryable("connection_unavailable")
    pog.ConstraintViolated(constraint:, ..) ->
      BackendFailure("constraint_violated:" <> constraint)
    pog.PostgresqlError(code:, name:, ..) ->
      BackendFailure("pg_error:" <> code <> ":" <> name)
    pog.UnexpectedArgumentCount(..) ->
      BackendFailure("unexpected_argument_count")
    pog.UnexpectedArgumentType(expected:, ..) ->
      BackendFailure("unexpected_argument_type:" <> expected)
    pog.UnexpectedResultType(_) -> BackendFailure("unexpected_result_type")
  }
}
