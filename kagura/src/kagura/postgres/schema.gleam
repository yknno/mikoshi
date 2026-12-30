import gleam/list
import kagura.{type KaguraError, BackendFailure}
import pog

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

/// Applies all `kagura` DDL statements idempotently against `conn`.
pub fn migrate(conn: pog.Connection) -> Result(Nil, KaguraError) {
  list.try_each(ddl_statements(), fn(sql) {
    case pog.query(sql) |> pog.timeout(15_000) |> pog.execute(conn) {
      Ok(_) -> Ok(Nil)
      Error(err) -> Error(BackendFailure(format_query_error(err)))
    }
  })
}

/// Truncates all `kagura` tables (intended for test isolation).
pub fn truncate_all(conn: pog.Connection) -> Result(Nil, KaguraError) {
  let sql =
    "TRUNCATE TABLE kagura_executions, kagura_jobs, kagura_recurring_slots RESTART IDENTITY CASCADE"
  case pog.query(sql) |> pog.timeout(15_000) |> pog.execute(conn) {
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(BackendFailure(format_query_error(err)))
  }
}

fn format_query_error(err: pog.QueryError) -> String {
  case err {
    pog.ConstraintViolated(constraint:, ..) ->
      "constraint_violated:" <> constraint
    pog.PostgresqlError(code:, name:, ..) -> "pg_error:" <> code <> ":" <> name
    pog.UnexpectedArgumentCount(..) -> "unexpected_argument_count"
    pog.UnexpectedArgumentType(expected:, ..) ->
      "unexpected_argument_type:" <> expected
    pog.UnexpectedResultType(_) -> "unexpected_result_type"
    pog.QueryTimeout -> "query_timeout"
    pog.ConnectionUnavailable -> "connection_unavailable"
  }
}
