import gleam/dict
import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import kagura.{
  type JobId, type KaguraError, type NodeId, type PositiveLimit, type TaskKey,
  type TopicName, type TxPort, type ValidatedBatch, BackendFailure,
  BackendRetryable, TxPort,
}
import kagura/backend.{
  type BackendDriver, type ClaimQuery, type FailedCursor, type FailedJobSummary,
  type KaguraBackend, type LeaderPurgeOutcome, type QueueHealthStats,
  type RawClaimedRow, type ReapStats, type ResolveOutcome, Applied,
  BackendDriver, FailedJobSummary, PurgeCompleted, PurgeCounts, PurgeLockBusy,
  QueueHealthStats, RawClaimedRow, ReapStats, StaleLeaseIgnored,
}
import mikoshi_kernel.{type Timestamp}
import pog

@external(erlang, "pg_tx_ffi", "with_checked_out")
fn with_checked_out_ffi(
  conn: pog.Connection,
  timeout_ms: Int,
  fun: fn(pog.Connection) -> Result(a, pog.TransactionError(e)),
) -> Result(Result(a, pog.TransactionError(e)), pog.QueryError)

/// Runs `callback` inside a `pog.transaction` using an explicit `pgo_pool`
/// checkout/holder deadline (`timeout_ms`) instead of `pgo_pool`'s 5000ms
/// default, so server-side `SET LOCAL lock_timeout` / `statement_timeout`
/// values > 5s are respected instead of getting forcibly disconnected at 5s.
pub fn transaction_with_timeout(
  conn: pog.Connection,
  timeout_ms: Int,
  callback: fn(pog.Connection) -> Result(a, e),
) -> Result(a, pog.TransactionError(e)) {
  let safe_timeout = int.max(timeout_ms, 100)
  case
    with_checked_out_ffi(conn, safe_timeout, fn(single_conn) {
      pog.transaction(single_conn, callback)
    })
  {
    Ok(tx_res) -> tx_res
    Error(query_err) -> Error(pog.TransactionQueryError(query_err))
  }
}

/// Why a query failed in a way that may succeed later. `kagura` only reports the
/// reason; whether to re-run the surrounding transaction is the caller's policy.
pub type TransientReason {
  SerializationFailure
  DeadlockDetected
  TransientSqlState(code: String)
  QueryTimeout
  ConnectionUnavailable
}

/// Creates a `TxPort` bound to an active `pog.transaction` connection.
pub fn tx_port(tx_conn: pog.Connection) -> TxPort {
  tx_port_with_transient_hook(tx_conn, fn(_) { Nil })
}

/// Creates a `TxPort` bound to an active `pog.transaction` connection that
/// reports every transient failure to `on_transient`. The caller owns the
/// transaction, so it also decides which reasons are worth re-running it for.
pub fn tx_port_with_transient_hook(
  tx_conn: pog.Connection,
  on_transient: fn(TransientReason) -> Nil,
) -> TxPort {
  TxPort(
    insert_batch: fn(batch, now) {
      insert_batch_sql(tx_conn, batch, now, on_transient)
    },
    try_claim_recurring_slot: fn(task_key, slot_ts, node_id, now) {
      try_claim_recurring_slot_sql(
        tx_conn,
        task_key,
        slot_ts,
        node_id,
        now,
        on_transient,
      )
    },
  )
}

/// Creates a PostgreSQL-backed `KaguraBackend` using `conn`.
pub fn new_backend(conn: pog.Connection) -> KaguraBackend {
  backend.from_driver(driver(conn))
}

fn driver(conn: pog.Connection) -> BackendDriver {
  let noop_hook = fn(_) { Nil }
  BackendDriver(
    reap_expired_leases: fn(topic, now, requeue_run_at, limit) {
      reap_expired_leases_sql(conn, topic, now, requeue_run_at, limit)
    },
    claim_due: fn(query) { claim_due_sql(conn, query) },
    complete_leased: fn(job_id, lease_token, finished_at) {
      complete_leased_sql(conn, job_id, lease_token, finished_at)
    },
    release_leased: fn(job_id, lease_token, run_at, reason) {
      release_leased_sql(conn, job_id, lease_token, run_at, reason)
    },
    retry_leased: fn(job_id, lease_token, run_at, reason) {
      retry_leased_sql(conn, job_id, lease_token, run_at, reason)
    },
    fail_leased: fn(job_id, lease_token, failed_at, reason) {
      fail_leased_sql(conn, job_id, lease_token, failed_at, reason)
    },
    list_failed: fn(topic, limit, cursor) {
      list_failed_sql(conn, topic, limit, cursor)
    },
    replay_failed: fn(job_ids, run_at) {
      replay_failed_sql(conn, job_ids, run_at)
    },
    discard_failed: fn(job_ids) { discard_failed_sql(conn, job_ids) },
    try_claim_recurring_slot: fn(task_key, slot_ts, node_id, now) {
      try_claim_recurring_slot_sql(
        conn,
        task_key,
        slot_ts,
        node_id,
        now,
        noop_hook,
      )
    },
    run_tx: fn(body) { run_tx_sql(conn, body) },
    purge_chunk: fn(topic, fin_cutoff, fail_cutoff, limit) {
      purge_chunk_sql(conn, topic, fin_cutoff, fail_cutoff, limit)
    },
    purge_recurring_slots: fn(task_key, cutoff, limit) {
      purge_recurring_slots_sql(conn, task_key, cutoff, limit)
    },
    inspect_health: fn(topic, now) { inspect_health_sql(conn, topic, now) },
  )
}

fn ts_to_int(ts: Timestamp) -> Int {
  mikoshi_kernel.timestamp_to_unix_seconds(ts)
}

fn ts_from_int(raw: Int) -> Result(Timestamp, KaguraError) {
  mikoshi_kernel.timestamp_from_unix_seconds(raw)
  |> result.replace_error(BackendFailure("corrupt_negative_timestamp"))
}

fn insert_batch_sql(
  conn: pog.Connection,
  batch: ValidatedBatch,
  now: Timestamp,
  on_transient: fn(TransientReason) -> Nil,
) -> Result(Int, KaguraError) {
  let rows = kagura.batch_rows(batch)
  case rows {
    [] -> Ok(0)
    _ -> {
      let delay_secs = kagura.delay_to_seconds(kagura.batch_delay(batch))
      use run_at <- result.try(
        mikoshi_kernel.timestamp_add_seconds(now, delay_secs)
        |> result.replace_error(BackendFailure("run_at_overflow")),
      )
      let topic_str = kagura.topic_name_to_string(kagura.batch_topic(batch))
      let schema_version = kagura.batch_schema_version(batch)
      let priority = kagura.priority_to_int(kagura.batch_priority(batch))
      let budget = kagura.batch_retry_budget(batch)
      let max_attempts = kagura.budget_max_attempts(budget)
      let max_releases = kagura.budget_max_releases(budget)

      let dedup_keys =
        list.map(rows, fn(r) {
          option.map(r.dedup_key, kagura.dedup_key_to_string)
        })
      let partition_keys =
        list.map(rows, fn(r) { kagura.partition_key_to_string(r.partition_key) })
      let payloads = list.map(rows, fn(r) { r.payload_json })

      let sql =
        "WITH raw_input AS (
          SELECT
            t.dedup_key COLLATE \"C\" AS dedup_key,
            t.partition_key COLLATE \"C\" AS partition_key,
            t.payload_text,
            t.ord
          FROM UNNEST($2::text[], $3::text[], $4::text[]) WITH ORDINALITY AS t(dedup_key, partition_key, payload_text, ord)
        ),
        deduped_keyed AS (
          SELECT DISTINCT ON (dedup_key COLLATE \"C\")
            dedup_key, partition_key, payload_text, ord
          FROM raw_input
          WHERE dedup_key IS NOT NULL
          ORDER BY dedup_key COLLATE \"C\" ASC, ord ASC
        ),
        ordered_input AS (
          SELECT dedup_key, partition_key, payload_text, ord FROM deduped_keyed
          UNION ALL
          SELECT dedup_key, partition_key, payload_text, ord FROM raw_input WHERE dedup_key IS NULL
        ),
        inserted_jobs AS (
          INSERT INTO kagura_jobs (
            topic, dedup_key, partition_key, schema_version, payload_json, created_at
          )
          SELECT
            $1::text,
            o.dedup_key,
            o.partition_key,
            $5::integer,
            o.payload_text::jsonb,
            $6::bigint
          FROM ordered_input o
          ORDER BY o.dedup_key COLLATE \"C\" ASC NULLS LAST, o.ord ASC
          ON CONFLICT (topic, dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING
          RETURNING id, topic, partition_key, schema_version
        ),
        inserted_execs AS (
          INSERT INTO kagura_executions (
            job_id, topic, partition_key, schema_version, priority, state,
            run_at, attempt, max_attempts, releases, max_releases
          )
          SELECT
            j.id, j.topic, j.partition_key, j.schema_version, $7::integer,
            'ready', $8::bigint, 0, $9::integer, 0, $10::integer
          FROM inserted_jobs j
          ORDER BY j.id ASC
          RETURNING job_id
        )
        SELECT COUNT(*)::integer AS enqueued_count FROM inserted_execs"

      case
        pog.query(sql)
        |> pog.parameter(pog.text(topic_str))
        |> pog.parameter(pog.array(
          fn(opt) { pog.nullable(pog.text, opt) },
          dedup_keys,
        ))
        |> pog.parameter(pog.array(pog.text, partition_keys))
        |> pog.parameter(pog.array(pog.text, payloads))
        |> pog.parameter(pog.int(schema_version))
        |> pog.parameter(pog.int(ts_to_int(now)))
        |> pog.parameter(pog.int(priority))
        |> pog.parameter(pog.int(ts_to_int(run_at)))
        |> pog.parameter(pog.int(max_attempts))
        |> pog.parameter(pog.int(max_releases))
        |> pog.returning(decode.at([0], decode.int))
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows: [count, ..], ..)) -> Ok(count)
        Ok(pog.Returned(rows: [], ..)) -> Ok(0)
        Error(err) -> Error(map_query_error(err, on_transient))
      }
    }
  }
}

fn reap_expired_leases_sql(
  conn: pog.Connection,
  topic: TopicName,
  now: Timestamp,
  requeue_run_at: Timestamp,
  limit: PositiveLimit,
) -> Result(ReapStats, KaguraError) {
  let sql =
    "WITH expired AS (
      SELECT job_id
      FROM kagura_executions
      WHERE topic = $1::text
        AND state = 'leased'
        AND lease_until <= $2::bigint
      ORDER BY lease_until ASC, job_id ASC
      LIMIT $3::integer
      FOR UPDATE SKIP LOCKED
    ),
    updated AS (
      UPDATE kagura_executions e
      SET
        state = CASE WHEN e.attempt >= e.max_attempts THEN 'failed' ELSE 'ready' END,
        run_at = CASE WHEN e.attempt >= e.max_attempts THEN NULL ELSE $4::bigint END,
        failed_at = CASE WHEN e.attempt >= e.max_attempts THEN $2::bigint ELSE NULL END,
        lease_until = NULL,
        last_error = CASE
          WHEN e.attempt >= e.max_attempts THEN 'lease_expired_max_attempts_reached'
          ELSE 'lease_expired_requeued'
        END
      FROM expired x
      WHERE e.job_id = x.job_id
        AND e.state = 'leased'
        AND e.lease_until <= $2::bigint
      RETURNING e.state
    )
    SELECT
      COUNT(*) FILTER (WHERE state = 'ready')::bigint AS requeued,
      COUNT(*) FILTER (WHERE state = 'failed')::bigint AS failed
    FROM updated"
  let decoder = {
    use requeued <- decode.field(0, decode.int)
    use failed <- decode.field(1, decode.int)
    decode.success(ReapStats(requeued: requeued, failed: failed))
  }
  case
    pog.query(sql)
    |> pog.parameter(pog.text(kagura.topic_name_to_string(topic)))
    |> pog.parameter(pog.int(ts_to_int(now)))
    |> pog.parameter(pog.int(kagura.positive_limit_to_int(limit)))
    |> pog.parameter(pog.int(ts_to_int(requeue_run_at)))
    |> pog.returning(decoder)
    |> pog.execute(conn)
  {
    Ok(pog.Returned(rows: [stats, ..], ..)) -> Ok(stats)
    Ok(pog.Returned(rows: [], ..)) -> Ok(ReapStats(requeued: 0, failed: 0))
    Error(err) -> Error(map_query_error(err, fn(_) { Nil }))
  }
}

fn claim_due_sql(
  conn: pog.Connection,
  query: ClaimQuery,
) -> Result(List(RawClaimedRow), KaguraError) {
  let raw_decoder = {
    use job_id_int <- decode.field(0, decode.int)
    use dedup_opt <- decode.field(1, decode.optional(decode.string))
    use partition_str <- decode.field(2, decode.string)
    use schema_version <- decode.field(3, decode.int)
    use payload_json <- decode.field(4, decode.string)
    use created_at_int <- decode.field(5, decode.int)
    use lease_token <- decode.field(6, decode.int)
    use lease_until_int <- decode.field(7, decode.int)
    use attempt <- decode.field(8, decode.int)
    use max_attempts <- decode.field(9, decode.int)
    use releases <- decode.field(10, decode.int)
    use max_releases <- decode.field(11, decode.int)
    decode.success(#(
      job_id_int,
      dedup_opt,
      partition_str,
      schema_version,
      payload_json,
      created_at_int,
      lease_token,
      lease_until_int,
      attempt,
      max_attempts,
      releases,
      max_releases,
    ))
  }
  let topic_str = kagura.topic_name_to_string(query.topic)
  let now_int = ts_to_int(query.now)
  let lease_until_int = ts_to_int(query.lease_until)
  let limit_int = kagura.positive_limit_to_int(query.limit)

  // Both variants update through `= ANY(ARRAY(...))` rather than a join, which
  // the planner may turn into a scan of the whole table under a generic plan.
  let exec_res = case query.per_node_partition_cap {
    None -> {
      let sql =
        "WITH locked AS (
          SELECT e.job_id
          FROM kagura_executions e
          WHERE e.topic = $1::text
            AND e.state = 'ready'
            AND e.run_at <= $2::bigint
            AND e.schema_version <= $5::integer
          ORDER BY e.priority ASC, e.run_at ASC, e.job_id ASC
          LIMIT $4::integer
          FOR UPDATE OF e SKIP LOCKED
        ),
        claimed AS (
          UPDATE kagura_executions e
          SET
            state = 'leased',
            attempt = e.attempt + 1,
            lease_token = e.lease_token + 1,
            lease_until = $3::bigint,
            run_at = NULL
          WHERE e.job_id = ANY(ARRAY(SELECT job_id FROM locked))
            AND e.state = 'ready'
          RETURNING
            e.job_id, e.partition_key, e.schema_version, e.priority,
            e.lease_token, e.lease_until, e.attempt, e.max_attempts,
            e.releases, e.max_releases
        )
        SELECT
          c.job_id, j.dedup_key, c.partition_key, c.schema_version,
          j.payload_json::text, j.created_at, c.lease_token, c.lease_until,
          c.attempt, c.max_attempts, c.releases, c.max_releases
        FROM claimed c
        JOIN kagura_jobs j ON j.id = c.job_id
        ORDER BY c.priority ASC, c.job_id ASC"
      pog.query(sql)
      |> pog.parameter(pog.text(topic_str))
      |> pog.parameter(pog.int(now_int))
      |> pog.parameter(pog.int(lease_until_int))
      |> pog.parameter(pog.int(limit_int))
      |> pog.parameter(pog.int(query.max_supported_schema_version))
      |> pog.returning(raw_decoder)
      |> pog.execute(conn)
    }
    Some(cap) -> {
      let pairs = dict.to_list(query.active_partitions)
      let active_keys =
        list.map(pairs, fn(p) { kagura.partition_key_to_string(p.0) })
      let active_counts = list.map(pairs, fn(p) { p.1 })
      // Every completed job triggers a claim, so its cost must not grow with the
      // backlog. `parts` picks the partitions to claim from, cheapest way first:
      //   1. `head`: the oldest due jobs. Enough unless saturated partitions
      //      crowd it, and exact, because it is a prefix of the claim order.
      //   2. `walk`: hops from partition to partition on the partition index,
      //      reading only each one's first due job. Runs when `head` is short.
      //   3. `every_part`: aggregates the whole backlog. Runs only when more
      //      than 1000 partitions are waiting behind the saturated ones.
      // `per_part` then locks rows (re-validated by EvalPlanQual), so pods
      // claiming the same partition skip past each other instead of starving.
      let sql =
        "WITH RECURSIVE in_flight AS (
          SELECT k COLLATE \"C\" AS partition_key, c AS active_cnt
          FROM UNNEST($5::text[], $6::integer[]) AS t(k, c)
        ),
        head AS MATERIALIZED (
          SELECT e.partition_key
          FROM kagura_executions e
          WHERE e.topic = $1::text
            AND e.state = 'ready'
            AND e.run_at <= $2::bigint
            AND e.schema_version <= $8::integer
          ORDER BY e.priority ASC, e.run_at ASC, e.job_id ASC
          LIMIT GREATEST($4::integer, 1) * 8
        ),
        head_parts AS MATERIALIZED (
          SELECT
            h.partition_key,
            LEAST(COUNT(*), $7::integer - COALESCE(MAX(f.active_cnt), 0)) AS claimable
          FROM head h
          LEFT JOIN in_flight f ON f.partition_key = h.partition_key
          GROUP BY h.partition_key
          HAVING COALESCE(MAX(f.active_cnt), 0) < $7::integer
        ),
        head_short AS MATERIALIZED (
          SELECT
            (SELECT COUNT(*) FROM head) >= GREATEST($4::integer, 1) * 8
            AND (SELECT COALESCE(SUM(claimable), 0) FROM head_parts) < $4::integer
            AS yes
        ),
        walk AS (
          (
            SELECT e.partition_key, 1 AS hops
            FROM kagura_executions e
            WHERE (SELECT yes FROM head_short)
              AND e.topic = $1::text
              AND e.state = 'ready'
            ORDER BY e.partition_key ASC
            LIMIT 1
          )
          UNION ALL
          SELECT n.partition_key, w.hops + 1
          FROM walk w
          CROSS JOIN LATERAL (
            SELECT e.partition_key
            FROM kagura_executions e
            WHERE e.topic = $1::text
              AND e.state = 'ready'
              AND e.partition_key > w.partition_key
            ORDER BY e.partition_key ASC
            LIMIT 1
          ) n
          WHERE w.hops <= 1000
        ),
        walk_cut AS MATERIALIZED (
          SELECT EXISTS (SELECT 1 FROM walk WHERE hops > 1000) AS yes
        ),
        walk_parts AS (
          SELECT w.partition_key
          FROM walk w
          LEFT JOIN in_flight f ON f.partition_key = w.partition_key
          CROSS JOIN LATERAL (
            SELECT e.priority, e.run_at, e.job_id
            FROM kagura_executions e
            WHERE e.topic = $1::text
              AND e.partition_key = w.partition_key
              AND e.state = 'ready'
              AND e.run_at <= $2::bigint
              AND e.schema_version <= $8::integer
            ORDER BY e.priority ASC, e.run_at ASC, e.job_id ASC
            LIMIT 1
          ) first_due
          WHERE NOT (SELECT yes FROM walk_cut)
            AND COALESCE(f.active_cnt, 0) < $7::integer
          ORDER BY first_due.priority ASC, first_due.run_at ASC, first_due.job_id ASC
          LIMIT GREATEST($4::integer, 1) * 8
        ),
        every_part AS (
          SELECT e.partition_key
          FROM kagura_executions e
          LEFT JOIN in_flight f ON f.partition_key = e.partition_key
          WHERE (SELECT yes FROM walk_cut)
            AND e.topic = $1::text
            AND e.state = 'ready'
            AND e.run_at <= $2::bigint
            AND e.schema_version <= $8::integer
            AND COALESCE(f.active_cnt, 0) < $7::integer
          GROUP BY e.partition_key
          ORDER BY MIN(ROW(e.priority, e.run_at, e.job_id)) ASC
          LIMIT GREATEST($4::integer, 1) * 8
        ),
        parts AS (
          SELECT partition_key FROM head_parts WHERE NOT (SELECT yes FROM head_short)
          UNION ALL
          SELECT partition_key FROM walk_parts
          UNION ALL
          SELECT partition_key FROM every_part
        ),
        per_part AS (
          SELECT l.job_id, l.priority, l.run_at
          FROM parts p
          LEFT JOIN in_flight f ON f.partition_key = p.partition_key
          CROSS JOIN LATERAL (
            SELECT e.job_id, e.priority, e.run_at
            FROM kagura_executions e
            WHERE e.topic = $1::text
              AND e.partition_key = p.partition_key
              AND e.state = 'ready'
              AND e.run_at <= $2::bigint
              AND e.schema_version <= $8::integer
            ORDER BY e.priority ASC, e.run_at ASC, e.job_id ASC
            LIMIT GREATEST($7::integer - COALESCE(f.active_cnt, 0), 0)
            FOR UPDATE OF e SKIP LOCKED
          ) l
        ),
        locked AS (
          SELECT job_id
          FROM per_part
          ORDER BY priority ASC, run_at ASC, job_id ASC
          LIMIT $4::integer
        ),
        claimed AS (
          UPDATE kagura_executions e
          SET
            state = 'leased',
            attempt = e.attempt + 1,
            lease_token = e.lease_token + 1,
            lease_until = $3::bigint,
            run_at = NULL
          WHERE e.job_id = ANY(ARRAY(SELECT job_id FROM locked))
            AND e.state = 'ready'
          RETURNING
            e.job_id, e.partition_key, e.schema_version, e.priority,
            e.lease_token, e.lease_until, e.attempt, e.max_attempts,
            e.releases, e.max_releases
        )
        SELECT
          c.job_id, j.dedup_key, c.partition_key, c.schema_version,
          j.payload_json::text, j.created_at, c.lease_token, c.lease_until,
          c.attempt, c.max_attempts, c.releases, c.max_releases
        FROM claimed c
        JOIN kagura_jobs j ON j.id = c.job_id
        ORDER BY c.priority ASC, c.job_id ASC"
      pog.query(sql)
      |> pog.parameter(pog.text(topic_str))
      |> pog.parameter(pog.int(now_int))
      |> pog.parameter(pog.int(lease_until_int))
      |> pog.parameter(pog.int(limit_int))
      |> pog.parameter(pog.array(pog.text, active_keys))
      |> pog.parameter(pog.array(pog.int, active_counts))
      |> pog.parameter(pog.int(kagura.positive_limit_to_int(cap)))
      |> pog.parameter(pog.int(query.max_supported_schema_version))
      |> pog.returning(raw_decoder)
      |> pog.execute(conn)
    }
  }

  case exec_res {
    Error(err) -> Error(map_query_error(err, fn(_) { Nil }))
    Ok(pog.Returned(rows:, ..)) ->
      list.try_map(rows, fn(row) {
        let #(
          job_id_int,
          dedup_opt,
          partition_str,
          schema_version,
          payload_json,
          created_at_int,
          lease_token,
          lease_until_int,
          attempt,
          max_attempts,
          releases,
          max_releases,
        ) = row
        use job_id <- result.try(
          kagura.new_job_id(job_id_int)
          |> result.replace_error(BackendFailure("corrupt_job_id")),
        )
        use dedup_key <- result.try(case dedup_opt {
          None -> Ok(None)
          Some(raw) ->
            kagura.new_dedup_key(raw)
            |> result.map(Some)
            |> result.replace_error(BackendFailure("corrupt_dedup_key"))
        })
        use partition_key <- result.try(
          kagura.new_partition_key(partition_str)
          |> result.replace_error(BackendFailure("corrupt_partition_key")),
        )
        use created_at <- result.try(ts_from_int(created_at_int))
        use lease_until <- result.try(ts_from_int(lease_until_int))
        Ok(RawClaimedRow(
          job_id: job_id,
          dedup_key: dedup_key,
          partition_key: partition_key,
          schema_version: schema_version,
          raw_payload_json: payload_json,
          created_at: created_at,
          lease_token: lease_token,
          lease_until: lease_until,
          attempt: attempt,
          max_attempts: max_attempts,
          releases: releases,
          max_releases: max_releases,
        ))
      })
  }
}

fn complete_leased_sql(
  conn: pog.Connection,
  job_id: JobId,
  lease_token: Int,
  finished_at: Timestamp,
) -> Result(ResolveOutcome, KaguraError) {
  let sql =
    "WITH removed AS (
      DELETE FROM kagura_executions
      WHERE job_id = $1::bigint
        AND state = 'leased'
        AND lease_token = $2::bigint
      RETURNING job_id
    )
    UPDATE kagura_jobs j
    SET finished_at = GREATEST($3::bigint, j.created_at)
    FROM removed r
    WHERE j.id = r.job_id
    RETURNING j.id"
  exec_resolve(
    pog.query(sql)
      |> pog.parameter(pog.int(kagura.job_id_to_int(job_id)))
      |> pog.parameter(pog.int(lease_token))
      |> pog.parameter(pog.int(ts_to_int(finished_at))),
    conn,
  )
}

fn release_leased_sql(
  conn: pog.Connection,
  job_id: JobId,
  lease_token: Int,
  run_at: Timestamp,
  reason: kagura.ErrorReason,
) -> Result(ResolveOutcome, KaguraError) {
  let sql =
    "UPDATE kagura_executions
    SET
      state = 'ready',
      attempt = attempt - 1,
      releases = releases + 1,
      run_at = $3::bigint,
      lease_until = NULL,
      last_error = $4::text
    WHERE job_id = $1::bigint
      AND state = 'leased'
      AND lease_token = $2::bigint
      AND attempt >= 1
      AND releases < max_releases
    RETURNING job_id"
  exec_resolve(
    pog.query(sql)
      |> pog.parameter(pog.int(kagura.job_id_to_int(job_id)))
      |> pog.parameter(pog.int(lease_token))
      |> pog.parameter(pog.int(ts_to_int(run_at)))
      |> pog.parameter(pog.text(kagura.error_reason_to_string(reason))),
    conn,
  )
}

fn retry_leased_sql(
  conn: pog.Connection,
  job_id: JobId,
  lease_token: Int,
  run_at: Timestamp,
  reason: kagura.ErrorReason,
) -> Result(ResolveOutcome, KaguraError) {
  let sql =
    "UPDATE kagura_executions
    SET
      state = 'ready',
      run_at = $3::bigint,
      lease_until = NULL,
      last_error = $4::text
    WHERE job_id = $1::bigint
      AND state = 'leased'
      AND lease_token = $2::bigint
      AND attempt < max_attempts
    RETURNING job_id"
  exec_resolve(
    pog.query(sql)
      |> pog.parameter(pog.int(kagura.job_id_to_int(job_id)))
      |> pog.parameter(pog.int(lease_token))
      |> pog.parameter(pog.int(ts_to_int(run_at)))
      |> pog.parameter(pog.text(kagura.error_reason_to_string(reason))),
    conn,
  )
}

fn fail_leased_sql(
  conn: pog.Connection,
  job_id: JobId,
  lease_token: Int,
  failed_at: Timestamp,
  reason: kagura.ErrorReason,
) -> Result(ResolveOutcome, KaguraError) {
  let sql =
    "UPDATE kagura_executions
    SET
      state = 'failed',
      failed_at = $3::bigint,
      run_at = NULL,
      lease_until = NULL,
      last_error = $4::text
    WHERE job_id = $1::bigint
      AND state = 'leased'
      AND lease_token = $2::bigint
    RETURNING job_id"
  exec_resolve(
    pog.query(sql)
      |> pog.parameter(pog.int(kagura.job_id_to_int(job_id)))
      |> pog.parameter(pog.int(lease_token))
      |> pog.parameter(pog.int(ts_to_int(failed_at)))
      |> pog.parameter(pog.text(kagura.error_reason_to_string(reason))),
    conn,
  )
}

fn exec_resolve(
  q: pog.Query(Nil),
  conn: pog.Connection,
) -> Result(ResolveOutcome, KaguraError) {
  case q |> pog.execute(conn) {
    Ok(pog.Returned(count: 0, ..)) -> Ok(StaleLeaseIgnored)
    Ok(_) -> Ok(Applied)
    Error(err) -> Error(map_query_error(err, fn(_) { Nil }))
  }
}

fn list_failed_sql(
  conn: pog.Connection,
  topic_filter: Option(TopicName),
  limit: PositiveLimit,
  cursor: Option(FailedCursor),
) -> Result(List(FailedJobSummary), KaguraError) {
  let decoder = {
    use job_id_int <- decode.field(0, decode.int)
    use topic_str <- decode.field(1, decode.string)
    use dedup_opt <- decode.field(2, decode.optional(decode.string))
    use part_str <- decode.field(3, decode.string)
    use schema_version <- decode.field(4, decode.int)
    use attempt <- decode.field(5, decode.int)
    use max_attempts <- decode.field(6, decode.int)
    use failed_at_int <- decode.field(7, decode.int)
    use last_error_str <- decode.field(8, decode.string)
    decode.success(#(
      job_id_int,
      topic_str,
      dedup_opt,
      part_str,
      schema_version,
      attempt,
      max_attempts,
      failed_at_int,
      last_error_str,
    ))
  }
  let limit_int = kagura.positive_limit_to_int(limit)
  let query_res = case topic_filter, cursor {
    Some(topic), None ->
      pog.query(
        "SELECT
          e.job_id, e.topic, j.dedup_key, e.partition_key, e.schema_version,
          e.attempt, e.max_attempts, e.failed_at, e.last_error
        FROM kagura_executions e
        JOIN kagura_jobs j ON j.id = e.job_id
        WHERE e.state = 'failed'
          AND e.topic = $1::text
        ORDER BY e.failed_at DESC, e.job_id DESC
        LIMIT $2::integer",
      )
      |> pog.parameter(pog.text(kagura.topic_name_to_string(topic)))
      |> pog.parameter(pog.int(limit_int))
      |> pog.returning(decoder)
      |> pog.execute(conn)
    Some(topic), Some(c) ->
      pog.query(
        "SELECT
          e.job_id, e.topic, j.dedup_key, e.partition_key, e.schema_version,
          e.attempt, e.max_attempts, e.failed_at, e.last_error
        FROM kagura_executions e
        JOIN kagura_jobs j ON j.id = e.job_id
        WHERE e.state = 'failed'
          AND e.topic = $1::text
          AND (e.failed_at, e.job_id) < ($3::bigint, $4::bigint)
        ORDER BY e.failed_at DESC, e.job_id DESC
        LIMIT $2::integer",
      )
      |> pog.parameter(pog.text(kagura.topic_name_to_string(topic)))
      |> pog.parameter(pog.int(limit_int))
      |> pog.parameter(pog.int(ts_to_int(c.before_failed_at)))
      |> pog.parameter(pog.int(kagura.job_id_to_int(c.before_job_id)))
      |> pog.returning(decoder)
      |> pog.execute(conn)
    None, None ->
      pog.query(
        "SELECT
          e.job_id, e.topic, j.dedup_key, e.partition_key, e.schema_version,
          e.attempt, e.max_attempts, e.failed_at, e.last_error
        FROM kagura_executions e
        JOIN kagura_jobs j ON j.id = e.job_id
        WHERE e.state = 'failed'
        ORDER BY e.failed_at DESC, e.job_id DESC
        LIMIT $1::integer",
      )
      |> pog.parameter(pog.int(limit_int))
      |> pog.returning(decoder)
      |> pog.execute(conn)
    None, Some(c) ->
      pog.query(
        "SELECT
          e.job_id, e.topic, j.dedup_key, e.partition_key, e.schema_version,
          e.attempt, e.max_attempts, e.failed_at, e.last_error
        FROM kagura_executions e
        JOIN kagura_jobs j ON j.id = e.job_id
        WHERE e.state = 'failed'
          AND (e.failed_at, e.job_id) < ($2::bigint, $3::bigint)
        ORDER BY e.failed_at DESC, e.job_id DESC
        LIMIT $1::integer",
      )
      |> pog.parameter(pog.int(limit_int))
      |> pog.parameter(pog.int(ts_to_int(c.before_failed_at)))
      |> pog.parameter(pog.int(kagura.job_id_to_int(c.before_job_id)))
      |> pog.returning(decoder)
      |> pog.execute(conn)
  }
  case query_res {
    Error(err) -> Error(map_query_error(err, fn(_) { Nil }))
    Ok(pog.Returned(rows:, ..)) ->
      list.try_map(rows, fn(row) {
        let #(
          job_id_int,
          topic_str,
          dedup_opt,
          part_str,
          schema_version,
          attempt,
          max_attempts,
          failed_at_int,
          last_error_str,
        ) = row
        use job_id <- result.try(
          kagura.new_job_id(job_id_int)
          |> result.replace_error(BackendFailure("corrupt_job_id")),
        )
        use topic <- result.try(
          kagura.new_topic_name(topic_str)
          |> result.replace_error(BackendFailure("corrupt_topic_name")),
        )
        use dedup_key <- result.try(case dedup_opt {
          None -> Ok(None)
          Some(raw) ->
            kagura.new_dedup_key(raw)
            |> result.map(Some)
            |> result.replace_error(BackendFailure("corrupt_dedup_key"))
        })
        use partition_key <- result.try(
          kagura.new_partition_key(part_str)
          |> result.replace_error(BackendFailure("corrupt_partition_key")),
        )
        use failed_at <- result.try(ts_from_int(failed_at_int))
        Ok(FailedJobSummary(
          job_id: job_id,
          topic: topic,
          dedup_key: dedup_key,
          partition_key: partition_key,
          schema_version: schema_version,
          attempt: attempt,
          max_attempts: max_attempts,
          failed_at: failed_at,
          last_error: kagura.error_reason(last_error_str),
        ))
      })
  }
}

fn replay_failed_sql(
  conn: pog.Connection,
  job_ids: List(JobId),
  run_at: Timestamp,
) -> Result(#(Int, List(TopicName)), KaguraError) {
  case job_ids {
    [] -> Ok(#(0, []))
    _ -> {
      let id_ints = list.map(job_ids, kagura.job_id_to_int)
      let sql =
        "WITH target AS (
          SELECT e.job_id
          FROM kagura_executions e
          WHERE e.job_id = ANY($1::bigint[])
            AND e.state = 'failed'
          ORDER BY e.job_id ASC
          FOR UPDATE OF e SKIP LOCKED
        )
        UPDATE kagura_executions e
        SET
          state = 'ready',
          attempt = 0,
          releases = 0,
          run_at = $2::bigint,
          failed_at = NULL,
          lease_until = NULL,
          last_error = NULL
        FROM target t
        WHERE e.job_id = t.job_id
          AND e.state = 'failed'
        RETURNING e.topic"
      case
        pog.query(sql)
        |> pog.parameter(pog.array(pog.int, id_ints))
        |> pog.parameter(pog.int(ts_to_int(run_at)))
        |> pog.returning(decode.at([0], decode.string))
        |> pog.execute(conn)
      {
        Error(err) -> Error(map_query_error(err, fn(_) { Nil }))
        Ok(pog.Returned(rows:, ..)) -> {
          use topics <- result.try(
            list.try_map(rows, fn(raw) {
              kagura.new_topic_name(raw)
              |> result.replace_error(BackendFailure("corrupt_topic_name"))
            }),
          )
          Ok(#(list.length(rows), list.unique(topics)))
        }
      }
    }
  }
}

fn discard_failed_sql(
  conn: pog.Connection,
  job_ids: List(JobId),
) -> Result(Int, KaguraError) {
  case job_ids {
    [] -> Ok(0)
    _ -> {
      let id_ints = list.map(job_ids, kagura.job_id_to_int)
      let sql =
        "WITH target AS (
          SELECT e.job_id
          FROM kagura_executions e
          WHERE e.job_id = ANY($1::bigint[])
            AND e.state = 'failed'
          ORDER BY e.job_id ASC
          FOR UPDATE OF e SKIP LOCKED
        )
        DELETE FROM kagura_jobs j
        USING target t
        WHERE j.id = t.job_id
        RETURNING j.id"
      case
        pog.query(sql)
        |> pog.parameter(pog.array(pog.int, id_ints))
        |> pog.execute(conn)
      {
        Ok(pog.Returned(count:, ..)) -> Ok(count)
        Error(err) -> Error(map_query_error(err, fn(_) { Nil }))
      }
    }
  }
}

fn try_claim_recurring_slot_sql(
  conn: pog.Connection,
  task_key: TaskKey,
  slot_ts: Timestamp,
  node_id: NodeId,
  now: Timestamp,
  on_transient: fn(TransientReason) -> Nil,
) -> Result(Bool, KaguraError) {
  let sql =
    "INSERT INTO kagura_recurring_slots (task_key, slot_unix, claimed_by, claimed_at)
    VALUES ($1::text, $2::bigint, $3::text, $4::bigint)
    ON CONFLICT (task_key, slot_unix) DO NOTHING
    RETURNING slot_unix"
  case
    pog.query(sql)
    |> pog.parameter(pog.text(kagura.task_key_to_string(task_key)))
    |> pog.parameter(pog.int(ts_to_int(slot_ts)))
    |> pog.parameter(pog.text(kagura.node_id_to_string(node_id)))
    |> pog.parameter(pog.int(ts_to_int(now)))
    |> pog.execute(conn)
  {
    Ok(pog.Returned(count: 0, ..)) -> Ok(False)
    Ok(_) -> Ok(True)
    Error(err) -> Error(map_query_error(err, on_transient))
  }
}

fn run_tx_sql(
  conn: pog.Connection,
  body: fn(TxPort) -> Result(#(Int, kagura.StagedSignal), KaguraError),
) -> Result(#(Int, kagura.StagedSignal), KaguraError) {
  case
    pog.transaction(conn, fn(tx_conn) {
      let tx = tx_port(tx_conn)
      body(tx)
    })
  {
    Ok(res) -> Ok(res)
    Error(pog.TransactionRolledBack(err)) -> Error(err)
    Error(pog.TransactionQueryError(err)) ->
      Error(map_query_error(err, fn(_) { Nil }))
  }
}

fn purge_recurring_slots_sql(
  conn: pog.Connection,
  task_key: TaskKey,
  cutoff: Timestamp,
  limit: PositiveLimit,
) -> Result(Int, KaguraError) {
  pog.query(
    "WITH slot_target AS (
      SELECT task_key, slot_unix FROM kagura_recurring_slots
      WHERE task_key = $1::text AND claimed_at <= $2::bigint
      ORDER BY claimed_at ASC, slot_unix ASC
      LIMIT $3::integer
      FOR UPDATE SKIP LOCKED
    )
    DELETE FROM kagura_recurring_slots s
    USING slot_target t
    WHERE s.task_key = t.task_key AND s.slot_unix = t.slot_unix",
  )
  |> pog.parameter(pog.text(kagura.task_key_to_string(task_key)))
  |> pog.parameter(pog.int(ts_to_int(cutoff)))
  |> pog.parameter(pog.int(kagura.positive_limit_to_int(limit)))
  |> pog.timeout(5000)
  |> exec_delete_count(conn)
}

fn purge_chunk_sql(
  conn: pog.Connection,
  topic: TopicName,
  fin_cutoff: Timestamp,
  fail_cutoff: Timestamp,
  limit: PositiveLimit,
) -> Result(LeaderPurgeOutcome, KaguraError) {
  let lim_int = kagura.positive_limit_to_int(limit)
  let topic_str = kagura.topic_name_to_string(topic)
  let delete_settled = fn(tx_conn, sql, cutoff) {
    pog.query(sql)
    |> pog.parameter(pog.text(topic_str))
    |> pog.parameter(pog.int(ts_to_int(cutoff)))
    |> pog.parameter(pog.int(lim_int))
    |> pog.timeout(5000)
    |> exec_delete_count(tx_conn)
  }
  case
    pog.transaction(conn, fn(tx_conn) {
      use acquired <- result.try(
        case
          // 1-arg 64-bit lock namespace is disjoint from 2-arg locks like kukuri's (1801545586, 2).
          pog.query(
            "SELECT pg_try_advisory_xact_lock(hashtextextended('kagura:purge:' || $1::text, 0))",
          )
          |> pog.parameter(pog.text(topic_str))
          |> pog.timeout(5000)
          |> pog.returning(decode.at([0], decode.bool))
          |> pog.execute(tx_conn)
        {
          Ok(pog.Returned(rows: [True, ..], ..)) -> Ok(True)
          Ok(_) -> Ok(False)
          Error(err) -> Error(map_query_error(err, fn(_) { Nil }))
        },
      )
      case acquired {
        False -> Ok(PurgeLockBusy)
        True -> {
          use fin_del <- result.try(delete_settled(
            tx_conn,
            "WITH fin_target AS (
              SELECT id FROM kagura_jobs
              WHERE topic = $1::text
                AND finished_at IS NOT NULL AND finished_at <= $2::bigint
              ORDER BY finished_at ASC, id ASC
              LIMIT $3::integer
              FOR UPDATE SKIP LOCKED
            )
            DELETE FROM kagura_jobs j USING fin_target t WHERE j.id = t.id",
            fin_cutoff,
          ))
          use dlq_del <- result.try(delete_settled(
            tx_conn,
            "WITH dlq_target AS (
              SELECT e.job_id FROM kagura_executions e
              WHERE e.topic = $1::text
                AND e.state = 'failed' AND e.failed_at <= $2::bigint
              ORDER BY e.failed_at ASC, e.job_id ASC
              LIMIT $3::integer
              FOR UPDATE OF e SKIP LOCKED
            )
            DELETE FROM kagura_jobs j USING dlq_target t WHERE j.id = t.job_id",
            fail_cutoff,
          ))
          let has_more = fin_del >= lim_int || dlq_del >= lim_int
          Ok(
            PurgeCompleted(PurgeCounts(
              finished_jobs_deleted: fin_del,
              failed_jobs_deleted: dlq_del,
              has_more: has_more,
            )),
          )
        }
      }
    })
  {
    Ok(outcome) -> Ok(outcome)
    Error(pog.TransactionRolledBack(err)) -> Error(err)
    Error(pog.TransactionQueryError(err)) ->
      Error(map_query_error(err, fn(_) { Nil }))
  }
}

fn exec_delete_count(
  query: pog.Query(a),
  conn: pog.Connection,
) -> Result(Int, KaguraError) {
  case pog.execute(query, conn) {
    Ok(pog.Returned(count:, ..)) -> Ok(count)
    Error(err) -> Error(map_query_error(err, fn(_) { Nil }))
  }
}

fn inspect_health_sql(
  conn: pog.Connection,
  topic_filter: Option(TopicName),
  now: Timestamp,
) -> Result(QueueHealthStats, KaguraError) {
  let sql =
    "SELECT
      COUNT(*) FILTER (WHERE state = 'ready')::bigint AS ready_total,
      COUNT(*) FILTER (WHERE state = 'ready' AND run_at <= $2::bigint)::bigint AS ready_due,
      COUNT(*) FILTER (WHERE state = 'leased')::bigint AS leased_active,
      COUNT(*) FILTER (WHERE state = 'leased' AND lease_until <= $2::bigint)::bigint AS leased_expired,
      COUNT(*) FILTER (WHERE state = 'failed')::bigint AS failed_dlq,
      COALESCE(
        MAX($2::bigint - run_at) FILTER (WHERE state = 'ready' AND run_at <= $2::bigint),
        0
      )::bigint AS max_due_lag_seconds
    FROM kagura_executions
    WHERE ($1::text IS NULL OR topic = $1::text)"
  let decoder = {
    use ready_total <- decode.field(0, decode.int)
    use ready_due <- decode.field(1, decode.int)
    use leased_active <- decode.field(2, decode.int)
    use leased_expired <- decode.field(3, decode.int)
    use failed_dlq <- decode.field(4, decode.int)
    use max_due_lag_seconds <- decode.field(5, decode.int)
    decode.success(QueueHealthStats(
      ready_total: ready_total,
      ready_due: ready_due,
      leased_active: leased_active,
      leased_expired: leased_expired,
      failed_dlq: failed_dlq,
      max_due_lag_seconds: max_due_lag_seconds,
    ))
  }
  case
    pog.query(sql)
    |> pog.parameter(pog.nullable(
      pog.text,
      option.map(topic_filter, kagura.topic_name_to_string),
    ))
    |> pog.parameter(pog.int(ts_to_int(now)))
    |> pog.returning(decoder)
    |> pog.timeout(1000)
    |> pog.execute(conn)
  {
    Ok(pog.Returned(rows: [stats, ..], ..)) -> Ok(stats)
    Ok(pog.Returned(rows: [], ..)) -> Ok(QueueHealthStats(0, 0, 0, 0, 0, 0))
    Error(err) -> Error(map_query_error(err, fn(_) { Nil }))
  }
}

fn map_query_error(
  err: pog.QueryError,
  on_transient: fn(TransientReason) -> Nil,
) -> KaguraError {
  case err {
    pog.PostgresqlError(code: "40001", ..) -> {
      on_transient(SerializationFailure)
      BackendRetryable("serialization_failure")
    }
    pog.PostgresqlError(code: "40P01", ..) -> {
      on_transient(DeadlockDetected)
      BackendRetryable("deadlock_detected")
    }
    pog.PostgresqlError(code: "55P03", ..)
    | pog.PostgresqlError(code: "57P03", ..)
    | pog.PostgresqlError(code: "57P01", ..)
    | pog.PostgresqlError(code: "57P02", ..)
    | pog.PostgresqlError(code: "08000", ..)
    | pog.PostgresqlError(code: "08003", ..)
    | pog.PostgresqlError(code: "08006", ..) -> {
      on_transient(TransientSqlState(err.code))
      BackendRetryable("pg_transient:" <> err.code)
    }
    pog.QueryTimeout -> {
      on_transient(QueryTimeout)
      BackendRetryable("query_timeout")
    }
    pog.ConnectionUnavailable -> {
      on_transient(ConnectionUnavailable)
      BackendRetryable("connection_unavailable")
    }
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
