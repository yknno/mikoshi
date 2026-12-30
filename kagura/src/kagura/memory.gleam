import exception
import gleam/dict.{type Dict}
import gleam/erlang/process.{type Subject}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/order
import gleam/otp/actor
import gleam/result
import gleam/set.{type Set}
import kagura.{
  type DedupKey, type ErrorReason, type JobId, type KaguraError, type NodeId,
  type PartitionKey, type PositiveLimit, type StagedSignal, type TaskKey,
  type TopicName, type TxPort, type ValidatedBatch, BackendFailure, TxPort,
}
import kagura/backend.{
  type BackendDriver, type ClaimQuery, type FailedCursor, type FailedJobSummary,
  type KaguraBackend, type LeaderPurgeOutcome, type QueueHealthStats,
  type RawClaimedRow, type ReapStats, type ResolveOutcome, Applied,
  BackendDriver, FailedJobSummary, PurgeCompleted, PurgeCounts, QueueHealthStats,
  RawClaimedRow, ReapStats, StaleLeaseIgnored,
}
import mikoshi_kernel.{type Timestamp}

const actor_timeout_ms = 5000

type ExecState {
  Ready(run_at: Timestamp)
  Leased(lease_until: Timestamp)
  Failed(failed_at: Timestamp)
}

type StoredJob {
  StoredJob(
    id: JobId,
    topic: TopicName,
    dedup_key: Option(DedupKey),
    partition_key: PartitionKey,
    schema_version: Int,
    payload_json: String,
    created_at: Timestamp,
    finished_at: Option(Timestamp),
  )
}

type StoredExec {
  StoredExec(
    job_id: JobId,
    topic: TopicName,
    partition_key: PartitionKey,
    schema_version: Int,
    priority: Int,
    state: ExecState,
    lease_token: Int,
    attempt: Int,
    max_attempts: Int,
    releases: Int,
    max_releases: Int,
    last_error: Option(ErrorReason),
  )
}

type StoredSlot {
  StoredSlot(claimed_by: NodeId, claimed_at: Timestamp)
}

/// Pure, immutable in-memory representation of the 3 `kagura` tables. Private:
/// other packages use `MemoryStore` through `backend` and `tx_port`.
type MemoryState {
  MemoryState(
    next_id: Int,
    jobs: Dict(JobId, StoredJob),
    dedup_index: Set(#(TopicName, DedupKey)),
    execs: Dict(JobId, StoredExec),
    slots: Dict(#(TaskKey, Timestamp), StoredSlot),
  )
}

fn empty_state() -> MemoryState {
  MemoryState(
    next_id: 1,
    jobs: dict.new(),
    dedup_index: set.new(),
    execs: dict.new(),
    slots: dict.new(),
  )
}

// ---------------------------------------------------------------------------
// Pure state transitions (mirroring PostgreSQL constraints & semantics)
// ---------------------------------------------------------------------------

fn insert_batch_in_state(
  state: MemoryState,
  batch: ValidatedBatch,
  now: Timestamp,
) -> Result(#(MemoryState, Int), KaguraError) {
  let topic = kagura.batch_topic(batch)
  let schema_version = kagura.batch_schema_version(batch)
  let priority = kagura.priority_to_int(kagura.batch_priority(batch))
  let budget = kagura.batch_retry_budget(batch)
  let max_attempts = kagura.budget_max_attempts(budget)
  let max_releases = kagura.budget_max_releases(budget)
  let delay_secs = kagura.delay_to_seconds(kagura.batch_delay(batch))
  use run_at <- result.try(
    mikoshi_kernel.timestamp_add_seconds(now, delay_secs)
    |> result.replace_error(BackendFailure("run_at_overflow")),
  )
  let rows = kagura.batch_rows(batch)
  let #(next_state, inserted) =
    list.fold(rows, #(state, 0), fn(acc, row) {
      let #(cur, count) = acc
      let duplicate = case row.dedup_key {
        None -> False
        Some(dk) -> set.contains(cur.dedup_index, #(topic, dk))
      }
      case duplicate {
        True -> acc
        False -> {
          let assert Ok(job_id) = kagura.new_job_id(cur.next_id)
          let job =
            StoredJob(
              id: job_id,
              topic: topic,
              dedup_key: row.dedup_key,
              partition_key: row.partition_key,
              schema_version: schema_version,
              payload_json: row.payload_json,
              created_at: now,
              finished_at: None,
            )
          let exec =
            StoredExec(
              job_id: job_id,
              topic: topic,
              partition_key: row.partition_key,
              schema_version: schema_version,
              priority: priority,
              state: Ready(run_at: run_at),
              lease_token: 0,
              attempt: 0,
              max_attempts: max_attempts,
              releases: 0,
              max_releases: max_releases,
              last_error: None,
            )
          let next_dedup = case row.dedup_key {
            None -> cur.dedup_index
            Some(dk) -> set.insert(cur.dedup_index, #(topic, dk))
          }
          let updated =
            MemoryState(
              ..cur,
              next_id: cur.next_id + 1,
              jobs: dict.insert(cur.jobs, job_id, job),
              dedup_index: next_dedup,
              execs: dict.insert(cur.execs, job_id, exec),
            )
          #(updated, count + 1)
        }
      }
    })
  Ok(#(next_state, inserted))
}

fn try_claim_recurring_slot_in_state(
  state: MemoryState,
  task_key: TaskKey,
  slot_ts: Timestamp,
  node_id: NodeId,
  now: Timestamp,
) -> #(MemoryState, Bool) {
  let key = #(task_key, slot_ts)
  case dict.has_key(state.slots, key) {
    True -> #(state, False)
    False -> #(
      MemoryState(
        ..state,
        slots: dict.insert(
          state.slots,
          key,
          StoredSlot(claimed_by: node_id, claimed_at: now),
        ),
      ),
      True,
    )
  }
}

fn reap_expired_leases_in_state(
  state: MemoryState,
  topic: TopicName,
  now: Timestamp,
  requeue_run_at: Timestamp,
  limit: PositiveLimit,
) -> #(MemoryState, ReapStats) {
  let max_rows = kagura.positive_limit_to_int(limit)
  let now_secs = mikoshi_kernel.timestamp_to_unix_seconds(now)
  let expired =
    dict.values(state.execs)
    |> list.filter_map(fn(e) {
      case e.topic == topic, e.state {
        True, Leased(lease_until:) ->
          case
            mikoshi_kernel.timestamp_to_unix_seconds(lease_until) <= now_secs
          {
            True -> Ok(#(lease_until, e))
            False -> Error(Nil)
          }
        _, _ -> Error(Nil)
      }
    })
    |> list.sort(fn(a, b) {
      case
        int.compare(
          mikoshi_kernel.timestamp_to_unix_seconds(a.0),
          mikoshi_kernel.timestamp_to_unix_seconds(b.0),
        )
      {
        order.Eq ->
          int.compare(
            kagura.job_id_to_int(a.1.job_id),
            kagura.job_id_to_int(b.1.job_id),
          )
        other -> other
      }
    })
    |> list.take(max_rows)

  list.fold(expired, #(state, ReapStats(requeued: 0, failed: 0)), fn(acc, pair) {
    let #(cur, stats) = acc
    let #(_, e) = pair
    case e.attempt >= e.max_attempts {
      True -> {
        let next_e =
          StoredExec(
            ..e,
            state: Failed(failed_at: now),
            last_error: Some(kagura.error_reason(
              "lease_expired_max_attempts_reached",
            )),
          )
        #(
          MemoryState(..cur, execs: dict.insert(cur.execs, e.job_id, next_e)),
          ReapStats(..stats, failed: stats.failed + 1),
        )
      }
      False -> {
        let next_e =
          StoredExec(
            ..e,
            state: Ready(run_at: requeue_run_at),
            last_error: Some(kagura.error_reason("lease_expired_requeued")),
          )
        #(
          MemoryState(..cur, execs: dict.insert(cur.execs, e.job_id, next_e)),
          ReapStats(..stats, requeued: stats.requeued + 1),
        )
      }
    }
  })
}

fn claim_due_in_state(
  state: MemoryState,
  query: ClaimQuery,
) -> #(MemoryState, List(RawClaimedRow)) {
  let now_secs = mikoshi_kernel.timestamp_to_unix_seconds(query.now)
  let max_rows = kagura.positive_limit_to_int(query.limit)
  let candidates =
    dict.values(state.execs)
    |> list.filter_map(fn(e) {
      case e.topic == query.topic, e.state {
        True, Ready(run_at:) ->
          case
            mikoshi_kernel.timestamp_to_unix_seconds(run_at) <= now_secs
            && e.attempt < e.max_attempts
            && e.schema_version <= query.max_supported_schema_version
          {
            True -> Ok(#(run_at, e))
            False -> Error(Nil)
          }
        _, _ -> Error(Nil)
      }
    })
    |> list.sort(fn(a, b) {
      case int.compare(a.1.priority, b.1.priority) {
        order.Eq ->
          case
            int.compare(
              mikoshi_kernel.timestamp_to_unix_seconds(a.0),
              mikoshi_kernel.timestamp_to_unix_seconds(b.0),
            )
          {
            order.Eq ->
              int.compare(
                kagura.job_id_to_int(a.1.job_id),
                kagura.job_id_to_int(b.1.job_id),
              )
            other -> other
          }
        other -> other
      }
    })

  let cap_opt =
    option.map(query.per_node_partition_cap, kagura.positive_limit_to_int)
  let #(_counts, selected_rev) =
    list.fold(candidates, #(query.active_partitions, []), fn(acc, pair) {
      let #(counts, chosen) = acc
      case list.length(chosen) >= max_rows {
        True -> acc
        False -> {
          let #(_, e) = pair
          let cur_cnt = dict.get(counts, e.partition_key) |> result.unwrap(0)
          let allowed = case cap_opt {
            None -> True
            Some(cap) -> cur_cnt < cap
          }
          case allowed {
            False -> acc
            True -> #(dict.insert(counts, e.partition_key, cur_cnt + 1), [
              e,
              ..chosen
            ])
          }
        }
      }
    })
  let selected = list.reverse(selected_rev)
  list.fold(selected, #(state, []), fn(acc, e) {
    let #(cur, out_rev) = acc
    let next_exec =
      StoredExec(
        ..e,
        state: Leased(lease_until: query.lease_until),
        attempt: e.attempt + 1,
        lease_token: e.lease_token + 1,
      )
    case dict.get(cur.jobs, e.job_id) {
      Error(Nil) -> acc
      Ok(job) -> {
        let raw =
          RawClaimedRow(
            job_id: job.id,
            dedup_key: job.dedup_key,
            partition_key: next_exec.partition_key,
            schema_version: next_exec.schema_version,
            raw_payload_json: job.payload_json,
            created_at: job.created_at,
            lease_token: next_exec.lease_token,
            lease_until: query.lease_until,
            attempt: next_exec.attempt,
            max_attempts: next_exec.max_attempts,
            releases: next_exec.releases,
            max_releases: next_exec.max_releases,
          )
        #(
          MemoryState(..cur, execs: dict.insert(cur.execs, e.job_id, next_exec)),
          [raw, ..out_rev],
        )
      }
    }
  })
  |> fn(pair) { #(pair.0, list.reverse(pair.1)) }
}

fn complete_leased_in_state(
  state: MemoryState,
  job_id: JobId,
  lease_token: Int,
  finished_at: Timestamp,
) -> #(MemoryState, ResolveOutcome) {
  case dict.get(state.execs, job_id) {
    Ok(e) ->
      case e.state, e.lease_token == lease_token {
        Leased(..), True -> {
          let next_jobs = case dict.get(state.jobs, job_id) {
            Error(Nil) -> state.jobs
            Ok(job) -> {
              let fin =
                mikoshi_kernel.timestamp_max(finished_at, job.created_at)
              dict.insert(
                state.jobs,
                job_id,
                StoredJob(..job, finished_at: Some(fin)),
              )
            }
          }
          #(
            MemoryState(
              ..state,
              jobs: next_jobs,
              execs: dict.delete(state.execs, job_id),
            ),
            Applied,
          )
        }
        _, _ -> #(state, StaleLeaseIgnored)
      }
    Error(Nil) -> #(state, StaleLeaseIgnored)
  }
}

fn release_leased_in_state(
  state: MemoryState,
  job_id: JobId,
  lease_token: Int,
  run_at: Timestamp,
  reason: ErrorReason,
) -> #(MemoryState, ResolveOutcome) {
  case dict.get(state.execs, job_id) {
    Ok(e) ->
      case e.state, e.lease_token == lease_token {
        Leased(..), True if e.attempt >= 1 && e.releases < e.max_releases -> {
          let next_e =
            StoredExec(
              ..e,
              state: Ready(run_at: run_at),
              attempt: e.attempt - 1,
              releases: e.releases + 1,
              last_error: Some(reason),
            )
          #(
            MemoryState(
              ..state,
              execs: dict.insert(state.execs, job_id, next_e),
            ),
            Applied,
          )
        }
        _, _ -> #(state, StaleLeaseIgnored)
      }
    Error(Nil) -> #(state, StaleLeaseIgnored)
  }
}

fn retry_leased_in_state(
  state: MemoryState,
  job_id: JobId,
  lease_token: Int,
  run_at: Timestamp,
  reason: ErrorReason,
) -> #(MemoryState, ResolveOutcome) {
  case dict.get(state.execs, job_id) {
    Ok(e) ->
      case e.state, e.lease_token == lease_token {
        Leased(..), True if e.attempt < e.max_attempts -> {
          let next_e =
            StoredExec(
              ..e,
              state: Ready(run_at: run_at),
              last_error: Some(reason),
            )
          #(
            MemoryState(
              ..state,
              execs: dict.insert(state.execs, job_id, next_e),
            ),
            Applied,
          )
        }
        _, _ -> #(state, StaleLeaseIgnored)
      }
    Error(Nil) -> #(state, StaleLeaseIgnored)
  }
}

fn fail_leased_in_state(
  state: MemoryState,
  job_id: JobId,
  lease_token: Int,
  failed_at: Timestamp,
  reason: ErrorReason,
) -> #(MemoryState, ResolveOutcome) {
  case dict.get(state.execs, job_id) {
    Ok(e) ->
      case e.state, e.lease_token == lease_token {
        Leased(..), True -> {
          let next_e =
            StoredExec(
              ..e,
              state: Failed(failed_at: failed_at),
              last_error: Some(reason),
            )
          #(
            MemoryState(
              ..state,
              execs: dict.insert(state.execs, job_id, next_e),
            ),
            Applied,
          )
        }
        _, _ -> #(state, StaleLeaseIgnored)
      }
    Error(Nil) -> #(state, StaleLeaseIgnored)
  }
}

fn list_failed_in_state(
  state: MemoryState,
  topic_filter: Option(TopicName),
  limit: PositiveLimit,
  cursor: Option(FailedCursor),
) -> List(FailedJobSummary) {
  let max_rows = kagura.positive_limit_to_int(limit)
  dict.values(state.execs)
  |> list.filter_map(fn(e) {
    let topic_ok = case topic_filter {
      None -> True
      Some(t) -> e.topic == t
    }
    case topic_ok, e.state, dict.get(state.jobs, e.job_id) {
      True, Failed(failed_at:), Ok(job) -> {
        let after_cursor = case cursor {
          None -> True
          Some(c) -> {
            let f_sec = mikoshi_kernel.timestamp_to_unix_seconds(failed_at)
            let c_sec =
              mikoshi_kernel.timestamp_to_unix_seconds(c.before_failed_at)
            f_sec < c_sec
            || {
              f_sec == c_sec
              && kagura.job_id_to_int(e.job_id)
              < kagura.job_id_to_int(c.before_job_id)
            }
          }
        }
        case after_cursor {
          False -> Error(Nil)
          True ->
            Ok(FailedJobSummary(
              job_id: e.job_id,
              topic: e.topic,
              dedup_key: job.dedup_key,
              partition_key: e.partition_key,
              schema_version: e.schema_version,
              attempt: e.attempt,
              max_attempts: e.max_attempts,
              failed_at: failed_at,
              last_error: option.unwrap(
                e.last_error,
                kagura.error_reason("unspecified_error"),
              ),
            ))
        }
      }
      _, _, _ -> Error(Nil)
    }
  })
  |> list.sort(fn(a, b) {
    case
      int.compare(
        mikoshi_kernel.timestamp_to_unix_seconds(b.failed_at),
        mikoshi_kernel.timestamp_to_unix_seconds(a.failed_at),
      )
    {
      order.Eq ->
        int.compare(
          kagura.job_id_to_int(b.job_id),
          kagura.job_id_to_int(a.job_id),
        )
      other -> other
    }
  })
  |> list.take(max_rows)
}

fn replay_failed_in_state(
  state: MemoryState,
  job_ids: List(JobId),
  run_at: Timestamp,
) -> #(MemoryState, #(Int, List(TopicName))) {
  case job_ids {
    [] -> #(state, #(0, []))
    _ -> {
      let target_ids =
        list.unique(job_ids)
        |> list.sort(fn(a, b) {
          int.compare(kagura.job_id_to_int(a), kagura.job_id_to_int(b))
        })
      let #(next_state, count, topics) =
        list.fold(target_ids, #(state, 0, []), fn(acc, jid) {
          let #(cur, cnt, tlist) = acc
          case dict.get(cur.execs, jid) {
            Ok(e) ->
              case e.state {
                Failed(..) -> {
                  let next_e =
                    StoredExec(
                      ..e,
                      state: Ready(run_at: run_at),
                      attempt: 0,
                      releases: 0,
                      last_error: None,
                    )
                  #(
                    MemoryState(
                      ..cur,
                      execs: dict.insert(cur.execs, jid, next_e),
                    ),
                    cnt + 1,
                    [e.topic, ..tlist],
                  )
                }
                _ -> acc
              }
            Error(Nil) -> acc
          }
        })
      #(next_state, #(count, list.unique(topics)))
    }
  }
}

fn discard_failed_in_state(
  state: MemoryState,
  job_ids: List(JobId),
) -> #(MemoryState, Int) {
  case job_ids {
    [] -> #(state, 0)
    _ -> {
      let target_ids = list.unique(job_ids)
      list.fold(target_ids, #(state, 0), fn(acc, jid) {
        let #(cur, cnt) = acc
        case dict.get(cur.execs, jid) {
          Ok(e) ->
            case e.state {
              Failed(..) -> #(delete_job(cur, jid), cnt + 1)
              _ -> acc
            }
          Error(Nil) -> acc
        }
      })
    }
  }
}

fn purge_chunk_in_state(
  state: MemoryState,
  topic: TopicName,
  finished_cutoff: Timestamp,
  failed_cutoff: Timestamp,
  limit: PositiveLimit,
) -> #(MemoryState, LeaderPurgeOutcome) {
  let max_rows = kagura.positive_limit_to_int(limit)
  let fin_cut = mikoshi_kernel.timestamp_to_unix_seconds(finished_cutoff)
  let fail_cut = mikoshi_kernel.timestamp_to_unix_seconds(failed_cutoff)

  let fin_candidates =
    dict.values(state.jobs)
    |> list.filter(fn(j) { j.topic == topic })
    |> list.filter_map(fn(j) {
      case j.finished_at {
        Some(f) ->
          case mikoshi_kernel.timestamp_to_unix_seconds(f) <= fin_cut {
            True -> Ok(#(f, j.id))
            False -> Error(Nil)
          }
        None -> Error(Nil)
      }
    })
    |> list.sort(fn(a, b) {
      case
        int.compare(
          mikoshi_kernel.timestamp_to_unix_seconds(a.0),
          mikoshi_kernel.timestamp_to_unix_seconds(b.0),
        )
      {
        order.Eq ->
          int.compare(kagura.job_id_to_int(a.1), kagura.job_id_to_int(b.1))
        other -> other
      }
    })
  let fin_batch = list.take(fin_candidates, max_rows)
  let state1 =
    list.fold(fin_batch, state, fn(cur, pair) { delete_job(cur, pair.1) })

  let dlq_candidates =
    dict.values(state1.execs)
    |> list.filter(fn(e) { e.topic == topic })
    |> list.filter_map(fn(e) {
      case e.state {
        Failed(failed_at:) ->
          case mikoshi_kernel.timestamp_to_unix_seconds(failed_at) <= fail_cut {
            True -> Ok(#(failed_at, e.job_id))
            False -> Error(Nil)
          }
        _ -> Error(Nil)
      }
    })
    |> list.sort(fn(a, b) {
      case
        int.compare(
          mikoshi_kernel.timestamp_to_unix_seconds(a.0),
          mikoshi_kernel.timestamp_to_unix_seconds(b.0),
        )
      {
        order.Eq ->
          int.compare(kagura.job_id_to_int(a.1), kagura.job_id_to_int(b.1))
        other -> other
      }
    })
  let dlq_batch = list.take(dlq_candidates, max_rows)
  let state2 =
    list.fold(dlq_batch, state1, fn(cur, pair) { delete_job(cur, pair.1) })

  let fin_del = list.length(fin_batch)
  let dlq_del = list.length(dlq_batch)
  let has_more =
    list.length(fin_candidates) > max_rows
    || list.length(dlq_candidates) > max_rows

  #(
    state2,
    PurgeCompleted(PurgeCounts(
      finished_jobs_deleted: fin_del,
      failed_jobs_deleted: dlq_del,
      has_more: has_more,
    )),
  )
}

fn purge_recurring_slots_in_state(
  state: MemoryState,
  task_key: TaskKey,
  cutoff: Timestamp,
  limit: PositiveLimit,
) -> #(MemoryState, Int) {
  let max_rows = kagura.positive_limit_to_int(limit)
  let slot_cut = mikoshi_kernel.timestamp_to_unix_seconds(cutoff)
  let slot_candidates =
    dict.to_list(state.slots)
    |> list.filter_map(fn(pair) {
      let #(key, slot) = pair
      case
        key.0 == task_key
        && mikoshi_kernel.timestamp_to_unix_seconds(slot.claimed_at) <= slot_cut
      {
        True -> Ok(#(slot.claimed_at, key))
        False -> Error(Nil)
      }
    })
    |> list.sort(fn(a, b) {
      int.compare(
        mikoshi_kernel.timestamp_to_unix_seconds(a.0),
        mikoshi_kernel.timestamp_to_unix_seconds(b.0),
      )
    })
  let slot_batch = list.take(slot_candidates, max_rows)
  let next =
    list.fold(slot_batch, state, fn(cur, pair) {
      MemoryState(..cur, slots: dict.delete(cur.slots, pair.1))
    })

  #(next, list.length(slot_batch))
}

fn inspect_health_in_state(
  state: MemoryState,
  topic_filter: Option(TopicName),
  now: Timestamp,
) -> QueueHealthStats {
  let now_secs = mikoshi_kernel.timestamp_to_unix_seconds(now)
  list.fold(
    dict.values(state.execs),
    QueueHealthStats(0, 0, 0, 0, 0, 0),
    fn(acc, e) {
      let matches = case topic_filter {
        None -> True
        Some(t) -> e.topic == t
      }
      case matches, e.state {
        False, _ -> acc
        True, Ready(run_at:) -> {
          let run_secs = mikoshi_kernel.timestamp_to_unix_seconds(run_at)
          case run_secs <= now_secs {
            True -> {
              let lag = now_secs - run_secs
              QueueHealthStats(
                ..acc,
                ready_total: acc.ready_total + 1,
                ready_due: acc.ready_due + 1,
                max_due_lag_seconds: int.max(acc.max_due_lag_seconds, lag),
              )
            }
            False -> QueueHealthStats(..acc, ready_total: acc.ready_total + 1)
          }
        }
        True, Leased(lease_until:) -> {
          let lease_secs = mikoshi_kernel.timestamp_to_unix_seconds(lease_until)
          case lease_secs <= now_secs {
            True ->
              QueueHealthStats(
                ..acc,
                leased_active: acc.leased_active + 1,
                leased_expired: acc.leased_expired + 1,
              )
            False ->
              QueueHealthStats(..acc, leased_active: acc.leased_active + 1)
          }
        }
        True, Failed(..) ->
          QueueHealthStats(..acc, failed_dlq: acc.failed_dlq + 1)
      }
    },
  )
}

fn delete_job(state: MemoryState, job_id: JobId) -> MemoryState {
  let next_dedup = case dict.get(state.jobs, job_id) {
    Ok(job) ->
      case job.dedup_key {
        None -> state.dedup_index
        Some(dk) -> set.delete(state.dedup_index, #(job.topic, dk))
      }
    Error(Nil) -> state.dedup_index
  }
  MemoryState(
    ..state,
    jobs: dict.delete(state.jobs, job_id),
    dedup_index: next_dedup,
    execs: dict.delete(state.execs, job_id),
  )
}

// ---------------------------------------------------------------------------
// Standalone OTP Actor wrapper (`MemoryStore`)
// ---------------------------------------------------------------------------

pub opaque type MemoryStore {
  MemoryStore(subject: Subject(Message))
}

type Message {
  InsertBatch(
    batch: ValidatedBatch,
    now: Timestamp,
    reply: Subject(Result(Int, KaguraError)),
  )
  ClaimSlot(
    task_key: TaskKey,
    slot_ts: Timestamp,
    node_id: NodeId,
    now: Timestamp,
    reply: Subject(Bool),
  )
  Reap(
    topic: TopicName,
    now: Timestamp,
    requeue_run_at: Timestamp,
    limit: PositiveLimit,
    reply: Subject(ReapStats),
  )
  Claim(query: ClaimQuery, reply: Subject(List(RawClaimedRow)))
  Complete(
    job_id: JobId,
    lease_token: Int,
    finished_at: Timestamp,
    reply: Subject(ResolveOutcome),
  )
  Release(
    job_id: JobId,
    lease_token: Int,
    run_at: Timestamp,
    reason: ErrorReason,
    reply: Subject(ResolveOutcome),
  )
  Retry(
    job_id: JobId,
    lease_token: Int,
    run_at: Timestamp,
    reason: ErrorReason,
    reply: Subject(ResolveOutcome),
  )
  Fail(
    job_id: JobId,
    lease_token: Int,
    failed_at: Timestamp,
    reason: ErrorReason,
    reply: Subject(ResolveOutcome),
  )
  ListFailed(
    topic: Option(TopicName),
    limit: PositiveLimit,
    cursor: Option(FailedCursor),
    reply: Subject(List(FailedJobSummary)),
  )
  Replay(
    job_ids: List(JobId),
    run_at: Timestamp,
    reply: Subject(#(Int, List(TopicName))),
  )
  Discard(job_ids: List(JobId), reply: Subject(Int))
  Purge(
    topic: TopicName,
    finished_cutoff: Timestamp,
    failed_cutoff: Timestamp,
    limit: PositiveLimit,
    reply: Subject(LeaderPurgeOutcome),
  )
  PurgeSlots(
    task_key: TaskKey,
    cutoff: Timestamp,
    limit: PositiveLimit,
    reply: Subject(Int),
  )
  Inspect(
    topic: Option(TopicName),
    now: Timestamp,
    reply: Subject(QueueHealthStats),
  )
  TryCommit(
    expected_version: Int,
    next_state: MemoryState,
    reply: Subject(Bool),
  )
  GetVersionedState(reply: Subject(#(Int, MemoryState)))
  Stop(reply: Subject(Nil))
}

type ActorState {
  ActorState(version: Int, db: MemoryState)
}

pub fn start() -> actor.StartResult(MemoryStore) {
  actor.new(ActorState(version: 0, db: empty_state()))
  |> actor.on_message(handle_message)
  |> actor.start
  |> result.map(fn(started) {
    actor.Started(pid: started.pid, data: MemoryStore(subject: started.data))
  })
}

pub fn stop(store: MemoryStore) -> Nil {
  process.call(store.subject, waiting: actor_timeout_ms, sending: Stop)
}

pub fn tx_port(store: MemoryStore) -> TxPort {
  TxPort(
    insert_batch: fn(batch, now) {
      process.call(
        store.subject,
        waiting: actor_timeout_ms,
        sending: InsertBatch(batch, now, _),
      )
    },
    try_claim_recurring_slot: fn(task_key, slot_ts, node_id, now) {
      Ok(
        process.call(
          store.subject,
          waiting: actor_timeout_ms,
          sending: ClaimSlot(task_key, slot_ts, node_id, now, _),
        ),
      )
    },
  )
}

pub fn backend(store: MemoryStore) -> KaguraBackend {
  backend.from_driver(driver(store))
}

fn driver(store: MemoryStore) -> BackendDriver {
  BackendDriver(
    reap_expired_leases: fn(topic, now, requeue_run_at, limit) {
      Ok(
        process.call(store.subject, waiting: actor_timeout_ms, sending: Reap(
          topic,
          now,
          requeue_run_at,
          limit,
          _,
        )),
      )
    },
    claim_due: fn(query) {
      Ok(
        process.call(store.subject, waiting: actor_timeout_ms, sending: Claim(
          query,
          _,
        )),
      )
    },
    complete_leased: fn(job_id, lease_token, finished_at) {
      Ok(
        process.call(
          store.subject,
          waiting: actor_timeout_ms,
          sending: Complete(job_id, lease_token, finished_at, _),
        ),
      )
    },
    release_leased: fn(job_id, lease_token, run_at, reason) {
      Ok(
        process.call(store.subject, waiting: actor_timeout_ms, sending: Release(
          job_id,
          lease_token,
          run_at,
          reason,
          _,
        )),
      )
    },
    retry_leased: fn(job_id, lease_token, run_at, reason) {
      Ok(
        process.call(store.subject, waiting: actor_timeout_ms, sending: Retry(
          job_id,
          lease_token,
          run_at,
          reason,
          _,
        )),
      )
    },
    fail_leased: fn(job_id, lease_token, failed_at, reason) {
      Ok(
        process.call(store.subject, waiting: actor_timeout_ms, sending: Fail(
          job_id,
          lease_token,
          failed_at,
          reason,
          _,
        )),
      )
    },
    list_failed: fn(topic, limit, cursor) {
      Ok(
        process.call(
          store.subject,
          waiting: actor_timeout_ms,
          sending: ListFailed(topic, limit, cursor, _),
        ),
      )
    },
    replay_failed: fn(job_ids, run_at) {
      Ok(
        process.call(store.subject, waiting: actor_timeout_ms, sending: Replay(
          job_ids,
          run_at,
          _,
        )),
      )
    },
    discard_failed: fn(job_ids) {
      Ok(
        process.call(store.subject, waiting: actor_timeout_ms, sending: Discard(
          job_ids,
          _,
        )),
      )
    },
    try_claim_recurring_slot: fn(task_key, slot_ts, node_id, now) {
      Ok(
        process.call(
          store.subject,
          waiting: actor_timeout_ms,
          sending: ClaimSlot(task_key, slot_ts, node_id, now, _),
        ),
      )
    },
    run_tx: fn(body) { run_tx(store, body) },
    purge_chunk: fn(topic, fin, fail, limit) {
      Ok(
        process.call(store.subject, waiting: actor_timeout_ms, sending: Purge(
          topic,
          fin,
          fail,
          limit,
          _,
        )),
      )
    },
    purge_recurring_slots: fn(task_key, cutoff, limit) {
      Ok(
        process.call(
          store.subject,
          waiting: actor_timeout_ms,
          sending: PurgeSlots(task_key, cutoff, limit, _),
        ),
      )
    },
    inspect_health: fn(topic, now) {
      Ok(
        process.call(store.subject, waiting: actor_timeout_ms, sending: Inspect(
          topic,
          now,
          _,
        )),
      )
    },
  )
}

fn run_tx(
  store: MemoryStore,
  body: fn(TxPort) -> Result(#(Int, StagedSignal), KaguraError),
) -> Result(#(Int, StagedSignal), KaguraError) {
  let #(version, initial_state) =
    process.call(
      store.subject,
      waiting: actor_timeout_ms,
      sending: GetVersionedState,
    )
  let assert Ok(tx_actor) =
    actor.new(#(initial_state, False))
    |> actor.on_message(fn(pair, msg) {
      let #(st, mutated) = pair
      case msg {
        TxInsert(batch, now, reply) ->
          case insert_batch_in_state(st, batch, now) {
            Ok(#(next, cnt)) -> {
              process.send(reply, Ok(cnt))
              actor.continue(#(next, mutated || cnt > 0))
            }
            Error(err) -> {
              process.send(reply, Error(err))
              actor.continue(#(st, mutated))
            }
          }
        TxClaimSlot(tk, slot_ts, nid, now, reply) -> {
          let #(next, claimed) =
            try_claim_recurring_slot_in_state(st, tk, slot_ts, nid, now)
          process.send(reply, Ok(claimed))
          actor.continue(#(next, mutated || claimed))
        }
        TxFinish(reply) -> {
          process.send(reply, #(st, mutated))
          actor.stop()
        }
        TxAbort -> actor.stop()
      }
    })
    |> actor.start
  let tx_sub = tx_actor.data
  let tx =
    TxPort(
      insert_batch: fn(batch, now) {
        process.call(tx_sub, waiting: actor_timeout_ms, sending: TxInsert(
          batch,
          now,
          _,
        ))
      },
      try_claim_recurring_slot: fn(tk, slot_ts, nid, now) {
        process.call(tx_sub, waiting: actor_timeout_ms, sending: TxClaimSlot(
          tk,
          slot_ts,
          nid,
          now,
          _,
        ))
      },
    )
  let #(res, #(final_state, mutated)) =
    exception.defer(
      fn() {
        process.unlink(tx_actor.pid)
        process.send(tx_sub, TxAbort)
      },
      fn() {
        let out = body(tx)
        process.unlink(tx_actor.pid)
        let st_and_flag =
          process.call(tx_sub, waiting: actor_timeout_ms, sending: TxFinish)
        #(out, st_and_flag)
      },
    )
  case res, mutated {
    Error(err), _ -> Error(err)
    Ok(val), False -> Ok(val)
    Ok(val), True ->
      case
        process.call(
          store.subject,
          waiting: actor_timeout_ms,
          sending: TryCommit(version, final_state, _),
        )
      {
        True -> Ok(val)
        False -> Error(kagura.BackendRetryable("memory_tx_conflict"))
      }
  }
}

type TxMsg {
  TxInsert(
    batch: ValidatedBatch,
    now: Timestamp,
    reply: Subject(Result(Int, KaguraError)),
  )
  TxClaimSlot(
    task_key: TaskKey,
    slot_ts: Timestamp,
    node_id: NodeId,
    now: Timestamp,
    reply: Subject(Result(Bool, KaguraError)),
  )
  TxFinish(reply: Subject(#(MemoryState, Bool)))
  TxAbort
}

fn handle_message(
  state: ActorState,
  msg: Message,
) -> actor.Next(ActorState, Message) {
  case msg {
    GetVersionedState(reply) -> {
      process.send(reply, #(state.version, state.db))
      actor.continue(state)
    }
    TryCommit(expected_version, next_state, reply) ->
      case state.version == expected_version {
        True -> {
          process.send(reply, True)
          actor.continue(ActorState(version: state.version + 1, db: next_state))
        }
        False -> {
          process.send(reply, False)
          actor.continue(state)
        }
      }
    InsertBatch(batch, now, reply) ->
      case insert_batch_in_state(state.db, batch, now) {
        Ok(#(next_db, cnt)) -> {
          process.send(reply, Ok(cnt))
          actor.continue(next_actor_state(state, next_db, cnt > 0))
        }
        Error(err) -> {
          process.send(reply, Error(err))
          actor.continue(state)
        }
      }
    ClaimSlot(task_key, slot_ts, node_id, now, reply) -> {
      let #(next_db, claimed) =
        try_claim_recurring_slot_in_state(
          state.db,
          task_key,
          slot_ts,
          node_id,
          now,
        )
      process.send(reply, claimed)
      actor.continue(next_actor_state(state, next_db, claimed))
    }
    Reap(topic, now, requeue_run_at, limit, reply) -> {
      let #(next_db, stats) =
        reap_expired_leases_in_state(
          state.db,
          topic,
          now,
          requeue_run_at,
          limit,
        )
      process.send(reply, stats)
      actor.continue(next_actor_state(
        state,
        next_db,
        stats.requeued > 0 || stats.failed > 0,
      ))
    }
    Claim(query, reply) -> {
      let #(next_db, rows) = claim_due_in_state(state.db, query)
      process.send(reply, rows)
      actor.continue(next_actor_state(state, next_db, rows != []))
    }
    Complete(job_id, lease_token, finished_at, reply) -> {
      let #(next_db, out) =
        complete_leased_in_state(state.db, job_id, lease_token, finished_at)
      process.send(reply, out)
      actor.continue(next_actor_state(state, next_db, out == Applied))
    }
    Release(job_id, lease_token, run_at, reason, reply) -> {
      let #(next_db, out) =
        release_leased_in_state(state.db, job_id, lease_token, run_at, reason)
      process.send(reply, out)
      actor.continue(next_actor_state(state, next_db, out == Applied))
    }
    Retry(job_id, lease_token, run_at, reason, reply) -> {
      let #(next_db, out) =
        retry_leased_in_state(state.db, job_id, lease_token, run_at, reason)
      process.send(reply, out)
      actor.continue(next_actor_state(state, next_db, out == Applied))
    }
    Fail(job_id, lease_token, failed_at, reason, reply) -> {
      let #(next_db, out) =
        fail_leased_in_state(state.db, job_id, lease_token, failed_at, reason)
      process.send(reply, out)
      actor.continue(next_actor_state(state, next_db, out == Applied))
    }
    ListFailed(topic, limit, cursor, reply) -> {
      process.send(reply, list_failed_in_state(state.db, topic, limit, cursor))
      actor.continue(state)
    }
    Replay(job_ids, run_at, reply) -> {
      let #(next_db, out) = replay_failed_in_state(state.db, job_ids, run_at)
      process.send(reply, out)
      actor.continue(next_actor_state(state, next_db, out.0 > 0))
    }
    Discard(job_ids, reply) -> {
      let #(next_db, cnt) = discard_failed_in_state(state.db, job_ids)
      process.send(reply, cnt)
      actor.continue(next_actor_state(state, next_db, cnt > 0))
    }
    PurgeSlots(task_key, cutoff, limit, reply) -> {
      let #(next_db, count) =
        purge_recurring_slots_in_state(state.db, task_key, cutoff, limit)
      process.send(reply, count)
      actor.continue(next_actor_state(state, next_db, count > 0))
    }
    Purge(topic, fin, fail, limit, reply) -> {
      let #(next_db, out) =
        purge_chunk_in_state(state.db, topic, fin, fail, limit)
      process.send(reply, out)
      let changed = case out {
        PurgeCompleted(PurgeCounts(
          finished_jobs_deleted: f,
          failed_jobs_deleted: d,
          ..,
        )) -> f > 0 || d > 0
        _ -> False
      }
      actor.continue(next_actor_state(state, next_db, changed))
    }
    Inspect(topic, now, reply) -> {
      process.send(reply, inspect_health_in_state(state.db, topic, now))
      actor.continue(state)
    }
    Stop(reply) -> {
      process.send(reply, Nil)
      actor.stop()
    }
  }
}

fn next_actor_state(
  state: ActorState,
  next_db: MemoryState,
  changed: Bool,
) -> ActorState {
  case changed {
    True -> ActorState(version: state.version + 1, db: next_db)
    False -> state
  }
}
