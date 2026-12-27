import gleam/erlang/process.{type Subject, type Timer}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/otp/supervision
import gleam/result
import kukuri/port/bcl_client.{
  type BclTransportPort, type DnsResolverPort, BclDeliveryPermanentFailure,
  BclDeliveryRetryable, BclDeliverySucceeded,
}
import kukuri/port/store.{type BclOutboxRecord}
import kukuri/usecase/admin_service
import kukuri/usecase/types.{type Deps, type UsecaseError}

pub opaque type BclWorkerConfig {
  BclWorkerConfig(
    poll_interval_ms: Int,
    batch_size: Int,
    lease_seconds: Int,
    max_attempts: Int,
    base_backoff_seconds: Int,
    max_backoff_seconds: Int,
    request_timeout_ms: Int,
    max_response_bytes: Int,
  )
}

pub type BclWorkerConfigError {
  InvalidPollIntervalMs(Int)
  InvalidBatchSize(Int)
  InvalidLeaseSeconds(Int)
  InvalidMaxAttempts(Int)
  InvalidBackoffRange(base_seconds: Int, max_seconds: Int)
  InvalidRequestTimeoutMs(timeout_ms: Int, max_allowed_ms: Int)
  InvalidMaxResponseBytes(Int)
}

pub fn default_config() -> BclWorkerConfig {
  BclWorkerConfig(
    poll_interval_ms: 1000,
    batch_size: 10,
    lease_seconds: 60,
    max_attempts: 5,
    base_backoff_seconds: 5,
    max_backoff_seconds: 300,
    request_timeout_ms: bcl_client.default_timeout_ms,
    max_response_bytes: bcl_client.default_max_response_bytes,
  )
}

pub fn new_config(
  poll_interval_ms poll_interval_ms: Int,
  batch_size batch_size: Int,
  lease_seconds lease_seconds: Int,
  max_attempts max_attempts: Int,
  base_backoff_seconds base_backoff_seconds: Int,
  max_backoff_seconds max_backoff_seconds: Int,
  request_timeout_ms request_timeout_ms: Int,
  max_response_bytes max_response_bytes: Int,
) -> Result(BclWorkerConfig, BclWorkerConfigError) {
  use _ <- result.try(case poll_interval_ms >= 10 {
    True -> Ok(Nil)
    False -> Error(InvalidPollIntervalMs(poll_interval_ms))
  })
  use _ <- result.try(case batch_size >= 1 && batch_size <= 100 {
    True -> Ok(Nil)
    False -> Error(InvalidBatchSize(batch_size))
  })
  use _ <- result.try(case lease_seconds >= 5 {
    True -> Ok(Nil)
    False -> Error(InvalidLeaseSeconds(lease_seconds))
  })
  use _ <- result.try(case max_attempts >= 1 && max_attempts <= 50 {
    True -> Ok(Nil)
    False -> Error(InvalidMaxAttempts(max_attempts))
  })
  use _ <- result.try(
    case
      base_backoff_seconds >= 1 && max_backoff_seconds >= base_backoff_seconds
    {
      True -> Ok(Nil)
      False ->
        Error(InvalidBackoffRange(
          base_seconds: base_backoff_seconds,
          max_seconds: max_backoff_seconds,
        ))
    },
  )
  // Require strict headroom so a single request timeout cannot equal the full lease.
  let max_timeout_ms = lease_seconds * 1000 - 1
  use _ <- result.try(
    case request_timeout_ms >= 100 && request_timeout_ms <= max_timeout_ms {
      True -> Ok(Nil)
      False ->
        Error(InvalidRequestTimeoutMs(
          timeout_ms: request_timeout_ms,
          max_allowed_ms: max_timeout_ms,
        ))
    },
  )
  use _ <- result.try(
    case max_response_bytes >= 256 && max_response_bytes <= 65_536 {
      True -> Ok(Nil)
      False -> Error(InvalidMaxResponseBytes(max_response_bytes))
    },
  )
  Ok(BclWorkerConfig(
    poll_interval_ms: poll_interval_ms,
    batch_size: batch_size,
    lease_seconds: lease_seconds,
    max_attempts: max_attempts,
    base_backoff_seconds: base_backoff_seconds,
    max_backoff_seconds: max_backoff_seconds,
    request_timeout_ms: request_timeout_ms,
    max_response_bytes: max_response_bytes,
  ))
}

pub type BclTickStats {
  BclTickStats(
    claimed: Int,
    delivered: Int,
    retried: Int,
    failed: Int,
    lease_conflicts: Int,
  )
}

/// Computes overflow-safe exponential backoff clamped to `max_backoff_seconds`,
/// respecting an optional positive `Retry-After` hint without exceeding the cap.
pub fn compute_backoff_seconds(
  config: BclWorkerConfig,
  attempts_so_far: Int,
  retry_after_hint: Option(Int),
) -> Int {
  let steps = int.max(attempts_so_far, 0)
  let exp_backoff =
    double_clamped(
      config.base_backoff_seconds,
      config.max_backoff_seconds,
      steps,
    )
  case retry_after_hint {
    None -> exp_backoff
    Some(hint) if hint > 0 ->
      int.min(config.max_backoff_seconds, int.max(exp_backoff, hint))
    Some(_) -> exp_backoff
  }
}

fn double_clamped(current: Int, cap: Int, remaining_steps: Int) -> Int {
  case remaining_steps <= 0 || current >= cap {
    True -> int.min(current, cap)
    False ->
      case current > cap / 2 {
        True -> cap
        False -> double_clamped(current * 2, cap, remaining_steps - 1)
      }
  }
}

/// Claims up to `config.batch_size` due Back-Channel Logout jobs, mints each
/// `logout+jwt` outside DB transactions, delivers over the SSRF-safe pinned
/// HTTPS transport port, and completes, retries, or dead-letters each row
/// using monotonic lease-token fencing. All claimed jobs in the batch are
/// attempted even if an individual item encounters a transient storage error.
pub fn run_once(
  deps: Deps,
  config: BclWorkerConfig,
  dns: DnsResolverPort,
  transport: BclTransportPort,
) -> Result(BclTickStats, UsecaseError) {
  use claimed <- result.try(admin_service.claim_due_bcl_jobs(
    deps,
    config.lease_seconds,
    config.batch_size,
  ))
  let initial =
    BclTickStats(
      claimed: list.length(claimed),
      delivered: 0,
      retried: 0,
      failed: 0,
      lease_conflicts: 0,
    )
  let #(final_stats, first_err) =
    list.fold(claimed, #(initial, None), fn(acc, rec) {
      let #(stats, err_opt) = acc
      case process_claimed_job(deps, config, dns, transport, rec, stats) {
        Ok(next_stats) -> #(next_stats, err_opt)
        Error(err) ->
          case err_opt {
            None -> #(stats, Some(err))
            Some(_) -> #(stats, err_opt)
          }
      }
    })
  case first_err {
    None -> Ok(final_stats)
    Some(err) -> Error(err)
  }
}

fn process_claimed_job(
  deps: Deps,
  config: BclWorkerConfig,
  dns: DnsResolverPort,
  transport: BclTransportPort,
  rec: BclOutboxRecord,
  stats: BclTickStats,
) -> Result(BclTickStats, UsecaseError) {
  let sid = rec.job.session_id
  let cid = rec.job.client_id
  let tok = rec.lease_token
  case rec.attempts >= config.max_attempts {
    True ->
      record_terminal_outcome(
        admin_service.abandon_leased_bcl_job(
          deps,
          sid,
          cid,
          tok,
          "max_attempts_exceeded",
        ),
        stats,
        fn(s) { BclTickStats(..s, failed: s.failed + 1) },
      )
    False ->
      case admin_service.mint_backchannel_logout_token(deps, rec.job) {
        Error(types.Storage(store.Retryable(_) as store_err)) ->
          Error(types.Storage(store_err))
        Error(types.Storage(store.StorageFailure(_) as store_err)) ->
          Error(types.Storage(store_err))
        Error(permanent_err) ->
          record_terminal_outcome(
            admin_service.fail_leased_bcl_job(
              deps,
              sid,
              cid,
              tok,
              classify_mint_error_reason(permanent_err),
            ),
            stats,
            fn(s) { BclTickStats(..s, failed: s.failed + 1) },
          )
        Ok(jwt) ->
          case
            bcl_client.deliver(
              logout_uri: rec.job.logout_uri,
              logout_token: jwt,
              timeout_ms: config.request_timeout_ms,
              max_response_bytes: config.max_response_bytes,
              dns: dns,
              transport: transport,
            )
          {
            BclDeliverySucceeded(_) ->
              record_terminal_outcome(
                admin_service.complete_leased_bcl_job(deps, sid, cid, tok),
                stats,
                fn(s) { BclTickStats(..s, delivered: s.delivered + 1) },
              )
            BclDeliveryPermanentFailure(reason) ->
              record_terminal_outcome(
                admin_service.fail_leased_bcl_job(deps, sid, cid, tok, reason),
                stats,
                fn(s) { BclTickStats(..s, failed: s.failed + 1) },
              )
            BclDeliveryRetryable(reason, retry_after) ->
              handle_retryable(deps, config, rec, reason, retry_after, stats)
          }
      }
  }
}

fn classify_mint_error_reason(err: UsecaseError) -> String {
  case err {
    types.InvalidConfig(_) -> "mint_logout_token_invalid_config"
    types.Keyring(_) -> "mint_logout_token_keyring_error"
    types.CryptoFailure(_) -> "mint_logout_token_crypto_error"
    types.Claim(_) -> "mint_logout_token_claim_error"
    types.Kernel(_) -> "mint_logout_token_kernel_error"
    types.Contract(_) -> "mint_logout_token_contract_error"
    types.NotFound(_) -> "mint_logout_token_missing_dependency"
    types.Storage(store.NotFound(_)) -> "mint_logout_token_missing_dependency"
    types.Storage(store.Conflict(_)) -> "mint_logout_token_storage_conflict"
    _ -> "mint_logout_token_permanent_failure"
  }
}

fn handle_retryable(
  deps: Deps,
  config: BclWorkerConfig,
  rec: BclOutboxRecord,
  reason: String,
  retry_after: Option(Int),
  stats: BclTickStats,
) -> Result(BclTickStats, UsecaseError) {
  let sid = rec.job.session_id
  let cid = rec.job.client_id
  let tok = rec.lease_token
  case rec.attempts + 1 >= config.max_attempts {
    True ->
      record_terminal_outcome(
        admin_service.fail_leased_bcl_job(deps, sid, cid, tok, reason),
        stats,
        fn(s) { BclTickStats(..s, failed: s.failed + 1) },
      )
    False -> {
      let backoff = compute_backoff_seconds(config, rec.attempts, retry_after)
      record_terminal_outcome(
        admin_service.retry_leased_bcl_job(deps, sid, cid, tok, backoff, reason),
        stats,
        fn(s) { BclTickStats(..s, retried: s.retried + 1) },
      )
    }
  }
}

fn record_terminal_outcome(
  res: Result(Nil, UsecaseError),
  stats: BclTickStats,
  on_ok: fn(BclTickStats) -> BclTickStats,
) -> Result(BclTickStats, UsecaseError) {
  case res {
    Ok(Nil) -> Ok(on_ok(stats))
    Error(types.Storage(store.Conflict("bcl_lease_mismatch")))
    | Error(types.Storage(store.Conflict("bcl_job_already_delivered")))
    | Error(types.Storage(store.Conflict("bcl_job_already_failed"))) ->
      Ok(BclTickStats(..stats, lease_conflicts: stats.lease_conflicts + 1))
    Error(err) -> Error(err)
  }
}

// ---------------------------------------------------------------------------
// Supervised OTP periodic actor (non-blocking tick runner)
// ---------------------------------------------------------------------------

pub opaque type BclWorker {
  BclWorker(subject: Subject(Message))
}

type Message {
  ScheduledTick
  TriggerSync(reply: Subject(Result(BclTickStats, UsecaseError)))
  TickFinished(task_id: Int, result: Result(BclTickStats, UsecaseError))
  Shutdown(reply: Subject(Nil))
}

type WorkerState {
  WorkerState(
    subject: Subject(Message),
    deps: Deps,
    config: BclWorkerConfig,
    dns: DnsResolverPort,
    transport: BclTransportPort,
    timer: Option(Timer),
    next_task_id: Int,
    in_flight_task_id: Option(Int),
    active_waiters: List(Subject(Result(BclTickStats, UsecaseError))),
    queued_waiters: List(Subject(Result(BclTickStats, UsecaseError))),
  )
}

pub fn start(
  deps: Deps,
  config: BclWorkerConfig,
  dns: DnsResolverPort,
  transport: BclTransportPort,
) -> actor.StartResult(BclWorker) {
  actor.new_with_initialiser(5000, fn(subject) {
    let timer =
      process.send_after(subject, config.poll_interval_ms, ScheduledTick)
    let state =
      WorkerState(
        subject: subject,
        deps: deps,
        config: config,
        dns: dns,
        transport: transport,
        timer: Some(timer),
        next_task_id: 1,
        in_flight_task_id: None,
        active_waiters: [],
        queued_waiters: [],
      )
    actor.initialised(state)
    |> actor.returning(BclWorker(subject: subject))
    |> Ok
  })
  |> actor.on_message(handle_message)
  |> actor.start
}

pub fn supervised(
  deps: Deps,
  config: BclWorkerConfig,
  dns: DnsResolverPort,
  transport: BclTransportPort,
) -> supervision.ChildSpecification(BclWorker) {
  supervision.worker(fn() { start(deps, config, dns, transport) })
  |> supervision.restart(supervision.Transient)
}

pub fn trigger_sync(
  worker: BclWorker,
  timeout_ms: Int,
) -> Result(BclTickStats, UsecaseError) {
  process.call(worker.subject, waiting: timeout_ms, sending: TriggerSync)
}

pub fn stop(worker: BclWorker, timeout_ms: Int) -> Nil {
  process.call(worker.subject, waiting: timeout_ms, sending: Shutdown)
}

fn spawn_tick(
  state: WorkerState,
  waiters: List(Subject(Result(BclTickStats, UsecaseError))),
) -> WorkerState {
  cancel_timer_if_any(state.timer)
  let task_id = state.next_task_id
  let subject = state.subject
  let deps = state.deps
  let config = state.config
  let dns = state.dns
  let transport = state.transport
  let _ =
    process.spawn_unlinked(fn() {
      let res = run_once(deps, config, dns, transport)
      process.send(subject, TickFinished(task_id, res))
    })
  WorkerState(
    ..state,
    timer: None,
    next_task_id: task_id + 1,
    in_flight_task_id: Some(task_id),
    active_waiters: waiters,
    queued_waiters: [],
  )
}

fn cancel_timer_if_any(timer: Option(Timer)) -> Nil {
  case timer {
    Some(t) -> {
      let _ = process.cancel_timer(t)
      Nil
    }
    None -> Nil
  }
}

fn handle_message(
  state: WorkerState,
  msg: Message,
) -> actor.Next(WorkerState, Message) {
  case msg {
    ScheduledTick ->
      case state.in_flight_task_id {
        Some(_) -> actor.continue(WorkerState(..state, timer: None))
        None -> actor.continue(spawn_tick(state, []))
      }
    TriggerSync(reply) ->
      case state.in_flight_task_id {
        None -> actor.continue(spawn_tick(state, [reply]))
        Some(_) ->
          actor.continue(
            WorkerState(..state, queued_waiters: [reply, ..state.queued_waiters]),
          )
      }
    TickFinished(task_id, res) ->
      case state.in_flight_task_id == Some(task_id) {
        False -> actor.continue(state)
        True -> {
          list.each(list.reverse(state.active_waiters), fn(reply) {
            process.send(reply, res)
          })
          case state.queued_waiters {
            [] -> {
              let next_timer =
                process.send_after(
                  state.subject,
                  state.config.poll_interval_ms,
                  ScheduledTick,
                )
              actor.continue(
                WorkerState(
                  ..state,
                  timer: Some(next_timer),
                  in_flight_task_id: None,
                  active_waiters: [],
                ),
              )
            }
            queued -> actor.continue(spawn_tick(state, queued))
          }
        }
      }
    Shutdown(reply) -> {
      cancel_timer_if_any(state.timer)
      let stopped_err = Error(types.Storage(store.Retryable("worker_stopped")))
      list.each(state.active_waiters, fn(waiter) {
        process.send(waiter, stopped_err)
      })
      list.each(state.queued_waiters, fn(waiter) {
        process.send(waiter, stopped_err)
      })
      process.send(reply, Nil)
      actor.stop()
    }
  }
}
