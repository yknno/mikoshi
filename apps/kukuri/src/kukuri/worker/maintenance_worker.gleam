import exception
import gleam/erlang/process.{
  type ExitMessage, type Pid, type Subject, type Timer,
}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/otp/supervision
import gleam/result
import kagura
import kagura/backend.{type KaguraBackend, type PurgeCounts}
import kukuri/port/store.{type PurgeStats}
import kukuri/usecase/admin_service
import kukuri/usecase/types.{
  type Deps, type ExpiredSessionSweepStats, type UsecaseError,
}
import mikoshi_kernel

const drain_timeout_ms = 5000

/// Upper bound on queue purge transactions per tick; the rest waits for the
/// next tick.
const max_queue_purge_chunks = 100

/// Recurring slots only deduplicate runs, so keep them well past any interval.
const recurring_slot_retention_seconds = 604_800

@external(erlang, "reentrancy_ffi", "parent_pid")
fn get_parent_pid() -> Result(Pid, Nil)

pub opaque type MaintenanceConfig {
  MaintenanceConfig(
    poll_interval_ms: Int,
    session_sweep_limit: Int,
    purge_retention_seconds: Int,
    dlq_retention_seconds: Int,
  )
}

pub type MaintenanceConfigError {
  InvalidPollIntervalMs(Int)
  InvalidSessionSweepLimit(Int)
  InvalidPurgeRetentionSeconds(Int)
  InvalidDlqRetentionSeconds(Int)
}

pub fn default_config() -> MaintenanceConfig {
  MaintenanceConfig(
    poll_interval_ms: 60_000,
    session_sweep_limit: 100,
    purge_retention_seconds: 300,
    dlq_retention_seconds: 604_800,
  )
}

/// `purge_retention_seconds` applies to expired kukuri rows and delivered jobs;
/// `dlq_retention_seconds` keeps failed jobs longer so operators can still
/// replay them via `/internal/queue/dlq/replay`.
pub fn new_config(
  poll_interval_ms poll_interval_ms: Int,
  session_sweep_limit session_sweep_limit: Int,
  purge_retention_seconds purge_retention_seconds: Int,
  dlq_retention_seconds dlq_retention_seconds: Int,
) -> Result(MaintenanceConfig, MaintenanceConfigError) {
  use _ <- result.try(case poll_interval_ms >= 10 {
    True -> Ok(Nil)
    False -> Error(InvalidPollIntervalMs(poll_interval_ms))
  })
  use _ <- result.try(
    case session_sweep_limit >= 1 && session_sweep_limit <= 1000 {
      True -> Ok(Nil)
      False -> Error(InvalidSessionSweepLimit(session_sweep_limit))
    },
  )
  use _ <- result.try(case purge_retention_seconds >= 0 {
    True -> Ok(Nil)
    False -> Error(InvalidPurgeRetentionSeconds(purge_retention_seconds))
  })
  use _ <- result.try(case dlq_retention_seconds >= 0 {
    True -> Ok(Nil)
    False -> Error(InvalidDlqRetentionSeconds(dlq_retention_seconds))
  })
  Ok(MaintenanceConfig(
    poll_interval_ms: poll_interval_ms,
    session_sweep_limit: session_sweep_limit,
    purge_retention_seconds: purge_retention_seconds,
    dlq_retention_seconds: dlq_retention_seconds,
  ))
}

pub type MaintenanceTickStats {
  MaintenanceTickStats(
    sweep: ExpiredSessionSweepStats,
    purge: PurgeStats,
    queue_purge: PurgeCounts,
  )
}

/// Runs one maintenance pass: first sweeps expired active sessions (so BCL
/// jobs are enqueued and session-bound grants/RTs are revoked), then runs
/// `purge_expired` using `cutoff = max(now - purge_retention_seconds, 0)` and
/// purges finished / dead-lettered jobs from `kagura_backend`. Neither purge
/// blocks the other: both run before the first error is returned.
pub fn run_once(
  deps: Deps,
  kagura_backend: KaguraBackend,
  config: MaintenanceConfig,
) -> Result(MaintenanceTickStats, UsecaseError) {
  use sweep <- result.try(admin_service.sweep_expired_sessions(
    deps,
    config.session_sweep_limit,
  ))
  let now = deps.clock.now()
  let cutoff = cutoff_before(now, config.purge_retention_seconds)
  let store_purge = admin_service.purge_expired(deps, cutoff)
  let queue_purge =
    purge_queue_loop(
      kagura_backend,
      cutoff,
      cutoff_before(now, config.dlq_retention_seconds),
      cutoff_before(now, recurring_slot_retention_seconds),
      max_queue_purge_chunks,
      backend.PurgeCounts(0, 0, 0, False),
    )
  use purge <- result.try(store_purge)
  use queue <- result.try(queue_purge)
  Ok(MaintenanceTickStats(sweep: sweep, purge: purge, queue_purge: queue))
}

fn cutoff_before(
  now: mikoshi_kernel.Timestamp,
  retention_seconds: Int,
) -> mikoshi_kernel.Timestamp {
  let unix =
    int.max(
      mikoshi_kernel.timestamp_to_unix_seconds(now) - retention_seconds,
      0,
    )
  let assert Ok(cutoff) = mikoshi_kernel.timestamp_from_unix_seconds(unix)
  cutoff
}

fn purge_queue_loop(
  kagura_backend: KaguraBackend,
  finished_cutoff: mikoshi_kernel.Timestamp,
  dlq_cutoff: mikoshi_kernel.Timestamp,
  slot_cutoff: mikoshi_kernel.Timestamp,
  chunks_left: Int,
  acc: PurgeCounts,
) -> Result(PurgeCounts, UsecaseError) {
  let assert Ok(limit) = kagura.new_positive_limit(500)
  case
    kagura_backend.purge_chunk(finished_cutoff, dlq_cutoff, slot_cutoff, limit)
  {
    Error(kagura.BackendRetryable(msg)) ->
      Error(types.Storage(store.Retryable(msg)))
    Error(kagura.BackendFailure(msg)) ->
      Error(types.Storage(store.StorageFailure(msg)))
    Error(_) -> Error(types.Storage(store.StorageFailure("queue_purge_failed")))
    // Another node is already purging.
    Ok(backend.PurgeLockBusy) -> Ok(acc)
    Ok(backend.PurgeCompleted(chunk)) -> {
      let next =
        backend.PurgeCounts(
          finished_jobs_deleted: acc.finished_jobs_deleted
            + chunk.finished_jobs_deleted,
          failed_jobs_deleted: acc.failed_jobs_deleted
            + chunk.failed_jobs_deleted,
          recurring_slots_deleted: acc.recurring_slots_deleted
            + chunk.recurring_slots_deleted,
          has_more: chunk.has_more,
        )
      case chunk.has_more && chunks_left > 1 {
        True ->
          purge_queue_loop(
            kagura_backend,
            finished_cutoff,
            dlq_cutoff,
            slot_cutoff,
            chunks_left - 1,
            next,
          )
        False -> Ok(next)
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Supervised OTP periodic actor (non-blocking tick runner with graceful drain)
// ---------------------------------------------------------------------------

pub opaque type MaintenanceWorker {
  MaintenanceWorker(subject: Subject(Message))
}

type Message {
  ScheduledTick
  TriggerSync(reply: Subject(Result(MaintenanceTickStats, UsecaseError)))
  TickFinished(task_id: Int, result: Result(MaintenanceTickStats, UsecaseError))
  TrappedExit(ExitMessage)
  DrainTimedOut
  Shutdown(reply: Subject(Nil))
}

type WorkerState {
  WorkerState(
    subject: Subject(Message),
    parent_pid: Option(Pid),
    deps: Deps,
    kagura_backend: KaguraBackend,
    config: MaintenanceConfig,
    timer: Option(Timer),
    drain_timer: Option(Timer),
    draining: Bool,
    next_task_id: Int,
    in_flight: Option(#(Int, Pid)),
    active_waiters: List(Subject(Result(MaintenanceTickStats, UsecaseError))),
    queued_waiters: List(Subject(Result(MaintenanceTickStats, UsecaseError))),
    shutdown_waiters: List(Subject(Nil)),
  )
}

pub fn start(
  deps: Deps,
  kagura_backend: KaguraBackend,
  config: MaintenanceConfig,
) -> actor.StartResult(MaintenanceWorker) {
  actor.new_with_initialiser(5000, fn(subject) {
    process.trap_exits(True)
    let parent_pid = get_parent_pid() |> option.from_result
    let selector =
      process.new_selector()
      |> process.select(subject)
      |> process.select_trapped_exits(TrappedExit)
    let timer =
      process.send_after(subject, config.poll_interval_ms, ScheduledTick)
    let state =
      WorkerState(
        subject: subject,
        parent_pid: parent_pid,
        deps: deps,
        kagura_backend: kagura_backend,
        config: config,
        timer: Some(timer),
        drain_timer: None,
        draining: False,
        next_task_id: 1,
        in_flight: None,
        active_waiters: [],
        queued_waiters: [],
        shutdown_waiters: [],
      )
    actor.initialised(state)
    |> actor.selecting(selector)
    |> actor.returning(MaintenanceWorker(subject: subject))
    |> Ok
  })
  |> actor.on_message(handle_message)
  |> actor.start
}

pub fn supervised(
  deps: Deps,
  kagura_backend: KaguraBackend,
  config: MaintenanceConfig,
) -> supervision.ChildSpecification(MaintenanceWorker) {
  supervision.worker(fn() { start(deps, kagura_backend, config) })
  |> supervision.restart(supervision.Transient)
  |> supervision.timeout(ms: drain_timeout_ms + 2000)
}

pub fn trigger_sync(
  worker: MaintenanceWorker,
  timeout_ms: Int,
) -> Result(MaintenanceTickStats, UsecaseError) {
  process.call(worker.subject, waiting: timeout_ms, sending: TriggerSync)
}

pub fn stop(worker: MaintenanceWorker, timeout_ms: Int) -> Nil {
  process.call(worker.subject, waiting: timeout_ms, sending: Shutdown)
}

fn spawn_tick(
  state: WorkerState,
  waiters: List(Subject(Result(MaintenanceTickStats, UsecaseError))),
) -> WorkerState {
  cancel_timer_if_any(state.timer)
  let task_id = state.next_task_id
  let subject = state.subject
  let deps = state.deps
  let kagura_backend = state.kagura_backend
  let config = state.config
  let pid =
    process.spawn(fn() {
      let res = run_once(deps, kagura_backend, config)
      process.send(subject, TickFinished(task_id, res))
    })
  WorkerState(
    ..state,
    timer: None,
    next_task_id: task_id + 1,
    in_flight: Some(#(task_id, pid)),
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

fn begin_parent_drain(state: WorkerState) -> actor.Next(WorkerState, Message) {
  cancel_timer_if_any(state.timer)
  let stopped_err = Error(types.Storage(store.Retryable("worker_stopped")))
  list.each(state.queued_waiters, fn(waiter) {
    process.send(waiter, stopped_err)
  })
  let next_state =
    WorkerState(..state, timer: None, draining: True, queued_waiters: [])
  case next_state.in_flight {
    None -> {
      cancel_timer_if_any(next_state.drain_timer)
      actor.stop()
    }
    Some(_) ->
      case next_state.drain_timer {
        Some(_) -> actor.continue(next_state)
        None -> {
          let dt =
            process.send_after(
              next_state.subject,
              drain_timeout_ms,
              DrainTimedOut,
            )
          actor.continue(WorkerState(..next_state, drain_timer: Some(dt)))
        }
      }
  }
}

fn finish_tick(
  state: WorkerState,
  res: Result(MaintenanceTickStats, UsecaseError),
) -> actor.Next(WorkerState, Message) {
  list.each(list.reverse(state.active_waiters), fn(reply) {
    process.send(reply, res)
  })
  case state.draining {
    True -> {
      cancel_timer_if_any(state.drain_timer)
      list.each(state.shutdown_waiters, fn(w) { process.send(w, Nil) })
      actor.stop()
    }
    False ->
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
              in_flight: None,
              active_waiters: [],
            ),
          )
        }
        queued -> actor.continue(spawn_tick(state, queued))
      }
  }
}

fn handle_message(
  state: WorkerState,
  msg: Message,
) -> actor.Next(WorkerState, Message) {
  case msg {
    ScheduledTick ->
      case state.draining, state.in_flight {
        True, _ -> actor.continue(WorkerState(..state, timer: None))
        False, Some(_) -> actor.continue(WorkerState(..state, timer: None))
        False, None -> actor.continue(spawn_tick(state, []))
      }
    TriggerSync(reply) ->
      case state.draining {
        True -> {
          process.send(
            reply,
            Error(types.Storage(store.Retryable("worker_stopped"))),
          )
          actor.continue(state)
        }
        False ->
          case state.in_flight {
            None -> actor.continue(spawn_tick(state, [reply]))
            Some(_) ->
              actor.continue(
                WorkerState(..state, queued_waiters: [
                  reply,
                  ..state.queued_waiters
                ]),
              )
          }
      }
    TickFinished(task_id, res) ->
      case state.in_flight {
        Some(#(active_id, _)) if active_id == task_id -> finish_tick(state, res)
        _ -> actor.continue(state)
      }
    TrappedExit(exit_msg) ->
      case state.parent_pid == Some(exit_msg.pid) {
        True -> begin_parent_drain(state)
        False ->
          case state.in_flight, exit_msg.reason {
            Some(#(_, pid)), process.Normal if pid == exit_msg.pid ->
              actor.continue(state)
            Some(#(_, pid)), _ if pid == exit_msg.pid ->
              finish_tick(
                state,
                Error(
                  types.Storage(store.Retryable("maintenance_tick_crashed")),
                ),
              )
            _, _ -> actor.continue(state)
          }
      }
    DrainTimedOut -> {
      case state.in_flight {
        Some(#(_, pid)) -> {
          let _ = exception.rescue(fn() { process.kill(pid) })
          Nil
        }
        None -> Nil
      }
      let stopped_err = Error(types.Storage(store.Retryable("worker_stopped")))
      list.each(state.active_waiters, fn(waiter) {
        process.send(waiter, stopped_err)
      })
      list.each(state.queued_waiters, fn(waiter) {
        process.send(waiter, stopped_err)
      })
      list.each(state.shutdown_waiters, fn(w) { process.send(w, Nil) })
      actor.stop()
    }
    Shutdown(reply) -> {
      cancel_timer_if_any(state.timer)
      let stopped_err = Error(types.Storage(store.Retryable("worker_stopped")))
      list.each(state.queued_waiters, fn(waiter) {
        process.send(waiter, stopped_err)
      })
      let next_state =
        WorkerState(
          ..state,
          timer: None,
          draining: True,
          queued_waiters: [],
          shutdown_waiters: [reply, ..state.shutdown_waiters],
        )
      case next_state.in_flight {
        None -> {
          cancel_timer_if_any(next_state.drain_timer)
          list.each(next_state.shutdown_waiters, fn(w) { process.send(w, Nil) })
          actor.stop()
        }
        Some(_) ->
          case next_state.drain_timer {
            Some(_) -> actor.continue(next_state)
            None -> {
              let dt =
                process.send_after(
                  next_state.subject,
                  drain_timeout_ms,
                  DrainTimedOut,
                )
              actor.continue(WorkerState(..next_state, drain_timer: Some(dt)))
            }
          }
      }
    }
  }
}
