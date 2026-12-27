import gleam/erlang/process.{type Subject, type Timer}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/otp/supervision
import gleam/result
import kukuri/port/store.{type PurgeStats}
import kukuri/usecase/admin_service
import kukuri/usecase/types.{
  type Deps, type ExpiredSessionSweepStats, type UsecaseError,
}
import mikoshi_kernel

pub opaque type MaintenanceConfig {
  MaintenanceConfig(
    poll_interval_ms: Int,
    session_sweep_limit: Int,
    purge_retention_seconds: Int,
  )
}

pub type MaintenanceConfigError {
  InvalidPollIntervalMs(Int)
  InvalidSessionSweepLimit(Int)
  InvalidPurgeRetentionSeconds(Int)
}

pub fn default_config() -> MaintenanceConfig {
  MaintenanceConfig(
    poll_interval_ms: 60_000,
    session_sweep_limit: 100,
    purge_retention_seconds: 300,
  )
}

pub fn new_config(
  poll_interval_ms poll_interval_ms: Int,
  session_sweep_limit session_sweep_limit: Int,
  purge_retention_seconds purge_retention_seconds: Int,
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
  Ok(MaintenanceConfig(
    poll_interval_ms: poll_interval_ms,
    session_sweep_limit: session_sweep_limit,
    purge_retention_seconds: purge_retention_seconds,
  ))
}

pub type MaintenanceTickStats {
  MaintenanceTickStats(sweep: ExpiredSessionSweepStats, purge: PurgeStats)
}

/// Runs one maintenance pass: first sweeps expired active sessions (so BCL
/// jobs are enqueued and session-bound grants/RTs are revoked), then runs
/// `purge_expired` using `cutoff = max(now - purge_retention_seconds, 0)`.
pub fn run_once(
  deps: Deps,
  config: MaintenanceConfig,
) -> Result(MaintenanceTickStats, UsecaseError) {
  use sweep <- result.try(admin_service.sweep_expired_sessions(
    deps,
    config.session_sweep_limit,
  ))
  let now = deps.clock.now()
  let cutoff_unix =
    int.max(
      mikoshi_kernel.timestamp_to_unix_seconds(now)
        - config.purge_retention_seconds,
      0,
    )
  let assert Ok(cutoff) =
    mikoshi_kernel.timestamp_from_unix_seconds(cutoff_unix)
  use purge <- result.try(admin_service.purge_expired(deps, cutoff))
  Ok(MaintenanceTickStats(sweep: sweep, purge: purge))
}

// ---------------------------------------------------------------------------
// Supervised OTP periodic actor (non-blocking tick runner)
// ---------------------------------------------------------------------------

pub opaque type MaintenanceWorker {
  MaintenanceWorker(subject: Subject(Message))
}

type Message {
  ScheduledTick
  TriggerSync(reply: Subject(Result(MaintenanceTickStats, UsecaseError)))
  TickFinished(task_id: Int, result: Result(MaintenanceTickStats, UsecaseError))
  Shutdown(reply: Subject(Nil))
}

type WorkerState {
  WorkerState(
    subject: Subject(Message),
    deps: Deps,
    config: MaintenanceConfig,
    timer: Option(Timer),
    next_task_id: Int,
    in_flight_task_id: Option(Int),
    active_waiters: List(Subject(Result(MaintenanceTickStats, UsecaseError))),
    queued_waiters: List(Subject(Result(MaintenanceTickStats, UsecaseError))),
  )
}

pub fn start(
  deps: Deps,
  config: MaintenanceConfig,
) -> actor.StartResult(MaintenanceWorker) {
  actor.new_with_initialiser(5000, fn(subject) {
    let timer =
      process.send_after(subject, config.poll_interval_ms, ScheduledTick)
    let state =
      WorkerState(
        subject: subject,
        deps: deps,
        config: config,
        timer: Some(timer),
        next_task_id: 1,
        in_flight_task_id: None,
        active_waiters: [],
        queued_waiters: [],
      )
    actor.initialised(state)
    |> actor.returning(MaintenanceWorker(subject: subject))
    |> Ok
  })
  |> actor.on_message(handle_message)
  |> actor.start
}

pub fn supervised(
  deps: Deps,
  config: MaintenanceConfig,
) -> supervision.ChildSpecification(MaintenanceWorker) {
  supervision.worker(fn() { start(deps, config) })
  |> supervision.restart(supervision.Transient)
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
  let config = state.config
  let _ =
    process.spawn_unlinked(fn() {
      let res = run_once(deps, config)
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
