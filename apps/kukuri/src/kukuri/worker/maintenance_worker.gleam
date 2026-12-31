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
import kagura/backend.{type KaguraBackend}
import kagura/recurring.{type RecurringTask, StepDone, StepHasMore}
import kukuri/port/store.{type PurgeStats}
import kukuri/usecase/admin_service
import kukuri/usecase/types.{
  type Deps, type ExpiredSessionSweepStats, type UsecaseError,
}
import mikoshi_kernel

pub const recurring_task_key_name = "kukuri.maintenance"

const drain_timeout_ms = 5000

@external(erlang, "reentrancy_ffi", "parent_pid")
fn get_parent_pid() -> Result(Pid, Nil)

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
  run_once_with_hook(deps, config, None)
}

/// Runs one maintenance pass and optionally invokes a composition-root hook
/// (for example purging `yata_login_attempts` and expiring elapsed `mitama`
/// invitations) using the current `deps.clock.now()` timestamp.
pub fn run_once_with_hook(
  deps: Deps,
  config: MaintenanceConfig,
  extra_hook: Option(fn(mikoshi_kernel.Timestamp) -> Result(Nil, String)),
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
  use _ <- result.try(case extra_hook {
    None -> Ok(Nil)
    Some(hook) ->
      case exception.rescue(fn() { hook(now) }) {
        Ok(Ok(Nil)) -> Ok(Nil)
        Ok(Error(reason)) -> Error(types.Storage(store.Retryable(reason)))
        Error(_) ->
          Error(
            types.Storage(store.Retryable("extra_maintenance_hook_panicked")),
          )
      }
  })
  Ok(MaintenanceTickStats(sweep: sweep, purge: purge))
}

fn to_recurring_config(
  config: MaintenanceConfig,
  node_id: kagura.NodeId,
) -> recurring.RecurringConfig {
  let assert Ok(task_key) = kagura.new_task_key(recurring_task_key_name)
  let interval_seconds = int.max(config.poll_interval_ms / 1000, 1)
  let assert Ok(rcfg) =
    recurring.new_config(
      task_key: task_key,
      node_id: node_id,
      interval_seconds: interval_seconds,
      poll_interval_ms: config.poll_interval_ms,
      max_drain_iterations: 10,
      drain_timeout_ms: drain_timeout_ms,
    )
  rcfg
}

fn map_usecase_error_to_kagura(err: UsecaseError) -> kagura.KaguraError {
  case err {
    types.Storage(store.Retryable(reason)) -> kagura.BackendRetryable(reason)
    types.Storage(store.StorageFailure(reason)) ->
      kagura.BackendRetryable(reason)
    types.Storage(store.Conflict(reason)) -> kagura.BackendRetryable(reason)
    types.GraceClockSkew -> kagura.BackendRetryable("grace_clock_skew")
    _ -> kagura.BackendFailure("maintenance_run_failed")
  }
}

fn run_recurring_step(
  deps: Deps,
  config: MaintenanceConfig,
  extra_hook: Option(fn(mikoshi_kernel.Timestamp) -> Result(Nil, String)),
  on_stats: fn(MaintenanceTickStats) -> Nil,
) -> Result(recurring.RecurringStepOutcome, kagura.KaguraError) {
  case run_once_with_hook(deps, config, extra_hook) {
    Ok(stats) -> {
      let _ = exception.rescue(fn() { on_stats(stats) })
      case stats.sweep.sessions_expired >= config.session_sweep_limit {
        True -> Ok(StepHasMore)
        False -> Ok(StepDone)
      }
    }
    Error(err) -> Error(map_usecase_error_to_kagura(err))
  }
}

/// Starts a leaderless `kagura/recurring` maintenance task coordinated via
/// `kagura_recurring_slots` so only one pod runs per slot interval.
pub fn start_recurring(
  deps deps: Deps,
  backend backend: KaguraBackend,
  config config: MaintenanceConfig,
  node_id node_id: kagura.NodeId,
  external_is_draining external_is_draining: fn() -> Bool,
) -> actor.StartResult(RecurringTask) {
  recurring.start_direct_task_with_drain_check(
    backend: backend,
    clock: kagura.Clock(now: deps.clock.now),
    config: to_recurring_config(config, node_id),
    external_is_draining: external_is_draining,
    task: fn(_slot_now) {
      run_recurring_step(deps, config, None, fn(_) { Nil })
    },
  )
}

/// Returns a supervised child specification for the leaderless
/// `kagura/recurring` maintenance task.
pub fn supervised_recurring(
  deps deps: Deps,
  backend backend: KaguraBackend,
  config config: MaintenanceConfig,
  node_id node_id: kagura.NodeId,
) -> supervision.ChildSpecification(RecurringTask) {
  supervised_recurring_with_drain_check(
    deps: deps,
    backend: backend,
    config: config,
    node_id: node_id,
    external_is_draining: fn() { False },
  )
}

/// Returns a supervised child specification for the leaderless
/// `kagura/recurring` maintenance task wired to an external drain check.
pub fn supervised_recurring_with_drain_check(
  deps deps: Deps,
  backend backend: KaguraBackend,
  config config: MaintenanceConfig,
  node_id node_id: kagura.NodeId,
  external_is_draining external_is_draining: fn() -> Bool,
) -> supervision.ChildSpecification(RecurringTask) {
  supervised_recurring_with_observability(
    deps: deps,
    backend: backend,
    config: config,
    node_id: node_id,
    external_is_draining: external_is_draining,
    on_event: fn(_) { Nil },
    on_stats: fn(_) { Nil },
  )
}

/// Returns a supervised child specification for the leaderless
/// `kagura/recurring` maintenance task wired to drain and telemetry hooks.
pub fn supervised_recurring_with_observability(
  deps deps: Deps,
  backend backend: KaguraBackend,
  config config: MaintenanceConfig,
  node_id node_id: kagura.NodeId,
  external_is_draining external_is_draining: fn() -> Bool,
  on_event on_event: fn(recurring.RecurringEvent) -> Nil,
  on_stats on_stats: fn(MaintenanceTickStats) -> Nil,
) -> supervision.ChildSpecification(RecurringTask) {
  supervised_recurring_with_observability_and_hook(
    deps: deps,
    backend: backend,
    config: config,
    node_id: node_id,
    external_is_draining: external_is_draining,
    extra_hook: None,
    on_event: on_event,
    on_stats: on_stats,
  )
}

/// Returns a supervised child specification for the leaderless
/// `kagura/recurring` maintenance task wired to drain, telemetry, and an
/// optional composition-root maintenance hook.
pub fn supervised_recurring_with_observability_and_hook(
  deps deps: Deps,
  backend backend: KaguraBackend,
  config config: MaintenanceConfig,
  node_id node_id: kagura.NodeId,
  external_is_draining external_is_draining: fn() -> Bool,
  extra_hook extra_hook: Option(
    fn(mikoshi_kernel.Timestamp) -> Result(Nil, String),
  ),
  on_event on_event: fn(recurring.RecurringEvent) -> Nil,
  on_stats on_stats: fn(MaintenanceTickStats) -> Nil,
) -> supervision.ChildSpecification(RecurringTask) {
  recurring.supervised_direct_task_with_drain_check(
    backend: backend,
    clock: kagura.Clock(now: deps.clock.now),
    config: recurring.with_observer(
      to_recurring_config(config, node_id),
      on_event,
    ),
    external_is_draining: external_is_draining,
    task: fn(_slot_now) {
      run_recurring_step(deps, config, extra_hook, on_stats)
    },
  )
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
  config: MaintenanceConfig,
) -> supervision.ChildSpecification(MaintenanceWorker) {
  supervision.worker(fn() { start(deps, config) })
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
  let config = state.config
  let pid =
    process.spawn(fn() {
      let res = run_once(deps, config)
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
