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
import kagura.{
  type Clock, type KaguraError, type NodeId, type StagedSignal, type TaskKey,
  type TxPort,
}
import kagura/backend.{type KaguraBackend}
import kagura/notifier.{type NotifierPort}
import mikoshi_kernel.{type Timestamp}

const actor_timeout_ms = 5000

const slot_purge_chunk_limit = 500

@external(erlang, "clock_ffi", "new_atomic_flag")
fn new_atomic_flag() -> AtomicFlag

@external(erlang, "clock_ffi", "set_atomic_flag")
fn set_atomic_flag(flag: AtomicFlag) -> Nil

@external(erlang, "clock_ffi", "get_atomic_flag")
fn get_atomic_flag(flag: AtomicFlag) -> Bool

@external(erlang, "clock_ffi", "parent_pid")
fn get_parent_pid() -> Result(Pid, Nil)

@external(erlang, "clock_ffi", "monotonic_ms")
fn monotonic_ms() -> Int

type AtomicFlag

pub type RecurringStepOutcome {
  StepDone
  StepHasMore
}

/// Structured, payload-free telemetry event emitted by a `RecurringTask`.
pub type RecurringEvent {
  SlotCompleted(task_key: TaskKey, claimed: Bool, duration_ms: Int)
  SlotFailed(
    task_key: TaskKey,
    reason: String,
    duration_ms: Int,
    crash: Option(kagura.CrashInfo),
  )
  SlotsPurged(task_key: TaskKey, count: Int)
  SlotPurgeFailed(task_key: TaskKey, reason: String)
}

pub opaque type RecurringConfig {
  RecurringConfig(
    task_key: TaskKey,
    node_id: NodeId,
    interval_seconds: Int,
    poll_interval_ms: Int,
    max_drain_iterations: Int,
    drain_timeout_ms: Int,
    slot_retention_seconds: Int,
    on_event: fn(RecurringEvent) -> Nil,
  )
}

pub type RecurringConfigError {
  InvalidIntervalSeconds(Int)
  InvalidPollIntervalMs(Int)
  InvalidMaxDrainIterations(Int)
  InvalidDrainTimeoutMs(Int)
  InvalidSlotRetentionSeconds(Int)
}

pub fn new_config(
  task_key task_key: TaskKey,
  node_id node_id: NodeId,
  interval_seconds interval_seconds: Int,
  poll_interval_ms poll_interval_ms: Int,
  max_drain_iterations max_drain_iterations: Int,
  drain_timeout_ms drain_timeout_ms: Int,
) -> Result(RecurringConfig, RecurringConfigError) {
  use _ <- result.try(case interval_seconds >= 1 {
    True -> Ok(Nil)
    False -> Error(InvalidIntervalSeconds(interval_seconds))
  })
  use _ <- result.try(case poll_interval_ms >= 10 {
    True -> Ok(Nil)
    False -> Error(InvalidPollIntervalMs(poll_interval_ms))
  })
  use _ <- result.try(
    case max_drain_iterations >= 1 && max_drain_iterations <= 100 {
      True -> Ok(Nil)
      False -> Error(InvalidMaxDrainIterations(max_drain_iterations))
    },
  )
  use _ <- result.try(case drain_timeout_ms >= 50 {
    True -> Ok(Nil)
    False -> Error(InvalidDrainTimeoutMs(drain_timeout_ms))
  })
  let default_retention =
    int.min(int.max(interval_seconds * 2, 86_400), kagura.max_delay_seconds)
  Ok(
    RecurringConfig(
      task_key: task_key,
      node_id: node_id,
      interval_seconds: interval_seconds,
      poll_interval_ms: poll_interval_ms,
      max_drain_iterations: max_drain_iterations,
      drain_timeout_ms: drain_timeout_ms,
      slot_retention_seconds: default_retention,
      on_event: fn(_) { Nil },
    ),
  )
}

/// Sets how long claimed slots for this task are retained before being purged.
/// Must be at least `interval_seconds` so an active slot is never deleted mid-run.
pub fn with_slot_retention_seconds(
  config: RecurringConfig,
  seconds: Int,
) -> Result(RecurringConfig, RecurringConfigError) {
  case
    seconds >= config.interval_seconds && seconds <= kagura.max_delay_seconds
  {
    True -> Ok(RecurringConfig(..config, slot_retention_seconds: seconds))
    False -> Error(InvalidSlotRetentionSeconds(seconds))
  }
}

/// Attaches a panic-safe telemetry observer invoked on recurring slot events.
/// Callbacks execute inline and must be non-blocking so timers and graceful
/// drain are never stalled.
pub fn with_observer(
  config: RecurringConfig,
  on_event: fn(RecurringEvent) -> Nil,
) -> RecurringConfig {
  RecurringConfig(..config, on_event: on_event)
}

pub opaque type RecurringTask {
  RecurringTask(subject: Subject(Message))
}

type Runner {
  TxRunner(
    backend: KaguraBackend,
    notifier: NotifierPort,
    task: fn(TxPort, Timestamp) ->
      Result(#(RecurringStepOutcome, StagedSignal), KaguraError),
  )
  DirectRunner(
    backend: KaguraBackend,
    task: fn(Timestamp) -> Result(RecurringStepOutcome, KaguraError),
  )
}

type Message {
  Tick
  TriggerSync(reply: Subject(Result(Bool, KaguraError)))
  RunFinished(pid: Pid, outcome: Result(Bool, KaguraError))
  RunCrashed(pid: Pid, crash: kagura.CrashInfo)
  TrappedExit(ExitMessage)
  DrainRequested(reply: Option(Subject(Nil)))
  DrainTimedOut
}

type State {
  State(
    self_subject: Subject(Message),
    parent_pid: Option(Pid),
    clock: Clock,
    config: RecurringConfig,
    runner: Runner,
    draining_flag: AtomicFlag,
    external_is_draining: fn() -> Bool,
    draining: Bool,
    in_flight: Option(Pid),
    run_started_mono_ms: Int,
    waiters: List(Subject(Result(Bool, KaguraError))),
    drain_waiters: List(Subject(Nil)),
    tick_timer: Option(Timer),
    drain_timer: Option(Timer),
  )
}

pub fn start_tx_task(
  backend backend: KaguraBackend,
  notifier notifier: NotifierPort,
  clock clock: Clock,
  config config: RecurringConfig,
  task task: fn(TxPort, Timestamp) ->
    Result(#(RecurringStepOutcome, StagedSignal), KaguraError),
) -> actor.StartResult(RecurringTask) {
  start_tx_task_with_drain_check(
    backend: backend,
    notifier: notifier,
    clock: clock,
    config: config,
    external_is_draining: fn() { False },
    task: task,
  )
}

pub fn start_tx_task_with_drain_check(
  backend backend: KaguraBackend,
  notifier notifier: NotifierPort,
  clock clock: Clock,
  config config: RecurringConfig,
  external_is_draining external_is_draining: fn() -> Bool,
  task task: fn(TxPort, Timestamp) ->
    Result(#(RecurringStepOutcome, StagedSignal), KaguraError),
) -> actor.StartResult(RecurringTask) {
  start_internal(
    clock,
    config,
    external_is_draining,
    TxRunner(backend: backend, notifier: notifier, task: task),
  )
}

pub fn supervised_tx_task(
  backend backend: KaguraBackend,
  notifier notifier: NotifierPort,
  clock clock: Clock,
  config config: RecurringConfig,
  task task: fn(TxPort, Timestamp) ->
    Result(#(RecurringStepOutcome, StagedSignal), KaguraError),
) -> supervision.ChildSpecification(RecurringTask) {
  supervised_tx_task_with_drain_check(
    backend: backend,
    notifier: notifier,
    clock: clock,
    config: config,
    external_is_draining: fn() { False },
    task: task,
  )
}

pub fn supervised_tx_task_with_drain_check(
  backend backend: KaguraBackend,
  notifier notifier: NotifierPort,
  clock clock: Clock,
  config config: RecurringConfig,
  external_is_draining external_is_draining: fn() -> Bool,
  task task: fn(TxPort, Timestamp) ->
    Result(#(RecurringStepOutcome, StagedSignal), KaguraError),
) -> supervision.ChildSpecification(RecurringTask) {
  supervision.worker(fn() {
    start_tx_task_with_drain_check(
      backend: backend,
      notifier: notifier,
      clock: clock,
      config: config,
      external_is_draining: external_is_draining,
      task: task,
    )
  })
  |> supervision.restart(supervision.Transient)
  |> supervision.timeout(ms: config.drain_timeout_ms + 2000)
}

pub fn start_direct_task(
  backend backend: KaguraBackend,
  clock clock: Clock,
  config config: RecurringConfig,
  task task: fn(Timestamp) -> Result(RecurringStepOutcome, KaguraError),
) -> actor.StartResult(RecurringTask) {
  start_direct_task_with_drain_check(
    backend: backend,
    clock: clock,
    config: config,
    external_is_draining: fn() { False },
    task: task,
  )
}

pub fn start_direct_task_with_drain_check(
  backend backend: KaguraBackend,
  clock clock: Clock,
  config config: RecurringConfig,
  external_is_draining external_is_draining: fn() -> Bool,
  task task: fn(Timestamp) -> Result(RecurringStepOutcome, KaguraError),
) -> actor.StartResult(RecurringTask) {
  start_internal(
    clock,
    config,
    external_is_draining,
    DirectRunner(backend: backend, task: task),
  )
}

pub fn supervised_direct_task(
  backend backend: KaguraBackend,
  clock clock: Clock,
  config config: RecurringConfig,
  task task: fn(Timestamp) -> Result(RecurringStepOutcome, KaguraError),
) -> supervision.ChildSpecification(RecurringTask) {
  supervised_direct_task_with_drain_check(
    backend: backend,
    clock: clock,
    config: config,
    external_is_draining: fn() { False },
    task: task,
  )
}

pub fn supervised_direct_task_with_drain_check(
  backend backend: KaguraBackend,
  clock clock: Clock,
  config config: RecurringConfig,
  external_is_draining external_is_draining: fn() -> Bool,
  task task: fn(Timestamp) -> Result(RecurringStepOutcome, KaguraError),
) -> supervision.ChildSpecification(RecurringTask) {
  supervision.worker(fn() {
    start_direct_task_with_drain_check(
      backend: backend,
      clock: clock,
      config: config,
      external_is_draining: external_is_draining,
      task: task,
    )
  })
  |> supervision.restart(supervision.Transient)
  |> supervision.timeout(ms: config.drain_timeout_ms + 2000)
}

fn start_internal(
  clock: Clock,
  config: RecurringConfig,
  external_is_draining: fn() -> Bool,
  runner: Runner,
) -> actor.StartResult(RecurringTask) {
  actor.new_with_initialiser(actor_timeout_ms, fn(self_subject) {
    process.trap_exits(True)
    let parent_pid = get_parent_pid() |> option.from_result
    let selector =
      process.new_selector()
      |> process.select(self_subject)
      |> process.select_trapped_exits(TrappedExit)
    let tick_timer =
      process.send_after(self_subject, config.poll_interval_ms, Tick)
    let state =
      State(
        self_subject: self_subject,
        parent_pid: parent_pid,
        clock: clock,
        config: config,
        runner: runner,
        draining_flag: new_atomic_flag(),
        external_is_draining: external_is_draining,
        draining: False,
        in_flight: None,
        run_started_mono_ms: 0,
        waiters: [],
        drain_waiters: [],
        tick_timer: Some(tick_timer),
        drain_timer: None,
      )
    actor.initialised(state)
    |> actor.selecting(selector)
    |> actor.returning(RecurringTask(subject: self_subject))
    |> Ok
  })
  |> actor.on_message(handle_message)
  |> actor.start
}

pub fn trigger_sync(
  task: RecurringTask,
  timeout_ms: Int,
) -> Result(Bool, KaguraError) {
  process.call(task.subject, waiting: timeout_ms, sending: TriggerSync)
}

pub fn stop_gracefully(task: RecurringTask, timeout_ms: Int) -> Nil {
  let _ =
    exception.rescue(fn() {
      process.call(task.subject, waiting: timeout_ms, sending: fn(reply) {
        DrainRequested(Some(reply))
      })
    })
  Nil
}

fn handle_message(state: State, msg: Message) -> actor.Next(State, Message) {
  case msg {
    Tick -> {
      let next = State(..state, tick_timer: None)
      case next.draining || option.is_some(next.in_flight) {
        True -> actor.continue(next)
        False ->
          case next.external_is_draining() {
            True -> {
              let t =
                process.send_after(
                  next.self_subject,
                  next.config.poll_interval_ms,
                  Tick,
                )
              actor.continue(State(..next, tick_timer: Some(t)))
            }
            False -> actor.continue(spawn_run(next))
          }
      }
    }
    TriggerSync(reply) ->
      case state.draining || state.external_is_draining() {
        True -> {
          process.send(
            reply,
            Error(kagura.BackendRetryable("recurring_draining")),
          )
          actor.continue(state)
        }
        False -> {
          let with_waiter = State(..state, waiters: [reply, ..state.waiters])
          case with_waiter.in_flight {
            Some(_) -> actor.continue(with_waiter)
            None -> actor.continue(spawn_run(with_waiter))
          }
        }
      }
    RunFinished(pid, outcome) ->
      case state.in_flight == Some(pid) {
        False -> actor.continue(state)
        True -> {
          let duration_ms =
            int.max(monotonic_ms() - state.run_started_mono_ms, 0)
          case outcome {
            Ok(claimed) ->
              emit_event(
                state.config.on_event,
                SlotCompleted(
                  task_key: state.config.task_key,
                  claimed: claimed,
                  duration_ms: duration_ms,
                ),
              )
            Error(err) ->
              emit_event(
                state.config.on_event,
                SlotFailed(
                  task_key: state.config.task_key,
                  reason: classify_kagura_error(err),
                  duration_ms: duration_ms,
                  crash: None,
                ),
              )
          }
          list.each(list.reverse(state.waiters), fn(w) {
            process.send(w, outcome)
          })
          let cleared =
            State(..state, in_flight: None, run_started_mono_ms: 0, waiters: [])
          case cleared.draining {
            True -> finish_stop(cleared)
            False -> {
              let t =
                process.send_after(
                  cleared.self_subject,
                  cleared.config.poll_interval_ms,
                  Tick,
                )
              actor.continue(State(..cleared, tick_timer: Some(t)))
            }
          }
        }
      }
    RunCrashed(pid, crash) ->
      case state.in_flight == Some(pid) {
        False -> actor.continue(state)
        True -> {
          let duration_ms =
            int.max(monotonic_ms() - state.run_started_mono_ms, 0)
          emit_event(
            state.config.on_event,
            SlotFailed(
              task_key: state.config.task_key,
              reason: "recurring_task_crashed",
              duration_ms: duration_ms,
              crash: Some(crash),
            ),
          )
          let err = Error(kagura.BackendRetryable("recurring_task_crashed"))
          list.each(list.reverse(state.waiters), fn(w) { process.send(w, err) })
          let cleared =
            State(..state, in_flight: None, run_started_mono_ms: 0, waiters: [])
          case cleared.draining {
            True -> finish_stop(cleared)
            False -> {
              let t =
                process.send_after(
                  cleared.self_subject,
                  cleared.config.poll_interval_ms,
                  Tick,
                )
              actor.continue(State(..cleared, tick_timer: Some(t)))
            }
          }
        }
      }
    TrappedExit(exit_msg) ->
      case state.parent_pid == Some(exit_msg.pid) {
        True -> begin_or_complete_drain(state, None)
        False ->
          case state.in_flight == Some(exit_msg.pid) {
            False -> actor.continue(state)
            True -> {
              let duration_ms =
                int.max(monotonic_ms() - state.run_started_mono_ms, 0)
              let reason = case exit_msg.reason {
                process.Normal -> "recurring_task_exited_before_reply"
                process.Killed -> "recurring_task_killed"
                process.Abnormal(_) -> "recurring_task_crashed"
              }
              emit_event(
                state.config.on_event,
                SlotFailed(
                  task_key: state.config.task_key,
                  reason: reason,
                  duration_ms: duration_ms,
                  crash: None,
                ),
              )
              let err = Error(kagura.BackendFailure(reason))
              list.each(list.reverse(state.waiters), fn(w) {
                process.send(w, err)
              })
              let cleared =
                State(
                  ..state,
                  in_flight: None,
                  run_started_mono_ms: 0,
                  waiters: [],
                )
              case cleared.draining {
                True -> finish_stop(cleared)
                False -> {
                  let t =
                    process.send_after(
                      cleared.self_subject,
                      cleared.config.poll_interval_ms,
                      Tick,
                    )
                  actor.continue(State(..cleared, tick_timer: Some(t)))
                }
              }
            }
          }
      }
    DrainRequested(reply) -> begin_or_complete_drain(state, reply)
    DrainTimedOut -> {
      case state.in_flight {
        Some(pid) -> {
          let _ = exception.rescue(fn() { process.kill(pid) })
          emit_event(
            state.config.on_event,
            SlotFailed(
              task_key: state.config.task_key,
              reason: "drain_timed_out",
              duration_ms: int.max(
                monotonic_ms() - state.run_started_mono_ms,
                0,
              ),
              crash: None,
            ),
          )
          Nil
        }
        None -> Nil
      }
      finish_stop(State(..state, in_flight: None, drain_timer: None))
    }
  }
}

fn spawn_run(state: State) -> State {
  cancel_timer_if_any(state.tick_timer)
  let self_subject = state.self_subject
  let clock = state.clock
  let cfg = state.config
  let runner = state.runner
  let draining_flag = state.draining_flag
  let external_is_draining = state.external_is_draining
  let started_mono_ms = monotonic_ms()
  let pid =
    process.spawn(fn() {
      let worker_self = process.self()
      case
        kagura.rescue_safe(fn() {
          let is_draining = fn() {
            get_atomic_flag(draining_flag) || external_is_draining()
          }
          let outcome = execute_slot(clock, cfg, runner, is_draining)
          process.send(self_subject, RunFinished(worker_self, outcome))
        })
      {
        Ok(Nil) -> Nil
        Error(crash) ->
          process.send(self_subject, RunCrashed(worker_self, crash))
      }
    })
  State(
    ..state,
    tick_timer: None,
    in_flight: Some(pid),
    run_started_mono_ms: started_mono_ms,
  )
}

fn execute_slot(
  clock: Clock,
  cfg: RecurringConfig,
  runner: Runner,
  is_draining: fn() -> Bool,
) -> Result(Bool, KaguraError) {
  let now = clock.now()
  let now_secs = mikoshi_kernel.timestamp_to_unix_seconds(now)
  let slot_secs = { now_secs / cfg.interval_seconds } * cfg.interval_seconds
  let assert Ok(slot_ts) = mikoshi_kernel.timestamp_from_unix_seconds(slot_secs)

  case runner {
    TxRunner(backend:, notifier:, task:) -> {
      use #(claimed, has_more, first_signal) <- result.try(
        backend.run_recurring_tx(
          backend,
          cfg.task_key,
          slot_ts,
          cfg.node_id,
          now,
          fn(tx, ts_in) {
            use #(step_outcome, sig) <- result.try(task(tx, ts_in))
            let more = case step_outcome {
              StepHasMore -> True
              StepDone -> False
            }
            Ok(#(more, sig))
          },
        ),
      )
      case claimed {
        False -> Ok(False)
        True -> {
          emit_committed_signal(notifier, first_signal)
          let drain_res = case has_more {
            False -> Ok(Nil)
            True ->
              drain_tx_iterations(
                backend,
                notifier,
                clock,
                task,
                is_draining,
                cfg.max_drain_iterations - 1,
              )
          }
          purge_expired_slots(backend, cfg, clock, is_draining)
          result.replace(drain_res, True)
        }
      }
    }
    DirectRunner(backend:, task:) -> {
      use claimed <- result.try(backend.try_claim_recurring_slot(
        cfg.task_key,
        slot_ts,
        cfg.node_id,
        now,
      ))
      case claimed {
        False -> Ok(False)
        True -> {
          let drain_res =
            drain_direct_iterations(
              clock,
              task,
              is_draining,
              cfg.max_drain_iterations,
            )
          purge_expired_slots(backend, cfg, clock, is_draining)
          result.replace(drain_res, True)
        }
      }
    }
  }
}

fn purge_expired_slots(
  backend: KaguraBackend,
  cfg: RecurringConfig,
  clock: Clock,
  is_draining: fn() -> Bool,
) -> Nil {
  case is_draining() {
    True -> Nil
    False -> {
      let cutoff_secs =
        int.max(
          mikoshi_kernel.timestamp_to_unix_seconds(clock.now())
            - cfg.slot_retention_seconds,
          0,
        )
      let assert Ok(cutoff) =
        mikoshi_kernel.timestamp_from_unix_seconds(cutoff_secs)
      let assert Ok(limit) = kagura.new_positive_limit(slot_purge_chunk_limit)
      case backend.purge_recurring_slots(cfg.task_key, cutoff, limit) {
        Ok(count) if count > 0 ->
          emit_event(cfg.on_event, SlotsPurged(cfg.task_key, count))
        Ok(_) -> Nil
        Error(err) ->
          emit_event(
            cfg.on_event,
            SlotPurgeFailed(cfg.task_key, classify_kagura_error(err)),
          )
      }
    }
  }
}

fn emit_committed_signal(notifier: NotifierPort, signal: StagedSignal) -> Nil {
  let _ =
    kagura.run_transactional(
      execute_tx: fn(body) { body(Nil) },
      notify_committed: notifier.notify,
      body: fn(_) { Ok(#(Nil, signal)) },
    )
  Nil
}

fn drain_tx_iterations(
  backend: KaguraBackend,
  notifier: NotifierPort,
  clock: Clock,
  task: fn(TxPort, Timestamp) ->
    Result(#(RecurringStepOutcome, StagedSignal), KaguraError),
  is_draining: fn() -> Bool,
  remaining: Int,
) -> Result(Nil, KaguraError) {
  case remaining <= 0 || is_draining() {
    True -> Ok(Nil)
    False -> {
      use #(encoded, step_sig) <- result.try(
        backend.run_tx(fn(tx) {
          use #(step_outcome, sig) <- result.try(task(tx, clock.now()))
          let code = case step_outcome {
            StepHasMore -> 1
            StepDone -> 0
          }
          Ok(#(code, sig))
        }),
      )
      emit_committed_signal(notifier, step_sig)
      case encoded {
        0 -> Ok(Nil)
        _ ->
          drain_tx_iterations(
            backend,
            notifier,
            clock,
            task,
            is_draining,
            remaining - 1,
          )
      }
    }
  }
}

fn drain_direct_iterations(
  clock: Clock,
  task: fn(Timestamp) -> Result(RecurringStepOutcome, KaguraError),
  is_draining: fn() -> Bool,
  remaining: Int,
) -> Result(Nil, KaguraError) {
  case remaining <= 0 || is_draining() {
    True -> Ok(Nil)
    False -> {
      use outcome <- result.try(task(clock.now()))
      case outcome {
        StepDone -> Ok(Nil)
        StepHasMore ->
          drain_direct_iterations(clock, task, is_draining, remaining - 1)
      }
    }
  }
}

fn begin_or_complete_drain(
  state: State,
  reply: Option(Subject(Nil)),
) -> actor.Next(State, Message) {
  set_atomic_flag(state.draining_flag)
  cancel_timer_if_any(state.tick_timer)
  let waiters = case reply {
    Some(r) -> [r, ..state.drain_waiters]
    None -> state.drain_waiters
  }
  let next =
    State(..state, draining: True, drain_waiters: waiters, tick_timer: None)
  case next.in_flight {
    None -> finish_stop(next)
    Some(_) ->
      case next.drain_timer {
        Some(_) -> actor.continue(next)
        None -> {
          let dt =
            process.send_after(
              next.self_subject,
              next.config.drain_timeout_ms,
              DrainTimedOut,
            )
          actor.continue(State(..next, drain_timer: Some(dt)))
        }
      }
  }
}

fn finish_stop(state: State) -> actor.Next(State, Message) {
  cancel_timer_if_any(state.tick_timer)
  cancel_timer_if_any(state.drain_timer)
  let err = Error(kagura.BackendRetryable("recurring_stopped"))
  list.each(state.waiters, fn(w) { process.send(w, err) })
  list.each(state.drain_waiters, fn(w) { process.send(w, Nil) })
  actor.stop()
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

fn emit_event(
  on_event: fn(RecurringEvent) -> Nil,
  event: RecurringEvent,
) -> Nil {
  let _ = exception.rescue(fn() { on_event(event) })
  Nil
}

fn classify_kagura_error(err: KaguraError) -> String {
  case err {
    kagura.InvalidKey(_) -> "invalid_key"
    kagura.CorruptPayload(_) -> "corrupt_payload"
    kagura.UnsupportedFutureSchemaVersion(_, _) ->
      "unsupported_future_schema_version"
    kagura.BackendRetryable(reason) -> reason
    kagura.BackendFailure(reason) -> reason
  }
}
