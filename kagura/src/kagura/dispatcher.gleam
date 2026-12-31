import exception
import gleam/dict.{type Dict}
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
  type ClaimedJob, type Clock, type ErrorReason, type HandlerOutcome,
  type JobContext, type JobId, type KaguraError, type PartitionKey,
  type PositiveLimit, type Topic, type TopicName, BackendFailure,
  BackendRetryable, ClaimedJob,
}
import kagura/backend.{
  type BackoffPolicy, type ClaimedEnvelope, type ExecutionLease,
  type KaguraBackend,
}
import kagura/notifier.{type NotifierPort, type Subscription, type WakeUp}
import mikoshi_kernel.{type Timestamp}

const actor_timeout_ms = 5000

const max_db_error_backoff_ms = 10_000

const min_db_error_backoff_ms = 100

const resolve_retry_sleep_ms = 25

/// How often a dispatcher looks for settled jobs past its topic's retention.
/// While a backlog remains it continues on every lifeline tick instead.
const purge_interval_ms = 60_000

const purge_chunk_limit = 500

@external(erlang, "clock_ffi", "new_atomic_flag")
fn new_atomic_flag() -> AtomicFlag

@external(erlang, "clock_ffi", "set_atomic_flag")
fn set_atomic_flag(flag: AtomicFlag) -> Nil

@external(erlang, "clock_ffi", "get_atomic_flag")
fn get_atomic_flag(flag: AtomicFlag) -> Bool

@external(erlang, "clock_ffi", "parent_pid")
fn get_parent_pid() -> Result(Pid, Nil)

@external(erlang, "clock_ffi", "unique_int")
fn unique_int() -> Int

@external(erlang, "clock_ffi", "monotonic_ms")
fn monotonic_ms() -> Int

type AtomicFlag

/// Resolved terminal or retry outcome emitted after a job finishes finalizing.
pub type ResolvedOutcomeKind {
  OutcomeDelivered
  OutcomeRetried
  OutcomeReleased
  OutcomeDeadLettered
  OutcomeStaleLease
}

/// Structured, payload-free telemetry event emitted by a `Dispatcher`.
pub type DispatcherEvent {
  JobsClaimed(topic: TopicName, count: Int)
  JobCompleted(
    topic: TopicName,
    job_id: JobId,
    attempt: Int,
    outcome: ResolvedOutcomeKind,
    reason: Option(ErrorReason),
    duration_ms: Int,
  )
  JobHardTimedOutEvent(
    topic: TopicName,
    job_id: JobId,
    attempt: Int,
    duration_ms: Int,
  )
  JobWorkerCrashed(
    topic: TopicName,
    job_id: JobId,
    attempt: Int,
    reason: String,
    duration_ms: Int,
    crash: Option(kagura.CrashInfo),
  )
  JobFinalizeFailed(
    topic: TopicName,
    job_id: JobId,
    attempt: Int,
    reason: String,
  )
  JobDrainAborted(
    topic: TopicName,
    job_id: JobId,
    attempt: Int,
    duration_ms: Int,
  )
  JobsReaped(topic: TopicName, requeued: Int, failed: Int)
  JobsPurged(topic: TopicName, finished_deleted: Int, failed_deleted: Int)
  DispatcherBackendError(
    topic: TopicName,
    operation: String,
    reason: String,
    crash: Option(kagura.CrashInfo),
  )
}

pub opaque type DispatcherConfig {
  DispatcherConfig(
    max_concurrency: Int,
    batch_size: Int,
    per_node_partition_cap: Option(PositiveLimit),
    poll_interval_ms: Int,
    reap_interval_ms: Int,
    lease_seconds: Int,
    job_deadline_ms: Int,
    kill_grace_ms: Int,
    finalize_budget_ms: Int,
    max_clock_skew_ms: Int,
    drain_timeout_ms: Int,
    backoff: BackoffPolicy,
    on_event: fn(DispatcherEvent) -> Nil,
  )
}

pub type DispatcherConfigError {
  InvalidMaxConcurrency(Int)
  InvalidBatchSize(Int)
  InvalidPollIntervalMs(Int)
  InvalidReapIntervalMs(Int)
  InvalidTimingValue(String)
  PartitionCapExceedsConcurrency(cap: Int, max_concurrency: Int)
  InsufficientLeaseHeadroom(lease_ms: Int, required_ms: Int)
}

pub fn new_config(
  max_concurrency max_concurrency: Int,
  batch_size batch_size: Int,
  per_node_partition_cap per_node_partition_cap: Option(PositiveLimit),
  poll_interval_ms poll_interval_ms: Int,
  reap_interval_ms reap_interval_ms: Int,
  lease_seconds lease_seconds: Int,
  job_deadline_ms job_deadline_ms: Int,
  kill_grace_ms kill_grace_ms: Int,
  finalize_budget_ms finalize_budget_ms: Int,
  max_clock_skew_ms max_clock_skew_ms: Int,
  drain_timeout_ms drain_timeout_ms: Int,
  backoff backoff: BackoffPolicy,
) -> Result(DispatcherConfig, DispatcherConfigError) {
  use _ <- result.try(case max_concurrency >= 1 && max_concurrency <= 1000 {
    True -> Ok(Nil)
    False -> Error(InvalidMaxConcurrency(max_concurrency))
  })
  use _ <- result.try(case batch_size >= 1 && batch_size <= 1000 {
    True -> Ok(Nil)
    False -> Error(InvalidBatchSize(batch_size))
  })
  use _ <- result.try(case poll_interval_ms >= 10 {
    True -> Ok(Nil)
    False -> Error(InvalidPollIntervalMs(poll_interval_ms))
  })
  use _ <- result.try(case reap_interval_ms >= 10 {
    True -> Ok(Nil)
    False -> Error(InvalidReapIntervalMs(reap_interval_ms))
  })
  use _ <- result.try(
    case
      job_deadline_ms >= 50
      && kill_grace_ms >= 0
      && finalize_budget_ms >= 0
      && max_clock_skew_ms >= 0
      && drain_timeout_ms >= 50
      && lease_seconds >= 1
    {
      True -> Ok(Nil)
      False -> Error(InvalidTimingValue("non_positive_timing"))
    },
  )
  use _ <- result.try(case per_node_partition_cap {
    None -> Ok(Nil)
    Some(cap) -> {
      let c = kagura.positive_limit_to_int(cap)
      case c <= max_concurrency {
        True -> Ok(Nil)
        False ->
          Error(PartitionCapExceedsConcurrency(
            cap: c,
            max_concurrency: max_concurrency,
          ))
      }
    }
  })
  let lease_ms = lease_seconds * 1000
  let required_ms =
    job_deadline_ms + kill_grace_ms + finalize_budget_ms + 2 * max_clock_skew_ms
  use _ <- result.try(case lease_ms >= required_ms {
    True -> Ok(Nil)
    False ->
      Error(InsufficientLeaseHeadroom(
        lease_ms: lease_ms,
        required_ms: required_ms,
      ))
  })
  Ok(
    DispatcherConfig(
      max_concurrency: max_concurrency,
      batch_size: batch_size,
      per_node_partition_cap: per_node_partition_cap,
      poll_interval_ms: poll_interval_ms,
      reap_interval_ms: reap_interval_ms,
      lease_seconds: lease_seconds,
      job_deadline_ms: job_deadline_ms,
      kill_grace_ms: kill_grace_ms,
      finalize_budget_ms: finalize_budget_ms,
      max_clock_skew_ms: max_clock_skew_ms,
      drain_timeout_ms: drain_timeout_ms,
      backoff: backoff,
      on_event: fn(_) { Nil },
    ),
  )
}

/// Attaches a panic-safe telemetry observer invoked on dispatcher lifecycle events.
/// Callbacks execute inline and must be non-blocking so critical timers and
/// graceful drain are never stalled.
pub fn with_observer(
  config: DispatcherConfig,
  on_event: fn(DispatcherEvent) -> Nil,
) -> DispatcherConfig {
  DispatcherConfig(..config, on_event: on_event)
}

pub fn config_drain_timeout_ms(cfg: DispatcherConfig) -> Int {
  cfg.drain_timeout_ms
}

pub opaque type Dispatcher {
  Dispatcher(subject: Subject(Message))
}

type InFlightSlot {
  InFlightSlot(
    slot_id: Int,
    lease: ExecutionLease,
    partition_key: PartitionKey,
    hard_timer: Timer,
    started_mono_ms: Int,
  )
}

type Message {
  PollTick
  LifelineTick
  IncomingWakeUp(WakeUp)
  TriggerSync(reply: Subject(Nil))
  WorkerFinalized(
    pid: Pid,
    slot_id: Int,
    outcome: ResolvedOutcomeKind,
    reason: Option(ErrorReason),
    duration_ms: Int,
  )
  WorkerFinalizeFailed(pid: Pid, slot_id: Int, err: KaguraError)
  WorkerCrashed(pid: Pid, slot_id: Int, crash: kagura.CrashInfo)
  PurgeFinished(
    pid: Pid,
    outcome: Result(backend.LeaderPurgeOutcome, KaguraError),
  )
  PurgeCrashed(pid: Pid, crash: kagura.CrashInfo)
  JobHardTimedOut(pid: Pid, slot_id: Int)
  TrappedExit(ExitMessage)
  DrainRequested(reply: Option(Subject(Nil)))
  DrainTimedOut
}

type State(payload) {
  State(
    self_subject: Subject(Message),
    parent_pid: Option(Pid),
    topic: Topic(payload),
    backend: KaguraBackend,
    notifier: NotifierPort,
    subscription: Subscription,
    clock: Clock,
    config: DispatcherConfig,
    handler: fn(ClaimedJob(payload), JobContext) -> HandlerOutcome,
    draining_flag: AtomicFlag,
    external_is_draining: fn() -> Bool,
    draining: Bool,
    drain_waiters: List(Subject(Nil)),
    drain_timer: Option(Timer),
    poll_timer: Option(Timer),
    reap_timer: Option(Timer),
    error_backoff_ms: Int,
    next_purge_mono_ms: Int,
    purge_in_flight: Option(Pid),
    in_flight: Dict(Pid, InFlightSlot),
  )
}

pub fn start(
  topic topic: Topic(payload),
  backend backend: KaguraBackend,
  notifier notifier: NotifierPort,
  clock clock: Clock,
  config config: DispatcherConfig,
  handler handler: fn(ClaimedJob(payload), JobContext) -> HandlerOutcome,
) -> actor.StartResult(Dispatcher) {
  start_with_drain_check(
    topic: topic,
    backend: backend,
    notifier: notifier,
    clock: clock,
    config: config,
    external_is_draining: fn() { False },
    handler: handler,
  )
}

pub fn start_with_drain_check(
  topic topic: Topic(payload),
  backend backend: KaguraBackend,
  notifier notifier: NotifierPort,
  clock clock: Clock,
  config config: DispatcherConfig,
  external_is_draining external_is_draining: fn() -> Bool,
  handler handler: fn(ClaimedJob(payload), JobContext) -> HandlerOutcome,
) -> actor.StartResult(Dispatcher) {
  actor.new_with_initialiser(actor_timeout_ms, fn(self_subject) {
    process.trap_exits(True)
    let parent_pid = get_parent_pid() |> option.from_result
    let wake_subject = process.new_subject()
    let sub = notifier.subscribe(kagura.topic_name(topic), wake_subject)
    let selector =
      process.new_selector()
      |> process.select(self_subject)
      |> process.select_map(wake_subject, IncomingWakeUp)
      |> process.select_trapped_exits(TrappedExit)
    let poll_timer =
      process.send_after(self_subject, config.poll_interval_ms, PollTick)
    let reap_timer =
      process.send_after(self_subject, config.reap_interval_ms, LifelineTick)
    let jitter_window = int.max(1, int.min(config.reap_interval_ms, 5000))
    let startup_jitter =
      int.modulo(unique_int(), jitter_window) |> result.unwrap(0)
    let state =
      State(
        self_subject: self_subject,
        parent_pid: parent_pid,
        topic: topic,
        backend: backend,
        notifier: notifier,
        subscription: sub,
        clock: clock,
        config: config,
        handler: handler,
        draining_flag: new_atomic_flag(),
        external_is_draining: external_is_draining,
        draining: False,
        drain_waiters: [],
        drain_timer: None,
        poll_timer: Some(poll_timer),
        reap_timer: Some(reap_timer),
        error_backoff_ms: 0,
        next_purge_mono_ms: monotonic_ms() + startup_jitter,
        purge_in_flight: None,
        in_flight: dict.new(),
      )
    actor.initialised(state)
    |> actor.selecting(selector)
    |> actor.returning(Dispatcher(subject: self_subject))
    |> Ok
  })
  |> actor.on_message(handle_message)
  |> actor.start
}

pub fn supervised(
  topic topic: Topic(payload),
  backend backend: KaguraBackend,
  notifier notifier: NotifierPort,
  clock clock: Clock,
  config config: DispatcherConfig,
  handler handler: fn(ClaimedJob(payload), JobContext) -> HandlerOutcome,
) -> supervision.ChildSpecification(Dispatcher) {
  supervised_with_drain_check(
    topic: topic,
    backend: backend,
    notifier: notifier,
    clock: clock,
    config: config,
    external_is_draining: fn() { False },
    handler: handler,
  )
}

pub fn supervised_with_drain_check(
  topic topic: Topic(payload),
  backend backend: KaguraBackend,
  notifier notifier: NotifierPort,
  clock clock: Clock,
  config config: DispatcherConfig,
  external_is_draining external_is_draining: fn() -> Bool,
  handler handler: fn(ClaimedJob(payload), JobContext) -> HandlerOutcome,
) -> supervision.ChildSpecification(Dispatcher) {
  supervision.worker(fn() {
    start_with_drain_check(
      topic: topic,
      backend: backend,
      notifier: notifier,
      clock: clock,
      config: config,
      external_is_draining: external_is_draining,
      handler: handler,
    )
  })
  |> supervision.restart(supervision.Transient)
  |> supervision.timeout(ms: config.drain_timeout_ms + 2000)
}

pub fn trigger_sync(dispatcher: Dispatcher, timeout_ms: Int) -> Nil {
  process.call(dispatcher.subject, waiting: timeout_ms, sending: TriggerSync)
}

pub fn stop_gracefully(dispatcher: Dispatcher, timeout_ms: Int) -> Nil {
  let _ =
    exception.rescue(fn() {
      process.call(dispatcher.subject, waiting: timeout_ms, sending: fn(reply) {
        DrainRequested(Some(reply))
      })
    })
  Nil
}

fn handle_message(
  state: State(payload),
  msg: Message,
) -> actor.Next(State(payload), Message) {
  case msg {
    PollTick -> {
      let next = State(..state, poll_timer: None)
      case next.draining || next.external_is_draining() {
        True -> actor.continue(next)
        False -> actor.continue(poll_and_dispatch(next))
      }
    }
    LifelineTick -> {
      let next = State(..state, reap_timer: None)
      case next.draining || next.external_is_draining() {
        True ->
          case next.draining {
            True -> actor.continue(next)
            False -> {
              let reap_timer =
                process.send_after(
                  next.self_subject,
                  next.config.reap_interval_ms,
                  LifelineTick,
                )
              actor.continue(State(..next, reap_timer: Some(reap_timer)))
            }
          }
        False -> {
          let after_reap = run_lifeline(next) |> maybe_spawn_purge
          let reap_timer =
            process.send_after(
              after_reap.self_subject,
              after_reap.config.reap_interval_ms,
              LifelineTick,
            )
          actor.continue(State(..after_reap, reap_timer: Some(reap_timer)))
        }
      }
    }
    IncomingWakeUp(wake) ->
      case state.draining || state.external_is_draining() {
        True -> actor.continue(state)
        False ->
          case wake {
            notifier.CatchUpAll -> actor.continue(poll_and_dispatch(state))
            notifier.WakeUp(t) ->
              case t == kagura.topic_name(state.topic) {
                True -> actor.continue(poll_and_dispatch(state))
                False -> actor.continue(state)
              }
          }
      }
    TriggerSync(reply) -> {
      let next = case state.draining || state.external_is_draining() {
        True -> state
        False -> poll_and_dispatch(state)
      }
      process.send(reply, Nil)
      actor.continue(next)
    }
    WorkerFinalized(pid, slot_id, outcome, reason, duration_ms) -> {
      let next = case dict.get(state.in_flight, pid) {
        Ok(slot) if slot.slot_id == slot_id -> {
          emit_event(
            state.config.on_event,
            JobCompleted(
              topic: kagura.topic_name(state.topic),
              job_id: backend.lease_job_id(slot.lease),
              attempt: backend.lease_attempt(slot.lease),
              outcome: outcome,
              reason: reason,
              duration_ms: duration_ms,
            ),
          )
          remove_slot(state, pid, slot)
          |> fn(s) { State(..s, error_backoff_ms: 0) }
        }
        _ -> State(..state, error_backoff_ms: 0)
      }
      maybe_finish_drain_or_poll(next)
    }
    WorkerFinalizeFailed(pid, slot_id, err) -> {
      let next = case dict.get(state.in_flight, pid) {
        Ok(slot) if slot.slot_id == slot_id -> {
          emit_event(
            state.config.on_event,
            JobFinalizeFailed(
              topic: kagura.topic_name(state.topic),
              job_id: backend.lease_job_id(slot.lease),
              attempt: backend.lease_attempt(slot.lease),
              reason: classify_kagura_error(err),
            ),
          )
          remove_slot(state, pid, slot)
          |> increase_error_backoff
        }
        _ -> increase_error_backoff(state)
      }
      // Do NOT overwrite a possibly-Delivered job; leave recovery to Lifeline.
      maybe_finish_drain_or_schedule_backoff(next)
    }
    WorkerCrashed(pid, slot_id, crash) ->
      case dict.get(state.in_flight, pid) {
        Ok(slot) if slot.slot_id == slot_id -> {
          let duration_ms = int.max(monotonic_ms() - slot.started_mono_ms, 0)
          let next = remove_slot(state, pid, slot)
          let reason = "worker_crashed_abnormally"
          emit_event(
            state.config.on_event,
            JobWorkerCrashed(
              topic: kagura.topic_name(state.topic),
              job_id: backend.lease_job_id(slot.lease),
              attempt: backend.lease_attempt(slot.lease),
              reason: reason,
              duration_ms: duration_ms,
              crash: Some(crash),
            ),
          )
          spawn_abnormal_fallback(
            next,
            slot.lease,
            slot.started_mono_ms,
            kagura.error_reason(reason),
          )
          maybe_finish_drain_or_poll(next)
        }
        _ -> actor.continue(state)
      }
    PurgeFinished(pid, outcome) ->
      case state.purge_in_flight == Some(pid) {
        False -> actor.continue(state)
        True -> {
          let topic_name = kagura.topic_name(state.topic)
          case outcome {
            Ok(backend.PurgeCompleted(counts)) -> {
              let deleted =
                counts.finished_jobs_deleted + counts.failed_jobs_deleted
              case deleted > 0 {
                True ->
                  emit_event(
                    state.config.on_event,
                    JobsPurged(
                      topic: topic_name,
                      finished_deleted: counts.finished_jobs_deleted,
                      failed_deleted: counts.failed_jobs_deleted,
                    ),
                  )
                False -> Nil
              }
            }
            Ok(backend.PurgeLockBusy) -> Nil
            Error(err) ->
              emit_event(
                state.config.on_event,
                DispatcherBackendError(
                  topic: topic_name,
                  operation: "purge_chunk",
                  reason: classify_kagura_error(err),
                  crash: None,
                ),
              )
          }
          let mono = monotonic_ms()
          // With per-topic advisory locks, PurgeLockBusy strictly means another
          // pod is already purging this topic right now, so wait a full interval.
          let next_purge = case outcome {
            Ok(backend.PurgeCompleted(backend.PurgeCounts(has_more: True, ..))) ->
              mono
            _ -> mono + purge_interval_ms
          }
          let cleared =
            State(
              ..state,
              purge_in_flight: None,
              next_purge_mono_ms: next_purge,
            )
          case cleared.draining && all_work_done(cleared) {
            True -> finish_stop(cleared)
            False -> actor.continue(cleared)
          }
        }
      }
    PurgeCrashed(pid, crash) ->
      case state.purge_in_flight == Some(pid) {
        False -> actor.continue(state)
        True -> {
          emit_event(
            state.config.on_event,
            DispatcherBackendError(
              topic: kagura.topic_name(state.topic),
              operation: "purge_chunk",
              reason: "purge_crashed_abnormally",
              crash: Some(crash),
            ),
          )
          let cleared =
            State(
              ..state,
              purge_in_flight: None,
              next_purge_mono_ms: monotonic_ms() + purge_interval_ms,
            )
          case cleared.draining && all_work_done(cleared) {
            True -> finish_stop(cleared)
            False -> actor.continue(cleared)
          }
        }
      }
    JobHardTimedOut(pid, slot_id) ->
      case dict.get(state.in_flight, pid) {
        Ok(slot) if slot.slot_id == slot_id -> {
          let _ = exception.rescue(fn() { process.kill(pid) })
          let duration_ms = int.max(monotonic_ms() - slot.started_mono_ms, 0)
          emit_event(
            state.config.on_event,
            JobHardTimedOutEvent(
              topic: kagura.topic_name(state.topic),
              job_id: backend.lease_job_id(slot.lease),
              attempt: backend.lease_attempt(slot.lease),
              duration_ms: duration_ms,
            ),
          )
          let next = remove_slot(state, pid, slot)
          spawn_abnormal_fallback(
            next,
            slot.lease,
            slot.started_mono_ms,
            kagura.error_reason("job_hard_timeout_killed"),
          )
          maybe_finish_drain_or_poll(next)
        }
        _ -> actor.continue(state)
      }
    TrappedExit(exit_msg) ->
      case state.parent_pid == Some(exit_msg.pid) {
        True -> begin_or_complete_drain(state, None)
        False ->
          case state.purge_in_flight == Some(exit_msg.pid) {
            True ->
              case exit_msg.reason {
                process.Normal -> actor.continue(state)
                reason -> {
                  emit_event(
                    state.config.on_event,
                    DispatcherBackendError(
                      topic: kagura.topic_name(state.topic),
                      operation: "purge_chunk",
                      reason: classify_exit_reason(reason, "purge_"),
                      crash: None,
                    ),
                  )
                  let cleared =
                    State(
                      ..state,
                      purge_in_flight: None,
                      next_purge_mono_ms: monotonic_ms() + purge_interval_ms,
                    )
                  case cleared.draining && all_work_done(cleared) {
                    True -> finish_stop(cleared)
                    False -> actor.continue(cleared)
                  }
                }
              }
            False ->
              case dict.get(state.in_flight, exit_msg.pid) {
                Error(Nil) -> actor.continue(state)
                Ok(slot) -> {
                  let duration_ms =
                    int.max(monotonic_ms() - slot.started_mono_ms, 0)
                  let next = remove_slot(state, exit_msg.pid, slot)
                  let reason = classify_exit_reason(exit_msg.reason, "worker_")
                  emit_event(
                    state.config.on_event,
                    JobWorkerCrashed(
                      topic: kagura.topic_name(state.topic),
                      job_id: backend.lease_job_id(slot.lease),
                      attempt: backend.lease_attempt(slot.lease),
                      reason: reason,
                      duration_ms: duration_ms,
                      crash: None,
                    ),
                  )
                  spawn_abnormal_fallback(
                    next,
                    slot.lease,
                    slot.started_mono_ms,
                    kagura.error_reason(reason),
                  )
                  maybe_finish_drain_or_poll(next)
                }
              }
          }
      }
    DrainRequested(reply) -> begin_or_complete_drain(state, reply)
    DrainTimedOut -> {
      let topic_name = kagura.topic_name(state.topic)
      let now_mono = monotonic_ms()
      list.each(dict.to_list(state.in_flight), fn(pair) {
        let #(pid, slot) = pair
        let _ = process.cancel_timer(slot.hard_timer)
        let _ = exception.rescue(fn() { process.kill(pid) })
        emit_event(
          state.config.on_event,
          JobDrainAborted(
            topic: topic_name,
            job_id: backend.lease_job_id(slot.lease),
            attempt: backend.lease_attempt(slot.lease),
            duration_ms: int.max(now_mono - slot.started_mono_ms, 0),
          ),
        )
        Nil
      })
      case state.purge_in_flight {
        Some(pid) -> {
          let _ = exception.rescue(fn() { process.kill(pid) })
          emit_event(
            state.config.on_event,
            DispatcherBackendError(
              topic: topic_name,
              operation: "purge_chunk",
              reason: "drain_timed_out",
              crash: None,
            ),
          )
          Nil
        }
        None -> Nil
      }
      finish_stop(
        State(
          ..state,
          in_flight: dict.new(),
          purge_in_flight: None,
          drain_timer: None,
        ),
      )
    }
  }
}

fn all_work_done(state: State(payload)) -> Bool {
  dict.size(state.in_flight) == 0 && option.is_none(state.purge_in_flight)
}

fn begin_or_complete_drain(
  state: State(payload),
  reply: Option(Subject(Nil)),
) -> actor.Next(State(payload), Message) {
  set_atomic_flag(state.draining_flag)
  cancel_timer_if_any(state.poll_timer)
  cancel_timer_if_any(state.reap_timer)
  let waiters = case reply {
    Some(r) -> [r, ..state.drain_waiters]
    None -> state.drain_waiters
  }
  let next_state =
    State(
      ..state,
      draining: True,
      drain_waiters: waiters,
      poll_timer: None,
      reap_timer: None,
    )
  case all_work_done(next_state) {
    True -> finish_stop(next_state)
    False ->
      case next_state.drain_timer {
        Some(_) -> actor.continue(next_state)
        None -> {
          let dt =
            process.send_after(
              next_state.self_subject,
              next_state.config.drain_timeout_ms,
              DrainTimedOut,
            )
          actor.continue(State(..next_state, drain_timer: Some(dt)))
        }
      }
  }
}

fn maybe_finish_drain_or_poll(
  state: State(payload),
) -> actor.Next(State(payload), Message) {
  case state.draining {
    True ->
      case all_work_done(state) {
        True -> finish_stop(state)
        False -> actor.continue(state)
      }
    False ->
      case state.error_backoff_ms > 0 {
        True -> actor.continue(schedule_poll_ms(state, state.error_backoff_ms))
        False -> actor.continue(poll_and_dispatch(state))
      }
  }
}

fn maybe_finish_drain_or_schedule_backoff(
  state: State(payload),
) -> actor.Next(State(payload), Message) {
  case state.draining {
    True ->
      case all_work_done(state) {
        True -> finish_stop(state)
        False -> actor.continue(state)
      }
    False -> actor.continue(schedule_poll_ms(state, state.error_backoff_ms))
  }
}

fn finish_stop(state: State(payload)) -> actor.Next(State(payload), Message) {
  cancel_timer_if_any(state.poll_timer)
  cancel_timer_if_any(state.reap_timer)
  cancel_timer_if_any(state.drain_timer)
  state.notifier.unsubscribe(state.subscription)
  list.each(state.drain_waiters, fn(w) { process.send(w, Nil) })
  actor.stop()
}

fn run_lifeline(state: State(payload)) -> State(payload) {
  let now = state.clock.now()
  let requeue_run_at = add_seconds_safe(now, 1)
  let limit = clamped_positive_limit(state.config.batch_size)
  let topic_name = kagura.topic_name(state.topic)
  case
    state.backend.reap_expired_leases(topic_name, now, requeue_run_at, limit)
  {
    Ok(stats) -> {
      let total_reaped = stats.requeued + stats.failed
      case total_reaped > 0 {
        True ->
          emit_event(
            state.config.on_event,
            JobsReaped(
              topic: topic_name,
              requeued: stats.requeued,
              failed: stats.failed,
            ),
          )
        False -> Nil
      }
      case
        stats.requeued > 0 && !state.draining && !state.external_is_draining()
      {
        True -> poll_and_dispatch(State(..state, error_backoff_ms: 0))
        False -> State(..state, error_backoff_ms: 0)
      }
    }
    Error(err) -> {
      emit_event(
        state.config.on_event,
        DispatcherBackendError(
          topic: topic_name,
          operation: "reap_expired_leases",
          reason: classify_kagura_error(err),
          crash: None,
        ),
      )
      increase_error_backoff(state)
    }
  }
}

/// Applies the topic's own retention policy asynchronously in a linked worker
/// so slow database deletes never block `JobHardTimedOut` or graceful drain.
fn maybe_spawn_purge(state: State(payload)) -> State(payload) {
  case
    state.draining
    || state.external_is_draining()
    || option.is_some(state.purge_in_flight)
    || monotonic_ms() < state.next_purge_mono_ms
  {
    True -> state
    False -> {
      let self_subject = state.self_subject
      let backend = state.backend
      let topic_name = kagura.topic_name(state.topic)
      let retention = kagura.topic_retention(state.topic)
      let clock = state.clock
      let pid =
        process.spawn(fn() {
          let worker_self = process.self()
          case
            kagura.rescue_safe(fn() {
              let now = clock.now()
              let outcome =
                backend.purge_chunk(
                  topic_name,
                  subtract_seconds_safe(
                    now,
                    kagura.retention_finished_seconds(retention),
                  ),
                  subtract_seconds_safe(
                    now,
                    kagura.retention_failed_seconds(retention),
                  ),
                  clamped_positive_limit(purge_chunk_limit),
                )
              process.send(self_subject, PurgeFinished(worker_self, outcome))
            })
          {
            Ok(Nil) -> Nil
            Error(crash) ->
              process.send(self_subject, PurgeCrashed(worker_self, crash))
          }
        })
      State(..state, purge_in_flight: Some(pid))
    }
  }
}

fn poll_and_dispatch(state: State(payload)) -> State(payload) {
  let available = state.config.max_concurrency - dict.size(state.in_flight)
  case available <= 0 {
    True -> state
    False -> {
      let take = int.min(available, state.config.batch_size)
      let now = state.clock.now()
      let lease_until = add_seconds_safe(now, state.config.lease_seconds)
      let active_partitions = compute_active_partitions(state.in_flight)
      let topic_name = kagura.topic_name(state.topic)
      let query =
        backend.ClaimQuery(
          topic: topic_name,
          now: now,
          lease_until: lease_until,
          limit: clamped_positive_limit(take),
          active_partitions: active_partitions,
          per_node_partition_cap: state.config.per_node_partition_cap,
          max_supported_schema_version: kagura.topic_current_schema_version(
            state.topic,
          ),
        )
      case state.backend.claim_due(query) {
        Error(err) -> {
          emit_event(
            state.config.on_event,
            DispatcherBackendError(
              topic: topic_name,
              operation: "claim_due",
              reason: classify_kagura_error(err),
              crash: None,
            ),
          )
          let backed_off = increase_error_backoff(state)
          schedule_poll_ms(backed_off, backed_off.error_backoff_ms)
        }
        Ok(envelopes) -> {
          let claimed_count = list.length(envelopes)
          case claimed_count > 0 {
            True ->
              emit_event(
                state.config.on_event,
                JobsClaimed(topic: topic_name, count: claimed_count),
              )
            False -> Nil
          }
          let reset = State(..state, error_backoff_ms: 0)
          let after_spawn =
            list.fold(envelopes, reset, fn(cur, env) { spawn_worker(cur, env) })
          let next_delay = case
            claimed_count == take
            && dict.size(after_spawn.in_flight)
            < after_spawn.config.max_concurrency
          {
            True -> 0
            False -> after_spawn.config.poll_interval_ms
          }
          schedule_poll_ms(after_spawn, next_delay)
        }
      }
    }
  }
}

fn spawn_worker(state: State(payload), env: ClaimedEnvelope) -> State(payload) {
  let slot_id = unique_int()
  let started_mono_ms = monotonic_ms()
  let self_subject = state.self_subject
  let topic = state.topic
  let backend = state.backend
  let clock = state.clock
  let cfg = state.config
  let handler = state.handler
  let draining_flag = state.draining_flag
  let external_is_draining = state.external_is_draining
  let hard_timeout_ms =
    cfg.job_deadline_ms + cfg.kill_grace_ms + cfg.finalize_budget_ms

  let worker_pid =
    process.spawn(fn() {
      let worker_self = process.self()
      case
        kagura.rescue_safe(fn() {
          let is_draining = fn() {
            get_atomic_flag(draining_flag) || external_is_draining()
          }
          let seed = unique_int()
          let plan = case is_draining() {
            True ->
              backend.plan_pre_handler_release(
                env.lease,
                kagura.error_reason("pod_draining"),
                cfg.backoff,
                clock.now(),
                seed,
              )
            False ->
              case
                kagura.decode_topic_payload(
                  topic,
                  env.schema_version,
                  env.raw_payload_json,
                )
              {
                Error(kagura.UnsupportedFutureSchemaVersion(found, max_sup)) ->
                  backend.plan_pre_handler_release(
                    env.lease,
                    kagura.error_reason(
                      "unsupported_schema_version_"
                      <> int.to_string(found)
                      <> "_gt_"
                      <> int.to_string(max_sup),
                    ),
                    cfg.backoff,
                    clock.now(),
                    seed,
                  )
                Error(kagura.CorruptPayload(reason)) ->
                  backend.plan_corrupt_payload_failure(
                    env.lease,
                    kagura.error_reason(reason),
                    clock.now(),
                  )
                Error(_) ->
                  backend.plan_corrupt_payload_failure(
                    env.lease,
                    kagura.error_reason("payload_decode_error"),
                    clock.now(),
                  )
                Ok(decoded_payload) -> {
                  let job =
                    ClaimedJob(
                      job_id: backend.lease_job_id(env.lease),
                      dedup_key: env.dedup_key,
                      partition_key: env.partition_key,
                      schema_version: env.schema_version,
                      payload: decoded_payload,
                      created_at: env.created_at,
                      attempt: backend.lease_attempt(env.lease),
                      max_attempts: backend.lease_max_attempts(env.lease),
                      releases: backend.lease_releases(env.lease),
                      max_releases: backend.lease_max_releases(env.lease),
                    )
                  let ctx =
                    kagura.new_job_context(
                      timeout_ms: cfg.job_deadline_ms,
                      is_draining: is_draining,
                    )
                  let outcome = handler(job, ctx)
                  backend.plan_handler_resolution(
                    env.lease,
                    outcome,
                    cfg.backoff,
                    clock.now(),
                    seed,
                  )
                }
              }
          }
          let finalize_deadline = monotonic_ms() + cfg.finalize_budget_ms
          case resolve_with_retry(backend, plan, finalize_deadline) {
            Ok(backend.Applied) -> {
              let duration_ms = int.max(monotonic_ms() - started_mono_ms, 0)
              process.send(
                self_subject,
                WorkerFinalized(
                  worker_self,
                  slot_id,
                  resolution_kind_to_outcome(backend.resolution_plan_kind(plan)),
                  backend.resolution_plan_reason(plan),
                  duration_ms,
                ),
              )
            }
            Ok(backend.StaleLeaseIgnored) -> {
              let duration_ms = int.max(monotonic_ms() - started_mono_ms, 0)
              process.send(
                self_subject,
                WorkerFinalized(
                  worker_self,
                  slot_id,
                  OutcomeStaleLease,
                  backend.resolution_plan_reason(plan),
                  duration_ms,
                ),
              )
            }
            Error(err) ->
              process.send(
                self_subject,
                WorkerFinalizeFailed(worker_self, slot_id, err),
              )
          }
        })
      {
        Ok(Nil) -> Nil
        Error(crash) ->
          process.send(self_subject, WorkerCrashed(worker_self, slot_id, crash))
      }
    })

  let hard_timer =
    process.send_after(
      self_subject,
      hard_timeout_ms,
      JobHardTimedOut(worker_pid, slot_id),
    )
  let slot =
    InFlightSlot(
      slot_id: slot_id,
      lease: env.lease,
      partition_key: env.partition_key,
      hard_timer: hard_timer,
      started_mono_ms: started_mono_ms,
    )
  State(..state, in_flight: dict.insert(state.in_flight, worker_pid, slot))
}

fn resolve_with_retry(
  backend: KaguraBackend,
  plan: backend.ResolutionPlan,
  finalize_deadline_mono_ms: Int,
) -> Result(backend.ResolveOutcome, KaguraError) {
  case backend.resolve(plan) {
    Ok(outcome) -> Ok(outcome)
    Error(BackendRetryable(_)) as err -> {
      let remaining = finalize_deadline_mono_ms - monotonic_ms()
      case remaining > resolve_retry_sleep_ms {
        True -> {
          process.sleep(resolve_retry_sleep_ms)
          resolve_with_retry(backend, plan, finalize_deadline_mono_ms)
        }
        False -> err
      }
    }
    Error(_) as err -> err
  }
}

fn spawn_abnormal_fallback(
  state: State(payload),
  lease: ExecutionLease,
  started_mono_ms: Int,
  reason: kagura.ErrorReason,
) -> Nil {
  let backend = state.backend
  let backoff = state.config.backoff
  let now = state.clock.now()
  let seed = unique_int()
  let topic_name = kagura.topic_name(state.topic)
  let job_id = backend.lease_job_id(lease)
  let attempt = backend.lease_attempt(lease)
  let on_event = state.config.on_event
  let _ =
    process.spawn_unlinked(fn() {
      let plan =
        backend.plan_abnormal_exit_resolution(lease, reason, backoff, now, seed)
      case exception.rescue(fn() { backend.resolve(plan) }) {
        Ok(Ok(backend.Applied)) ->
          emit_event(
            on_event,
            JobCompleted(
              topic: topic_name,
              job_id: job_id,
              attempt: attempt,
              outcome: resolution_kind_to_outcome(backend.resolution_plan_kind(
                plan,
              )),
              reason: backend.resolution_plan_reason(plan),
              duration_ms: int.max(monotonic_ms() - started_mono_ms, 0),
            ),
          )
        Ok(Ok(backend.StaleLeaseIgnored)) ->
          emit_event(
            on_event,
            JobCompleted(
              topic: topic_name,
              job_id: job_id,
              attempt: attempt,
              outcome: OutcomeStaleLease,
              reason: backend.resolution_plan_reason(plan),
              duration_ms: int.max(monotonic_ms() - started_mono_ms, 0),
            ),
          )
        Ok(Error(err)) ->
          emit_event(
            on_event,
            JobFinalizeFailed(
              topic: topic_name,
              job_id: job_id,
              attempt: attempt,
              reason: classify_kagura_error(err),
            ),
          )
        Error(_) ->
          emit_event(
            on_event,
            JobFinalizeFailed(
              topic: topic_name,
              job_id: job_id,
              attempt: attempt,
              reason: "abnormal_fallback_panicked",
            ),
          )
      }
      Nil
    })
  Nil
}

fn compute_active_partitions(
  in_flight: Dict(Pid, InFlightSlot),
) -> Dict(PartitionKey, Int) {
  dict.fold(in_flight, dict.new(), fn(acc, _pid, slot) {
    let cur = dict.get(acc, slot.partition_key) |> result.unwrap(0)
    dict.insert(acc, slot.partition_key, cur + 1)
  })
}

fn remove_slot(
  state: State(payload),
  pid: Pid,
  slot: InFlightSlot,
) -> State(payload) {
  let _ = process.cancel_timer(slot.hard_timer)
  State(..state, in_flight: dict.delete(state.in_flight, pid))
}

fn increase_error_backoff(state: State(payload)) -> State(payload) {
  let next = case state.error_backoff_ms <= 0 {
    True -> min_db_error_backoff_ms
    False -> int.min(state.error_backoff_ms * 2, max_db_error_backoff_ms)
  }
  State(..state, error_backoff_ms: next)
}

fn schedule_poll_ms(state: State(payload), delay_ms: Int) -> State(payload) {
  cancel_timer_if_any(state.poll_timer)
  let t = process.send_after(state.self_subject, int.max(delay_ms, 0), PollTick)
  State(..state, poll_timer: Some(t))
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

fn clamped_positive_limit(n: Int) -> PositiveLimit {
  let safe = int.min(int.max(n, 1), kagura.max_positive_limit)
  let assert Ok(lim) = kagura.new_positive_limit(safe)
  lim
}

fn subtract_seconds_safe(base: Timestamp, delta: Int) -> Timestamp {
  let secs = int.max(mikoshi_kernel.timestamp_to_unix_seconds(base) - delta, 0)
  let assert Ok(ts) = mikoshi_kernel.timestamp_from_unix_seconds(secs)
  ts
}

fn add_seconds_safe(base: Timestamp, delta: Int) -> Timestamp {
  case mikoshi_kernel.timestamp_add_seconds(base, int.max(delta, 0)) {
    Ok(ts) -> ts
    Error(_) -> base
  }
}

fn emit_event(
  on_event: fn(DispatcherEvent) -> Nil,
  event: DispatcherEvent,
) -> Nil {
  let _ = exception.rescue(fn() { on_event(event) })
  Nil
}

fn resolution_kind_to_outcome(
  kind: backend.ResolutionKind,
) -> ResolvedOutcomeKind {
  case kind {
    backend.PlannedComplete -> OutcomeDelivered
    backend.PlannedRelease -> OutcomeReleased
    backend.PlannedRetry -> OutcomeRetried
    backend.PlannedFail -> OutcomeDeadLettered
  }
}

fn classify_kagura_error(err: KaguraError) -> String {
  case err {
    kagura.InvalidKey(_) -> "invalid_key"
    kagura.CorruptPayload(_) -> "corrupt_payload"
    kagura.UnsupportedFutureSchemaVersion(_, _) ->
      "unsupported_future_schema_version"
    BackendRetryable(reason) -> reason
    BackendFailure(reason) -> reason
  }
}

fn classify_exit_reason(reason: process.ExitReason, prefix: String) -> String {
  case reason {
    process.Normal -> prefix <> "exited_before_finalized"
    process.Killed -> prefix <> "killed"
    process.Abnormal(_) -> prefix <> "crashed_abnormally"
  }
}
