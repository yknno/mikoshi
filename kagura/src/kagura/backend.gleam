import gleam/dict.{type Dict}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import kagura.{
  type DedupKey, type ErrorReason, type HandlerOutcome, type JobId,
  type KaguraConfigError, type KaguraError, type NodeId, type PartitionKey,
  type PositiveLimit, type TaskKey, type TopicName, type TxPort, BackendFailure,
  Delivered, InvalidBackoffRange, PermanentFailure, Released, RetryableFailure,
}
import kagura/internal/backoff
import mikoshi_kernel.{type Timestamp}

pub const max_backoff_seconds = 86_400

/// Unforgeable claim lease token. `lease_token` is intentionally not exposed
/// outside `kagura/backend` so callers cannot forge or swap tokens across jobs.
pub opaque type ExecutionLease {
  ExecutionLease(
    job_id: JobId,
    lease_token: Int,
    lease_until: Timestamp,
    attempt: Int,
    max_attempts: Int,
    releases: Int,
    max_releases: Int,
  )
}

pub fn lease_job_id(lease: ExecutionLease) -> JobId {
  lease.job_id
}

pub fn lease_until(lease: ExecutionLease) -> Timestamp {
  lease.lease_until
}

pub fn lease_attempt(lease: ExecutionLease) -> Int {
  lease.attempt
}

pub fn lease_max_attempts(lease: ExecutionLease) -> Int {
  lease.max_attempts
}

pub fn lease_releases(lease: ExecutionLease) -> Int {
  lease.releases
}

pub fn lease_max_releases(lease: ExecutionLease) -> Int {
  lease.max_releases
}

pub type ClaimedEnvelope {
  ClaimedEnvelope(
    lease: ExecutionLease,
    dedup_key: Option(DedupKey),
    partition_key: PartitionKey,
    schema_version: Int,
    raw_payload_json: String,
    created_at: Timestamp,
  )
}

/// Raw claim record returned by low-level `BackendDriver` implementations and
/// validated by `from_driver` before constructing an opaque `ExecutionLease`.
pub type RawClaimedRow {
  RawClaimedRow(
    job_id: JobId,
    dedup_key: Option(DedupKey),
    partition_key: PartitionKey,
    schema_version: Int,
    raw_payload_json: String,
    created_at: Timestamp,
    lease_token: Int,
    lease_until: Timestamp,
    attempt: Int,
    max_attempts: Int,
    releases: Int,
    max_releases: Int,
  )
}

/// Validated backoff range (`1 <= base_seconds <= max_seconds <= 86_400`).
pub opaque type BackoffPolicy {
  BackoffPolicy(base_seconds: Int, max_seconds: Int)
}

pub fn default_backoff_policy() -> BackoffPolicy {
  BackoffPolicy(base_seconds: 5, max_seconds: 300)
}

pub fn new_backoff_policy(
  base_seconds base_seconds: Int,
  max_seconds max_seconds: Int,
) -> Result(BackoffPolicy, KaguraConfigError) {
  case
    base_seconds >= 1
    && max_seconds >= base_seconds
    && max_seconds <= max_backoff_seconds
  {
    True ->
      Ok(BackoffPolicy(base_seconds: base_seconds, max_seconds: max_seconds))
    False ->
      Error(InvalidBackoffRange(
        base_seconds: base_seconds,
        max_seconds: max_seconds,
      ))
  }
}

pub fn backoff_base_seconds(policy: BackoffPolicy) -> Int {
  policy.base_seconds
}

pub fn backoff_max_seconds(policy: BackoffPolicy) -> Int {
  policy.max_seconds
}

/// Validated state-transition plan embedding the `ExecutionLease` it was
/// computed from, making cross-lease mismatch unrepresentable.
pub opaque type ResolutionPlan {
  PlanComplete(lease: ExecutionLease, finished_at: Timestamp)
  PlanRelease(lease: ExecutionLease, run_at: Timestamp, reason: ErrorReason)
  PlanRetry(lease: ExecutionLease, run_at: Timestamp, reason: ErrorReason)
  PlanFail(lease: ExecutionLease, failed_at: Timestamp, reason: ErrorReason)
}

pub fn resolution_plan_lease(plan: ResolutionPlan) -> ExecutionLease {
  case plan {
    PlanComplete(lease:, ..)
    | PlanRelease(lease:, ..)
    | PlanRetry(lease:, ..)
    | PlanFail(lease:, ..) -> lease
  }
}

/// High-level transition kind derived from a `ResolutionPlan` for telemetry.
pub type ResolutionKind {
  PlannedComplete
  PlannedRelease
  PlannedRetry
  PlannedFail
}

pub fn resolution_plan_kind(plan: ResolutionPlan) -> ResolutionKind {
  case plan {
    PlanComplete(..) -> PlannedComplete
    PlanRelease(..) -> PlannedRelease
    PlanRetry(..) -> PlannedRetry
    PlanFail(..) -> PlannedFail
  }
}

pub fn resolution_plan_reason(plan: ResolutionPlan) -> Option(ErrorReason) {
  case plan {
    PlanComplete(..) -> None
    PlanRelease(reason:, ..) | PlanRetry(reason:, ..) | PlanFail(reason:, ..) ->
      Some(reason)
  }
}

/// 1) Total transition planner for normal handler returns.
pub fn plan_handler_resolution(
  lease: ExecutionLease,
  outcome: HandlerOutcome,
  backoff: BackoffPolicy,
  now: Timestamp,
  jitter_seed: Int,
) -> ResolutionPlan {
  case outcome {
    Delivered -> PlanComplete(lease: lease, finished_at: now)
    Released(delay:, reason:) ->
      case lease.releases < lease.max_releases {
        True ->
          PlanRelease(
            lease: lease,
            run_at: add_seconds_safe(now, kagura.delay_to_seconds(delay)),
            reason: reason,
          )
        False -> retry_or_fail(lease, reason, None, backoff, now, jitter_seed)
      }
    RetryableFailure(reason:, retry_after:) ->
      retry_or_fail(
        lease,
        reason,
        option.map(retry_after, kagura.delay_to_seconds),
        backoff,
        now,
        jitter_seed,
      )
    PermanentFailure(reason:) ->
      PlanFail(lease: lease, failed_at: now, reason: reason)
  }
}

/// 2) Pre-handler release (pod draining or unsupported future schema version).
pub fn plan_pre_handler_release(
  lease: ExecutionLease,
  reason: ErrorReason,
  backoff: BackoffPolicy,
  now: Timestamp,
  jitter_seed: Int,
) -> ResolutionPlan {
  case lease.releases < lease.max_releases {
    True -> {
      let delay =
        backoff.compute_delay_seconds(
          base_seconds: backoff.base_seconds,
          max_seconds: backoff.max_seconds,
          attempt: 1,
          jitter_seed: jitter_seed,
          retry_after_seconds: None,
        )
      PlanRelease(
        lease: lease,
        run_at: add_seconds_safe(now, delay),
        reason: reason,
      )
    }
    False -> retry_or_fail(lease, reason, None, backoff, now, jitter_seed)
  }
}

/// 3) Immediate DLQ isolation for corrupt payloads on supported schema versions.
pub fn plan_corrupt_payload_failure(
  lease: ExecutionLease,
  reason: ErrorReason,
  now: Timestamp,
) -> ResolutionPlan {
  PlanFail(lease: lease, failed_at: now, reason: reason)
}

/// 4) Fallback transition for abnormal worker crash or hard-kill timeout.
pub fn plan_abnormal_exit_resolution(
  lease: ExecutionLease,
  reason: ErrorReason,
  backoff: BackoffPolicy,
  now: Timestamp,
  jitter_seed: Int,
) -> ResolutionPlan {
  retry_or_fail(lease, reason, None, backoff, now, jitter_seed)
}

fn retry_or_fail(
  lease: ExecutionLease,
  reason: ErrorReason,
  retry_after_seconds: Option(Int),
  backoff: BackoffPolicy,
  now: Timestamp,
  jitter_seed: Int,
) -> ResolutionPlan {
  case lease.attempt < lease.max_attempts {
    True -> {
      let delay =
        backoff.compute_delay_seconds(
          base_seconds: backoff.base_seconds,
          max_seconds: backoff.max_seconds,
          attempt: lease.attempt,
          jitter_seed: jitter_seed,
          retry_after_seconds: retry_after_seconds,
        )
      PlanRetry(
        lease: lease,
        run_at: add_seconds_safe(now, delay),
        reason: reason,
      )
    }
    False -> PlanFail(lease: lease, failed_at: now, reason: reason)
  }
}

fn add_seconds_safe(base: Timestamp, delta: Int) -> Timestamp {
  let clamped = case delta < 0 {
    True -> 0
    False -> delta
  }
  case mikoshi_kernel.timestamp_add_seconds(base, clamped) {
    Ok(ts) -> ts
    Error(_) -> base
  }
}

pub type ResolveOutcome {
  Applied
  StaleLeaseIgnored
}

pub type ReapStats {
  ReapStats(requeued: Int, failed: Int)
}

pub type ClaimQuery {
  ClaimQuery(
    topic: TopicName,
    now: Timestamp,
    lease_until: Timestamp,
    limit: PositiveLimit,
    active_partitions: Dict(PartitionKey, Int),
    per_node_partition_cap: Option(PositiveLimit),
    max_supported_schema_version: Int,
  )
}

pub type FailedCursor {
  FailedCursor(before_failed_at: Timestamp, before_job_id: JobId)
}

pub type FailedJobSummary {
  FailedJobSummary(
    job_id: JobId,
    topic: TopicName,
    dedup_key: Option(DedupKey),
    partition_key: PartitionKey,
    schema_version: Int,
    attempt: Int,
    max_attempts: Int,
    failed_at: Timestamp,
    last_error: ErrorReason,
  )
}

pub type PurgeCounts {
  PurgeCounts(
    finished_jobs_deleted: Int,
    failed_jobs_deleted: Int,
    has_more: Bool,
  )
}

pub type LeaderPurgeOutcome {
  PurgeLockBusy
  PurgeCompleted(PurgeCounts)
}

pub type QueueHealthStats {
  QueueHealthStats(
    ready_total: Int,
    ready_due: Int,
    leased_active: Int,
    leased_expired: Int,
    failed_dlq: Int,
    max_due_lag_seconds: Int,
  )
}

/// Low-level driver interface implemented by `kagura/postgres` and
/// `kagura/memory`. Converted into `KaguraBackend` strictly via `from_driver`.
pub type BackendDriver {
  BackendDriver(
    reap_expired_leases: fn(TopicName, Timestamp, Timestamp, PositiveLimit) ->
      Result(ReapStats, KaguraError),
    claim_due: fn(ClaimQuery) -> Result(List(RawClaimedRow), KaguraError),
    complete_leased: fn(JobId, Int, Timestamp) ->
      Result(ResolveOutcome, KaguraError),
    release_leased: fn(JobId, Int, Timestamp, ErrorReason) ->
      Result(ResolveOutcome, KaguraError),
    retry_leased: fn(JobId, Int, Timestamp, ErrorReason) ->
      Result(ResolveOutcome, KaguraError),
    fail_leased: fn(JobId, Int, Timestamp, ErrorReason) ->
      Result(ResolveOutcome, KaguraError),
    list_failed: fn(Option(TopicName), PositiveLimit, Option(FailedCursor)) ->
      Result(List(FailedJobSummary), KaguraError),
    replay_failed: fn(List(JobId), Timestamp) ->
      Result(#(Int, List(TopicName)), KaguraError),
    discard_failed: fn(List(JobId)) -> Result(Int, KaguraError),
    try_claim_recurring_slot: fn(TaskKey, Timestamp, NodeId, Timestamp) ->
      Result(Bool, KaguraError),
    run_tx: fn(fn(TxPort) -> Result(#(Int, kagura.StagedSignal), KaguraError)) ->
      Result(#(Int, kagura.StagedSignal), KaguraError),
    /// Deletes one chunk of `TopicName`'s finished and failed jobs settled at or
    /// before the respective cutoffs. Never touches other topics.
    purge_chunk: fn(TopicName, Timestamp, Timestamp, PositiveLimit) ->
      Result(LeaderPurgeOutcome, KaguraError),
    /// Deletes one chunk of `TaskKey`'s expired recurring slots claimed at or
    /// before the cutoff. Never touches other tasks.
    purge_recurring_slots: fn(TaskKey, Timestamp, PositiveLimit) ->
      Result(Int, KaguraError),
    inspect_health: fn(Option(TopicName), Timestamp) ->
      Result(QueueHealthStats, KaguraError),
  )
}

/// Safe high-level backend handle exposing only opaque `ExecutionLease` and
/// `ResolutionPlan` operations.
pub type KaguraBackend {
  KaguraBackend(
    reap_expired_leases: fn(TopicName, Timestamp, Timestamp, PositiveLimit) ->
      Result(ReapStats, KaguraError),
    claim_due: fn(ClaimQuery) -> Result(List(ClaimedEnvelope), KaguraError),
    resolve: fn(ResolutionPlan) -> Result(ResolveOutcome, KaguraError),
    list_failed: fn(Option(TopicName), PositiveLimit, Option(FailedCursor)) ->
      Result(List(FailedJobSummary), KaguraError),
    /// Autocommit replay returning `#(replayed_count, distinct_topics)` so
    /// callers can promote wakeup signals via `kagura.run_autocommit_notify`.
    replay_failed: fn(List(JobId), Timestamp) ->
      Result(#(Int, List(TopicName)), KaguraError),
    discard_failed: fn(List(JobId)) -> Result(Int, KaguraError),
    try_claim_recurring_slot: fn(TaskKey, Timestamp, NodeId, Timestamp) ->
      Result(Bool, KaguraError),
    run_tx: fn(fn(TxPort) -> Result(#(Int, kagura.StagedSignal), KaguraError)) ->
      Result(#(Int, kagura.StagedSignal), KaguraError),
    /// Deletes one chunk of `TopicName`'s finished and failed jobs settled at or
    /// before the respective cutoffs. Never touches other topics.
    purge_chunk: fn(TopicName, Timestamp, Timestamp, PositiveLimit) ->
      Result(LeaderPurgeOutcome, KaguraError),
    /// Deletes one chunk of `TaskKey`'s expired recurring slots claimed at or
    /// before the cutoff. Never touches other tasks.
    purge_recurring_slots: fn(TaskKey, Timestamp, PositiveLimit) ->
      Result(Int, KaguraError),
    inspect_health: fn(Option(TopicName), Timestamp) ->
      Result(QueueHealthStats, KaguraError),
  )
}

pub fn from_driver(driver: BackendDriver) -> KaguraBackend {
  KaguraBackend(
    reap_expired_leases: driver.reap_expired_leases,
    claim_due: fn(query) {
      use rows <- result.try(driver.claim_due(query))
      list.try_map(rows, validate_raw_claim)
    },
    resolve: fn(plan) {
      case plan {
        PlanComplete(lease:, finished_at:) ->
          driver.complete_leased(lease.job_id, lease.lease_token, finished_at)
        PlanRelease(lease:, run_at:, reason:) ->
          driver.release_leased(lease.job_id, lease.lease_token, run_at, reason)
        PlanRetry(lease:, run_at:, reason:) ->
          driver.retry_leased(lease.job_id, lease.lease_token, run_at, reason)
        PlanFail(lease:, failed_at:, reason:) ->
          driver.fail_leased(lease.job_id, lease.lease_token, failed_at, reason)
      }
    },
    list_failed: driver.list_failed,
    replay_failed: driver.replay_failed,
    discard_failed: driver.discard_failed,
    try_claim_recurring_slot: driver.try_claim_recurring_slot,
    run_tx: driver.run_tx,
    purge_chunk: driver.purge_chunk,
    purge_recurring_slots: driver.purge_recurring_slots,
    inspect_health: driver.inspect_health,
  )
}

fn validate_raw_claim(
  row: RawClaimedRow,
) -> Result(ClaimedEnvelope, KaguraError) {
  let valid =
    row.lease_token >= 1
    && row.max_attempts >= 1
    && row.attempt >= 1
    && row.attempt <= row.max_attempts
    && row.max_releases >= 0
    && row.releases >= 0
    && row.releases <= row.max_releases
    && row.schema_version >= 1
  case valid {
    False -> Error(BackendFailure("corrupt_claimed_row_invariants"))
    True ->
      Ok(ClaimedEnvelope(
        lease: ExecutionLease(
          job_id: row.job_id,
          lease_token: row.lease_token,
          lease_until: row.lease_until,
          attempt: row.attempt,
          max_attempts: row.max_attempts,
          releases: row.releases,
          max_releases: row.max_releases,
        ),
        dedup_key: row.dedup_key,
        partition_key: row.partition_key,
        schema_version: row.schema_version,
        raw_payload_json: row.raw_payload_json,
        created_at: row.created_at,
      ))
  }
}

/// Runs a `BackendDriver`-agnostic transaction helper for recurring tasks.
/// Helper returns `Bool` indicating whether a slot was newly claimed inside the
/// transaction (so callers can distinguish skipped vs claimed runs).
pub fn run_recurring_tx(
  backend: KaguraBackend,
  task_key: TaskKey,
  slot_ts: Timestamp,
  node_id: NodeId,
  now: Timestamp,
  body: fn(TxPort, Timestamp) ->
    Result(#(Bool, kagura.StagedSignal), KaguraError),
) -> Result(#(Bool, Bool, kagura.StagedSignal), KaguraError) {
  use #(encoded, signal) <- result.try(
    backend.run_tx(fn(tx) {
      use claimed <- result.try(tx.try_claim_recurring_slot(
        task_key,
        slot_ts,
        node_id,
        now,
      ))
      case claimed {
        False -> Ok(#(0, kagura.no_signal()))
        True -> {
          use #(has_more, staged) <- result.try(body(tx, now))
          let code = case has_more {
            True -> 2
            False -> 1
          }
          Ok(#(code, staged))
        }
      }
    }),
  )
  case encoded {
    0 -> Ok(#(False, False, kagura.no_signal()))
    1 -> Ok(#(True, False, signal))
    _ -> Ok(#(True, True, signal))
  }
}
