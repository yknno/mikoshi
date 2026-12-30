import gleam/dict
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/otp/supervision
import gleam/result
import kagura
import kagura/backend.{type KaguraBackend}
import kagura/dispatcher.{type Dispatcher}
import kagura/notifier.{type NotifierPort}
import kukuri/port/bcl_client.{
  type BclTransportPort, type DnsResolverPort, BclDeliveryPermanentFailure,
  BclDeliveryRetryable, BclDeliverySucceeded,
}
import kukuri/port/store
import kukuri/usecase/admin_service
import kukuri/usecase/types.{type Deps, type UsecaseError}
import kukuri/worker/bcl_topic
import kukuri_session.{type BackChannelLogoutJob}
import mikoshi_kernel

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
  use _ <- result.try(
    case max_attempts >= 1 && max_attempts <= bcl_topic.max_attempts_ceiling {
      True -> Ok(Nil)
      False -> Error(InvalidMaxAttempts(max_attempts))
    },
  )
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

type LeaseBudget {
  LeaseBudget(
    kill_grace_ms: Int,
    finalize_budget_ms: Int,
    max_clock_skew_ms: Int,
    /// Lease time left for handlers once the reserves above are set aside.
    handler_ms: Int,
    /// Whole-job deadline: long enough for DNS plus a full
    /// `request_timeout_ms` per resolved IP, capped at `handler_ms`. Always
    /// `>= request_timeout_ms`.
    job_deadline_ms: Int,
  )
}

fn lease_budget(config: BclWorkerConfig) -> LeaseBudget {
  let lease_ms = config.lease_seconds * 1000
  let headroom = lease_ms - config.request_timeout_ms
  let #(kill_grace_ms, finalize_budget_ms, max_clock_skew_ms) = case
    headroom >= 10_000
  {
    True -> #(2000, 3000, 2000)
    False -> {
      let finalize = int.min(1000, headroom / 2)
      let kill = int.min(500, headroom - finalize)
      #(kill, finalize, 0)
    }
  }
  let handler_ms =
    lease_ms - kill_grace_ms - finalize_budget_ms - 2 * max_clock_skew_ms
  LeaseBudget(
    kill_grace_ms: kill_grace_ms,
    finalize_budget_ms: finalize_budget_ms,
    max_clock_skew_ms: max_clock_skew_ms,
    handler_ms: handler_ms,
    job_deadline_ms: int.min(
      handler_ms,
      config.request_timeout_ms * { bcl_client.max_resolved_ips + 1 },
    ),
  )
}

/// Translates a validated `BclWorkerConfig` into a `kagura/dispatcher.DispatcherConfig`
/// while preserving `lease_ms >= job_deadline_ms + kill_grace_ms + finalize_budget_ms + 2 * max_clock_skew_ms`.
pub fn to_dispatcher_config(
  config: BclWorkerConfig,
) -> dispatcher.DispatcherConfig {
  let budget = lease_budget(config)
  let max_concurrency = int.min(config.batch_size, 16)
  let assert Ok(partition_cap) =
    kagura.new_positive_limit(int.min(4, max_concurrency))
  let capped_max_backoff =
    int.min(config.max_backoff_seconds, backend.max_backoff_seconds)
  let capped_base_backoff =
    int.min(config.base_backoff_seconds, capped_max_backoff)
  let assert Ok(backoff) =
    backend.new_backoff_policy(
      base_seconds: capped_base_backoff,
      max_seconds: capped_max_backoff,
    )
  let reap_interval_ms = int.max(10, int.min(config.poll_interval_ms, 5000))
  let drain_timeout_ms =
    int.max(50, int.min(config.request_timeout_ms + 2000, 30_000))
  let assert Ok(disp_cfg) =
    dispatcher.new_config(
      max_concurrency: max_concurrency,
      batch_size: config.batch_size,
      per_node_partition_cap: Some(partition_cap),
      poll_interval_ms: config.poll_interval_ms,
      reap_interval_ms: reap_interval_ms,
      lease_seconds: config.lease_seconds,
      job_deadline_ms: budget.job_deadline_ms,
      kill_grace_ms: budget.kill_grace_ms,
      finalize_budget_ms: budget.finalize_budget_ms,
      max_clock_skew_ms: budget.max_clock_skew_ms,
      drain_timeout_ms: drain_timeout_ms,
      backoff: backoff,
    )
  disp_cfg
}

fn to_backoff_policy(config: BclWorkerConfig) -> backend.BackoffPolicy {
  let capped_max =
    int.min(config.max_backoff_seconds, backend.max_backoff_seconds)
  let capped_base = int.min(config.base_backoff_seconds, capped_max)
  let assert Ok(policy) =
    backend.new_backoff_policy(
      base_seconds: capped_base,
      max_seconds: capped_max,
    )
  policy
}

/// Shared BCL delivery handler executed by both `kagura/dispatcher` workers
/// and the synchronous `run_once` helper.
pub fn handle_bcl_job(
  deps: Deps,
  config: BclWorkerConfig,
  dns: DnsResolverPort,
  transport: BclTransportPort,
  claimed: kagura.ClaimedJob(BackChannelLogoutJob),
  ctx: kagura.JobContext,
) -> kagura.HandlerOutcome {
  let exhausted = claimed.attempt > config.max_attempts
  case exhausted, kagura.is_cancel_requested(ctx) {
    // Earlier attempts crashed or were killed before the handler could count
    // them against `config.max_attempts`; dead-letter without sending again.
    True, _ ->
      kagura.PermanentFailure(reason: kagura.error_reason(
        "bcl_max_attempts_exceeded",
      ))
    // Nothing was sent yet, so hand the job back without consuming an attempt.
    False, True ->
      kagura.Released(
        delay: kagura.zero_delay(),
        reason: kagura.error_reason("bcl_job_cancelled"),
      )
    False, False ->
      case admin_service.mint_backchannel_logout_token(deps, claimed.payload) {
        Error(types.Storage(store.Retryable(_)))
        | Error(types.Storage(store.StorageFailure(_))) -> {
          let delay =
            kagura.delay_seconds(int.min(
              config.base_backoff_seconds,
              kagura.max_delay_seconds,
            ))
            |> result.unwrap(kagura.zero_delay())
          kagura.Released(
            delay: delay,
            reason: kagura.error_reason("mint_logout_token_transient_storage"),
          )
        }
        Error(permanent_err) ->
          kagura.PermanentFailure(
            reason: kagura.error_reason(classify_mint_error_reason(
              permanent_err,
            )),
          )
        Ok(jwt) ->
          case
            bcl_client.deliver_with_budget(
              logout_uri: claimed.payload.logout_uri,
              logout_token: jwt,
              timeout_ms: config.request_timeout_ms,
              max_response_bytes: config.max_response_bytes,
              dns: dns,
              transport: transport,
              remaining_ms: fn() { kagura.remaining_ms(ctx) },
              is_cancelled: fn() { kagura.is_cancel_requested(ctx) },
            )
          {
            BclDeliverySucceeded(_) -> kagura.Delivered
            BclDeliveryPermanentFailure(reason) ->
              kagura.PermanentFailure(reason: kagura.error_reason(reason))
            BclDeliveryRetryable(reason, retry_after) ->
              case kagura.check_active(ctx) {
                Error(kagura.PodDraining) ->
                  kagura.Released(
                    delay: kagura.zero_delay(),
                    reason: kagura.error_reason(reason),
                  )
                // An expired deadline means the RP was too slow: it must consume
                // an attempt and back off like any other delivery failure.
                Error(kagura.DeadlineExpired) | Ok(Nil) ->
                  case claimed.attempt >= config.max_attempts {
                    True ->
                      kagura.PermanentFailure(reason: kagura.error_reason(
                        reason,
                      ))
                    False -> {
                      let delay_opt =
                        option.map(retry_after, fn(s) {
                          kagura.delay_seconds(int.max(
                            0,
                            int.min(s, kagura.max_delay_seconds),
                          ))
                          |> result.unwrap(kagura.zero_delay())
                        })
                      kagura.RetryableFailure(
                        reason: kagura.error_reason(reason),
                        retry_after: delay_opt,
                      )
                    }
                  }
              }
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

/// Synchronously reaps expired leases, claims up to `config.batch_size` due
/// Back-Channel Logout jobs from `kagura_backend`, runs `handle_bcl_job` outside
/// DB transactions, and resolves each lease via `backend.plan_handler_resolution`.
pub fn run_once(
  deps: Deps,
  kagura_backend: KaguraBackend,
  config: BclWorkerConfig,
  dns: DnsResolverPort,
  transport: BclTransportPort,
) -> Result(BclTickStats, UsecaseError) {
  let topic = bcl_topic.topic()
  let topic_name = kagura.topic_name(topic)
  let now = deps.clock.now()
  let assert Ok(limit) = kagura.new_positive_limit(config.batch_size)
  let backoff = to_backoff_policy(config)
  use requeue_run_at <- result.try(
    mikoshi_kernel.timestamp_add_seconds(
      now,
      backend.backoff_base_seconds(backoff),
    )
    |> result.map_error(types.Kernel),
  )
  use _reaped <- result.try(
    kagura_backend.reap_expired_leases(topic_name, now, requeue_run_at, limit)
    |> result.map_error(map_kagura_error),
  )
  use lease_until <- result.try(
    mikoshi_kernel.timestamp_add_seconds(now, config.lease_seconds)
    |> result.map_error(types.Kernel),
  )
  let query =
    backend.ClaimQuery(
      topic: topic_name,
      now: now,
      lease_until: lease_until,
      limit: limit,
      active_partitions: dict.new(),
      per_node_partition_cap: None,
      max_supported_schema_version: kagura.topic_current_schema_version(topic),
    )
  use claimed <- result.try(
    kagura_backend.claim_due(query) |> result.map_error(map_kagura_error),
  )
  // Jobs run sequentially under leases taken together, so they share the lease.
  let batch_ctx =
    kagura.new_job_context(
      timeout_ms: lease_budget(config).handler_ms,
      is_draining: fn() { False },
    )
  let initial =
    BclTickStats(
      claimed: list.length(claimed),
      delivered: 0,
      retried: 0,
      failed: 0,
      lease_conflicts: 0,
    )
  let #(final_stats, first_err) =
    list.fold(claimed, #(initial, None), fn(acc, env) {
      let #(stats, err_opt) = acc
      case
        process_envelope(
          deps,
          kagura_backend,
          topic,
          config,
          backoff,
          dns,
          transport,
          batch_ctx,
          env,
          stats,
        )
      {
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

fn process_envelope(
  deps: Deps,
  kagura_backend: KaguraBackend,
  topic: kagura.Topic(BackChannelLogoutJob),
  config: BclWorkerConfig,
  backoff: backend.BackoffPolicy,
  dns: DnsResolverPort,
  transport: BclTransportPort,
  batch_ctx: kagura.JobContext,
  env: backend.ClaimedEnvelope,
  stats: BclTickStats,
) -> Result(BclTickStats, UsecaseError) {
  let now = deps.clock.now()
  let lease = env.lease
  let jitter_seed = kagura.job_id_to_int(backend.lease_job_id(lease))
  let #(plan, kind) = case
    kagura.decode_topic_payload(topic, env.schema_version, env.raw_payload_json)
  {
    Error(err) -> #(
      backend.plan_corrupt_payload_failure(
        lease,
        kagura.error_reason(format_kagura_error(err)),
        now,
      ),
      OutcomeFailed,
    )
    Ok(payload) -> {
      let job =
        kagura.ClaimedJob(
          job_id: backend.lease_job_id(lease),
          dedup_key: env.dedup_key,
          partition_key: env.partition_key,
          schema_version: env.schema_version,
          payload: payload,
          created_at: env.created_at,
          attempt: backend.lease_attempt(lease),
          max_attempts: backend.lease_max_attempts(lease),
          releases: backend.lease_releases(lease),
          max_releases: backend.lease_max_releases(lease),
        )
      let ctx =
        kagura.new_job_context(
          timeout_ms: int.min(
            lease_budget(config).job_deadline_ms,
            kagura.remaining_ms(batch_ctx),
          ),
          is_draining: fn() { False },
        )
      let outcome = handle_bcl_job(deps, config, dns, transport, job, ctx)
      let plan =
        backend.plan_handler_resolution(
          lease,
          outcome,
          backoff,
          now,
          jitter_seed,
        )
      let outcome_kind = classify_plan(outcome, lease)
      #(plan, outcome_kind)
    }
  }
  case kagura_backend.resolve(plan) |> result.map_error(map_kagura_error) {
    Error(err) -> Error(err)
    Ok(backend.StaleLeaseIgnored) ->
      Ok(BclTickStats(..stats, lease_conflicts: stats.lease_conflicts + 1))
    Ok(backend.Applied) ->
      Ok(case kind {
        OutcomeDelivered ->
          BclTickStats(..stats, delivered: stats.delivered + 1)
        OutcomeRetried -> BclTickStats(..stats, retried: stats.retried + 1)
        OutcomeFailed -> BclTickStats(..stats, failed: stats.failed + 1)
      })
  }
}

type OutcomeKind {
  OutcomeDelivered
  OutcomeRetried
  OutcomeFailed
}

fn classify_plan(
  outcome: kagura.HandlerOutcome,
  lease: backend.ExecutionLease,
) -> OutcomeKind {
  case outcome {
    kagura.Delivered -> OutcomeDelivered
    kagura.PermanentFailure(_) -> OutcomeFailed
    kagura.Released(..) ->
      case backend.lease_releases(lease) < backend.lease_max_releases(lease) {
        True -> OutcomeRetried
        False ->
          case
            backend.lease_attempt(lease) >= backend.lease_max_attempts(lease)
          {
            True -> OutcomeFailed
            False -> OutcomeRetried
          }
      }
    kagura.RetryableFailure(..) ->
      case backend.lease_attempt(lease) >= backend.lease_max_attempts(lease) {
        True -> OutcomeFailed
        False -> OutcomeRetried
      }
  }
}

fn map_kagura_error(err: kagura.KaguraError) -> UsecaseError {
  case err {
    kagura.BackendRetryable(msg) -> types.Storage(store.Retryable(msg))
    other -> types.Storage(store.StorageFailure(format_kagura_error(other)))
  }
}

fn format_kagura_error(err: kagura.KaguraError) -> String {
  case err {
    kagura.BackendRetryable(msg) -> msg
    kagura.BackendFailure(msg) -> msg
    kagura.CorruptPayload(msg) -> msg
    kagura.InvalidKey(_) -> "invalid_bcl_key"
    kagura.UnsupportedFutureSchemaVersion(found:, max_supported:) ->
      "unsupported_schema_version:"
      <> int.to_string(found)
      <> ">"
      <> int.to_string(max_supported)
  }
}

// ---------------------------------------------------------------------------
// Supervised OTP dispatcher wrapper
// ---------------------------------------------------------------------------

pub opaque type BclWorker {
  BclWorker(dispatcher: Dispatcher)
}

pub fn start(
  deps: Deps,
  kagura_backend: KaguraBackend,
  notifier: NotifierPort,
  config: BclWorkerConfig,
  dns: DnsResolverPort,
  transport: BclTransportPort,
) -> actor.StartResult(BclWorker) {
  start_with_drain_check(
    deps,
    kagura_backend,
    notifier,
    config,
    dns,
    transport,
    fn() { False },
  )
}

pub fn start_with_drain_check(
  deps: Deps,
  kagura_backend: KaguraBackend,
  notifier: NotifierPort,
  config: BclWorkerConfig,
  dns: DnsResolverPort,
  transport: BclTransportPort,
  is_draining: fn() -> Bool,
) -> actor.StartResult(BclWorker) {
  dispatcher.start_with_drain_check(
    topic: bcl_topic.topic(),
    backend: kagura_backend,
    notifier: notifier,
    clock: kagura.Clock(now: deps.clock.now),
    config: to_dispatcher_config(config),
    external_is_draining: is_draining,
    handler: fn(claimed, ctx) {
      handle_bcl_job(deps, config, dns, transport, claimed, ctx)
    },
  )
  |> result.map(fn(started) {
    actor.Started(pid: started.pid, data: BclWorker(dispatcher: started.data))
  })
}

pub fn supervised(
  deps: Deps,
  kagura_backend: KaguraBackend,
  notifier: NotifierPort,
  config: BclWorkerConfig,
  dns: DnsResolverPort,
  transport: BclTransportPort,
) -> supervision.ChildSpecification(BclWorker) {
  supervised_with_drain_check(
    deps,
    kagura_backend,
    notifier,
    config,
    dns,
    transport,
    fn() { False },
  )
}

pub fn supervised_with_drain_check(
  deps: Deps,
  kagura_backend: KaguraBackend,
  notifier: NotifierPort,
  config: BclWorkerConfig,
  dns: DnsResolverPort,
  transport: BclTransportPort,
  is_draining: fn() -> Bool,
) -> supervision.ChildSpecification(BclWorker) {
  let disp_cfg = to_dispatcher_config(config)
  supervision.worker(fn() {
    start_with_drain_check(
      deps,
      kagura_backend,
      notifier,
      config,
      dns,
      transport,
      is_draining,
    )
  })
  |> supervision.restart(supervision.Transient)
  |> supervision.timeout(
    ms: dispatcher.config_drain_timeout_ms(disp_cfg) + 2000,
  )
}

pub fn trigger_sync(worker: BclWorker, timeout_ms: Int) -> Nil {
  dispatcher.trigger_sync(worker.dispatcher, timeout_ms)
}

pub fn stop(worker: BclWorker, timeout_ms: Int) -> Nil {
  dispatcher.stop_gracefully(worker.dispatcher, timeout_ms)
}
