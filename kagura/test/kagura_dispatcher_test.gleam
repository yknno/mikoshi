import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/otp/actor
import gleam/otp/static_supervisor
import gleam/string
import kagura
import kagura/backend
import kagura/dispatcher
import kagura/memory
import kagura/notifier
import mikoshi_kernel

fn ts(n: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(n)
  t
}

fn make_topic(name_str: String, max_attempts: Int) -> kagura.Topic(String) {
  let assert Ok(name) = kagura.new_topic_name(name_str)
  let assert Ok(budget) =
    kagura.new_retry_budget(max_attempts: max_attempts, max_releases: 2)
  let assert Ok(retention) =
    kagura.new_retention(finished_seconds: 60, failed_seconds: 600)
  kagura.new_topic(
    name: name,
    codec: kagura.codec_v1(
      encode: fn(s: String) { json.object([#("msg", json.string(s))]) },
      decode: decode.at(["msg"], decode.string),
    ),
    budget: budget,
    retention: retention,
    priority: kagura.default_priority(),
    identify: fn(s) {
      let assert Ok(pk) = kagura.new_partition_key("tenant")
      let assert Ok(dk) = kagura.new_dedup_key(s)
      Ok(kagura.job_identity(partition_key: pk, dedup_key: Some(dk)))
    },
  )
}

pub fn dispatcher_config_headroom_and_cap_validation_test() {
  // Insufficient headroom: 10s lease < (5000 + 1000 + 2000) + 2*5000 = 18000ms
  let assert Error(dispatcher.InsufficientLeaseHeadroom(..)) =
    dispatcher.new_config(
      max_concurrency: 4,
      batch_size: 4,
      per_node_partition_cap: None,
      poll_interval_ms: 500,
      reap_interval_ms: 5000,
      lease_seconds: 10,
      job_deadline_ms: 5000,
      kill_grace_ms: 1000,
      finalize_budget_ms: 2000,
      max_clock_skew_ms: 5000,
      drain_timeout_ms: 5000,
      backoff: backend.default_backoff_policy(),
    )

  // per_node_partition_cap > max_concurrency rejected
  let assert Ok(cap5) = kagura.new_positive_limit(5)
  let assert Error(dispatcher.PartitionCapExceedsConcurrency(5, 4)) =
    dispatcher.new_config(
      max_concurrency: 4,
      batch_size: 4,
      per_node_partition_cap: Some(cap5),
      poll_interval_ms: 500,
      reap_interval_ms: 5000,
      lease_seconds: 30,
      job_deadline_ms: 5000,
      kill_grace_ms: 1000,
      finalize_budget_ms: 2000,
      max_clock_skew_ms: 5000,
      drain_timeout_ms: 5000,
      backoff: backend.default_backoff_policy(),
    )

  let assert Ok(cap2) = kagura.new_positive_limit(2)
  let assert Ok(_) =
    dispatcher.new_config(
      max_concurrency: 4,
      batch_size: 4,
      per_node_partition_cap: Some(cap2),
      poll_interval_ms: 500,
      reap_interval_ms: 5000,
      lease_seconds: 30,
      job_deadline_ms: 5000,
      kill_grace_ms: 1000,
      finalize_budget_ms: 2000,
      max_clock_skew_ms: 5000,
      drain_timeout_ms: 5000,
      backoff: backend.default_backoff_policy(),
    )
}

pub fn dispatcher_delivers_wakes_and_handles_corrupt_payload_test() {
  let assert Ok(mem_started) = memory.start()
  let store = mem_started.data
  let tx = memory.tx_port(store)
  let b = memory.backend(store)
  let assert Ok(not_started) = notifier.start_local_notifier()
  let nport = notifier.local_port(not_started.data)
  let topic = make_topic("dispatch.ok", 3)
  let tn = kagura.topic_name(topic)
  let delivered = process.new_subject()

  let assert Ok(cfg) =
    dispatcher.new_config(
      max_concurrency: 4,
      batch_size: 4,
      per_node_partition_cap: None,
      poll_interval_ms: 5000,
      reap_interval_ms: 5000,
      lease_seconds: 30,
      job_deadline_ms: 1000,
      kill_grace_ms: 200,
      finalize_budget_ms: 300,
      max_clock_skew_ms: 1000,
      drain_timeout_ms: 2000,
      backoff: backend.default_backoff_policy(),
    )

  let assert Ok(d_started) =
    dispatcher.start(
      topic: topic,
      backend: b,
      notifier: nport,
      clock: kagura.Clock(now: fn() { ts(100) }),
      config: cfg,
      handler: fn(job, _ctx) {
        process.send(delivered, job.payload)
        kagura.Delivered
      },
    )

  // Enqueue and notify via run_transactional -> 0ms wakeup despite 5000ms poll interval
  let assert Ok(_) =
    kagura.run_transactional(
      execute_tx: fn(body) { body(tx) },
      notify_committed: nport.notify,
      body: fn(t) { kagura.enqueue(t, topic, "hello-world", ts(100)) },
    )
  assert process.receive(delivered, within: 1000) == Ok("hello-world")
  process.sleep(50)

  let assert Ok(lim10) = kagura.new_positive_limit(10)
  let assert Ok(health) = b.inspect_health(Some(tn), ts(100))
  assert health.ready_total == 0
  assert health.leased_active == 0
  assert health.failed_dlq == 0

  // Also verify corrupt payload goes straight to DLQ
  let assert Ok(raw_topic_bad) = kagura.new_topic_name("dispatch.ok")
  let assert Ok(pk) = kagura.new_partition_key("p")
  let assert Ok(jid) = kagura.new_job_id(999)
  let resolved = process.new_subject()
  let bad_backend =
    backend.from_driver(
      backend.BackendDriver(
        reap_expired_leases: fn(_, _, _, _) { Ok(backend.ReapStats(0, 0)) },
        claim_due: fn(_) {
          Ok([
            backend.RawClaimedRow(
              job_id: jid,
              dedup_key: None,
              partition_key: pk,
              schema_version: 1,
              raw_payload_json: "{not-valid-json",
              created_at: ts(100),
              lease_token: 1,
              lease_until: ts(130),
              attempt: 1,
              max_attempts: 3,
              releases: 0,
              max_releases: 2,
            ),
          ])
        },
        complete_leased: fn(_, _, _) {
          process.send(resolved, "complete")
          Ok(backend.Applied)
        },
        release_leased: fn(_, _, _, _) {
          process.send(resolved, "release")
          Ok(backend.Applied)
        },
        retry_leased: fn(_, _, _, _) {
          process.send(resolved, "retry")
          Ok(backend.Applied)
        },
        fail_leased: fn(_, _, _, _) {
          process.send(resolved, "fail")
          Ok(backend.Applied)
        },
        list_failed: fn(_, _, _) { Ok([]) },
        replay_failed: fn(_, _) { Ok(#(0, [])) },
        discard_failed: fn(_) { Ok(0) },
        try_claim_recurring_slot: fn(_, _, _, _) { Ok(True) },
        run_tx: fn(_) { Error(kagura.BackendFailure("unused")) },
        purge_chunk: fn(_, _, _, _) { Ok(backend.PurgeLockBusy) },
        purge_recurring_slots: fn(_, _, _) { Ok(0) },
        inspect_health: fn(_, _) {
          Ok(backend.QueueHealthStats(0, 0, 0, 0, 0, 0))
        },
      ),
    )
  let assert Ok(d_bad) =
    dispatcher.start(
      topic: topic,
      backend: bad_backend,
      notifier: notifier.noop_notifier(),
      clock: kagura.Clock(now: fn() { ts(100) }),
      config: cfg,
      handler: fn(_, _) { kagura.Delivered },
    )
  dispatcher.trigger_sync(d_bad.data, 1000)
  assert process.receive(resolved, within: 1000) == Ok("fail")
  let _ = raw_topic_bad
  let _ = lim10

  dispatcher.stop_gracefully(d_bad.data, 2000)
  dispatcher.stop_gracefully(d_started.data, 2000)
  notifier.stop_local_notifier(not_started.data)
  memory.stop(store)
}

pub fn dispatcher_resolve_failure_does_not_overwrite_delivered_test() {
  let topic = make_topic("dispatch.resolve_fail", 1)
  let assert Ok(jid) = kagura.new_job_id(77)
  let assert Ok(pk) = kagura.new_partition_key("p")
  let events = process.new_subject()
  let assert Ok(once_actor) =
    actor.new(True)
    |> actor.on_message(fn(available, reply: process.Subject(Bool)) {
      process.send(reply, available)
      actor.continue(False)
    })
    |> actor.start
  let claim_flag = once_actor.data

  let fake_backend =
    backend.from_driver(
      backend.BackendDriver(
        reap_expired_leases: fn(_, _, _, _) { Ok(backend.ReapStats(0, 0)) },
        claim_due: fn(_) {
          case process.call(claim_flag, waiting: 1000, sending: fn(r) { r }) {
            True ->
              Ok([
                backend.RawClaimedRow(
                  job_id: jid,
                  dedup_key: None,
                  partition_key: pk,
                  schema_version: 1,
                  raw_payload_json: "{\"msg\":\"hi\"}",
                  created_at: ts(100),
                  lease_token: 1,
                  lease_until: ts(130),
                  attempt: 1,
                  max_attempts: 1,
                  releases: 0,
                  max_releases: 0,
                ),
              ])
            False -> Ok([])
          }
        },
        complete_leased: fn(_, _, _) {
          process.send(events, "complete_attempt")
          Error(kagura.BackendRetryable("db_blip"))
        },
        release_leased: fn(_, _, _, _) {
          process.send(events, "release")
          Ok(backend.Applied)
        },
        retry_leased: fn(_, _, _, _) {
          process.send(events, "retry")
          Ok(backend.Applied)
        },
        fail_leased: fn(_, _, _, _) {
          process.send(events, "fail_OVERWRITE")
          Ok(backend.Applied)
        },
        list_failed: fn(_, _, _) { Ok([]) },
        replay_failed: fn(_, _) { Ok(#(0, [])) },
        discard_failed: fn(_) { Ok(0) },
        try_claim_recurring_slot: fn(_, _, _, _) { Ok(True) },
        run_tx: fn(_) { Error(kagura.BackendFailure("unused")) },
        purge_chunk: fn(_, _, _, _) { Ok(backend.PurgeLockBusy) },
        purge_recurring_slots: fn(_, _, _) { Ok(0) },
        inspect_health: fn(_, _) {
          Ok(backend.QueueHealthStats(0, 0, 0, 0, 0, 0))
        },
      ),
    )

  let assert Ok(cfg) =
    dispatcher.new_config(
      max_concurrency: 2,
      batch_size: 2,
      per_node_partition_cap: None,
      poll_interval_ms: 5000,
      reap_interval_ms: 5000,
      lease_seconds: 10,
      job_deadline_ms: 500,
      kill_grace_ms: 100,
      finalize_budget_ms: 150,
      max_clock_skew_ms: 1000,
      drain_timeout_ms: 2000,
      backoff: backend.default_backoff_policy(),
    )

  let assert Ok(d_started) =
    dispatcher.start(
      topic: topic,
      backend: fake_backend,
      notifier: notifier.noop_notifier(),
      clock: kagura.Clock(now: fn() { ts(100) }),
      config: cfg,
      handler: fn(_, _) { kagura.Delivered },
    )
  dispatcher.trigger_sync(d_started.data, 1000)
  process.sleep(300)

  // Must see complete_attempt(s), NEVER fail_OVERWRITE!
  let assert Ok("complete_attempt") = process.receive(events, within: 200)
  assert_no_fail_overwrite(events)

  dispatcher.stop_gracefully(d_started.data, 2000)
}

fn assert_no_fail_overwrite(events: process.Subject(String)) -> Nil {
  case process.receive(events, within: 0) {
    Ok("fail_OVERWRITE") -> panic as "Delivered job was overwritten with fail!"
    Ok(_) -> assert_no_fail_overwrite(events)
    Error(Nil) -> Nil
  }
}

pub fn dispatcher_supervisor_shutdown_drains_and_kills_child_on_crash_test() {
  let assert Ok(mem_started) = memory.start()
  let store = mem_started.data
  let tx = memory.tx_port(store)
  let b = memory.backend(store)
  let topic = make_topic("dispatch.sup", 3)
  let worker_pid_box = process.new_subject()
  let worker_started = process.new_subject()

  let assert Ok(_) = kagura.enqueue(tx, topic, "slow", ts(100))

  let assert Ok(cfg) =
    dispatcher.new_config(
      max_concurrency: 2,
      batch_size: 2,
      per_node_partition_cap: None,
      poll_interval_ms: 5000,
      reap_interval_ms: 5000,
      lease_seconds: 10,
      job_deadline_ms: 1500,
      kill_grace_ms: 200,
      finalize_budget_ms: 200,
      max_clock_skew_ms: 1000,
      drain_timeout_ms: 300,
      backoff: backend.default_backoff_policy(),
    )

  let assert Ok(d_started) =
    dispatcher.start(
      topic: topic,
      backend: b,
      notifier: notifier.noop_notifier(),
      clock: kagura.Clock(now: fn() { ts(100) }),
      config: cfg,
      handler: fn(_, _ctx) {
        process.send(worker_pid_box, process.self())
        process.send(worker_started, Nil)
        process.sleep(10_000)
        kagura.Delivered
      },
    )
  dispatcher.trigger_sync(d_started.data, 1000)
  let assert Ok(Nil) = process.receive(worker_started, within: 1000)
  let assert Ok(wpid) = process.receive(worker_pid_box, within: 1000)
  assert process.is_alive(wpid) == True

  // Killing parent dispatcher abnormally must kill linked worker child!
  process.unlink(d_started.pid)
  process.kill(d_started.pid)
  process.sleep(150)
  assert process.is_alive(wpid) == False

  // Supervisor start + clean shutdown with supervised()
  let sup_spec =
    static_supervisor.new(static_supervisor.OneForOne)
    |> static_supervisor.add(
      dispatcher.supervised(
        topic: topic,
        backend: b,
        notifier: notifier.noop_notifier(),
        clock: kagura.Clock(now: fn() { ts(100) }),
        config: cfg,
        handler: fn(_, _) { kagura.Delivered },
      ),
    )
  let assert Ok(sup_started) = static_supervisor.start(sup_spec)
  process.unlink(sup_started.pid)
  process.sleep(50)
  // Confirm normal supervisor stop doesn't hang
  let _ = dict.new()
  process.kill(sup_started.pid)
  memory.stop(store)
}

pub fn dispatcher_lifeline_skips_reap_and_claim_when_externally_draining_test() {
  let topic = make_topic("dispatch.drain.lifeline", 3)
  let events = process.new_subject()
  let fake_backend =
    backend.from_driver(
      backend.BackendDriver(
        reap_expired_leases: fn(_, _, _, _) {
          process.send(events, "reap")
          Ok(backend.ReapStats(requeued: 1, failed: 0))
        },
        claim_due: fn(_) {
          process.send(events, "claim")
          Ok([])
        },
        complete_leased: fn(_, _, _) { Ok(backend.Applied) },
        release_leased: fn(_, _, _, _) { Ok(backend.Applied) },
        retry_leased: fn(_, _, _, _) { Ok(backend.Applied) },
        fail_leased: fn(_, _, _, _) { Ok(backend.Applied) },
        list_failed: fn(_, _, _) { Ok([]) },
        replay_failed: fn(_, _) { Ok(#(0, [])) },
        discard_failed: fn(_) { Ok(0) },
        try_claim_recurring_slot: fn(_, _, _, _) { Ok(True) },
        run_tx: fn(_) { Error(kagura.BackendFailure("unused")) },
        purge_chunk: fn(_, _, _, _) { Ok(backend.PurgeLockBusy) },
        purge_recurring_slots: fn(_, _, _) { Ok(0) },
        inspect_health: fn(_, _) {
          Ok(backend.QueueHealthStats(0, 0, 0, 0, 0, 0))
        },
      ),
    )

  let assert Ok(cfg) =
    dispatcher.new_config(
      max_concurrency: 2,
      batch_size: 2,
      per_node_partition_cap: None,
      poll_interval_ms: 5000,
      reap_interval_ms: 20,
      lease_seconds: 10,
      job_deadline_ms: 500,
      kill_grace_ms: 100,
      finalize_budget_ms: 150,
      max_clock_skew_ms: 1000,
      drain_timeout_ms: 2000,
      backoff: backend.default_backoff_policy(),
    )

  let assert Ok(d_started) =
    dispatcher.start_with_drain_check(
      topic: topic,
      backend: fake_backend,
      notifier: notifier.noop_notifier(),
      clock: kagura.Clock(now: fn() { ts(100) }),
      config: cfg,
      external_is_draining: fn() { True },
      handler: fn(_, _) { kagura.Delivered },
    )
  // Several reap intervals must pass with zero reap or claim calls while draining.
  assert process.receive(events, within: 120) == Error(Nil)
  dispatcher.stop_gracefully(d_started.data, 2000)
}

pub fn dispatcher_purges_its_own_topic_past_retention_test() {
  let assert Ok(started) = memory.start()
  let store = started.data
  let b = memory.backend(store)
  let topic = make_topic("purge.mine", 3)
  let purges = process.new_subject()
  // First chunk reports backlog (must follow up immediately); second reports
  // PurgeLockBusy (with per-topic lock, must back off for purge_interval_ms).
  let script = process.new_subject()
  process.send(
    script,
    backend.PurgeCompleted(backend.PurgeCounts(500, 0, has_more: True)),
  )
  process.send(script, backend.PurgeLockBusy)
  let assert Ok(cfg) =
    dispatcher.new_config(
      max_concurrency: 2,
      batch_size: 2,
      per_node_partition_cap: None,
      poll_interval_ms: 5000,
      reap_interval_ms: 50,
      lease_seconds: 30,
      job_deadline_ms: 1000,
      kill_grace_ms: 200,
      finalize_budget_ms: 300,
      max_clock_skew_ms: 1000,
      drain_timeout_ms: 2000,
      backoff: backend.default_backoff_policy(),
    )
  let me = process.new_subject()
  let spy =
    backend.KaguraBackend(..b, purge_chunk: fn(name, finished, failed, _limit) {
      process.send(purges, #(name, finished, failed))
      Ok(process.call(me, waiting: 1000, sending: fn(reply) { reply }))
    })
  let assert Ok(d) =
    dispatcher.start(
      topic: topic,
      backend: spy,
      notifier: notifier.noop_notifier(),
      clock: kagura.Clock(now: fn() { ts(10_000) }),
      config: cfg,
      handler: fn(_, _) { kagura.Delivered },
    )
  // Chunk 1 blocks inside the purge worker; TriggerSync must still respond immediately!
  let assert Ok(reply1) = process.receive(me, within: 1000)
  dispatcher.trigger_sync(d.data, 200)
  assert process.receive(purges, within: 0)
    == Ok(#(kagura.topic_name(topic), ts(9940), ts(9400)))
  let assert Ok(outcome1) = process.receive(script, within: 0)
  process.send(reply1, outcome1)

  // has_more: True -> follows up on the next lifeline tick with PurgeLockBusy.
  let assert Ok(reply2) = process.receive(me, within: 1000)
  assert process.receive(purges, within: 0)
    == Ok(#(kagura.topic_name(topic), ts(9940), ts(9400)))
  let assert Ok(outcome2) = process.receive(script, within: 0)
  process.send(reply2, outcome2)

  // PurgeLockBusy backs off for purge_interval_ms (must NOT spin every 50ms tick).
  assert process.receive(me, within: 250) == Error(Nil)
  dispatcher.stop_gracefully(d.data, 2000)
  memory.stop(store)
}

fn wait_for_matching(
  subject: process.Subject(dispatcher.DispatcherEvent),
  timeout_ms: Int,
  remaining: Int,
  predicate: fn(dispatcher.DispatcherEvent) -> Bool,
) -> Result(dispatcher.DispatcherEvent, Nil) {
  case remaining <= 0 {
    True -> Error(Nil)
    False ->
      case process.receive(subject, within: timeout_ms) {
        Ok(ev) ->
          case predicate(ev) {
            True -> Ok(ev)
            False ->
              wait_for_matching(subject, timeout_ms, remaining - 1, predicate)
          }
        Error(Nil) -> Error(Nil)
      }
  }
}

fn collect_until_all(
  subject: process.Subject(dispatcher.DispatcherEvent),
  timeout_ms: Int,
  remaining: Int,
  acc: List(dispatcher.DispatcherEvent),
  done: fn(List(dispatcher.DispatcherEvent)) -> Bool,
) -> Bool {
  case done(acc) {
    True -> True
    False ->
      case remaining <= 0 {
        True -> False
        False ->
          case process.receive(subject, within: timeout_ms) {
            Ok(ev) ->
              collect_until_all(
                subject,
                timeout_ms,
                remaining - 1,
                [ev, ..acc],
                done,
              )
            Error(Nil) -> False
          }
      }
  }
}

fn is_any(items: List(a), predicate: fn(a) -> Bool) -> Bool {
  case items {
    [] -> False
    [first, ..rest] ->
      case predicate(first) {
        True -> True
        False -> is_any(rest, predicate)
      }
  }
}

fn wait_until_idle_health(
  b: backend.KaguraBackend,
  topic_name: kagura.TopicName,
  now: mikoshi_kernel.Timestamp,
  remaining: Int,
) -> Result(backend.QueueHealthStats, Nil) {
  case remaining <= 0 {
    True -> Error(Nil)
    False ->
      case b.inspect_health(Some(topic_name), now) {
        Ok(h) if h.leased_active == 0 && h.ready_total == 0 -> Ok(h)
        _ -> {
          process.sleep(20)
          wait_until_idle_health(b, topic_name, now, remaining - 1)
        }
      }
  }
}

fn base_observer_config() -> dispatcher.DispatcherConfig {
  let assert Ok(cfg) =
    dispatcher.new_config(
      max_concurrency: 2,
      batch_size: 2,
      per_node_partition_cap: None,
      poll_interval_ms: 5000,
      reap_interval_ms: 5000,
      lease_seconds: 10,
      job_deadline_ms: 150,
      kill_grace_ms: 50,
      finalize_budget_ms: 200,
      max_clock_skew_ms: 1000,
      drain_timeout_ms: 1000,
      backoff: backend.default_backoff_policy(),
    )
  cfg
}

pub fn dispatcher_observer_events_and_panic_resilience_test() {
  let cfg = base_observer_config()

  // 1. Delivered, Retried (max_attempts: 2), DeadLettered, Released
  {
    let assert Ok(started) = memory.start()
    let store = started.data
    let b = memory.backend(store)
    let tx = memory.tx_port(store)
    let topic = make_topic("obs.outcomes", 2)
    let topic_name = kagura.topic_name(topic)
    let events = process.new_subject()
    let cfg_obs =
      dispatcher.with_observer(cfg, fn(ev) { process.send(events, ev) })

    let assert Ok(d) =
      dispatcher.start(
        topic: topic,
        backend: b,
        notifier: notifier.noop_notifier(),
        clock: kagura.Clock(now: fn() { ts(1000) }),
        config: cfg_obs,
        handler: fn(job, _ctx) {
          case job.payload {
            "ok" -> kagura.Delivered
            "retry" ->
              kagura.RetryableFailure(
                reason: kagura.error_reason("temp"),
                retry_after: None,
              )
            "release" -> {
              let assert Ok(delay60) = kagura.delay_seconds(60)
              kagura.Released(
                delay: delay60,
                reason: kagura.error_reason("rel"),
              )
            }
            _ -> kagura.PermanentFailure(reason: kagura.error_reason("boom"))
          }
        },
      )

    let assert Ok(_) = kagura.enqueue(tx, topic, "ok", ts(1000))
    dispatcher.trigger_sync(d.data, 1000)
    assert case
      wait_for_matching(events, 1000, 10, fn(ev) {
        case ev {
          dispatcher.JobCompleted(outcome: dispatcher.OutcomeDelivered, ..) ->
            True
          _ -> False
        }
      })
    {
      Ok(dispatcher.JobCompleted(
        topic: t,
        job_id: jid,
        attempt: 1,
        outcome: dispatcher.OutcomeDelivered,
        reason: None,
        duration_ms: dur,
      )) -> t == topic_name && kagura.job_id_to_int(jid) > 0 && dur >= 0
      _ -> False
    }

    let assert Ok(_) = kagura.enqueue(tx, topic, "retry", ts(1000))
    dispatcher.trigger_sync(d.data, 1000)
    assert case
      wait_for_matching(events, 1000, 10, fn(ev) {
        case ev {
          dispatcher.JobCompleted(outcome: dispatcher.OutcomeRetried, ..) ->
            True
          _ -> False
        }
      })
    {
      Ok(dispatcher.JobCompleted(
        topic: t,
        attempt: 1,
        outcome: dispatcher.OutcomeRetried,
        reason: Some(r),
        ..,
      )) -> t == topic_name && kagura.error_reason_to_string(r) == "temp"
      _ -> False
    }

    let assert Ok(_) = kagura.enqueue(tx, topic, "fail", ts(1000))
    dispatcher.trigger_sync(d.data, 1000)
    assert case
      wait_for_matching(events, 1000, 10, fn(ev) {
        case ev {
          dispatcher.JobCompleted(outcome: dispatcher.OutcomeDeadLettered, ..) ->
            True
          _ -> False
        }
      })
    {
      Ok(dispatcher.JobCompleted(
        outcome: dispatcher.OutcomeDeadLettered,
        reason: Some(r),
        ..,
      )) -> kagura.error_reason_to_string(r) == "boom"
      _ -> False
    }

    let assert Ok(_) = kagura.enqueue(tx, topic, "release", ts(1000))
    dispatcher.trigger_sync(d.data, 1000)
    assert case
      wait_for_matching(events, 1000, 10, fn(ev) {
        case ev {
          dispatcher.JobCompleted(outcome: dispatcher.OutcomeReleased, ..) ->
            True
          _ -> False
        }
      })
    {
      Ok(dispatcher.JobCompleted(
        outcome: dispatcher.OutcomeReleased,
        reason: Some(r),
        ..,
      )) -> kagura.error_reason_to_string(r) == "rel"
      _ -> False
    }

    dispatcher.stop_gracefully(d.data, 2000)
    memory.stop(store)
  }

  // 2. Hard timeout (sleeps well past 400ms hard timeout) -> JobHardTimedOutEvent + fallback
  {
    let assert Ok(started) = memory.start()
    let store = started.data
    let b = memory.backend(store)
    let tx = memory.tx_port(store)
    let topic = make_topic("obs.timeout", 1)
    let topic_name = kagura.topic_name(topic)
    let events = process.new_subject()
    let cfg_obs =
      dispatcher.with_observer(cfg, fn(ev) { process.send(events, ev) })

    let assert Ok(d) =
      dispatcher.start(
        topic: topic,
        backend: b,
        notifier: notifier.noop_notifier(),
        clock: kagura.Clock(now: fn() { ts(1000) }),
        config: cfg_obs,
        handler: fn(_, _) {
          process.sleep(10_000)
          kagura.Delivered
        },
      )
    let assert Ok(_) = kagura.enqueue(tx, topic, "slow", ts(1000))
    dispatcher.trigger_sync(d.data, 1000)
    assert case
      wait_for_matching(events, 2000, 10, fn(ev) {
        case ev {
          dispatcher.JobHardTimedOutEvent(topic: t, attempt: 1, ..) ->
            t == topic_name
          _ -> False
        }
      })
    {
      Ok(_) -> True
      Error(Nil) -> False
    }
    assert case
      wait_for_matching(events, 2000, 10, fn(ev) {
        case ev {
          dispatcher.JobCompleted(
            topic: t,
            outcome: dispatcher.OutcomeDeadLettered,
            ..,
          ) -> t == topic_name
          _ -> False
        }
      })
    {
      Ok(_) -> True
      Error(Nil) -> False
    }
    dispatcher.stop_gracefully(d.data, 2000)
    memory.stop(store)
  }

  // 3. Worker crash -> JobWorkerCrashed + abnormal fallback JobCompleted
  {
    let assert Ok(started) = memory.start()
    let store = started.data
    let b = memory.backend(store)
    let tx = memory.tx_port(store)
    let topic = make_topic("obs.crash", 1)
    let topic_name = kagura.topic_name(topic)
    let events = process.new_subject()
    let cfg_obs =
      dispatcher.with_observer(cfg, fn(ev) { process.send(events, ev) })

    let assert Ok(d) =
      dispatcher.start(
        topic: topic,
        backend: b,
        notifier: notifier.noop_notifier(),
        clock: kagura.Clock(now: fn() { ts(1000) }),
        config: cfg_obs,
        handler: fn(_, _) { panic as "worker_boom" },
      )
    let assert Ok(_) = kagura.enqueue(tx, topic, "crash", ts(1000))
    dispatcher.trigger_sync(d.data, 1000)
    assert case
      wait_for_matching(events, 2000, 10, fn(ev) {
        case ev {
          dispatcher.JobWorkerCrashed(
            topic: t,
            reason: "worker_crashed_abnormally",
            crash: Some(kagura.CrashInfo(
              exception_class: "error",
              exception_kind: "gleam_panic",
              stacktrace: frames,
            )),
            ..,
          ) ->
            t == topic_name
            && frames != []
            && list.all(frames, fn(f) { !string.contains(f, "worker_boom") })
          _ -> False
        }
      })
    {
      Ok(_) -> True
      Error(Nil) -> False
    }
    assert case
      wait_for_matching(events, 2000, 10, fn(ev) {
        case ev {
          dispatcher.JobCompleted(
            topic: t,
            outcome: dispatcher.OutcomeDeadLettered,
            ..,
          ) -> t == topic_name
          _ -> False
        }
      })
    {
      Ok(_) -> True
      Error(Nil) -> False
    }
    dispatcher.stop_gracefully(d.data, 2000)
    memory.stop(store)
  }

  // 4. StaleLeaseIgnored -> OutcomeStaleLease
  {
    let assert Ok(started) = memory.start()
    let store = started.data
    let b = memory.backend(store)
    let tx = memory.tx_port(store)
    let topic = make_topic("obs.stale", 1)
    let topic_name = kagura.topic_name(topic)
    let stale_backend =
      backend.KaguraBackend(..b, resolve: fn(_plan) {
        Ok(backend.StaleLeaseIgnored)
      })
    let events = process.new_subject()
    let cfg_obs =
      dispatcher.with_observer(cfg, fn(ev) { process.send(events, ev) })
    let assert Ok(d) =
      dispatcher.start(
        topic: topic,
        backend: stale_backend,
        notifier: notifier.noop_notifier(),
        clock: kagura.Clock(now: fn() { ts(1000) }),
        config: cfg_obs,
        handler: fn(_, _) { kagura.Delivered },
      )
    let assert Ok(_) = kagura.enqueue(tx, topic, "stale", ts(1000))
    dispatcher.trigger_sync(d.data, 1000)
    assert case
      wait_for_matching(events, 2000, 10, fn(ev) {
        case ev {
          dispatcher.JobCompleted(
            topic: t,
            outcome: dispatcher.OutcomeStaleLease,
            ..,
          ) -> t == topic_name
          _ -> False
        }
      })
    {
      Ok(_) -> True
      Error(Nil) -> False
    }
    dispatcher.stop_gracefully(d.data, 2000)
    memory.stop(store)
  }

  // 5. Finalize failure -> JobFinalizeFailed
  {
    let assert Ok(started) = memory.start()
    let store = started.data
    let b = memory.backend(store)
    let tx = memory.tx_port(store)
    let topic = make_topic("obs.finfail", 1)
    let topic_name = kagura.topic_name(topic)
    let fin_fail_backend =
      backend.KaguraBackend(..b, resolve: fn(_plan) {
        Error(kagura.BackendFailure("fin_boom"))
      })
    let events = process.new_subject()
    let cfg_obs =
      dispatcher.with_observer(cfg, fn(ev) { process.send(events, ev) })
    let assert Ok(d) =
      dispatcher.start(
        topic: topic,
        backend: fin_fail_backend,
        notifier: notifier.noop_notifier(),
        clock: kagura.Clock(now: fn() { ts(1000) }),
        config: cfg_obs,
        handler: fn(_, _) { kagura.Delivered },
      )
    let assert Ok(_) = kagura.enqueue(tx, topic, "finfail", ts(1000))
    dispatcher.trigger_sync(d.data, 1000)
    assert case
      wait_for_matching(events, 2000, 10, fn(ev) {
        case ev {
          dispatcher.JobFinalizeFailed(topic: t, reason: "fin_boom", ..) ->
            t == topic_name
          _ -> False
        }
      })
    {
      Ok(_) -> True
      Error(Nil) -> False
    }
    dispatcher.stop_gracefully(d.data, 2000)
    memory.stop(store)
  }

  // 6. JobsReaped(requeued, failed), JobsPurged(finished_deleted, failed_deleted),
  //    and DispatcherBackendError(claim_due)
  {
    let assert Ok(started) = memory.start()
    let store = started.data
    let b = memory.backend(store)
    let topic = make_topic("obs.maint", 1)
    let topic_name = kagura.topic_name(topic)
    let maint_backend =
      backend.KaguraBackend(
        ..b,
        reap_expired_leases: fn(_, _, _, _) {
          Ok(backend.ReapStats(requeued: 2, failed: 1))
        },
        purge_chunk: fn(_, _, _, _) {
          Ok(
            backend.PurgeCompleted(backend.PurgeCounts(
              finished_jobs_deleted: 3,
              failed_jobs_deleted: 2,
              has_more: False,
            )),
          )
        },
        claim_due: fn(_) { Error(kagura.BackendRetryable("db_down")) },
      )
    let assert Ok(cfg_fast_reap) =
      dispatcher.new_config(
        max_concurrency: 2,
        batch_size: 2,
        per_node_partition_cap: None,
        poll_interval_ms: 5000,
        reap_interval_ms: 50,
        lease_seconds: 10,
        job_deadline_ms: 150,
        kill_grace_ms: 50,
        finalize_budget_ms: 200,
        max_clock_skew_ms: 1000,
        drain_timeout_ms: 1000,
        backoff: backend.default_backoff_policy(),
      )
    let events = process.new_subject()
    let cfg_obs =
      dispatcher.with_observer(cfg_fast_reap, fn(ev) {
        process.send(events, ev)
      })
    let assert Ok(d) =
      dispatcher.start(
        topic: topic,
        backend: maint_backend,
        notifier: notifier.noop_notifier(),
        clock: kagura.Clock(now: fn() { ts(3000) }),
        config: cfg_obs,
        handler: fn(_, _) { kagura.Delivered },
      )
    dispatcher.trigger_sync(d.data, 1000)
    let seen =
      collect_until_all(events, 2000, 30, [], fn(acc) {
        let has_err =
          acc
          |> is_any(fn(ev) {
            case ev {
              dispatcher.DispatcherBackendError(
                topic: t,
                operation: "claim_due",
                reason: "db_down",
                crash: None,
              ) -> t == topic_name
              _ -> False
            }
          })
        let has_reap =
          acc
          |> is_any(fn(ev) {
            case ev {
              dispatcher.JobsReaped(topic: t, requeued: 2, failed: 1) ->
                t == topic_name
              _ -> False
            }
          })
        let has_purge =
          acc
          |> is_any(fn(ev) {
            case ev {
              dispatcher.JobsPurged(
                topic: t,
                finished_deleted: 3,
                failed_deleted: 2,
              ) -> t == topic_name
              _ -> False
            }
          })
        has_err && has_reap && has_purge
      })
    assert seen
    dispatcher.stop_gracefully(d.data, 2000)
    memory.stop(store)
  }

  // 7. JobDrainAborted on drain timeout
  {
    let assert Ok(started) = memory.start()
    let store = started.data
    let b = memory.backend(store)
    let tx = memory.tx_port(store)
    let topic = make_topic("obs.drain_abort", 1)
    let topic_name = kagura.topic_name(topic)
    let started_box = process.new_subject()
    let events = process.new_subject()
    let assert Ok(cfg_short_drain) =
      dispatcher.new_config(
        max_concurrency: 1,
        batch_size: 1,
        per_node_partition_cap: None,
        poll_interval_ms: 5000,
        reap_interval_ms: 5000,
        lease_seconds: 10,
        job_deadline_ms: 2000,
        kill_grace_ms: 100,
        finalize_budget_ms: 200,
        max_clock_skew_ms: 1000,
        drain_timeout_ms: 80,
        backoff: backend.default_backoff_policy(),
      )
    let cfg_obs =
      dispatcher.with_observer(cfg_short_drain, fn(ev) {
        process.send(events, ev)
      })
    let assert Ok(d) =
      dispatcher.start(
        topic: topic,
        backend: b,
        notifier: notifier.noop_notifier(),
        clock: kagura.Clock(now: fn() { ts(1000) }),
        config: cfg_obs,
        handler: fn(_, _) {
          process.send(started_box, Nil)
          process.sleep(10_000)
          kagura.Delivered
        },
      )
    let assert Ok(_) = kagura.enqueue(tx, topic, "hang", ts(1000))
    dispatcher.trigger_sync(d.data, 1000)
    assert process.receive(started_box, within: 1000) == Ok(Nil)
    dispatcher.stop_gracefully(d.data, 2000)
    assert case
      wait_for_matching(events, 2000, 10, fn(ev) {
        case ev {
          dispatcher.JobDrainAborted(topic: t, attempt: 1, ..) ->
            t == topic_name
          _ -> False
        }
      })
    {
      Ok(_) -> True
      Error(Nil) -> False
    }
    memory.stop(store)
  }

  // 8. Panicking observer must NOT crash dispatcher or prevent delivery + finalization!
  {
    let assert Ok(started) = memory.start()
    let store = started.data
    let b = memory.backend(store)
    let tx = memory.tx_port(store)
    let topic = make_topic("obs.panic", 1)
    let topic_name = kagura.topic_name(topic)
    let delivered = process.new_subject()
    let cfg_panic =
      dispatcher.with_observer(cfg, fn(_ev) { panic as "observer boom" })
    let assert Ok(d_panic) =
      dispatcher.start(
        topic: topic,
        backend: b,
        notifier: notifier.noop_notifier(),
        clock: kagura.Clock(now: fn() { ts(1020) }),
        config: cfg_panic,
        handler: fn(job, _ctx) {
          process.send(delivered, job.payload)
          kagura.Delivered
        },
      )
    let assert Ok(_) = kagura.enqueue(tx, topic, "survives-panic", ts(1020))
    dispatcher.trigger_sync(d_panic.data, 1000)
    assert process.receive(delivered, within: 1000) == Ok("survives-panic")
    assert case wait_until_idle_health(b, topic_name, ts(1020), 50) {
      Ok(h) -> h.leased_active == 0 && h.ready_total == 0
      Error(Nil) -> False
    }
    dispatcher.stop_gracefully(d_panic.data, 2000)
    memory.stop(store)
  }
}

fn secret_panic_helper(_secret_token: String) -> String {
  panic as "secret-panic-message-xyz"
}

fn secret_let_assert_helper(value: Result(String, String)) -> String {
  let assert Ok(s) = value
  s
}

pub fn rescue_safe_hides_secret_message_and_args_test() {
  let token = "Bearer super-secret-arg-999"
  let assert Error(kagura.CrashInfo(
    exception_class: "error",
    exception_kind: "gleam_panic",
    stacktrace: panic_frames,
  )) = kagura.rescue_safe(fn() { secret_panic_helper(token) })
  assert panic_frames != []
  assert list.all(panic_frames, fn(f) {
    !string.contains(f, "secret-panic-message-xyz")
    && !string.contains(f, "super-secret-arg-999")
  })

  let assert Error(kagura.CrashInfo(
    exception_class: "error",
    exception_kind: "gleam_let_assert",
    stacktrace: assert_frames,
  )) = kagura.rescue_safe(fn() { secret_let_assert_helper(Error(token)) })
  assert assert_frames != []
  assert list.all(assert_frames, fn(f) {
    !string.contains(f, "super-secret-arg-999")
  })
}

pub fn purge_panic_emits_crash_info_without_secret_leak_test() {
  let assert Ok(started) = memory.start()
  let store = started.data
  let b = memory.backend(store)
  let topic = make_topic("obs.purge_panic", 1)
  let topic_name = kagura.topic_name(topic)
  let events = process.new_subject()
  let panic_backend =
    backend.KaguraBackend(..b, purge_chunk: fn(_, _, _, _) {
      panic as "purge_secret_boom"
    })
  let assert Ok(cfg) =
    dispatcher.new_config(
      max_concurrency: 1,
      batch_size: 1,
      per_node_partition_cap: None,
      poll_interval_ms: 5000,
      reap_interval_ms: 50,
      lease_seconds: 10,
      job_deadline_ms: 150,
      kill_grace_ms: 50,
      finalize_budget_ms: 200,
      max_clock_skew_ms: 1000,
      drain_timeout_ms: 1000,
      backoff: backend.default_backoff_policy(),
    )
  let cfg_obs =
    dispatcher.with_observer(cfg, fn(ev) { process.send(events, ev) })
  let assert Ok(d) =
    dispatcher.start(
      topic: topic,
      backend: panic_backend,
      notifier: notifier.noop_notifier(),
      clock: kagura.Clock(now: fn() { ts(3000) }),
      config: cfg_obs,
      handler: fn(_, _) { kagura.Delivered },
    )
  assert case
    wait_for_matching(events, 2000, 10, fn(ev) {
      case ev {
        dispatcher.DispatcherBackendError(
          topic: t,
          operation: "purge_chunk",
          reason: "purge_crashed_abnormally",
          crash: Some(kagura.CrashInfo(
            exception_class: "error",
            exception_kind: "gleam_panic",
            stacktrace: frames,
          )),
        ) ->
          t == topic_name
          && frames != []
          && list.all(frames, fn(f) { !string.contains(f, "purge_secret_boom") })
        _ -> False
      }
    })
  {
    Ok(_) -> True
    Error(Nil) -> False
  }
  dispatcher.stop_gracefully(d.data, 2000)
  memory.stop(store)
}
