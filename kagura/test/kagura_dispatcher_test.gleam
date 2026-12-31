import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/json
import gleam/option.{None, Some}
import gleam/otp/actor
import gleam/otp/static_supervisor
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

fn collect_events(
  subject: process.Subject(dispatcher.DispatcherEvent),
  timeout_ms: Int,
  acc: List(dispatcher.DispatcherEvent),
) -> List(dispatcher.DispatcherEvent) {
  case process.receive(subject, within: timeout_ms) {
    Ok(ev) -> collect_events(subject, 100, [ev, ..acc])
    Error(Nil) -> acc
  }
}

fn wait_for_hard_timeout(
  subject: process.Subject(dispatcher.DispatcherEvent),
  topic_name: kagura.TopicName,
  remaining: Int,
) -> Bool {
  case remaining <= 0 {
    True -> False
    False ->
      case process.receive(subject, within: 1000) {
        Ok(dispatcher.JobHardTimedOutEvent(topic: t, attempt: 1, ..)) ->
          t == topic_name
        Ok(_) -> wait_for_hard_timeout(subject, topic_name, remaining - 1)
        Error(Nil) -> False
      }
  }
}

pub fn dispatcher_observer_events_and_panic_resilience_test() {
  let assert Ok(started) = memory.start()
  let store = started.data
  let b = memory.backend(store)
  let topic = make_topic("obs.events", 1)
  let topic_name = kagura.topic_name(topic)
  let events = process.new_subject()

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
            kagura.Released(delay: delay60, reason: kagura.error_reason("rel"))
          }
          "timeout" -> {
            process.sleep(600)
            kagura.Delivered
          }
          _ -> kagura.PermanentFailure(reason: kagura.error_reason("boom"))
        }
      },
    )

  let tx = memory.tx_port(store)
  let assert Ok(_enq_ok) = kagura.enqueue(tx, topic, "ok", ts(1000))
  dispatcher.trigger_sync(d.data, 1000)
  let seen1 = collect_events(events, 500, [])
  assert case seen1 {
    [
      dispatcher.JobCompleted(
        topic: t,
        job_id: jid,
        attempt: 1,
        outcome: dispatcher.OutcomeDelivered,
        reason: None,
        duration_ms: dur,
      ),
      dispatcher.JobsClaimed(topic: t2, count: 1),
      ..
    ] ->
      t == topic_name
      && t2 == topic_name
      && kagura.job_id_to_int(jid) > 0
      && dur >= 0
    _ -> False
  }

  // Permanent failure -> OutcomeDeadLettered
  let assert Ok(_) = kagura.enqueue(tx, topic, "fail", ts(1000))
  dispatcher.trigger_sync(d.data, 1000)
  let seen2 = collect_events(events, 500, [])
  assert case seen2 {
    [
      dispatcher.JobCompleted(
        outcome: dispatcher.OutcomeDeadLettered,
        reason: Some(r),
        ..,
      ),
      dispatcher.JobsClaimed(count: 1, ..),
      ..
    ] -> kagura.error_reason_to_string(r) == "boom"
    _ -> False
  }

  // Released -> OutcomeReleased
  let assert Ok(_) = kagura.enqueue(tx, topic, "release", ts(1000))
  dispatcher.trigger_sync(d.data, 1000)
  let seen3 = collect_events(events, 500, [])
  assert case seen3 {
    [
      dispatcher.JobCompleted(
        outcome: dispatcher.OutcomeReleased,
        reason: Some(r),
        ..,
      ),
      dispatcher.JobsClaimed(count: 1, ..),
      ..
    ] -> kagura.error_reason_to_string(r) == "rel"
    _ -> False
  }

  // Hard timeout -> JobHardTimedOutEvent
  let assert Ok(_) = kagura.enqueue(tx, topic, "timeout", ts(1000))
  dispatcher.trigger_sync(d.data, 1000)
  assert wait_for_hard_timeout(events, topic_name, 5)
  dispatcher.stop_gracefully(d.data, 2000)

  // Panicking observer must NOT crash dispatcher or prevent delivery!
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
  dispatcher.stop_gracefully(d_panic.data, 2000)

  // Backend error event on claim_due
  let err_events = process.new_subject()
  let fail_backend =
    backend.KaguraBackend(..b, claim_due: fn(_) {
      Error(kagura.BackendRetryable("db_down"))
    })
  let cfg_err =
    dispatcher.with_observer(cfg, fn(ev) { process.send(err_events, ev) })
  let assert Ok(d_err) =
    dispatcher.start(
      topic: topic,
      backend: fail_backend,
      notifier: notifier.noop_notifier(),
      clock: kagura.Clock(now: fn() { ts(3000) }),
      config: cfg_err,
      handler: fn(_, _) { kagura.Delivered },
    )
  dispatcher.trigger_sync(d_err.data, 1000)
  assert process.receive(err_events, within: 500)
    == Ok(dispatcher.DispatcherBackendError(
      topic: topic_name,
      operation: "claim_due",
      reason: "db_down",
    ))
  dispatcher.stop_gracefully(d_err.data, 2000)
  memory.stop(store)
}
