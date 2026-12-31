import gleam/dynamic/decode
import gleam/erlang/process
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/otp/actor
import gleam/string
import kagura
import kagura/backend
import kagura/memory
import kagura/notifier
import kagura/recurring
import mikoshi_kernel

fn ts(n: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(n)
  t
}

fn make_topic() -> kagura.Topic(String) {
  let assert Ok(name) = kagura.new_topic_name("rec.jobs")
  let assert Ok(budget) =
    kagura.new_retry_budget(max_attempts: 3, max_releases: 2)
  let assert Ok(retention) =
    kagura.new_retention(finished_seconds: 60, failed_seconds: 600)
  kagura.new_topic(
    name: name,
    codec: kagura.codec_v1(
      encode: fn(s: String) { json.object([#("id", json.string(s))]) },
      decode: decode.at(["id"], decode.string),
    ),
    budget: budget,
    retention: retention,
    priority: kagura.default_priority(),
    identify: fn(s) {
      let assert Ok(pk) = kagura.new_partition_key("p")
      let assert Ok(dk) = kagura.new_dedup_key(s)
      Ok(kagura.job_identity(partition_key: pk, dedup_key: Some(dk)))
    },
  )
}

pub fn recurring_tx_task_dedup_and_adaptive_drain_test() {
  let assert Ok(mem_started) = memory.start()
  let store = mem_started.data
  let b = memory.backend(store)
  let assert Ok(not_started) = notifier.start_local_notifier()
  let nport = notifier.local_port(not_started.data)
  let topic = make_topic()
  let tn = kagura.topic_name(topic)
  let wake_sub = process.new_subject()
  let _ = nport.subscribe(tn, wake_sub)

  let assert Ok(tk) = kagura.new_task_key("batch.enqueuer")
  let assert Ok(n1) = kagura.new_node_id("pod-1")
  let assert Ok(n2) = kagura.new_node_id("pod-2")
  let assert Ok(cfg1) =
    recurring.new_config(
      task_key: tk,
      node_id: n1,
      interval_seconds: 60,
      poll_interval_ms: 5000,
      max_drain_iterations: 5,
      drain_timeout_ms: 2000,
    )
  let assert Ok(cfg2) =
    recurring.new_config(
      task_key: tk,
      node_id: n2,
      interval_seconds: 60,
      poll_interval_ms: 5000,
      max_drain_iterations: 5,
      drain_timeout_ms: 2000,
    )

  let runs = process.new_subject()
  let assert Ok(counter_actor) =
    actor.new(1)
    |> actor.on_message(fn(n, reply: process.Subject(Int)) {
      process.send(reply, n)
      actor.continue(n + 1)
    })
    |> actor.start
  let step_counter = counter_actor.data

  let assert Ok(r1) =
    recurring.start_tx_task(
      backend: b,
      notifier: nport,
      clock: kagura.Clock(now: fn() { ts(120) }),
      config: cfg1,
      task: fn(tx, now) {
        case process.call(step_counter, waiting: 1000, sending: fn(r) { r }) {
          1 -> {
            let assert Ok(#(_, sig)) = kagura.enqueue(tx, topic, "item-1", now)
            process.send(runs, "step-1")
            Ok(#(recurring.StepHasMore, sig))
          }
          2 -> {
            let assert Ok(#(_, sig)) = kagura.enqueue(tx, topic, "item-2", now)
            process.send(runs, "step-2")
            Ok(#(recurring.StepHasMore, sig))
          }
          3 -> {
            let assert Ok(#(_, sig)) = kagura.enqueue(tx, topic, "item-3", now)
            process.send(runs, "step-3")
            Ok(#(recurring.StepDone, sig))
          }
          _ -> Ok(#(recurring.StepDone, kagura.no_signal()))
        }
      },
    )

  let assert Ok(r2) =
    recurring.start_tx_task(
      backend: b,
      notifier: nport,
      clock: kagura.Clock(now: fn() { ts(125) }),
      config: cfg2,
      task: fn(_tx, _now) {
        process.send(runs, "r2-unexpected")
        Ok(#(recurring.StepDone, kagura.no_signal()))
      },
    )

  assert recurring.trigger_sync(r1.data, 2000) == Ok(True)
  // Second pod for the SAME 60s slot (ts 120 and ts 125 both map to slot 120) must skip!
  assert recurring.trigger_sync(r2.data, 2000) == Ok(False)

  assert process.receive(runs, within: 100) == Ok("step-1")
  assert process.receive(runs, within: 100) == Ok("step-2")
  assert process.receive(runs, within: 100) == Ok("step-3")
  assert process.receive(runs, within: 50) == Error(Nil)

  // Wakeup notification fired post-commit
  assert process.receive(wake_sub, within: 500) == Ok(notifier.WakeUp(tn))

  let assert Ok(health) = b.inspect_health(Some(tn), ts(130))
  assert health.ready_total == 3

  recurring.stop_gracefully(r1.data, 2000)
  recurring.stop_gracefully(r2.data, 2000)
  notifier.stop_local_notifier(not_started.data)
  memory.stop(store)
}

pub fn recurring_direct_task_adaptive_drain_test() {
  let assert Ok(mem_started) = memory.start()
  let store = mem_started.data
  let b = memory.backend(store)
  let assert Ok(tk) = kagura.new_task_key("direct.cleanup")
  let assert Ok(n1) = kagura.new_node_id("pod-1")
  let assert Ok(cfg) =
    recurring.new_config(
      task_key: tk,
      node_id: n1,
      interval_seconds: 30,
      poll_interval_ms: 5000,
      max_drain_iterations: 2,
      drain_timeout_ms: 2000,
    )
  let calls = process.new_subject()
  let assert Ok(r) =
    recurring.start_direct_task(
      backend: b,
      clock: kagura.Clock(now: fn() { ts(300) }),
      config: cfg,
      task: fn(_now) {
        process.send(calls, "tick")
        // Always StepHasMore -> must cap at max_drain_iterations (2)
        Ok(recurring.StepHasMore)
      },
    )
  assert recurring.trigger_sync(r.data, 2000) == Ok(True)
  assert process.receive(calls, within: 50) == Ok("tick")
  assert process.receive(calls, within: 50) == Ok("tick")
  assert process.receive(calls, within: 50) == Error(Nil)

  recurring.stop_gracefully(r.data, 2000)
  memory.stop(store)
}

pub fn recurring_slot_retention_purges_only_own_task_test() {
  let assert Ok(mem_started) = memory.start()
  let store = mem_started.data
  let b = memory.backend(store)
  let assert Ok(tk) = kagura.new_task_key("own.task")
  let assert Ok(other_tk) = kagura.new_task_key("other.task")
  let assert Ok(n1) = kagura.new_node_id("pod-1")
  let assert Ok(base_cfg) =
    recurring.new_config(
      task_key: tk,
      node_id: n1,
      interval_seconds: 60,
      poll_interval_ms: 5000,
      max_drain_iterations: 2,
      drain_timeout_ms: 2000,
    )
  // Retention shorter than interval must be rejected.
  assert recurring.with_slot_retention_seconds(base_cfg, 59)
    == Error(recurring.InvalidSlotRetentionSeconds(59))
  let assert Ok(cfg) = recurring.with_slot_retention_seconds(base_cfg, 120)

  // Seed an old slot for both tasks at t=100.
  let assert Ok(True) = b.try_claim_recurring_slot(tk, ts(60), n1, ts(100))
  let assert Ok(True) =
    b.try_claim_recurring_slot(other_tk, ts(60), n1, ts(100))

  let assert Ok(r) =
    recurring.start_direct_task(
      backend: b,
      clock: kagura.Clock(now: fn() { ts(300) }),
      config: cfg,
      task: fn(_now) { Ok(recurring.StepDone) },
    )
  // Winning slot at t=300 uses cutoff = 300 - 120 = 180, deleting own t=100 slot only.
  assert recurring.trigger_sync(r.data, 2000) == Ok(True)
  // Own old slot at t=60 is gone (can be re-claimed), while other task's slot remains.
  assert b.try_claim_recurring_slot(tk, ts(60), n1, ts(300)) == Ok(True)
  assert b.try_claim_recurring_slot(other_tk, ts(60), n1, ts(300)) == Ok(False)

  recurring.stop_gracefully(r.data, 2000)
  memory.stop(store)
}

pub fn recurring_external_drain_stops_claims_and_trigger_sync_test() {
  let assert Ok(mem_started) = memory.start()
  let store = mem_started.data
  let b = memory.backend(store)
  let assert Ok(not_started) = notifier.start_local_notifier()
  let nport = notifier.local_port(not_started.data)
  let assert Ok(n1) = kagura.new_node_id("pod-drain")

  // Direct task: stops mid-drain when external drain flag flips, and rejects trigger_sync.
  let direct_flag = kagura.new_drain_flag()
  let assert Ok(direct_tk) = kagura.new_task_key("drain.direct")
  let assert Ok(direct_cfg) =
    recurring.new_config(
      task_key: direct_tk,
      node_id: n1,
      interval_seconds: 60,
      poll_interval_ms: 25,
      max_drain_iterations: 5,
      drain_timeout_ms: 2000,
    )
  let direct_calls = process.new_subject()
  let assert Ok(direct_r) =
    recurring.start_direct_task_with_drain_check(
      backend: b,
      clock: kagura.Clock(now: fn() { ts(600) }),
      config: direct_cfg,
      external_is_draining: fn() { kagura.is_draining(direct_flag) },
      task: fn(_now) {
        process.send(direct_calls, "step")
        kagura.mark_draining(direct_flag)
        Ok(recurring.StepHasMore)
      },
    )
  // Wait for first step triggered by initial tick or trigger_sync.
  let _ = recurring.trigger_sync(direct_r.data, 2000)
  assert process.receive(direct_calls, within: 500) == Ok("step")
  // Step 2 must NOT run because drain flag flipped during step 1.
  assert process.receive(direct_calls, within: 100) == Error(Nil)
  assert recurring.trigger_sync(direct_r.data, 2000)
    == Error(kagura.BackendRetryable("recurring_draining"))
  recurring.stop_gracefully(direct_r.data, 2000)

  // Tx task: never executes when external drain flag is already set.
  let tx_flag = kagura.new_drain_flag()
  kagura.mark_draining(tx_flag)
  let assert Ok(tx_tk) = kagura.new_task_key("drain.tx")
  let assert Ok(tx_cfg) =
    recurring.new_config(
      task_key: tx_tk,
      node_id: n1,
      interval_seconds: 60,
      poll_interval_ms: 25,
      max_drain_iterations: 3,
      drain_timeout_ms: 2000,
    )
  let tx_calls = process.new_subject()
  let assert Ok(tx_r) =
    recurring.start_tx_task_with_drain_check(
      backend: b,
      notifier: nport,
      clock: kagura.Clock(now: fn() { ts(600) }),
      config: tx_cfg,
      external_is_draining: fn() { kagura.is_draining(tx_flag) },
      task: fn(_tx, _now) {
        process.send(tx_calls, "unexpected")
        Ok(#(recurring.StepDone, kagura.no_signal()))
      },
    )
  assert recurring.trigger_sync(tx_r.data, 2000)
    == Error(kagura.BackendRetryable("recurring_draining"))
  assert process.receive(tx_calls, within: 100) == Error(Nil)

  recurring.stop_gracefully(tx_r.data, 2000)
  notifier.stop_local_notifier(not_started.data)
  memory.stop(store)
}

pub fn recurring_observer_events_and_panic_resilience_test() {
  let assert Ok(started) = memory.start()
  let store = started.data
  let b = memory.backend(store)
  let assert Ok(tk) = kagura.new_task_key("obs.maint")
  let assert Ok(n1) = kagura.new_node_id("node-1")
  let assert Ok(n2) = kagura.new_node_id("node-2")
  let assert Ok(cfg) =
    recurring.new_config(
      task_key: tk,
      node_id: n1,
      interval_seconds: 60,
      poll_interval_ms: 5000,
      max_drain_iterations: 2,
      drain_timeout_ms: 2000,
    )
  let events = process.new_subject()
  let cfg1 = recurring.with_observer(cfg, fn(ev) { process.send(events, ev) })

  // Node 1 claims slot -> SlotCompleted(claimed: True)
  let assert Ok(r1) =
    recurring.start_direct_task(
      backend: b,
      clock: kagura.Clock(now: fn() { ts(600) }),
      config: cfg1,
      task: fn(_now) { Ok(recurring.StepDone) },
    )
  assert recurring.trigger_sync(r1.data, 2000) == Ok(True)
  assert case process.receive(events, within: 500) {
    Ok(recurring.SlotCompleted(task_key: k, claimed: True, duration_ms: d)) ->
      k == tk && d >= 0
    _ -> False
  }
  recurring.stop_gracefully(r1.data, 2000)

  // Node 2 same slot -> SlotCompleted(claimed: False)
  let assert Ok(cfg2_base) =
    recurring.new_config(
      task_key: tk,
      node_id: n2,
      interval_seconds: 60,
      poll_interval_ms: 5000,
      max_drain_iterations: 2,
      drain_timeout_ms: 2000,
    )
  let cfg2 =
    recurring.with_observer(cfg2_base, fn(ev) { process.send(events, ev) })
  let assert Ok(r2) =
    recurring.start_direct_task(
      backend: b,
      clock: kagura.Clock(now: fn() { ts(600) }),
      config: cfg2,
      task: fn(_now) { Ok(recurring.StepDone) },
    )
  assert recurring.trigger_sync(r2.data, 2000) == Ok(False)
  assert case process.receive(events, within: 500) {
    Ok(recurring.SlotCompleted(task_key: k, claimed: False, duration_ms: d)) ->
      k == tk && d >= 0
    _ -> False
  }
  recurring.stop_gracefully(r2.data, 2000)

  // Failing task on next slot -> SlotFailed
  let assert Ok(r3) =
    recurring.start_direct_task(
      backend: b,
      clock: kagura.Clock(now: fn() { ts(660) }),
      config: cfg1,
      task: fn(_now) { Error(kagura.BackendRetryable("maint_boom")) },
    )
  assert recurring.trigger_sync(r3.data, 2000)
    == Error(kagura.BackendRetryable("maint_boom"))
  assert case process.receive(events, within: 500) {
    Ok(recurring.SlotFailed(
      task_key: k,
      reason: "maint_boom",
      duration_ms: d,
      crash: None,
    )) -> k == tk && d >= 0
    _ -> False
  }
  recurring.stop_gracefully(r3.data, 2000)

  // Panicking observer must NOT prevent recurring execution across multiple ticks!
  let cfg_panic = recurring.with_observer(cfg, fn(_ev) { panic as "obs crash" })
  let assert Ok(r4) =
    recurring.start_direct_task(
      backend: b,
      clock: kagura.Clock(now: fn() { ts(720) }),
      config: cfg_panic,
      task: fn(_now) { Ok(recurring.StepDone) },
    )
  assert recurring.trigger_sync(r4.data, 2000) == Ok(True)
  assert recurring.trigger_sync(r4.data, 2000) == Ok(False)
  recurring.stop_gracefully(r4.data, 2000)

  // Rescued task panic emits SlotFailed("recurring_task_crashed") with secret-safe CrashInfo
  let assert Ok(r5) =
    recurring.start_direct_task(
      backend: b,
      clock: kagura.Clock(now: fn() { ts(780) }),
      config: cfg1,
      task: fn(_now) { panic as "task_boom" },
    )
  let _ = recurring.trigger_sync(r5.data, 2000)
  assert case process.receive(events, within: 500) {
    Ok(recurring.SlotFailed(
      task_key: k,
      reason: "recurring_task_crashed",
      duration_ms: d,
      crash: Some(kagura.CrashInfo(
        exception_class: "error",
        exception_kind: "gleam_panic",
        stacktrace: frames,
      )),
    )) ->
      k == tk
      && d >= 0
      && frames != []
      && list.all(frames, fn(f) { !string.contains(f, "task_boom") })
    _ -> False
  }
  recurring.stop_gracefully(r5.data, 2000)

  // SlotsPurged event emitted when purge_recurring_slots deletes > 0 rows
  let events_purge_ok = process.new_subject()
  let purge_ok_backend =
    backend.KaguraBackend(..b, purge_recurring_slots: fn(_, _, _) { Ok(5) })
  let assert Ok(tk_purge_ok) = kagura.new_task_key("obs.purge_ok")
  let assert Ok(cfg_purge_ok_base) =
    recurring.new_config(
      task_key: tk_purge_ok,
      node_id: n1,
      interval_seconds: 60,
      poll_interval_ms: 5000,
      max_drain_iterations: 2,
      drain_timeout_ms: 2000,
    )
  let cfg_purge_ok =
    recurring.with_observer(cfg_purge_ok_base, fn(ev) {
      process.send(events_purge_ok, ev)
    })
  let assert Ok(r6) =
    recurring.start_direct_task(
      backend: purge_ok_backend,
      clock: kagura.Clock(now: fn() { ts(100_000) }),
      config: cfg_purge_ok,
      task: fn(_now) { Ok(recurring.StepDone) },
    )
  assert recurring.trigger_sync(r6.data, 2000) == Ok(True)
  assert process.receive(events_purge_ok, within: 500)
    == Ok(recurring.SlotsPurged(task_key: tk_purge_ok, count: 5))
  assert case process.receive(events_purge_ok, within: 500) {
    Ok(recurring.SlotCompleted(task_key: k, claimed: True, duration_ms: d)) ->
      k == tk_purge_ok && d >= 0
    _ -> False
  }
  recurring.stop_gracefully(r6.data, 2000)

  // SlotPurgeFailed event emitted when purge_recurring_slots fails
  let events_purge_err = process.new_subject()
  let purge_err_backend =
    backend.KaguraBackend(..b, purge_recurring_slots: fn(_, _, _) {
      Error(kagura.BackendRetryable("purge_db_down"))
    })
  let assert Ok(tk_purge_err) = kagura.new_task_key("obs.purge_err")
  let assert Ok(cfg_purge_err_base) =
    recurring.new_config(
      task_key: tk_purge_err,
      node_id: n1,
      interval_seconds: 60,
      poll_interval_ms: 5000,
      max_drain_iterations: 2,
      drain_timeout_ms: 2000,
    )
  let cfg_purge_err =
    recurring.with_observer(cfg_purge_err_base, fn(ev) {
      process.send(events_purge_err, ev)
    })
  let assert Ok(r7) =
    recurring.start_direct_task(
      backend: purge_err_backend,
      clock: kagura.Clock(now: fn() { ts(100_000) }),
      config: cfg_purge_err,
      task: fn(_now) { Ok(recurring.StepDone) },
    )
  assert recurring.trigger_sync(r7.data, 2000) == Ok(True)
  assert process.receive(events_purge_err, within: 500)
    == Ok(recurring.SlotPurgeFailed(
      task_key: tk_purge_err,
      reason: "purge_db_down",
    ))
  assert case process.receive(events_purge_err, within: 500) {
    Ok(recurring.SlotCompleted(task_key: k, claimed: True, duration_ms: d)) ->
      k == tk_purge_err && d >= 0
    _ -> False
  }
  recurring.stop_gracefully(r7.data, 2000)

  // TxRunner with observer emits SlotCompleted(claimed: True)
  let events_tx = process.new_subject()
  let assert Ok(not_started) = notifier.start_local_notifier()
  let nport = notifier.local_port(not_started.data)
  let assert Ok(tk_tx) = kagura.new_task_key("obs.tx")
  let assert Ok(cfg_tx_base) =
    recurring.new_config(
      task_key: tk_tx,
      node_id: n1,
      interval_seconds: 60,
      poll_interval_ms: 5000,
      max_drain_iterations: 2,
      drain_timeout_ms: 2000,
    )
  let cfg_tx =
    recurring.with_observer(cfg_tx_base, fn(ev) { process.send(events_tx, ev) })
  let assert Ok(r_tx) =
    recurring.start_tx_task(
      backend: b,
      notifier: nport,
      clock: kagura.Clock(now: fn() { ts(900) }),
      config: cfg_tx,
      task: fn(_tx, _now) { Ok(#(recurring.StepDone, kagura.no_signal())) },
    )
  assert recurring.trigger_sync(r_tx.data, 2000) == Ok(True)
  assert case process.receive(events_tx, within: 500) {
    Ok(recurring.SlotCompleted(task_key: k, claimed: True, duration_ms: d)) ->
      k == tk_tx && d >= 0
    _ -> False
  }
  recurring.stop_gracefully(r_tx.data, 2000)
  notifier.stop_local_notifier(not_started.data)
  memory.stop(store)
}
