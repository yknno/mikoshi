import gleam/dynamic/decode
import gleam/erlang/process
import gleam/json
import gleam/option.{Some}
import gleam/otp/actor
import kagura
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
