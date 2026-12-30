import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import kagura
import kagura/backend
import kagura/memory
import mikoshi_kernel

fn ts(n: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(n)
  t
}

fn make_topic(
  name_str: String,
  version: Int,
  max_attempts: Int,
) -> kagura.Topic(#(String, String)) {
  let assert Ok(name) = kagura.new_topic_name(name_str)
  let assert Ok(budget) =
    kagura.new_retry_budget(max_attempts: max_attempts, max_releases: 2)
  let c1 =
    kagura.codec_v1(
      encode: fn(pair: #(String, String)) {
        json.object([#("p", json.string(pair.0)), #("k", json.string(pair.1))])
      },
      decode: {
        use p <- decode.field("p", decode.string)
        use k <- decode.field("k", decode.string)
        decode.success(#(p, k))
      },
    )
  let codec = case version >= 2 {
    True ->
      kagura.evolve_codec(
        c1,
        encode: fn(pair: #(String, String)) {
          json.object([#("p", json.string(pair.0)), #("k", json.string(pair.1))])
        },
        decode: {
          use p <- decode.field("p", decode.string)
          use k <- decode.field("k", decode.string)
          decode.success(#(p, k))
        },
      )
    False -> c1
  }
  let assert Ok(retention) =
    kagura.new_retention(finished_seconds: 60, failed_seconds: 600)
  kagura.new_topic(
    name: name,
    codec: codec,
    budget: budget,
    retention: retention,
    priority: kagura.default_priority(),
    identify: fn(pair) {
      let assert Ok(pk) = kagura.new_partition_key(pair.0)
      let dk = case pair.1 {
        "" -> None
        s -> {
          let assert Ok(d) = kagura.new_dedup_key(s)
          Some(d)
        }
      }
      Ok(kagura.job_identity(partition_key: pk, dedup_key: dk))
    },
  )
}

pub fn memory_dedup_fair_share_schema_and_null_dedup_test() {
  let assert Ok(started) = memory.start()
  let store = started.data
  let tx = memory.tx_port(store)
  let b = memory.backend(store)
  let t1 = make_topic("jobs", 1, 3)
  let t2 = make_topic("jobs", 2, 3)
  let tn = kagura.topic_name(t1)
  let assert Ok(lim10) = kagura.new_positive_limit(10)
  let assert Ok(cap1) = kagura.new_positive_limit(1)
  let assert Ok(pk_a) = kagura.new_partition_key("a")

  // Duplicate dedup keys ignored; NULL dedup keys allowed multiple times
  let assert Ok(#(r1, _)) =
    kagura.enqueue_all(
      tx,
      t1,
      [
        #("a", "k1"),
        #("a", "k2"),
        #("a", "k3"),
        #("b", "k4"),
        #("b", ""),
        #("b", ""),
      ],
      ts(10),
    )
  assert kagura.receipt_inserted_count(r1) == 6

  let assert Ok(#(r2, _)) = kagura.enqueue(tx, t1, #("a", "k1"), ts(10))
  assert kagura.receipt_inserted_count(r2) == 0
  assert kagura.receipt_deduped_count(r2) == 1

  // Future schema job ignored by v1 claim
  let assert Ok(#(r3, _)) = kagura.enqueue(tx, t2, #("c", "v2-job"), ts(10))
  assert kagura.receipt_inserted_count(r3) == 1

  // Fair-share cap=1 with active_partitions={a: 1} -> skips partition a entirely!
  let assert Ok(claimed) =
    b.claim_due(backend.ClaimQuery(
      topic: tn,
      now: ts(10),
      lease_until: ts(40),
      limit: lim10,
      active_partitions: dict.from_list([#(pk_a, 1)]),
      per_node_partition_cap: Some(cap1),
      max_supported_schema_version: 1,
    ))
  let parts =
    list.map(claimed, fn(env) {
      kagura.partition_key_to_string(env.partition_key)
    })
  assert parts == ["b"]

  // v2 claim can pick up v2-job
  let assert Ok(claimed_v2) =
    b.claim_due(backend.ClaimQuery(
      topic: tn,
      now: ts(10),
      lease_until: ts(40),
      limit: lim10,
      active_partitions: dict.new(),
      per_node_partition_cap: None,
      max_supported_schema_version: 2,
    ))
  let assert True = list.any(claimed_v2, fn(env) { env.schema_version == 2 })

  memory.stop(store)
}

pub fn memory_lifeline_dlq_replay_clears_error_and_purge_test() {
  let assert Ok(started) = memory.start()
  let store = started.data
  let tx = memory.tx_port(store)
  let b = memory.backend(store)
  let topic = make_topic("bcl", 1, 2)
  let tn = kagura.topic_name(topic)
  let assert Ok(lim10) = kagura.new_positive_limit(10)
  let assert Ok(lim1) = kagura.new_positive_limit(1)
  let backoff = backend.default_backoff_policy()

  let assert Ok(#(_, _)) =
    kagura.enqueue_all(tx, topic, [#("rp", "j1"), #("rp", "j2")], ts(10))

  // Claim both, fail j1 on retryable error first, then let lease expire (Lifeline)
  let assert Ok([env1, env2]) =
    b.claim_due(backend.ClaimQuery(
      topic: tn,
      now: ts(10),
      lease_until: ts(30),
      limit: lim10,
      active_partitions: dict.new(),
      per_node_partition_cap: None,
      max_supported_schema_version: 1,
    ))

  // Retry j1 (sets last_error = "http_503", attempt remains 1/2)
  let p_retry =
    backend.plan_handler_resolution(
      env1.lease,
      kagura.RetryableFailure(kagura.error_reason("http_503"), None),
      backoff,
      ts(12),
      0,
    )
  assert b.resolve(p_retry) == Ok(backend.Applied)
  // Stale resolve ignored
  assert b.resolve(p_retry) == Ok(backend.StaleLeaseIgnored)

  // Complete j2
  let p_done =
    backend.plan_handler_resolution(
      env2.lease,
      kagura.Delivered,
      backoff,
      ts(12),
      0,
    )
  assert b.resolve(p_done) == Ok(backend.Applied)

  // Re-claim j1 at attempt 2/2 and let lease expire
  let assert Ok([env1_b]) =
    b.claim_due(backend.ClaimQuery(
      topic: tn,
      now: ts(100),
      lease_until: ts(130),
      limit: lim10,
      active_partitions: dict.new(),
      per_node_partition_cap: None,
      max_supported_schema_version: 1,
    ))
  assert backend.lease_attempt(env1_b.lease) == 2

  // Lifeline must overwrite stale last_error with lease_expired_max_attempts_reached
  let assert Ok(reap) = b.reap_expired_leases(tn, ts(130), ts(135), lim10)
  assert reap == backend.ReapStats(requeued: 0, failed: 1)

  let assert Ok([failed_row]) = b.list_failed(Some(tn), lim10, None)
  assert kagura.error_reason_to_string(failed_row.last_error)
    == "lease_expired_max_attempts_reached"

  // Replay clears last_error and returns topic name for wakeup
  let assert Ok(#(1, topics)) = b.replay_failed([failed_row.job_id], ts(140))
  assert topics == [tn]
  let assert Ok([]) = b.list_failed(Some(tn), lim10, None)

  // Health reflects 1 ready_due job
  let assert Ok(health) = b.inspect_health(Some(tn), ts(140))
  assert health.ready_total == 1
  assert health.ready_due == 1
  assert health.failed_dlq == 0

  // Chunked purge removes finished j2 with has_more check
  let assert Ok(backend.PurgeCompleted(counts)) =
    b.purge_chunk(kagura.topic_name(topic), ts(200), ts(200), lim1)
  assert counts.finished_jobs_deleted == 1

  // Rollback inside run_tx preserves state untouched
  let assert Error(kagura.BackendFailure("abort")) =
    b.run_tx(fn(tx_in) {
      let assert Ok(_) =
        kagura.enqueue(tx_in, topic, #("rp", "rolled-back"), ts(140))
      Error(kagura.BackendFailure("abort"))
    })
  let assert Ok(health_after) = b.inspect_health(Some(tn), ts(140))
  assert health_after.ready_total == 1

  memory.stop(store)
}

pub fn memory_recurring_slot_atomic_tx_test() {
  let assert Ok(started) = memory.start()
  let store = started.data
  let b = memory.backend(store)
  let topic = make_topic("rec", 1, 3)
  let assert Ok(tk) = kagura.new_task_key("daily.report")
  let assert Ok(n1) = kagura.new_node_id("pod-1")
  let assert Ok(n2) = kagura.new_node_id("pod-2")

  let assert Ok(#(True, False, _)) =
    backend.run_recurring_tx(b, tk, ts(1000), n1, ts(1001), fn(tx, now) {
      let assert Ok(#(_, sig)) = kagura.enqueue(tx, topic, #("p", "r1"), now)
      Ok(#(False, sig))
    })
  // Second node claiming same slot returns claimed=False
  let assert Ok(#(False, False, _)) =
    backend.run_recurring_tx(b, tk, ts(1000), n2, ts(1002), fn(tx, now) {
      let assert Ok(#(_, sig)) = kagura.enqueue(tx, topic, #("p", "r2"), now)
      Ok(#(False, sig))
    })

  // Abort inside recurring tx rolls back the slot claim so retry succeeds!
  let assert Error(kagura.BackendFailure("boom")) =
    backend.run_recurring_tx(b, tk, ts(2000), n1, ts(2001), fn(_tx, _now) {
      Error(kagura.BackendFailure("boom"))
    })
  let assert Ok(#(True, False, _)) =
    backend.run_recurring_tx(b, tk, ts(2000), n2, ts(2002), fn(tx, now) {
      let assert Ok(#(_, sig)) = kagura.enqueue(tx, topic, #("p", "r3"), now)
      Ok(#(False, sig))
    })

  memory.stop(store)
}

pub fn memory_purge_is_scoped_to_one_topic_test() {
  let assert Ok(started) = memory.start()
  let b = memory.backend(started.data)

  let mine = make_topic("iso.mine", 1, 2)
  let other = make_topic("iso.other", 1, 2)
  let assert Ok(lim) = kagura.new_positive_limit(10)
  list.each([mine, other], fn(topic) {
    let assert Ok(_) =
      b.run_tx(fn(tx) {
        let assert Ok(#(receipt, sig)) =
          kagura.enqueue_all(
            tx,
            topic,
            [#("p", "done"), #("p", "dead")],
            ts(100),
          )
        Ok(#(kagura.receipt_inserted_count(receipt), sig))
      })
    let assert Ok([done, dead]) =
      b.claim_due(backend.ClaimQuery(
        topic: kagura.topic_name(topic),
        now: ts(100),
        lease_until: ts(130),
        limit: lim,
        active_partitions: dict.new(),
        per_node_partition_cap: None,
        max_supported_schema_version: 1,
      ))
    let settle = fn(env: backend.ClaimedEnvelope, outcome) {
      let assert Ok(backend.Applied) =
        b.resolve(backend.plan_handler_resolution(
          env.lease,
          outcome,
          backend.default_backoff_policy(),
          ts(110),
          0,
        ))
      Nil
    }
    settle(done, kagura.Delivered)
    settle(dead, kagura.PermanentFailure(reason: kagura.error_reason("x")))
  })

  // The cutoffs apply separately: here only the finished job is old enough.
  let assert Ok(backend.PurgeCompleted(first)) =
    b.purge_chunk(kagura.topic_name(mine), ts(110), ts(109), lim)
  assert first == backend.PurgeCounts(1, 0, False)
  let assert Ok(backend.PurgeCompleted(second)) =
    b.purge_chunk(kagura.topic_name(mine), ts(500), ts(500), lim)
  assert second == backend.PurgeCounts(0, 1, False)
  // The other topic kept both of its settled jobs.
  let assert Ok(backend.PurgeCompleted(rest)) =
    b.purge_chunk(kagura.topic_name(other), ts(500), ts(500), lim)
  assert rest == backend.PurgeCounts(1, 1, False)

  let assert Ok(tk) = kagura.new_task_key("iso.rec")
  let assert Ok(other_tk) = kagura.new_task_key("iso.rec.other")
  let assert Ok(node) = kagura.new_node_id("pod-1")
  let assert Ok(True) = b.try_claim_recurring_slot(tk, ts(100), node, ts(100))
  let assert Ok(True) =
    b.try_claim_recurring_slot(other_tk, ts(100), node, ts(100))
  assert b.purge_recurring_slots(tk, ts(99), lim) == Ok(0)
  assert b.purge_recurring_slots(tk, ts(100), lim) == Ok(1)
  // The other task's slot must remain intact.
  assert b.purge_recurring_slots(other_tk, ts(100), lim) == Ok(1)

  // No-op claim/reap/purge must NOT bump MemoryStore version or cause tx conflict.
  let assert Ok(Nil) =
    b.run_tx(fn(_tx) {
      let assert Ok(_) =
        b.claim_due(backend.ClaimQuery(
          topic: kagura.topic_name(mine),
          now: ts(500),
          lease_until: ts(530),
          limit: lim,
          active_partitions: dict.new(),
          per_node_partition_cap: None,
          max_supported_schema_version: 1,
        ))
      let assert Ok(_) =
        b.reap_expired_leases(kagura.topic_name(mine), ts(500), ts(501), lim)
      let assert Ok(_) =
        b.purge_chunk(kagura.topic_name(mine), ts(500), ts(500), lim)
      let assert Ok(0) = b.purge_recurring_slots(tk, ts(500), lim)
      Ok(#(0, kagura.no_signal()))
    })
    |> result.replace(Nil)
  memory.stop(started.data)
}

pub fn memory_noop_run_tx_does_not_bump_version_or_conflict_test() {
  let assert Ok(started) = memory.start()
  let store = started.data
  let b = memory.backend(store)
  let topic = make_topic("noop.tx", 1, 3)
  let assert Ok(tk) = kagura.new_task_key("noop.slot")
  let assert Ok(n1) = kagura.new_node_id("pod-1")

  // Seed one deduped job and one claimed recurring slot.
  let assert Ok(_) =
    b.run_tx(fn(tx) {
      let assert Ok(#(_, sig)) =
        kagura.enqueue(tx, topic, #("p", "dup"), ts(10))
      Ok(#(0, sig))
    })
  let assert Ok(True) = b.try_claim_recurring_slot(tk, ts(100), n1, ts(100))

  // A helper that runs a concurrent mutating tx while `outer` is inside `run_tx`.
  let bump_version = fn() {
    let done = process.new_subject()
    let _ =
      process.spawn(fn() {
        let assert Ok(_) =
          b.run_tx(fn(tx) {
            let assert Ok(#(_, sig)) =
              kagura.enqueue(tx, topic, #("p", ""), ts(11))
            Ok(#(0, sig))
          })
        process.send(done, Nil)
      })
    let assert Ok(Nil) = process.receive(done, within: 1000)
    Nil
  }

  // 1. Empty run_tx does not conflict even after a concurrent mutating tx.
  let assert Ok(#(1, _)) =
    b.run_tx(fn(_tx) {
      bump_version()
      Ok(#(1, kagura.no_signal()))
    })

  // 2. Duplicate dedup insert (0 rows inserted) does not bump version or conflict.
  let assert Ok(#(2, _)) =
    b.run_tx(fn(tx) {
      let assert Ok(#(r, sig)) =
        kagura.enqueue(tx, topic, #("p", "dup"), ts(12))
      assert kagura.receipt_inserted_count(r) == 0
      assert kagura.receipt_deduped_count(r) == 1
      bump_version()
      Ok(#(2, sig))
    })

  // 3. Already-claimed recurring slot (claimed == False) does not bump version or conflict.
  let assert Ok(#(3, _)) =
    b.run_tx(fn(tx) {
      let assert Ok(False) =
        tx.try_claim_recurring_slot(tk, ts(100), n1, ts(101))
      bump_version()
      Ok(#(3, kagura.no_signal()))
    })

  // 4. Control: a mutating run_tx racing with a concurrent mutating tx MUST conflict.
  assert b.run_tx(fn(tx) {
      let assert Ok(#(r, sig)) =
        kagura.enqueue(tx, topic, #("p", "new"), ts(13))
      assert kagura.receipt_inserted_count(r) == 1
      bump_version()
      Ok(#(4, sig))
    })
    == Error(kagura.BackendRetryable("memory_tx_conflict"))

  memory.stop(store)
}
