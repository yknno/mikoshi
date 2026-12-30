import gleam/bit_array
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import gleeunit
import kagura
import kagura/backend
import mikoshi_kernel

pub fn main() {
  gleeunit.main()
}

fn ts(n: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(n)
  t
}

pub fn value_object_bounds_test() {
  // JobId
  assert kagura.new_job_id(0) == Error(kagura.InvalidJobId(0))
  assert kagura.new_job_id(-5) == Error(kagura.InvalidJobId(-5))
  let assert Ok(jid) = kagura.new_job_id(42)
  assert kagura.job_id_to_int(jid) == 42
  let assert Ok(max_jid) = kagura.new_job_id(9_223_372_036_854_775_807)
  assert kagura.job_id_to_int(max_jid) == 9_223_372_036_854_775_807
  assert kagura.new_job_id(9_223_372_036_854_775_808)
    == Error(kagura.InvalidJobId(9_223_372_036_854_775_808))

  // TopicName
  assert kagura.new_topic_name("") == Error(kagura.InvalidTopicName(""))
  assert kagura.new_topic_name("UPPER")
    == Error(kagura.InvalidTopicName("UPPER"))
  assert kagura.new_topic_name("bad topic")
    == Error(kagura.InvalidTopicName("bad topic"))
  assert kagura.new_topic_name(string.repeat("a", 129))
    == Error(kagura.InvalidTopicName(string.repeat("a", 129)))
  let assert Ok(tn) = kagura.new_topic_name("oidc.backchannel_logout-v1")
  assert kagura.topic_name_to_string(tn) == "oidc.backchannel_logout-v1"

  // DedupKey & composite_dedup_key
  assert kagura.new_dedup_key("")
    == Error(kagura.EmptyOrOversizedDedupKey(byte_size: 0))
  assert kagura.new_dedup_key("a\u{0000}b")
    == Error(kagura.EmptyOrOversizedDedupKey(byte_size: 3))
  assert kagura.new_dedup_key(string.repeat("x", 1025))
    == Error(kagura.EmptyOrOversizedDedupKey(byte_size: 1025))
  let assert Ok(dk) = kagura.composite_dedup_key("sess_1", ["client_a"])
  assert kagura.dedup_key_to_string(dk) == "6:sess_1|8:client_a"

  // PartitionKey
  assert kagura.new_partition_key("")
    == Error(kagura.EmptyOrOversizedPartitionKey(byte_size: 0))
  assert kagura.new_partition_key(string.repeat("p", 513))
    == Error(kagura.EmptyOrOversizedPartitionKey(byte_size: 513))
  let assert Ok(pk) = kagura.new_partition_key("tenant-a")
  assert kagura.partition_key_to_string(pk) == "tenant-a"

  // JobIdentity accessors
  let ident = kagura.job_identity(partition_key: pk, dedup_key: Some(dk))
  assert kagura.job_identity_partition_key(ident) == pk
  assert kagura.job_identity_dedup_key(ident) == Some(dk)

  // Priority
  assert kagura.new_priority(-1001) == Error(kagura.InvalidPriority(-1001))
  assert kagura.new_priority(1001) == Error(kagura.InvalidPriority(1001))
  assert kagura.priority_to_int(kagura.default_priority()) == 0
  let assert Ok(hi) = kagura.new_priority(-10)
  assert kagura.priority_to_int(hi) == -10

  // RetryBudget
  assert kagura.new_retry_budget(max_attempts: 0, max_releases: 1)
    == Error(kagura.InvalidMaxAttempts(0))
  assert kagura.new_retry_budget(max_attempts: 101, max_releases: 1)
    == Error(kagura.InvalidMaxAttempts(101))
  assert kagura.new_retry_budget(max_attempts: 5, max_releases: -1)
    == Error(kagura.InvalidMaxReleases(-1))
  assert kagura.new_retry_budget(max_attempts: 5, max_releases: 1001)
    == Error(kagura.InvalidMaxReleases(1001))
  let assert Ok(budget) =
    kagura.new_retry_budget(max_attempts: 3, max_releases: 2)
  assert kagura.budget_max_attempts(budget) == 3
  assert kagura.budget_max_releases(budget) == 2

  // Delay (bounded 0..315_360_000)
  assert kagura.delay_seconds(-1) == Error(kagura.InvalidDelaySeconds(-1))
  assert kagura.delay_seconds(315_360_001)
    == Error(kagura.InvalidDelaySeconds(315_360_001))
  assert kagura.delay_to_seconds(kagura.zero_delay()) == 0
  let assert Ok(d) = kagura.delay_seconds(60)
  assert kagura.delay_to_seconds(d) == 60

  // ErrorReason: empty -> normalized, >4096 bytes multibyte -> UTF-8 safe <= 4096
  assert kagura.error_reason_to_string(kagura.error_reason("   \u{0000} "))
    == "unspecified_error"
  let big_jp = string.repeat("あ", 2000)
  let reason_str = kagura.error_reason_to_string(kagura.error_reason(big_jp))
  let reason_bytes = bit_array.byte_size(bit_array.from_string(reason_str))
  let assert True = reason_bytes <= 4096
  let assert True = reason_bytes >= 4092

  // PositiveLimit, TaskKey, NodeId
  assert kagura.new_positive_limit(0) == Error(kagura.InvalidPositiveLimit(0))
  assert kagura.new_positive_limit(1001)
    == Error(kagura.InvalidPositiveLimit(1001))
  let assert Ok(lim) = kagura.new_positive_limit(10)
  assert kagura.positive_limit_to_int(lim) == 10
  assert kagura.new_task_key("") == Error(kagura.InvalidTaskKey(""))
  let assert Ok(tk) = kagura.new_task_key("session.cleanup")
  assert kagura.task_key_to_string(tk) == "session.cleanup"
  assert kagura.new_node_id("") == Error(kagura.InvalidNodeId(""))
  let assert Ok(nid) = kagura.new_node_id("pod-1")
  assert kagura.node_id_to_string(nid) == "pod-1"
}

pub fn payload_codec_evolution_test() {
  let codec_v1 =
    kagura.codec_v1(
      encode: fn(s: String) { json.object([#("v1", json.string(s))]) },
      decode: decode.at(["v1"], decode.string),
    )
  let codec_v2 =
    kagura.evolve_codec(
      codec_v1,
      encode: fn(s: String) { json.object([#("v2", json.string(s))]) },
      decode: decode.at(["v2"], decode.string),
    )
  let assert Ok(name) = kagura.new_topic_name("email.send")
  let assert Ok(budget) =
    kagura.new_retry_budget(max_attempts: 3, max_releases: 2)
  let assert Ok(retention) =
    kagura.new_retention(finished_seconds: 60, failed_seconds: 600)
  let topic =
    kagura.new_topic(
      name: name,
      codec: codec_v2,
      budget: budget,
      retention: retention,
      priority: kagura.default_priority(),
      identify: fn(s) {
        let assert Ok(pk) = kagura.new_partition_key("p")
        Ok(kagura.job_identity(partition_key: pk, dedup_key: Some(must_dk(s))))
      },
    )
  assert kagura.topic_current_schema_version(topic) == 2
  assert kagura.decode_topic_payload(topic, 1, "{\"v1\":\"old\"}") == Ok("old")
  assert kagura.decode_topic_payload(topic, 2, "{\"v2\":\"new\"}") == Ok("new")
  assert kagura.decode_topic_payload(topic, 3, "{\"v3\":\"future\"}")
    == Error(kagura.UnsupportedFutureSchemaVersion(found: 3, max_supported: 2))
  let assert Error(kagura.CorruptPayload(_)) =
    kagura.decode_topic_payload(topic, 2, "{\"bad\":1}")
}

fn must_dk(s: String) -> kagura.DedupKey {
  let assert Ok(dk) = kagura.new_dedup_key(s)
  dk
}

fn make_string_topic() -> kagura.Topic(String) {
  let assert Ok(name) = kagura.new_topic_name("test.jobs")
  let assert Ok(budget) =
    kagura.new_retry_budget(max_attempts: 3, max_releases: 2)
  let assert Ok(retention) =
    kagura.new_retention(finished_seconds: 60, failed_seconds: 600)
  kagura.new_topic(
    name: name,
    codec: kagura.codec_v1(
      encode: fn(s) { json.object([#("msg", json.string(s))]) },
      decode: decode.at(["msg"], decode.string),
    ),
    budget: budget,
    retention: retention,
    priority: kagura.default_priority(),
    identify: fn(s) {
      let assert Ok(pk) = kagura.new_partition_key("tenant")
      case string.contains(s, "\u{0000}") {
        True -> Ok(kagura.job_identity(partition_key: pk, dedup_key: None))
        False ->
          result.map(kagura.new_dedup_key(s), fn(dk) {
            kagura.job_identity(partition_key: pk, dedup_key: Some(dk))
          })
      }
    },
  )
}

pub fn enqueue_all_dedup_sort_delay_and_nul_test() {
  let topic = make_string_topic()
  let captured = process.new_subject()
  let tx =
    kagura.TxPort(
      insert_batch: fn(batch, now) {
        process.send(captured, #(batch, now))
        Ok(list.length(kagura.batch_rows(batch)))
      },
      try_claim_recurring_slot: fn(_, _, _, _) { Ok(True) },
    )

  // Empty batch skips DB call and emits no signal
  let assert Ok(#(empty_receipt, empty_sig)) =
    kagura.enqueue_all(tx, topic, [], ts(100))
  assert kagura.receipt_requested_count(empty_receipt) == 0
  assert kagura.receipt_inserted_count(empty_receipt) == 0
  assert kagura.receipt_deduped_count(empty_receipt) == 0
  assert process.receive(captured, within: 0) == Error(Nil)

  let notified = process.new_subject()
  let _ =
    kagura.run_transactional(
      execute_tx: fn(body) { body(tx) },
      notify_committed: fn(sig) { process.send(notified, sig) },
      body: fn(_) { Ok(#(Nil, empty_sig)) },
    )
  assert process.receive(notified, within: 0) == Error(Nil)

  // NUL in payload rejected as CorruptPayload before calling insert_batch
  let assert Error(kagura.CorruptPayload(_)) =
    kagura.enqueue(tx, topic, "bad\u{0000}str", ts(100))
  assert process.receive(captured, within: 0) == Error(Nil)

  // Unsorted + duplicate batch -> deduplicated (first wins) and sorted in UTF-8 byte order
  let assert Ok(delay) = kagura.delay_seconds(30)
  let assert Ok(#(receipt, sig)) =
    kagura.enqueue_all_delayed(tx, topic, ["z", "a", "z", "b"], ts(100), delay)
  assert kagura.receipt_requested_count(receipt) == 4
  assert kagura.receipt_inserted_count(receipt) == 3
  assert kagura.receipt_deduped_count(receipt) == 1
  let assert Ok(#(batch, batch_now)) = process.receive(captured, within: 0)
  assert batch_now == ts(100)
  assert kagura.delay_to_seconds(kagura.batch_delay(batch)) == 30
  let keys =
    list.map(kagura.batch_rows(batch), fn(row) {
      let assert Some(dk) = row.dedup_key
      kagura.dedup_key_to_string(dk)
    })
  assert keys == ["a", "b", "z"]

  // Promote committed signal strictly after COMMIT
  let assert Ok(Nil) =
    kagura.run_transactional(
      execute_tx: fn(body) { body(tx) },
      notify_committed: fn(cs) { process.send(notified, cs) },
      body: fn(_) { Ok(#(Nil, sig)) },
    )
  let assert Ok(committed) = process.receive(notified, within: 0)
  assert list.map(
      kagura.committed_signal_topics(committed),
      kagura.topic_name_to_string,
    )
    == ["test.jobs"]

  // Rollback MUST NOT notify
  let assert Error("boom") =
    kagura.run_transactional(
      execute_tx: fn(body) {
        let _ = body(tx)
        Error("boom")
      },
      notify_committed: fn(cs) { process.send(notified, cs) },
      body: fn(_) { Ok(#(Nil, sig)) },
    )
  assert process.receive(notified, within: 0) == Error(Nil)

  // Inserted count exceeding batch length rejected defensively
  let bad_tx =
    kagura.TxPort(
      insert_batch: fn(_, _) { Ok(99) },
      try_claim_recurring_slot: fn(_, _, _, _) { Ok(True) },
    )
  let assert Error(kagura.BackendFailure(_)) =
    kagura.enqueue(bad_tx, topic, "only_one", ts(100))

  // Zero inserted (all deduped in DB) -> no signal
  let dedup_tx =
    kagura.TxPort(
      insert_batch: fn(_, _) { Ok(0) },
      try_claim_recurring_slot: fn(_, _, _, _) { Ok(True) },
    )
  let assert Ok(#(dedup_receipt, dedup_sig)) =
    kagura.enqueue(dedup_tx, topic, "dup", ts(100))
  assert kagura.receipt_inserted_count(dedup_receipt) == 0
  assert kagura.receipt_deduped_count(dedup_receipt) == 1
  let assert Ok(Nil) =
    kagura.run_transactional(
      execute_tx: fn(body) { body(dedup_tx) },
      notify_committed: fn(cs) { process.send(notified, cs) },
      body: fn(_) { Ok(#(Nil, dedup_sig)) },
    )
  assert process.receive(notified, within: 0) == Error(Nil)
}

pub fn run_autocommit_notify_test() {
  let assert Ok(t1) = kagura.new_topic_name("alpha")
  let assert Ok(t2) = kagura.new_topic_name("beta")
  let notified = process.new_subject()
  let assert Ok(42) =
    kagura.run_autocommit_notify(
      execute: fn() { Ok(#(42, [t2, t1, t2])) },
      notify_committed: fn(sig) { process.send(notified, sig) },
    )
  let assert Ok(cs) = process.receive(notified, within: 0)
  assert list.map(
      kagura.committed_signal_topics(cs),
      kagura.topic_name_to_string,
    )
    == ["alpha", "beta"]

  // Empty topics -> no notify
  let assert Ok(0) =
    kagura.run_autocommit_notify(
      execute: fn() { Ok(#(0, [])) },
      notify_committed: fn(sig) { process.send(notified, sig) },
    )
  assert process.receive(notified, within: 0) == Error(Nil)
}

pub fn job_context_negative_monotonic_and_drain_test() {
  // Fresh BEAM VMs can report negative monotonic_time values.
  let ctx =
    kagura.new_job_context_with_clock(
      timeout_ms: 500,
      now_mono_ms: fn() { -10_000 },
      is_draining: fn() { False },
    )
  assert kagura.remaining_ms(ctx) == 500
  assert kagura.check_active(ctx) == Ok(Nil)

  let draining_ctx =
    kagura.new_job_context_with_clock(
      timeout_ms: 500,
      now_mono_ms: fn() { -10_000 },
      is_draining: fn() { True },
    )
  assert kagura.check_active(draining_ctx) == Error(kagura.PodDraining)

  let expired_ctx =
    kagura.new_job_context_with_clock(
      timeout_ms: 0,
      now_mono_ms: fn() { -10_000 },
      is_draining: fn() { False },
    )
  assert kagura.remaining_ms(expired_ctx) == 0
  assert kagura.check_active(expired_ctx) == Error(kagura.DeadlineExpired)
}

pub fn resolution_plan_all_boundaries_test() {
  let assert Ok(jid) = kagura.new_job_id(1)
  let assert Ok(pk) = kagura.new_partition_key("rp-1")
  let assert Ok(topic) = kagura.new_topic_name("bcl")
  let assert Ok(lim) = kagura.new_positive_limit(10)
  let assert Ok(backoff) =
    backend.new_backoff_policy(base_seconds: 5, max_seconds: 60)

  let resolved = process.new_subject()
  let make_backend = fn(
    attempt: Int,
    max_attempts: Int,
    releases: Int,
    max_releases: Int,
  ) {
    let raw =
      backend.RawClaimedRow(
        job_id: jid,
        dedup_key: None,
        partition_key: pk,
        schema_version: 1,
        raw_payload_json: "{}",
        created_at: ts(10),
        lease_token: 7,
        lease_until: ts(40),
        attempt: attempt,
        max_attempts: max_attempts,
        releases: releases,
        max_releases: max_releases,
      )
    backend.from_driver(
      backend.BackendDriver(
        reap_expired_leases: fn(_, _, _, _) {
          Ok(backend.ReapStats(requeued: 0, failed: 0))
        },
        claim_due: fn(_) { Ok([raw]) },
        complete_leased: fn(id, tok, fin) {
          process.send(resolved, #("complete", id, tok, fin, ""))
          Ok(backend.Applied)
        },
        release_leased: fn(id, tok, run_at, rsn) {
          process.send(resolved, #(
            "release",
            id,
            tok,
            run_at,
            kagura.error_reason_to_string(rsn),
          ))
          Ok(backend.Applied)
        },
        retry_leased: fn(id, tok, run_at, rsn) {
          process.send(resolved, #(
            "retry",
            id,
            tok,
            run_at,
            kagura.error_reason_to_string(rsn),
          ))
          Ok(backend.Applied)
        },
        fail_leased: fn(id, tok, failed_at, rsn) {
          process.send(resolved, #(
            "fail",
            id,
            tok,
            failed_at,
            kagura.error_reason_to_string(rsn),
          ))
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
  }

  let claim_env = fn(b: backend.KaguraBackend) {
    let assert Ok([env]) =
      b.claim_due(backend.ClaimQuery(
        topic: topic,
        now: ts(10),
        lease_until: ts(40),
        limit: lim,
        active_partitions: dict.new(),
        per_node_partition_cap: None,
        max_supported_schema_version: 1,
      ))
    env
  }

  // 1. Delivered -> complete
  let b1 = make_backend(1, 3, 0, 2)
  let env1 = claim_env(b1)
  let p1 =
    backend.plan_handler_resolution(
      env1.lease,
      kagura.Delivered,
      backoff,
      ts(15),
      0,
    )
  assert b1.resolve(p1) == Ok(backend.Applied)
  assert process.receive(resolved, within: 0)
    == Ok(#("complete", jid, 7, ts(15), ""))

  // 2. RetryableFailure with attempt < max_attempts & huge Retry-After -> clamped to max_seconds (60)
  let assert Ok(huge_delay) = kagura.delay_seconds(86_400)
  let p2 =
    backend.plan_handler_resolution(
      env1.lease,
      kagura.RetryableFailure(kagura.error_reason("http_429"), Some(huge_delay)),
      backoff,
      ts(15),
      0,
    )
  assert b1.resolve(p2) == Ok(backend.Applied)
  assert process.receive(resolved, within: 0)
    == Ok(#("retry", jid, 7, ts(75), "http_429"))

  // 3. RetryableFailure at attempt == max_attempts -> DLQ fail (never retry!)
  let b3 = make_backend(3, 3, 0, 2)
  let env3 = claim_env(b3)
  let p3 =
    backend.plan_handler_resolution(
      env3.lease,
      kagura.RetryableFailure(kagura.error_reason("http_503"), None),
      backoff,
      ts(20),
      0,
    )
  assert b3.resolve(p3) == Ok(backend.Applied)
  assert process.receive(resolved, within: 0)
    == Ok(#("fail", jid, 7, ts(20), "http_503"))

  // 4. Released when releases == max_releases AND attempt < max_attempts -> retry
  let b4 = make_backend(1, 3, 2, 2)
  let env4 = claim_env(b4)
  let p4 =
    backend.plan_pre_handler_release(
      env4.lease,
      kagura.error_reason("draining"),
      backoff,
      ts(20),
      0,
    )
  assert b4.resolve(p4) == Ok(backend.Applied)
  let assert Ok(#("retry", _, 7, _, "draining")) =
    process.receive(resolved, within: 0)

  // 5. Released when releases == max_releases AND attempt == max_attempts -> DLQ fail (NEVER retry!)
  let b5 = make_backend(3, 3, 2, 2)
  let env5 = claim_env(b5)
  let p5 =
    backend.plan_pre_handler_release(
      env5.lease,
      kagura.error_reason("draining"),
      backoff,
      ts(20),
      0,
    )
  assert b5.resolve(p5) == Ok(backend.Applied)
  assert process.receive(resolved, within: 0)
    == Ok(#("fail", jid, 7, ts(20), "draining"))

  // 6. Released when releases < max_releases -> release
  let b6 = make_backend(3, 3, 1, 2)
  let env6 = claim_env(b6)
  let p6 =
    backend.plan_pre_handler_release(
      env6.lease,
      kagura.error_reason("draining"),
      backoff,
      ts(20),
      0,
    )
  assert b6.resolve(p6) == Ok(backend.Applied)
  let assert Ok(#("release", _, 7, _, "draining")) =
    process.receive(resolved, within: 0)

  // 7. Corrupt payload -> immediate DLQ fail even at attempt 1
  let p7 =
    backend.plan_corrupt_payload_failure(
      env1.lease,
      kagura.error_reason("bad_json"),
      ts(25),
    )
  assert b1.resolve(p7) == Ok(backend.Applied)
  assert process.receive(resolved, within: 0)
    == Ok(#("fail", jid, 7, ts(25), "bad_json"))
}

pub fn retention_bounds_test() {
  let assert Ok(r) =
    kagura.new_retention(finished_seconds: 0, failed_seconds: 600)
  assert kagura.retention_finished_seconds(r) == 0
  assert kagura.retention_failed_seconds(r) == 600
  assert kagura.new_retention(finished_seconds: -1, failed_seconds: 1)
    == Error(kagura.InvalidRetention(-1, 1))
  let over = kagura.max_delay_seconds + 1
  assert kagura.new_retention(finished_seconds: 1, failed_seconds: over)
    == Error(kagura.InvalidRetention(1, over))
}
