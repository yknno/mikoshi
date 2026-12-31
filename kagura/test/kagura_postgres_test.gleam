import envoy
import exception
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/set
import gleam/string
import kagura
import kagura/backend
import kagura/memory
import kagura/notifier
import kagura/postgres
import kagura/postgres/schema
import kagura_test_support
import mikoshi_kernel
import pog

fn ts(n: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(n)
  t
}

fn with_pg(f: fn(pog.Connection) -> Nil) -> Nil {
  case envoy.get("KAGURA_TEST_DATABASE_URL") {
    Error(Nil) -> Nil
    Ok(url) -> {
      let assert Ok(direct_cfg) = notifier.direct_pg_config_from_url(url)
      let pool_name = process.new_name("kagura_pg_test_pool")
      let assert Ok(pog_cfg) =
        notifier.pog_config_from_direct(pool_name, direct_cfg, 12)
      let assert Ok(started) = pog.start(pog_cfg)
      let conn = pog.named_connection(pool_name)
      let assert Ok(Nil) = schema.migrate(conn)
      let assert Ok(Nil) = schema.truncate_all(conn)
      f(conn)
      kagura_test_support.shutdown(started.pid)
      Nil
    }
  }
}

fn make_topic(
  name_str: String,
  max_attempts: Int,
  priority_val: Int,
) -> kagura.Topic(#(String, String)) {
  let assert Ok(name) = kagura.new_topic_name(name_str)
  let assert Ok(budget) =
    kagura.new_retry_budget(max_attempts: max_attempts, max_releases: 2)
  let assert Ok(prio) = kagura.new_priority(priority_val)
  let assert Ok(retention) =
    kagura.new_retention(finished_seconds: 60, failed_seconds: 600)
  kagura.new_topic(
    name: name,
    codec: kagura.codec_v1(
      encode: fn(pair: #(String, String)) {
        json.object([#("p", json.string(pair.0)), #("k", json.string(pair.1))])
      },
      decode: {
        use p <- decode.field("p", decode.string)
        use k <- decode.field("k", decode.string)
        decode.success(#(p, k))
      },
    ),
    budget: budget,
    retention: retention,
    priority: prio,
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

pub fn postgres_8_way_concurrent_claim_zero_duplicates_test() {
  use conn <- with_pg
  let b = postgres.new_backend(conn)
  let topic = make_topic("pg.conc", 3, 0)
  let tn = kagura.topic_name(topic)
  let items =
    range(1, 64)
    |> list.map(fn(i) {
      #("p" <> int.to_string(i % 4), "k-" <> int.to_string(i))
    })
  let assert Ok(#(inserted, _)) =
    b.run_tx(fn(tx) {
      let assert Ok(#(receipt, sig)) =
        kagura.enqueue_all(tx, topic, items, ts(100))
      Ok(#(kagura.receipt_inserted_count(receipt), sig))
    })
  assert inserted == 64

  let results = process.new_subject()
  let assert Ok(lim8) = kagura.new_positive_limit(8)
  list.each(range(1, 8), fn(_) {
    let _ =
      process.spawn(fn() {
        let assert Ok(claimed) =
          b.claim_due(backend.ClaimQuery(
            topic: tn,
            now: ts(100),
            lease_until: ts(160),
            limit: lim8,
            active_partitions: dict.new(),
            per_node_partition_cap: None,
            max_supported_schema_version: 1,
          ))
        process.send(
          results,
          list.map(claimed, fn(e) {
            kagura.job_id_to_int(backend.lease_job_id(e.lease))
          }),
        )
      })
  })
  let all_ids = collect_lists(results, 8, [])
  assert list.length(all_ids) == 64
  assert set.size(set.from_list(all_ids)) == 64
}

pub fn postgres_lateral_fair_share_zero_starvation_test() {
  use conn <- with_pg
  let b = postgres.new_backend(conn)
  let topic = make_topic("pg.fair", 3, 0)
  let tn = kagura.topic_name(topic)
  // Enqueue 12 jobs in ONE hot tenant "hot"
  let items =
    range(1, 12)
    |> list.map(fn(i) { #("hot", "hk-" <> int.to_string(i)) })
  let assert Ok(#(12, _)) =
    b.run_tx(fn(tx) {
      let assert Ok(#(r, sig)) = kagura.enqueue_all(tx, topic, items, ts(100))
      Ok(#(kagura.receipt_inserted_count(r), sig))
    })

  // 4 concurrent pods waking simultaneously with per_node_partition_cap = 2!
  // With old WindowAgg CTE, pods 2..4 starved and got 0 jobs.
  // With LATERAL ... FOR UPDATE SKIP LOCKED, all 4 pods MUST claim 2 distinct jobs each (= 8 total)!
  let assert Ok(cap2) = kagura.new_positive_limit(2)
  let assert Ok(lim4) = kagura.new_positive_limit(4)
  let results = process.new_subject()
  list.each(range(1, 4), fn(_) {
    let _ =
      process.spawn(fn() {
        let assert Ok(claimed) =
          b.claim_due(backend.ClaimQuery(
            topic: tn,
            now: ts(100),
            lease_until: ts(160),
            limit: lim4,
            active_partitions: dict.new(),
            per_node_partition_cap: Some(cap2),
            max_supported_schema_version: 1,
          ))
        process.send(
          results,
          list.map(claimed, fn(e) {
            kagura.job_id_to_int(backend.lease_job_id(e.lease))
          }),
        )
      })
  })
  let all_ids = collect_lists(results, 4, [])
  assert list.length(all_ids) == 8
  assert set.size(set.from_list(all_ids)) == 8
}

pub fn postgres_dedup_null_delay_lifeline_dlq_cursor_purge_health_test() {
  use conn <- with_pg
  let b = postgres.new_backend(conn)
  let topic = make_topic("pg.full", 2, 0)
  let tn = kagura.topic_name(topic)
  let backoff = backend.default_backoff_policy()
  let assert Ok(lim10) = kagura.new_positive_limit(10)
  let assert Ok(lim1) = kagura.new_positive_limit(1)
  let assert Ok(delay60) = kagura.delay_seconds(60)

  // Immediate batch with duplicates + 2 NULL dedup keys
  let assert Ok(#(4, _)) =
    b.run_tx(fn(tx) {
      let assert Ok(#(r, sig)) =
        kagura.enqueue_all(
          tx,
          topic,
          [#("a", "k1"), #("a", "k1"), #("a", "k2"), #("b", ""), #("b", "")],
          ts(100),
        )
      Ok(#(kagura.receipt_inserted_count(r), sig))
    })

  // Delayed job (run_at = 160) must NOT be claimed at ts(100)
  let assert Ok(#(1, _)) =
    b.run_tx(fn(tx) {
      let assert Ok(#(r, sig)) =
        kagura.enqueue_delayed(tx, topic, #("b", "delayed"), ts(100), delay60)
      Ok(#(kagura.receipt_inserted_count(r), sig))
    })

  // Health shows 5 ready_total, 4 ready_due
  let assert Ok(h0) = b.inspect_health(Some(tn), ts(100))
  assert h0.ready_total == 5
  assert h0.ready_due == 4

  let assert Ok(claimed) =
    b.claim_due(backend.ClaimQuery(
      topic: tn,
      now: ts(100),
      lease_until: ts(130),
      limit: lim10,
      active_partitions: dict.new(),
      per_node_partition_cap: None,
      max_supported_schema_version: 1,
    ))
  assert list.length(claimed) == 4
  let assert [e1, e2, e3, e4] = claimed

  // Complete e1
  assert b.resolve(backend.plan_handler_resolution(
      e1.lease,
      kagura.Delivered,
      backoff,
      ts(105),
      0,
    ))
    == Ok(backend.Applied)
  assert b.resolve(backend.plan_handler_resolution(
      e1.lease,
      kagura.Delivered,
      backoff,
      ts(105),
      0,
    ))
    == Ok(backend.StaleLeaseIgnored)

  // Retry e2 (attempt 1/2 -> ready with last_error "http_503")
  assert b.resolve(backend.plan_handler_resolution(
      e2.lease,
      kagura.RetryableFailure(kagura.error_reason("http_503"), None),
      backoff,
      ts(105),
      0,
    ))
    == Ok(backend.Applied)

  // Permanent fail e3 & e4 into DLQ
  assert b.resolve(backend.plan_handler_resolution(
      e3.lease,
      kagura.PermanentFailure(kagura.error_reason("http_400")),
      backoff,
      ts(106),
      0,
    ))
    == Ok(backend.Applied)
  assert b.resolve(backend.plan_handler_resolution(
      e4.lease,
      kagura.PermanentFailure(kagura.error_reason("http_410")),
      backoff,
      ts(107),
      0,
    ))
    == Ok(backend.Applied)

  // Keyset pagination on list_failed
  let assert Ok([first_dlq]) = b.list_failed(Some(tn), lim1, None)
  let assert Ok([second_dlq]) =
    b.list_failed(
      Some(tn),
      lim1,
      Some(backend.FailedCursor(first_dlq.failed_at, first_dlq.job_id)),
    )
  assert first_dlq.job_id != second_dlq.job_id

  // Replay first_dlq clears last_error and returns topic name
  let assert Ok(#(1, [replayed_topic])) =
    b.replay_failed([first_dlq.job_id], ts(110))
  assert replayed_topic == tn
  let assert Ok([#(_)]) = case
    pog.query("SELECT last_error FROM kagura_executions WHERE job_id = $1")
    |> pog.parameter(pog.int(kagura.job_id_to_int(first_dlq.job_id)))
    |> pog.returning(decode.at([0], decode.optional(decode.string)))
    |> pog.execute(conn)
  {
    Ok(pog.Returned(rows: [None], ..)) -> Ok([#(Nil)])
    other ->
      panic as {
        "expected NULL last_error, got: "
        <> json.to_string(json.string(string_of(other)))
      }
  }

  // Discard second_dlq
  let assert Ok(1) = b.discard_failed([second_dlq.job_id])

  // Re-claim e2 (attempt 2/2) and expire lease -> Lifeline overwrites last_error!
  let assert Ok(reclaimed) =
    b.claim_due(backend.ClaimQuery(
      topic: tn,
      now: ts(1000),
      lease_until: ts(1030),
      limit: lim10,
      active_partitions: dict.new(),
      per_node_partition_cap: None,
      max_supported_schema_version: 1,
    ))
  let assert Ok(e2_lease) =
    list.find_map(reclaimed, fn(env) {
      case backend.lease_job_id(env.lease) == backend.lease_job_id(e2.lease) {
        True -> Ok(env.lease)
        False -> Error(Nil)
      }
    })
  assert backend.lease_attempt(e2_lease) == 2
  let assert Ok(reap) = b.reap_expired_leases(tn, ts(1030), ts(1035), lim10)
  assert reap.failed == 1
  let assert Ok([expired_dlq]) = b.list_failed(Some(tn), lim10, None)
  assert kagura.error_reason_to_string(expired_dlq.last_error)
    == "lease_expired_max_attempts_reached"

  // Chunked purge removes finished e1
  let assert Ok(backend.PurgeCompleted(counts)) =
    b.purge_chunk(kagura.topic_name(topic), ts(2000), ts(500), lim10)
  assert counts.finished_jobs_deleted == 1

  // Atomic recurring slot tx
  let assert Ok(tk) = kagura.new_task_key("pg.rec")
  let assert Ok(n1) = kagura.new_node_id("pod-1")
  let assert Ok(#(True, False, _)) =
    backend.run_recurring_tx(b, tk, ts(1000), n1, ts(1001), fn(tx, now) {
      let assert Ok(#(_, sig)) =
        kagura.enqueue(tx, topic, #("r", "slot-1"), now)
      Ok(#(False, sig))
    })
  let assert Ok(#(False, False, _)) =
    backend.run_recurring_tx(b, tk, ts(1000), n1, ts(1002), fn(_tx, _now) {
      Ok(#(False, kagura.no_signal()))
    })
  Nil
}

fn collect_lists(
  sub: process.Subject(List(Int)),
  remaining: Int,
  acc: List(Int),
) -> List(Int) {
  case remaining <= 0 {
    True -> acc
    False -> {
      let assert Ok(batch) = process.receive(sub, within: 5000)
      collect_lists(sub, remaining - 1, list.append(acc, batch))
    }
  }
}

fn string_of(x: a) -> String {
  let _ = x
  "unexpected"
}

fn range(from: Int, to: Int) -> List(Int) {
  do_range(from, to, [])
}

fn do_range(cur: Int, to: Int, acc: List(Int)) -> List(Int) {
  case cur > to {
    True -> list.reverse(acc)
    False -> do_range(cur + 1, to, [cur, ..acc])
  }
}

pub fn postgres_purge_is_scoped_to_one_topic_test() {
  use conn <- with_pg()
  let b = postgres.new_backend(conn)

  let mine = make_topic("iso.mine", 2, 100)
  let other = make_topic("iso.other", 2, 100)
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
  Nil
}

/// `hot` holds the oldest 400 jobs. `cold` other partitions, with two jobs
/// each, wait behind it.
fn hot_then_cold(cold: Int) -> List(#(Int, List(#(String, String)))) {
  let keyed = fn(prefix, n, part) {
    list.map(range(1, n), fn(i) {
      #(part(i), prefix <> "-" <> int.to_string(i))
    })
  }
  [
    #(100, keyed("h", 400, fn(_) { "hot" })),
    #(200, keyed("c", cold * 2, fn(i) { "cold-" <> int.to_string(i % cold) })),
  ]
}

fn enqueue_groups(
  b: backend.KaguraBackend,
  topic: kagura.Topic(#(String, String)),
  groups: List(#(Int, List(#(String, String)))),
) -> Nil {
  list.each(groups, fn(group) {
    list.each(list.sized_chunk(group.1, 500), fn(items) {
      let assert Ok(_) =
        b.run_tx(fn(tx) {
          let assert Ok(#(r, sig)) =
            kagura.enqueue_all(tx, topic, items, ts(group.0))
          Ok(#(kagura.receipt_inserted_count(r), sig))
        })
    })
  })
}

fn capped_query(
  topic: kagura.Topic(#(String, String)),
  limit: Int,
  active: List(#(String, Int)),
) -> backend.ClaimQuery {
  let assert Ok(limit) = kagura.new_positive_limit(limit)
  let assert Ok(cap) = kagura.new_positive_limit(4)
  backend.ClaimQuery(
    topic: kagura.topic_name(topic),
    now: ts(300),
    lease_until: ts(360),
    limit: limit,
    active_partitions: active
      |> list.map(fn(pair) {
        let assert Ok(key) = kagura.new_partition_key(pair.0)
        #(key, pair.1)
      })
      |> dict.from_list,
    per_node_partition_cap: Some(cap),
    max_supported_schema_version: 1,
  )
}

pub fn postgres_capped_claim_picks_same_jobs_as_memory_test() {
  use conn <- with_pg
  let pg = postgres.new_backend(conn)
  let assert Ok(store) = memory.start()
  let mem = memory.backend(store.data)
  let claimed_keys = fn(b: backend.KaguraBackend, query) {
    let assert Ok(claimed) = b.claim_due(query)
    list.filter_map(claimed, fn(e) {
      option.to_result(option.map(e.dedup_key, kagura.dedup_key_to_string), Nil)
    })
    |> list.sort(string.compare)
  }
  // 0 cold partitions: nothing but the saturated one. 20: found by hopping
  // over partitions. 1100: more partitions than the hop limit.
  list.each([0, 20, 1100], fn(cold) {
    let topic = make_topic("pg.parity." <> int.to_string(cold), 3, 0)
    let groups = hot_then_cold(cold)
    enqueue_groups(pg, topic, groups)
    enqueue_groups(mem, topic, groups)
    list.each(
      [
        #(1, []),
        #(10, []),
        #(1, [#("hot", 4)]),
        #(10, [#("hot", 3), #("cold-1", 4)]),
        #(30, [#("hot", 4)]),
      ],
      fn(step) {
        let query = capped_query(topic, step.0, step.1)
        assert claimed_keys(pg, query) == claimed_keys(mem, query)
      },
    )
  })
  memory.stop(store.data)
}

pub fn postgres_claim_cost_does_not_grow_with_backlog_test() {
  use conn <- with_pg
  let topic = make_topic("pg.cost", 3, 0)
  let spread =
    list.map(range(1, 3000), fn(i) {
      #("cold-" <> int.to_string(i % 20), "s-" <> int.to_string(i))
    })
  let uncapped =
    backend.ClaimQuery(
      ..capped_query(topic, 1, []),
      per_node_partition_cap: None,
    )
  [
    #([#(100, spread)], capped_query(topic, 1, [#("cold-1", 3)])),
    #([#(100, spread)], uncapped),
    #(
      [
        #(100, list.map(spread, fn(item) { #("hot", item.1) })),
        ..list.drop(hot_then_cold(20), 1)
      ],
      capped_query(topic, 1, [#("hot", 4)]),
    ),
  ]
  |> list.each(fn(scenario) {
    let assert Ok(Nil) = schema.truncate_all(conn)
    enqueue_groups(postgres.new_backend(conn), topic, scenario.0)
    let assert Ok(_) =
      pog.query("ANALYZE kagura_jobs, kagura_executions") |> pog.execute(conn)
    // Both plan types must stay cheap: pooled connections reuse statements.
    list.each(["force_custom_plan", "force_generic_plan"], fn(mode) {
      let assert Ok(read) =
        pog.transaction(conn, fn(tx) {
          let assert Ok(_) =
            pog.query("SET LOCAL plan_cache_mode = " <> mode)
            |> pog.execute(tx)
          let before = rows_read(tx)
          let assert Ok([_]) = postgres.new_backend(tx).claim_due(scenario.1)
          Ok(rows_read(tx) - before)
        })
      // The backlog is 3000 jobs or more.
      assert read < 500
    })
  })
}

/// Rows of the `kagura` tables this transaction has read so far.
fn rows_read(tx: pog.Connection) -> Int {
  let assert Ok(pog.Returned(rows: [read], ..)) =
    pog.query(
      "SELECT SUM(seq_tup_read + COALESCE(idx_tup_fetch, 0))::bigint
      FROM pg_stat_xact_user_tables
      WHERE relname IN ('kagura_jobs', 'kagura_executions')",
    )
    |> pog.returning(decode.at([0], decode.int))
    |> pog.execute(tx)
  read
}

pub fn postgres_list_failed_global_and_topic_cursor_plan_test() {
  use conn <- with_pg
  let b = postgres.new_backend(conn)
  let topic_a = make_topic("pg.dlq.a", 1, 0)
  let topic_b = make_topic("pg.dlq.b", 1, 0)
  let backoff = backend.default_backoff_policy()
  let assert Ok(lim10) = kagura.new_positive_limit(10)
  let assert Ok(lim500) = kagura.new_positive_limit(500)

  // Seed 250 failed jobs per topic (500 total) so planner has meaningful stats.
  list.each([#(topic_a, 100), #(topic_b, 200)], fn(pair) {
    let #(topic, base_ts) = pair
    let items =
      range(1, 250)
      |> list.map(fn(i) {
        #("p" <> int.to_string(i % 5), "f-" <> int.to_string(i))
      })
    enqueue_groups(b, topic, [#(base_ts, items)])
    let assert Ok(claimed) =
      b.claim_due(backend.ClaimQuery(
        topic: kagura.topic_name(topic),
        now: ts(base_ts),
        lease_until: ts(base_ts + 60),
        limit: lim500,
        active_partitions: dict.new(),
        per_node_partition_cap: None,
        max_supported_schema_version: 1,
      ))
    assert list.length(claimed) == 250
    list.index_map(claimed, fn(env, idx) {
      let assert Ok(backend.Applied) =
        b.resolve(backend.plan_handler_resolution(
          env.lease,
          kagura.PermanentFailure(kagura.error_reason("err")),
          backoff,
          ts(base_ts + idx / 10),
          0,
        ))
      Nil
    })
  })
  let assert Ok(_) =
    pog.query("ANALYZE kagura_jobs, kagura_executions") |> pog.execute(conn)

  // Verify both global (None) and topic-scoped (Some) cursor pagination under both plan modes.
  let filters = [None, Some(kagura.topic_name(topic_a))]
  list.each(filters, fn(filter) {
    let expected_total = case filter {
      None -> 500
      Some(_) -> 250
    }
    list.each(["force_custom_plan", "force_generic_plan"], fn(mode) {
      let assert Ok(#(ids, max_rows_read)) =
        pog.transaction(conn, fn(tx) {
          let assert Ok(_) =
            pog.query("SET LOCAL plan_cache_mode = " <> mode)
            |> pog.execute(tx)
          let tx_b = postgres.new_backend(tx)
          let before1 = rows_read(tx)
          let assert Ok(page1) = tx_b.list_failed(filter, lim10, None)
          let r1 = rows_read(tx) - before1
          assert list.length(page1) == 10
          let assert Ok(last1) = list.last(page1)
          let before2 = rows_read(tx)
          let assert Ok(page2) =
            tx_b.list_failed(
              filter,
              lim10,
              Some(backend.FailedCursor(last1.failed_at, last1.job_id)),
            )
          let r2 = rows_read(tx) - before2
          assert list.length(page2) == 10
          let p1_ids = list.map(page1, fn(j) { kagura.job_id_to_int(j.job_id) })
          let p2_ids = list.map(page2, fn(j) { kagura.job_id_to_int(j.job_id) })
          Ok(#(list.append(p1_ids, p2_ids), int.max(r1, r2)))
        })
      assert set.size(set.from_list(ids)) == 20
      // With 500 failed rows (or 250 per topic), fetching 10 via index stays well below full scan.
      assert max_rows_read < 100
      assert expected_total >= 250
    })
  })
}

pub fn postgres_tx_port_on_transient_fires_for_connection_unavailable_and_lock_timeout_test() {
  case envoy.get("KAGURA_TEST_DATABASE_URL") {
    Error(Nil) -> Nil
    Ok(url) -> {
      let assert Ok(direct_cfg) = notifier.direct_pg_config_from_url(url)
      let main_name = process.new_name("kagura_tr_main")
      let assert Ok(main_cfg) =
        notifier.pog_config_from_direct(main_name, direct_cfg, 2)
      let assert Ok(main_started) = pog.start(main_cfg)
      let main_conn = pog.named_connection(main_name)
      let assert Ok(Nil) = schema.migrate(main_conn)

      let assert Ok(tk) = kagura.new_task_key("tr.lock")
      let assert Ok(node) = kagura.new_node_id("pod-tr")

      // 1. SQLSTATE 55P03 (lock_timeout) triggers on_transient(TransientSqlState("55P03"))
      let held = process.new_subject()
      let lock_done = process.new_subject()
      let _ =
        process.spawn(fn() {
          let release = process.new_subject()
          let assert Ok(Nil) =
            pog.transaction(main_conn, fn(tx) {
              let assert Ok(_) =
                pog.query(
                  "LOCK TABLE kagura_recurring_slots IN ACCESS EXCLUSIVE MODE",
                )
                |> pog.execute(tx)
              process.send(held, release)
              let _ = process.receive(release, within: 5000)
              Ok(Nil)
            })
          process.send(lock_done, Nil)
        })
      let assert Ok(release) = process.receive(held, within: 2000)
      let seen_sqlstate = process.new_subject()
      let assert Ok(Nil) =
        pog.transaction(main_conn, fn(tx) {
          let assert Ok(_) =
            pog.query("SET LOCAL lock_timeout = '10ms'") |> pog.execute(tx)
          let port =
            postgres.tx_port_with_transient_hook(tx, fn(reason) {
              process.send(seen_sqlstate, reason)
            })
          let assert Error(kagura.BackendRetryable("pg_transient:55P03")) =
            port.try_claim_recurring_slot(tk, ts(100), node, ts(100))
          Ok(Nil)
        })
      process.send(release, Nil)
      let assert Ok(Nil) = process.receive(lock_done, within: 2000)
      assert process.receive(seen_sqlstate, within: 500)
        == Ok(postgres.TransientSqlState("55P03"))

      // 2. Pool exhaustion (ConnectionUnavailable) triggers on_transient(ConnectionUnavailable)
      let tiny_name = process.new_name("kagura_tr_tiny")
      let assert Ok(tiny_base) =
        notifier.pog_config_from_direct(tiny_name, direct_cfg, 1)
      let tiny_cfg =
        tiny_base
        |> pog.queue_target(10)
        |> pog.idle_interval(10)
      let assert Ok(tiny_started) = pog.start(tiny_cfg)
      let tiny_conn = pog.named_connection(tiny_name)
      let busy = process.new_subject()
      let busy_done = process.new_subject()
      let _ =
        process.spawn(fn() {
          let unbusy = process.new_subject()
          let assert Ok(Nil) =
            pog.transaction(tiny_conn, fn(_tx) {
              process.send(busy, unbusy)
              let _ = process.receive(unbusy, within: 5000)
              Ok(Nil)
            })
          process.send(busy_done, Nil)
        })
      let assert Ok(unbusy) = process.receive(busy, within: 2000)
      let seen_unavail = process.new_subject()
      let port_busy =
        postgres.tx_port_with_transient_hook(tiny_conn, fn(reason) {
          process.send(seen_unavail, reason)
        })
      let assert Error(kagura.BackendRetryable("connection_unavailable")) =
        port_busy.try_claim_recurring_slot(tk, ts(200), node, ts(200))
      process.send(unbusy, Nil)
      let assert Ok(Nil) = process.receive(busy_done, within: 2000)
      assert process.receive(seen_unavail, within: 500)
        == Ok(postgres.ConnectionUnavailable)

      kagura_test_support.shutdown(tiny_started.pid)
      kagura_test_support.shutdown(main_started.pid)
    }
  }
}

pub fn schema_versioned_migrations_locking_and_status_test() {
  case envoy.get("KAGURA_TEST_DATABASE_URL") {
    Error(Nil) -> Nil
    Ok(url) -> {
      let assert Ok(direct_cfg) = notifier.direct_pg_config_from_url(url)
      let pool_name = process.new_name("kagura_mig_test_pool")
      let assert Ok(pog_cfg) =
        notifier.pog_config_from_direct(pool_name, direct_cfg, 6)
      let assert Ok(started) = pog.start(pog_cfg)
      use <- exception.defer(fn() { kagura_test_support.shutdown(started.pid) })
      let conn = pog.named_connection(pool_name)
      use <- exception.defer(fn() {
        let _ =
          pog.query("DROP TABLE IF EXISTS kagura_schema_migrations")
          |> pog.execute(conn)
        let _ = schema.migrate(conn)
        Nil
      })

      // 1. Read-only migration_status before tracking table exists does not create it.
      let assert Ok(_) =
        pog.query("DROP TABLE IF EXISTS kagura_schema_migrations")
        |> pog.execute(conn)
      let assert Ok(status_before) = schema.migration_status(conn)
      assert status_before.applied == []
      assert list.map(status_before.pending, fn(m) { m.version }) == [1]
      let assert Ok(pog.Returned(rows: [table_exists], ..)) =
        pog.query("SELECT to_regclass('kagura_schema_migrations') IS NOT NULL")
        |> pog.returning(decode.at([0], decode.bool))
        |> pog.execute(conn)
      assert !table_exists

      // 2. Concurrent migrate() calls from 4 unlinked workers all succeed under advisory lock.
      let done_box = process.new_subject()
      list.each([1, 2, 3, 4], fn(_) {
        let _ =
          process.spawn_unlinked(fn() {
            process.send(done_box, schema.migrate(conn))
          })
        Nil
      })
      let results =
        list.map([1, 2, 3, 4], fn(_) {
          let assert Ok(res) = process.receive(done_box, within: 10_000)
          res
        })
      assert results == [Ok(Nil), Ok(Nil), Ok(Nil), Ok(Nil)]

      let assert Ok(status_after) = schema.migration_status(conn)
      assert status_after.pending == []
      let assert [applied_v1] = status_after.applied
      assert applied_v1.version == 1
      assert applied_v1.name == "initial_kagura_schema"
      assert applied_v1.applied_at_unix > 0

      // 2b. Verify advisory lock actually serializes a second caller via pg_locks.
      let adv_held = process.new_subject()
      let adv_done = process.new_subject()
      let _ =
        process.spawn_unlinked(fn() {
          let adv_release = process.new_subject()
          let assert Ok(Nil) =
            pog.transaction(conn, fn(tx) {
              let assert Ok(_) =
                pog.query(
                  "SELECT 1 FROM pg_advisory_xact_lock(hashtextextended('kagura:schema:migrate', 0))",
                )
                |> pog.returning(decode.at([0], decode.int))
                |> pog.execute(tx)
              process.send(adv_held, adv_release)
              let _ = process.receive(adv_release, within: 5000)
              Ok(Nil)
            })
          process.send(adv_done, Nil)
        })
      let assert Ok(adv_release) = process.receive(adv_held, within: 5000)
      let waiter_done = process.new_subject()
      let _ =
        process.spawn_unlinked(fn() {
          process.send(waiter_done, schema.migrate(conn))
        })
      assert wait_for_ungranted_advisory_lock(conn, 50)
      assert process.receive(waiter_done, within: 0) == Error(Nil)
      process.send(adv_release, Nil)
      assert process.receive(adv_done, within: 5000) == Ok(Nil)
      assert process.receive(waiter_done, within: 5000) == Ok(Ok(Nil))

      // 3. Already-applied migrate() completes while reader still holds AccessShareLock
      // on kagura_executions (proves it does not block on AccessExclusiveLock).
      let lock_held = process.new_subject()
      let reader_done = process.new_subject()
      let _ =
        process.spawn_unlinked(fn() {
          let release_lock = process.new_subject()
          let assert Ok(Nil) =
            pog.transaction(conn, fn(tx) {
              let assert Ok(_) =
                pog.query("SELECT count(*) FROM kagura_executions")
                |> pog.execute(tx)
              process.send(lock_held, release_lock)
              let _ = process.receive(release_lock, within: 5000)
              Ok(Nil)
            })
          process.send(reader_done, Nil)
        })
      let assert Ok(release_lock) = process.receive(lock_held, within: 5000)
      assert schema.migrate(conn) == Ok(Nil)
      assert process.receive(reader_done, within: 0) == Error(Nil)
      process.send(release_lock, Nil)
      let assert Ok(Nil) = process.receive(reader_done, within: 5000)

      // 4. truncate_all preserves kagura_schema_migrations.
      let assert Ok(Nil) = schema.truncate_all(conn)
      let assert Ok(status_post_trunc) = schema.migration_status(conn)
      assert list.length(status_post_trunc.applied) == 1
      assert status_post_trunc.pending == []

      // 5. Unknown future version is tolerated for rolling upgrades/rollbacks.
      let assert Ok(_) =
        pog.query(
          "INSERT INTO kagura_schema_migrations (version, name, applied_at)
           VALUES (999, 'future_kagura_migration', 1700000000)",
        )
        |> pog.execute(conn)
      assert schema.migrate(conn) == Ok(Nil)
      let assert Ok(status_future) = schema.migration_status(conn)
      assert list.map(status_future.applied, fn(a) { a.version }) == [1, 999]
      assert status_future.pending == []
      let assert Ok(_) =
        pog.query("DELETE FROM kagura_schema_migrations WHERE version = 999")
        |> pog.execute(conn)

      // 6. Name mismatch for a known version fails closed on both migrate and status.
      let assert Ok(_) =
        pog.query(
          "UPDATE kagura_schema_migrations SET name = 'tampered_name' WHERE version = 1",
        )
        |> pog.execute(conn)
      assert schema.migrate(conn)
        == Error(kagura.BackendFailure("migration_name_mismatch:v1"))
      assert schema.migration_status(conn)
        == Error(kagura.BackendFailure("migration_name_mismatch:v1"))
    }
  }
}

fn wait_for_ungranted_advisory_lock(
  conn: pog.Connection,
  remaining: Int,
) -> Bool {
  case remaining <= 0 {
    True -> False
    False -> {
      let assert Ok(pog.Returned(rows: [waiting], ..)) =
        pog.query(
          "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted)",
        )
        |> pog.returning(decode.at([0], decode.bool))
        |> pog.execute(conn)
      case waiting {
        True -> True
        False -> {
          process.sleep(20)
          wait_for_ungranted_advisory_lock(conn, remaining - 1)
        }
      }
    }
  }
}

pub fn schema_migrate_survives_lock_wait_beyond_5s_test() {
  case envoy.get("KAGURA_TEST_DATABASE_URL") {
    Error(Nil) -> Nil
    Ok(url) -> {
      let assert Ok(direct_cfg) = notifier.direct_pg_config_from_url(url)
      let pool_name = process.new_name("kagura_mig_5s_pool")
      let assert Ok(pog_cfg) =
        notifier.pog_config_from_direct(pool_name, direct_cfg, 3)
      let assert Ok(started) = pog.start(pog_cfg)
      use <- exception.defer(fn() { kagura_test_support.shutdown(started.pid) })
      let conn = pog.named_connection(pool_name)
      let assert Ok(Nil) = schema.migrate(conn)

      let adv_held = process.new_subject()
      let adv_done = process.new_subject()
      let _ =
        process.spawn_unlinked(fn() {
          let adv_release = process.new_subject()
          let assert Ok(Nil) =
            postgres.transaction_with_timeout(conn, 15_000, fn(tx) {
              let assert Ok(_) =
                pog.query(
                  "SELECT 1 FROM pg_advisory_xact_lock(hashtextextended('kagura:schema:migrate', 0))",
                )
                |> pog.returning(decode.at([0], decode.int))
                |> pog.execute(tx)
              process.send(adv_held, adv_release)
              let _ = process.receive(adv_release, within: 10_000)
              Ok(Nil)
            })
          process.send(adv_done, Nil)
        })
      let assert Ok(adv_release) = process.receive(adv_held, within: 5000)
      let waiter_done = process.new_subject()
      let _ =
        process.spawn_unlinked(fn() {
          process.send(waiter_done, schema.migrate(conn))
        })
      assert wait_for_ungranted_advisory_lock(conn, 50)
      // Hold lock longer than pgo_pool's hardcoded 5000ms default checkout deadline.
      process.sleep(5500)
      assert process.receive(waiter_done, within: 0) == Error(Nil)
      process.send(adv_release, Nil)
      assert process.receive(adv_done, within: 5000) == Ok(Nil)
      assert process.receive(waiter_done, within: 5000) == Ok(Ok(Nil))
    }
  }
}
