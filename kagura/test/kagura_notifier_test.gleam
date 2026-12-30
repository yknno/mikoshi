import envoy
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/option.{Some}
import gleam/otp/actor
import gleam/string
import kagura
import kagura/notifier
import pog

fn emit_topic(
  notify: fn(kagura.CommittedSignal) -> Nil,
  topic: kagura.TopicName,
) -> Nil {
  let assert Ok(Nil) =
    kagura.run_autocommit_notify(
      execute: fn() { Ok(#(Nil, [topic])) },
      notify_committed: notify,
    )
  Nil
}

pub fn local_notifier_fanout_and_dead_subscriber_cleanup_test() {
  let assert Ok(started) = notifier.start_local_notifier()
  let port = notifier.local_port(started.data)
  let assert Ok(t1) = kagura.new_topic_name("topic.one")
  let assert Ok(t2) = kagura.new_topic_name("topic.two")

  let s1 = process.new_subject()
  let sub1 = port.subscribe(t1, s1)
  let s2 = process.new_subject()
  let _sub2 = port.subscribe(t2, s2)

  emit_topic(port.notify, t1)
  assert process.receive(s1, within: 200) == Ok(notifier.WakeUp(t1))
  assert process.receive(s2, within: 50) == Error(Nil)

  // Spawn a short-lived subscriber that exits; notifier must clean it up cleanly
  let done = process.new_subject()
  let _ =
    process.spawn(fn() {
      let tmp = process.new_subject()
      let _ = port.subscribe(t1, tmp)
      process.send(done, Nil)
    })
  let assert Ok(Nil) = process.receive(done, within: 500)
  process.sleep(50)

  // Remaining subscriber still receives notifications before unsubscribe
  emit_topic(port.notify, t1)
  assert process.receive(s1, within: 200) == Ok(notifier.WakeUp(t1))

  port.unsubscribe(sub1)
  emit_topic(port.notify, t1)
  assert process.receive(s1, within: 50) == Error(Nil)

  notifier.stop_local_notifier(started.data)
}

pub fn erlang_pg_notifier_bridge_test() {
  let assert Ok(started) =
    notifier.start_erlang_pg_notifier("kagura_test_pg_scope")
  let port = notifier.erlang_pg_port(started.data)
  let assert Ok(t1) = kagura.new_topic_name("pg.bridge.test")
  let s1 = process.new_subject()
  let sub1 = port.subscribe(t1, s1)

  emit_topic(port.notify, t1)
  assert process.receive(s1, within: 500) == Ok(notifier.WakeUp(t1))

  port.unsubscribe(sub1)
  notifier.stop_erlang_pg_notifier(started.data)
}

pub fn direct_pg_config_tls_and_secret_redaction_test() {
  // Remote hosts MUST use TLS (SslVerified)
  let assert Error(msg) =
    notifier.direct_pg_config_from_url(
      "postgres://secretuser:secretpass@db.example.com:5432/app?sslmode=disable",
    )
  // Credentials must never leak in error strings
  assert !string.contains(msg, "secretpass")
  assert !string.contains(msg, "secretuser")

  // Remote host default enables TLS verified
  let assert Ok(cfg_remote) =
    notifier.direct_pg_config_from_url(
      "postgres://user:pass@db.example.com:5432/app",
    )
  assert notifier.direct_pg_ssl_mode(cfg_remote) == notifier.SslVerified

  // Loopback allows default disabled TLS and application_name is decoded exactly once.
  let assert Ok(cfg_local) =
    notifier.direct_pg_config_from_url(
      "postgres://mikoshi:mikoshi@127.0.0.1:5432/mikoshi?application_name=app%2520name",
    )
  assert notifier.direct_pg_ssl_mode(cfg_local) == notifier.SslDisabled
  assert notifier.direct_pg_application_name(cfg_local) == Some("app%20name")
}

pub fn postgres_notifier_live_notify_and_reconnect_catchup_test() {
  case envoy.get("KAGURA_TEST_DATABASE_URL") {
    Error(Nil) -> Nil
    Ok(url) -> {
      let assert Ok(base_cfg) = notifier.direct_pg_config_from_url(url)
      let direct_cfg =
        notifier.direct_pg_with_app_name(
          base_cfg,
          Some("kagura_pg_listener_test"),
        )
      let pool_name = process.new_name("kagura_notifier_test_pool")
      let assert Ok(pog_cfg) =
        notifier.pog_config_from_direct(pool_name, base_cfg, 2)
      let assert Ok(pool_started) = pog.start(pog_cfg)
      let pool_conn = pog.named_connection(pool_name)

      let assert Ok(pg_notifier_started) =
        notifier.start_postgres_notifier(direct_cfg, pool_conn)
      let port = notifier.postgres_port(pg_notifier_started.data)

      let assert Ok(topic) = kagura.new_topic_name("live.pg.notify")
      let sub_chan = process.new_subject()
      let sub = port.subscribe(topic, sub_chan)

      // Allow initial LISTEN to establish
      process.sleep(200)

      emit_topic(port.notify, topic)
      assert process.receive(sub_chan, within: 2000)
        == Ok(notifier.WakeUp(topic))

      // Force-terminate the LISTEN backend in PostgreSQL and verify auto-reconnect sends CatchUpAll!
      let _ =
        pog.query(
          "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'kagura_pg_listener_test' AND pid <> pg_backend_pid()",
        )
        |> pog.execute(pool_conn)
      assert process.receive(sub_chan, within: 3000) == Ok(notifier.CatchUpAll)

      // Verify notifications still flow after reconnect
      emit_topic(port.notify, topic)
      assert process.receive(sub_chan, within: 2000)
        == Ok(notifier.WakeUp(topic))

      port.unsubscribe(sub)
      notifier.stop_postgres_notifier(pg_notifier_started.data)

      // Killing a second PgNotifier abruptly (bypassing stop_postgres_notifier)
      // must terminate its linked pg_listener and close the direct PG connection.
      let crash_cfg =
        notifier.direct_pg_with_app_name(
          base_cfg,
          Some("kagura_pg_listener_crash_test"),
        )
      let assert Ok(crash_started) =
        notifier.start_postgres_notifier(crash_cfg, pool_conn)
      process.sleep(200)
      process.unlink(crash_started.pid)
      process.kill(crash_started.pid)
      process.sleep(250)
      let assert Ok(returned) =
        pog.query(
          "SELECT COUNT(*)::bigint FROM pg_stat_activity WHERE application_name = 'kagura_pg_listener_crash_test'",
        )
        |> pog.returning(decode_single_int())
        |> pog.execute(pool_conn)
      assert returned.rows == [0]

      process.unlink(pool_started.pid)
      process.kill(pool_started.pid)
    }
  }
}

fn decode_single_int() {
  decode.at([0], decode.int)
}

pub fn erlang_pg_notifier_validates_scope_name_test() {
  let bad_scopes = [
    "",
    "bad scope",
    "Upper",
    "1start",
    string.repeat("a", 129),
  ]
  bad_scopes
  |> list_each_notifier_bad(fn(scope) {
    assert notifier.start_erlang_pg_notifier(scope)
      == Error(actor.InitFailed("invalid_pg_scope_name"))
  })

  let assert Ok(started) =
    notifier.start_erlang_pg_notifier("kagura_valid_scope_01")
  notifier.stop_erlang_pg_notifier(started.data)
}

fn list_each_notifier_bad(items: List(String), f: fn(String) -> Nil) -> Nil {
  case items {
    [] -> Nil
    [head, ..tail] -> {
      f(head)
      list_each_notifier_bad(tail, f)
    }
  }
}
