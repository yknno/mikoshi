import envoy
import exception
import gleam/bit_array
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/http.{
  Connect, Delete, Get, Head, Options, Other, Patch, Post, Put, Trace,
}
import gleam/http/request
import gleam/http/response
import gleam/httpc
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/otp/static_supervisor
import gleam/result
import gleam/set
import gleam/string
import kagura
import kagura/backend
import kagura/dispatcher
import kagura/memory
import kagura/notifier
import kagura/recurring
import kukuri/app
import kukuri/config
import kukuri/crypto/adapter
import kukuri/http/ops as http_ops
import kukuri/http/server as http_server
import kukuri/observability
import kukuri/port/bcl_client
import kukuri/port/bcl_topic
import kukuri/port/clock
import kukuri/port/store
import kukuri/postgres/schema as pg_schema
import kukuri/postgres/store as pg_store
import kukuri/runtime
import kukuri/usecase/types
import kukuri/worker/bcl_worker
import kukuri/worker/maintenance_worker
import kukuri_session
import mikoshi_kernel
import pog

@external(erlang, "os_signal_ffi", "stop_supervisor")
fn stop_supervisor_ffi(pid: process.Pid, timeout_ms: Int) -> Nil

fn iss(raw: String) -> mikoshi_kernel.IssuerUri {
  let assert Ok(u) = mikoshi_kernel.new_issuer_uri(raw)
  u
}

fn test_database_url() -> String {
  envoy.get("KUKURI_TEST_DATABASE_URL")
  |> result.lazy_or(fn() { envoy.get("DATABASE_URL") })
  |> result.unwrap(pg_store.default_database_url)
}

fn reset_test_db() -> Nil {
  let pool_name = process.new_name("kukuri_obs_test_reset")
  let assert Ok(pg_cfg) =
    pg_store.config_from_url(pool_name, test_database_url(), 1)
  let assert Ok(started) =
    static_supervisor.new(static_supervisor.OneForOne)
    |> static_supervisor.add(pog.supervised(pg_cfg))
    |> static_supervisor.start
  let pid = started.pid
  use <- exception.defer(fn() { stop_supervisor_ffi(pid, 5000) })
  let conn = pog.named_connection(pool_name)
  let assert Ok(Nil) = pg_store.wait_until_ready(conn, 5000)
  let assert Ok(Nil) = pg_schema.migrate(conn)
  let assert Ok(Nil) = pg_schema.truncate_all(conn)
  Nil
}

fn b64_32(byte: Int) -> String {
  let raw = <<
    byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte,
    byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte,
    byte, byte, byte, byte, byte, byte,
  >>
  assert bit_array.byte_size(raw) == 32
  adapter.base64url_encode(raw)
}

fn decode_str_field(body: String, field: String) -> String {
  let assert Ok(v) = json.parse(body, decode.at([field], decode.string))
  v
}

fn decode_int_field(body: String, field: String) -> Int {
  let assert Ok(v) = json.parse(body, decode.at([field], decode.int))
  v
}

fn collect_lines(
  subject: process.Subject(String),
  acc: List(String),
) -> List(String) {
  case process.receive(subject, within: 0) {
    Ok(line) -> collect_lines(subject, [line, ..acc])
    Error(Nil) -> list.reverse(acc)
  }
}

fn find_metric_value(body: String, prefix: String) -> Result(String, Nil) {
  body
  |> string.split("\n")
  |> list.find_map(fn(line) {
    case string.starts_with(line, prefix <> " ") {
      True -> Ok(string.drop_start(line, string.length(prefix) + 1))
      False -> Error(Nil)
    }
  })
}

fn role_label_str(role: observability.HttpRole) -> String {
  case role {
    observability.PublicRole -> "public"
    observability.InternalRole -> "internal"
    observability.OpsRole -> "ops"
  }
}

fn base_metric_family(sample_name: String) -> String {
  case string.ends_with(sample_name, "_bucket") {
    True -> string.drop_end(sample_name, 7)
    False ->
      case string.ends_with(sample_name, "_count") {
        True -> string.drop_end(sample_name, 6)
        False ->
          case string.ends_with(sample_name, "_sum") {
            True -> string.drop_end(sample_name, 4)
            False -> sample_name
          }
      }
  }
}

fn extract_sample_name(line: String) -> String {
  let before_space = case string.split_once(line, " ") {
    Ok(#(left, _)) -> left
    Error(Nil) -> line
  }
  case string.split_once(before_space, "{") {
    Ok(#(name, _)) -> name
    Error(Nil) -> before_space
  }
}

fn assert_prometheus_families_contiguous(body: String) -> Nil {
  let lines =
    body
    |> string.split("\n")
    |> list.filter(fn(l) { l != "" })
  let #(seen, _cur, _expect_type, _seen_type) =
    list.fold(lines, #(set.new(), None, None, False), fn(state, line) {
      let #(seen_families, cur_family, expect_type, seen_type) = state
      case string.starts_with(line, "# HELP ") {
        True -> {
          let rest = string.drop_start(line, 7)
          let assert Ok(#(name, _desc)) = string.split_once(rest, " ")
          assert !set.contains(seen_families, name)
          assert expect_type == None
          #(set.insert(seen_families, name), Some(name), Some(name), False)
        }
        False ->
          case string.starts_with(line, "# TYPE ") {
            True -> {
              let rest = string.drop_start(line, 7)
              let assert Ok(#(name, _kind)) = string.split_once(rest, " ")
              assert expect_type == Some(name)
              #(seen_families, Some(name), None, True)
            }
            False -> {
              assert seen_type
              let sample = extract_sample_name(line)
              let assert Some(fam) = cur_family
              assert sample == fam || base_metric_family(sample) == fam
              #(seen_families, cur_family, None, True)
            }
          }
      }
    })
  assert set.size(seen) > 0
  Nil
}

fn make_minimal_deps(issuer: mikoshi_kernel.IssuerUri) -> types.Deps {
  let c = adapter.default_crypto()
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(1_700_000_000)
  let assert Ok(kp) =
    adapter.jwe_aes256_gcm_key_protector(<<
      1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
      22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    >>)
  let assert Ok(deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: store.Store(
        run_transaction: fn(_) {
          Error(store.TransactionStoreError(store.StorageFailure("unused")))
        },
        run_read_transaction: fn(_) {
          Error(store.TransactionStoreError(store.StorageFailure("unused")))
        },
      ),
      clock: clock.Clock(now: fn() { t }),
      crypto: c,
      key_protector: kp,
    )
  deps
}

fn sample_bcl_job() -> kukuri_session.BackChannelLogoutJob {
  let assert Ok(sid) = mikoshi_kernel.new_session_id("sid-obs-1")
  let assert Ok(cid) = mikoshi_kernel.new_client_id("client-obs-1")
  let assert Ok(osid) = kukuri_session.new_oidc_sid("oidc-sid-obs-1")
  let assert Ok(sub) = mikoshi_kernel.new_subject("sub-obs-1")
  let assert Ok(uri) =
    mikoshi_kernel.new_backchannel_logout_uri("https://rp.example.com/logout")
  let assert Ok(ts) = mikoshi_kernel.timestamp_from_unix_seconds(1_700_000_000)
  kukuri_session.BackChannelLogoutJob(
    session_id: sid,
    oidc_sid: osid,
    subject: sub,
    client_id: cid,
    logout_uri: uri,
    triggered_at: ts,
    reason: kukuri_session.UserLogout,
  )
}

pub fn observability_route_classification_and_cardinality_safety_test() {
  let root_iss = iss("https://id.example.com")
  let pref_iss = iss("https://id.example.com/tenant1")

  assert observability.classify_http_route(root_iss, "/healthz") == "/healthz"
  assert observability.classify_http_route(root_iss, "/readyz") == "/readyz"
  assert observability.classify_http_route(root_iss, "/metrics") == "/metrics"
  assert observability.classify_http_route(
      root_iss,
      "/.well-known/openid-configuration",
    )
    == "/.well-known/openid-configuration"
  // RFC 8414 root and path-inserted forms.
  assert observability.classify_http_route(
      root_iss,
      "/.well-known/oauth-authorization-server",
    )
    == "/.well-known/oauth-authorization-server"
  assert observability.classify_http_route(
      pref_iss,
      "/.well-known/oauth-authorization-server/tenant1",
    )
    == "/.well-known/oauth-authorization-server"
  // Wrong prefix placement must NOT match RFC 8414 (404 in http/public.gleam).
  assert observability.classify_http_route(
      pref_iss,
      "/tenant1/.well-known/oauth-authorization-server",
    )
    == "other"
  assert observability.classify_http_route(root_iss, "/oauth/token")
    == "/oauth/token"
  assert observability.classify_http_route(
      root_iss,
      "/internal/queue/dlq/replay",
    )
    == "/internal/queue/dlq/replay"
  assert observability.classify_http_route(root_iss, "/internal/login/cancel")
    == "/internal/login/cancel"

  // Path-prefixed issuer maps cleanly to canonical low-cardinality routes.
  assert observability.classify_http_route(pref_iss, "/tenant1/oauth/token")
    == "/oauth/token"
  assert observability.classify_http_route(
      pref_iss,
      "/tenant1/internal/queue/health",
    )
    == "/internal/queue/health"
  assert observability.classify_http_route(pref_iss, "/metrics") == "/metrics"

  // Arbitrary / secret-bearing / malformed paths always collapse to "other".
  assert observability.classify_http_route(
      root_iss,
      "/oauth/unknown/secret-token-123",
    )
    == "other"
  assert observability.classify_http_route(pref_iss, "/oauth/token") == "other"
  assert observability.classify_http_route(root_iss, "/oauth//token") == "other"

  // Role-aware classification enforces strict cross-role isolation.
  assert observability.classify_http_route_for_role(
      observability.PublicRole,
      root_iss,
      "/.well-known/oauth-authorization-server",
    )
    == "/.well-known/oauth-authorization-server"
  assert observability.classify_http_route_for_role(
      observability.PublicRole,
      pref_iss,
      "/.well-known/oauth-authorization-server/tenant1",
    )
    == "/.well-known/oauth-authorization-server"
  assert observability.classify_http_route_for_role(
      observability.PublicRole,
      pref_iss,
      "/tenant1/.well-known/oauth-authorization-server",
    )
    == "other"
  assert observability.classify_http_route_for_role(
      observability.PublicRole,
      root_iss,
      "/healthz",
    )
    == "other"
  assert observability.classify_http_route_for_role(
      observability.PublicRole,
      root_iss,
      "/internal/keyring",
    )
    == "other"
  assert observability.classify_http_route_for_role(
      observability.InternalRole,
      root_iss,
      "/oauth/token",
    )
    == "other"
  assert observability.classify_http_route_for_role(
      observability.OpsRole,
      root_iss,
      "/oauth/token",
    )
    == "other"
  assert observability.classify_http_route_for_role(
      observability.OpsRole,
      root_iss,
      "/metrics",
    )
    == "/metrics"

  // Bijection check: all 47 (role, route) pairs are unique and round-trip cleanly.
  let all_pairs = observability.all_role_routes()
  assert list.length(all_pairs) == 47
  assert set.size(set.from_list(all_pairs)) == 47
  let obs = observability.noop()
  let m = observability.metrics(obs)
  list.each(all_pairs, fn(pair) {
    let #(role, route) = pair
    observability.record_http_request(m, role, route, 200, 1)
  })
  let rendered = observability.render_prometheus(m, False, [])
  let req_lines =
    rendered
    |> string.split("\n")
    |> list.filter(fn(l) {
      string.starts_with(l, "kukuri_http_requests_total{")
    })
  assert list.length(req_lines) == 47
  list.each(all_pairs, fn(pair) {
    let #(role, route) = pair
    let prefix =
      "kukuri_http_requests_total{role=\""
      <> role_label_str(role)
      <> "\",route=\""
      <> route
      <> "\",status_class=\"2xx\"}"
    assert find_metric_value(rendered, prefix) == Ok("1")
  })

  // Canonical HTTP methods collapse arbitrary methods to "OTHER".
  assert observability.canonical_http_method(Get) == "GET"
  assert observability.canonical_http_method(Head) == "HEAD"
  assert observability.canonical_http_method(Post) == "POST"
  assert observability.canonical_http_method(Put) == "PUT"
  assert observability.canonical_http_method(Delete) == "DELETE"
  assert observability.canonical_http_method(Connect) == "CONNECT"
  assert observability.canonical_http_method(Options) == "OPTIONS"
  assert observability.canonical_http_method(Trace) == "TRACE"
  assert observability.canonical_http_method(Patch) == "PATCH"
  assert observability.canonical_http_method(Other("PROPFIND")) == "OTHER"
}

pub fn observability_structured_json_logging_and_redaction_test() {
  let issuer = iss("https://id.example.com")
  let lines_box = process.new_subject()
  let obs_info =
    observability.new_with_sink(
      observability.JsonLogFormat,
      observability.InfoLevel,
      fn() { 1_700_000_000_123 },
      fn(line) { process.send(lines_box, line) },
    )

  // Public request carrying query secrets, Authorization, Cookie, unknown path, and custom method.
  let wrapped_pub =
    observability.wrap_http_handler(
      obs_info,
      observability.PublicRole,
      issuer,
      fn(_req) { response.new(200) |> response.set_body("ok") },
    )
  let secret_req =
    request.new()
    |> request.set_method(Other("CUSTOM"))
    |> request.set_path("/oauth/unknown/super-secret-path")
    |> request.set_query([
      #("code", "super-secret-code"),
      #("state", "priv-state"),
    ])
    |> request.set_header("authorization", "Bearer top-secret-bearer")
    |> request.set_header("cookie", "__Host-kukuri_session=secret-cookie")
  let _ = wrapped_pub(secret_req)

  // Ops probes at <400 are suppressed at InfoLevel; 503 logs at WarnLevel.
  let wrapped_ops =
    observability.wrap_http_handler(
      obs_info,
      observability.OpsRole,
      issuer,
      fn(req) {
        case req.path {
          "/healthz" -> response.new(200)
          _ -> response.new(503)
        }
      },
    )
  let _ = wrapped_ops(request.new() |> request.set_path("/healthz"))
  let _ = wrapped_ops(request.new() |> request.set_path("/readyz"))

  // Non-probe 5xx logs at ErrorLevel.
  let wrapped_int_502 =
    observability.wrap_http_handler(
      obs_info,
      observability.InternalRole,
      issuer,
      fn(_) { response.new(502) },
    )
  let _ =
    wrapped_int_502(request.new() |> request.set_path("/internal/queue/health"))

  // Panicking handler is rescued to safe 500 JSON with security headers & ErrorLevel log.
  let wrapped_panic =
    observability.wrap_http_handler(
      obs_info,
      observability.PublicRole,
      issuer,
      fn(_) { panic as "handler-secret-leak" },
    )
  let panic_resp =
    wrapped_panic(
      request.new()
      |> request.set_method(Post)
      |> request.set_path("/oauth/token")
      |> request.set_header("authorization", "Bearer hidden-secret"),
    )
  assert panic_resp.status == 500
  assert response.get_header(panic_resp, "x-content-type-options")
    == Ok("nosniff")
  assert !string.contains(panic_resp.body, "handler-secret-leak")
  assert !string.contains(panic_resp.body, "hidden-secret")

  let info_lines = collect_lines(lines_box, [])
  assert list.length(info_lines) == 4
  let assert [pub_line, ready_line, int_502_line, panic_line] = info_lines
  assert decode_int_field(pub_line, "ts_ms") == 1_700_000_000_123
  assert decode_str_field(pub_line, "level") == "info"
  assert decode_str_field(pub_line, "event") == "http_request"
  assert decode_str_field(pub_line, "role") == "public"
  assert decode_str_field(pub_line, "method") == "OTHER"
  assert decode_str_field(pub_line, "route") == "other"
  assert decode_int_field(pub_line, "status") == 200
  assert decode_int_field(pub_line, "duration_ms") >= 0
  assert !string.contains(pub_line, "super-secret")
  assert !string.contains(pub_line, "priv-state")
  assert !string.contains(pub_line, "top-secret-bearer")
  assert !string.contains(pub_line, "secret-cookie")

  assert decode_str_field(ready_line, "level") == "warn"
  assert decode_str_field(ready_line, "route") == "/readyz"
  assert decode_int_field(ready_line, "status") == 503

  assert decode_str_field(int_502_line, "level") == "error"
  assert decode_str_field(int_502_line, "route") == "/internal/queue/health"
  assert decode_int_field(int_502_line, "status") == 502

  assert decode_str_field(panic_line, "level") == "error"
  assert decode_str_field(panic_line, "route") == "/oauth/token"
  assert decode_int_field(panic_line, "status") == 500
  assert !string.contains(panic_line, "handler-secret-leak")
  assert !string.contains(panic_line, "hidden-secret")

  let panic_metrics =
    observability.render_prometheus(observability.metrics(obs_info), False, [])
  assert find_metric_value(
      panic_metrics,
      "kukuri_http_requests_total{role=\"public\",route=\"/oauth/token\",status_class=\"5xx\"}",
    )
    == Ok("1")

  // DebugLevel includes 200 ops probes.
  let obs_debug =
    observability.new_with_sink(
      observability.JsonLogFormat,
      observability.DebugLevel,
      fn() { 1_700_000_000_200 },
      fn(line) { process.send(lines_box, line) },
    )
  let wrapped_ops_dbg =
    observability.wrap_http_handler(
      obs_debug,
      observability.OpsRole,
      issuer,
      fn(_) { response.new(200) },
    )
  let _ = wrapped_ops_dbg(request.new() |> request.set_path("/healthz"))
  let assert [dbg_line] = collect_lines(lines_box, [])
  assert decode_str_field(dbg_line, "level") == "debug"
  assert decode_str_field(dbg_line, "route") == "/healthz"

  // Panicking now_ms() falls back to ts_ms=0 and panicking sink does not escape.
  let obs_bad_clock =
    observability.new_with_sink(
      observability.JsonLogFormat,
      observability.InfoLevel,
      fn() { panic as "clock boom" },
      fn(line) { process.send(lines_box, line) },
    )
  observability.log_lifecycle(
    observability.logger(obs_bad_clock),
    observability.InfoLevel,
    "clock_test",
    [],
  )
  let assert [clock_line] = collect_lines(lines_box, [])
  assert decode_int_field(clock_line, "ts_ms") == 0
  let obs_bad_sink =
    observability.new_with_sink(
      observability.JsonLogFormat,
      observability.InfoLevel,
      fn() { 42 },
      fn(_) { panic as "sink boom" },
    )
  observability.log_lifecycle(
    observability.logger(obs_bad_sink),
    observability.ErrorLevel,
    "sink_test",
    [],
  )

  // NoLogFormat emits nothing.
  let obs_none =
    observability.new_with_sink(
      observability.NoLogFormat,
      observability.DebugLevel,
      fn() { 1 },
      fn(line) { process.send(lines_box, line) },
    )
  observability.log_lifecycle(
    observability.logger(obs_none),
    observability.ErrorLevel,
    "x",
    [],
  )
  assert collect_lines(lines_box, []) == []

  // Control characters and oversized reasons are sanitized & clipped.
  let topic = bcl_topic.topic_name()
  let assert Ok(jid) = kagura.new_job_id(7)
  let assert Ok(tk) = kagura.new_task_key("kukuri.maintenance")
  let long_reason = "bad\nreason\t" <> string.repeat("x", 200)
  observability.dispatcher_observer(obs_info)(dispatcher.JobFinalizeFailed(
    topic: topic,
    job_id: jid,
    attempt: 2,
    reason: long_reason,
  ))
  observability.recurring_observer(obs_info)(recurring.SlotFailed(
    task_key: tk,
    reason: "db\r\ndown",
    duration_ms: 12,
  ))
  let assert [disp_line, rec_line] = collect_lines(lines_box, [])
  assert decode_str_field(disp_line, "event") == "kagura_dispatcher"
  assert decode_str_field(disp_line, "level") == "error"
  let clipped = decode_str_field(disp_line, "reason")
  assert string.length(clipped) == 128
  assert !string.contains(clipped, "\n")
  assert !string.contains(clipped, "\t")
  assert decode_str_field(rec_line, "event") == "kagura_recurring"
  assert decode_str_field(rec_line, "reason") == "db__down"
}

pub fn observability_prometheus_metrics_and_ops_endpoint_test() {
  let issuer = iss("https://id.example.com")
  let deps = make_minimal_deps(issuer)

  // Empty metrics omit kukuri_http_requests_total header and all queue headers.
  let empty_obs = observability.noop()
  let empty_rendered =
    observability.render_prometheus(observability.metrics(empty_obs), False, [])
  assert_prometheus_families_contiguous(empty_rendered)
  assert !string.contains(empty_rendered, "# HELP kukuri_http_requests_total")
  assert !string.contains(empty_rendered, "# TYPE kukuri_http_requests_total")
  assert !string.contains(
    empty_rendered,
    "# HELP kukuri_kagura_queue_health_scrape_ok",
  )
  assert !string.contains(empty_rendered, "# HELP kukuri_kagura_queue_jobs")
  assert !string.contains(
    empty_rendered,
    "# HELP kukuri_kagura_queue_max_due_lag_seconds",
  )
  assert find_metric_value(empty_rendered, "kukuri_logs_dropped_total")
    == Ok("0")
  assert find_metric_value(
      empty_rendered,
      "kukuri_http_request_duration_seconds_sum{role=\"public\"}",
    )
    == Ok("0.000")
  assert find_metric_value(
      empty_rendered,
      "kukuri_http_request_duration_seconds_count{role=\"public\"}",
    )
    == Ok("0")
  assert find_metric_value(
      empty_rendered,
      "kukuri_http_request_duration_seconds_bucket{role=\"public\",le=\"+Inf\"}",
    )
    == Ok("0")

  // All-Error queue snapshots omit queue_jobs and queue_max_due_lag_seconds headers.
  let all_err_rendered =
    observability.render_prometheus(observability.metrics(empty_obs), False, [
      #("t1", Error(kagura.BackendRetryable("pg_down"))),
    ])
  assert_prometheus_families_contiguous(all_err_rendered)
  assert find_metric_value(
      all_err_rendered,
      "kukuri_kagura_queue_health_scrape_ok{topic=\"t1\"}",
    )
    == Ok("0")
  assert !string.contains(all_err_rendered, "# HELP kukuri_kagura_queue_jobs")
  assert !string.contains(
    all_err_rendered,
    "# HELP kukuri_kagura_queue_max_due_lag_seconds",
  )

  let obs = observability.noop()
  let m = observability.metrics(obs)
  observability.record_log_dropped(m)
  observability.record_http_request(
    m,
    observability.PublicRole,
    "/oauth/token",
    200,
    12,
  )
  observability.record_http_request(
    m,
    observability.PublicRole,
    "/oauth/token",
    200,
    120,
  )
  // >5000ms bucket test on OpsRole.
  observability.record_http_request(
    m,
    observability.OpsRole,
    "/metrics",
    200,
    7500,
  )
  observability.record_http_request(
    m,
    observability.InternalRole,
    "/internal/queue/health",
    503,
    1500,
  )

  // Guarded BCL observer ignores foreign topic and records all 15 BCL events.
  let bcl_obs = observability.bcl_dispatcher_observer(obs)
  let topic = bcl_topic.topic_name()
  let assert Ok(foreign_topic) = kagura.new_topic_name("other.topic")
  let assert Ok(jid) = kagura.new_job_id(1)
  bcl_obs(dispatcher.JobsClaimed(topic: foreign_topic, count: 99))
  bcl_obs(dispatcher.JobsClaimed(topic: topic, count: 3))
  bcl_obs(dispatcher.JobsClaimed(topic: topic, count: -5))
  bcl_obs(dispatcher.JobCompleted(
    topic: topic,
    job_id: jid,
    attempt: 1,
    outcome: dispatcher.OutcomeDelivered,
    reason: None,
    duration_ms: 25,
  ))
  bcl_obs(dispatcher.JobCompleted(
    topic: topic,
    job_id: jid,
    attempt: 1,
    outcome: dispatcher.OutcomeRetried,
    reason: None,
    duration_ms: 10,
  ))
  bcl_obs(dispatcher.JobCompleted(
    topic: topic,
    job_id: jid,
    attempt: 1,
    outcome: dispatcher.OutcomeReleased,
    reason: None,
    duration_ms: 10,
  ))
  bcl_obs(dispatcher.JobCompleted(
    topic: topic,
    job_id: jid,
    attempt: 1,
    outcome: dispatcher.OutcomeDeadLettered,
    reason: None,
    duration_ms: 10,
  ))
  bcl_obs(dispatcher.JobCompleted(
    topic: topic,
    job_id: jid,
    attempt: 1,
    outcome: dispatcher.OutcomeStaleLease,
    reason: None,
    duration_ms: 10,
  ))
  bcl_obs(dispatcher.JobHardTimedOutEvent(
    topic: topic,
    job_id: jid,
    attempt: 1,
    duration_ms: 400,
  ))
  bcl_obs(dispatcher.JobWorkerCrashed(
    topic: topic,
    job_id: jid,
    attempt: 1,
    reason: "worker_crashed_abnormally",
    duration_ms: 5,
  ))
  bcl_obs(dispatcher.JobFinalizeFailed(
    topic: topic,
    job_id: jid,
    attempt: 1,
    reason: "fin_err",
  ))
  bcl_obs(dispatcher.JobDrainAborted(
    topic: topic,
    job_id: jid,
    attempt: 1,
    duration_ms: 80,
  ))
  bcl_obs(dispatcher.JobsReaped(topic: topic, requeued: 2, failed: 1))
  bcl_obs(dispatcher.JobsPurged(
    topic: topic,
    finished_deleted: 4,
    failed_deleted: 3,
  ))
  bcl_obs(dispatcher.DispatcherBackendError(
    topic: topic,
    operation: "claim_due",
    reason: "db_down",
  ))

  // Guarded maintenance observer ignores foreign task key and records all 4 run outcomes + slots_purged.
  let maint_obs = observability.maintenance_recurring_observer(obs)
  let assert Ok(tk) = kagura.new_task_key("kukuri.maintenance")
  let assert Ok(foreign_tk) = kagura.new_task_key("other.task")
  maint_obs(recurring.SlotCompleted(
    task_key: foreign_tk,
    claimed: True,
    duration_ms: 1,
  ))
  maint_obs(recurring.SlotCompleted(
    task_key: tk,
    claimed: True,
    duration_ms: 10,
  ))
  maint_obs(recurring.SlotCompleted(
    task_key: tk,
    claimed: False,
    duration_ms: 2,
  ))
  maint_obs(recurring.SlotFailed(task_key: tk, reason: "boom", duration_ms: 5))
  maint_obs(recurring.SlotPurgeFailed(task_key: tk, reason: "purge_err"))
  maint_obs(recurring.SlotsPurged(task_key: tk, count: 4))
  maint_obs(recurring.SlotsPurged(task_key: tk, count: -2))

  observability.record_maintenance_stats(
    obs,
    types.ExpiredSessionSweepStats(
      sessions_expired: 2,
      grants_revoked: 11,
      bcl_jobs_enqueued: 3,
    ),
    store.PurgeStats(
      flows_deleted: 5,
      sessions_deleted: 6,
      grants_deleted: 7,
      refresh_tokens_deleted: 8,
      bcl_jobs_deleted: 9,
      consents_deleted: 10,
    ),
  )

  // Multi-topic mixed queue snapshots verify contiguous family grouping.
  let rendered =
    observability.render_prometheus(m, False, [
      #(
        bcl_topic.topic_name_str,
        Ok(backend.QueueHealthStats(
          ready_total: 4,
          ready_due: 2,
          leased_active: 1,
          leased_expired: 0,
          failed_dlq: 3,
          max_due_lag_seconds: 17,
        )),
      ),
      #("failing.topic", Error(kagura.BackendRetryable("pg_down"))),
      #(
        "second.topic",
        Ok(backend.QueueHealthStats(
          ready_total: 1,
          ready_due: 0,
          leased_active: 0,
          leased_expired: 0,
          failed_dlq: 0,
          max_due_lag_seconds: 0,
        )),
      ),
    ])
  assert_prometheus_families_contiguous(rendered)

  assert find_metric_value(rendered, "kukuri_process_draining") == Ok("0")
  assert find_metric_value(rendered, "kukuri_logs_dropped_total") == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_http_requests_total{role=\"public\",route=\"/oauth/token\",status_class=\"2xx\"}",
    )
    == Ok("2")
  assert find_metric_value(
      rendered,
      "kukuri_http_requests_total{role=\"internal\",route=\"/internal/queue/health\",status_class=\"5xx\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_http_request_duration_seconds_bucket{role=\"public\",le=\"0.010\"}",
    )
    == Ok("0")
  assert find_metric_value(
      rendered,
      "kukuri_http_request_duration_seconds_bucket{role=\"public\",le=\"0.025\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_http_request_duration_seconds_bucket{role=\"public\",le=\"0.250\"}",
    )
    == Ok("2")
  assert find_metric_value(
      rendered,
      "kukuri_http_request_duration_seconds_bucket{role=\"public\",le=\"+Inf\"}",
    )
    == Ok("2")
  assert find_metric_value(
      rendered,
      "kukuri_http_request_duration_seconds_sum{role=\"public\"}",
    )
    == Ok("0.132")
  assert find_metric_value(
      rendered,
      "kukuri_http_request_duration_seconds_count{role=\"public\"}",
    )
    == Ok("2")
  // >5000ms bucket assertions on OpsRole.
  assert find_metric_value(
      rendered,
      "kukuri_http_request_duration_seconds_bucket{role=\"ops\",le=\"5.000\"}",
    )
    == Ok("0")
  assert find_metric_value(
      rendered,
      "kukuri_http_request_duration_seconds_bucket{role=\"ops\",le=\"+Inf\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_http_request_duration_seconds_count{role=\"ops\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_http_request_duration_seconds_sum{role=\"ops\"}",
    )
    == Ok("7.500")

  // All 15 BCL counters.
  assert find_metric_value(rendered, "kukuri_bcl_jobs_total{event=\"claimed\"}")
    == Ok("3")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"delivered\"}",
    )
    == Ok("1")
  assert find_metric_value(rendered, "kukuri_bcl_jobs_total{event=\"retried\"}")
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"released\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"dead_lettered\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"lease_lost\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"timed_out\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"worker_crashed\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"finalize_failed\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"drain_aborted\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"reaped_requeued\"}",
    )
    == Ok("2")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"reaped_failed\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"purged_finished\"}",
    )
    == Ok("4")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"purged_failed\"}",
    )
    == Ok("3")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"backend_error\"}",
    )
    == Ok("1")

  // All 4 maintenance run outcomes + all 9 maintenance items.
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_runs_total{outcome=\"succeeded\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_runs_total{outcome=\"failed\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_runs_total{outcome=\"skipped_not_leader\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_runs_total{outcome=\"slot_purge_failed\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_items_total{item=\"sessions_expired\"}",
    )
    == Ok("2")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_items_total{item=\"grants_revoked\"}",
    )
    == Ok("11")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_items_total{item=\"bcl_jobs_enqueued\"}",
    )
    == Ok("3")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_items_total{item=\"flows_deleted\"}",
    )
    == Ok("5")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_items_total{item=\"sessions_deleted\"}",
    )
    == Ok("6")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_items_total{item=\"grants_deleted\"}",
    )
    == Ok("7")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_items_total{item=\"refresh_tokens_deleted\"}",
    )
    == Ok("8")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_items_total{item=\"consents_deleted\"}",
    )
    == Ok("10")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_items_total{item=\"slots_purged\"}",
    )
    == Ok("4")

  assert find_metric_value(
      rendered,
      "kukuri_kagura_queue_health_scrape_ok{topic=\"oidc.backchannel_logout\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_kagura_queue_jobs{topic=\"oidc.backchannel_logout\",state=\"failed_dlq\"}",
    )
    == Ok("3")
  assert find_metric_value(
      rendered,
      "kukuri_kagura_queue_max_due_lag_seconds{topic=\"oidc.backchannel_logout\"}",
    )
    == Ok("17")
  assert find_metric_value(
      rendered,
      "kukuri_kagura_queue_health_scrape_ok{topic=\"failing.topic\"}",
    )
    == Ok("0")
  assert find_metric_value(
      rendered,
      "kukuri_kagura_queue_health_scrape_ok{topic=\"second.topic\"}",
    )
    == Ok("1")

  // Ops handler /metrics contract tests incl. security headers & panic rescue.
  let ops_no_metrics = http_ops.new_config(issuer)
  assert http_ops.handle(
      deps,
      ops_no_metrics,
      request.new() |> request.set_path("/metrics"),
    ).status
    == 404

  let ops_with_metrics =
    http_ops.new_config(issuer)
    |> http_ops.with_metrics_renderer(fn() { rendered })
  let ok_resp =
    http_ops.handle(
      deps,
      ops_with_metrics,
      request.new() |> request.set_path("/metrics"),
    )
  assert ok_resp.status == 200
  assert response.get_header(ok_resp, "content-type")
    == Ok("text/plain; version=0.0.4; charset=utf-8")
  assert response.get_header(ok_resp, "cache-control") == Ok("no-store")
  assert response.get_header(ok_resp, "x-content-type-options") == Ok("nosniff")
  assert response.get_header(ok_resp, "referrer-policy") == Ok("no-referrer")
  assert response.get_header(ok_resp, "x-frame-options") == Ok("DENY")
  assert ok_resp.body == rendered

  let ops_panic =
    http_ops.new_config(issuer)
    |> http_ops.with_metrics_renderer(fn() { panic as "metrics-secret-boom" })
  let panic_metrics_resp =
    http_ops.handle(
      deps,
      ops_panic,
      request.new() |> request.set_path("/metrics"),
    )
  assert panic_metrics_resp.status == 500
  assert response.get_header(panic_metrics_resp, "cache-control")
    == Ok("no-store")
  assert decode_str_field(panic_metrics_resp.body, "status") == "error"
  assert !string.contains(panic_metrics_resp.body, "metrics-secret-boom")

  let post_resp =
    http_ops.handle(
      deps,
      ops_with_metrics,
      request.new() |> request.set_method(Post) |> request.set_path("/metrics"),
    )
  assert post_resp.status == 405
  assert response.get_header(post_resp, "allow") == Ok("GET")

  assert http_ops.handle(
      deps,
      ops_with_metrics,
      request.new()
        |> request.set_path("/metrics")
        |> request.set_query([#("a", "1")]),
    ).status
    == 400
  assert http_ops.handle(
      deps,
      ops_with_metrics,
      request.new() |> request.set_path("/metrics") |> request.set_body("x"),
    ).status
    == 400

  // combine_http_handlers isolates /metrics to ops_config.
  let combined_no_ops =
    runtime.combine_http_handlers(
      deps: deps,
      public_config: None,
      internal_config: None,
      ops_config: None,
    )
  assert combined_no_ops(request.new() |> request.set_path("/metrics")).status
    == 404
  let combined_ops =
    runtime.combine_http_handlers(
      deps: deps,
      public_config: None,
      internal_config: None,
      ops_config: Some(ops_with_metrics),
    )
  assert combined_ops(request.new() |> request.set_path("/metrics")).status
    == 200
}

pub fn observability_http_server_framing_and_panic_test() {
  let issuer = iss("https://id.example.com")
  let lines_box = process.new_subject()
  let obs =
    observability.new_with_sink(
      observability.JsonLogFormat,
      observability.InfoLevel,
      fn() { 1_700_000_000_500 },
      fn(line) { process.send(lines_box, line) },
    )
  let port_box = process.new_subject()
  let assert Ok(bind) =
    http_server.new_bind_config(
      interface: "127.0.0.1",
      port: 0,
      max_body_bytes: 32,
      on_listen: Some(fn(p, _, _) { process.send(port_box, p) }),
    )
  let assert Ok(started) =
    http_server.start_with_observer(
      bind,
      fn(req) {
        case req.path {
          "/oauth/par" -> panic as "server-handler-boom"
          _ -> response.new(200) |> response.set_body("ok")
        }
      },
      fn(method, path, status, duration_ms) {
        observability.observe_http_exchange(
          obs,
          observability.PublicRole,
          issuer,
          method,
          path,
          status,
          duration_ms,
        )
      },
    )
  use <- exception.defer(fn() { stop_supervisor_ffi(started.pid, 5000) })
  let assert Ok(port) = process.receive(port_box, within: 5000)

  let ok_req =
    request.new()
    |> request.set_method(Get)
    |> request.set_scheme(http.Http)
    |> request.set_host("127.0.0.1")
    |> request.set_port(port)
    |> request.set_path("/oauth/token")
  let assert Ok(ok_resp) = httpc.send(ok_req)
  assert ok_resp.status == 200

  let bad_framing_req =
    request.new()
    |> request.set_method(Post)
    |> request.set_scheme(http.Http)
    |> request.set_host("127.0.0.1")
    |> request.set_port(port)
    |> request.set_path("/oauth/token")
    |> request.set_header("content-length", "2")
    |> request.set_header("transfer-encoding", "chunked")
    |> request.set_body("{}")
  let assert Ok(bad_resp) = httpc.send(bad_framing_req)
  assert bad_resp.status == 400

  let too_large_req =
    request.new()
    |> request.set_method(Post)
    |> request.set_scheme(http.Http)
    |> request.set_host("127.0.0.1")
    |> request.set_port(port)
    |> request.set_path("/oauth/token")
    |> request.set_header("content-type", "application/x-www-form-urlencoded")
    |> request.set_body(string.repeat("a", 64))
  let assert Ok(too_large_resp) = httpc.send(too_large_req)
  assert too_large_resp.status == 413

  let panic_req =
    request.new()
    |> request.set_method(Post)
    |> request.set_scheme(http.Http)
    |> request.set_host("127.0.0.1")
    |> request.set_port(port)
    |> request.set_path("/oauth/par")
  let assert Ok(panic_resp) = httpc.send(panic_req)
  assert panic_resp.status == 500
  assert !string.contains(panic_resp.body, "server-handler-boom")

  let rendered =
    observability.render_prometheus(observability.metrics(obs), False, [])
  assert find_metric_value(
      rendered,
      "kukuri_http_requests_total{role=\"public\",route=\"/oauth/token\",status_class=\"2xx\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_http_requests_total{role=\"public\",route=\"/oauth/token\",status_class=\"4xx\"}",
    )
    == Ok("2")
  assert find_metric_value(
      rendered,
      "kukuri_http_requests_total{role=\"public\",route=\"/oauth/par\",status_class=\"5xx\"}",
    )
    == Ok("1")

  let lines = collect_lines(lines_box, [])
  assert list.length(lines) == 4
  let assert Some(panic_log) =
    list.find(lines, fn(l) { decode_int_field(l, "status") == 500 })
    |> option.from_result
  assert decode_str_field(panic_log, "level") == "error"
  assert decode_str_field(panic_log, "route") == "/oauth/par"
}

pub fn observability_workers_integration_test() {
  let issuer = iss("https://id.example.com")
  let deps = make_minimal_deps(issuer)
  let obs = observability.noop()
  let assert Ok(mem_started) = memory.start()
  let mem = mem_started.data
  use <- exception.defer(fn() { memory.stop(mem) })
  let b = memory.backend(mem)
  let tx = memory.tx_port(mem)
  let nport = notifier.noop_notifier()

  // Live BCL worker emits JobsClaimed + JobCompleted(OutcomeDeadLettered) via bcl_dispatcher_observer.
  let assert Ok(bcl_cfg) =
    bcl_worker.new_config(
      poll_interval_ms: 5000,
      batch_size: 2,
      lease_seconds: 10,
      base_backoff_seconds: 1,
      max_backoff_seconds: 5,
      request_timeout_ms: 500,
    )
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Error("unused") })
  let transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      Error(bcl_client.ConnectionFailed("unused"))
    })
  let assert Ok(bcl_started) =
    bcl_worker.start_with_drain_check_and_observer(
      deps,
      b,
      nport,
      bcl_cfg,
      dns,
      transport,
      fn() { False },
      observability.bcl_dispatcher_observer(obs),
    )
  let assert Ok(now) = mikoshi_kernel.timestamp_from_unix_seconds(1_700_000_000)
  let assert Ok(_) =
    kagura.enqueue(tx, bcl_topic.topic(), sample_bcl_job(), now)
  bcl_worker.trigger_sync(bcl_started.data, 2000)
  let _ = wait_until_bcl_idle(b, now, 50)
  bcl_worker.stop(bcl_started.data, 2000)

  // Live maintenance worker emits SlotFailed via maintenance_recurring_observer.
  let assert Ok(maint_cfg) =
    maintenance_worker.new_config(
      poll_interval_ms: 5000,
      session_sweep_limit: 10,
      purge_retention_seconds: 60,
    )
  let assert Ok(node_id) = kagura.new_node_id("obs-maint-node")
  let assert Ok(maint_started) =
    maintenance_worker.start_recurring_with_observability(
      deps: deps,
      backend: b,
      config: maint_cfg,
      node_id: node_id,
      external_is_draining: fn() { False },
      on_event: observability.maintenance_recurring_observer(obs),
      on_stats: fn(stats) {
        observability.record_maintenance_stats(obs, stats.sweep, stats.purge)
      },
    )
  let _ = recurring.trigger_sync(maint_started.data, 2000)
  recurring.stop_gracefully(maint_started.data, 2000)

  let rendered =
    observability.render_prometheus(observability.metrics(obs), False, [])
  assert find_metric_value(rendered, "kukuri_bcl_jobs_total{event=\"claimed\"}")
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"released\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_runs_total{outcome=\"failed\"}",
    )
    == Ok("1")
}

fn wait_until_bcl_idle(
  b: backend.KaguraBackend,
  now: mikoshi_kernel.Timestamp,
  remaining: Int,
) -> Bool {
  case remaining <= 0 {
    True -> False
    False ->
      case b.inspect_health(Some(bcl_topic.topic_name()), now) {
        Ok(h) if h.leased_active == 0 && h.ready_total >= 1 -> True
        _ -> {
          process.sleep(20)
          wait_until_bcl_idle(b, now, remaining - 1)
        }
      }
  }
}

pub fn observability_live_app_metrics_and_drain_e2e_test() {
  reset_test_db()
  let admin_tok = "admin-tok-0123456789abcdef0123456789abcdef"
  let env =
    dict.from_list([
      #("KUKURI_ISSUER", "https://id.example.com"),
      #("KUKURI_DATABASE_URL", test_database_url()),
      #("KUKURI_DB_AUTO_MIGRATE", "true"),
      #("KUKURI_CLIENT_SECRET_PEPPER", b64_32(0x31)),
      #("KUKURI_KEY_ENCRYPTION_KEY", b64_32(0x42)),
      #("KUKURI_LOGIN_UI_URL", "https://login.example.com/sign-in"),
      #("KUKURI_CONSENT_UI_URL", "https://id.example.com/consent"),
      #("KUKURI_INTERNAL_ADMIN_TOKENS", admin_tok),
      #(
        "KUKURI_INTERNAL_LOGIN_TOKENS",
        "login-tok-0123456789abcdef0123456789abcdef",
      ),
      #("KUKURI_INTERNAL_LOGIN_MODE", "trusted_direct"),
      #("KUKURI_NOTIFIER_MODE", "local"),
      #("KUKURI_LOG_FORMAT", "none"),
      #("KUKURI_PUBLIC_PORT", "0"),
      #("KUKURI_PUBLIC_MAX_BODY_BYTES", "64"),
      #("KUKURI_INTERNAL_PORT", "0"),
      #("KUKURI_OPS_PORT", "0"),
    ])
  let assert Ok(cfg) = config.from_lookup(fn(k) { dict.get(env, k) })
  let assert Ok(ports) = app.default_production_ports_for_config(cfg)
  let assert Ok(running) = app.start(cfg, ports)
  use <- exception.defer(fn() { app.shutdown_with_options(running, 0, 5000) })

  let bound = app.listener_ports(running)
  let assert Some(pub_port) = bound.public_port
  let assert Some(int_port) = bound.internal_port
  let assert Some(ops_port) = bound.ops_port

  let http_get = fn(port: Int, path: String, tok: option.Option(String)) {
    let base =
      request.new()
      |> request.set_method(Get)
      |> request.set_scheme(http.Http)
      |> request.set_host("127.0.0.1")
      |> request.set_port(port)
      |> request.set_path(path)
    let req = case tok {
      None -> base
      Some(t) -> request.set_header(base, "authorization", "Bearer " <> t)
    }
    let assert Ok(resp) = httpc.send(req)
    resp
  }

  let http_post = fn(port: Int, path: String, body: String) {
    let req =
      request.new()
      |> request.set_method(Post)
      |> request.set_scheme(http.Http)
      |> request.set_host("127.0.0.1")
      |> request.set_port(port)
      |> request.set_path(path)
      |> request.set_header("content-type", "application/x-www-form-urlencoded")
      |> request.set_body(body)
    let assert Ok(resp) = httpc.send(req)
    resp
  }

  assert http_get(ops_port, "/healthz", None).status == 200
  assert http_get(pub_port, "/.well-known/openid-configuration", None).status
    == 200
  assert http_get(pub_port, "/.well-known/oauth-authorization-server", None).status
    == 200
  assert http_post(pub_port, "/oauth/token", string.repeat("x", 128)).status
    == 413
  assert http_get(int_port, "/internal/queue/health", Some(admin_tok)).status
    == 200

  let scrape1 = http_get(ops_port, "/metrics", None)
  assert scrape1.status == 200
  assert_prometheus_families_contiguous(scrape1.body)
  assert response.get_header(scrape1, "content-type")
    == Ok("text/plain; version=0.0.4; charset=utf-8")
  assert response.get_header(scrape1, "x-content-type-options") == Ok("nosniff")
  assert find_metric_value(scrape1.body, "kukuri_process_draining") == Ok("0")
  assert find_metric_value(
      scrape1.body,
      "kukuri_http_requests_total{role=\"ops\",route=\"/healthz\",status_class=\"2xx\"}",
    )
    == Ok("1")
  assert find_metric_value(
      scrape1.body,
      "kukuri_http_requests_total{role=\"public\",route=\"/.well-known/openid-configuration\",status_class=\"2xx\"}",
    )
    == Ok("1")
  assert find_metric_value(
      scrape1.body,
      "kukuri_http_requests_total{role=\"public\",route=\"/.well-known/oauth-authorization-server\",status_class=\"2xx\"}",
    )
    == Ok("1")
  assert find_metric_value(
      scrape1.body,
      "kukuri_http_requests_total{role=\"public\",route=\"/oauth/token\",status_class=\"4xx\"}",
    )
    == Ok("1")
  assert find_metric_value(
      scrape1.body,
      "kukuri_http_requests_total{role=\"internal\",route=\"/internal/queue/health\",status_class=\"2xx\"}",
    )
    == Ok("1")
  assert find_metric_value(
      scrape1.body,
      "kukuri_kagura_queue_health_scrape_ok{topic=\"oidc.backchannel_logout\"}",
    )
    == Ok("1")

  // app.observability(running) reflects the same live registry.
  let direct_rendered =
    observability.render_prometheus(
      observability.metrics(app.observability(running)),
      False,
      [],
    )
  assert find_metric_value(
      direct_rendered,
      "kukuri_http_requests_total{role=\"public\",route=\"/oauth/token\",status_class=\"4xx\"}",
    )
    == Ok("1")

  runtime.begin_drain(app.drain_controller(running))
  let scrape2 = http_get(ops_port, "/metrics", None)
  assert scrape2.status == 200
  assert find_metric_value(scrape2.body, "kukuri_process_draining") == Ok("1")
  assert find_metric_value(
      scrape2.body,
      "kukuri_http_requests_total{role=\"ops\",route=\"/metrics\",status_class=\"2xx\"}",
    )
    == Ok("1")
}
