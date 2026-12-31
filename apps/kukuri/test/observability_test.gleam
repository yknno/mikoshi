import envoy
import exception
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/http.{Get, Post}
import gleam/http/request
import gleam/http/response
import gleam/httpc
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import kagura
import kagura/backend
import kagura/dispatcher
import kagura/recurring
import kukuri/app
import kukuri/config
import kukuri/crypto/adapter
import kukuri/http/ops as http_ops
import kukuri/observability
import kukuri/port/clock
import kukuri/port/store
import kukuri/postgres/store as pg_store
import kukuri/runtime
import kukuri/usecase/types
import mikoshi_kernel

fn iss(raw: String) -> mikoshi_kernel.IssuerUri {
  let assert Ok(u) = mikoshi_kernel.new_issuer_uri(raw)
  u
}

fn test_database_url() -> String {
  envoy.get("KUKURI_TEST_DATABASE_URL")
  |> result.lazy_or(fn() { envoy.get("DATABASE_URL") })
  |> result.unwrap(pg_store.default_database_url)
}

fn b64_32(byte: Int) -> String {
  adapter.base64url_encode(<<
    byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte,
    byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte,
    byte, byte, byte, byte, byte, byte,
  >>)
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

fn make_minimal_deps(issuer: mikoshi_kernel.IssuerUri) -> types.Deps {
  let c = adapter.default_crypto()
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
      clock: mikoshi_kernel.timestamp_from_unix_seconds(1_700_000_000)
        |> fn(res) {
          let assert Ok(t) = res
          t
        }
        |> fn(t) { kukuri_test_clock(t) },
      crypto: c,
      key_protector: {
        let assert Ok(kp) =
          adapter.jwe_aes256_gcm_key_protector(<<
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
            20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
          >>)
        kp
      },
    )
  deps
}

fn kukuri_test_clock(t: mikoshi_kernel.Timestamp) -> clock.Clock {
  clock.Clock(now: fn() { t })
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

  // Public request carrying query secrets, Authorization, Cookie, and unknown path.
  let wrapped_pub =
    observability.wrap_http_handler(
      obs_info,
      observability.PublicRole,
      issuer,
      fn(_req) { response.new(200) |> response.set_body("ok") },
    )
  let secret_req =
    request.new()
    |> request.set_method(Get)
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

  let info_lines = collect_lines(lines_box, [])
  assert list.length(info_lines) == 2
  let assert [pub_line, ready_line] = info_lines
  assert decode_int_field(pub_line, "ts_ms") == 1_700_000_000_123
  assert decode_str_field(pub_line, "level") == "info"
  assert decode_str_field(pub_line, "event") == "http_request"
  assert decode_str_field(pub_line, "role") == "public"
  assert decode_str_field(pub_line, "method") == "GET"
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
  let assert Ok(topic) = kagura.new_topic_name("bcl")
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
  let obs = observability.noop()
  let m = observability.metrics(obs)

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
  observability.record_http_request(
    m,
    observability.InternalRole,
    "/internal/queue/health",
    503,
    1500,
  )

  let assert Ok(topic) = kagura.new_topic_name("bcl")
  let assert Ok(jid) = kagura.new_job_id(1)
  let assert Ok(tk) = kagura.new_task_key("kukuri.maintenance")
  observability.dispatcher_observer(obs)(dispatcher.JobsClaimed(
    topic: topic,
    count: 3,
  ))
  observability.dispatcher_observer(obs)(dispatcher.JobCompleted(
    topic: topic,
    job_id: jid,
    attempt: 1,
    outcome: dispatcher.OutcomeDelivered,
    reason: None,
    duration_ms: 25,
  ))
  observability.recurring_observer(obs)(recurring.SlotCompleted(
    task_key: tk,
    claimed: True,
    duration_ms: 10,
  ))
  observability.recurring_observer(obs)(recurring.SlotCompleted(
    task_key: tk,
    claimed: False,
    duration_ms: 2,
  ))
  observability.recurring_observer(obs)(recurring.SlotsPurged(
    task_key: tk,
    count: 4,
  ))
  observability.record_maintenance_stats(
    obs,
    types.ExpiredSessionSweepStats(
      sessions_expired: 2,
      grants_revoked: 1,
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

  let rendered =
    observability.render_prometheus(m, False, [
      #(
        "bcl",
        Ok(backend.QueueHealthStats(
          ready_total: 4,
          ready_due: 2,
          leased_active: 1,
          leased_expired: 0,
          failed_dlq: 3,
          max_due_lag_seconds: 17,
        )),
      ),
      #("other", Error(kagura.BackendRetryable("pg_down"))),
    ])

  assert find_metric_value(rendered, "kukuri_process_draining") == Ok("0")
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
  // Cumulative histogram buckets for public: 12ms -> <=0.025, 120ms -> <=0.250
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
  assert find_metric_value(rendered, "kukuri_bcl_jobs_total{event=\"claimed\"}")
    == Ok("3")
  assert find_metric_value(
      rendered,
      "kukuri_bcl_jobs_total{event=\"delivered\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_runs_total{outcome=\"succeeded\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_runs_total{outcome=\"skipped_not_leader\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_items_total{item=\"slots_purged\"}",
    )
    == Ok("4")
  assert find_metric_value(
      rendered,
      "kukuri_maintenance_items_total{item=\"sessions_expired\"}",
    )
    == Ok("2")
  assert find_metric_value(
      rendered,
      "kukuri_kagura_queue_health_scrape_ok{topic=\"bcl\"}",
    )
    == Ok("1")
  assert find_metric_value(
      rendered,
      "kukuri_kagura_queue_jobs{topic=\"bcl\",state=\"failed_dlq\"}",
    )
    == Ok("3")
  assert find_metric_value(
      rendered,
      "kukuri_kagura_queue_max_due_lag_seconds{topic=\"bcl\"}",
    )
    == Ok("17")
  assert find_metric_value(
      rendered,
      "kukuri_kagura_queue_health_scrape_ok{topic=\"other\"}",
    )
    == Ok("0")

  // Ops handler /metrics contract tests.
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
  assert ok_resp.body == rendered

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

  // combine_http_handlers isolates /metrics to ops_config (never falls through to public).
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

pub fn observability_live_app_metrics_and_drain_e2e_test() {
  let admin_tok = "admin-tok-0123456789abcdef0123456789abcdef"
  let env =
    dict.from_list([
      #("KUKURI_ISSUER", "https://id.example.com"),
      #("KUKURI_DATABASE_URL", test_database_url()),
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

  assert http_get(ops_port, "/healthz", None).status == 200
  assert http_get(pub_port, "/.well-known/openid-configuration", None).status
    == 200
  assert http_get(int_port, "/internal/queue/health", Some(admin_tok)).status
    == 200

  let scrape1 = http_get(ops_port, "/metrics", None)
  assert scrape1.status == 200
  assert response.get_header(scrape1, "content-type")
    == Ok("text/plain; version=0.0.4; charset=utf-8")
  assert find_metric_value(scrape1.body, "kukuri_process_draining") == Ok("0")
  assert find_metric_value(
      scrape1.body,
      "kukuri_http_requests_total{role=\"public\",route=\"/.well-known/openid-configuration\",status_class=\"2xx\"}",
    )
    == Ok("1")
  assert find_metric_value(
      scrape1.body,
      "kukuri_http_requests_total{role=\"internal\",route=\"/internal/queue/health\",status_class=\"2xx\"}",
    )
    == Ok("1")
  assert find_metric_value(
      scrape1.body,
      "kukuri_kagura_queue_health_scrape_ok{topic=\"bcl\"}",
    )
    == Ok("1")

  runtime.begin_drain(app.drain_controller(running))
  let scrape2 = http_get(ops_port, "/metrics", None)
  assert scrape2.status == 200
  assert find_metric_value(scrape2.body, "kukuri_process_draining") == Ok("1")
}
