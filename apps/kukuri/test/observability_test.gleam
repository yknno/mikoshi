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

type LoggerLevel

@external(erlang, "app_test_ffi", "capture_logs_with_default_formatter")
fn capture_logs_with_default_formatter() -> LoggerLevel

@external(erlang, "app_test_ffi", "stop_capture_logs_with_default_formatter")
fn stop_capture_logs_with_default_formatter() -> List(String)

@external(erlang, "app_test_ffi", "default_handler_formatter_module")
fn default_handler_formatter_module() -> String

@external(erlang, "app_test_ffi", "log_listener_like_report")
fn log_listener_like_report(password: String) -> Nil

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

fn decode_str_list_field(body: String, field: String) -> List(String) {
  let assert Ok(v) =
    json.parse(body, decode.at([field], decode.list(decode.string)))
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

const canonical_role_routes = [
  #(observability.OpsRole, "/healthz"),
  #(observability.OpsRole, "/readyz"),
  #(observability.OpsRole, "/metrics"),
  #(observability.OpsRole, "/unknown-ops-path"),
  #(observability.PublicRole, "/.well-known/openid-configuration"),
  #(observability.PublicRole, "/.well-known/oauth-authorization-server"),
  #(observability.PublicRole, "/.well-known/jwks.json"),
  #(observability.PublicRole, "/oauth/authorize"),
  #(observability.PublicRole, "/oauth/par"),
  #(observability.PublicRole, "/oauth/token"),
  #(observability.PublicRole, "/oauth/userinfo"),
  #(observability.PublicRole, "/oauth/revoke"),
  #(observability.PublicRole, "/oauth/logout"),
  #(observability.PublicRole, "/oauth/login/callback"),
  #(observability.PublicRole, "/oauth/login/extend"),
  #(observability.PublicRole, "/oauth/login/cancel"),
  #(observability.PublicRole, "/oauth/consent"),
  #(observability.PublicRole, "/oauth/consent/approve"),
  #(observability.PublicRole, "/oauth/consent/deny"),
  #(observability.PublicRole, "/oauth/consent/continue"),
  #(observability.PublicRole, "/oauth/consent/extend"),
  #(observability.PublicRole, "/unknown-public-path"),
  #(observability.InternalRole, "/internal/login/complete"),
  #(observability.InternalRole, "/internal/login/extend"),
  #(observability.InternalRole, "/internal/login/cancel"),
  #(observability.InternalRole, "/internal/keyring"),
  #(observability.InternalRole, "/internal/keyring/init"),
  #(observability.InternalRole, "/internal/keyring/keys"),
  #(observability.InternalRole, "/internal/keyring/promote"),
  #(observability.InternalRole, "/internal/keyring/retire"),
  #(observability.InternalRole, "/internal/keyring/revoke"),
  #(observability.InternalRole, "/internal/clients"),
  #(observability.InternalRole, "/internal/clients/public"),
  #(observability.InternalRole, "/internal/clients/confidential"),
  #(observability.InternalRole, "/internal/clients/metadata"),
  #(observability.InternalRole, "/internal/clients/secrets/rotate"),
  #(observability.InternalRole, "/internal/clients/secrets/replace"),
  #(observability.InternalRole, "/internal/clients/secrets/complete"),
  #(observability.InternalRole, "/internal/clients/secrets/cancel"),
  #(observability.InternalRole, "/internal/sessions/terminate"),
  #(observability.InternalRole, "/internal/consents/revoke"),
  #(observability.InternalRole, "/internal/subjects/withdraw"),
  #(observability.InternalRole, "/internal/queue/health"),
  #(observability.InternalRole, "/internal/queue/dlq"),
  #(observability.InternalRole, "/internal/queue/dlq/replay"),
  #(observability.InternalRole, "/internal/queue/dlq/discard"),
  #(observability.InternalRole, "/unknown-internal-path"),
]

pub fn observability_route_classification_and_cardinality_safety_test() {
  let root_iss = iss("https://id.example.com")
  let pref_iss = iss("https://id.example.com/tenant1")

  // All 47 canonical (role, route) pairs flow through observe_http_exchange.
  let obs_all = observability.noop()
  assert list.length(canonical_role_routes) == 47
  list.each(canonical_role_routes, fn(pair) {
    let #(role, path) = pair
    observability.observe_http_exchange(
      obs_all,
      role,
      root_iss,
      Get,
      path,
      200,
      1,
      None,
    )
  })
  let rendered_all =
    observability.render_prometheus(observability.metrics(obs_all), False, [])
  let req_lines =
    rendered_all
    |> string.split("\n")
    |> list.filter(fn(l) {
      string.starts_with(l, "kukuri_http_requests_total{")
    })
  assert list.length(req_lines) == 47
  list.each(canonical_role_routes, fn(pair) {
    let #(role, path) = pair
    let expected_route = case string.starts_with(path, "/unknown-") {
      True -> "other"
      False -> path
    }
    let prefix =
      "kukuri_http_requests_total{role=\""
      <> role_label_str(role)
      <> "\",route=\""
      <> expected_route
      <> "\",status_class=\"2xx\"}"
    assert find_metric_value(rendered_all, prefix) == Ok("1")
  })

  // Path-prefixed RFC 8414, wrong-prefix rejection, and cross-role isolation.
  let lines_box = process.new_subject()
  let obs_dbg =
    observability.new_with_sink(
      observability.JsonLogFormat,
      observability.DebugLevel,
      fn() { 1_700_000_000_001 },
      fn(line) {
        process.send(lines_box, line)
        True
      },
    )
  // Valid path-inserted RFC 8414 -> /.well-known/oauth-authorization-server
  observability.observe_http_exchange(
    obs_dbg,
    observability.PublicRole,
    pref_iss,
    Get,
    "/.well-known/oauth-authorization-server/tenant1",
    200,
    2,
    None,
  )
  // Wrong prefix placement -> "other"
  observability.observe_http_exchange(
    obs_dbg,
    observability.PublicRole,
    pref_iss,
    Get,
    "/tenant1/.well-known/oauth-authorization-server",
    404,
    2,
    None,
  )
  // Cross-role isolation -> "other"
  observability.observe_http_exchange(
    obs_dbg,
    observability.PublicRole,
    root_iss,
    Get,
    "/healthz",
    404,
    1,
    None,
  )
  observability.observe_http_exchange(
    obs_dbg,
    observability.PublicRole,
    root_iss,
    Get,
    "/internal/keyring",
    404,
    1,
    None,
  )
  observability.observe_http_exchange(
    obs_dbg,
    observability.InternalRole,
    root_iss,
    Post,
    "/oauth/token",
    404,
    1,
    None,
  )
  observability.observe_http_exchange(
    obs_dbg,
    observability.OpsRole,
    root_iss,
    Post,
    "/oauth/token",
    404,
    1,
    None,
  )
  // Malformed / secret-bearing paths -> "other"
  observability.observe_http_exchange(
    obs_dbg,
    observability.PublicRole,
    root_iss,
    Get,
    "/oauth//token",
    404,
    1,
    None,
  )
  observability.observe_http_exchange(
    obs_dbg,
    observability.PublicRole,
    pref_iss,
    Post,
    "/tenant1/oauth/token",
    200,
    1,
    None,
  )
  // Canonical HTTP methods including Other -> "OTHER"
  let methods = [
    Get,
    Head,
    Post,
    Put,
    Delete,
    Connect,
    Options,
    Trace,
    Patch,
    Other("PROPFIND"),
  ]
  list.each(methods, fn(m) {
    observability.observe_http_exchange(
      obs_dbg,
      observability.PublicRole,
      root_iss,
      m,
      "/oauth/token",
      200,
      1,
      None,
    )
  })
  let all_lines = collect_lines(lines_box, [])
  assert list.length(all_lines) == 18
  let routes = list.map(all_lines, fn(l) { decode_str_field(l, "route") })
  assert list.take(routes, 8)
    == [
      "/.well-known/oauth-authorization-server",
      "other",
      "other",
      "other",
      "other",
      "other",
      "other",
      "/oauth/token",
    ]
  let logged_methods =
    all_lines
    |> list.drop(8)
    |> list.map(fn(l) { decode_str_field(l, "method") })
  assert logged_methods
    == [
      "GET",
      "HEAD",
      "POST",
      "PUT",
      "DELETE",
      "CONNECT",
      "OPTIONS",
      "TRACE",
      "PATCH",
      "OTHER",
    ]
}

pub fn observability_quiet_info_level_and_panic_logging_test() {
  let issuer = iss("https://id.example.com")
  let lines_box = process.new_subject()
  let obs_info =
    observability.new_with_sink(
      observability.JsonLogFormat,
      observability.InfoLevel,
      fn() { 1_700_000_000_123 },
      fn(line) {
        process.send(lines_box, line)
        True
      },
    )

  // Quiet-by-default: normal 2xx/3xx HTTP and routine worker events emit 0 lines at InfoLevel.
  observability.observe_http_exchange(
    obs_info,
    observability.PublicRole,
    issuer,
    Post,
    "/oauth/token",
    200,
    5,
    None,
  )
  observability.observe_http_exchange(
    obs_info,
    observability.PublicRole,
    issuer,
    Get,
    "/oauth/authorize",
    303,
    4,
    None,
  )
  observability.observe_http_exchange(
    obs_info,
    observability.OpsRole,
    issuer,
    Get,
    "/healthz",
    200,
    1,
    None,
  )
  let bcl_obs = observability.bcl_dispatcher_observer(obs_info)
  let topic = bcl_topic.topic_name()
  let assert Ok(jid) = kagura.new_job_id(7)
  bcl_obs(dispatcher.JobsClaimed(topic: topic, count: 1))
  bcl_obs(dispatcher.JobCompleted(
    topic: topic,
    job_id: jid,
    attempt: 1,
    outcome: dispatcher.OutcomeDelivered,
    reason: None,
    duration_ms: 10,
  ))
  bcl_obs(dispatcher.JobCompleted(
    topic: topic,
    job_id: jid,
    attempt: 1,
    outcome: dispatcher.OutcomeReleased,
    reason: None,
    duration_ms: 5,
  ))
  bcl_obs(dispatcher.JobsPurged(
    topic: topic,
    finished_deleted: 2,
    failed_deleted: 1,
  ))
  let maint_obs = observability.maintenance_recurring_observer(obs_info)
  let assert Ok(tk) = kagura.new_task_key("kukuri.maintenance")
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
  maint_obs(recurring.SlotsPurged(task_key: tk, count: 3))
  observability.record_maintenance_stats(
    obs_info,
    types.ExpiredSessionSweepStats(
      sessions_expired: 1,
      grants_revoked: 1,
      bcl_jobs_enqueued: 1,
    ),
    store.PurgeStats(
      flows_deleted: 1,
      sessions_deleted: 1,
      grants_deleted: 1,
      refresh_tokens_deleted: 1,
      bcl_jobs_deleted: 1,
      consents_deleted: 1,
    ),
  )
  assert collect_lines(lines_box, []) == []

  // HTTP 4xx responses DO log at default InfoLevel, and are suppressed at WarnLevel.
  observability.observe_http_exchange(
    obs_info,
    observability.PublicRole,
    issuer,
    Post,
    "/oauth/token",
    400,
    3,
    None,
  )
  observability.observe_http_exchange(
    obs_info,
    observability.PublicRole,
    issuer,
    Get,
    "/oauth/unknown/secret-token-123",
    404,
    2,
    None,
  )
  observability.observe_http_exchange(
    obs_info,
    observability.PublicRole,
    issuer,
    Post,
    "/oauth/token",
    413,
    2,
    None,
  )
  let http_4xx_lines = collect_lines(lines_box, [])
  assert list.length(http_4xx_lines) == 3
  let assert [l_400, l_404, l_413] = http_4xx_lines
  assert decode_str_field(l_400, "level") == "info"
  assert decode_str_field(l_400, "route") == "/oauth/token"
  assert decode_int_field(l_400, "status") == 400
  assert decode_str_field(l_404, "level") == "info"
  assert decode_str_field(l_404, "route") == "other"
  assert !string.contains(l_404, "secret-token-123")
  assert decode_str_field(l_413, "level") == "info"
  assert decode_int_field(l_413, "status") == 413

  let obs_warn =
    observability.new_with_sink(
      observability.JsonLogFormat,
      observability.WarnLevel,
      fn() { 1_700_000_000_124 },
      fn(line) {
        process.send(lines_box, line)
        True
      },
    )
  observability.observe_http_exchange(
    obs_warn,
    observability.PublicRole,
    issuer,
    Post,
    "/oauth/token",
    400,
    3,
    None,
  )
  assert collect_lines(lines_box, []) == []

  // Actionable Warn/Error events DO emit at InfoLevel.
  observability.observe_http_exchange(
    obs_info,
    observability.OpsRole,
    issuer,
    Get,
    "/readyz",
    503,
    4,
    None,
  )
  observability.observe_http_exchange(
    obs_info,
    observability.InternalRole,
    issuer,
    Get,
    "/internal/queue/health",
    502,
    4,
    None,
  )
  let assert Error(panic_info) =
    observability.rescue_safe(fn() { panic as "secret-msg-999" })
  observability.log_panic(
    observability.logger(obs_info),
    "metrics_queue_health",
    panic_info,
  )
  bcl_obs(dispatcher.JobCompleted(
    topic: topic,
    job_id: jid,
    attempt: 1,
    outcome: dispatcher.OutcomeRetried,
    reason: None,
    duration_ms: 10,
  ))
  bcl_obs(dispatcher.JobFinalizeFailed(
    topic: topic,
    job_id: jid,
    attempt: 2,
    reason: "bad\nreason\t" <> string.repeat("x", 200),
  ))
  bcl_obs(dispatcher.JobWorkerCrashed(
    topic: topic,
    job_id: jid,
    attempt: 2,
    reason: "worker_crashed_abnormally",
    duration_ms: 12,
    crash: Some(panic_info),
  ))
  bcl_obs(dispatcher.DispatcherBackendError(
    topic: topic,
    operation: "purge_chunk",
    reason: "purge_crashed_abnormally",
    crash: Some(panic_info),
  ))
  maint_obs(recurring.SlotFailed(
    task_key: tk,
    reason: "db\r\ndown",
    duration_ms: 12,
    crash: Some(panic_info),
  ))
  let warn_err_lines = collect_lines(lines_box, [])
  assert list.length(warn_err_lines) == 8
  let assert [
    ready_line,
    int_502_line,
    panic_line,
    retry_line,
    fin_fail_line,
    worker_crash_line,
    purge_crash_line,
    rec_fail_line,
  ] = warn_err_lines
  assert decode_str_field(ready_line, "level") == "warn"
  assert decode_int_field(ready_line, "status") == 503
  assert decode_str_field(int_502_line, "level") == "error"
  assert decode_int_field(int_502_line, "status") == 502
  assert decode_str_field(panic_line, "level") == "error"
  assert decode_str_field(panic_line, "event") == "panic"
  assert decode_str_field(panic_line, "component") == "metrics_queue_health"
  assert decode_str_field(panic_line, "exception_class") == "error"
  assert decode_str_field(panic_line, "exception_kind") == "gleam_panic"
  assert decode_str_list_field(panic_line, "stacktrace") != []
  assert !string.contains(panic_line, "secret-msg-999")
  assert decode_str_field(retry_line, "level") == "warn"
  assert decode_str_field(fin_fail_line, "level") == "error"
  let clipped = decode_str_field(fin_fail_line, "reason")
  assert string.length(clipped) == 128
  assert !string.contains(clipped, "\n")
  assert !string.contains(clipped, "\t")
  assert decode_str_field(worker_crash_line, "level") == "error"
  assert decode_str_field(worker_crash_line, "exception_kind") == "gleam_panic"
  assert decode_str_list_field(worker_crash_line, "stacktrace") != []
  assert decode_str_field(purge_crash_line, "level") == "error"
  assert decode_str_field(purge_crash_line, "operation") == "purge_chunk"
  assert decode_str_field(purge_crash_line, "exception_class") == "error"
  assert decode_str_field(purge_crash_line, "exception_kind") == "gleam_panic"
  assert decode_str_list_field(purge_crash_line, "stacktrace") != []
  assert !string.contains(purge_crash_line, "secret-msg-999")
  assert decode_str_field(rec_fail_line, "level") == "error"
  assert decode_str_field(rec_fail_line, "reason") == "db__down"
  assert decode_str_field(rec_fail_line, "exception_kind") == "gleam_panic"
  assert decode_str_list_field(rec_fail_line, "stacktrace") != []

  // DebugLevel DOES emit routine HTTP, BCL, and maintenance events.
  let obs_dbg =
    observability.new_with_sink(
      observability.JsonLogFormat,
      observability.DebugLevel,
      fn() { 1_700_000_000_200 },
      fn(line) {
        process.send(lines_box, line)
        True
      },
    )
  observability.observe_http_exchange(
    obs_dbg,
    observability.PublicRole,
    issuer,
    Get,
    "/oauth/token",
    200,
    5,
    None,
  )
  observability.record_maintenance_stats(
    obs_dbg,
    types.ExpiredSessionSweepStats(
      sessions_expired: 0,
      grants_revoked: 0,
      bcl_jobs_enqueued: 0,
    ),
    store.PurgeStats(
      flows_deleted: 0,
      sessions_deleted: 0,
      grants_deleted: 0,
      refresh_tokens_deleted: 0,
      bcl_jobs_deleted: 0,
      consents_deleted: 0,
    ),
  )
  let dbg_lines = collect_lines(lines_box, [])
  assert list.length(dbg_lines) == 2
  assert list.all(dbg_lines, fn(l) { decode_str_field(l, "level") == "debug" })

  // Log overload drop counted through the real log_lifecycle path when sink returns False.
  let obs_drop =
    observability.new_with_sink(
      observability.JsonLogFormat,
      observability.ErrorLevel,
      fn() { 1 },
      fn(_) { False },
    )
  observability.log_lifecycle(
    observability.logger(obs_drop),
    observability.ErrorLevel,
    "drop_me",
    [],
  )
  let drop_rendered =
    observability.render_prometheus(observability.metrics(obs_drop), False, [])
  assert find_metric_value(drop_rendered, "kukuri_logs_dropped_total")
    == Ok("1")

  // Panicking now_ms() falls back to ts_ms=0 and panicking sink counts as dropped.
  let obs_bad_clock =
    observability.new_with_sink(
      observability.JsonLogFormat,
      observability.InfoLevel,
      fn() { panic as "clock boom" },
      fn(line) {
        process.send(lines_box, line)
        True
      },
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
  let bad_sink_rendered =
    observability.render_prometheus(
      observability.metrics(obs_bad_sink),
      False,
      [],
    )
  assert find_metric_value(bad_sink_rendered, "kukuri_logs_dropped_total")
    == Ok("1")

  // NoLogFormat emits nothing.
  let obs_none =
    observability.new_with_sink(
      observability.NoLogFormat,
      observability.DebugLevel,
      fn() { 1 },
      fn(line) {
        process.send(lines_box, line)
        True
      },
    )
  observability.log_lifecycle(
    observability.logger(obs_none),
    observability.ErrorLevel,
    "x",
    [],
  )
  assert collect_lines(lines_box, []) == []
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

  let obs =
    observability.new_with_sink(
      observability.JsonLogFormat,
      observability.ErrorLevel,
      fn() { 1 },
      fn(_) { False },
    )
  observability.log_lifecycle(
    observability.logger(obs),
    observability.ErrorLevel,
    "drop_one",
    [],
  )
  let m = observability.metrics(obs)
  observability.observe_http_exchange(
    obs,
    observability.PublicRole,
    issuer,
    Post,
    "/oauth/token",
    200,
    12,
    None,
  )
  observability.observe_http_exchange(
    obs,
    observability.PublicRole,
    issuer,
    Post,
    "/oauth/token",
    200,
    120,
    None,
  )
  // >5000ms bucket test on OpsRole.
  observability.observe_http_exchange(
    obs,
    observability.OpsRole,
    issuer,
    Get,
    "/metrics",
    200,
    7500,
    None,
  )
  observability.observe_http_exchange(
    obs,
    observability.InternalRole,
    issuer,
    Get,
    "/internal/queue/health",
    503,
    1500,
    None,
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
    crash: None,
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
    crash: None,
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
  maint_obs(recurring.SlotFailed(
    task_key: tk,
    reason: "boom",
    duration_ms: 5,
    crash: None,
  ))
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
  assert find_metric_value(rendered, "kukuri_logs_dropped_total") == Ok("8")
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
    |> http_ops.with_metrics_renderer(observability.logger(obs), fn() {
      rendered
    })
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

  let metrics_panic_box = process.new_subject()
  let obs_metrics_log =
    observability.new_with_sink(
      observability.JsonLogFormat,
      observability.InfoLevel,
      fn() { 1_700_000_000_500 },
      fn(line) {
        process.send(metrics_panic_box, line)
        True
      },
    )
  let ops_panic =
    http_ops.new_config(issuer)
    |> http_ops.with_metrics_renderer(
      observability.logger(obs_metrics_log),
      fn() { panic as "metrics-secret-boom" },
    )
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
  let metrics_panic_lines = collect_lines(metrics_panic_box, [])
  assert list.length(metrics_panic_lines) == 1
  let assert [metrics_panic_log] = metrics_panic_lines
  assert decode_str_field(metrics_panic_log, "level") == "error"
  assert decode_str_field(metrics_panic_log, "event") == "panic"
  assert decode_str_field(metrics_panic_log, "component") == "metrics_render"
  assert decode_str_field(metrics_panic_log, "exception_class") == "error"
  assert decode_str_field(metrics_panic_log, "exception_kind") == "gleam_panic"
  let metrics_frames = decode_str_list_field(metrics_panic_log, "stacktrace")
  assert metrics_frames != []
  assert list.all(metrics_frames, fn(f) {
    string.contains(f, ":") && string.contains(f, "/")
  })
  assert !string.contains(metrics_panic_log, "metrics-secret-boom")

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
      fn(line) {
        process.send(lines_box, line)
        True
      },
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
    static_supervisor.new(static_supervisor.OneForOne)
    |> static_supervisor.add(
      http_server.supervised_with_observer(
        bind,
        fn(req) {
          case req.path {
            "/oauth/par" -> panic as "secret-panic-token-xyz"
            _ -> response.new(200) |> response.set_body("ok")
          }
        },
        fn(method, path, status, duration_ms, panic_info) {
          observability.observe_http_exchange(
            obs,
            observability.PublicRole,
            issuer,
            method,
            path,
            status,
            duration_ms,
            panic_info,
          )
        },
      ),
    )
    |> static_supervisor.start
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
    |> request.set_query([#("code", "secret-query-code-abc")])
    |> request.set_header("authorization", "Bearer secret-bearer-def")
  let assert Ok(panic_resp) = httpc.send(panic_req)
  assert panic_resp.status == 500
  assert response.get_header(panic_resp, "x-content-type-options")
    == Ok("nosniff")
  assert !string.contains(panic_resp.body, "secret-panic-token-xyz")
  assert !string.contains(panic_resp.body, "secret-query-code-abc")
  assert !string.contains(panic_resp.body, "secret-bearer-def")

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

  // At InfoLevel, 200 stays silent while 400/413 log at info and 500 panic logs
  // at error with class, kind, and argument-free stacktrace (and zero leaked secrets).
  let lines = collect_lines(lines_box, [])
  assert list.length(lines) == 3
  let assert [bad_framing_log, too_large_log, panic_log] = lines

  assert decode_str_field(bad_framing_log, "level") == "info"
  assert decode_str_field(bad_framing_log, "event") == "http_request"
  assert decode_str_field(bad_framing_log, "route") == "/oauth/token"
  assert decode_int_field(bad_framing_log, "status") == 400

  assert decode_str_field(too_large_log, "level") == "info"
  assert decode_str_field(too_large_log, "event") == "http_request"
  assert decode_str_field(too_large_log, "route") == "/oauth/token"
  assert decode_int_field(too_large_log, "status") == 413

  assert decode_str_field(panic_log, "level") == "error"
  assert decode_str_field(panic_log, "event") == "http_request"
  assert decode_str_field(panic_log, "route") == "/oauth/par"
  assert decode_int_field(panic_log, "status") == 500
  assert decode_str_field(panic_log, "exception_class") == "error"
  assert decode_str_field(panic_log, "exception_kind") == "gleam_panic"
  let frames = decode_str_list_field(panic_log, "stacktrace")
  assert frames != []
  assert list.all(frames, fn(f) {
    string.contains(f, ":") && string.contains(f, "/")
  })
  assert !string.contains(panic_log, "secret-panic-token-xyz")
  assert !string.contains(panic_log, "secret-query-code-abc")
  assert !string.contains(panic_log, "secret-bearer-def")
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
  let assert Ok(now) = mikoshi_kernel.timestamp_from_unix_seconds(1_700_000_000)
  let assert Ok(_) =
    kagura.enqueue(tx, bcl_topic.topic(), sample_bcl_job(), now)

  let assert Ok(bcl_cfg) =
    bcl_worker.new_config(
      poll_interval_ms: 25,
      batch_size: 2,
      lease_seconds: 10,
      base_backoff_seconds: 1,
      max_backoff_seconds: 5,
      request_timeout_ms: 500,
    )
  let assert Ok(maint_cfg) =
    maintenance_worker.new_config(
      poll_interval_ms: 25,
      session_sweep_limit: 10,
      purge_retention_seconds: 60,
    )
  let assert Ok(node_id) = kagura.new_node_id("obs-maint-node")
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Error("unused") })
  let transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      Error(bcl_client.ConnectionFailed("unused"))
    })
  let roles =
    runtime.RuntimeRoles(
      public_listener: None,
      internal_listener: None,
      ops_listener: None,
      bcl_worker: Some(runtime.BclWorkerRole(
        backend: b,
        notifier: nport,
        config: bcl_cfg,
        dns: dns,
        transport: transport,
        drain_controller: None,
      )),
      maintenance_worker: Some(runtime.MaintenanceWorkerRole(
        backend: b,
        config: maint_cfg,
        node_id: node_id,
        drain_controller: None,
      )),
    )
  let assert Ok(Ok(sup_started)) =
    runtime.start_supervised_with_observability(deps, roles, obs)
  use <- exception.defer(fn() { stop_supervisor_ffi(sup_started.pid, 5000) })

  assert wait_until_metrics(obs, 100)
}

fn wait_until_metrics(
  obs: observability.Observability,
  remaining: Int,
) -> Bool {
  case remaining <= 0 {
    True -> False
    False -> {
      let rendered =
        observability.render_prometheus(observability.metrics(obs), False, [])
      let claimed_ok =
        find_metric_value(rendered, "kukuri_bcl_jobs_total{event=\"claimed\"}")
        == Ok("1")
      let released_ok =
        find_metric_value(rendered, "kukuri_bcl_jobs_total{event=\"released\"}")
        == Ok("1")
      let maint_failed_ok = case
        find_metric_value(
          rendered,
          "kukuri_maintenance_runs_total{outcome=\"failed\"}",
        )
      {
        Ok(raw) -> raw != "0"
        Error(Nil) -> False
      }
      case claimed_ok && released_ok && maint_failed_ok {
        True -> True
        False -> {
          process.sleep(20)
          wait_until_metrics(obs, remaining - 1)
        }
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

pub fn observability_otp_logger_ndjson_on_db_restart_test() {
  let prev_formatter = default_handler_formatter_module()
  let admin_pool = process.new_name("kukuri_obs_otp_admin")
  let assert Ok(pg_cfg) =
    pg_store.config_from_url(admin_pool, test_database_url(), 1)
  let assert Ok(admin_started) =
    static_supervisor.new(static_supervisor.OneForOne)
    |> static_supervisor.add(pog.supervised(pg_cfg))
    |> static_supervisor.start
  use <- exception.defer(fn() { stop_supervisor_ffi(admin_started.pid, 5000) })
  let admin_conn = pog.named_connection(admin_pool)
  let assert Ok(Nil) = pg_store.wait_until_ready(admin_conn, 5000)
  let assert Ok(pog.Returned(rows: [app_started_at], ..)) =
    pog.query("SELECT clock_timestamp()::text")
    |> pog.returning(decode.at([0], decode.string))
    |> pog.execute(admin_conn)

  let env =
    dict.from_list([
      #("KUKURI_ISSUER", "https://id.example.com"),
      #("KUKURI_DATABASE_URL", test_database_url()),
      #("KUKURI_DB_AUTO_MIGRATE", "false"),
      #("KUKURI_ROLES", "ops"),
      #("KUKURI_NOTIFIER_MODE", "noop"),
      #("KUKURI_CLIENT_SECRET_PEPPER", b64_32(0x31)),
      #("KUKURI_KEY_ENCRYPTION_KEY", b64_32(0x42)),
      #("KUKURI_LOGIN_UI_URL", "https://login.example.com/sign-in"),
      #("KUKURI_CONSENT_UI_URL", "https://id.example.com/consent"),
      #("KUKURI_LOG_FORMAT", "json"),
      #("KUKURI_LOG_LEVEL", "debug"),
      #("KUKURI_OPS_PORT", "0"),
    ])
  let assert Ok(cfg) = config.from_lookup(fn(k) { dict.get(env, k) })
  let assert Ok(ports) = app.default_production_ports_for_config(cfg)

  let logs = {
    let assert Ok(running) = app.start(cfg, ports)
    use <- exception.on_crash(fn() {
      app.shutdown_with_options(running, 0, 5000)
    })
    assert default_handler_formatter_module() == "observability_ffi"

    let _ = capture_logs_with_default_formatter()
    let captured = {
      use <- exception.on_crash(fn() {
        let _ = stop_capture_logs_with_default_formatter()
        Nil
      })
      // Drop only the app's connections, as a PostgreSQL restart would.
      let assert Ok(_) =
        pog.query(
          "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
           WHERE datname = current_database()
             AND pid <> pg_backend_pid()
             AND backend_start >= $1::text::timestamptz",
        )
        |> pog.parameter(pog.text(app_started_at))
        |> pog.execute(admin_conn)
      process.sleep(500)
      log_listener_like_report("listener-secret")
      stop_capture_logs_with_default_formatter()
    }

    app.shutdown_with_options(running, 0, 5000)
    assert default_handler_formatter_module() == prev_formatter
    captured
  }

  assert logs != []
  list.each(logs, fn(raw) {
    let line = case string.ends_with(raw, "\n") {
      True -> string.drop_end(raw, 1)
      False -> raw
    }
    assert !string.contains(line, "\n")
    assert !string.contains(line, "\r")
    let assert Ok(_) = json.parse(line, decode.dynamic)
    assert decode_int_field(line, "ts_ms") > 0
    let level = decode_str_field(line, "level")
    assert list.contains(["error", "warn", "info", "debug"], level)
    assert decode_str_field(line, "event") == "otp_log"
    assert decode_str_field(line, "message") != ""
    assert !string.contains(line, "listener-secret")
  })
  let all = string.concat(logs)
  assert string.contains(all, "pgo_connection")
  assert string.contains(all, "[REDACTED]")
}
