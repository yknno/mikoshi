import exception
import gleam/bit_array
import gleam/http
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import kagura
import kagura/backend
import kagura/dispatcher
import kagura/recurring
import kukuri/internal/http/wire
import kukuri/port/bcl_topic
import kukuri/port/store.{type PurgeStats}
import kukuri/usecase/types.{type ExpiredSessionSweepStats}
import mikoshi_kernel.{type IssuerUri}

const max_reason_bytes = 128

const maintenance_task_key_name = "kukuri.maintenance"

// Lock-free Erlang `counters` array layout (1-based indices).
// HTTP requests: 47 valid (role, route) pairs * 4 status classes = 188 slots (1..188).
// HTTP duration histograms: 3 roles * (11 buckets + sum_ms) = 36 slots (189..224).
// BCL job counters: 15 slots (225..239).
// Maintenance run counters: 4 slots (240..243).
// Maintenance item counters: 9 slots (244..252).
// Log overload drop counter: 1 slot (253).
const http_req_base = 1

const http_role_route_count = 47

const http_status_class_count = 4

const http_hist_base = 189

const hist_bucket_count = 11

const hist_role_stride = 12

const bcl_base = 225

const maint_run_base = 240

const maint_item_base = 244

const logs_dropped_slot = 253

const total_counter_slots = 253

const duration_bounds_ms = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000]

type CountersRef

@external(erlang, "observability_ffi", "new_counters")
fn new_counters(size: Int) -> CountersRef

@external(erlang, "observability_ffi", "add_counter")
fn add_counter(ref: CountersRef, idx: Int, delta: Int) -> Nil

@external(erlang, "observability_ffi", "get_counter")
fn get_counter(ref: CountersRef, idx: Int) -> Int

@external(erlang, "observability_ffi", "monotonic_ms")
pub fn monotonic_ms() -> Int

@external(erlang, "observability_ffi", "unix_ms")
pub fn unix_ms() -> Int

@external(erlang, "observability_ffi", "emit_stdout_async")
fn emit_stdout_async(line: String) -> Bool

@external(erlang, "observability_ffi", "flush_stdout")
pub fn flush_stdout() -> Nil

pub type LogFormat {
  JsonLogFormat
  NoLogFormat
}

pub type LogLevel {
  DebugLevel
  InfoLevel
  WarnLevel
  ErrorLevel
}

pub type HttpRole {
  PublicRole
  InternalRole
  OpsRole
}

pub opaque type Logger {
  Logger(
    format: LogFormat,
    min_level: LogLevel,
    now_ms: fn() -> Int,
    sink: fn(String) -> Nil,
  )
}

pub opaque type Metrics {
  Metrics(ref: CountersRef)
}

pub opaque type Observability {
  Observability(metrics: Metrics, logger: Logger)
}

/// Creates an `Observability` instance writing JSON lines asynchronously via a
/// bounded-mailbox writer to stdout when `format == JsonLogFormat` (counting
/// overload drops in `kukuri_logs_dropped_total`), or dropping logs when
/// `format == NoLogFormat`.
pub fn new(format: LogFormat, level: LogLevel) -> Observability {
  let ref = new_counters(total_counter_slots)
  let sink = case format {
    JsonLogFormat -> fn(line) {
      case emit_stdout_async(line) {
        True -> Nil
        False -> add_counter(ref, logs_dropped_slot, 1)
      }
    }
    NoLogFormat -> fn(_) { Nil }
  }
  Observability(
    metrics: Metrics(ref: ref),
    logger: Logger(
      format: format,
      min_level: level,
      now_ms: unix_ms,
      sink: sink,
    ),
  )
}

/// Creates an `Observability` instance with an injected clock and sink for
/// deterministic unit tests.
pub fn new_with_sink(
  format: LogFormat,
  level: LogLevel,
  now_ms: fn() -> Int,
  sink: fn(String) -> Nil,
) -> Observability {
  Observability(
    metrics: Metrics(ref: new_counters(total_counter_slots)),
    logger: Logger(format: format, min_level: level, now_ms: now_ms, sink: sink),
  )
}

/// Creates an `Observability` instance that suppresses logs while still
/// maintaining a fresh lock-free metrics registry.
pub fn noop() -> Observability {
  new_with_sink(NoLogFormat, ErrorLevel, fn() { 0 }, fn(_) { Nil })
}

pub fn metrics(obs: Observability) -> Metrics {
  obs.metrics
}

pub fn logger(obs: Observability) -> Logger {
  obs.logger
}

fn add_non_negative(ref: CountersRef, idx: Int, delta: Int) -> Nil {
  case delta > 0 {
    True -> add_counter(ref, idx, delta)
    False -> Nil
  }
}

/// Increments the overload log-drop counter (`kukuri_logs_dropped_total`).
pub fn record_log_dropped(metrics: Metrics) -> Nil {
  add_counter(metrics.ref, logs_dropped_slot, 1)
}

// ---------------------------------------------------------------------------
// Low-cardinality route classification (never includes query/tokens/raw paths)
// ---------------------------------------------------------------------------

/// Classifies a request path into a canonical low-cardinality route string
/// across all roles (ops, public including RFC 8414, and internal).
pub fn classify_http_route(issuer: IssuerUri, path: String) -> String {
  case wire.strict_path_segments(path) {
    Error(Nil) -> "other"
    Ok(["healthz"]) -> "/healthz"
    Ok(["readyz"]) -> "/readyz"
    Ok(["metrics"]) -> "/metrics"
    Ok(segments) -> {
      let issuer_prefix = wire.issuer_path_segments(issuer)
      let rfc8414_path =
        list.append(
          [".well-known", "oauth-authorization-server"],
          issuer_prefix,
        )
      case segments == rfc8414_path {
        True -> "/.well-known/oauth-authorization-server"
        False ->
          case wire.strip_prefix_segments(segments, issuer_prefix) {
            Error(Nil) -> "other"
            Ok(rel) -> classify_issuer_relative_route(rel)
          }
      }
    }
  }
}

/// Classifies a request path strictly within the routes owned by `role` so
/// Prometheus metrics and structured JSON logs always agree on cross-role paths.
pub fn classify_http_route_for_role(
  role: HttpRole,
  issuer: IssuerUri,
  path: String,
) -> String {
  case wire.strict_path_segments(path) {
    Error(Nil) -> "other"
    Ok(segments) ->
      case role {
        OpsRole ->
          case segments {
            ["healthz"] -> "/healthz"
            ["readyz"] -> "/readyz"
            ["metrics"] -> "/metrics"
            _ -> "other"
          }
        PublicRole -> {
          let issuer_prefix = wire.issuer_path_segments(issuer)
          let rfc8414_path =
            list.append(
              [".well-known", "oauth-authorization-server"],
              issuer_prefix,
            )
          case segments == rfc8414_path {
            True -> "/.well-known/oauth-authorization-server"
            False ->
              case wire.strip_prefix_segments(segments, issuer_prefix) {
                Error(Nil) -> "other"
                Ok(rel) -> classify_public_relative_route(rel)
              }
          }
        }
        InternalRole -> {
          let issuer_prefix = wire.issuer_path_segments(issuer)
          case wire.strip_prefix_segments(segments, issuer_prefix) {
            Error(Nil) -> "other"
            Ok(rel) -> classify_internal_relative_route(rel)
          }
        }
      }
  }
}

fn classify_issuer_relative_route(rel: List(String)) -> String {
  case classify_public_relative_route(rel) {
    "other" -> classify_internal_relative_route(rel)
    matched -> matched
  }
}

fn classify_public_relative_route(rel: List(String)) -> String {
  case rel {
    [".well-known", "openid-configuration"] ->
      "/.well-known/openid-configuration"
    [".well-known", "jwks.json"] -> "/.well-known/jwks.json"
    ["oauth", "authorize"] -> "/oauth/authorize"
    ["oauth", "par"] -> "/oauth/par"
    ["oauth", "token"] -> "/oauth/token"
    ["oauth", "userinfo"] -> "/oauth/userinfo"
    ["oauth", "revoke"] -> "/oauth/revoke"
    ["oauth", "logout"] -> "/oauth/logout"
    ["oauth", "login", "callback"] -> "/oauth/login/callback"
    ["oauth", "login", "extend"] -> "/oauth/login/extend"
    ["oauth", "login", "cancel"] -> "/oauth/login/cancel"
    ["oauth", "consent"] -> "/oauth/consent"
    ["oauth", "consent", "approve"] -> "/oauth/consent/approve"
    ["oauth", "consent", "deny"] -> "/oauth/consent/deny"
    ["oauth", "consent", "continue"] -> "/oauth/consent/continue"
    ["oauth", "consent", "extend"] -> "/oauth/consent/extend"
    _ -> "other"
  }
}

fn classify_internal_relative_route(rel: List(String)) -> String {
  case rel {
    ["internal", "login", "complete"] -> "/internal/login/complete"
    ["internal", "login", "extend"] -> "/internal/login/extend"
    ["internal", "login", "cancel"] -> "/internal/login/cancel"
    ["internal", "keyring"] -> "/internal/keyring"
    ["internal", "keyring", "init"] -> "/internal/keyring/init"
    ["internal", "keyring", "keys"] -> "/internal/keyring/keys"
    ["internal", "keyring", "promote"] -> "/internal/keyring/promote"
    ["internal", "keyring", "retire"] -> "/internal/keyring/retire"
    ["internal", "keyring", "revoke"] -> "/internal/keyring/revoke"
    ["internal", "clients"] -> "/internal/clients"
    ["internal", "clients", "public"] -> "/internal/clients/public"
    ["internal", "clients", "confidential"] -> "/internal/clients/confidential"
    ["internal", "clients", "metadata"] -> "/internal/clients/metadata"
    ["internal", "clients", "secrets", "rotate"] ->
      "/internal/clients/secrets/rotate"
    ["internal", "clients", "secrets", "replace"] ->
      "/internal/clients/secrets/replace"
    ["internal", "clients", "secrets", "complete"] ->
      "/internal/clients/secrets/complete"
    ["internal", "clients", "secrets", "cancel"] ->
      "/internal/clients/secrets/cancel"
    ["internal", "sessions", "terminate"] -> "/internal/sessions/terminate"
    ["internal", "consents", "revoke"] -> "/internal/consents/revoke"
    ["internal", "subjects", "withdraw"] -> "/internal/subjects/withdraw"
    ["internal", "queue", "health"] -> "/internal/queue/health"
    ["internal", "queue", "dlq"] -> "/internal/queue/dlq"
    ["internal", "queue", "dlq", "replay"] -> "/internal/queue/dlq/replay"
    ["internal", "queue", "dlq", "discard"] -> "/internal/queue/dlq/discard"
    _ -> "other"
  }
}

/// Returns all 47 canonical `(role, route)` entries in slot-index order.
pub fn all_role_routes() -> List(#(HttpRole, String)) {
  collect_role_routes(0, [])
}

fn collect_role_routes(
  idx: Int,
  acc: List(#(HttpRole, String)),
) -> List(#(HttpRole, String)) {
  case idx >= http_role_route_count {
    True -> list.reverse(acc)
    False -> collect_role_routes(idx + 1, [role_route_for_index(idx), ..acc])
  }
}

// Fixed (role, route) table: 4 ops + 18 public + 25 internal = 47 entries.
fn role_route_index(role: HttpRole, route: String) -> Int {
  case role {
    OpsRole ->
      case route {
        "/healthz" -> 0
        "/readyz" -> 1
        "/metrics" -> 2
        _ -> 3
      }
    PublicRole ->
      case route {
        "/.well-known/openid-configuration" -> 4
        "/.well-known/oauth-authorization-server" -> 5
        "/.well-known/jwks.json" -> 6
        "/oauth/authorize" -> 7
        "/oauth/par" -> 8
        "/oauth/token" -> 9
        "/oauth/userinfo" -> 10
        "/oauth/revoke" -> 11
        "/oauth/logout" -> 12
        "/oauth/login/callback" -> 13
        "/oauth/login/extend" -> 14
        "/oauth/login/cancel" -> 15
        "/oauth/consent" -> 16
        "/oauth/consent/approve" -> 17
        "/oauth/consent/deny" -> 18
        "/oauth/consent/continue" -> 19
        "/oauth/consent/extend" -> 20
        _ -> 21
      }
    InternalRole ->
      case route {
        "/internal/login/complete" -> 22
        "/internal/login/extend" -> 23
        "/internal/login/cancel" -> 24
        "/internal/keyring" -> 25
        "/internal/keyring/init" -> 26
        "/internal/keyring/keys" -> 27
        "/internal/keyring/promote" -> 28
        "/internal/keyring/retire" -> 29
        "/internal/keyring/revoke" -> 30
        "/internal/clients" -> 31
        "/internal/clients/public" -> 32
        "/internal/clients/confidential" -> 33
        "/internal/clients/metadata" -> 34
        "/internal/clients/secrets/rotate" -> 35
        "/internal/clients/secrets/replace" -> 36
        "/internal/clients/secrets/complete" -> 37
        "/internal/clients/secrets/cancel" -> 38
        "/internal/sessions/terminate" -> 39
        "/internal/consents/revoke" -> 40
        "/internal/subjects/withdraw" -> 41
        "/internal/queue/health" -> 42
        "/internal/queue/dlq" -> 43
        "/internal/queue/dlq/replay" -> 44
        "/internal/queue/dlq/discard" -> 45
        _ -> 46
      }
  }
}

fn role_route_for_index(idx: Int) -> #(HttpRole, String) {
  case idx {
    0 -> #(OpsRole, "/healthz")
    1 -> #(OpsRole, "/readyz")
    2 -> #(OpsRole, "/metrics")
    3 -> #(OpsRole, "other")
    4 -> #(PublicRole, "/.well-known/openid-configuration")
    5 -> #(PublicRole, "/.well-known/oauth-authorization-server")
    6 -> #(PublicRole, "/.well-known/jwks.json")
    7 -> #(PublicRole, "/oauth/authorize")
    8 -> #(PublicRole, "/oauth/par")
    9 -> #(PublicRole, "/oauth/token")
    10 -> #(PublicRole, "/oauth/userinfo")
    11 -> #(PublicRole, "/oauth/revoke")
    12 -> #(PublicRole, "/oauth/logout")
    13 -> #(PublicRole, "/oauth/login/callback")
    14 -> #(PublicRole, "/oauth/login/extend")
    15 -> #(PublicRole, "/oauth/login/cancel")
    16 -> #(PublicRole, "/oauth/consent")
    17 -> #(PublicRole, "/oauth/consent/approve")
    18 -> #(PublicRole, "/oauth/consent/deny")
    19 -> #(PublicRole, "/oauth/consent/continue")
    20 -> #(PublicRole, "/oauth/consent/extend")
    21 -> #(PublicRole, "other")
    22 -> #(InternalRole, "/internal/login/complete")
    23 -> #(InternalRole, "/internal/login/extend")
    24 -> #(InternalRole, "/internal/login/cancel")
    25 -> #(InternalRole, "/internal/keyring")
    26 -> #(InternalRole, "/internal/keyring/init")
    27 -> #(InternalRole, "/internal/keyring/keys")
    28 -> #(InternalRole, "/internal/keyring/promote")
    29 -> #(InternalRole, "/internal/keyring/retire")
    30 -> #(InternalRole, "/internal/keyring/revoke")
    31 -> #(InternalRole, "/internal/clients")
    32 -> #(InternalRole, "/internal/clients/public")
    33 -> #(InternalRole, "/internal/clients/confidential")
    34 -> #(InternalRole, "/internal/clients/metadata")
    35 -> #(InternalRole, "/internal/clients/secrets/rotate")
    36 -> #(InternalRole, "/internal/clients/secrets/replace")
    37 -> #(InternalRole, "/internal/clients/secrets/complete")
    38 -> #(InternalRole, "/internal/clients/secrets/cancel")
    39 -> #(InternalRole, "/internal/sessions/terminate")
    40 -> #(InternalRole, "/internal/consents/revoke")
    41 -> #(InternalRole, "/internal/subjects/withdraw")
    42 -> #(InternalRole, "/internal/queue/health")
    43 -> #(InternalRole, "/internal/queue/dlq")
    44 -> #(InternalRole, "/internal/queue/dlq/replay")
    45 -> #(InternalRole, "/internal/queue/dlq/discard")
    _ -> #(InternalRole, "other")
  }
}

/// Maps HTTP methods to the 9 standard uppercase tokens, collapsing arbitrary
/// `http.Other(_)` values to `"OTHER"` to keep log cardinality bounded.
pub fn canonical_http_method(method: http.Method) -> String {
  case method {
    http.Get -> "GET"
    http.Head -> "HEAD"
    http.Post -> "POST"
    http.Put -> "PUT"
    http.Delete -> "DELETE"
    http.Connect -> "CONNECT"
    http.Options -> "OPTIONS"
    http.Trace -> "TRACE"
    http.Patch -> "PATCH"
    http.Other(_) -> "OTHER"
  }
}

fn status_class_index(status: Int) -> Int {
  case status {
    s if s >= 500 -> 3
    s if s >= 400 -> 2
    s if s >= 300 -> 1
    _ -> 0
  }
}

fn status_class_label(idx: Int) -> String {
  case idx {
    0 -> "2xx"
    1 -> "3xx"
    2 -> "4xx"
    _ -> "5xx"
  }
}

fn role_index(role: HttpRole) -> Int {
  case role {
    PublicRole -> 0
    InternalRole -> 1
    OpsRole -> 2
  }
}

fn role_label(role: HttpRole) -> String {
  case role {
    PublicRole -> "public"
    InternalRole -> "internal"
    OpsRole -> "ops"
  }
}

fn duration_bucket_index(duration_ms: Int) -> Int {
  find_bucket(duration_bounds_ms, duration_ms, 0)
}

fn find_bucket(bounds: List(Int), duration_ms: Int, idx: Int) -> Int {
  case bounds {
    [] -> idx
    [bound, ..rest] ->
      case duration_ms <= bound {
        True -> idx
        False -> find_bucket(rest, duration_ms, idx + 1)
      }
  }
}

// ---------------------------------------------------------------------------
// Recording helpers (lock-free, panic-safe)
// ---------------------------------------------------------------------------

pub fn record_http_request(
  metrics: Metrics,
  role: HttpRole,
  route: String,
  status: Int,
  duration_ms: Int,
) -> Nil {
  let safe_dur = int.max(duration_ms, 0)
  let rr = role_route_index(role, route)
  let sc = status_class_index(status)
  let req_slot = http_req_base + rr * http_status_class_count + sc
  add_counter(metrics.ref, req_slot, 1)

  let h_base = http_hist_base + role_index(role) * hist_role_stride
  let bucket_idx = duration_bucket_index(safe_dur)
  // Increment bucket before sum_ms so concurrent scrapes never see count > 0
  // without a corresponding bucket increment, and render clamps sum_ms to 0
  // whenever inf_count == 0.
  add_counter(metrics.ref, h_base + bucket_idx, 1)
  add_non_negative(metrics.ref, h_base + hist_bucket_count, safe_dur)
}

/// Records low-cardinality Prometheus metrics and emits a structured JSON log
/// for a single HTTP exchange (never logging query strings, headers, cookies,
/// tokens, or request bodies).
pub fn observe_http_exchange(
  obs: Observability,
  role: HttpRole,
  issuer: IssuerUri,
  method: http.Method,
  path: String,
  status: Int,
  duration_ms: Int,
) -> Nil {
  let route = classify_http_route_for_role(role, issuer, path)
  let method_str = canonical_http_method(method)
  record_http_request(obs.metrics, role, route, status, duration_ms)
  log_http_request(obs.logger, role, method_str, route, status, duration_ms)
}

/// Wraps a pure `Request(String) -> Response(String)` handler to rescue panics
/// into a safe 500 JSON response, record low-cardinality Prometheus metrics, and
/// emit structured JSON logs without ever logging query strings, headers,
/// cookies, tokens, or request bodies.
pub fn wrap_http_handler(
  obs: Observability,
  role: HttpRole,
  issuer: IssuerUri,
  handler: fn(Request(String)) -> Response(String),
) -> fn(Request(String)) -> Response(String) {
  fn(req) {
    let start = monotonic_ms()
    let resp = case exception.rescue(fn() { handler(req) }) {
      Ok(r) -> r
      Error(_) ->
        wire.oauth_error_json(
          500,
          "server_error",
          "internal server error",
          False,
        )
        |> wire.with_security_headers
    }
    let duration_ms = int.max(monotonic_ms() - start, 0)
    observe_http_exchange(
      obs,
      role,
      issuer,
      req.method,
      req.path,
      resp.status,
      duration_ms,
    )
    resp
  }
}

/// Guarded dispatcher observer that records events only for the canonical BCL
/// topic (`oidc.backchannel_logout`), preventing cross-topic metric pollution.
pub fn bcl_dispatcher_observer(
  obs: Observability,
) -> fn(dispatcher.DispatcherEvent) -> Nil {
  let expected_topic = bcl_topic.topic_name()
  let inner = dispatcher_observer(obs)
  fn(ev) {
    case dispatcher_event_topic(ev) == expected_topic {
      True -> inner(ev)
      False -> Nil
    }
  }
}

fn dispatcher_event_topic(ev: dispatcher.DispatcherEvent) -> kagura.TopicName {
  case ev {
    dispatcher.JobsClaimed(topic:, ..) -> topic
    dispatcher.JobCompleted(topic:, ..) -> topic
    dispatcher.JobHardTimedOutEvent(topic:, ..) -> topic
    dispatcher.JobWorkerCrashed(topic:, ..) -> topic
    dispatcher.JobFinalizeFailed(topic:, ..) -> topic
    dispatcher.JobDrainAborted(topic:, ..) -> topic
    dispatcher.JobsReaped(topic:, ..) -> topic
    dispatcher.JobsPurged(topic:, ..) -> topic
    dispatcher.DispatcherBackendError(topic:, ..) -> topic
  }
}

pub fn dispatcher_observer(
  obs: Observability,
) -> fn(dispatcher.DispatcherEvent) -> Nil {
  fn(ev) {
    case ev {
      dispatcher.JobsClaimed(topic:, count:) -> {
        add_non_negative(obs.metrics.ref, bcl_base, count)
        log_lifecycle(obs.logger, DebugLevel, "kagura_dispatcher", [
          #("topic", json.string(kagura.topic_name_to_string(topic))),
          #("kind", json.string("jobs_claimed")),
          #("count", json.int(count)),
        ])
      }
      dispatcher.JobCompleted(
        topic:,
        job_id:,
        attempt:,
        outcome:,
        reason:,
        duration_ms:,
      ) -> {
        let #(slot_offset, outcome_str, level) = case outcome {
          dispatcher.OutcomeDelivered -> #(1, "delivered", InfoLevel)
          dispatcher.OutcomeRetried -> #(2, "retried", WarnLevel)
          dispatcher.OutcomeReleased -> #(3, "released", InfoLevel)
          dispatcher.OutcomeDeadLettered -> #(4, "dead_lettered", ErrorLevel)
          dispatcher.OutcomeStaleLease -> #(5, "lease_lost", WarnLevel)
        }
        add_counter(obs.metrics.ref, bcl_base + slot_offset, 1)
        let base_fields = [
          #("topic", json.string(kagura.topic_name_to_string(topic))),
          #("kind", json.string("job_completed")),
          #("job_id", json.int(kagura.job_id_to_int(job_id))),
          #("attempt", json.int(attempt)),
          #("outcome", json.string(outcome_str)),
          #("duration_ms", json.int(int.max(duration_ms, 0))),
        ]
        let fields = case reason {
          None -> base_fields
          Some(r) ->
            list.append(base_fields, [
              #(
                "reason",
                json.string(sanitize_reason(kagura.error_reason_to_string(r))),
              ),
            ])
        }
        log_lifecycle(obs.logger, level, "kagura_dispatcher", fields)
      }
      dispatcher.JobHardTimedOutEvent(topic:, job_id:, attempt:, duration_ms:) -> {
        add_counter(obs.metrics.ref, bcl_base + 6, 1)
        log_lifecycle(obs.logger, WarnLevel, "kagura_dispatcher", [
          #("topic", json.string(kagura.topic_name_to_string(topic))),
          #("kind", json.string("job_hard_timeout")),
          #("job_id", json.int(kagura.job_id_to_int(job_id))),
          #("attempt", json.int(attempt)),
          #("duration_ms", json.int(int.max(duration_ms, 0))),
        ])
      }
      dispatcher.JobWorkerCrashed(
        topic:,
        job_id:,
        attempt:,
        reason:,
        duration_ms:,
      ) -> {
        add_counter(obs.metrics.ref, bcl_base + 7, 1)
        log_lifecycle(obs.logger, ErrorLevel, "kagura_dispatcher", [
          #("topic", json.string(kagura.topic_name_to_string(topic))),
          #("kind", json.string("job_worker_crashed")),
          #("job_id", json.int(kagura.job_id_to_int(job_id))),
          #("attempt", json.int(attempt)),
          #("reason", json.string(sanitize_reason(reason))),
          #("duration_ms", json.int(int.max(duration_ms, 0))),
        ])
      }
      dispatcher.JobFinalizeFailed(topic:, job_id:, attempt:, reason:) -> {
        add_counter(obs.metrics.ref, bcl_base + 8, 1)
        log_lifecycle(obs.logger, ErrorLevel, "kagura_dispatcher", [
          #("topic", json.string(kagura.topic_name_to_string(topic))),
          #("kind", json.string("job_finalize_failed")),
          #("job_id", json.int(kagura.job_id_to_int(job_id))),
          #("attempt", json.int(attempt)),
          #("reason", json.string(sanitize_reason(reason))),
        ])
      }
      dispatcher.JobDrainAborted(topic:, job_id:, attempt:, duration_ms:) -> {
        add_counter(obs.metrics.ref, bcl_base + 9, 1)
        log_lifecycle(obs.logger, WarnLevel, "kagura_dispatcher", [
          #("topic", json.string(kagura.topic_name_to_string(topic))),
          #("kind", json.string("job_drain_aborted")),
          #("job_id", json.int(kagura.job_id_to_int(job_id))),
          #("attempt", json.int(attempt)),
          #("duration_ms", json.int(int.max(duration_ms, 0))),
        ])
      }
      dispatcher.JobsReaped(topic:, requeued:, failed:) -> {
        add_non_negative(obs.metrics.ref, bcl_base + 10, requeued)
        add_non_negative(obs.metrics.ref, bcl_base + 11, failed)
        log_lifecycle(obs.logger, WarnLevel, "kagura_dispatcher", [
          #("topic", json.string(kagura.topic_name_to_string(topic))),
          #("kind", json.string("jobs_reaped")),
          #("requeued", json.int(requeued)),
          #("failed", json.int(failed)),
        ])
      }
      dispatcher.JobsPurged(topic:, finished_deleted:, failed_deleted:) -> {
        add_non_negative(obs.metrics.ref, bcl_base + 12, finished_deleted)
        add_non_negative(obs.metrics.ref, bcl_base + 13, failed_deleted)
        log_lifecycle(obs.logger, InfoLevel, "kagura_dispatcher", [
          #("topic", json.string(kagura.topic_name_to_string(topic))),
          #("kind", json.string("jobs_purged")),
          #("finished_deleted", json.int(finished_deleted)),
          #("failed_deleted", json.int(failed_deleted)),
        ])
      }
      dispatcher.DispatcherBackendError(topic:, operation:, reason:) -> {
        add_counter(obs.metrics.ref, bcl_base + 14, 1)
        log_lifecycle(obs.logger, ErrorLevel, "kagura_dispatcher", [
          #("topic", json.string(kagura.topic_name_to_string(topic))),
          #("kind", json.string("backend_error")),
          #("operation", json.string(sanitize_reason(operation))),
          #("reason", json.string(sanitize_reason(reason))),
        ])
      }
    }
  }
}

/// Guarded recurring-task observer that records events only for
/// `kukuri.maintenance`.
pub fn maintenance_recurring_observer(
  obs: Observability,
) -> fn(recurring.RecurringEvent) -> Nil {
  let inner = recurring_observer(obs)
  fn(ev) {
    let key = kagura.task_key_to_string(recurring_event_task_key(ev))
    case key == maintenance_task_key_name {
      True -> inner(ev)
      False -> Nil
    }
  }
}

fn recurring_event_task_key(ev: recurring.RecurringEvent) -> kagura.TaskKey {
  case ev {
    recurring.SlotCompleted(task_key:, ..) -> task_key
    recurring.SlotFailed(task_key:, ..) -> task_key
    recurring.SlotsPurged(task_key:, ..) -> task_key
    recurring.SlotPurgeFailed(task_key:, ..) -> task_key
  }
}

pub fn recurring_observer(
  obs: Observability,
) -> fn(recurring.RecurringEvent) -> Nil {
  fn(ev) {
    case ev {
      recurring.SlotCompleted(task_key:, claimed:, duration_ms:) -> {
        let #(offset, outcome_str, level) = case claimed {
          True -> #(0, "succeeded", InfoLevel)
          False -> #(2, "skipped_not_leader", DebugLevel)
        }
        add_counter(obs.metrics.ref, maint_run_base + offset, 1)
        log_lifecycle(obs.logger, level, "kagura_recurring", [
          #("task_key", json.string(kagura.task_key_to_string(task_key))),
          #("outcome", json.string(outcome_str)),
          #("duration_ms", json.int(int.max(duration_ms, 0))),
        ])
      }
      recurring.SlotFailed(task_key:, reason:, duration_ms:) -> {
        add_counter(obs.metrics.ref, maint_run_base + 1, 1)
        log_lifecycle(obs.logger, ErrorLevel, "kagura_recurring", [
          #("task_key", json.string(kagura.task_key_to_string(task_key))),
          #("outcome", json.string("failed")),
          #("reason", json.string(sanitize_reason(reason))),
          #("duration_ms", json.int(int.max(duration_ms, 0))),
        ])
      }
      recurring.SlotsPurged(task_key:, count:) -> {
        add_non_negative(obs.metrics.ref, maint_item_base + 8, count)
        log_lifecycle(obs.logger, InfoLevel, "kagura_recurring", [
          #("task_key", json.string(kagura.task_key_to_string(task_key))),
          #("outcome", json.string("slots_purged")),
          #("count", json.int(count)),
        ])
      }
      recurring.SlotPurgeFailed(task_key:, reason:) -> {
        add_counter(obs.metrics.ref, maint_run_base + 3, 1)
        log_lifecycle(obs.logger, ErrorLevel, "kagura_recurring", [
          #("task_key", json.string(kagura.task_key_to_string(task_key))),
          #("outcome", json.string("slot_purge_failed")),
          #("reason", json.string(sanitize_reason(reason))),
        ])
      }
    }
  }
}

pub fn record_maintenance_stats(
  obs: Observability,
  sweep: ExpiredSessionSweepStats,
  purge: PurgeStats,
) -> Nil {
  add_non_negative(obs.metrics.ref, maint_item_base, sweep.sessions_expired)
  add_non_negative(obs.metrics.ref, maint_item_base + 1, sweep.grants_revoked)
  add_non_negative(
    obs.metrics.ref,
    maint_item_base + 2,
    sweep.bcl_jobs_enqueued,
  )
  add_non_negative(obs.metrics.ref, maint_item_base + 3, purge.flows_deleted)
  add_non_negative(obs.metrics.ref, maint_item_base + 4, purge.sessions_deleted)
  add_non_negative(obs.metrics.ref, maint_item_base + 5, purge.grants_deleted)
  add_non_negative(
    obs.metrics.ref,
    maint_item_base + 6,
    purge.refresh_tokens_deleted,
  )
  add_non_negative(obs.metrics.ref, maint_item_base + 7, purge.consents_deleted)
  let total =
    sweep.sessions_expired
    + sweep.grants_revoked
    + sweep.bcl_jobs_enqueued
    + purge.flows_deleted
    + purge.sessions_deleted
    + purge.grants_deleted
    + purge.refresh_tokens_deleted
    + purge.consents_deleted
  let level = case total > 0 {
    True -> InfoLevel
    False -> DebugLevel
  }
  log_lifecycle(obs.logger, level, "maintenance_sweep", [
    #("sessions_expired", json.int(sweep.sessions_expired)),
    #("grants_revoked", json.int(sweep.grants_revoked)),
    #("bcl_jobs_enqueued", json.int(sweep.bcl_jobs_enqueued)),
    #("flows_deleted", json.int(purge.flows_deleted)),
    #("sessions_deleted", json.int(purge.sessions_deleted)),
    #("grants_deleted", json.int(purge.grants_deleted)),
    #("refresh_tokens_deleted", json.int(purge.refresh_tokens_deleted)),
    #("consents_deleted", json.int(purge.consents_deleted)),
  ])
}

// ---------------------------------------------------------------------------
// Structured JSON logging
// ---------------------------------------------------------------------------

pub fn log_http_request(
  logger: Logger,
  role: HttpRole,
  method: String,
  route: String,
  status: Int,
  duration_ms: Int,
) -> Nil {
  let is_ops_probe =
    role == OpsRole
    && { route == "/healthz" || route == "/readyz" || route == "/metrics" }
  let level = case status >= 500, is_ops_probe, status < 400 {
    True, True, _ -> WarnLevel
    True, False, _ -> ErrorLevel
    False, True, True -> DebugLevel
    False, _, _ -> InfoLevel
  }
  log_lifecycle(logger, level, "http_request", [
    #("role", json.string(role_label(role))),
    #("method", json.string(method)),
    #("route", json.string(route)),
    #("status", json.int(status)),
    #("duration_ms", json.int(int.max(duration_ms, 0))),
  ])
}

pub fn log_lifecycle(
  logger: Logger,
  level: LogLevel,
  event: String,
  fields: List(#(String, json.Json)),
) -> Nil {
  case logger.format, level_rank(level) >= level_rank(logger.min_level) {
    JsonLogFormat, True -> {
      let ts = case exception.rescue(logger.now_ms) {
        Ok(ms) -> ms
        Error(_) -> 0
      }
      let line =
        json.object(
          list.flatten([
            [
              #("ts_ms", json.int(ts)),
              #("level", json.string(level_to_string(level))),
              #("event", json.string(event)),
            ],
            fields,
          ]),
        )
        |> json.to_string
      let _ = exception.rescue(fn() { logger.sink(line) })
      Nil
    }
    _, _ -> Nil
  }
}

fn level_rank(level: LogLevel) -> Int {
  case level {
    DebugLevel -> 0
    InfoLevel -> 1
    WarnLevel -> 2
    ErrorLevel -> 3
  }
}

fn level_to_string(level: LogLevel) -> String {
  case level {
    DebugLevel -> "debug"
    InfoLevel -> "info"
    WarnLevel -> "warn"
    ErrorLevel -> "error"
  }
}

pub fn log_format_to_string(format: LogFormat) -> String {
  case format {
    JsonLogFormat -> "json"
    NoLogFormat -> "none"
  }
}

pub fn log_level_to_string(level: LogLevel) -> String {
  level_to_string(level)
}

fn sanitize_reason(raw: String) -> String {
  let bytes = <<raw:utf8>>
  let clipped = case bit_array.byte_size(bytes) > max_reason_bytes {
    True ->
      case bit_array.slice(bytes, 0, max_reason_bytes) {
        Ok(b) -> b
        Error(Nil) -> <<>>
      }
    False -> bytes
  }
  sanitized_ascii_string(clipped, <<>>)
}

fn sanitized_ascii_string(input: BitArray, acc: BitArray) -> String {
  case input {
    <<>> ->
      case bit_array.to_string(acc) {
        Ok(s) -> s
        Error(Nil) -> "invalid_reason"
      }
    <<b, rest:bits>> if b >= 0x20 && b <= 0x7e ->
      sanitized_ascii_string(rest, <<acc:bits, b>>)
    <<_, rest:bits>> -> sanitized_ascii_string(rest, <<acc:bits, 0x5f>>)
    _ ->
      case bit_array.to_string(acc) {
        Ok(s) -> s
        Error(Nil) -> "invalid_reason"
      }
  }
}

// ---------------------------------------------------------------------------
// Prometheus Text Exposition Format 0.0.4 renderer
// ---------------------------------------------------------------------------

pub fn render_prometheus(
  metrics: Metrics,
  is_draining: Bool,
  queue_snapshots: List(
    #(String, Result(backend.QueueHealthStats, kagura.KaguraError)),
  ),
) -> String {
  let draining_val = case is_draining {
    True -> "1"
    False -> "0"
  }
  let http_req_lines = case render_http_request_series(metrics.ref, 0, []) {
    [] -> []
    series ->
      list.flatten([
        [
          "# HELP kukuri_http_requests_total Total HTTP requests by role, canonical route, and status class.",
          "# TYPE kukuri_http_requests_total counter",
        ],
        series,
      ])
  }
  let lines =
    list.flatten([
      [
        "# HELP kukuri_process_draining Whether this node is currently draining for shutdown.",
        "# TYPE kukuri_process_draining gauge",
        "kukuri_process_draining " <> draining_val,
        "# HELP kukuri_logs_dropped_total Total structured log lines dropped due to writer overload.",
        "# TYPE kukuri_logs_dropped_total counter",
        "kukuri_logs_dropped_total "
          <> int.to_string(get_counter(metrics.ref, logs_dropped_slot)),
      ],
      http_req_lines,
      [
        "# HELP kukuri_http_request_duration_seconds HTTP request duration histogram by role.",
        "# TYPE kukuri_http_request_duration_seconds histogram",
      ],
      render_http_histogram_series(metrics.ref, PublicRole),
      render_http_histogram_series(metrics.ref, InternalRole),
      render_http_histogram_series(metrics.ref, OpsRole),
      [
        "# HELP kukuri_bcl_jobs_total Total Back-Channel Logout queue events observed by this node.",
        "# TYPE kukuri_bcl_jobs_total counter",
        bcl_line(metrics.ref, 0, "claimed"),
        bcl_line(metrics.ref, 1, "delivered"),
        bcl_line(metrics.ref, 2, "retried"),
        bcl_line(metrics.ref, 3, "released"),
        bcl_line(metrics.ref, 4, "dead_lettered"),
        bcl_line(metrics.ref, 5, "lease_lost"),
        bcl_line(metrics.ref, 6, "timed_out"),
        bcl_line(metrics.ref, 7, "worker_crashed"),
        bcl_line(metrics.ref, 8, "finalize_failed"),
        bcl_line(metrics.ref, 9, "drain_aborted"),
        bcl_line(metrics.ref, 10, "reaped_requeued"),
        bcl_line(metrics.ref, 11, "reaped_failed"),
        bcl_line(metrics.ref, 12, "purged_finished"),
        bcl_line(metrics.ref, 13, "purged_failed"),
        bcl_line(metrics.ref, 14, "backend_error"),
        "# HELP kukuri_maintenance_runs_total Total recurring maintenance slot runs observed by this node.",
        "# TYPE kukuri_maintenance_runs_total counter",
        maint_run_line(metrics.ref, 0, "succeeded"),
        maint_run_line(metrics.ref, 1, "failed"),
        maint_run_line(metrics.ref, 2, "skipped_not_leader"),
        maint_run_line(metrics.ref, 3, "slot_purge_failed"),
        "# HELP kukuri_maintenance_items_total Total maintenance sweep and purge items processed by this node.",
        "# TYPE kukuri_maintenance_items_total counter",
        maint_item_line(metrics.ref, 0, "sessions_expired"),
        maint_item_line(metrics.ref, 1, "grants_revoked"),
        maint_item_line(metrics.ref, 2, "bcl_jobs_enqueued"),
        maint_item_line(metrics.ref, 3, "flows_deleted"),
        maint_item_line(metrics.ref, 4, "sessions_deleted"),
        maint_item_line(metrics.ref, 5, "grants_deleted"),
        maint_item_line(metrics.ref, 6, "refresh_tokens_deleted"),
        maint_item_line(metrics.ref, 7, "consents_deleted"),
        maint_item_line(metrics.ref, 8, "slots_purged"),
      ],
      render_queue_snapshot_lines(queue_snapshots),
    ])
  string.join(lines, "\n") <> "\n"
}

fn render_http_request_series(
  ref: CountersRef,
  rr_idx: Int,
  acc: List(String),
) -> List(String) {
  case rr_idx >= http_role_route_count {
    True -> list.reverse(acc)
    False -> {
      let #(role, route) = role_route_for_index(rr_idx)
      let next_acc = render_status_classes(ref, rr_idx, role, route, 0, acc)
      render_http_request_series(ref, rr_idx + 1, next_acc)
    }
  }
}

fn render_status_classes(
  ref: CountersRef,
  rr_idx: Int,
  role: HttpRole,
  route: String,
  sc_idx: Int,
  acc: List(String),
) -> List(String) {
  case sc_idx >= http_status_class_count {
    True -> acc
    False -> {
      let count =
        get_counter(
          ref,
          http_req_base + rr_idx * http_status_class_count + sc_idx,
        )
      let next_acc = case count > 0 {
        False -> acc
        True -> [
          "kukuri_http_requests_total{role=\""
            <> role_label(role)
            <> "\",route=\""
            <> escape_prom_label(route)
            <> "\",status_class=\""
            <> status_class_label(sc_idx)
            <> "\"} "
            <> int.to_string(count),
          ..acc
        ]
      }
      render_status_classes(ref, rr_idx, role, route, sc_idx + 1, next_acc)
    }
  }
}

fn render_http_histogram_series(
  ref: CountersRef,
  role: HttpRole,
) -> List(String) {
  let rlabel = role_label(role)
  let h_base = http_hist_base + role_index(role) * hist_role_stride
  let #(bucket_lines, running) =
    render_hist_buckets(ref, h_base, rlabel, duration_bounds_ms, 0, 0, [])
  let inf_count = running + get_counter(ref, h_base + hist_bucket_count - 1)
  let sum_ms = case inf_count == 0 {
    True -> 0
    False -> get_counter(ref, h_base + hist_bucket_count)
  }
  list.append(bucket_lines, [
    "kukuri_http_request_duration_seconds_bucket{role=\""
      <> rlabel
      <> "\",le=\"+Inf\"} "
      <> int.to_string(inf_count),
    "kukuri_http_request_duration_seconds_sum{role=\""
      <> rlabel
      <> "\"} "
      <> format_ms_as_seconds(sum_ms),
    "kukuri_http_request_duration_seconds_count{role=\""
      <> rlabel
      <> "\"} "
      <> int.to_string(inf_count),
  ])
}

fn render_hist_buckets(
  ref: CountersRef,
  h_base: Int,
  role_str: String,
  bounds: List(Int),
  idx: Int,
  running: Int,
  acc: List(String),
) -> #(List(String), Int) {
  case bounds {
    [] -> #(list.reverse(acc), running)
    [bound_ms, ..rest] -> {
      let next_running = running + get_counter(ref, h_base + idx)
      let line =
        "kukuri_http_request_duration_seconds_bucket{role=\""
        <> role_str
        <> "\",le=\""
        <> format_ms_as_seconds(bound_ms)
        <> "\"} "
        <> int.to_string(next_running)
      render_hist_buckets(ref, h_base, role_str, rest, idx + 1, next_running, [
        line,
        ..acc
      ])
    }
  }
}

fn bcl_line(ref: CountersRef, offset: Int, event_label: String) -> String {
  "kukuri_bcl_jobs_total{event=\""
  <> event_label
  <> "\"} "
  <> int.to_string(get_counter(ref, bcl_base + offset))
}

fn maint_run_line(
  ref: CountersRef,
  offset: Int,
  outcome_label: String,
) -> String {
  "kukuri_maintenance_runs_total{outcome=\""
  <> outcome_label
  <> "\"} "
  <> int.to_string(get_counter(ref, maint_run_base + offset))
}

fn maint_item_line(
  ref: CountersRef,
  offset: Int,
  item_label: String,
) -> String {
  "kukuri_maintenance_items_total{item=\""
  <> item_label
  <> "\"} "
  <> int.to_string(get_counter(ref, maint_item_base + offset))
}

fn render_queue_snapshot_lines(
  snapshots: List(
    #(String, Result(backend.QueueHealthStats, kagura.KaguraError)),
  ),
) -> List(String) {
  let scrape_ok_lines =
    list.map(snapshots, fn(pair) {
      let #(topic_raw, res) = pair
      let topic = escape_prom_label(topic_raw)
      let ok_val = case res {
        Ok(_) -> "1"
        Error(_) -> "0"
      }
      "kukuri_kagura_queue_health_scrape_ok{topic=\""
      <> topic
      <> "\"} "
      <> ok_val
    })
  let jobs_lines =
    list.flat_map(snapshots, fn(pair) {
      let #(topic_raw, res) = pair
      case res {
        Error(_) -> []
        Ok(h) -> {
          let topic = escape_prom_label(topic_raw)
          [
            queue_job_line(topic, "ready_total", h.ready_total),
            queue_job_line(topic, "ready_due", h.ready_due),
            queue_job_line(topic, "leased_active", h.leased_active),
            queue_job_line(topic, "leased_expired", h.leased_expired),
            queue_job_line(topic, "failed_dlq", h.failed_dlq),
          ]
        }
      }
    })
  let lag_lines =
    list.filter_map(snapshots, fn(pair) {
      let #(topic_raw, res) = pair
      case res {
        Error(_) -> Error(Nil)
        Ok(h) -> {
          let topic = escape_prom_label(topic_raw)
          Ok(
            "kukuri_kagura_queue_max_due_lag_seconds{topic=\""
            <> topic
            <> "\"} "
            <> int.to_string(h.max_due_lag_seconds),
          )
        }
      }
    })
  let scrape_section = case scrape_ok_lines {
    [] -> []
    lines ->
      list.append(
        [
          "# HELP kukuri_kagura_queue_health_scrape_ok Whether the kagura queue health query succeeded (1) or failed (0).",
          "# TYPE kukuri_kagura_queue_health_scrape_ok gauge",
        ],
        lines,
      )
  }
  let jobs_section = case jobs_lines {
    [] -> []
    lines ->
      list.append(
        [
          "# HELP kukuri_kagura_queue_jobs Current kagura queue job counts by topic and state.",
          "# TYPE kukuri_kagura_queue_jobs gauge",
        ],
        lines,
      )
  }
  let lag_section = case lag_lines {
    [] -> []
    lines ->
      list.append(
        [
          "# HELP kukuri_kagura_queue_max_due_lag_seconds Age in seconds of the oldest due kagura job by topic.",
          "# TYPE kukuri_kagura_queue_max_due_lag_seconds gauge",
        ],
        lines,
      )
  }
  list.flatten([scrape_section, jobs_section, lag_section])
}

fn queue_job_line(topic: String, state: String, count: Int) -> String {
  "kukuri_kagura_queue_jobs{topic=\""
  <> topic
  <> "\",state=\""
  <> state
  <> "\"} "
  <> int.to_string(count)
}

fn format_ms_as_seconds(ms: Int) -> String {
  let safe = int.max(ms, 0)
  let whole = safe / 1000
  let frac = safe % 1000
  int.to_string(whole) <> "." <> string.pad_start(int.to_string(frac), 3, "0")
}

fn escape_prom_label(raw: String) -> String {
  raw
  |> string.replace("\\", "\\\\")
  |> string.replace("\"", "\\\"")
  |> string.replace("\n", "\\n")
}
