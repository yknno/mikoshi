import exception
import gleam/bit_array
import gleam/http
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/io
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import kagura
import kagura/backend
import kagura/dispatcher
import kagura/recurring
import kukuri/internal/http/wire
import kukuri/port/store.{type PurgeStats}
import kukuri/usecase/types.{type ExpiredSessionSweepStats}
import mikoshi_kernel.{type IssuerUri}

const max_reason_bytes = 128

// Lock-free Erlang `counters` array layout (1-based indices).
// HTTP requests: 46 valid (role, route) pairs * 4 status classes = 184 slots (1..184).
// HTTP duration histograms: 3 roles * (11 buckets + sum_ms + count) = 39 slots (185..223).
// BCL job counters: 10 slots (224..233).
// Maintenance run counters: 3 slots (234..236).
// Maintenance item counters: 8 slots (237..244).
const http_req_base = 1

const http_role_route_count = 46

const http_status_class_count = 4

const http_hist_base = 185

const hist_bucket_count = 11

const hist_role_stride = 13

const bcl_base = 224

const maint_run_base = 234

const maint_item_base = 237

const total_counter_slots = 244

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

/// Creates an `Observability` instance writing JSON lines to stdout when
/// `format == JsonLogFormat`, or dropping logs when `format == NoLogFormat`.
pub fn new(format: LogFormat, level: LogLevel) -> Observability {
  let sink = case format {
    JsonLogFormat -> io.println
    NoLogFormat -> fn(_) { Nil }
  }
  new_with_sink(format, level, unix_ms, sink)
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

// ---------------------------------------------------------------------------
// Low-cardinality route classification (never includes query/tokens/raw paths)
// ---------------------------------------------------------------------------

pub fn classify_http_route(issuer: IssuerUri, path: String) -> String {
  case wire.strict_path_segments(path) {
    Error(Nil) -> "other"
    Ok(["healthz"]) -> "/healthz"
    Ok(["readyz"]) -> "/readyz"
    Ok(["metrics"]) -> "/metrics"
    Ok(segments) ->
      case
        wire.strip_prefix_segments(segments, wire.issuer_path_segments(issuer))
      {
        Error(Nil) -> "other"
        Ok(rel) -> classify_issuer_relative_route(rel)
      }
  }
}

fn classify_issuer_relative_route(rel: List(String)) -> String {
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

// Fixed (role, route) table: 4 ops + 17 public + 25 internal = 46 entries.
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
        "/.well-known/jwks.json" -> 5
        "/oauth/authorize" -> 6
        "/oauth/par" -> 7
        "/oauth/token" -> 8
        "/oauth/userinfo" -> 9
        "/oauth/revoke" -> 10
        "/oauth/logout" -> 11
        "/oauth/login/callback" -> 12
        "/oauth/login/extend" -> 13
        "/oauth/login/cancel" -> 14
        "/oauth/consent" -> 15
        "/oauth/consent/approve" -> 16
        "/oauth/consent/deny" -> 17
        "/oauth/consent/continue" -> 18
        "/oauth/consent/extend" -> 19
        _ -> 20
      }
    InternalRole ->
      case route {
        "/internal/login/complete" -> 21
        "/internal/login/extend" -> 22
        "/internal/login/cancel" -> 23
        "/internal/keyring" -> 24
        "/internal/keyring/init" -> 25
        "/internal/keyring/keys" -> 26
        "/internal/keyring/promote" -> 27
        "/internal/keyring/retire" -> 28
        "/internal/keyring/revoke" -> 29
        "/internal/clients" -> 30
        "/internal/clients/public" -> 31
        "/internal/clients/confidential" -> 32
        "/internal/clients/metadata" -> 33
        "/internal/clients/secrets/rotate" -> 34
        "/internal/clients/secrets/replace" -> 35
        "/internal/clients/secrets/complete" -> 36
        "/internal/clients/secrets/cancel" -> 37
        "/internal/sessions/terminate" -> 38
        "/internal/consents/revoke" -> 39
        "/internal/subjects/withdraw" -> 40
        "/internal/queue/health" -> 41
        "/internal/queue/dlq" -> 42
        "/internal/queue/dlq/replay" -> 43
        "/internal/queue/dlq/discard" -> 44
        _ -> 45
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
    5 -> #(PublicRole, "/.well-known/jwks.json")
    6 -> #(PublicRole, "/oauth/authorize")
    7 -> #(PublicRole, "/oauth/par")
    8 -> #(PublicRole, "/oauth/token")
    9 -> #(PublicRole, "/oauth/userinfo")
    10 -> #(PublicRole, "/oauth/revoke")
    11 -> #(PublicRole, "/oauth/logout")
    12 -> #(PublicRole, "/oauth/login/callback")
    13 -> #(PublicRole, "/oauth/login/extend")
    14 -> #(PublicRole, "/oauth/login/cancel")
    15 -> #(PublicRole, "/oauth/consent")
    16 -> #(PublicRole, "/oauth/consent/approve")
    17 -> #(PublicRole, "/oauth/consent/deny")
    18 -> #(PublicRole, "/oauth/consent/continue")
    19 -> #(PublicRole, "/oauth/consent/extend")
    20 -> #(PublicRole, "other")
    21 -> #(InternalRole, "/internal/login/complete")
    22 -> #(InternalRole, "/internal/login/extend")
    23 -> #(InternalRole, "/internal/login/cancel")
    24 -> #(InternalRole, "/internal/keyring")
    25 -> #(InternalRole, "/internal/keyring/init")
    26 -> #(InternalRole, "/internal/keyring/keys")
    27 -> #(InternalRole, "/internal/keyring/promote")
    28 -> #(InternalRole, "/internal/keyring/retire")
    29 -> #(InternalRole, "/internal/keyring/revoke")
    30 -> #(InternalRole, "/internal/clients")
    31 -> #(InternalRole, "/internal/clients/public")
    32 -> #(InternalRole, "/internal/clients/confidential")
    33 -> #(InternalRole, "/internal/clients/metadata")
    34 -> #(InternalRole, "/internal/clients/secrets/rotate")
    35 -> #(InternalRole, "/internal/clients/secrets/replace")
    36 -> #(InternalRole, "/internal/clients/secrets/complete")
    37 -> #(InternalRole, "/internal/clients/secrets/cancel")
    38 -> #(InternalRole, "/internal/sessions/terminate")
    39 -> #(InternalRole, "/internal/consents/revoke")
    40 -> #(InternalRole, "/internal/subjects/withdraw")
    41 -> #(InternalRole, "/internal/queue/health")
    42 -> #(InternalRole, "/internal/queue/dlq")
    43 -> #(InternalRole, "/internal/queue/dlq/replay")
    44 -> #(InternalRole, "/internal/queue/dlq/discard")
    _ -> #(InternalRole, "other")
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
  add_counter(metrics.ref, h_base + bucket_idx, 1)
  add_counter(metrics.ref, h_base + hist_bucket_count, safe_dur)
  add_counter(metrics.ref, h_base + hist_bucket_count + 1, 1)
}

/// Wraps a pure `Request(String) -> Response(String)` handler to record
/// low-cardinality Prometheus metrics and emit structured JSON logs without
/// ever logging query strings, headers, cookies, tokens, or request bodies.
pub fn wrap_http_handler(
  obs: Observability,
  role: HttpRole,
  issuer: IssuerUri,
  handler: fn(Request(String)) -> Response(String),
) -> fn(Request(String)) -> Response(String) {
  fn(req) {
    let start = monotonic_ms()
    let resp = handler(req)
    let duration_ms = int.max(monotonic_ms() - start, 0)
    let route = classify_http_route(issuer, req.path)
    let method = string.uppercase(http.method_to_string(req.method))
    record_http_request(obs.metrics, role, route, resp.status, duration_ms)
    log_http_request(obs.logger, role, method, route, resp.status, duration_ms)
    resp
  }
}

pub fn dispatcher_observer(
  obs: Observability,
) -> fn(dispatcher.DispatcherEvent) -> Nil {
  fn(ev) {
    case ev {
      dispatcher.JobsClaimed(topic:, count:) -> {
        add_counter(obs.metrics.ref, bcl_base, count)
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
        add_counter(obs.metrics.ref, bcl_base + 5, 1)
        log_lifecycle(obs.logger, WarnLevel, "kagura_dispatcher", [
          #("topic", json.string(kagura.topic_name_to_string(topic))),
          #("kind", json.string("job_hard_timeout")),
          #("job_id", json.int(kagura.job_id_to_int(job_id))),
          #("attempt", json.int(attempt)),
          #("duration_ms", json.int(int.max(duration_ms, 0))),
        ])
      }
      dispatcher.JobFinalizeFailed(topic:, job_id:, attempt:, reason:) -> {
        add_counter(obs.metrics.ref, bcl_base + 6, 1)
        log_lifecycle(obs.logger, ErrorLevel, "kagura_dispatcher", [
          #("topic", json.string(kagura.topic_name_to_string(topic))),
          #("kind", json.string("job_finalize_failed")),
          #("job_id", json.int(kagura.job_id_to_int(job_id))),
          #("attempt", json.int(attempt)),
          #("reason", json.string(sanitize_reason(reason))),
        ])
      }
      dispatcher.JobsReaped(topic:, count:) -> {
        add_counter(obs.metrics.ref, bcl_base + 7, count)
        log_lifecycle(obs.logger, WarnLevel, "kagura_dispatcher", [
          #("topic", json.string(kagura.topic_name_to_string(topic))),
          #("kind", json.string("jobs_reaped")),
          #("count", json.int(count)),
        ])
      }
      dispatcher.JobsPurged(topic:, count:) -> {
        add_counter(obs.metrics.ref, bcl_base + 8, count)
        log_lifecycle(obs.logger, InfoLevel, "kagura_dispatcher", [
          #("topic", json.string(kagura.topic_name_to_string(topic))),
          #("kind", json.string("jobs_purged")),
          #("count", json.int(count)),
        ])
      }
      dispatcher.DispatcherBackendError(topic:, operation:, reason:) -> {
        add_counter(obs.metrics.ref, bcl_base + 9, 1)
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
        add_counter(obs.metrics.ref, maint_item_base + 7, count)
        log_lifecycle(obs.logger, InfoLevel, "kagura_recurring", [
          #("task_key", json.string(kagura.task_key_to_string(task_key))),
          #("outcome", json.string("slots_purged")),
          #("count", json.int(count)),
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
  add_counter(obs.metrics.ref, maint_item_base, sweep.sessions_expired)
  add_counter(obs.metrics.ref, maint_item_base + 1, sweep.bcl_jobs_enqueued)
  add_counter(obs.metrics.ref, maint_item_base + 2, purge.flows_deleted)
  add_counter(obs.metrics.ref, maint_item_base + 3, purge.sessions_deleted)
  add_counter(obs.metrics.ref, maint_item_base + 4, purge.grants_deleted)
  add_counter(
    obs.metrics.ref,
    maint_item_base + 5,
    purge.refresh_tokens_deleted,
  )
  add_counter(obs.metrics.ref, maint_item_base + 6, purge.consents_deleted)
  let total =
    sweep.sessions_expired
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
  let level = case status >= 500, is_ops_probe && status < 400 {
    True, _ -> WarnLevel
    False, True -> DebugLevel
    False, False -> InfoLevel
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
      let line =
        json.object(
          list.flatten([
            [
              #("ts_ms", json.int(logger.now_ms())),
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
  let lines =
    list.flatten([
      [
        "# HELP kukuri_process_draining Whether this node is currently draining for shutdown.",
        "# TYPE kukuri_process_draining gauge",
        "kukuri_process_draining " <> draining_val,
        "# HELP kukuri_http_requests_total Total HTTP requests by role, canonical route, and status class.",
        "# TYPE kukuri_http_requests_total counter",
      ],
      render_http_request_series(metrics.ref, 0, []),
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
        bcl_line(metrics.ref, 5, "timed_out"),
        bcl_line(metrics.ref, 6, "finalize_failed"),
        bcl_line(metrics.ref, 7, "reaped"),
        bcl_line(metrics.ref, 8, "purged"),
        bcl_line(metrics.ref, 9, "backend_error"),
        "# HELP kukuri_maintenance_runs_total Total recurring maintenance slot runs observed by this node.",
        "# TYPE kukuri_maintenance_runs_total counter",
        maint_run_line(metrics.ref, 0, "succeeded"),
        maint_run_line(metrics.ref, 1, "failed"),
        maint_run_line(metrics.ref, 2, "skipped_not_leader"),
        "# HELP kukuri_maintenance_items_total Total maintenance sweep and purge items processed by this node.",
        "# TYPE kukuri_maintenance_items_total counter",
        maint_item_line(metrics.ref, 0, "sessions_expired"),
        maint_item_line(metrics.ref, 1, "bcl_jobs_enqueued"),
        maint_item_line(metrics.ref, 2, "flows_deleted"),
        maint_item_line(metrics.ref, 3, "sessions_deleted"),
        maint_item_line(metrics.ref, 4, "grants_deleted"),
        maint_item_line(metrics.ref, 5, "refresh_tokens_deleted"),
        maint_item_line(metrics.ref, 6, "consents_deleted"),
        maint_item_line(metrics.ref, 7, "slots_purged"),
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
  let sum_ms = get_counter(ref, h_base + hist_bucket_count)
  let total_count = get_counter(ref, h_base + hist_bucket_count + 1)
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
      <> int.to_string(total_count),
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
  case snapshots {
    [] -> []
    _ -> {
      let header = [
        "# HELP kukuri_kagura_queue_health_scrape_ok Whether the kagura queue health query succeeded (1) or failed (0).",
        "# TYPE kukuri_kagura_queue_health_scrape_ok gauge",
        "# HELP kukuri_kagura_queue_jobs Current kagura queue job counts by topic and state.",
        "# TYPE kukuri_kagura_queue_jobs gauge",
        "# HELP kukuri_kagura_queue_max_due_lag_seconds Age in seconds of the oldest due kagura job by topic.",
        "# TYPE kukuri_kagura_queue_max_due_lag_seconds gauge",
      ]
      let body =
        list.flat_map(snapshots, fn(pair) {
          let #(topic_raw, res) = pair
          let topic = escape_prom_label(topic_raw)
          case res {
            Error(_) -> [
              "kukuri_kagura_queue_health_scrape_ok{topic=\""
              <> topic
              <> "\"} 0",
            ]
            Ok(h) -> [
              "kukuri_kagura_queue_health_scrape_ok{topic=\""
                <> topic
                <> "\"} 1",
              queue_job_line(topic, "ready_total", h.ready_total),
              queue_job_line(topic, "ready_due", h.ready_due),
              queue_job_line(topic, "leased_active", h.leased_active),
              queue_job_line(topic, "leased_expired", h.leased_expired),
              queue_job_line(topic, "failed_dlq", h.failed_dlq),
              "kukuri_kagura_queue_max_due_lag_seconds{topic=\""
                <> topic
                <> "\"} "
                <> int.to_string(h.max_due_lag_seconds),
            ]
          }
        })
      list.append(header, body)
    }
  }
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
