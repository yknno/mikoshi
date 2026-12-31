import envoy
import exception
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/http.{Get}
import gleam/http/request
import gleam/httpc
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/static_supervisor
import gleam/result
import gleam/string
import kukuri
import kukuri/app
import kukuri/config
import kukuri/crypto/adapter
import kukuri/http/internal as http_internal
import kukuri/http/server as http_server
import kukuri/internal/http/wire
import kukuri/observability
import kukuri/port/store
import kukuri/postgres/schema as pg_schema
import kukuri/postgres/store as pg_store
import kukuri/runtime
import kukuri_grant/claims
import kukuri_keyring
import mikoshi_contracts
import pog

type SignalRef

@external(erlang, "os_signal_ffi", "install")
fn os_signal_install(target: process.Pid) -> Result(SignalRef, String)

@external(erlang, "os_signal_ffi", "notify_signal_for_test")
fn notify_signal_for_test(sig: String) -> Nil

@external(erlang, "os_signal_ffi", "has_default_signal_handler")
fn has_default_signal_handler() -> Bool

@external(erlang, "os_signal_ffi", "has_kukuri_signal_handler")
fn has_kukuri_signal_handler() -> Bool

@external(erlang, "os_signal_ffi", "stop_supervisor")
fn stop_supervisor_ffi(pid: process.Pid, timeout_ms: Int) -> Nil

@external(erlang, "os_signal_ffi", "is_process_alive")
fn is_process_alive_ffi(pid: process.Pid) -> Bool

type LoggerLevel

@external(erlang, "app_test_ffi", "silence_logger_level")
fn silence_logger_level() -> LoggerLevel

@external(erlang, "app_test_ffi", "restore_logger_level")
fn restore_logger_level(level: LoggerLevel) -> Nil

@external(erlang, "app_test_ffi", "capture_logs")
fn capture_logs() -> Nil

@external(erlang, "app_test_ffi", "stop_capture_logs")
fn stop_capture_logs() -> List(String)

@external(erlang, "app_test_ffi", "log_listener_like_report")
fn log_listener_like_report(password: String) -> Nil

@external(erlang, "app_test_ffi", "log_term_for_redaction_test")
fn log_term_for_redaction_test(term: a) -> Nil

@external(erlang, "log_redaction_ffi", "install")
fn install_log_redaction() -> Nil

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

fn map_lookup(
  entries: List(#(String, String)),
) -> fn(String) -> Result(String, Nil) {
  let d = dict.from_list(entries)
  fn(k) { dict.get(d, k) }
}

fn base_valid_env() -> List(#(String, String)) {
  [
    #("KUKURI_ISSUER", "https://id.example.com"),
    #("KUKURI_DATABASE_URL", test_database_url()),
    #("KUKURI_CLIENT_SECRET_PEPPER", b64_32(0x11)),
    #("KUKURI_KEY_ENCRYPTION_KEY", b64_32(0x22)),
    #("KUKURI_LOGIN_UI_URL", "https://login.example.com/sign-in"),
    #("KUKURI_CONSENT_UI_URL", "https://id.example.com/consent"),
    #(
      "KUKURI_INTERNAL_ADMIN_TOKENS",
      "admin-tok-0123456789abcdef0123456789abcdef",
    ),
    #(
      "KUKURI_INTERNAL_LOGIN_TOKENS",
      "login-tok-0123456789abcdef0123456789abcdef",
    ),
    #("KUKURI_LOG_FORMAT", "none"),
  ]
}

fn with_override(
  entries: List(#(String, String)),
  key: String,
  value: String,
) -> List(#(String, String)) {
  entries
  |> dict.from_list
  |> dict.insert(key, value)
  |> dict.to_list
}

fn without_key(
  entries: List(#(String, String)),
  key: String,
) -> List(#(String, String)) {
  entries
  |> dict.from_list
  |> dict.delete(key)
  |> dict.to_list
}

fn reset_test_db() -> Nil {
  let pool_name = process.new_name("kukuri_app_test_reset")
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

fn httpc_get_result(port: Int, path: String, auth_token: Option(String)) {
  let base_req =
    request.new()
    |> request.set_method(Get)
    |> request.set_scheme(http.Http)
    |> request.set_host("127.0.0.1")
    |> request.set_port(port)
    |> request.set_path(path)
  let req = case auth_token {
    None -> base_req
    Some(tok) -> request.set_header(base_req, "authorization", "Bearer " <> tok)
  }
  httpc.send(req)
}

fn httpc_get(port: Int, path: String, auth_token: Option(String)) {
  let assert Ok(resp) = httpc_get_result(port, path, auth_token)
  resp
}

fn poll_for_draining(port: Int, remaining_ms: Int) -> Bool {
  case httpc_get_result(port, "/readyz", None) {
    Ok(resp) if resp.status == 503 -> string.contains(resp.body, "\"draining\"")
    _ if remaining_ms > 0 -> {
      process.sleep(20)
      poll_for_draining(port, remaining_ms - 20)
    }
    _ -> False
  }
}

fn poll_until_default_signal_handler(remaining_ms: Int) -> Bool {
  case has_default_signal_handler() && !has_kukuri_signal_handler() {
    True -> True
    False if remaining_ms > 0 -> {
      process.sleep(10)
      poll_until_default_signal_handler(remaining_ms - 10)
    }
    False -> False
  }
}

pub fn config_from_lookup_defaults_validation_and_secret_redaction_test() {
  // 1. Default all-in-one config and summary redaction.
  let env = base_valid_env()
  let assert Ok(cfg) = config.from_lookup(map_lookup(env))
  assert cfg.notifier_mode == config.PostgresNotifierMode
  assert cfg.shutdown.shutdown_timeout_ms == 30_000
  assert option.is_some(cfg.public_role)
  assert option.is_some(cfg.internal_role)
  assert option.is_some(cfg.ops_role)
  assert option.is_some(cfg.bcl_worker)
  assert option.is_some(cfg.maintenance_worker)
  let summary = config.format_summary(cfg)
  assert string.contains(summary, "issuer=https://id.example.com")
  assert string.contains(summary, "notifier=postgres")
  assert string.contains(summary, "shutdown_timeout_ms=30000")
  assert !string.contains(summary, b64_32(0x11))
  assert !string.contains(summary, b64_32(0x22))
  assert !string.contains(summary, "admin-tok-0123456789abcdef0123456789abcdef")
  assert !string.contains(summary, "login-tok-0123456789abcdef0123456789abcdef")
  assert !string.contains(summary, test_database_url())

  let bound_summary =
    config.format_summary_with_ports(
      cfg,
      Some(18_080),
      Some(18_081),
      Some(19_090),
    )
  assert string.contains(bound_summary, "public(127.0.0.1:18080)")
  assert string.contains(bound_summary, "internal(127.0.0.1:18081")
  assert string.contains(bound_summary, "ops(127.0.0.1:19090)")

  // Standalone login check & default ports reject default SignedAssertionOnly.
  assert app.validate_standalone_login_mode(cfg)
    == Error(app.UnsupportedStandaloneLoginMode)
  let assert Error(app.UnsupportedStandaloneLoginMode) =
    app.default_production_ports_for_config(cfg)

  // 2. Split-role config omits UI URLs and internal tokens cleanly.
  let split_env =
    env
    |> without_key("KUKURI_LOGIN_UI_URL")
    |> without_key("KUKURI_CONSENT_UI_URL")
    |> without_key("KUKURI_INTERNAL_ADMIN_TOKENS")
    |> without_key("KUKURI_INTERNAL_LOGIN_TOKENS")
    |> with_override("KUKURI_ROLES", "ops,bcl_worker,maintenance_worker")
    |> with_override("KUKURI_NOTIFIER_MODE", "local")
  let assert Ok(split_cfg) = config.from_lookup(map_lookup(split_env))
  assert split_cfg.notifier_mode == config.LocalNotifierMode
  assert split_cfg.public_role == None
  assert split_cfg.internal_role == None
  assert option.is_some(split_cfg.ops_role)
  assert option.is_some(split_cfg.bcl_worker)
  assert option.is_some(split_cfg.maintenance_worker)
  assert app.validate_standalone_login_mode(split_cfg) == Ok(Nil)
  assert result.is_ok(app.default_production_ports_for_config(split_cfg))

  // 3. Shared token across admin and login lists merges scopes without duplicate error.
  let shared_tok = "shared-tok-0123456789abcdef0123456789abcdef"
  let merged_env =
    env
    |> with_override("KUKURI_INTERNAL_ADMIN_TOKENS", shared_tok)
    |> with_override("KUKURI_INTERNAL_LOGIN_TOKENS", shared_tok)
    |> with_override("KUKURI_INTERNAL_LOGIN_MODE", "TRUSTED_DIRECT")
  let assert Ok(merged_cfg) = config.from_lookup(map_lookup(merged_env))
  let assert Some(int_role) = merged_cfg.internal_role
  assert int_role.login_submission_mode == http_internal.TrustedDirectOnly
  assert app.validate_standalone_login_mode(merged_cfg) == Ok(Nil)
  assert result.is_ok(app.default_production_ports_for_config(merged_cfg))

  // Whitespace-only optional lists behave like empty (unset).
  let ws_list_env =
    env
    |> with_override("KUKURI_PREVIOUS_CLIENT_SECRET_PEPPERS", "   ")
    |> with_override("KUKURI_INTERNAL_ADMIN_TOKENS", "   ")
  assert result.is_ok(config.from_lookup(map_lookup(ws_list_env)))

  // Intra-list duplicate token is rejected.
  let dup_env =
    with_override(
      env,
      "KUKURI_INTERNAL_ADMIN_TOKENS",
      shared_tok <> "," <> shared_tok,
    )
  assert config.from_lookup(map_lookup(dup_env))
    == Error(config.InvalidInternalConfig(http_internal.DuplicateBearerToken))

  // 4. Missing required env vars & empty string fail closed; unset KUKURI_DATABASE_URL falls back.
  assert config.from_lookup(map_lookup(without_key(env, "KUKURI_ISSUER")))
    == Error(config.MissingEnvVar("KUKURI_ISSUER"))
  assert config.from_lookup(map_lookup(without_key(env, "KUKURI_DATABASE_URL")))
    == Error(config.MissingEnvVar("KUKURI_DATABASE_URL"))
  let db_fallback_env =
    env
    |> without_key("KUKURI_DATABASE_URL")
    |> with_override("DATABASE_URL", test_database_url())
  assert result.is_ok(config.from_lookup(map_lookup(db_fallback_env)))
  let blank_fallback_env =
    env
    |> without_key("KUKURI_DATABASE_URL")
    |> with_override("DATABASE_URL", "   ")
  assert config.from_lookup(map_lookup(blank_fallback_env))
    == Error(config.InvalidEnvVar("DATABASE_URL", "must not be blank"))
  let empty_db_with_fallback =
    env
    |> with_override("KUKURI_DATABASE_URL", "")
    |> with_override("DATABASE_URL", test_database_url())
  assert config.from_lookup(map_lookup(empty_db_with_fallback))
    == Error(config.InvalidEnvVar("KUKURI_DATABASE_URL", "must not be blank"))
  assert config.from_lookup(
      map_lookup(with_override(env, "KUKURI_DATABASE_URL", "   ")),
    )
    == Error(config.InvalidEnvVar("KUKURI_DATABASE_URL", "must not be blank"))
  assert config.from_lookup(map_lookup(with_override(env, "KUKURI_ROLES", "")))
    == Error(config.InvalidEnvVar("KUKURI_ROLES", "must not be blank"))
  assert config.from_lookup(
      map_lookup(without_key(env, "KUKURI_CLIENT_SECRET_PEPPER")),
    )
    == Error(config.MissingEnvVar("KUKURI_CLIENT_SECRET_PEPPER"))

  // 5. Invalid secrets never leak sentinel values in format_error.
  let secret_sentinel = "super-secret-invalid-pepper-value-do-not-leak"
  let bad_pepper_env =
    with_override(env, "KUKURI_CLIENT_SECRET_PEPPER", secret_sentinel)
  let assert Error(bad_pepper_err) =
    config.from_lookup(map_lookup(bad_pepper_env))
  assert !string.contains(config.format_error(bad_pepper_err), secret_sentinel)

  let kek_sentinel = "super-secret-invalid-kek-value-do-not-leak"
  let assert Error(bad_kek_err) =
    config.from_lookup(
      map_lookup(with_override(env, "KUKURI_KEY_ENCRYPTION_KEY", kek_sentinel)),
    )
  assert !string.contains(config.format_error(bad_kek_err), kek_sentinel)

  let db_pw_sentinel = "super-secret-db-password-do-not-leak"
  let bad_db_url =
    "postgres://mikoshi:"
    <> db_pw_sentinel
    <> "@db.example.com:5432/mikoshi?sslmode=disable"
  let assert Error(bad_db_err) =
    config.from_lookup(
      map_lookup(with_override(env, "KUKURI_DATABASE_URL", bad_db_url)),
    )
  assert !string.contains(config.format_error(bad_db_err), db_pw_sentinel)

  // Strict canonical base64url rejects padding, standard +//, internal whitespace, and non-canonical trailing bits.
  let padded_pepper = b64_32(0x11) <> "="
  let assert Error(config.InvalidEnvVar("KUKURI_CLIENT_SECRET_PEPPER", _)) =
    config.from_lookup(
      map_lookup(with_override(
        env,
        "KUKURI_CLIENT_SECRET_PEPPER",
        padded_pepper,
      )),
    )
  let bad_chars_pepper = string.repeat("+", 43)
  let assert Error(config.InvalidEnvVar("KUKURI_CLIENT_SECRET_PEPPER", _)) =
    config.from_lookup(
      map_lookup(with_override(
        env,
        "KUKURI_CLIENT_SECRET_PEPPER",
        bad_chars_pepper,
      )),
    )
  let space_pepper =
    string.slice(b64_32(0x11), 0, 10)
    <> " "
    <> string.slice(b64_32(0x11), 11, 32)
  let assert Error(config.InvalidEnvVar("KUKURI_CLIENT_SECRET_PEPPER", _)) =
    config.from_lookup(
      map_lookup(with_override(env, "KUKURI_CLIENT_SECRET_PEPPER", space_pepper)),
    )
  let non_canonical_pepper = string.repeat("A", 42) <> "B"
  let assert Error(config.InvalidEnvVar("KUKURI_CLIENT_SECRET_PEPPER", _)) =
    config.from_lookup(
      map_lookup(with_override(
        env,
        "KUKURI_CLIENT_SECRET_PEPPER",
        non_canonical_pepper,
      )),
    )

  // Pepper ring duplicates and >4 previous peppers fail in config.from_lookup.
  let assert Error(config.InvalidEnvVar(
    "KUKURI_PREVIOUS_CLIENT_SECRET_PEPPERS",
    _,
  )) =
    config.from_lookup(
      map_lookup(with_override(
        env,
        "KUKURI_PREVIOUS_CLIENT_SECRET_PEPPERS",
        b64_32(0x11),
      )),
    )
  let assert Error(config.InvalidEnvVar(
    "KUKURI_PREVIOUS_CLIENT_SECRET_PEPPERS",
    _,
  )) =
    config.from_lookup(
      map_lookup(with_override(
        env,
        "KUKURI_PREVIOUS_CLIENT_SECRET_PEPPERS",
        b64_32(0x31) <> "," <> b64_32(0x31),
      )),
    )
  let five_peppers =
    string.join(
      [b64_32(0x31), b64_32(0x32), b64_32(0x33), b64_32(0x34), b64_32(0x35)],
      ",",
    )
  let assert Error(config.InvalidEnvVar(
    "KUKURI_PREVIOUS_CLIENT_SECRET_PEPPERS",
    _,
  )) =
    config.from_lookup(
      map_lookup(with_override(
        env,
        "KUKURI_PREVIOUS_CLIENT_SECRET_PEPPERS",
        five_peppers,
      )),
    )

  // Valid base64url but wrong length (16 bytes) rejected.
  let short_pepper =
    adapter.base64url_encode(<<
      1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    >>)
  let assert Error(config.InvalidEnvVar("KUKURI_CLIENT_SECRET_PEPPER", _)) =
    config.from_lookup(
      map_lookup(with_override(env, "KUKURI_CLIENT_SECRET_PEPPER", short_pepper)),
    )

  // 6. Accurate bounds messages for internal max body and refresh grace.
  let assert Error(config.InvalidEnvVar(
    "KUKURI_INTERNAL_MAX_BODY_BYTES",
    msg_mb,
  )) =
    config.from_lookup(
      map_lookup(with_override(env, "KUKURI_INTERNAL_MAX_BODY_BYTES", "100")),
    )
  assert string.contains(msg_mb, "256")
  assert string.contains(msg_mb, "65536")

  let assert Error(config.InvalidEnvVar("KUKURI_REFRESH_GRACE_SECONDS", msg_rg)) =
    config.from_lookup(
      map_lookup(with_override(env, "KUKURI_REFRESH_GRACE_SECONDS", "61")),
    )
  assert string.contains(msg_rg, "0")
  assert string.contains(msg_rg, "60")

  // Invalid TTL rejected.
  let assert Error(config.InvalidUsecaseConfig(_)) =
    config.from_lookup(
      map_lookup(with_override(env, "KUKURI_SESSION_IDLE_TTL_SECONDS", "999999")),
    )

  // 7. Remote sslmode=verify-ca fails fast when postgres notifier is enabled.
  let verify_ca_url =
    "postgres://mikoshi:mikoshi@db.example.com:5432/mikoshi?sslmode=verify-ca"
  let assert Error(config.InvalidDatabaseUrl(_)) =
    config.from_lookup(
      map_lookup(with_override(env, "KUKURI_DATABASE_URL", verify_ca_url)),
    )

  // 8. Overlapping listener binds rejected (0.0.0.0:8080 vs 127.0.0.1:8080).
  let overlap_env =
    env
    |> with_override("KUKURI_PUBLIC_HOST", "0.0.0.0")
    |> with_override("KUKURI_PUBLIC_PORT", "8080")
    |> with_override("KUKURI_INTERNAL_HOST", "127.0.0.1")
    |> with_override("KUKURI_INTERNAL_PORT", "8080")
  let assert Error(config.InvalidTopology(runtime.DuplicateListenerBinding(
    _,
    8080,
  ))) = config.from_lookup(map_lookup(overlap_env))

  // 9. CLI command parser.
  assert kukuri.parse_command([]) == Ok(kukuri.ServeCommand)
  assert kukuri.parse_command(["serve"]) == Ok(kukuri.ServeCommand)
  assert kukuri.parse_command(["serve", "--help"]) == Ok(kukuri.HelpCommand)
  assert kukuri.parse_command(["serve", "-h"]) == Ok(kukuri.HelpCommand)
  assert kukuri.parse_command(["serve", "--extra"])
    == Error("unexpected arguments for serve")
  assert kukuri.parse_command(["migrate"]) == Ok(kukuri.MigrateCommand)
  assert kukuri.parse_command(["migrate", "--help"]) == Ok(kukuri.HelpCommand)
  assert kukuri.parse_command(["migrate", "--dry-run"])
    == Error("unexpected arguments for migrate")
  assert kukuri.parse_command(["check-config"]) == Ok(kukuri.CheckConfigCommand)
  assert kukuri.parse_command(["check-config", "--help"])
    == Ok(kukuri.HelpCommand)
  assert kukuri.parse_command(["check-config", "extra"])
    == Error("unexpected arguments for check-config")
  assert kukuri.parse_command(["bootstrap-key", "k1"])
    == Ok(kukuri.BootstrapKeyCommand("k1"))
  assert kukuri.parse_command(["bootstrap-key", "--help"])
    == Ok(kukuri.HelpCommand)
  assert kukuri.parse_command(["bootstrap-key", "-h"]) == Ok(kukuri.HelpCommand)
  assert kukuri.parse_command(["bootstrap-key", " k1 "])
    == Error(
      "bootstrap-key <key_id> must not have leading or trailing whitespace",
    )
  assert kukuri.parse_command(["bootstrap-key", "-flag"])
    == Error("bootstrap-key <key_id> must not start with '-'")
  assert kukuri.parse_command(["bootstrap-key", "   "])
    == Error("bootstrap-key <key_id> must not be empty")
  assert kukuri.parse_command(["bootstrap-key", "k1", "extra"])
    == Error("unexpected arguments for bootstrap-key")
  assert kukuri.parse_command(["--help"]) == Ok(kukuri.HelpCommand)
  assert kukuri.parse_command(["-h"]) == Ok(kukuri.HelpCommand)
  assert kukuri.parse_command(["--help", "extra"])
    == Error("unexpected arguments for help")
  assert kukuri.parse_command(["-h", "extra"])
    == Error("unexpected arguments for help")
  assert kukuri.parse_command(["help"]) == Ok(kukuri.HelpCommand)
  assert kukuri.parse_command(["help", "extra"])
    == Error("unexpected arguments for help")
  assert result.is_error(kukuri.parse_command(["bootstrap-key"]))
  assert result.is_error(kukuri.parse_command(["bootstrap-key", ""]))
  assert kukuri.parse_command(["bogus"]) == Error("unknown command: bogus")
}

pub fn app_postgres_live_lifecycle_and_sigterm_graceful_shutdown_test() {
  reset_test_db()
  let admin_tok = "admin-tok-0123456789abcdef0123456789abcdef"
  let env =
    base_valid_env()
    |> with_override("KUKURI_INTERNAL_LOGIN_MODE", "trusted_direct")
    |> with_override("KUKURI_PUBLIC_PORT", "0")
    |> with_override("KUKURI_INTERNAL_PORT", "0")
    |> with_override("KUKURI_OPS_PORT", "0")
    |> with_override("KUKURI_BCL_POLL_INTERVAL_MS", "50")
    |> with_override("KUKURI_MAINTENANCE_POLL_INTERVAL_MS", "50")
    |> with_override("KUKURI_SHUTDOWN_DRAIN_MS", "1000")
    |> with_override("KUKURI_SHUTDOWN_TIMEOUT_MS", "10000")
    |> with_override("KUKURI_DB_AUTO_MIGRATE", "true")
    |> with_override("KUKURI_NODE_ID", "app-e2e-node-1")

  let assert Ok(db_cfg) = config.database_config_from_lookup(map_lookup(env))
  let assert Ok(Nil) = app.run_migrations(db_cfg)
  let assert Ok(boot_cfg) =
    config.bootstrap_key_config_from_lookup(map_lookup(env))
  let assert Ok(Nil) = app.run_bootstrap_key(boot_cfg, "app-e2e-k1")

  let assert Ok(app_cfg) = config.from_lookup(map_lookup(env))
  let assert Ok(ports) = app.default_production_ports_for_config(app_cfg)

  let ready_box = process.new_subject()
  let done_box = process.new_subject()
  let owner_pid =
    process.spawn_unlinked(fn() {
      let res =
        app.start_and_await_shutdown(app_cfg, ports, fn(running) {
          process.send(ready_box, app.listener_ports(running))
        })
      process.send(done_box, res)
    })
  use <- exception.defer(fn() {
    case is_process_alive_ffi(owner_pid) {
      True ->
        case has_kukuri_signal_handler() {
          True -> {
            notify_signal_for_test("sigterm")
            let _ = process.receive(done_box, within: 5000)
            Nil
          }
          False -> {
            process.kill(owner_pid)
            let _ = poll_until_default_signal_handler(2000)
            Nil
          }
        }
      False -> Nil
    }
  })

  let assert Ok(bound) = process.receive(ready_box, within: 5000)
  let assert Some(pub_port) = bound.public_port
  let assert Some(int_port) = bound.internal_port
  let assert Some(ops_port) = bound.ops_port

  let health_resp = httpc_get(ops_port, "/healthz", None)
  assert health_resp.status == 200
  assert string.contains(health_resp.body, "\"ok\"")

  let ready_resp = httpc_get(ops_port, "/readyz", None)
  assert ready_resp.status == 200
  assert string.contains(ready_resp.body, "\"ready\"")

  let disc_resp = httpc_get(pub_port, "/.well-known/openid-configuration", None)
  assert disc_resp.status == 200
  assert string.contains(disc_resp.body, "https://id.example.com")

  let queue_resp =
    httpc_get(int_port, "/internal/queue/health", Some(admin_tok))
  assert queue_resp.status == 200

  assert has_kukuri_signal_handler()

  notify_signal_for_test("sigterm")
  // Poll /readyz until it flips to 503 draining within the 1000ms grace window.
  assert poll_for_draining(ops_port, 600)
  // Double-SIGTERM during drain must not kill the VM or corrupt handler restore.
  notify_signal_for_test("sigterm")

  assert process.receive(done_box, within: 5000) == Ok(Ok("sigterm"))
  assert has_default_signal_handler()
  assert !has_kukuri_signal_handler()
}

pub fn app_start_failure_cleans_up_resources_without_crash_report_test() {
  // 1. Force DepsBuildFailed AFTER pg_sup starts, wait_until_ready succeeds, and
  // PostgresNotifier starts so both notifier and pg_sup cleanup paths execute.
  let env =
    base_valid_env()
    |> with_override("KUKURI_NOTIFIER_MODE", "postgres")
    |> with_override("KUKURI_INTERNAL_LOGIN_MODE", "trusted_direct")
    |> with_override("KUKURI_PUBLIC_PORT", "0")
    |> with_override("KUKURI_INTERNAL_PORT", "0")
    |> with_override("KUKURI_OPS_PORT", "0")
  let assert Ok(base_cfg) = config.from_lookup(map_lookup(env))
  let bad_cfg =
    config.AppConfig(
      ..base_cfg,
      secrets: runtime.PepperedSecrets(
        ..base_cfg.secrets,
        current_client_secret_pepper: <<>>,
      ),
    )
  let assert Ok(ports) = app.default_production_ports_for_config(base_cfg)
  let assert Error(app.DepsBuildFailed(runtime.InvalidClientSecretPepper(_))) =
    app.start(bad_cfg, ports)

  // 2. Force eaddrinuse during runtime.start_supervised by occupying the ops port.
  let port_box = process.new_subject()
  let assert Ok(occupy_bind) =
    http_server.new_bind_config(
      interface: "127.0.0.1",
      port: 0,
      max_body_bytes: 1024,
      on_listen: Some(fn(p, _scheme, _addr) { process.send(port_box, p) }),
    )
  let assert Ok(occupier) =
    http_server.start(occupy_bind, fn(_) { wire.not_found_json() })
  use <- exception.defer(fn() { stop_supervisor_ffi(occupier.pid, 5000) })
  let assert Ok(occupied_port) = process.receive(port_box, within: 5000)

  let conflict_env =
    env
    |> with_override("KUKURI_ROLES", "ops")
    |> with_override("KUKURI_OPS_PORT", int.to_string(occupied_port))
  let assert Ok(conflict_cfg) = config.from_lookup(map_lookup(conflict_env))
  let assert Ok(conflict_ports) =
    app.default_production_ports_for_config(conflict_cfg)
  let conflict_result = {
    let prev_level = silence_logger_level()
    use <- exception.defer(fn() { restore_logger_level(prev_level) })
    app.start(conflict_cfg, conflict_ports)
  }
  let assert Error(app.RuntimeStartFailed(_)) = conflict_result
}

pub fn app_supervisor_down_and_dead_caller_signal_restore_test() {
  // 1. SupervisorDown during await_shutdown does not kill the caller, cleans up
  // remaining resources, and restores erl_signal_handler.
  let env =
    base_valid_env()
    |> with_override("KUKURI_ROLES", "ops")
    |> with_override("KUKURI_NOTIFIER_MODE", "postgres")
    |> with_override("KUKURI_OPS_PORT", "0")
    |> with_override("KUKURI_SHUTDOWN_DRAIN_MS", "500")
    |> with_override("KUKURI_SHUTDOWN_TIMEOUT_MS", "5000")
  let assert Ok(app_cfg) = config.from_lookup(map_lookup(env))
  let assert Ok(ports) = app.default_production_ports_for_config(app_cfg)

  let sup_box = process.new_subject()
  let done_box = process.new_subject()
  let owner_pid =
    process.spawn_unlinked(fn() {
      let res =
        app.start_and_await_shutdown(app_cfg, ports, fn(running) {
          process.send(sup_box, app.runtime_supervisor_pid(running))
        })
      process.send(done_box, res)
    })
  use <- exception.defer(fn() {
    case is_process_alive_ffi(owner_pid) {
      True -> {
        process.kill(owner_pid)
        let _ = poll_until_default_signal_handler(2000)
        Nil
      }
      False -> Nil
    }
  })

  let assert Ok(runtime_sup_pid) = process.receive(sup_box, within: 5000)
  assert has_kukuri_signal_handler()
  stop_supervisor_ffi(runtime_sup_pid, 5000)

  assert process.receive(done_box, within: 5000)
    == Ok(Error(app.ShutdownWaitFailed("supervisor_exited_unexpectedly")))
  assert has_default_signal_handler()
  assert !has_kukuri_signal_handler()

  // 2. If a caller holding os_signal_ffi dies abruptly, the handler auto-restores
  // erl_signal_handler via the watcher process.
  let installed_box = process.new_subject()
  let victim =
    process.spawn_unlinked(fn() {
      let res = os_signal_install(process.self())
      process.send(installed_box, res)
      process.sleep_forever()
    })
  let assert Ok(Ok(_ref)) = process.receive(installed_box, within: 2000)
  assert has_kukuri_signal_handler()
  process.kill(victim)
  assert poll_until_default_signal_handler(2000)
}

pub fn app_redacts_database_password_from_connection_crash_logs_test() {
  let admin_pool = process.new_name("kukuri_app_test_admin")
  let assert Ok(pg_cfg) =
    pg_store.config_from_url(admin_pool, test_database_url(), 1)
  let assert Ok(started) =
    static_supervisor.new(static_supervisor.OneForOne)
    |> static_supervisor.add(pog.supervised(pg_cfg))
    |> static_supervisor.start
  use <- exception.defer(fn() { stop_supervisor_ffi(started.pid, 5000) })
  let admin_conn = pog.named_connection(admin_pool)
  let assert Ok(Nil) = pg_store.wait_until_ready(admin_conn, 5000)
  let assert Ok(pog.Returned(rows: [app_started_at], ..)) =
    pog.query("SELECT clock_timestamp()::text")
    |> pog.returning(decode.at([0], decode.string))
    |> pog.execute(admin_conn)

  let env =
    base_valid_env()
    |> with_override("KUKURI_ROLES", "ops")
    |> with_override("KUKURI_NOTIFIER_MODE", "noop")
    |> with_override("KUKURI_OPS_PORT", "0")
  let assert Ok(app_cfg) = config.from_lookup(map_lookup(env))
  let assert Ok(ports) = app.default_production_ports_for_config(app_cfg)
  let assert Ok(running) = app.start(app_cfg, ports)
  use <- exception.defer(fn() { app.shutdown_with_options(running, 0, 5000) })

  capture_logs()
  let logs = {
    use <- exception.on_crash(fn() { stop_capture_logs() })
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
    stop_capture_logs()
  }
  let all = string.concat(logs)

  // The connection crash reports really were produced, with the password masked.
  assert string.contains(all, "pgo_connection")
  let assert [_, first_dump, ..rest] = string.split(all, "password =>")
  assert list.all([first_dump, ..rest], fn(dump) {
    string.starts_with(string.trim_start(dump), "<<\"[REDACTED]\">>")
  })
  assert !string.contains(all, "listener-secret")
}

pub fn database_connect_timeout_bounds_wall_time_test() {
  // Port 1 refuses connections, so every attempt fails like a stopped database.
  let env =
    base_valid_env()
    |> with_override("KUKURI_DATABASE_URL", "postgres://u:p@127.0.0.1:1/db")
    |> with_override("KUKURI_DB_CONNECT_TIMEOUT_MS", "100")
  let assert Ok(db_cfg) = config.database_config_from_lookup(map_lookup(env))

  let done_box = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      process.send(done_box, app.run_migrations(db_cfg))
    })
  let assert Ok(Error(app.DatabaseNotReady(_))) =
    process.receive(done_box, within: 5000)
}

pub fn observability_env_config_test() {
  // Defaults when unset: json + info.
  let env_default = without_key(base_valid_env(), "KUKURI_LOG_FORMAT")
  let assert Ok(cfg_default) = config.from_lookup(map_lookup(env_default))
  assert cfg_default.observability.log_format == observability.JsonLogFormat
  assert cfg_default.observability.log_level == observability.InfoLevel
  let summary_default = config.format_summary(cfg_default)
  assert string.contains(summary_default, "log_format=json")
  assert string.contains(summary_default, "log_level=info")

  // Explicit case-insensitive overrides.
  let env_none_dbg =
    base_valid_env()
    |> with_override("KUKURI_LOG_FORMAT", "NONE")
    |> with_override("KUKURI_LOG_LEVEL", "Debug")
  let assert Ok(cfg_none_dbg) = config.from_lookup(map_lookup(env_none_dbg))
  assert cfg_none_dbg.observability.log_format == observability.NoLogFormat
  assert cfg_none_dbg.observability.log_level == observability.DebugLevel
  let summary_none_dbg = config.format_summary(cfg_none_dbg)
  assert string.contains(summary_none_dbg, "log_format=none")
  assert string.contains(summary_none_dbg, "log_level=debug")

  let assert Ok(cfg_warn) =
    base_valid_env()
    |> with_override("KUKURI_LOG_LEVEL", "warn")
    |> map_lookup
    |> config.from_lookup
  assert cfg_warn.observability.log_level == observability.WarnLevel

  let assert Ok(cfg_warning) =
    base_valid_env()
    |> with_override("KUKURI_LOG_LEVEL", "warning")
    |> map_lookup
    |> config.from_lookup
  assert cfg_warning.observability.log_level == observability.WarnLevel

  let assert Ok(cfg_err) =
    base_valid_env()
    |> with_override("KUKURI_LOG_LEVEL", "ERROR")
    |> map_lookup
    |> config.from_lookup
  assert cfg_err.observability.log_level == observability.ErrorLevel

  // Invalid values fail closed.
  let assert Error(config.InvalidEnvVar("KUKURI_LOG_FORMAT", _)) =
    base_valid_env()
    |> with_override("KUKURI_LOG_FORMAT", "yaml")
    |> map_lookup
    |> config.from_lookup
  let assert Error(config.InvalidEnvVar("KUKURI_LOG_LEVEL", _)) =
    base_valid_env()
    |> with_override("KUKURI_LOG_LEVEL", "trace")
    |> map_lookup
    |> config.from_lookup
}

pub fn kek_ring_config_and_cli_parsing_test() {
  let k1 = b64_32(0x21)
  let k2 = b64_32(0x22)
  let k3 = b64_32(0x23)
  let k4 = b64_32(0x24)
  let k5 = b64_32(0x25)
  let k6 = b64_32(0x26)

  // Valid KEK ring (current + 4 previous) loads in AppConfig.
  let env_ok =
    base_valid_env()
    |> with_override("KUKURI_KEY_ENCRYPTION_KEY", k1)
    |> with_override(
      "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
      string.join([k2, k3, k4, k5], ","),
    )
  let assert Ok(cfg_ok) = config.from_lookup(map_lookup(env_ok))
  assert list.length(cfg_ok.secrets.previous_key_encryption_keys) == 4
  let summary = config.format_summary(cfg_ok)
  assert !string.contains(summary, k1)
  assert !string.contains(summary, k2)

  // Blank KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS treated as empty list.
  let env_blank =
    base_valid_env()
    |> with_override("KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS", "   ")
  let assert Ok(cfg_blank) = config.from_lookup(map_lookup(env_blank))
  assert cfg_blank.secrets.previous_key_encryption_keys == []

  // Valid KEK ring with surrounding whitespace loads cleanly.
  let env_ws =
    base_valid_env()
    |> with_override("KUKURI_KEY_ENCRYPTION_KEY", k1)
    |> with_override(
      "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
      " " <> k2 <> " , " <> k3 <> " ",
    )
  let assert Ok(cfg_ws) = config.from_lookup(map_lookup(env_ws))
  assert list.length(cfg_ws.secrets.previous_key_encryption_keys) == 2

  // Reject trailing/leading comma, duplicate among previous KEKs, bad current KEK without leaking secrets.
  let assert Error(config.InvalidEnvVar(
    "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
    _,
  )) =
    base_valid_env()
    |> with_override("KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS", k3 <> ",")
    |> map_lookup
    |> config.from_lookup
  let assert Error(config.InvalidEnvVar(
    "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
    _,
  )) =
    base_valid_env()
    |> with_override("KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS", "," <> k3)
    |> map_lookup
    |> config.from_lookup
  let assert Error(config.InvalidEnvVar(
    "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
    _,
  )) =
    base_valid_env()
    |> with_override("KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS", k3 <> ",,")
    |> map_lookup
    |> config.from_lookup
  let bad_b64 = "not-a-valid-secret-value-leak-check"
  let assert Error(bad_err) =
    base_valid_env()
    |> with_override("KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS", bad_b64)
    |> map_lookup
    |> config.from_lookup
  assert !string.contains(config.format_error(bad_err), bad_b64)
  let assert Error(bad_cur_err) =
    base_valid_env()
    |> with_override("KUKURI_KEY_ENCRYPTION_KEY", bad_b64)
    |> map_lookup
    |> config.from_lookup
  assert !string.contains(config.format_error(bad_cur_err), bad_b64)
  let assert Error(config.InvalidEnvVar(
    "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
    _,
  )) =
    base_valid_env()
    |> with_override("KUKURI_KEY_ENCRYPTION_KEY", k1)
    |> with_override("KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS", k1)
    |> map_lookup
    |> config.from_lookup
  let assert Error(config.InvalidEnvVar(
    "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
    _,
  )) =
    base_valid_env()
    |> with_override("KUKURI_KEY_ENCRYPTION_KEY", k1)
    |> with_override("KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS", k2 <> "," <> k2)
    |> map_lookup
    |> config.from_lookup
  let assert Error(config.InvalidEnvVar(
    "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
    _,
  )) =
    base_valid_env()
    |> with_override("KUKURI_KEY_ENCRYPTION_KEY", k1)
    |> with_override(
      "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
      string.join([k2, k3, k4, k5, k6], ","),
    )
    |> map_lookup
    |> config.from_lookup

  // rewrap_keys_config_from_lookup only requires DB URL + KEK (no issuer/pepper), and fails closed on missing KEK.
  let minimal_rewrap_env = [
    #("KUKURI_DATABASE_URL", test_database_url()),
    #("KUKURI_KEY_ENCRYPTION_KEY", k2),
    #("KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS", k1),
  ]
  let assert Ok(rw_cfg) =
    config.rewrap_keys_config_from_lookup(map_lookup(minimal_rewrap_env))
  assert list.length(rw_cfg.previous_key_encryption_keys) == 1
  assert result.is_error(
    config.rewrap_keys_config_from_lookup(
      map_lookup([#("KUKURI_DATABASE_URL", test_database_url())]),
    ),
  )

  // RewrapKeysFailed includes legacy-KEK hint only for decrypt_failed errors.
  assert string.contains(
    app.format_start_error(
      app.RewrapKeysFailed(store.StorageFailure(
        "failed_to_unwrap_private_key:k1:decrypt_failed",
      )),
    ),
    "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
  )
  assert !string.contains(
    app.format_start_error(
      app.RewrapKeysFailed(store.Retryable("pg_transient:55P03")),
    ),
    "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
  )
  assert !string.contains(
    app.format_start_error(
      app.RewrapKeysFailed(store.StorageFailure(
        "failed_to_unwrap_private_key:k1:invalid_utf8",
      )),
    ),
    "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
  )

  // format_migration_status distinguishes status=ahead when DB has unknown future versions.
  let ahead_status =
    pg_schema.SchemaMigrationStatus(
      kukuri_applied: [
        pg_schema.AppliedMigration(1, "initial_kukuri_schema", 1_700_000_000),
        pg_schema.AppliedMigration(999, "future_migration", 1_700_000_100),
      ],
      kukuri_pending: [],
      kagura_applied: [],
      kagura_pending: [],
    )
  assert kukuri.format_migration_status(ahead_status)
    == "status=ahead kukuri_applied=1,999 kukuri_pending=none kukuri_unknown=999 kagura_applied=none kagura_pending=none kagura_unknown=none"

  // CLI parsing for migrate --status and rewrap-keys.
  assert kukuri.parse_command(["migrate", "--status"])
    == Ok(kukuri.MigrateStatusCommand)
  assert kukuri.parse_command(["rewrap-keys"]) == Ok(kukuri.RewrapKeysCommand)
  assert kukuri.parse_command(["rewrap-keys", "--help"])
    == Ok(kukuri.HelpCommand)
  assert kukuri.parse_command(["rewrap-keys", "-h"]) == Ok(kukuri.HelpCommand)
  assert result.is_error(kukuri.parse_command(["rewrap-keys", "extra"]))
  assert result.is_error(kukuri.parse_command(["migrate", "--unknown"]))
  assert string.contains(kukuri.usage_text(), "migrate [--status]")
  assert string.contains(kukuri.usage_text(), "rewrap-keys")
}

pub fn app_migration_status_and_rewrap_keys_e2e_test() {
  reset_test_db()
  let k1 = b64_32(0x51)
  let k2 = b64_32(0x52)
  let k_wrong = b64_32(0x99)

  // 1. migration_status reports up_to_date after reset_test_db() migration.
  let assert Ok(db_cfg) =
    config.database_config_from_lookup(
      map_lookup([#("KUKURI_DATABASE_URL", test_database_url())]),
    )
  let assert Ok(status) = app.migration_status(db_cfg)
  let formatted = kukuri.format_migration_status(status)
  assert formatted
    == "status=up_to_date kukuri_applied=1,2 kukuri_pending=none kukuri_unknown=none kagura_applied=1 kagura_pending=none kagura_unknown=none"

  // 2. Bootstrap a real RS256 signing key encrypted under KEK_1.
  let boot_env =
    base_valid_env()
    |> with_override("KUKURI_KEY_ENCRYPTION_KEY", k1)
  let assert Ok(boot_cfg) =
    config.bootstrap_key_config_from_lookup(map_lookup(boot_env))
  let assert Ok(Nil) = app.run_bootstrap_key(boot_cfg, "k-kek-rot-1")

  // 2a. Wrong KEK must fail /readyz with 503 not_ready.
  {
    let wrong_env =
      base_valid_env()
      |> with_override("KUKURI_KEY_ENCRYPTION_KEY", k_wrong)
      |> with_override("KUKURI_ROLES", "ops")
      |> with_override("KUKURI_NOTIFIER_MODE", "noop")
      |> with_override("KUKURI_OPS_PORT", "0")
    let assert Ok(wrong_cfg) = config.from_lookup(map_lookup(wrong_env))
    let assert Ok(wrong_ports) =
      app.default_production_ports_for_config(wrong_cfg)
    let assert Ok(wrong_running) = app.start(wrong_cfg, wrong_ports)
    use <- exception.defer(fn() {
      app.shutdown_with_options(wrong_running, 0, 5000)
    })
    let assert Some(ops_port) = app.listener_ports(wrong_running).ops_port
    let resp = httpc_get(ops_port, "/readyz", None)
    assert resp.status == 503
    assert string.contains(resp.body, "\"not_ready\"")
  }

  // 2b. Rotation Step 1: CURRENT=KEK_1, PREVIOUS=[KEK_2] -> /readyz 200 ready.
  {
    let step1_env =
      base_valid_env()
      |> with_override("KUKURI_KEY_ENCRYPTION_KEY", k1)
      |> with_override("KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS", k2)
      |> with_override("KUKURI_ROLES", "ops")
      |> with_override("KUKURI_NOTIFIER_MODE", "noop")
      |> with_override("KUKURI_OPS_PORT", "0")
    let assert Ok(step1_cfg) = config.from_lookup(map_lookup(step1_env))
    let assert Ok(step1_ports) =
      app.default_production_ports_for_config(step1_cfg)
    let assert Ok(step1_running) = app.start(step1_cfg, step1_ports)
    use <- exception.defer(fn() {
      app.shutdown_with_options(step1_running, 0, 5000)
    })
    let assert Some(ops_port) = app.listener_ports(step1_running).ops_port
    let resp = httpc_get(ops_port, "/readyz", None)
    assert resp.status == 200
    assert string.contains(resp.body, "\"ready\"")
  }

  // 2c. Rotation Step 2: CURRENT=KEK_2, PREVIOUS=[KEK_1] -> /readyz 200 ready + RS256 signing
  // BEFORE running rewrap-keys.
  {
    let ring_env =
      base_valid_env()
      |> with_override("KUKURI_KEY_ENCRYPTION_KEY", k2)
      |> with_override("KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS", k1)
      |> with_override("KUKURI_ROLES", "ops")
      |> with_override("KUKURI_NOTIFIER_MODE", "noop")
      |> with_override("KUKURI_OPS_PORT", "0")
    let assert Ok(ring_cfg) = config.from_lookup(map_lookup(ring_env))
    let assert Ok(ring_ports) =
      app.default_production_ports_for_config(ring_cfg)
    let assert Ok(ring_running) = app.start(ring_cfg, ring_ports)
    use <- exception.defer(fn() {
      app.shutdown_with_options(ring_running, 0, 5000)
    })
    let assert Some(ops_port) = app.listener_ports(ring_running).ops_port
    let resp = httpc_get(ops_port, "/readyz", None)
    assert resp.status == 200
    assert string.contains(resp.body, "\"ready\"")
    let ring_deps = app.deps(ring_running)
    let assert Ok(#(Some(kr), _)) =
      store.with_read_transaction(ring_deps.store, fn(e) { e }, fn(repos) {
        use r <- result.try(repos.get_keyring())
        Ok(#(r, Nil))
      })
    let assert Ok(active) = kukuri_keyring.signing_key(kr)
    let assert Ok(Some(wrapped_before)) =
      store.with_read_transaction(ring_deps.store, fn(e) { e }, fn(repos) {
        repos.get_private_key(active.id)
      })
    let assert Ok(der_before) =
      ring_deps.key_protector.unwrap_private_key(active.id, wrapped_before)
    assert ring_deps.crypto.sign_rs256_jws(
        active.id,
        active.public_key,
        claims.IdTokenJwt,
        der_before,
        dict.from_list([#("sub", mikoshi_contracts.StringClaim("kek-pre-rot"))]),
      )
      |> result.is_ok
  }

  // 3. Rotation Step 3: Rewrap with current=KEK_2, previous=[KEK_1].
  let rewrap_env = [
    #("KUKURI_DATABASE_URL", test_database_url()),
    #("KUKURI_KEY_ENCRYPTION_KEY", k2),
    #("KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS", k1),
  ]
  let assert Ok(rewrap_cfg) =
    config.rewrap_keys_config_from_lookup(map_lookup(rewrap_env))
  let assert Ok(summary1) = app.run_rewrap_keys(rewrap_cfg)
  assert summary1
    == pg_store.RewrapKeysSummary(total: 1, rewrapped: 1, already_current: 0)

  // 4. Rotation Step 4: Retire KEK_1 completely: rewrap reports already_current=1.
  let retired_rewrap_env = [
    #("KUKURI_DATABASE_URL", test_database_url()),
    #("KUKURI_KEY_ENCRYPTION_KEY", k2),
  ]
  let assert Ok(retired_cfg) =
    config.rewrap_keys_config_from_lookup(map_lookup(retired_rewrap_env))
  let assert Ok(summary2) = app.run_rewrap_keys(retired_cfg)
  assert summary2
    == pg_store.RewrapKeysSummary(total: 1, rewrapped: 0, already_current: 1)

  // Confirm live app booted with ONLY KEK_2 can unwrap the signing key, sign RS256, and pass readiness.
  {
    let serve_env =
      base_valid_env()
      |> with_override("KUKURI_KEY_ENCRYPTION_KEY", k2)
      |> with_override("KUKURI_ROLES", "ops")
      |> with_override("KUKURI_NOTIFIER_MODE", "noop")
      |> with_override("KUKURI_OPS_PORT", "0")
    let assert Ok(serve_cfg) = config.from_lookup(map_lookup(serve_env))
    let assert Ok(ports) = app.default_production_ports_for_config(serve_cfg)
    let assert Ok(running) = app.start(serve_cfg, ports)
    use <- exception.defer(fn() { app.shutdown_with_options(running, 0, 5000) })
    let live_deps = app.deps(running)
    let assert Ok(Some(kr_after)) =
      store.with_read_transaction(live_deps.store, fn(e) { e }, fn(repos) {
        repos.get_keyring()
      })
    let assert Ok(active_after) = kukuri_keyring.signing_key(kr_after)
    let assert Ok(Some(wrapped_after)) =
      store.with_read_transaction(live_deps.store, fn(e) { e }, fn(repos) {
        repos.get_private_key(active_after.id)
      })
    let assert Ok(der_after) =
      live_deps.key_protector.unwrap_private_key(active_after.id, wrapped_after)
    assert live_deps.crypto.sign_rs256_jws(
        active_after.id,
        active_after.public_key,
        claims.IdTokenJwt,
        der_after,
        dict.from_list([#("sub", mikoshi_contracts.StringClaim("kek-rot-test"))]),
      )
      |> result.is_ok
    let assert Some(ops_port) = app.listener_ports(running).ops_port
    let resp = httpc_get(ops_port, "/readyz", None)
    assert resp.status == 200
    assert string.contains(resp.body, "\"ready\"")
  }

  // Confirm retired KEK_1 alone now fails /readyz with 503 not_ready.
  {
    let old_only_env =
      base_valid_env()
      |> with_override("KUKURI_KEY_ENCRYPTION_KEY", k1)
      |> with_override("KUKURI_ROLES", "ops")
      |> with_override("KUKURI_NOTIFIER_MODE", "noop")
      |> with_override("KUKURI_OPS_PORT", "0")
    let assert Ok(old_cfg) = config.from_lookup(map_lookup(old_only_env))
    let assert Ok(old_ports) = app.default_production_ports_for_config(old_cfg)
    let assert Ok(old_running) = app.start(old_cfg, old_ports)
    use <- exception.defer(fn() {
      app.shutdown_with_options(old_running, 0, 5000)
    })
    let assert Some(ops_port) = app.listener_ports(old_running).ops_port
    let resp = httpc_get(ops_port, "/readyz", None)
    assert resp.status == 503
    assert string.contains(resp.body, "\"not_ready\"")
  }
}

pub fn log_redaction_masks_real_gleam_config_secrets_test() {
  install_log_redaction()

  let kek_cur = <<"KEK-CUR-SECRET-0123456789ABCDEF!">>
  let kek_old = <<"KEK-OLD-SECRET-0123456789ABCDEF!">>
  let pep_cur = <<"PEP-CUR-SECRET-0123456789ABCDEF!">>
  let pep_old = <<"PEP-OLD-SECRET-0123456789ABCDEF!">>
  let db_pw = "db-secret-pw-999"
  let db_url = "postgres://mikoshi:" <> db_pw <> "@127.0.0.1:5432/mikoshi"
  let bearer_token = "bearer-secret-token-0123456789abcdef"

  let env =
    base_valid_env()
    |> with_override("KUKURI_DATABASE_URL", db_url)
    |> with_override(
      "KUKURI_CLIENT_SECRET_PEPPER",
      adapter.base64url_encode(pep_cur),
    )
    |> with_override(
      "KUKURI_PREVIOUS_CLIENT_SECRET_PEPPERS",
      adapter.base64url_encode(pep_old),
    )
    |> with_override(
      "KUKURI_KEY_ENCRYPTION_KEY",
      adapter.base64url_encode(kek_cur),
    )
    |> with_override(
      "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
      adapter.base64url_encode(kek_old),
    )

  let assert Ok(app_cfg) = config.from_lookup(map_lookup(env))
  let assert Ok(rewrap_cfg) =
    config.rewrap_keys_config_from_lookup(map_lookup(env))
  let assert Ok(boot_cfg) =
    config.bootstrap_key_config_from_lookup(map_lookup(env))
  let secrets = app_cfg.secrets
  let cred =
    http_internal.BearerCredential(token: bearer_token, scopes: [
      http_internal.AdminControlScope,
    ])

  capture_logs()
  let logs = {
    use <- exception.on_crash(fn() {
      let _ = stop_capture_logs()
      Nil
    })
    log_term_for_redaction_test(app_cfg)
    log_term_for_redaction_test(rewrap_cfg)
    log_term_for_redaction_test(boot_cfg)
    log_term_for_redaction_test(secrets)
    log_term_for_redaction_test(cred)
    stop_capture_logs()
  }
  let all = string.concat(logs)

  assert string.contains(all, "[REDACTED]")
  assert string.contains(all, "peppered_secrets")
  assert string.contains(all, "rewrap_keys_config")
  assert string.contains(all, "database_config")
  assert string.contains(all, "bearer_credential")

  assert !string.contains(all, "KEK-CUR-SECRET")
  assert !string.contains(all, "KEK-OLD-SECRET")
  assert !string.contains(all, "PEP-CUR-SECRET")
  assert !string.contains(all, "PEP-OLD-SECRET")
  assert !string.contains(all, db_pw)
  assert !string.contains(all, bearer_token)
}
