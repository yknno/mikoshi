import envoy
import exception
import gleam/dict
import gleam/erlang/process
import gleam/http.{Get}
import gleam/http/request
import gleam/httpc
import gleam/option.{type Option, None, Some}
import gleam/otp/static_supervisor
import gleam/result
import gleam/string
import kukuri
import kukuri/app
import kukuri/config
import kukuri/crypto/adapter
import kukuri/http/internal as http_internal
import kukuri/postgres/schema as pg_schema
import kukuri/postgres/store as pg_store
import kukuri/runtime
import pog

@external(erlang, "os_signal_ffi", "notify_signal_for_test")
fn notify_signal_for_test(sig: String) -> Nil

@external(erlang, "os_signal_ffi", "has_default_signal_handler")
fn has_default_signal_handler() -> Bool

@external(erlang, "os_signal_ffi", "has_kukuri_signal_handler")
fn has_kukuri_signal_handler() -> Bool

@external(erlang, "os_signal_ffi", "stop_supervisor")
fn stop_supervisor_ffi(pid: process.Pid, timeout_ms: Int) -> Nil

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

fn httpc_get(port: Int, path: String, auth_token: Option(String)) {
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
  let assert Ok(resp) = httpc.send(req)
  resp
}

pub fn config_from_lookup_defaults_validation_and_secret_redaction_test() {
  // 1. Default all-in-one config and summary redaction.
  let env = base_valid_env()
  let assert Ok(cfg) = config.from_lookup(map_lookup(env))
  assert cfg.notifier_mode == config.PostgresNotifierMode
  assert option.is_some(cfg.public_role)
  assert option.is_some(cfg.internal_role)
  assert option.is_some(cfg.ops_role)
  assert option.is_some(cfg.bcl_worker)
  assert option.is_some(cfg.maintenance_worker)
  let summary = config.format_summary(cfg)
  assert string.contains(summary, "issuer=https://id.example.com")
  assert string.contains(summary, "notifier=postgres")
  assert !string.contains(summary, b64_32(0x11))
  assert !string.contains(summary, b64_32(0x22))
  assert !string.contains(summary, "admin-tok-0123456789abcdef0123456789abcdef")
  assert !string.contains(summary, "login-tok-0123456789abcdef0123456789abcdef")
  assert !string.contains(summary, test_database_url())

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

  // 3. Shared token across admin and login lists merges scopes without duplicate error.
  let shared_tok = "shared-tok-0123456789abcdef0123456789abcdef"
  let merged_env =
    env
    |> with_override("KUKURI_INTERNAL_ADMIN_TOKENS", shared_tok)
    |> with_override("KUKURI_INTERNAL_LOGIN_TOKENS", shared_tok)
    |> with_override("KUKURI_INTERNAL_LOGIN_MODE", "trusted_direct")
  let assert Ok(merged_cfg) = config.from_lookup(map_lookup(merged_env))
  let assert Some(int_role) = merged_cfg.internal_role
  assert int_role.login_submission_mode == http_internal.TrustedDirectOnly

  // Intra-list duplicate token is rejected.
  let dup_env =
    with_override(
      env,
      "KUKURI_INTERNAL_ADMIN_TOKENS",
      shared_tok <> "," <> shared_tok,
    )
  assert config.from_lookup(map_lookup(dup_env))
    == Error(config.InvalidInternalConfig(http_internal.DuplicateBearerToken))

  // 4. Missing required env vars fail closed.
  assert config.from_lookup(map_lookup(without_key(env, "KUKURI_ISSUER")))
    == Error(config.MissingEnvVar("KUKURI_ISSUER"))
  assert config.from_lookup(map_lookup(without_key(env, "KUKURI_DATABASE_URL")))
    == Error(config.MissingEnvVar("KUKURI_DATABASE_URL"))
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
  let bad_pepper_msg = config.format_error(bad_pepper_err)
  assert !string.contains(bad_pepper_msg, secret_sentinel)

  // Valid base64url but wrong length (16 bytes) rejected.
  let short_pepper =
    adapter.base64url_encode(<<
      1,
      2,
      3,
      4,
      5,
      6,
      7,
      8,
      9,
      10,
      11,
      12,
      13,
      14,
      15,
      16,
    >>)
  let assert Error(config.InvalidEnvVar("KUKURI_CLIENT_SECRET_PEPPER", _)) =
    config.from_lookup(
      map_lookup(with_override(env, "KUKURI_CLIENT_SECRET_PEPPER", short_pepper)),
    )

  // 6. Invalid TTL rejected.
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
  assert kukuri.parse_command(["migrate"]) == Ok(kukuri.MigrateCommand)
  assert kukuri.parse_command(["check-config"]) == Ok(kukuri.CheckConfigCommand)
  assert kukuri.parse_command(["bootstrap-key", "k1"])
    == Ok(kukuri.BootstrapKeyCommand("k1"))
  assert kukuri.parse_command(["--help"]) == Ok(kukuri.HelpCommand)
  assert kukuri.parse_command(["-h"]) == Ok(kukuri.HelpCommand)
  assert kukuri.parse_command(["help"]) == Ok(kukuri.HelpCommand)
  assert result.is_error(kukuri.parse_command(["bootstrap-key"]))
  assert result.is_error(kukuri.parse_command(["bootstrap-key", ""]))
  assert result.is_error(kukuri.parse_command(["bogus"]))
}

pub fn app_postgres_live_lifecycle_and_sigterm_graceful_shutdown_test() {
  reset_test_db()
  let admin_tok = "admin-tok-0123456789abcdef0123456789abcdef"
  let env =
    base_valid_env()
    |> with_override("KUKURI_PUBLIC_PORT", "0")
    |> with_override("KUKURI_INTERNAL_PORT", "0")
    |> with_override("KUKURI_OPS_PORT", "0")
    |> with_override("KUKURI_BCL_POLL_INTERVAL_MS", "50")
    |> with_override("KUKURI_MAINTENANCE_POLL_INTERVAL_MS", "50")
    |> with_override("KUKURI_SHUTDOWN_DRAIN_MS", "250")
    |> with_override("KUKURI_SHUTDOWN_TIMEOUT_MS", "5000")
    |> with_override("KUKURI_DB_AUTO_MIGRATE", "true")
    |> with_override("KUKURI_NODE_ID", "app-e2e-node-1")

  let assert Ok(db_cfg) = config.database_config_from_lookup(map_lookup(env))
  let assert Ok(Nil) = app.run_migrations(db_cfg)
  let assert Ok(boot_cfg) =
    config.bootstrap_key_config_from_lookup(map_lookup(env))
  let assert Ok(Nil) = app.run_bootstrap_key(boot_cfg, "app-e2e-k1")

  let assert Ok(app_cfg) = config.from_lookup(map_lookup(env))
  let assert Ok(ports) = app.default_production_ports()

  let ready_box = process.new_subject()
  let done_box = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let assert Ok(running) = app.start(app_cfg, ports)
      let bound = app.listener_ports(running)
      let res =
        app.await_shutdown_with_ready_hook(running, fn() {
          process.send(ready_box, bound)
        })
      process.send(done_box, res)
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

  // During drain grace window, /readyz should switch to 503 draining.
  process.sleep(40)
  let drain_resp = httpc_get(ops_port, "/readyz", None)
  assert drain_resp.status == 503
  assert string.contains(drain_resp.body, "\"draining\"")

  assert process.receive(done_box, within: 5000) == Ok(Ok("sigterm"))
  assert has_default_signal_handler()
  assert !has_kukuri_signal_handler()
}

pub fn app_start_failure_cleans_up_resources_without_crash_report_test() {
  // Force DepsBuildFailed AFTER pg_sup starts, wait_until_ready succeeds, and
  // PostgresNotifier starts so both notifier and pg_sup cleanup paths execute.
  let env =
    base_valid_env()
    |> with_override("KUKURI_NOTIFIER_MODE", "postgres")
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
  let assert Ok(ports) = app.default_production_ports()
  let assert Error(app.DepsBuildFailed(runtime.InvalidClientSecretPepper(_))) =
    app.start(bad_cfg, ports)
}
