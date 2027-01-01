import envoy
import gleam/erlang/process
import gleam/io
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import kagura
import kukuri/app as kukuri_app
import kukuri/config as kukuri_config
import kukuri/http/internal as kukuri_internal
import kukuri/http/public as kukuri_public
import kukuri/http/server as http_server
import kukuri/observability
import kukuri/runtime
import kukuri/usecase/admin_service
import kukuri/usecase/types as kukuri_types
import mikoshi/app as mikoshi_app
import mikoshi/config.{MikoshiConfig}
import mikoshi_kernel
import pog
import yata/mock_google
import yata/port as yata_port

const harness_google_cid = "google-client-browser-e2e"

const harness_google_secret = "google-secret-browser-e2e"

const harness_portal_cid = "mikoshi-portal"

const harness_operator_token = "browser-e2e-operator-token-0123456789abcdef"

fn database_url() -> String {
  case envoy.get("MIKOSHI_TEST_DATABASE_URL") {
    Ok(url) if url != "" -> url
    _ -> "postgres://mikoshi:mikoshi@127.0.0.1:5432/mikoshi"
  }
}

fn required_issuer() -> String {
  case envoy.get("MIKOSHI_BROWSER_HARNESS_ISSUER") {
    Ok(url) if url != "" -> url
    _ -> panic as "MIKOSHI_BROWSER_HARNESS_ISSUER must be set"
  }
}

fn now_unix_seconds() -> Int {
  let clock = yata_port.system_clock()
  mikoshi_kernel.timestamp_to_unix_seconds(clock.now())
}

fn truncate_all_tables(db_url: String) -> Nil {
  let pool_name = process.new_name("mikoshi_browser_harness_cleanup")
  let assert Ok(pog_cfg) = pog.url_config(pool_name, db_url)
  let assert Ok(started) = pog.start(pog.pool_size(pog_cfg, 1))
  let conn = started.data
  let stmts = [
    "TRUNCATE TABLE yata_passkey_challenges, yata_passkey_credentials, yata_login_attempts, mitama_audit_events, mitama_operator_identity_blocks, mitama_access_check_clients, mitama_invitations, mitama_memberships, mitama_external_identities, mitama_accounts, mitama_engagements, mitama_organizations, subject_withdrawals, refresh_tokens, flows, grants, consents, sessions, clients, private_keys, keyring_keys, keyring_meta RESTART IDENTITY CASCADE",
    "DELETE FROM kagura_jobs",
  ]
  list.each(stmts, fn(sql) {
    let _ = pog.query(sql) |> pog.execute(conn)
    Nil
  })
  process.unlink(started.pid)
  process.send_exit(started.pid)
}

/// Starts a real single-BEAM `mikoshi` server wired exclusively to a local
/// `mock_google` instance for Playwright browser E2E verification.
/// Never reads any Google endpoint override from environment variables.
pub fn serve() -> Nil {
  let issuer_str = required_issuer()
  let db_url = database_url()
  let db_cfg =
    kukuri_config.DatabaseConfig(
      database_url: db_url,
      pool_size: 4,
      connect_timeout_ms: 5000,
      auto_migrate: True,
    )
  let assert Ok(Nil) = mikoshi_app.run_all_migrations(db_cfg)
  truncate_all_tables(db_url)

  let mock = mock_google.start(harness_google_cid, now_unix_seconds)
  let assert Ok(issuer) = mikoshi_kernel.new_issuer_uri(issuer_str)
  let assert Ok(mitama_aud) =
    mikoshi_kernel.new_resource_uri(issuer_str <> "/mitama")
  let assert Ok(pub_bind) =
    http_server.new_bind_config("127.0.0.1", 0, 32_768, None)
  let assert Ok(int_bind) =
    http_server.new_bind_config("127.0.0.1", 0, 32_768, None)
  let assert Ok(ops_bind) =
    http_server.new_bind_config("127.0.0.1", 0, 16_384, None)
  let assert Ok(pub_cfg) =
    kukuri_public.new_config(
      issuer: issuer,
      login_ui_url: issuer_str <> "/login",
      consent_ui_url: issuer_str <> "/consent",
    )
  let assert Ok(int_cfg) =
    kukuri_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: kukuri_internal.TrustedDirectOnly,
      credentials: [
        kukuri_internal.BearerCredential(
          token: "kukuri-internal-bearer-0123456789abcdef",
          scopes: [
            kukuri_internal.AdminControlScope,
            kukuri_internal.LoginCompletionScope,
          ],
        ),
      ],
    )
  let assert Ok(node_id) = kagura.new_node_id("node-browser-e2e")
  let kukuri_cfg =
    kukuri_config.AppConfig(
      usecase_config: kukuri_types.default_config(issuer),
      database: db_cfg,
      secrets: runtime.PepperedSecrets(
        current_client_secret_pepper: <<11:256>>,
        previous_client_secret_peppers: [],
        key_encryption_key: <<22:256>>,
        previous_key_encryption_keys: [],
      ),
      notifier_mode: kukuri_config.LocalNotifierMode,
      node_id: node_id,
      public_role: Some(kukuri_config.PublicRoleConfig(
        bind: pub_bind,
        config: pub_cfg,
      )),
      internal_role: Some(kukuri_config.InternalRoleConfig(
        bind: int_bind,
        config: int_cfg,
        login_submission_mode: kukuri_internal.TrustedDirectOnly,
      )),
      ops_role: Some(kukuri_config.OpsRoleConfig(bind: ops_bind)),
      bcl_worker: None,
      maintenance_worker: None,
      observability: kukuri_config.ObservabilityConfig(
        log_format: observability.NoLogFormat,
        log_level: observability.InfoLevel,
      ),
      shutdown: kukuri_config.ShutdownConfig(
        drain_grace_ms: 0,
        shutdown_timeout_ms: 2000,
      ),
    )
  let cfg =
    MikoshiConfig(
      kukuri: kukuri_cfg,
      google_client_id: harness_google_cid,
      google_client_secret: harness_google_secret,
      google_endpoints: mock.endpoints,
      mitama_resource_uri: mitama_aud,
      operator_bearer_token: Some(harness_operator_token),
      portal_client_id: harness_portal_cid,
      portal_redirect_uri: issuer_str <> "/portal",
    )
  let assert Ok(running) = mikoshi_app.start(cfg)
  let kdeps = kukuri_app.deps(running.kukuri_app)
  let assert Ok(kid) = mikoshi_kernel.new_key_id("browser-e2e-k1")
  let assert Ok(Nil) = admin_service.init_signing_key(kdeps, kid)

  let ports = mikoshi_app.listener_ports(running)
  let assert Some(pub_port) = ports.public_port
  let assert Some(int_port) = ports.internal_port
  let assert Some(ops_port) = ports.ops_port

  let ready =
    json.object([
      #("ready", json.bool(True)),
      #("public_port", json.int(pub_port)),
      #("internal_port", json.int(int_port)),
      #("ops_port", json.int(ops_port)),
      #("mock_google_port", json.int(mock.port)),
      #("operator_token", json.string(harness_operator_token)),
    ])
  io.println(json.to_string(ready))
  process.sleep_forever()
}
