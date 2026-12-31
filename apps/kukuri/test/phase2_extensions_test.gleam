import envoy
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/http.{Get}
import gleam/http/request
import gleam/http/response
import gleam/httpc
import gleam/int
import gleam/option.{None, Some}
import gleam/otp/actor
import gleam/otp/static_supervisor
import gleam/otp/supervision
import gleam/result
import gleam/string
import kagura
import kagura/notifier
import kukuri/app
import kukuri/config
import kukuri/crypto/adapter
import kukuri/http/public as http_public
import kukuri/http/server as http_server
import kukuri/memory/fake_clock
import kukuri/memory/store as memory_store
import kukuri/observability
import kukuri/port/authn
import kukuri/port/bcl_client
import kukuri/port/id_token_claims
import kukuri/port/userinfo_claims
import kukuri/postgres/schema as pg_schema
import kukuri/postgres/store as pg_store
import kukuri/runtime
import kukuri/usecase/admin_service
import kukuri/usecase/authorize_service
import kukuri/usecase/error_mapping
import kukuri/usecase/token_service
import kukuri/usecase/types
import kukuri/usecase/userinfo_service
import kukuri_flow
import kukuri_grant/grant
import kukuri_session
import mikoshi_contracts
import mikoshi_kernel
import mikoshi_kernel/credential
import pog

@external(erlang, "app_test_ffi", "capture_logs")
fn capture_logs() -> Nil

@external(erlang, "app_test_ffi", "stop_capture_logs")
fn stop_capture_logs() -> List(String)

@external(erlang, "app_test_ffi", "log_term_for_redaction_test")
fn log_term_for_redaction_test(term: a) -> Nil

@external(erlang, "log_redaction_ffi", "install")
fn install_log_redaction() -> Nil

fn ts(sec: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(sec)
  t
}

fn iss(raw: String) -> mikoshi_kernel.IssuerUri {
  let assert Ok(u) = mikoshi_kernel.new_issuer_uri(raw)
  u
}

fn res(raw: String) -> mikoshi_kernel.ResourceUri {
  let assert Ok(u) = mikoshi_kernel.new_resource_uri(raw)
  u
}

fn cb(raw: String) -> mikoshi_kernel.RedirectUri {
  let assert Ok(u) = mikoshi_kernel.new_redirect_uri(raw)
  u
}

fn cid(raw: String) -> mikoshi_kernel.ClientId {
  let assert Ok(c) = mikoshi_kernel.new_client_id(raw)
  c
}

fn sub(raw: String) -> mikoshi_kernel.Subject {
  let assert Ok(s) = mikoshi_kernel.new_subject(raw)
  s
}

fn kid(raw: String) -> mikoshi_kernel.KeyId {
  let assert Ok(k) = mikoshi_kernel.new_key_id(raw)
  k
}

fn sc(raw: String) -> mikoshi_kernel.Scope {
  let assert Ok(s) = mikoshi_kernel.new_scope(raw)
  s
}

fn make_auth_req(
  client_id: mikoshi_kernel.ClientId,
  redirect_uri: mikoshi_kernel.RedirectUri,
  scopes: List(mikoshi_kernel.Scope),
  resources: List(mikoshi_kernel.ResourceUri),
  verifier: String,
) -> kukuri_flow.AuthorizationRequest {
  let ch = adapter.base64url_encode(adapter.sha256_bytes(<<verifier:utf8>>))
  let assert Ok(pkce) = kukuri_flow.new_pkce_s256_challenge(ch)
  kukuri_flow.AuthorizationRequest(
    client_id: client_id,
    redirect_uri: redirect_uri,
    scopes: scopes,
    resources: resources,
    state: Some("st-p2"),
    nonce: Some("nc-p2"),
    pkce_challenge: pkce,
  )
}

fn make_memory_deps(
  issuer: mikoshi_kernel.IssuerUri,
  claims_port: id_token_claims.IdTokenClaimsPort,
) -> types.Deps {
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let clock = fake_clock.new(ts(1_700_000_000))
  let assert Ok(deps) =
    types.new_deps_with_ports(
      config: types.default_config(issuer),
      store: memory_store.new_store(),
      clock: fake_clock.as_clock(clock),
      crypto: c,
      id_token_claims: claims_port,
      authn: authn.trusted_in_process_authn(),
      key_protector: kp,
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("k-p2"))
  deps
}

pub fn complete_external_login_with_cookie_test() {
  let issuer = iss("https://id.example.com")
  let deps =
    make_memory_deps(issuer, id_token_claims.default_oidc_id_token_claims())
  let redirect = cb("https://app.example.com/cb")
  let assert Ok(_) =
    admin_service.register_public_client(
      deps,
      cid("pub-app"),
      [redirect],
      [sc("openid")],
      [],
      None,
    )
  let verifier = "verifier-0123456789abcdefghijklmnopqrstuvwxyz"
  let req =
    make_auth_req(cid("pub-app"), redirect, [sc("openid")], [], verifier)
  let assert Ok(start) =
    authorize_service.start_public_authorization(deps, req, None)

  let assert Ok(wrong_cookie) =
    credential.new_flow_browser_cookie(
      start.auth_flow_id,
      "wrong-cookie-secret-0123456789abcdef",
    )
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  let submission =
    authn.TrustedDirectLogin(
      subject: sub("user-p2"),
      authenticated_at: deps.clock.now(),
      amr: ["ext_oidc"],
      acr: None,
      claim_material: material,
    )

  // Mismatched cookie must fail without terminating the target flow.
  assert authorize_service.complete_external_login_with_cookie(
      deps,
      wrong_cookie,
      submission,
    )
    == Error(types.Flow(kukuri_flow.LoginCsrfMismatch))

  // Real browser cookie still completes cleanly.
  let assert Ok(completed) =
    authorize_service.complete_external_login_with_cookie(
      deps,
      start.browser_cookie,
      submission,
    )
  let assert Ok(_) =
    authorize_service.verify_login_callback(
      deps,
      start.browser_cookie,
      completed.verifier,
      None,
    )
}

pub fn verify_access_token_explicit_audience_test() {
  let issuer = iss("https://id.example.com")
  let mitama_aud = res("https://id.example.com/mitama")
  let deps =
    make_memory_deps(issuer, id_token_claims.default_oidc_id_token_claims())
  let assert Ok(#(_client, issued_secret)) =
    admin_service.register_confidential_client(
      deps,
      cid("portal-api"),
      [cb("https://portal.example.com/cb")],
      [sc("mitama:access_check")],
      [mitama_aud],
      None,
      "sec-1",
    )
  let assert Ok(tok) =
    token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("portal-api"),
      raw_client_secret: Some(issued_secret.raw_secret),
      requested_scopes: Some([sc("mitama:access_check")]),
      requested_resource: Some(mitama_aud),
    )

  let assert Ok(verified) =
    userinfo_service.verify_access_token(deps, mitama_aud, tok.access_token)
  assert verified.aud == mitama_aud
  assert verified.client_id == cid("portal-api")

  // Self-issuer audience check must reject the /mitama-targeted token.
  assert userinfo_service.verify_access_token(
      deps,
      mikoshi_kernel.issuer_uri_to_resource_uri(issuer),
      tok.access_token,
    )
    == Error(types.UserInfo(types.InvalidAccessToken))
}

pub fn oidc_id_token_claims_active_user_loader_errors_test() {
  let issuer = iss("https://id.example.com")
  let redirect = cb("https://app.example.com/cb")
  let verifier = "verifier-active-loader-0123456789abcdefghijklm"

  let run_sso_exchange = fn(loader_result) {
    let port =
      id_token_claims.oidc_id_token_claims_with_active_user_loader(fn(_) {
        loader_result
      })
    let deps = make_memory_deps(issuer, port)
    let assert Ok(_) =
      admin_service.register_public_client(
        deps,
        cid("sso-app"),
        [redirect],
        [sc("openid")],
        [],
        None,
      )
    let req1 =
      make_auth_req(cid("sso-app"), redirect, [sc("openid")], [], verifier)
    let assert Ok(start1) =
      authorize_service.start_public_authorization(deps, req1, None)
    let assert Ok(material) =
      mikoshi_contracts.new_claim_material(1, dict.new())
    let assert Ok(done1) =
      authorize_service.complete_external_login_with_cookie(
        deps,
        start1.browser_cookie,
        authn.TrustedDirectLogin(
          subject: sub("u-sso"),
          authenticated_at: deps.clock.now(),
          amr: ["ext_oidc"],
          acr: None,
          claim_material: material,
        ),
      )
    let assert Ok(types.LoginCallbackCompleted(ret1)) =
      authorize_service.verify_login_callback(
        deps,
        start1.browser_cookie,
        done1.verifier,
        None,
      )
    let assert Some(csrf1) = ret1.consent_csrf_token
    let assert Ok(_) =
      authorize_service.approve_consent_and_issue_code(
        deps,
        start1.browser_cookie,
        ret1.session_cookie,
        csrf1,
      )

    // Second authorization reuses SSO session (claim_material = None, openid-only).
    let req2 =
      make_auth_req(cid("sso-app"), redirect, [sc("openid")], [], verifier)
    let assert Ok(start2) =
      authorize_service.start_public_authorization(
        deps,
        req2,
        Some(ret1.session_cookie),
      )
    let assert types.ProceedWithActiveSession(
      next_step: kukuri_flow.SkipConsentReadyToIssueCode,
      ..,
    ) = start2.step
    let assert Ok(code_res) =
      authorize_service.issue_code_with_skipped_consent(
        deps,
        start2.browser_cookie,
        ret1.session_cookie,
      )
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_res.code),
      client_id: cid("sso-app"),
      raw_client_secret: None,
      redirect_uri: redirect,
      pkce_verifier: verifier,
      requested_resource: None,
    )
  }

  let inactive_err = run_sso_exchange(Error(id_token_claims.SubjectInactive))
  assert inactive_err == Error(types.InactiveTokenSubject)
  let mapped_inactive =
    error_mapping.map_usecase_error(
      types.InactiveTokenSubject,
      error_mapping.TokenEndpoint,
    )
  assert mapped_inactive.http_status == 400
  assert mapped_inactive.oauth_code_string == "invalid_grant"

  let unavail_err =
    run_sso_exchange(Error(id_token_claims.TemporarilyUnavailable("db_down")))
  assert unavail_err == Error(types.TokenClaimsUnavailable("db_down"))
  let mapped_unavail =
    error_mapping.map_usecase_error(
      types.TokenClaimsUnavailable("db_down"),
      error_mapping.TokenEndpoint,
    )
  assert mapped_unavail.http_status == 503
  assert mapped_unavail.oauth_code_string == "temporarily_unavailable"
}

pub fn log_redaction_phase2_keys_test() {
  install_log_redaction()
  capture_logs()
  log_term_for_redaction_test(
    dict.from_list([
      #("google_client_secret", "GOCSPX-secret-value-1"),
      #("onboarding_ticket", "mit1.inv1.secret-value-2"),
      #("id_token", "eyJ-secret-value-3"),
      #("code_verifier", "pkce-secret-value-4"),
    ]),
  )
  let logs = stop_capture_logs() |> string.join("\n")
  assert !string.contains(logs, "GOCSPX-secret-value-1")
  assert !string.contains(logs, "mit1.inv1.secret-value-2")
  assert !string.contains(logs, "eyJ-secret-value-3")
  assert !string.contains(logs, "pkce-secret-value-4")
  assert string.contains(logs, "[REDACTED]")
}

fn test_database_url() -> String {
  envoy.get("KUKURI_TEST_DATABASE_URL")
  |> result.lazy_or(fn() { envoy.get("DATABASE_URL") })
  |> result.unwrap(pg_store.default_database_url)
}

fn start_pg_pool(label: String, pool_size: Int) -> pog.Connection {
  let pool_name = process.new_name("mikoshi_p2_test_" <> label)
  let assert Ok(cfg) =
    pg_store.config_from_url(pool_name, test_database_url(), pool_size)
  let ready_box = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let started = pog.start(cfg)
      process.send(ready_box, started)
      process.sleep_forever()
    })
  let assert Ok(Ok(started)) = process.receive(ready_box, within: 5000)
  let conn = started.data
  let assert Ok(Nil) = pg_store.wait_until_ready(conn, 5000)
  let assert Ok(Nil) = pg_schema.migrate(conn)
  let assert Ok(Nil) = pg_schema.truncate_all(conn)
  conn
}

pub fn composed_write_tx_rollback_and_commit_pg_test() {
  let conn = start_pg_pool("composed_tx", 2)
  let assert Ok(_) =
    pog.query(
      "CREATE TABLE IF NOT EXISTS phase2_tx_scratch (id TEXT PRIMARY KEY)",
    )
    |> pog.execute(conn)
  let assert Ok(_) =
    pog.query("TRUNCATE TABLE phase2_tx_scratch") |> pog.execute(conn)

  let notifier_box = process.new_subject()
  let noop = notifier.noop_notifier()
  let notifier_port =
    notifier.NotifierPort(
      notify: fn(sig) { process.send(notifier_box, sig) },
      subscribe: noop.subscribe,
      unsubscribe: noop.unsubscribe,
    )
  let composed = pg_store.new_composed_store_with_notifier(conn, notifier_port)
  let app_store = pg_store.store_from_composed(composed)
  let issuer = iss("https://id.example.com")
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let clock = fake_clock.new(ts(1_700_000_000))
  let assert Ok(deps) =
    types.new_deps_with_ports(
      config: types.default_config(issuer),
      store: app_store,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      authn: authn.trusted_in_process_authn(),
      key_protector: kp,
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("k-p2-pg"))
  let redirect = cb("https://rp.example.com/cb")
  let assert Ok(bcl_uri) =
    mikoshi_kernel.new_backchannel_logout_uri("https://rp.example.com/bcl")
  let assert Ok(#(_client, issued_rp_secret)) =
    admin_service.register_confidential_client(
      deps,
      cid("rp-p2"),
      [redirect],
      [sc("openid"), sc("offline_access")],
      [],
      Some(bcl_uri),
      "sec-pg",
    )

  // Create active session, consent, grant, and refresh token for `u-pg`.
  let verifier = "verifier-pg-0123456789abcdefghijklmnopqrstuvwxyz"
  let req =
    make_auth_req(
      cid("rp-p2"),
      redirect,
      [sc("openid"), sc("offline_access")],
      [],
      verifier,
    )
  let assert Ok(par) =
    authorize_service.submit_par(deps, req, Some(issued_rp_secret.raw_secret))
  let assert Ok(start) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("rp-p2"),
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login) =
    authorize_service.complete_external_login_with_cookie(
      deps,
      start.browser_cookie,
      authn.TrustedDirectLogin(
        subject: sub("u-pg"),
        authenticated_at: deps.clock.now(),
        amr: ["ext_oidc"],
        acr: None,
        claim_material: material,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret)) =
    authorize_service.verify_login_callback(
      deps,
      start.browser_cookie,
      login.verifier,
      None,
    )
  let assert Some(csrf) = ret.consent_csrf_token
  let assert Ok(code_res) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start.browser_cookie,
      ret.session_cookie,
      csrf,
    )
  let assert Ok(_) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_res.code),
      client_id: cid("rp-p2"),
      raw_client_secret: Some(issued_rp_secret.raw_secret),
      redirect_uri: redirect,
      pkce_verifier: verifier,
      requested_resource: None,
    )

  let now = ts(1_700_000_100)
  // 1) Outer abort MUST roll back both the scratch row and withdraw_subject_with_repos.
  let aborted =
    pg_store.run_composed_write_tx(composed, fn(tx_conn, repos, classify) {
      use _ <- result.try(
        pog.query("INSERT INTO phase2_tx_scratch (id) VALUES ($1)")
        |> pog.parameter(pog.text("rb-1"))
        |> pog.execute(tx_conn)
        |> result.map_error(fn(qerr) { pg_store.AbortStore(classify(qerr)) }),
      )
      use _ <- result.try(
        admin_service.withdraw_subject_with_repos(
          repos,
          sub("u-pg"),
          now,
          kukuri_session.AdminRevoked,
          grant.AdminRevoked,
        )
        |> result.map_error(fn(e) { pg_store.AbortBusiness(e) }),
      )
      Error(pg_store.AbortBusiness(types.NotFound("simulated_outer_failure")))
    })
  assert aborted
    == Error(
      pg_store.ComposedTxAborted(types.NotFound("simulated_outer_failure")),
    )
  assert count_rows(conn, "SELECT count(*)::int FROM phase2_tx_scratch") == 0
  assert count_rows(
      conn,
      "SELECT count(*)::int FROM subject_withdrawals WHERE subject = 'u-pg'",
    )
    == 0
  assert count_rows(
      conn,
      "SELECT count(*)::int FROM sessions WHERE subject = 'u-pg' AND terminated_at IS NULL",
    )
    == 1
  assert count_rows(
      conn,
      "SELECT count(*)::int FROM refresh_tokens WHERE revoked_at IS NULL",
    )
    == 1
  assert count_rows(conn, "SELECT count(*)::int FROM kagura_jobs") == 0
  assert process.receive(notifier_box, within: 50) == Error(Nil)

  // 2) Commit succeeds atomically for scratch row + withdrawal + BCL job.
  let assert Ok(stats) =
    pg_store.run_composed_write_tx(composed, fn(tx_conn, repos, classify) {
      use _ <- result.try(
        pog.query("INSERT INTO phase2_tx_scratch (id) VALUES ($1)")
        |> pog.parameter(pog.text("ok-1"))
        |> pog.execute(tx_conn)
        |> result.map_error(fn(qerr) { pg_store.AbortStore(classify(qerr)) }),
      )
      admin_service.withdraw_subject_with_repos(
        repos,
        sub("u-pg"),
        now,
        kukuri_session.AdminRevoked,
        grant.AdminRevoked,
      )
      |> result.map_error(fn(e) { pg_store.AbortBusiness(e) })
    })
  assert stats.sessions_terminated == 1
  assert stats.grants_revoked == 1
  assert stats.consents_deleted == 1
  assert stats.bcl_jobs_enqueued == 1
  assert count_rows(conn, "SELECT count(*)::int FROM phase2_tx_scratch") == 1
  assert count_rows(
      conn,
      "SELECT count(*)::int FROM subject_withdrawals WHERE subject = 'u-pg'",
    )
    == 1
  assert count_rows(
      conn,
      "SELECT count(*)::int FROM sessions WHERE subject = 'u-pg' AND terminated_at IS NULL",
    )
    == 0
  assert count_rows(
      conn,
      "SELECT count(*)::int FROM refresh_tokens WHERE revoked_at IS NULL",
    )
    == 0
  assert count_rows(conn, "SELECT count(*)::int FROM kagura_jobs") == 1
  assert result.is_ok(process.receive(notifier_box, within: 500))
}

fn count_rows(conn: pog.Connection, sql: String) -> Int {
  let assert Ok(pog.Returned(rows: [n], ..)) =
    pog.query(sql)
    |> pog.returning({
      use c <- decode.field(0, decode.int)
      decode.success(c)
    })
    |> pog.execute(conn)
  n
}

pub fn start_composed_mounts_route_child_and_metrics_test() {
  let issuer = iss("https://id.example.com")
  let assert Ok(pub_bind) =
    http_server.new_bind_config("127.0.0.1", 0, 16_384, None)
  let assert Ok(ops_bind) =
    http_server.new_bind_config("127.0.0.1", 0, 16_384, None)
  let assert Ok(pub_cfg) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://id.example.com/login",
      consent_ui_url: "https://id.example.com/consent",
    )
  let assert Ok(node_id) = kagura.new_node_id("node-p2-test")
  let cfg =
    config.AppConfig(
      usecase_config: types.default_config(issuer),
      database: config.DatabaseConfig(
        database_url: test_database_url(),
        pool_size: 2,
        connect_timeout_ms: 5000,
        auto_migrate: True,
      ),
      secrets: runtime.PepperedSecrets(
        current_client_secret_pepper: <<1:256>>,
        previous_client_secret_peppers: [],
        key_encryption_key: <<2:256>>,
        previous_key_encryption_keys: [],
      ),
      notifier_mode: config.LocalNotifierMode,
      node_id: node_id,
      public_role: Some(config.PublicRoleConfig(bind: pub_bind, config: pub_cfg)),
      internal_role: None,
      ops_role: Some(config.OpsRoleConfig(bind: ops_bind)),
      bcl_worker: None,
      maintenance_worker: None,
      observability: config.ObservabilityConfig(
        log_format: observability.NoLogFormat,
        log_level: observability.InfoLevel,
      ),
      shutdown: config.ShutdownConfig(
        drain_grace_ms: 0,
        shutdown_timeout_ms: 2000,
      ),
    )

  let child_started = process.new_subject()
  let assert Ok(running) =
    app.start_composed(cfg, fn(_ctx) {
      let ports =
        app.AppPorts(
          authn: authn.trusted_in_process_authn(),
          id_token_claims: id_token_claims.default_oidc_id_token_claims(),
          userinfo_claims: userinfo_claims.default_oidc_userinfo_claims(),
          dns: bcl_client.DnsResolverPort(resolve_host: fn(_, _) {
            Error("unused")
          }),
          bcl_transport: bcl_client.BclTransportPort(send_pinned_https: fn(_) {
            Error(bcl_client.ConnectionFailed("unused"))
          }),
        )
      let child_spec =
        supervision.worker(fn() {
          actor.new(Nil)
          |> actor.on_message(fn(state, _msg: Nil) { actor.continue(state) })
          |> actor.start
          |> result.map(fn(started) {
            process.send(child_started, True)
            started
          })
        })
      let ext =
        runtime.RuntimeExtensions(
          wrap_public_handler: Some(fn(_deps, next) {
            fn(req: request.Request(String)) {
              case req.path {
                "/phase2-ping" ->
                  response.new(200)
                  |> response.set_header("content-type", "text/plain")
                  |> response.set_body("pong")
                _ -> next(req)
              }
            }
          }),
          wrap_internal_handler: None,
          has_extra_children: True,
          configure_supervisor: fn(sup) {
            static_supervisor.add(sup, child_spec)
          },
        )
      Ok(app.AppComposition(
        ports: ports,
        runtime_extensions: ext,
        extra_metrics_renderer: Some(fn() { "phase2_custom_gauge 7\n" }),
      ))
    })

  assert process.receive(child_started, within: 2000) == Ok(True)
  let ports = app.listener_ports(running)
  let assert Some(pub_port) = ports.public_port
  let assert Some(ops_port) = ports.ops_port

  let assert Ok(ping_req) =
    request.to("http://127.0.0.1:" <> int.to_string(pub_port) <> "/phase2-ping")
  let assert Ok(ping_resp) = httpc.send(ping_req)
  assert ping_resp.status == 200
  assert ping_resp.body == "pong"

  let assert Ok(metrics_req) =
    request.to("http://127.0.0.1:" <> int.to_string(ops_port) <> "/metrics")
  let assert Ok(metrics_resp) = httpc.send(metrics_req)
  assert metrics_resp.status == 200
  assert string.contains(metrics_resp.body, "phase2_custom_gauge 7")
  assert string.contains(metrics_resp.body, "kukuri_process_draining 0")

  app.shutdown_with_options(running, 0, 2000)
  let _ = Get
}
