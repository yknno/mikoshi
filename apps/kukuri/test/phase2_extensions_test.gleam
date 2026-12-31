import gleam/dict
import gleam/erlang/process
import gleam/option.{None, Some}
import gleam/string
import kukuri/crypto/adapter
import kukuri/memory/fake_clock
import kukuri/memory/store as memory_store
import kukuri/port/authn
import kukuri/port/id_token_claims
import kukuri/usecase/admin_service
import kukuri/usecase/authorize_service
import kukuri/usecase/error_mapping
import kukuri/usecase/token_service
import kukuri/usecase/types
import kukuri/usecase/userinfo_service
import kukuri_flow
import mikoshi_contracts
import mikoshi_kernel
import mikoshi_kernel/credential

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
  let verify_calls = process.new_subject()
  let tracking_authn =
    authn.AuthnPort(verify_login: fn(flow_id, submission, now) {
      process.send(verify_calls, flow_id)
      authn.trusted_in_process_authn().verify_login(flow_id, submission, now)
    })
  let base_deps =
    make_memory_deps(issuer, id_token_claims.default_oidc_id_token_claims())
  let deps = types.Deps(..base_deps, authn: tracking_authn)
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

  // Mismatched cookie must fail BEFORE calling verify_login and without terminating the target flow.
  assert authorize_service.complete_external_login_with_cookie(
      deps,
      wrong_cookie,
      submission,
    )
    == Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
  assert process.receive(verify_calls, within: 20) == Error(Nil)

  // Real browser cookie calls verify_login and completes cleanly.
  let assert Ok(completed) =
    authorize_service.complete_external_login_with_cookie(
      deps,
      start.browser_cookie,
      submission,
    )
  assert process.receive(verify_calls, within: 20) == Ok(start.auth_flow_id)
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
