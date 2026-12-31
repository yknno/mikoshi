import gleam/dict
import gleam/list
import gleam/option.{None, Some}
import gleeunit
import kukuri_client
import kukuri_flow
import kukuri_grant/claims as kukuri_grant_claims
import kukuri_grant/consent
import kukuri_session
import mikoshi_contracts
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

fn terminate_for_test(
  session: kukuri_session.Session,
  now: mikoshi_kernel.Timestamp,
  reason: kukuri_session.TerminationReason,
) -> kukuri_session.Session {
  let assert Ok(pending) = kukuri_session.terminate(session, now, reason)
  let assert Ok(#(terminated, _jobs, _)) =
    kukuri_session.fulfill_termination(
      pending,
      persist_session: fn(_) { Ok(Nil) },
      between_ranks: fn() { Ok(Nil) },
      enqueue_bcl: fn(_) { Ok(Nil) },
    )
  terminated
}

fn unseal_flow_termination(
  pending: kukuri_flow.PendingFlowTermination,
) -> #(kukuri_flow.AuthFlow, kukuri_flow.FlowError) {
  let assert Ok(#(terminated, err)) =
    kukuri_flow.fulfill_flow_termination(pending, persist_flow: fn(_) {
      Ok(Nil)
    })
  #(terminated, err)
}

fn eq_hash(a: mikoshi_kernel.TokenHash, b: mikoshi_kernel.TokenHash) -> Bool {
  a == b
}

fn pkce_match(verifier: String, _challenge: kukuri_flow.PkceChallenge) -> Bool {
  verifier == "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
}

fn fid(raw: String) -> mikoshi_kernel.AuthFlowId {
  let assert Ok(v) = mikoshi_kernel.new_auth_flow_id(raw)
  v
}

fn cid(raw: String) -> mikoshi_kernel.ClientId {
  let assert Ok(v) = mikoshi_kernel.new_client_id(raw)
  v
}

fn sid(raw: String) -> mikoshi_kernel.SessionId {
  let assert Ok(v) = mikoshi_kernel.new_session_id(raw)
  v
}

fn gid(raw: String) -> mikoshi_kernel.GrantId {
  let assert Ok(v) = mikoshi_kernel.new_grant_id(raw)
  v
}

fn sub(raw: String) -> mikoshi_kernel.Subject {
  let assert Ok(v) = mikoshi_kernel.new_subject(raw)
  v
}

fn uri(raw: String) -> mikoshi_kernel.ResourceUri {
  let assert Ok(v) = mikoshi_kernel.new_resource_uri(raw)
  v
}

fn cb_uri(raw: String) -> mikoshi_kernel.RedirectUri {
  let assert Ok(v) = mikoshi_kernel.new_redirect_uri(raw)
  v
}

fn bcl_uri(raw: String) -> mikoshi_kernel.BackChannelLogoutUri {
  let assert Ok(v) = mikoshi_kernel.new_backchannel_logout_uri(raw)
  v
}

fn scope(raw: String) -> mikoshi_kernel.Scope {
  let assert Ok(v) = mikoshi_kernel.new_scope(raw)
  v
}

fn ts(seconds: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(v) = mikoshi_kernel.timestamp_from_unix_seconds(seconds)
  v
}

fn hash(byte: Int) -> mikoshi_kernel.TokenHash {
  let assert Ok(h) =
    mikoshi_kernel.token_hash_from_bytes(<<
      byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte,
      byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte,
      byte, byte, byte, byte, byte, byte, byte, byte,
    >>)
  h
}

fn conf_client() -> kukuri_client.Client {
  let assert Ok(secret) =
    kukuri_client.new_client_secret("s1", hash(99), ts(900))
  let assert Ok(client) =
    kukuri_client.new_client(
      id: cid("conf-1"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [
        scope("openid"),
        scope("profile"),
        scope("items:read"),
        scope("offline_access"),
      ],
      allowed_resources: [uri("https://api.example.com")],
      profile: kukuri_client.ConfidentialClient(kukuri_client.new_single_secret(
        secret,
      )),
      backchannel_logout_uri: Some(bcl_uri("https://app.example.com/bcl")),
    )
  client
}

fn pub_client() -> kukuri_client.Client {
  let assert Ok(client) =
    kukuri_client.new_client(
      id: cid("pub-1"),
      redirect_uris: [cb_uri("https://spa.example.com/cb")],
      allowed_scopes: [scope("openid"), scope("items:read")],
      allowed_resources: [uri("https://api.example.com")],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
  client
}

fn make_request(
  client_id: mikoshi_kernel.ClientId,
  redirect_uri: mikoshi_kernel.RedirectUri,
  scopes: List(mikoshi_kernel.Scope),
  resources: List(mikoshi_kernel.ResourceUri),
) -> kukuri_flow.AuthorizationRequest {
  let assert Ok(challenge) =
    kukuri_flow.new_pkce_s256_challenge(
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    )
  kukuri_flow.AuthorizationRequest(
    client_id: client_id,
    redirect_uri: redirect_uri,
    scopes: scopes,
    resources: resources,
    state: Some("xyz"),
    nonce: Some("nonce-1"),
    pkce_challenge: challenge,
  )
}

fn make_login(
  flow_id: mikoshi_kernel.AuthFlowId,
  subject: mikoshi_kernel.Subject,
  now: mikoshi_kernel.Timestamp,
) -> mikoshi_contracts.ExternalLoginResult {
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login) =
    mikoshi_contracts.new_external_login_result(
      auth_flow_id: flow_id,
      subject: subject,
      authenticated_at: now,
      amr: ["pwd"],
      acr: None,
      claim_material: material,
    )
  login
}

fn make_session(
  session_id: mikoshi_kernel.SessionId,
  subject: mikoshi_kernel.Subject,
  created_at: mikoshi_kernel.Timestamp,
) -> kukuri_session.Session {
  let assert Ok(oidc_sid) =
    kukuri_session.new_oidc_sid(
      "oidc-" <> mikoshi_kernel.session_id_to_string(session_id),
    )
  let assert Ok(sess) =
    kukuri_session.new(
      id: session_id,
      oidc_sid: oidc_sid,
      subject: subject,
      cookie_hash: hash(55),
      authenticated_at: created_at,
      amr: ["pwd"],
      acr: None,
      created_at: created_at,
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 3600,
    )
  sess
}

pub fn happy_path_confidential_flow_with_consent_skip_test() {
  let client = conf_client()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let issuer = uri("https://id.example.com")
  let flow_id = fid("flow-1")
  let req =
    make_request(cid("conf-1"), cb, [scope("openid"), scope("items:read")], [
      api,
    ])

  let assert Ok(stored_consent) =
    consent.new(
      subject: sub("user-1"),
      client_id: cid("conf-1"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("items:read"), scope("profile")],
      resources: [api],
      granted_at: ts(900),
      expires_at: None,
    )
  let assert Ok(covered) =
    consent.should_skip_consent(
      stored_consent,
      req.scopes,
      req.resources,
      ts(1000),
    )

  // ParStaged -> reject wrong request_uri_hash -> accept matching hash.
  let assert Ok(flow) =
    kukuri_flow.stage_par(
      id: flow_id,
      client: client,
      request: req,
      request_uri_hash: hash(1),
      now: ts(1000),
      ttl_seconds: 60,
    )
  assert kukuri_flow.start_authorization_from_par(
      flow: flow,
      client: client,
      presented_request_uri_hash: hash(99),
      browser_cookie_hash: hash(2),
      now: ts(1010),
      ttl_seconds: 300,
      hash_equal: eq_hash,
    )
    == Error(kukuri_flow.InvalidRequestUri)
  // Hash check runs before client mismatch and expiry (anti-oracle).
  assert kukuri_flow.start_authorization_from_par(
      flow: flow,
      client: pub_client(),
      presented_request_uri_hash: hash(99),
      browser_cookie_hash: hash(2),
      now: ts(1060),
      ttl_seconds: 300,
      hash_equal: eq_hash,
    )
    == Error(kukuri_flow.InvalidRequestUri)
  // Expired ParStaged returns InvalidRequestUri per RFC 9126 §4.
  assert kukuri_flow.start_authorization_from_par(
      flow: flow,
      client: client,
      presented_request_uri_hash: hash(1),
      browser_cookie_hash: hash(2),
      now: ts(1060),
      ttl_seconds: 300,
      hash_equal: eq_hash,
    )
    == Error(kukuri_flow.InvalidRequestUri)

  let assert Ok(flow) =
    kukuri_flow.start_authorization_from_par(
      flow: flow,
      client: client,
      presented_request_uri_hash: hash(1),
      browser_cookie_hash: hash(2),
      now: ts(1010),
      ttl_seconds: 300,
      hash_equal: eq_hash,
    )
  let assert Ok(flow) =
    kukuri_flow.complete_external_login(
      flow: flow,
      login_result: make_login(flow_id, sub("user-1"), ts(1020)),
      verifier_hash: hash(3),
      now: ts(1020),
      verifier_ttl_seconds: 60,
    )

  let assert Ok(kukuri_flow.LoginReturnAccepted(decision)) =
    kukuri_flow.verify_login_return(
      flow: flow,
      presented_cookie_hash: hash(2),
      presented_verifier_hash: hash(3),
      consent_csrf_hash: hash(5),
      subject_withdrawn_at: None,
      existing_session: None,
      new_session_id: sid("sess-1"),
      consent_already_covered: covered,
      now: ts(1030),
      consent_ttl_seconds: 300,
      hash_equal: eq_hash,
    )
  assert decision.session_action == kukuri_flow.CreateNewSession(sub("user-1"))
  assert decision.next_step == kukuri_flow.SkipConsentReadyToIssueCode

  let session = make_session(sid("sess-1"), sub("user-1"), ts(1030))
  let assert Ok(issued) =
    kukuri_flow.issue_authorization_code(
      flow: decision.flow,
      presented_cookie_hash: hash(2),
      session_id: sid("sess-1"),
      code_hash: hash(4),
      now: ts(1031),
      code_ttl_seconds: 60,
      hash_equal: eq_hash,
    )

  // Invalid PKCE verifier is rejected inside consume_authorization_code.
  assert kukuri_flow.consume_authorization_code(
      flow: issued,
      presented_code_hash: hash(4),
      pkce_verifier: "wrong-verifier",
      session: Some(session),
      client_id: cid("conf-1"),
      redirect_uri: cb,
      grant_id: gid("g-1"),
      now: ts(1040),
      hash_equal: eq_hash,
      pkce_verify: pkce_match,
    )
    == Error(kukuri_flow.InvalidPkceVerifier)

  // Mismatched session subject is rejected as defense in depth.
  let wrong_sub_sess = make_session(sid("sess-1"), sub("attacker"), ts(1030))
  assert kukuri_flow.consume_authorization_code(
      flow: issued,
      presented_code_hash: hash(4),
      pkce_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      session: Some(wrong_sub_sess),
      client_id: cid("conf-1"),
      redirect_uri: cb,
      grant_id: gid("g-1"),
      now: ts(1040),
      hash_equal: eq_hash,
      pkce_verify: pkce_match,
    )
    == Error(kukuri_flow.SubjectMismatch(
      expected: sub("user-1"),
      actual: sub("attacker"),
    ))

  // Wrong authorization code hash is rejected.
  assert kukuri_flow.consume_authorization_code(
      flow: issued,
      presented_code_hash: hash(99),
      pkce_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      session: Some(session),
      client_id: cid("conf-1"),
      redirect_uri: cb,
      grant_id: gid("g-1"),
      now: ts(1040),
      hash_equal: eq_hash,
      pkce_verify: pkce_match,
    )
    == Error(kukuri_flow.InvalidAuthorizationCode)

  // Mismatched redirect_uri at code exchange is rejected.
  let other_cb = cb_uri("https://app.example.com/other-cb")
  assert kukuri_flow.consume_authorization_code(
      flow: issued,
      presented_code_hash: hash(4),
      pkce_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      session: Some(session),
      client_id: cid("conf-1"),
      redirect_uri: other_cb,
      grant_id: gid("g-1"),
      now: ts(1040),
      hash_equal: eq_hash,
      pkce_verify: pkce_match,
    )
    == Error(kukuri_flow.RedirectUriNotAllowed(other_cb))

  // Hash check runs before client mismatch, redirect_uri check, and expiry (anti-oracle).
  assert kukuri_flow.consume_authorization_code(
      flow: issued,
      presented_code_hash: hash(99),
      pkce_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      session: Some(session),
      client_id: cid("pub-1"),
      redirect_uri: other_cb,
      grant_id: gid("g-1"),
      now: ts(1091),
      hash_equal: eq_hash,
      pkce_verify: pkce_match,
    )
    == Error(kukuri_flow.InvalidAuthorizationCode)

  // Missing session on an unused code returns SessionNotActiveForCodeExchange.
  assert kukuri_flow.consume_authorization_code(
      flow: issued,
      presented_code_hash: hash(4),
      pkce_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      session: None,
      client_id: cid("conf-1"),
      redirect_uri: cb,
      grant_id: gid("g-1"),
      now: ts(1040),
      hash_equal: eq_hash,
      pkce_verify: pkce_match,
    )
    == Error(kukuri_flow.SessionNotActiveForCodeExchange)

  // Valid PKCE verifier succeeds and terminates flow recording code_hash + grant_id.
  let assert Ok(kukuri_flow.CodeConsumedAccepted(consumed)) =
    kukuri_flow.consume_authorization_code(
      flow: issued,
      presented_code_hash: hash(4),
      pkce_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      session: Some(session),
      client_id: cid("conf-1"),
      redirect_uri: cb,
      grant_id: gid("g-1"),
      now: ts(1040),
      hash_equal: eq_hash,
      pkce_verify: pkce_match,
    )
  assert consumed.session_id == sid("sess-1")
  assert kukuri_flow.flow_state(consumed.flow)
    == kukuri_flow.FlowTerminated(
      terminated_at: ts(1040),
      reason: kukuri_flow.CodeConsumed(code_hash: hash(4), grant_id: gid("g-1")),
    )

  // BUG-41: A different client presenting the consumed code is rejected with ClientMismatch.
  assert kukuri_flow.consume_authorization_code(
      flow: consumed.flow,
      presented_code_hash: hash(4),
      pkce_verifier: "wrong-verifier",
      session: None,
      client_id: cid("pub-1"),
      redirect_uri: cb,
      grant_id: gid("g-new"),
      now: ts(1041),
      hash_equal: eq_hash,
      pkce_verify: pkce_match,
    )
    == Error(kukuri_flow.ClientMismatch(
      expected: cid("conf-1"),
      actual: cid("pub-1"),
    ))

  // R-29: Owning client re-presenting the consumed code hash returns AuthorizationCodeReused (even with wrong verifier).
  assert kukuri_flow.consume_authorization_code(
      flow: consumed.flow,
      presented_code_hash: hash(4),
      pkce_verifier: "wrong-verifier",
      session: None,
      client_id: cid("conf-1"),
      redirect_uri: cb,
      grant_id: gid("g-new"),
      now: ts(1041),
      hash_equal: eq_hash,
      pkce_verify: pkce_match,
    )
    == Ok(kukuri_flow.AuthorizationCodeReused(grant_id: gid("g-1")))

  // Presenting a different code hash against a consumed flow returns InvalidAuthorizationCode
  // (no flow-state or owning-client oracle for callers without the real code secret).
  assert kukuri_flow.consume_authorization_code(
      flow: consumed.flow,
      presented_code_hash: hash(99),
      pkce_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      session: None,
      client_id: cid("conf-1"),
      redirect_uri: cb,
      grant_id: gid("g-new"),
      now: ts(1041),
      hash_equal: eq_hash,
      pkce_verify: pkce_match,
    )
    == Error(kukuri_flow.InvalidAuthorizationCode)
  assert kukuri_flow.consume_authorization_code(
      flow: consumed.flow,
      presented_code_hash: hash(99),
      pkce_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      session: None,
      client_id: cid("pub-1"),
      redirect_uri: cb,
      grant_id: gid("g-new"),
      now: ts(1041),
      hash_equal: eq_hash,
      pkce_verify: pkce_match,
    )
    == Error(kukuri_flow.InvalidAuthorizationCode)
}

pub fn public_and_confidential_entry_rules_test() {
  let conf = conf_client()
  let pub_c = pub_client()

  assert kukuri_flow.start_public_authorization(
      id: fid("f-conf"),
      client: conf,
      request: make_request(
        cid("conf-1"),
        cb_uri("https://app.example.com/cb"),
        [scope("openid")],
        [],
      ),
      browser_cookie_hash: hash(2),
      now: ts(1000),
      ttl_seconds: 300,
    )
    == Error(kukuri_flow.ParRequiredForConfidentialClient(cid("conf-1")))

  assert kukuri_flow.start_public_authorization(
      id: fid("f-pub-offline"),
      client: pub_c,
      request: make_request(
        cid("pub-1"),
        cb_uri("https://spa.example.com/cb"),
        [scope("openid"), scope("offline_access")],
        [],
      ),
      browser_cookie_hash: hash(2),
      now: ts(1000),
      ttl_seconds: 300,
    )
    == Error(kukuri_flow.ScopePolicyRejected(
      kukuri_client.OfflineAccessNotAllowedForPublicClient,
    ))

  let evil_cb = cb_uri("https://evil.example.com/cb")
  assert kukuri_flow.stage_par(
      id: fid("f-conf-bad-cb"),
      client: conf,
      request: make_request(cid("conf-1"), evil_cb, [scope("openid")], []),
      request_uri_hash: hash(1),
      now: ts(1000),
      ttl_seconds: 60,
    )
    == Error(kukuri_flow.RedirectUriNotAllowed(evil_cb))

  assert kukuri_flow.start_public_authorization(
      id: fid("f-pub-bad-cb"),
      client: pub_c,
      request: make_request(cid("pub-1"), evil_cb, [scope("openid")], []),
      browser_cookie_hash: hash(2),
      now: ts(1000),
      ttl_seconds: 300,
    )
    == Error(kukuri_flow.RedirectUriNotAllowed(evil_cb))

  let assert Ok(_) =
    kukuri_flow.start_public_authorization(
      id: fid("f-pub-ok"),
      client: pub_c,
      request: make_request(
        cid("pub-1"),
        cb_uri("https://spa.example.com/cb"),
        [scope("openid")],
        [],
      ),
      browser_cookie_hash: hash(2),
      now: ts(1000),
      ttl_seconds: 300,
    )

  // R-16: Per-client allowed_scopes and allowed_resources are enforced.
  let disallowed_scope = scope("admin:all")
  let disallowed_resource = uri("https://secret-api.example.com")
  assert kukuri_flow.stage_par(
      id: fid("f-conf-bad-scope"),
      client: conf,
      request: make_request(
        cid("conf-1"),
        cb_uri("https://app.example.com/cb"),
        [scope("openid"), disallowed_scope],
        [],
      ),
      request_uri_hash: hash(1),
      now: ts(1000),
      ttl_seconds: 60,
    )
    == Error(
      kukuri_flow.ScopePolicyRejected(kukuri_client.ScopeNotAllowed(
        disallowed_scope,
      )),
    )
  assert kukuri_flow.stage_par(
      id: fid("f-conf-bad-res"),
      client: conf,
      request: make_request(
        cid("conf-1"),
        cb_uri("https://app.example.com/cb"),
        [scope("openid"), scope("items:read")],
        [disallowed_resource],
      ),
      request_uri_hash: hash(1),
      now: ts(1000),
      ttl_seconds: 60,
    )
    == Error(
      kukuri_flow.ResourcePolicyRejected(kukuri_client.ResourceNotAllowed(
        disallowed_resource,
      )),
    )
  assert kukuri_flow.start_public_authorization(
      id: fid("f-pub-bad-scope"),
      client: pub_c,
      request: make_request(
        cid("pub-1"),
        cb_uri("https://spa.example.com/cb"),
        [scope("openid"), disallowed_scope],
        [],
      ),
      browser_cookie_hash: hash(2),
      now: ts(1000),
      ttl_seconds: 300,
    )
    == Error(
      kukuri_flow.ScopePolicyRejected(kukuri_client.ScopeNotAllowed(
        disallowed_scope,
      )),
    )
  assert kukuri_flow.start_public_authorization(
      id: fid("f-pub-bad-res"),
      client: pub_c,
      request: make_request(
        cid("pub-1"),
        cb_uri("https://spa.example.com/cb"),
        [scope("openid"), scope("items:read")],
        [disallowed_resource],
      ),
      browser_cookie_hash: hash(2),
      now: ts(1000),
      ttl_seconds: 300,
    )
    == Error(
      kukuri_flow.ResourcePolicyRejected(kukuri_client.ResourceNotAllowed(
        disallowed_resource,
      )),
    )

  // R-11: Resources require at least one API scope (identity/offline-only rejected).
  let api = uri("https://api.example.com")
  let no_api_conf_req =
    make_request(
      cid("conf-1"),
      cb_uri("https://app.example.com/cb"),
      [scope("openid"), scope("offline_access")],
      [api],
    )
  assert kukuri_flow.stage_par(
      id: fid("f-conf-no-api"),
      client: conf,
      request: no_api_conf_req,
      request_uri_hash: hash(1),
      now: ts(1000),
      ttl_seconds: 60,
    )
    == Error(kukuri_flow.ResourceRequiresApiScope)
  assert kukuri_flow.start_public_authorization(
      id: fid("f-pub-no-api"),
      client: pub_c,
      request: make_request(
        cid("pub-1"),
        cb_uri("https://spa.example.com/cb"),
        [scope("openid")],
        [api],
      ),
      browser_cookie_hash: hash(2),
      now: ts(1000),
      ttl_seconds: 300,
    )
    == Error(kukuri_flow.ResourceRequiresApiScope)
  assert kukuri_flow.from_stored(
      fid("f-stored-no-api"),
      no_api_conf_req,
      ts(1000),
      kukuri_flow.ParStaged(hash(1), ts(1060)),
    )
    == Error(kukuri_flow.ResourceRequiresApiScope)

  let assert Ok(secret) =
    kukuri_client.new_client_secret("s1", hash(99), ts(900))
  let assert Ok(conf_with_all_id) =
    kukuri_client.new_client(
      id: cid("conf-1"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [
        scope("openid"),
        scope("profile"),
        scope("email"),
        scope("address"),
        scope("phone"),
        scope("items:read"),
        scope("offline_access"),
      ],
      allowed_resources: [api],
      profile: kukuri_client.ConfidentialClient(kukuri_client.new_single_secret(
        secret,
      )),
      backchannel_logout_uri: None,
    )
  assert kukuri_flow.stage_par(
      id: fid("f-all-id-no-api"),
      client: conf_with_all_id,
      request: make_request(
        cid("conf-1"),
        cb_uri("https://app.example.com/cb"),
        [
          scope("profile"),
          scope("email"),
          scope("address"),
          scope("phone"),
          scope("offline_access"),
        ],
        [api],
      ),
      request_uri_hash: hash(1),
      now: ts(1000),
      ttl_seconds: 60,
    )
    == Error(kukuri_flow.ResourceRequiresApiScope)

  // Narrowing client policy after stage_par rejects start_authorization_from_par.
  let assert Ok(staged) =
    kukuri_flow.stage_par(
      id: fid("f-par-narrow"),
      client: conf,
      request: make_request(
        cid("conf-1"),
        cb_uri("https://app.example.com/cb"),
        [scope("openid"), scope("items:read")],
        [api],
      ),
      request_uri_hash: hash(1),
      now: ts(1000),
      ttl_seconds: 60,
    )
  let assert Ok(narrow_scope) =
    kukuri_client.new_client(
      id: cid("conf-1"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [scope("openid")],
      allowed_resources: [api],
      profile: kukuri_client.ConfidentialClient(kukuri_client.new_single_secret(
        secret,
      )),
      backchannel_logout_uri: None,
    )
  assert kukuri_flow.start_authorization_from_par(
      staged,
      narrow_scope,
      hash(1),
      hash(2),
      ts(1010),
      300,
      eq_hash,
    )
    == Error(
      kukuri_flow.ScopePolicyRejected(
        kukuri_client.ScopeNotAllowed(scope("items:read")),
      ),
    )
  let assert Ok(narrow_res) =
    kukuri_client.new_client(
      id: cid("conf-1"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [scope("openid"), scope("items:read")],
      allowed_resources: [],
      profile: kukuri_client.ConfidentialClient(kukuri_client.new_single_secret(
        secret,
      )),
      backchannel_logout_uri: None,
    )
  assert kukuri_flow.start_authorization_from_par(
      staged,
      narrow_res,
      hash(1),
      hash(2),
      ts(1010),
      300,
      eq_hash,
    )
    == Error(
      kukuri_flow.ResourcePolicyRejected(kukuri_client.ResourceNotAllowed(api)),
    )
  let assert Ok(narrow_cb) =
    kukuri_client.new_client(
      id: cid("conf-1"),
      redirect_uris: [cb_uri("https://other.example.com/cb")],
      allowed_scopes: [scope("openid"), scope("items:read")],
      allowed_resources: [api],
      profile: kukuri_client.ConfidentialClient(kukuri_client.new_single_secret(
        secret,
      )),
      backchannel_logout_uri: None,
    )
  assert kukuri_flow.start_authorization_from_par(
      staged,
      narrow_cb,
      hash(1),
      hash(2),
      ts(1010),
      300,
      eq_hash,
    )
    == Error(
      kukuri_flow.RedirectUriNotAllowed(cb_uri("https://app.example.com/cb")),
    )
}

pub fn csrf_mismatch_and_verifier_expiry_terminate_and_reauth_branching_test() {
  let client = conf_client()
  let req =
    make_request(
      cid("conf-1"),
      cb_uri("https://app.example.com/cb"),
      [scope("openid")],
      [],
    )
  let flow_id = fid("flow-sec")

  let assert Ok(flow) =
    kukuri_flow.stage_par(flow_id, client, req, hash(1), ts(1000), 60)
  let assert Ok(flow) =
    kukuri_flow.start_authorization_from_par(
      flow,
      client,
      hash(1),
      hash(2),
      ts(1010),
      300,
      eq_hash,
    )
  let assert Ok(flow) =
    kukuri_flow.complete_external_login(
      flow,
      make_login(flow_id, sub("user-new"), ts(1020)),
      hash(3),
      ts(1020),
      60,
    )

  // R-65: Login CSRF mismatch returns Error(LoginCsrfMismatch) without terminating the flow,
  // even when the verifier is also expired or invalid.
  assert kukuri_flow.verify_login_return(
      flow,
      hash(9),
      hash(3),
      hash(5),
      None,
      None,
      sid("sess-new"),
      False,
      ts(1030),
      300,
      eq_hash,
    )
    == Error(kukuri_flow.LoginCsrfMismatch)
  assert kukuri_flow.verify_login_return(
      flow,
      hash(9),
      hash(3),
      hash(5),
      None,
      None,
      sid("sess-new"),
      False,
      ts(1080),
      300,
      eq_hash,
    )
    == Error(kukuri_flow.LoginCsrfMismatch)
  assert kukuri_flow.verify_login_return(
      flow,
      hash(9),
      hash(8),
      hash(5),
      None,
      None,
      sid("sess-new"),
      False,
      ts(1030),
      300,
      eq_hash,
    )
    == Error(kukuri_flow.LoginCsrfMismatch)
  assert kukuri_flow.flow_state_kind(kukuri_flow.flow_state(flow))
    == kukuri_flow.LoginCompletedPendingReturnState

  // Expired verifier at +60s returns a terminated flow.
  let assert Ok(kukuri_flow.LoginReturnRejectedAndTerminated(exp_pending)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(3),
      hash(5),
      None,
      None,
      sid("sess-new"),
      False,
      ts(1080),
      300,
      eq_hash,
    )
  let assert #(exp_term, kukuri_flow.VerifierExpired) =
    unseal_flow_termination(exp_pending)
  assert kukuri_flow.flow_state(exp_term)
    == kukuri_flow.FlowTerminated(
      terminated_at: ts(1080),
      reason: kukuri_flow.VerifierExpiredReason,
    )

  // Verifier hash check runs before verifier expiry (anti-oracle).
  let assert Ok(kukuri_flow.LoginReturnRejectedAndTerminated(inv_exp_pending)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(8),
      hash(5),
      None,
      None,
      sid("sess-new"),
      False,
      ts(1080),
      300,
      eq_hash,
    )
  let assert #(inv_exp_term, kukuri_flow.InvalidVerifier) =
    unseal_flow_termination(inv_exp_pending)
  assert kukuri_flow.flow_state(inv_exp_term)
    == kukuri_flow.FlowTerminated(
      terminated_at: ts(1080),
      reason: kukuri_flow.InvalidVerifierReason,
    )

  // Invalid verifier inside window returns a terminated flow.
  let assert Ok(kukuri_flow.LoginReturnRejectedAndTerminated(inv_pending)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(8),
      hash(5),
      None,
      None,
      sid("sess-new"),
      False,
      ts(1030),
      300,
      eq_hash,
    )
  let assert #(inv_term, kukuri_flow.InvalidVerifier) =
    unseal_flow_termination(inv_pending)
  assert kukuri_flow.flow_state(inv_term)
    == kukuri_flow.FlowTerminated(
      terminated_at: ts(1030),
      reason: kukuri_flow.InvalidVerifierReason,
    )

  // Same user active session -> quiet reuse.
  let same_user_sess = make_session(sid("sess-same"), sub("user-new"), ts(900))
  let assert Ok(kukuri_flow.LoginReturnAccepted(reuse_decision)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(3),
      hash(5),
      None,
      Some(same_user_sess),
      sid("sess-new"),
      False,
      ts(1030),
      300,
      eq_hash,
    )
  assert reuse_decision.session_action
    == kukuri_flow.ReuseExistingSession(sid("sess-same"))
  assert reuse_decision.next_step == kukuri_flow.RequireConsent

  // Different user active session -> terminate old session with SwitchedAccount.
  let other_user_sess = make_session(sid("sess-old"), sub("user-old"), ts(900))
  let assert Ok(kukuri_flow.LoginReturnAccepted(switch_decision)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(3),
      hash(5),
      None,
      Some(other_user_sess),
      sid("sess-new"),
      False,
      ts(1030),
      300,
      eq_hash,
    )
  assert switch_decision.session_action
    == kukuri_flow.SwitchAccountTerminateOld(
      old_session_id: sid("sess-old"),
      new_subject: sub("user-new"),
      termination_reason: kukuri_session.SwitchedAccount,
    )

  // R-20: idle/absolute-expired Active session triggers termination with expiration reason.
  let idle_sess = make_session(sid("sess-idle"), sub("user-new"), ts(100))
  let assert Ok(kukuri_flow.LoginReturnAccepted(idle_decision)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(3),
      hash(5),
      None,
      Some(idle_sess),
      sid("sess-new"),
      False,
      ts(1030),
      300,
      eq_hash,
    )
  assert idle_decision.session_action
    == kukuri_flow.SwitchAccountTerminateOld(
      old_session_id: sid("sess-idle"),
      new_subject: sub("user-new"),
      termination_reason: kukuri_session.IdleExpired,
    )

  let assert Ok(abs_oidc_sid) = kukuri_session.new_oidc_sid("oidc-abs")
  let assert Ok(abs_sess) =
    kukuri_session.new(
      id: sid("sess-abs"),
      oidc_sid: abs_oidc_sid,
      subject: sub("user-new"),
      cookie_hash: hash(9),
      authenticated_at: ts(100),
      amr: ["pwd"],
      acr: None,
      created_at: ts(100),
      idle_timeout_seconds: 900,
      absolute_timeout_seconds: 900,
    )
  let assert Ok(kukuri_flow.LoginReturnAccepted(abs_decision)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(3),
      hash(5),
      None,
      Some(abs_sess),
      sid("sess-new"),
      False,
      ts(1030),
      300,
      eq_hash,
    )
  assert abs_decision.session_action
    == kukuri_flow.SwitchAccountTerminateOld(
      old_session_id: sid("sess-abs"),
      new_subject: sub("user-new"),
      termination_reason: kukuri_session.AbsoluteExpired,
    )

  // Already-terminated session does not trigger termination again.
  let already_term =
    terminate_for_test(idle_sess, ts(700), kukuri_session.UserLogout)
  let assert Ok(kukuri_flow.LoginReturnAccepted(term_decision)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(3),
      hash(5),
      None,
      Some(already_term),
      sid("sess-new"),
      False,
      ts(1030),
      300,
      eq_hash,
    )
  assert term_decision.session_action
    == kukuri_flow.CreateNewSession(subject: sub("user-new"))
}

pub fn logout_rejects_unused_authorization_code_exchange_test() {
  let client = conf_client()
  let cb = cb_uri("https://app.example.com/cb")
  let req = make_request(cid("conf-1"), cb, [scope("openid")], [])
  let flow_id = fid("flow-logout")

  let assert Ok(flow) =
    kukuri_flow.stage_par(flow_id, client, req, hash(1), ts(1000), 60)
  let assert Ok(flow) =
    kukuri_flow.start_authorization_from_par(
      flow,
      client,
      hash(1),
      hash(2),
      ts(1010),
      300,
      eq_hash,
    )
  let assert Ok(flow) =
    kukuri_flow.complete_external_login(
      flow,
      make_login(flow_id, sub("user-1"), ts(1020)),
      hash(3),
      ts(1020),
      60,
    )
  let assert Ok(kukuri_flow.LoginReturnAccepted(decision)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(3),
      hash(5),
      None,
      None,
      sid("sess-1"),
      True,
      ts(1030),
      300,
      eq_hash,
    )
  let assert Ok(issued) =
    kukuri_flow.issue_authorization_code(
      decision.flow,
      hash(2),
      sid("sess-1"),
      hash(4),
      ts(1031),
      60,
      eq_hash,
    )

  let session = make_session(sid("sess-1"), sub("user-1"), ts(1030))
  let logged_out =
    terminate_for_test(session, ts(1035), kukuri_session.UserLogout)

  assert kukuri_flow.consume_authorization_code(
      issued,
      hash(4),
      "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      Some(logged_out),
      cid("conf-1"),
      cb,
      gid("g-logout"),
      ts(1040),
      eq_hash,
      pkce_match,
    )
    == Error(kukuri_flow.SessionNotActiveForCodeExchange)

  assert kukuri_flow.consume_authorization_code(
      issued,
      hash(4),
      "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      Some(session),
      cid("conf-1"),
      cb,
      gid("g-logout"),
      ts(1091),
      eq_hash,
      pkce_match,
    )
    == Error(kukuri_flow.AuthorizationCodeExpired)
}

pub fn from_stored_enforces_invariants_test() {
  let cb = cb_uri("https://app.example.com/cb")
  let empty_req = make_request(cid("conf-1"), cb, [], [])
  assert kukuri_flow.from_stored(
      fid("f1"),
      empty_req,
      ts(1000),
      kukuri_flow.ParStaged(hash(1), ts(1060)),
    )
    == Error(kukuri_flow.EmptyScope)

  let req = make_request(cid("conf-1"), cb, [scope("openid")], [])
  assert kukuri_flow.from_stored(
      fid("f1"),
      req,
      ts(1000),
      kukuri_flow.FlowTerminated(ts(999), kukuri_flow.Cancelled),
    )
    == Error(kukuri_flow.InvalidFlowTimestamps)

  assert kukuri_flow.from_stored(
      fid("f1"),
      req,
      ts(1000),
      kukuri_flow.AuthorizationCodeIssued(
        hash(2),
        hash(4),
        ts(1060),
        sid("s1"),
        kukuri_flow.FreshExternalLogin(make_login(
          fid("f-other"),
          sub("u1"),
          ts(1010),
        )),
      ),
    )
    == Error(kukuri_flow.AuthFlowIdMismatch(
      expected: fid("f1"),
      actual: fid("f-other"),
    ))

  let assert Ok(hydrated_flow) =
    kukuri_flow.from_stored(
      fid("f1"),
      req,
      ts(1000),
      kukuri_flow.ParStaged(hash(1), ts(1060)),
    )
  let assert Ok(skew_terminated) =
    kukuri_flow.terminate(hydrated_flow, ts(999), kukuri_flow.Cancelled)
  assert kukuri_flow.flow_state(skew_terminated)
    == kukuri_flow.FlowTerminated(
      terminated_at: ts(1000),
      reason: kukuri_flow.Cancelled,
    )
  let assert Ok(_) =
    kukuri_flow.from_stored(
      kukuri_flow.flow_id(skew_terminated),
      kukuri_flow.flow_request(skew_terminated),
      kukuri_flow.flow_created_at(skew_terminated),
      kukuri_flow.flow_state(skew_terminated),
    )
}

pub fn loopback_dynamic_port_exact_exchange_match_test() {
  let assert Ok(native_pub) =
    kukuri_client.new_client(
      id: cid("native-1"),
      redirect_uris: [cb_uri("http://127.0.0.1/cb")],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
  let dyn_cb = cb_uri("http://127.0.0.1:49152/cb")
  let wrong_port_cb = cb_uri("http://127.0.0.1:49153/cb")
  let flow_id = fid("flow-loopback")
  let req = make_request(cid("native-1"), dyn_cb, [scope("openid")], [])

  let assert Ok(flow) =
    kukuri_flow.start_public_authorization(
      id: flow_id,
      client: native_pub,
      request: req,
      browser_cookie_hash: hash(2),
      now: ts(1000),
      ttl_seconds: 300,
    )
  let assert Ok(flow) =
    kukuri_flow.complete_external_login(
      flow,
      make_login(flow_id, sub("user-1"), ts(1010)),
      hash(3),
      ts(1010),
      60,
    )
  let assert Ok(kukuri_flow.LoginReturnAccepted(decision)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(3),
      hash(5),
      None,
      None,
      sid("sess-loop"),
      False,
      ts(1020),
      300,
      eq_hash,
    )
  let assert Ok(consented) =
    kukuri_flow.record_consent_approval(
      flow: decision.flow,
      presented_cookie_hash: hash(2),
      presented_csrf_hash: hash(5),
      session_id: sid("sess-loop"),
      now: ts(1021),
      hash_equal: eq_hash,
    )
  let assert Ok(issued) =
    kukuri_flow.issue_authorization_code(
      consented,
      hash(2),
      sid("sess-loop"),
      hash(4),
      ts(1021),
      60,
      eq_hash,
    )
  let session = make_session(sid("sess-loop"), sub("user-1"), ts(1020))

  assert kukuri_flow.consume_authorization_code(
      flow: issued,
      presented_code_hash: hash(4),
      pkce_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      session: Some(session),
      client_id: cid("native-1"),
      redirect_uri: wrong_port_cb,
      grant_id: gid("g-loop"),
      now: ts(1030),
      hash_equal: eq_hash,
      pkce_verify: pkce_match,
    )
    == Error(kukuri_flow.RedirectUriNotAllowed(wrong_port_cb))

  let assert Ok(kukuri_flow.CodeConsumedAccepted(_)) =
    kukuri_flow.consume_authorization_code(
      flow: issued,
      presented_code_hash: hash(4),
      pkce_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      session: Some(session),
      client_id: cid("native-1"),
      redirect_uri: dyn_cb,
      grant_id: gid("g-loop"),
      now: ts(1030),
      hash_equal: eq_hash,
      pkce_verify: pkce_match,
    )
}

pub fn complete_external_login_and_from_stored_reject_invalid_claims_test() {
  let client = conf_client()
  let cb = cb_uri("https://app.example.com/cb")
  let flow_id = fid("flow-r66")
  let req = make_request(cid("conf-1"), cb, [scope("openid")], [])

  let assert Ok(flow) =
    kukuri_flow.stage_par(flow_id, client, req, hash(1), ts(1000), 60)
  let assert Ok(flow) =
    kukuri_flow.start_authorization_from_par(
      flow,
      client,
      hash(1),
      hash(2),
      ts(1010),
      300,
      eq_hash,
    )

  let make_login_with = fn(claims_list) {
    let assert Ok(mat) =
      mikoshi_contracts.new_claim_material(1, dict.from_list(claims_list))
    let assert Ok(login) =
      mikoshi_contracts.new_external_login_result(
        auth_flow_id: flow_id,
        subject: sub("user-r66"),
        authenticated_at: ts(1020),
        amr: ["pwd"],
        acr: None,
        claim_material: mat,
      )
    login
  }

  let acr_login =
    make_login_with([#("acr", mikoshi_contracts.StringClaim("aal3"))])
  let cnf_login =
    make_login_with([#("cnf", mikoshi_contracts.StringClaim("jkt"))])
  let sub_jwk_login =
    make_login_with([
      #("sub_jwk", mikoshi_contracts.StringClaim("x")),
      #("_claim_names", mikoshi_contracts.StringClaim("y")),
    ])
  let custom_login =
    make_login_with([#("tenant_id", mikoshi_contracts.StringClaim("t-1"))])

  assert kukuri_flow.complete_external_login(
      flow,
      acr_login,
      hash(3),
      ts(1020),
      60,
    )
    == Error(
      kukuri_flow.InvalidLoginClaims(
        kukuri_grant_claims.ReservedClaimCollision(["acr"]),
      ),
    )
  assert kukuri_flow.complete_external_login(
      flow,
      cnf_login,
      hash(3),
      ts(1020),
      60,
    )
    == Error(
      kukuri_flow.InvalidLoginClaims(
        kukuri_grant_claims.ReservedClaimCollision(["cnf"]),
      ),
    )
  assert kukuri_flow.complete_external_login(
      flow,
      sub_jwk_login,
      hash(3),
      ts(1020),
      60,
    )
    == Error(
      kukuri_flow.InvalidLoginClaims(
        kukuri_grant_claims.ReservedClaimCollision(["_claim_names", "sub_jwk"]),
      ),
    )

  // Non-reserved custom claims are accepted by the pure flow layer so apps can DI claim policies.
  let assert Ok(_) =
    kukuri_flow.complete_external_login(
      flow,
      custom_login,
      hash(3),
      ts(1020),
      60,
    )

  // from_stored rejects persisted flows carrying reserved claim collisions.
  assert kukuri_flow.from_stored(
      flow_id,
      req,
      ts(1000),
      kukuri_flow.LoginCompletedPendingReturn(
        hash(2),
        hash(3),
        ts(1080),
        acr_login,
      ),
    )
    == Error(
      kukuri_flow.InvalidLoginClaims(
        kukuri_grant_claims.ReservedClaimCollision(["acr"]),
      ),
    )
  assert kukuri_flow.from_stored(
      flow_id,
      req,
      ts(1000),
      kukuri_flow.AwaitingExternalConsent(
        hash(2),
        hash(5),
        sid("s-r66"),
        kukuri_flow.FreshExternalLogin(cnf_login),
        ts(1320),
      ),
    )
    == Error(
      kukuri_flow.InvalidLoginClaims(
        kukuri_grant_claims.ReservedClaimCollision(["cnf"]),
      ),
    )
  assert kukuri_flow.from_stored(
      flow_id,
      req,
      ts(1000),
      kukuri_flow.ConsentSatisfied(
        hash(2),
        hash(5),
        sid("s-r66"),
        kukuri_flow.FreshExternalLogin(cnf_login),
        ts(1320),
      ),
    )
    == Error(
      kukuri_flow.InvalidLoginClaims(
        kukuri_grant_claims.ReservedClaimCollision(["cnf"]),
      ),
    )
  assert kukuri_flow.from_stored(
      flow_id,
      req,
      ts(1000),
      kukuri_flow.AuthorizationCodeIssued(
        hash(2),
        hash(4),
        ts(1080),
        sid("s-r66"),
        kukuri_flow.FreshExternalLogin(sub_jwk_login),
      ),
    )
    == Error(
      kukuri_flow.InvalidLoginClaims(
        kukuri_grant_claims.ReservedClaimCollision(["_claim_names", "sub_jwk"]),
      ),
    )

  // H-2b & H-3a: offline_access-only scopes and empty/whitespace-only nonce rejected in stage_par and from_stored.
  let offline_only_req =
    make_request(cid("conf-1"), cb, [scope("offline_access")], [])
  assert kukuri_flow.stage_par(
      fid("f-off"),
      client,
      offline_only_req,
      hash(1),
      ts(1000),
      60,
    )
    == Error(kukuri_flow.OfflineAccessRequiresPrimaryScope)
  assert kukuri_flow.from_stored(
      fid("f-off"),
      offline_only_req,
      ts(1000),
      kukuri_flow.ParStaged(hash(1), ts(1060)),
    )
    == Error(kukuri_flow.OfflineAccessRequiresPrimaryScope)

  let empty_nonce_req = kukuri_flow.AuthorizationRequest(..req, nonce: Some(""))
  let ws_nonce_req = kukuri_flow.AuthorizationRequest(..req, nonce: Some("   "))
  assert kukuri_flow.stage_par(
      fid("f-nonce-1"),
      client,
      empty_nonce_req,
      hash(1),
      ts(1000),
      60,
    )
    == Error(kukuri_flow.EmptyNonce)
  assert kukuri_flow.stage_par(
      fid("f-nonce-2"),
      client,
      ws_nonce_req,
      hash(1),
      ts(1000),
      60,
    )
    == Error(kukuri_flow.EmptyNonce)
  assert kukuri_flow.from_stored(
      fid("f-nonce-2"),
      ws_nonce_req,
      ts(1000),
      kukuri_flow.ParStaged(hash(1), ts(1060)),
    )
    == Error(kukuri_flow.EmptyNonce)
}

pub fn external_auth_time_skew_guard_test() {
  let client = conf_client()
  let req =
    make_request(
      cid("conf-1"),
      cb_uri("https://app.example.com/cb"),
      [scope("openid")],
      [],
    )
  let flow_id = fid("flow-auth-time")
  let assert Ok(staged) =
    kukuri_flow.stage_par(flow_id, client, req, hash(1), ts(1000), 60)
  let assert Ok(awaiting) =
    kukuri_flow.start_authorization_from_par(
      staged,
      client,
      hash(1),
      hash(2),
      ts(1005),
      300,
      eq_hash,
    )

  // Historical SSO authenticated_at (600s earlier) is accepted and preserved.
  let assert Ok(past_flow) =
    kukuri_flow.complete_external_login(
      awaiting,
      make_login(flow_id, sub("user-1"), ts(410)),
      hash(3),
      ts(1010),
      60,
    )
  let assert kukuri_flow.LoginCompletedPendingReturn(login_result: past_res, ..) =
    kukuri_flow.flow_state(past_flow)
  assert mikoshi_contracts.external_login_authenticated_at(past_res) == ts(410)

  // +5s future clock skew is accepted.
  let assert Ok(_) =
    kukuri_flow.complete_external_login(
      awaiting,
      make_login(flow_id, sub("user-1"), ts(1015)),
      hash(3),
      ts(1010),
      60,
    )

  // +6s future timestamp is rejected.
  assert kukuri_flow.complete_external_login(
      awaiting,
      make_login(flow_id, sub("user-1"), ts(1016)),
      hash(3),
      ts(1010),
      60,
    )
    == Error(kukuri_flow.FutureAuthenticationTime(
      authenticated_at: ts(1016),
      now: ts(1010),
    ))

  // Epoch 0 sentinel is rejected in complete_external_login.
  assert kukuri_flow.complete_external_login(
      awaiting,
      make_login(flow_id, sub("user-1"), ts(0)),
      hash(3),
      ts(1010),
      60,
    )
    == Error(kukuri_flow.InvalidAuthenticationTime)

  // AuthFlowIdMismatch is rejected directly in complete_external_login.
  assert kukuri_flow.complete_external_login(
      awaiting,
      make_login(fid("other-flow"), sub("user-1"), ts(1000)),
      hash(3),
      ts(1010),
      60,
    )
    == Error(kukuri_flow.AuthFlowIdMismatch(
      expected: flow_id,
      actual: fid("other-flow"),
    ))

  // from_stored rejects far-future authenticated_at and epoch 0 sentinel.
  assert kukuri_flow.from_stored(
      id: flow_id,
      request: req,
      created_at: ts(1000),
      state: kukuri_flow.LoginCompletedPendingReturn(
        browser_cookie_hash: hash(2),
        verifier_hash: hash(3),
        verifier_expires_at: ts(1070),
        login_result: make_login(flow_id, sub("user-1"), ts(1076)),
      ),
    )
    == Error(kukuri_flow.FutureAuthenticationTime(
      authenticated_at: ts(1076),
      now: ts(1070),
    ))
  assert kukuri_flow.from_stored(
      id: flow_id,
      request: req,
      created_at: ts(1000),
      state: kukuri_flow.LoginCompletedPendingReturn(
        browser_cookie_hash: hash(2),
        verifier_hash: hash(3),
        verifier_expires_at: ts(1070),
        login_result: make_login(flow_id, sub("user-1"), ts(0)),
      ),
    )
    == Error(kukuri_flow.InvalidAuthenticationTime)
}

pub fn flow_from_stored_round_trip_all_states_test() {
  let flow_id = fid("f-rt-all")
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let req =
    make_request(cid("conf-1"), cb, [scope("openid"), scope("items:read")], [
      api,
    ])
  let login = make_login(flow_id, sub("user-rt"), ts(1000))
  let fresh_ctx = kukuri_flow.FreshExternalLogin(login)
  let sso_ctx =
    kukuri_flow.ReusedActiveSession(
      subject: sub("user-rt"),
      authenticated_at: ts(1000),
      amr: ["pwd"],
      acr: Some("urn:example:loa1"),
    )
  let states = [
    kukuri_flow.ParStaged(request_uri_hash: hash(1), expires_at: ts(1060)),
    kukuri_flow.AwaitingExternalLogin(
      browser_cookie_hash: hash(2),
      expires_at: ts(1300),
    ),
    kukuri_flow.LoginCompletedPendingReturn(
      browser_cookie_hash: hash(2),
      verifier_hash: hash(3),
      verifier_expires_at: ts(1070),
      login_result: login,
    ),
    kukuri_flow.AwaitingExternalConsent(
      browser_cookie_hash: hash(2),
      consent_csrf_hash: hash(5),
      session_id: sid("sess-rt"),
      auth_context: fresh_ctx,
      expires_at: ts(1300),
    ),
    kukuri_flow.ConsentSatisfied(
      browser_cookie_hash: hash(2),
      consent_csrf_hash: hash(5),
      session_id: sid("sess-rt"),
      auth_context: sso_ctx,
      expires_at: ts(1300),
    ),
    kukuri_flow.AuthorizationCodeIssued(
      browser_cookie_hash: hash(2),
      code_hash: hash(4),
      code_expires_at: ts(1060),
      session_id: sid("sess-rt"),
      auth_context: fresh_ctx,
    ),
    kukuri_flow.FlowTerminated(
      terminated_at: ts(1050),
      reason: kukuri_flow.CodeConsumed(
        code_hash: hash(4),
        grant_id: gid("g-rt"),
      ),
    ),
  ]
  list.each(states, fn(st) {
    let assert Ok(flow) =
      kukuri_flow.from_stored(
        id: flow_id,
        request: req,
        created_at: ts(1000),
        state: st,
      )
    assert kukuri_flow.flow_id(flow) == flow_id
    assert kukuri_flow.flow_request(flow) == req
    assert kukuri_flow.flow_created_at(flow) == ts(1000)
    assert kukuri_flow.flow_state(flow) == st
  })

  assert kukuri_flow.flow_auth_claim_material(fresh_ctx)
    == Some(mikoshi_contracts.external_login_claim_material(login))
  assert kukuri_flow.flow_auth_claim_material(sso_ctx) == None
  assert kukuri_flow.from_stored(
      id: flow_id,
      request: req,
      created_at: ts(1000),
      state: kukuri_flow.ConsentSatisfied(
        browser_cookie_hash: hash(2),
        consent_csrf_hash: hash(5),
        session_id: sid("sess-rt"),
        auth_context: kukuri_flow.ReusedActiveSession(
          subject: sub("user-rt"),
          authenticated_at: ts(1000),
          amr: [],
          acr: None,
        ),
        expires_at: ts(1300),
      ),
    )
    |> fn(res) {
      case res {
        Ok(_) -> True
        Error(_) -> False
      }
    }
  assert kukuri_flow.from_stored(
      id: flow_id,
      request: req,
      created_at: ts(1000),
      state: kukuri_flow.ConsentSatisfied(
        browser_cookie_hash: hash(2),
        consent_csrf_hash: hash(5),
        session_id: sid("sess-rt"),
        auth_context: kukuri_flow.ReusedActiveSession(
          subject: sub("user-rt"),
          authenticated_at: ts(1000),
          amr: [""],
          acr: None,
        ),
        expires_at: ts(1300),
      ),
    )
    == Error(
      kukuri_flow.InvalidLoginClaims(kukuri_grant_claims.InvalidUserClaimValue(
        key: "amr",
        expected: "non_empty_trimmed_strings",
      )),
    )
  assert kukuri_flow.from_stored(
      id: flow_id,
      request: req,
      created_at: ts(1000),
      state: kukuri_flow.ConsentSatisfied(
        browser_cookie_hash: hash(2),
        consent_csrf_hash: hash(5),
        session_id: sid("sess-rt"),
        auth_context: kukuri_flow.ReusedActiveSession(
          subject: sub("user-rt"),
          authenticated_at: ts(1000),
          amr: [" "],
          acr: None,
        ),
        expires_at: ts(1300),
      ),
    )
    == Error(
      kukuri_flow.InvalidLoginClaims(kukuri_grant_claims.InvalidUserClaimValue(
        key: "amr",
        expected: "non_empty_trimmed_strings",
      )),
    )
  assert kukuri_flow.from_stored(
      id: flow_id,
      request: req,
      created_at: ts(1000),
      state: kukuri_flow.ConsentSatisfied(
        browser_cookie_hash: hash(2),
        consent_csrf_hash: hash(5),
        session_id: sid("sess-rt"),
        auth_context: kukuri_flow.ReusedActiveSession(
          subject: sub("user-rt"),
          authenticated_at: ts(1000),
          amr: ["pwd"],
          acr: Some(""),
        ),
        expires_at: ts(1300),
      ),
    )
    == Error(
      kukuri_flow.InvalidLoginClaims(kukuri_grant_claims.InvalidUserClaimValue(
        key: "acr",
        expected: "non_empty_trimmed_string",
      )),
    )
  assert kukuri_flow.from_stored(
      id: flow_id,
      request: req,
      created_at: ts(1000),
      state: kukuri_flow.ConsentSatisfied(
        browser_cookie_hash: hash(2),
        consent_csrf_hash: hash(5),
        session_id: sid("sess-rt"),
        auth_context: kukuri_flow.ReusedActiveSession(
          subject: sub("user-rt"),
          authenticated_at: ts(1306),
          amr: ["pwd"],
          acr: None,
        ),
        expires_at: ts(1300),
      ),
    )
    == Error(kukuri_flow.FutureAuthenticationTime(
      authenticated_at: ts(1306),
      now: ts(1300),
    ))
}

pub fn start_authorization_with_session_sso_test() {
  let conf = conf_client()
  let pub_c = pub_client()
  let cb = cb_uri("https://app.example.com/cb")
  let pub_cb = cb_uri("https://spa.example.com/cb")
  let api = uri("https://api.example.com")
  let conf_req =
    make_request(cid("conf-1"), cb, [scope("openid"), scope("items:read")], [
      api,
    ])
  let pub_req = make_request(cid("pub-1"), pub_cb, [scope("openid")], [])
  let active_sess = make_session(sid("sess-sso"), sub("user-sso"), ts(1000))
  let terminated_sess =
    terminate_for_test(active_sess, ts(1010), kukuri_session.UserLogout)

  // PAR SSO with consent covered -> SkipConsentReadyToIssueCode and preserves session auth metadata
  let assert Ok(staged) =
    kukuri_flow.stage_par(
      id: fid("f-par-sso"),
      client: conf,
      request: conf_req,
      request_uri_hash: hash(11),
      now: ts(1020),
      ttl_seconds: 60,
    )
  let assert Ok(#(sso_flow, next_step)) =
    kukuri_flow.start_authorization_from_par_with_session(
      flow: staged,
      client: conf,
      presented_request_uri_hash: hash(11),
      browser_cookie_hash: hash(12),
      consent_csrf_hash: hash(15),
      session: active_sess,
      consent_already_covered: True,
      now: ts(1030),
      consent_ttl_seconds: 300,
      hash_equal: eq_hash,
    )
  assert next_step == kukuri_flow.SkipConsentReadyToIssueCode
  let assert kukuri_flow.ConsentSatisfied(
    session_id: got_sid,
    auth_context: got_ctx,
    ..,
  ) = kukuri_flow.flow_state(sso_flow)
  assert got_sid == sid("sess-sso")
  assert kukuri_flow.flow_auth_subject(got_ctx) == sub("user-sso")
  assert kukuri_flow.flow_auth_authenticated_at(got_ctx) == ts(1000)
  assert kukuri_flow.flow_auth_claim_material(got_ctx) == None

  // PAR SSO with terminated session -> SessionNotActiveForCodeExchange
  assert kukuri_flow.start_authorization_from_par_with_session(
      flow: staged,
      client: conf,
      presented_request_uri_hash: hash(11),
      browser_cookie_hash: hash(12),
      consent_csrf_hash: hash(15),
      session: terminated_sess,
      consent_already_covered: False,
      now: ts(1030),
      consent_ttl_seconds: 300,
      hash_equal: eq_hash,
    )
    == Error(kukuri_flow.SessionNotActiveForCodeExchange)

  // Hash check runs before client mismatch and expiry (anti-oracle).
  assert kukuri_flow.start_authorization_from_par_with_session(
      flow: staged,
      client: pub_c,
      presented_request_uri_hash: hash(99),
      browser_cookie_hash: hash(12),
      consent_csrf_hash: hash(15),
      session: terminated_sess,
      consent_already_covered: False,
      now: ts(1080),
      consent_ttl_seconds: 300,
      hash_equal: eq_hash,
    )
    == Error(kukuri_flow.InvalidRequestUri)
  // Expired ParStaged returns InvalidRequestUri per RFC 9126 §4.
  assert kukuri_flow.start_authorization_from_par_with_session(
      flow: staged,
      client: conf,
      presented_request_uri_hash: hash(11),
      browser_cookie_hash: hash(12),
      consent_csrf_hash: hash(15),
      session: active_sess,
      consent_already_covered: False,
      now: ts(1080),
      consent_ttl_seconds: 300,
      hash_equal: eq_hash,
    )
    == Error(kukuri_flow.InvalidRequestUri)

  // Public client SSO with consent not covered -> RequireConsent
  let assert Ok(#(pub_flow, pub_step)) =
    kukuri_flow.start_public_authorization_with_session(
      id: fid("f-pub-sso"),
      client: pub_c,
      request: pub_req,
      browser_cookie_hash: hash(13),
      consent_csrf_hash: hash(16),
      session: active_sess,
      consent_already_covered: False,
      now: ts(1030),
      consent_ttl_seconds: 300,
    )
  assert pub_step == kukuri_flow.RequireConsent
  let assert kukuri_flow.AwaitingExternalConsent(
    session_id: pub_sid,
    auth_context: pub_ctx,
    ..,
  ) = kukuri_flow.flow_state(pub_flow)
  assert pub_sid == sid("sess-sso")
  assert kukuri_flow.flow_auth_claim_material(pub_ctx) == None

  // R-03: Public client SSO with uncovered consent (AwaitingExternalConsent) cannot issue code directly.
  assert kukuri_flow.issue_authorization_code(
      pub_flow,
      hash(13),
      sid("sess-sso"),
      hash(14),
      ts(1031),
      60,
      eq_hash,
    )
    == Error(kukuri_flow.InvalidFlowState(
      expected: kukuri_flow.ConsentSatisfiedState,
      actual: kukuri_flow.AwaitingExternalConsentState,
    ))

  // Confidential client rejected on public SSO entry
  assert kukuri_flow.start_public_authorization_with_session(
      id: fid("f-conf-pub-sso"),
      client: conf,
      request: conf_req,
      browser_cookie_hash: hash(13),
      consent_csrf_hash: hash(16),
      session: active_sess,
      consent_already_covered: False,
      now: ts(1030),
      consent_ttl_seconds: 300,
    )
    == Error(kukuri_flow.ParRequiredForConfidentialClient(cid("conf-1")))
}

pub fn flow_backward_clock_skew_round_trips_from_stored_test() {
  let conf = conf_client()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let req =
    make_request(cid("conf-1"), cb, [scope("openid"), scope("items:read")], [
      api,
    ])
  let flow_id = fid("f-skew")
  let created = ts(1000)
  let skewed_now = ts(950)
  let assert Ok(staged) =
    kukuri_flow.stage_par(
      id: flow_id,
      client: conf,
      request: req,
      request_uri_hash: hash(21),
      now: created,
      ttl_seconds: 60,
    )
  let assert Ok(await_login) =
    kukuri_flow.start_authorization_from_par(
      flow: staged,
      client: conf,
      presented_request_uri_hash: hash(21),
      browser_cookie_hash: hash(22),
      now: skewed_now,
      ttl_seconds: 10,
      hash_equal: eq_hash,
    )
  let assert Ok(_) =
    kukuri_flow.from_stored(
      id: kukuri_flow.flow_id(await_login),
      request: kukuri_flow.flow_request(await_login),
      created_at: kukuri_flow.flow_created_at(await_login),
      state: kukuri_flow.flow_state(await_login),
    )
  let assert Ok(pending_ret) =
    kukuri_flow.complete_external_login(
      flow: await_login,
      login_result: make_login(flow_id, sub("user-skew"), ts(954)),
      verifier_hash: hash(23),
      now: skewed_now,
      verifier_ttl_seconds: 10,
    )
  let assert Ok(_) =
    kukuri_flow.from_stored(
      id: kukuri_flow.flow_id(pending_ret),
      request: kukuri_flow.flow_request(pending_ret),
      created_at: kukuri_flow.flow_created_at(pending_ret),
      state: kukuri_flow.flow_state(pending_ret),
    )
  let assert Ok(kukuri_flow.LoginReturnAccepted(decision)) =
    kukuri_flow.verify_login_return(
      flow: pending_ret,
      presented_cookie_hash: hash(22),
      presented_verifier_hash: hash(23),
      consent_csrf_hash: hash(25),
      subject_withdrawn_at: None,
      existing_session: None,
      new_session_id: sid("sess-skew"),
      consent_already_covered: False,
      now: skewed_now,
      consent_ttl_seconds: 10,
      hash_equal: eq_hash,
    )
  let assert Ok(_) =
    kukuri_flow.from_stored(
      id: kukuri_flow.flow_id(decision.flow),
      request: kukuri_flow.flow_request(decision.flow),
      created_at: kukuri_flow.flow_created_at(decision.flow),
      state: kukuri_flow.flow_state(decision.flow),
    )
  let assert Ok(consented) =
    kukuri_flow.record_consent_approval(
      flow: decision.flow,
      presented_cookie_hash: hash(22),
      presented_csrf_hash: hash(25),
      session_id: sid("sess-skew"),
      now: skewed_now,
      hash_equal: eq_hash,
    )
  let assert Ok(_) =
    kukuri_flow.from_stored(
      id: kukuri_flow.flow_id(consented),
      request: kukuri_flow.flow_request(consented),
      created_at: kukuri_flow.flow_created_at(consented),
      state: kukuri_flow.flow_state(consented),
    )
  let assert Ok(code_issued) =
    kukuri_flow.issue_authorization_code(
      flow: consented,
      presented_cookie_hash: hash(22),
      session_id: sid("sess-skew"),
      code_hash: hash(24),
      now: skewed_now,
      code_ttl_seconds: 10,
      hash_equal: eq_hash,
    )
  let assert Ok(_) =
    kukuri_flow.from_stored(
      id: kukuri_flow.flow_id(code_issued),
      request: kukuri_flow.flow_request(code_issued),
      created_at: kukuri_flow.flow_created_at(code_issued),
      state: kukuri_flow.flow_state(code_issued),
    )
}

pub fn consent_approval_and_csrf_guards_r03_r55_test() {
  let client = conf_client()
  let req =
    make_request(
      cid("conf-1"),
      cb_uri("https://app.example.com/cb"),
      [scope("openid")],
      [],
    )
  let flow_id = fid("flow-r03-r55")
  let assert Ok(flow) =
    kukuri_flow.stage_par(flow_id, client, req, hash(1), ts(1000), 60)
  let assert Ok(flow) =
    kukuri_flow.start_authorization_from_par(
      flow,
      client,
      hash(1),
      hash(2),
      ts(1010),
      300,
      eq_hash,
    )
  let assert Ok(flow) =
    kukuri_flow.complete_external_login(
      flow,
      make_login(flow_id, sub("user-1"), ts(1020)),
      hash(3),
      ts(1020),
      60,
    )
  let assert Ok(kukuri_flow.LoginReturnAccepted(decision)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(3),
      hash(5),
      None,
      None,
      sid("sess-1"),
      False,
      ts(1030),
      300,
      eq_hash,
    )

  // R-03: Cannot issue authorization code directly from AwaitingExternalConsent.
  assert kukuri_flow.issue_authorization_code(
      decision.flow,
      hash(2),
      sid("sess-1"),
      hash(4),
      ts(1031),
      60,
      eq_hash,
    )
    == Error(kukuri_flow.InvalidFlowState(
      expected: kukuri_flow.ConsentSatisfiedState,
      actual: kukuri_flow.AwaitingExternalConsentState,
    ))

  // R-55: record_consent_approval enforces cookie, CSRF token, session ID, and expiry.
  assert kukuri_flow.record_consent_approval(
      decision.flow,
      hash(99),
      hash(5),
      sid("sess-1"),
      ts(1031),
      eq_hash,
    )
    == Error(kukuri_flow.ConsentCookieMismatch)
  assert kukuri_flow.record_consent_approval(
      decision.flow,
      hash(2),
      hash(99),
      sid("sess-1"),
      ts(1031),
      eq_hash,
    )
    == Error(kukuri_flow.ConsentCsrfMismatch)
  assert kukuri_flow.record_consent_approval(
      decision.flow,
      hash(2),
      hash(5),
      sid("sess-other"),
      ts(1031),
      eq_hash,
    )
    == Error(kukuri_flow.SessionIdMismatch(
      expected: sid("sess-1"),
      actual: sid("sess-other"),
    ))
  assert kukuri_flow.record_consent_approval(
      decision.flow,
      hash(2),
      hash(5),
      sid("sess-1"),
      ts(1330),
      eq_hash,
    )
    == Error(kukuri_flow.FlowIsExpired)
  // Hash checks run before expiry (anti-oracle).
  assert kukuri_flow.record_consent_approval(
      decision.flow,
      hash(99),
      hash(5),
      sid("sess-other"),
      ts(1330),
      eq_hash,
    )
    == Error(kukuri_flow.ConsentCookieMismatch)
  assert kukuri_flow.record_consent_approval(
      decision.flow,
      hash(2),
      hash(99),
      sid("sess-other"),
      ts(1330),
      eq_hash,
    )
    == Error(kukuri_flow.ConsentCsrfMismatch)

  // Valid approval transitions to ConsentSatisfied and is idempotent on repeat.
  let assert Ok(consented) =
    kukuri_flow.record_consent_approval(
      decision.flow,
      hash(2),
      hash(5),
      sid("sess-1"),
      ts(1031),
      eq_hash,
    )
  assert kukuri_flow.flow_state_kind(kukuri_flow.flow_state(consented))
    == kukuri_flow.ConsentSatisfiedState
  let assert Ok(consented_again) =
    kukuri_flow.record_consent_approval(
      consented,
      hash(2),
      hash(5),
      sid("sess-1"),
      ts(1032),
      eq_hash,
    )
  assert consented_again == consented

  // R-55: Idempotent branch on ConsentSatisfied still enforces cookie, CSRF, session ID, and expiry.
  assert kukuri_flow.record_consent_approval(
      consented,
      hash(99),
      hash(5),
      sid("sess-1"),
      ts(1032),
      eq_hash,
    )
    == Error(kukuri_flow.ConsentCookieMismatch)
  assert kukuri_flow.record_consent_approval(
      consented,
      hash(2),
      hash(99),
      sid("sess-1"),
      ts(1032),
      eq_hash,
    )
    == Error(kukuri_flow.ConsentCsrfMismatch)
  assert kukuri_flow.record_consent_approval(
      consented,
      hash(2),
      hash(5),
      sid("sess-other"),
      ts(1032),
      eq_hash,
    )
    == Error(kukuri_flow.SessionIdMismatch(
      expected: sid("sess-1"),
      actual: sid("sess-other"),
    ))
  assert kukuri_flow.record_consent_approval(
      consented,
      hash(2),
      hash(5),
      sid("sess-1"),
      ts(1330),
      eq_hash,
    )
    == Error(kukuri_flow.FlowIsExpired)
  // Hash checks run before expiry (anti-oracle) on idempotent ConsentSatisfied path.
  assert kukuri_flow.record_consent_approval(
      consented,
      hash(99),
      hash(5),
      sid("sess-other"),
      ts(1330),
      eq_hash,
    )
    == Error(kukuri_flow.ConsentCookieMismatch)
  assert kukuri_flow.record_consent_approval(
      consented,
      hash(2),
      hash(99),
      sid("sess-other"),
      ts(1330),
      eq_hash,
    )
    == Error(kukuri_flow.ConsentCsrfMismatch)

  // R-55: issue_authorization_code checks browser cookie hash, session ID, and expiry on ConsentSatisfied.
  assert kukuri_flow.issue_authorization_code(
      consented,
      hash(99),
      sid("sess-1"),
      hash(4),
      ts(1032),
      60,
      eq_hash,
    )
    == Error(kukuri_flow.ConsentCookieMismatch)
  assert kukuri_flow.issue_authorization_code(
      consented,
      hash(2),
      sid("sess-other"),
      hash(4),
      ts(1032),
      60,
      eq_hash,
    )
    == Error(kukuri_flow.SessionIdMismatch(
      expected: sid("sess-1"),
      actual: sid("sess-other"),
    ))
  assert kukuri_flow.issue_authorization_code(
      consented,
      hash(2),
      sid("sess-1"),
      hash(4),
      ts(1330),
      60,
      eq_hash,
    )
    == Error(kukuri_flow.FlowIsExpired)
  // Hash check runs before session ID mismatch and expiry (anti-oracle).
  assert kukuri_flow.issue_authorization_code(
      consented,
      hash(99),
      sid("sess-other"),
      hash(4),
      ts(1330),
      60,
      eq_hash,
    )
    == Error(kukuri_flow.ConsentCookieMismatch)
  let assert Ok(issued) =
    kukuri_flow.issue_authorization_code(
      consented,
      hash(2),
      sid("sess-1"),
      hash(4),
      ts(1032),
      60,
      eq_hash,
    )
  assert kukuri_flow.flow_state_kind(kukuri_flow.flow_state(issued))
    == kukuri_flow.AuthorizationCodeIssuedState

  // record_consent_approval rejects non-consent states such as AuthorizationCodeIssued.
  assert kukuri_flow.record_consent_approval(
      issued,
      hash(2),
      hash(5),
      sid("sess-1"),
      ts(1033),
      eq_hash,
    )
    == Error(kukuri_flow.InvalidFlowState(
      expected: kukuri_flow.AwaitingExternalConsentState,
      actual: kukuri_flow.AuthorizationCodeIssuedState,
    ))
}

pub fn deny_consent_cancel_and_extend_deadline_r57_r58_test() {
  let client = conf_client()
  let req =
    make_request(
      cid("conf-1"),
      cb_uri("https://app.example.com/cb"),
      [scope("openid")],
      [],
    )
  let flow_id = fid("flow-ux")
  let assert Ok(staged) =
    kukuri_flow.stage_par(flow_id, client, req, hash(1), ts(1000), 60)
  let assert Ok(login_flow) =
    kukuri_flow.start_authorization_from_par(
      staged,
      client,
      hash(1),
      hash(2),
      ts(1010),
      300,
      eq_hash,
    )

  // extend_deadline on AwaitingExternalLogin: hash-first, caps at created_at + max_lifetime, never moves backwards.
  assert kukuri_flow.extend_deadline(
      login_flow,
      hash(99),
      None,
      ts(1500),
      300,
      600,
      eq_hash,
    )
    == Error(kukuri_flow.LoginCsrfMismatch)
  assert kukuri_flow.extend_deadline(
      login_flow,
      hash(2),
      None,
      ts(1310),
      300,
      600,
      eq_hash,
    )
    == Error(kukuri_flow.FlowIsExpired)
  let assert Ok(#(ext_login, ext_exp1)) =
    kukuri_flow.extend_deadline(
      login_flow,
      hash(2),
      None,
      ts(1200),
      300,
      600,
      eq_hash,
    )
  assert ext_exp1 == ts(1500)
  // Cannot move backwards even if extension would yield an earlier deadline.
  let assert Ok(#(ext_login2, ext_exp2)) =
    kukuri_flow.extend_deadline(
      ext_login,
      hash(2),
      None,
      ts(1100),
      100,
      600,
      eq_hash,
    )
  assert ext_exp2 == ts(1500)
  // Capped at flow.created_at (1000) + max_flow_lifetime_seconds (600) = 1600.
  let assert Ok(#(_ext_login3, ext_exp3)) =
    kukuri_flow.extend_deadline(
      ext_login2,
      hash(2),
      None,
      ts(1450),
      500,
      600,
      eq_hash,
    )
  assert ext_exp3 == ts(1600)

  // cancel_flow on AwaitingExternalLogin (hash-first).
  assert kukuri_flow.cancel_flow(login_flow, hash(99), None, ts(1500), eq_hash)
    == Error(kukuri_flow.LoginCsrfMismatch)
  let assert Ok(cancelled_login) =
    kukuri_flow.cancel_flow(login_flow, hash(2), None, ts(1100), eq_hash)
  assert kukuri_flow.flow_state(cancelled_login)
    == kukuri_flow.FlowTerminated(ts(1100), kukuri_flow.Cancelled)

  // Advance to AwaitingExternalConsent.
  let assert Ok(pending) =
    kukuri_flow.complete_external_login(
      login_flow,
      make_login(flow_id, sub("u-ux"), ts(1020)),
      hash(3),
      ts(1020),
      60,
    )
  let assert Ok(kukuri_flow.LoginReturnAccepted(decision)) =
    kukuri_flow.verify_login_return(
      pending,
      hash(2),
      hash(3),
      hash(5),
      None,
      None,
      sid("sess-ux"),
      False,
      ts(1030),
      300,
      eq_hash,
    )
  let consent_flow = decision.flow

  // extend_deadline on AwaitingExternalConsent.
  assert kukuri_flow.extend_deadline(
      consent_flow,
      hash(99),
      Some(sid("sess-other")),
      ts(1500),
      300,
      600,
      eq_hash,
    )
    == Error(kukuri_flow.ConsentCookieMismatch)
  assert kukuri_flow.extend_deadline(
      consent_flow,
      hash(2),
      None,
      ts(1100),
      300,
      600,
      eq_hash,
    )
    == Error(kukuri_flow.SessionNotActiveForCodeExchange)
  let assert Ok(#(_ext_consent, ext_consent_exp)) =
    kukuri_flow.extend_deadline(
      consent_flow,
      hash(2),
      Some(sid("sess-ux")),
      ts(1250),
      300,
      600,
      eq_hash,
    )
  assert ext_consent_exp == ts(1550)

  // deny_consent: hash-first before CSRF, session, and expiry.
  assert kukuri_flow.deny_consent(
      consent_flow,
      hash(99),
      hash(5),
      sid("sess-other"),
      ts(1500),
      eq_hash,
    )
    == Error(kukuri_flow.ConsentCookieMismatch)
  assert kukuri_flow.deny_consent(
      consent_flow,
      hash(2),
      hash(99),
      sid("sess-other"),
      ts(1500),
      eq_hash,
    )
    == Error(kukuri_flow.ConsentCsrfMismatch)
  assert kukuri_flow.deny_consent(
      consent_flow,
      hash(2),
      hash(5),
      sid("sess-other"),
      ts(1500),
      eq_hash,
    )
    == Error(kukuri_flow.SessionIdMismatch(
      expected: sid("sess-ux"),
      actual: sid("sess-other"),
    ))
  assert kukuri_flow.deny_consent(
      consent_flow,
      hash(2),
      hash(5),
      sid("sess-ux"),
      ts(1330),
      eq_hash,
    )
    == Error(kukuri_flow.FlowIsExpired)
  let assert Ok(denied) =
    kukuri_flow.deny_consent(
      consent_flow,
      hash(2),
      hash(5),
      sid("sess-ux"),
      ts(1040),
      eq_hash,
    )
  assert kukuri_flow.flow_state(denied)
    == kukuri_flow.FlowTerminated(ts(1040), kukuri_flow.UserDeniedConsent)
  assert kukuri_flow.deny_consent(
      denied,
      hash(2),
      hash(5),
      sid("sess-ux"),
      ts(1041),
      eq_hash,
    )
    == Error(kukuri_flow.InvalidFlowState(
      expected: kukuri_flow.AwaitingExternalConsentState,
      actual: kukuri_flow.FlowTerminatedState,
    ))

  // cancel_flow on AwaitingExternalConsent.
  let assert Ok(cancelled_consent) =
    kukuri_flow.cancel_flow(
      consent_flow,
      hash(2),
      Some(sid("sess-ux")),
      ts(1040),
      eq_hash,
    )
  assert kukuri_flow.flow_state(cancelled_consent)
    == kukuri_flow.FlowTerminated(ts(1040), kukuri_flow.Cancelled)

  // extend_deadline rejects non-positive extension_seconds.
  assert kukuri_flow.extend_deadline(
      consent_flow,
      hash(2),
      Some(sid("sess-ux")),
      ts(1040),
      0,
      600,
      eq_hash,
    )
    == Error(kukuri_flow.InvalidTtlSeconds(0))

  // ConsentSatisfied: extend_deadline and cancel_flow succeed; deny_consent rejects with InvalidFlowState.
  let assert Ok(satisfied_flow) =
    kukuri_flow.record_consent_approval(
      consent_flow,
      hash(2),
      hash(5),
      sid("sess-ux"),
      ts(1045),
      eq_hash,
    )
  let assert Ok(#(_ext_sat, ext_sat_exp)) =
    kukuri_flow.extend_deadline(
      satisfied_flow,
      hash(2),
      Some(sid("sess-ux")),
      ts(1250),
      300,
      600,
      eq_hash,
    )
  assert ext_sat_exp == ts(1550)
  let assert Ok(cancelled_sat) =
    kukuri_flow.cancel_flow(
      satisfied_flow,
      hash(2),
      Some(sid("sess-ux")),
      ts(1046),
      eq_hash,
    )
  assert kukuri_flow.flow_state(cancelled_sat)
    == kukuri_flow.FlowTerminated(ts(1046), kukuri_flow.Cancelled)
  assert kukuri_flow.deny_consent(
      satisfied_flow,
      hash(2),
      hash(5),
      sid("sess-ux"),
      ts(1046),
      eq_hash,
    )
    == Error(kukuri_flow.InvalidFlowState(
      expected: kukuri_flow.AwaitingExternalConsentState,
      actual: kukuri_flow.ConsentSatisfiedState,
    ))

  // Invalid states: ParStaged, AuthorizationCodeIssued, and FlowTerminated.
  let assert Ok(code_issued) =
    kukuri_flow.issue_authorization_code(
      satisfied_flow,
      hash(2),
      sid("sess-ux"),
      hash(4),
      ts(1050),
      60,
      eq_hash,
    )
  assert kukuri_flow.extend_deadline(
      staged,
      hash(2),
      None,
      ts(1010),
      300,
      600,
      eq_hash,
    )
    == Error(kukuri_flow.InvalidFlowState(
      expected: kukuri_flow.AwaitingExternalConsentState,
      actual: kukuri_flow.ParStagedState,
    ))
  assert kukuri_flow.extend_deadline(
      code_issued,
      hash(2),
      Some(sid("sess-ux")),
      ts(1055),
      300,
      600,
      eq_hash,
    )
    == Error(kukuri_flow.InvalidFlowState(
      expected: kukuri_flow.AwaitingExternalConsentState,
      actual: kukuri_flow.AuthorizationCodeIssuedState,
    ))
  assert kukuri_flow.extend_deadline(
      denied,
      hash(2),
      Some(sid("sess-ux")),
      ts(1041),
      300,
      600,
      eq_hash,
    )
    == Error(kukuri_flow.InvalidFlowState(
      expected: kukuri_flow.AwaitingExternalConsentState,
      actual: kukuri_flow.FlowTerminatedState,
    ))
  assert kukuri_flow.cancel_flow(staged, hash(2), None, ts(1010), eq_hash)
    == Error(kukuri_flow.InvalidFlowState(
      expected: kukuri_flow.AwaitingExternalConsentState,
      actual: kukuri_flow.ParStagedState,
    ))
  assert kukuri_flow.cancel_flow(
      code_issued,
      hash(2),
      Some(sid("sess-ux")),
      ts(1055),
      eq_hash,
    )
    == Error(kukuri_flow.InvalidFlowState(
      expected: kukuri_flow.AwaitingExternalConsentState,
      actual: kukuri_flow.AuthorizationCodeIssuedState,
    ))
  assert kukuri_flow.cancel_flow(
      denied,
      hash(2),
      Some(sid("sess-ux")),
      ts(1041),
      eq_hash,
    )
    == Error(kukuri_flow.InvalidFlowState(
      expected: kukuri_flow.AwaitingExternalConsentState,
      actual: kukuri_flow.FlowTerminatedState,
    ))
}

pub fn pkce_challenge_and_verifier_boundaries_test() {
  // Challenge validation: empty/blank -> EmptyPkceChallenge; malformed/non-canonical -> InvalidPkceChallenge.
  assert kukuri_flow.new_pkce_s256_challenge("")
    == Error(kukuri_flow.EmptyPkceChallenge)
  assert kukuri_flow.new_pkce_s256_challenge("   ")
    == Error(kukuri_flow.EmptyPkceChallenge)
  assert kukuri_flow.new_pkce_s256_challenge("x")
    == Error(kukuri_flow.InvalidPkceChallenge)
  // 42 chars
  assert kukuri_flow.new_pkce_s256_challenge(
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c",
    )
    == Error(kukuri_flow.InvalidPkceChallenge)
  // 44 chars
  assert kukuri_flow.new_pkce_s256_challenge(
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cMA",
    )
    == Error(kukuri_flow.InvalidPkceChallenge)
  // Padding '='
  assert kukuri_flow.new_pkce_s256_challenge(
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c=",
    )
    == Error(kukuri_flow.InvalidPkceChallenge)
  // Non-base64url chars '+' and '/'
  assert kukuri_flow.new_pkce_s256_challenge(
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM",
    )
    == Error(kukuri_flow.InvalidPkceChallenge)
  assert kukuri_flow.new_pkce_s256_challenge(
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw/cM",
    )
    == Error(kukuri_flow.InvalidPkceChallenge)
  // Non-canonical trailing bits (43 chars decoding to 32 bytes but re-encoding differs)
  assert kukuri_flow.new_pkce_s256_challenge(
      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
    )
    == Error(kukuri_flow.InvalidPkceChallenge)
  // RFC 7636 Appendix B canonical challenge passes.
  let assert Ok(rfc_challenge) =
    kukuri_flow.new_pkce_s256_challenge(
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    )
  assert kukuri_flow.pkce_challenge_to_string(rfc_challenge)
    == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

  // Verifier validation (RFC 7636 §4.1): 43..128 bytes of [A-Za-z0-9._~-].
  let v42 = "abcdefghijklmnopqrstuvwxyz0123456789._~-AB"
  let v43 = "abcdefghijklmnopqrstuvwxyz0123456789._~-ABC"
  let v128 =
    "abcdefghijklmnopqrstuvwxyz0123456789._~-ABCDEFGHIJKLMNOPQRSTUVWX"
    <> "abcdefghijklmnopqrstuvwxyz0123456789._~-ABCDEFGHIJKLMNOPQRSTUVWX"
  let v129 = v128 <> "Z"
  assert !kukuri_flow.is_valid_pkce_verifier(v42)
  assert kukuri_flow.is_valid_pkce_verifier(v43)
  assert kukuri_flow.is_valid_pkce_verifier(v128)
  assert !kukuri_flow.is_valid_pkce_verifier(v129)
  assert !kukuri_flow.is_valid_pkce_verifier(
    "abcdefghijklmnopqrstuvwxyz0123456789._~+ABC",
  )
  assert !kukuri_flow.is_valid_pkce_verifier(
    "abcdefghijklmnopqrstuvwxyz0123456789._~ ABC",
  )

  // consume_authorization_code enforces verifier format even if pkce_verify callback returns True.
  let client = conf_client()
  let cb = cb_uri("https://app.example.com/cb")
  let flow_id = fid("f-pkce-fmt")
  let req = make_request(cid("conf-1"), cb, [scope("openid")], [])
  let assert Ok(flow) =
    kukuri_flow.stage_par(flow_id, client, req, hash(1), ts(1000), 60)
  let assert Ok(flow) =
    kukuri_flow.start_authorization_from_par(
      flow,
      client,
      hash(1),
      hash(2),
      ts(1001),
      300,
      eq_hash,
    )
  let assert Ok(flow) =
    kukuri_flow.complete_external_login(
      flow,
      make_login(flow_id, sub("user-1"), ts(1002)),
      hash(3),
      ts(1002),
      60,
    )
  let assert Ok(kukuri_flow.LoginReturnAccepted(decision)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(3),
      hash(5),
      None,
      None,
      sid("sess-pkce"),
      False,
      ts(1003),
      300,
      eq_hash,
    )
  let assert Ok(consented) =
    kukuri_flow.record_consent_approval(
      flow: decision.flow,
      presented_cookie_hash: hash(2),
      presented_csrf_hash: hash(5),
      session_id: sid("sess-pkce"),
      now: ts(1003),
      hash_equal: eq_hash,
    )
  let assert Ok(issued) =
    kukuri_flow.issue_authorization_code(
      consented,
      hash(2),
      sid("sess-pkce"),
      hash(4),
      ts(1004),
      60,
      eq_hash,
    )
  let session = make_session(sid("sess-pkce"), sub("user-1"), ts(1002))
  let always_true_pkce = fn(_v, _c) { True }
  assert kukuri_flow.consume_authorization_code(
      issued,
      hash(4),
      v42,
      Some(session),
      cid("conf-1"),
      cb,
      gid("g-pkce"),
      ts(1005),
      eq_hash,
      always_true_pkce,
    )
    == Error(kukuri_flow.InvalidPkceVerifier)
  assert kukuri_flow.consume_authorization_code(
      issued,
      hash(4),
      v129,
      Some(session),
      cid("conf-1"),
      cb,
      gid("g-pkce"),
      ts(1005),
      eq_hash,
      always_true_pkce,
    )
    == Error(kukuri_flow.InvalidPkceVerifier)
  let assert Ok(kukuri_flow.CodeConsumedAccepted(_)) =
    kukuri_flow.consume_authorization_code(
      issued,
      hash(4),
      v43,
      Some(session),
      cid("conf-1"),
      cb,
      gid("g-pkce"),
      ts(1005),
      eq_hash,
      always_true_pkce,
    )
  let assert Ok(kukuri_flow.CodeConsumedAccepted(_)) =
    kukuri_flow.consume_authorization_code(
      issued,
      hash(4),
      v128,
      Some(session),
      cid("conf-1"),
      cb,
      gid("g-pkce"),
      ts(1005),
      eq_hash,
      always_true_pkce,
    )
}

pub fn verify_login_return_clamps_future_auth_time_test() {
  let client = conf_client()
  let cb = cb_uri("https://app.example.com/cb")
  let flow_id = fid("f-clamp-auth")
  let req = make_request(cid("conf-1"), cb, [scope("openid")], [])
  let assert Ok(flow) =
    kukuri_flow.stage_par(flow_id, client, req, hash(1), ts(1000), 60)
  let assert Ok(flow) =
    kukuri_flow.start_authorization_from_par(
      flow,
      client,
      hash(1),
      hash(2),
      ts(1001),
      300,
      eq_hash,
    )
  // +4s future skew accepted at complete_external_login (now=1002).
  let assert Ok(flow) =
    kukuri_flow.complete_external_login(
      flow,
      make_login(flow_id, sub("user-1"), ts(1006)),
      hash(3),
      ts(1002),
      60,
    )
  // verify_login_return at now=1003 clamps FreshExternalLogin.authenticated_at to 1003.
  let assert Ok(kukuri_flow.LoginReturnAccepted(decision)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(3),
      hash(5),
      None,
      None,
      sid("sess-clamp"),
      False,
      ts(1003),
      300,
      eq_hash,
    )
  let assert kukuri_flow.AwaitingExternalConsent(
    auth_context: kukuri_flow.FreshExternalLogin(clamped_login),
    ..,
  ) = kukuri_flow.flow_state(decision.flow)
  assert mikoshi_contracts.external_login_authenticated_at(clamped_login)
    == ts(1003)

  // With ReuseExistingSession under backward clock skew (now=1001 < last_seen_at=1005), clamps to 1005.
  let existing = make_session(sid("sess-clamp-2"), sub("user-1"), ts(1000))
  let assert Ok(existing) = kukuri_session.touch(existing, ts(1005))
  let assert Ok(decision_reuse) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(3),
      hash(5),
      None,
      Some(existing),
      sid("sess-clamp-new"),
      False,
      ts(1001),
      300,
      eq_hash,
    )
  let assert kukuri_flow.LoginReturnAccepted(decision_reuse_inner) =
    decision_reuse
  let assert kukuri_flow.AwaitingExternalConsent(
    auth_context: kukuri_flow.FreshExternalLogin(clamped_reuse_login),
    ..,
  ) = kukuri_flow.flow_state(decision_reuse_inner.flow)
  assert mikoshi_contracts.external_login_authenticated_at(clamped_reuse_login)
    == ts(1005)
}

pub fn fulfill_flow_termination_propagates_persist_error_and_exposes_id_test() {
  let client = conf_client()
  let cb = cb_uri("https://app.example.com/cb")
  let req = make_request(cid("conf-1"), cb, [scope("openid")], [])
  let flow_id = fid("flow-term-err")
  let assert Ok(flow) =
    kukuri_flow.stage_par(flow_id, client, req, hash(1), ts(1000), 60)
  let assert Ok(flow) =
    kukuri_flow.start_authorization_from_par(
      flow,
      client,
      hash(1),
      hash(2),
      ts(1010),
      300,
      eq_hash,
    )
  let assert Ok(flow) =
    kukuri_flow.complete_external_login(
      flow,
      make_login(flow_id, sub("user-1"), ts(1020)),
      hash(3),
      ts(1020),
      60,
    )
  let assert Ok(kukuri_flow.LoginReturnRejectedAndTerminated(pending)) =
    kukuri_flow.verify_login_return(
      flow,
      hash(2),
      hash(9),
      hash(5),
      None,
      None,
      sid("sess-new"),
      False,
      ts(1030),
      300,
      eq_hash,
    )
  assert kukuri_flow.pending_flow_termination_id(pending) == flow_id
  assert kukuri_flow.fulfill_flow_termination(pending, persist_flow: fn(_) {
      Error("persist_flow_failed")
    })
    == Error("persist_flow_failed")
}

pub fn external_login_extend_and_cancel_test() {
  let client = conf_client()
  let cb = cb_uri("https://app.example.com/cb")
  let flow_id = fid("flow-ext-s2s")
  let req = make_request(cid("conf-1"), cb, [scope("openid")], [])
  let assert Ok(staged) =
    kukuri_flow.stage_par(flow_id, client, req, hash(1), ts(1000), 60)
  let assert Ok(awaiting) =
    kukuri_flow.start_authorization_from_par(
      staged,
      client,
      hash(1),
      hash(2),
      ts(1010),
      300,
      eq_hash,
    )

  // extend_external_login_deadline rejects non-positive extension_seconds and max_flow_lifetime_seconds.
  assert kukuri_flow.extend_external_login_deadline(awaiting, ts(1020), 0, 600)
    == Error(kukuri_flow.InvalidTtlSeconds(0))
  assert kukuri_flow.extend_external_login_deadline(
      awaiting,
      ts(1020),
      -10,
      600,
    )
    == Error(kukuri_flow.InvalidTtlSeconds(-10))
  assert kukuri_flow.extend_external_login_deadline(awaiting, ts(1020), 300, 0)
    == Error(kukuri_flow.InvalidTtlSeconds(0))

  // Non-backward monotonicity when now + extension_seconds < current expires_at (1310).
  let assert Ok(#(mono, mono_exp)) =
    kukuri_flow.extend_external_login_deadline(awaiting, ts(1000), 100, 600)
  assert mono_exp == ts(1310)

  // Extends deadline in AwaitingExternalLogin and caps at created_at + max_flow_lifetime_seconds.
  let assert Ok(#(ext1, exp1)) =
    kukuri_flow.extend_external_login_deadline(mono, ts(1200), 300, 600)
  assert exp1 == ts(1500)
  let assert Ok(#(ext2, exp2)) =
    kukuri_flow.extend_external_login_deadline(ext1, ts(1400), 300, 600)
  assert exp2 == ts(1600)

  // Rejects expired flow and non-positive verifier TTL.
  assert kukuri_flow.extend_external_login_deadline(ext2, ts(1600), 300, 900)
    == Error(kukuri_flow.FlowIsExpired)
  assert kukuri_flow.cancel_external_login(ext2, hash(7), ts(1600), 60)
    == Error(kukuri_flow.FlowIsExpired)
  assert kukuri_flow.cancel_external_login(awaiting, hash(7), ts(1050), 0)
    == Error(kukuri_flow.InvalidTtlSeconds(0))

  // cancel_external_login transitions AwaitingExternalLogin -> LoginCancelledPendingReturn.
  let assert Ok(cancel_pending) =
    kukuri_flow.cancel_external_login(awaiting, hash(7), ts(1050), 60)
  assert kukuri_flow.flow_state_kind(kukuri_flow.flow_state(cancel_pending))
    == kukuri_flow.LoginCancelledPendingReturnState

  // verify_login_cancel_return: cookie mismatch -> LoginCsrfMismatch (no termination).
  assert kukuri_flow.verify_login_cancel_return(
      cancel_pending,
      hash(99),
      hash(7),
      ts(1060),
      eq_hash,
    )
    == Error(kukuri_flow.LoginCsrfMismatch)

  // Wrong verifier -> RejectedAndTerminated(InvalidVerifier).
  let assert Ok(kukuri_flow.LoginCancelReturnRejectedAndTerminated(p_bad)) =
    kukuri_flow.verify_login_cancel_return(
      cancel_pending,
      hash(2),
      hash(88),
      ts(1060),
      eq_hash,
    )
  let #(term_bad, err_bad) = unseal_flow_termination(p_bad)
  assert err_bad == kukuri_flow.InvalidVerifier
  assert kukuri_flow.flow_state(term_bad)
    == kukuri_flow.FlowTerminated(ts(1060), kukuri_flow.InvalidVerifierReason)

  // Expired verifier -> RejectedAndTerminated(VerifierExpired).
  let assert Ok(kukuri_flow.LoginCancelReturnRejectedAndTerminated(p_exp)) =
    kukuri_flow.verify_login_cancel_return(
      cancel_pending,
      hash(2),
      hash(7),
      ts(1110),
      eq_hash,
    )
  let #(term_exp, err_exp) = unseal_flow_termination(p_exp)
  assert err_exp == kukuri_flow.VerifierExpired
  assert kukuri_flow.flow_state(term_exp)
    == kukuri_flow.FlowTerminated(ts(1110), kukuri_flow.VerifierExpiredReason)

  // Valid & fresh -> LoginCancelReturnAccepted(FlowTerminated(_, Cancelled)).
  let assert Ok(kukuri_flow.LoginCancelReturnAccepted(cancelled)) =
    kukuri_flow.verify_login_cancel_return(
      cancel_pending,
      hash(2),
      hash(7),
      ts(1060),
      eq_hash,
    )
  assert kukuri_flow.flow_state(cancelled)
    == kukuri_flow.FlowTerminated(ts(1060), kukuri_flow.Cancelled)

  // Rejects non-AwaitingExternalLogin states (including LoginCancelledPendingReturn).
  let assert Ok(completed) =
    kukuri_flow.complete_external_login(
      awaiting,
      make_login(flow_id, sub("user-s2s"), ts(1020)),
      hash(3),
      ts(1020),
      60,
    )
  let assert Ok(kukuri_flow.LoginReturnAccepted(decision)) =
    kukuri_flow.verify_login_return(
      completed,
      hash(2),
      hash(3),
      hash(5),
      None,
      None,
      sid("sess-s2s"),
      False,
      ts(1030),
      300,
      eq_hash,
    )
  let consenting = decision.flow

  // verify_login_cancel_return rejects non-LoginCancelledPendingReturn states.
  list.each([awaiting, completed, cancelled], fn(non_cancel_flow) {
    let expected_actual =
      kukuri_flow.flow_state_kind(kukuri_flow.flow_state(non_cancel_flow))
    assert kukuri_flow.verify_login_cancel_return(
        non_cancel_flow,
        hash(2),
        hash(7),
        ts(1060),
        eq_hash,
      )
      == Error(kukuri_flow.InvalidFlowState(
        expected: kukuri_flow.LoginCancelledPendingReturnState,
        actual: expected_actual,
      ))
  })

  list.each(
    [staged, completed, cancel_pending, consenting, cancelled],
    fn(non_login_flow) {
      let expected_actual =
        kukuri_flow.flow_state_kind(kukuri_flow.flow_state(non_login_flow))
      assert kukuri_flow.extend_external_login_deadline(
          non_login_flow,
          ts(1035),
          300,
          600,
        )
        == Error(kukuri_flow.InvalidFlowState(
          expected: kukuri_flow.AwaitingExternalLoginState,
          actual: expected_actual,
        ))
      assert kukuri_flow.cancel_external_login(
          non_login_flow,
          hash(7),
          ts(1035),
          60,
        )
        == Error(kukuri_flow.InvalidFlowState(
          expected: kukuri_flow.AwaitingExternalLoginState,
          actual: expected_actual,
        ))
    },
  )
}
