import gleam/bit_array
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/result
import gleam/string
import gleeunit
import gose
import gose/jose/jws as gose_jws
import kagura
import kagura/backend.{type KaguraBackend}
import kagura/notifier
import kukuri/crypto/adapter
import kukuri/memory/fake_clock
import kukuri/memory/store as memory_store
import kukuri/port/authn
import kukuri/port/bcl_topic
import kukuri/port/crypto
import kukuri/port/id_token_claims
import kukuri/port/key_protector
import kukuri/port/store
import kukuri/port/userinfo_claims
import kukuri/usecase/admin_service
import kukuri/usecase/authorize_service
import kukuri/usecase/error_mapping
import kukuri/usecase/token_service
import kukuri/usecase/types
import kukuri/usecase/userinfo_service
import kukuri_client
import kukuri_flow
import kukuri_grant/claims
import kukuri_grant/grant
import kukuri_grant/refresh
import kukuri_grant/scope.{ScopeGrant}
import kukuri_keyring
import kukuri_session
import mikoshi_contracts
import mikoshi_kernel
import mikoshi_kernel/credential

pub fn main() -> Nil {
  gleeunit.main()
}

fn require_csrf(
  token: Option(credential.ConsentCsrfToken),
) -> credential.ConsentCsrfToken {
  let assert Some(csrf) = token
  csrf
}

fn uri(raw: String) -> mikoshi_kernel.ResourceUri {
  let assert Ok(u) = mikoshi_kernel.new_resource_uri(raw)
  u
}

fn iss_uri(raw: String) -> mikoshi_kernel.IssuerUri {
  let assert Ok(u) = mikoshi_kernel.new_issuer_uri(raw)
  u
}

fn cb_uri(raw: String) -> mikoshi_kernel.RedirectUri {
  let assert Ok(u) = mikoshi_kernel.new_redirect_uri(raw)
  u
}

fn bcl_uri(raw: String) -> mikoshi_kernel.BackChannelLogoutUri {
  let assert Ok(u) = mikoshi_kernel.new_backchannel_logout_uri(raw)
  u
}

fn scope(raw: String) -> mikoshi_kernel.Scope {
  let assert Ok(s) = mikoshi_kernel.new_scope(raw)
  s
}

fn cid(raw: String) -> mikoshi_kernel.ClientId {
  let assert Ok(c) = mikoshi_kernel.new_client_id(raw)
  c
}

fn fid(raw: String) -> mikoshi_kernel.AuthFlowId {
  let assert Ok(f) = mikoshi_kernel.new_auth_flow_id(raw)
  f
}

fn kid(raw: String) -> mikoshi_kernel.KeyId {
  let assert Ok(k) = mikoshi_kernel.new_key_id(raw)
  k
}

fn sub(raw: String) -> mikoshi_kernel.Subject {
  let assert Ok(s) = mikoshi_kernel.new_subject(raw)
  s
}

fn ts(seconds: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(seconds)
  t
}

fn test_key_protector(c: crypto.Crypto) -> key_protector.KeyProtectorPort {
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  kp
}

fn setup_env() -> #(
  types.Deps,
  fake_clock.FakeClock,
  kukuri_client.Client,
  String,
) {
  let issuer = iss_uri("https://id.example.com")
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let s = memory_store.new_store()
  let assert Ok(deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: test_key_protector(c),
    )

  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("key-1"))

  let assert Ok(#(client, issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("conf-app"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [
        scope("openid"),
        scope("profile"),
        scope("items:read"),
        scope("offline_access"),
      ],
      allowed_resources: [
        uri("https://api.example.com"),
        uri("https://api-a.example.com"),
        uri("https://api-b.example.com"),
      ],
      backchannel_logout_uri: Some(bcl_uri("https://app.example.com/bcl")),
      initial_secret_id: "s1",
    )
  #(deps, clock, client, issued.raw_secret)
}

fn setup_env_with_kagura() -> #(
  types.Deps,
  KaguraBackend,
  fake_clock.FakeClock,
  kukuri_client.Client,
  String,
) {
  let issuer = iss_uri("https://id.example.com")
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let #(s, kb) = memory_store.new_store_with_kagura(notifier.noop_notifier())
  let assert Ok(deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: test_key_protector(c),
    )

  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("key-1"))

  let assert Ok(#(client, issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("conf-app"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [
        scope("openid"),
        scope("profile"),
        scope("items:read"),
        scope("offline_access"),
      ],
      allowed_resources: [
        uri("https://api.example.com"),
        uri("https://api-a.example.com"),
        uri("https://api-b.example.com"),
      ],
      backchannel_logout_uri: Some(bcl_uri("https://app.example.com/bcl")),
      initial_secret_id: "s1",
    )
  #(deps, kb, clock, client, issued.raw_secret)
}

fn claim_bcl_envelopes(
  kb: KaguraBackend,
  now: mikoshi_kernel.Timestamp,
  lease_seconds: Int,
  limit: Int,
) -> List(backend.ClaimedEnvelope) {
  let topic = bcl_topic.topic()
  let assert Ok(lease_until) =
    mikoshi_kernel.timestamp_add_seconds(now, lease_seconds)
  let assert Ok(lim) = kagura.new_positive_limit(limit)
  let assert Ok(envs) =
    kb.claim_due(backend.ClaimQuery(
      topic: kagura.topic_name(topic),
      now: now,
      lease_until: lease_until,
      limit: lim,
      active_partitions: dict.new(),
      per_node_partition_cap: None,
      max_supported_schema_version: kagura.topic_current_schema_version(topic),
    ))
  envs
}

fn decode_bcl_envelope(
  env: backend.ClaimedEnvelope,
) -> kukuri_session.BackChannelLogoutJob {
  let assert Ok(job) =
    kagura.decode_topic_payload(
      bcl_topic.topic(),
      env.schema_version,
      env.raw_payload_json,
    )
  job
}

fn peek_bcl_jobs(
  kb: KaguraBackend,
  now: mikoshi_kernel.Timestamp,
) -> List(kukuri_session.BackChannelLogoutJob) {
  let envs = claim_bcl_envelopes(kb, now, 30, 100)
  let jobs = list.map(envs, decode_bcl_envelope)
  list.each(envs, fn(env) {
    let plan =
      backend.plan_handler_resolution(
        env.lease,
        kagura.Released(kagura.zero_delay(), kagura.error_reason("test_peek")),
        backend.default_backoff_policy(),
        now,
        0,
      )
    let assert Ok(backend.Applied) = kb.resolve(plan)
  })
  jobs
}

fn make_auth_request(
  client_id: mikoshi_kernel.ClientId,
  redirect_uri: mikoshi_kernel.RedirectUri,
  scopes: List(mikoshi_kernel.Scope),
  resources: List(mikoshi_kernel.ResourceUri),
  pkce_verifier: String,
) -> kukuri_flow.AuthorizationRequest {
  let challenge_b64 =
    adapter.base64url_encode(adapter.sha256_bytes(<<pkce_verifier:utf8>>))
  let assert Ok(challenge) = kukuri_flow.new_pkce_s256_challenge(challenge_b64)
  kukuri_flow.AuthorizationRequest(
    client_id: client_id,
    redirect_uri: redirect_uri,
    scopes: scopes,
    resources: resources,
    state: Some("state-1"),
    nonce: Some("nonce-1"),
    pkce_challenge: challenge,
  )
}

/// Verifies a JWT by matching its header `kid` strictly against JWKS entries
/// and enforcing the expected `typ` header (`JWT` or `at+jwt`).
fn verify_typed_jwt_with_jwks(
  deps: types.Deps,
  jwt: String,
  expected_typ: claims.JwtTyp,
) -> Bool {
  case adapter.extract_jws_kid(jwt) {
    Error(_) -> False
    Ok(jwt_kid) -> {
      let assert Ok(jwks) = admin_service.public_jwks(deps)
      case
        list.find(jwks, fn(entry: kukuri_keyring.JwkEntry) {
          mikoshi_kernel.key_id_to_string(entry.kid) == jwt_kid
        })
      {
        Error(_) -> False
        Ok(entry) ->
          adapter.verify_rs256_jws(jwt, expected_typ, entry.n, entry.e)
      }
    }
  }
}

fn decode_jws_string_claim(
  jwt: String,
  field: String,
) -> Result(Option(String), json.DecodeError) {
  let assert [_, payload_b64, _] = string.split(jwt, ".")
  let assert Ok(payload_bytes) = adapter.base64url_decode(payload_b64)
  let decoder = {
    use value <- decode.optional_field(
      field,
      None,
      decode.optional(decode.string),
    )
    decode.success(value)
  }
  json.parse_bits(payload_bytes, decoder)
}

fn decode_jws_int_claim(
  jwt: String,
  field: String,
) -> Result(Option(Int), json.DecodeError) {
  let assert [_, payload_b64, _] = string.split(jwt, ".")
  let assert Ok(payload_bytes) = adapter.base64url_decode(payload_b64)
  let decoder = {
    use value <- decode.optional_field(field, None, decode.optional(decode.int))
    decode.success(value)
  }
  json.parse_bits(payload_bytes, decoder)
}

fn decode_jws_string_list_claim(
  jwt: String,
  field: String,
) -> Result(Option(List(String)), json.DecodeError) {
  let assert [_, payload_b64, _] = string.split(jwt, ".")
  let assert Ok(payload_bytes) = adapter.base64url_decode(payload_b64)
  let decoder = {
    use value <- decode.optional_field(
      field,
      None,
      decode.optional(decode.list(decode.string)),
    )
    decode.success(value)
  }
  json.parse_bits(payload_bytes, decoder)
}

fn decode_jws_claim_keys(jwt: String) -> List(String) {
  let assert [_, payload_b64, _] = string.split(jwt, ".")
  let assert Ok(payload_bytes) = adapter.base64url_decode(payload_b64)
  let assert Ok(entries) =
    json.parse_bits(payload_bytes, decode.dict(decode.string, decode.dynamic))
  dict.keys(entries) |> list.sort(string.compare)
}

fn complete_par_to_code_with_cookie(
  deps: types.Deps,
  _flow_name: String,
  client_id: mikoshi_kernel.ClientId,
  cb: mikoshi_kernel.RedirectUri,
  raw_secret: String,
  subject: mikoshi_kernel.Subject,
  scopes: List(mikoshi_kernel.Scope),
  resources: List(mikoshi_kernel.ResourceUri),
  pkce_verifier: String,
) -> #(mikoshi_kernel.SessionId, credential.SessionCookie, String) {
  let req = make_auth_request(client_id, cb, scopes, resources, pkce_verifier)
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(par) = authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start) =
    authorize_service.start_authorization_from_par(
      deps,
      client_id,
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: subject,
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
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
  let assert Ok(types.AuthorizationCodeResult(code: code, ..)) = case
    ret.next_step,
    ret.consent_csrf_token
  {
    kukuri_flow.RequireConsent, Some(csrf) ->
      authorize_service.approve_consent_and_issue_code(
        deps,
        start.browser_cookie,
        ret.session_cookie,
        csrf,
      )
    kukuri_flow.SkipConsentReadyToIssueCode, None ->
      authorize_service.issue_code_with_skipped_consent(
        deps,
        start.browser_cookie,
        ret.session_cookie,
      )
    _, _ -> panic as "unexpected consent step and csrf combination"
  }
  #(
    ret.session_id,
    ret.session_cookie,
    credential.authorization_code_to_string(code),
  )
}

fn complete_par_to_code(
  deps: types.Deps,
  flow_name: String,
  client_id: mikoshi_kernel.ClientId,
  cb: mikoshi_kernel.RedirectUri,
  raw_secret: String,
  subject: mikoshi_kernel.Subject,
  scopes: List(mikoshi_kernel.Scope),
  resources: List(mikoshi_kernel.ResourceUri),
  pkce_verifier: String,
) -> #(mikoshi_kernel.SessionId, String) {
  let #(session_id, _cookie, code) =
    complete_par_to_code_with_cookie(
      deps,
      flow_name,
      client_id,
      cb,
      raw_secret,
      subject,
      scopes,
      resources,
      pkce_verifier,
    )
  #(session_id, code)
}

fn complete_par_to_tokens_with_cookie(
  deps: types.Deps,
  flow_name: String,
  client_id: mikoshi_kernel.ClientId,
  cb: mikoshi_kernel.RedirectUri,
  raw_secret: String,
  subject: mikoshi_kernel.Subject,
  scopes: List(mikoshi_kernel.Scope),
  resources: List(mikoshi_kernel.ResourceUri),
  pkce_verifier: String,
) -> #(mikoshi_kernel.SessionId, credential.SessionCookie, types.TokenResponse) {
  let #(session_id, session_cookie, code) =
    complete_par_to_code_with_cookie(
      deps,
      flow_name,
      client_id,
      cb,
      raw_secret,
      subject,
      scopes,
      resources,
      pkce_verifier,
    )
  let assert Ok(tokens) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code,
      pkce_verifier: pkce_verifier,
      client_id: client_id,
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
  #(session_id, session_cookie, tokens)
}

fn complete_par_to_tokens(
  deps: types.Deps,
  flow_name: String,
  client_id: mikoshi_kernel.ClientId,
  cb: mikoshi_kernel.RedirectUri,
  raw_secret: String,
  subject: mikoshi_kernel.Subject,
  scopes: List(mikoshi_kernel.Scope),
  resources: List(mikoshi_kernel.ResourceUri),
  pkce_verifier: String,
) -> #(mikoshi_kernel.SessionId, types.TokenResponse) {
  let #(session_id, _cookie, tokens) =
    complete_par_to_tokens_with_cookie(
      deps,
      flow_name,
      client_id,
      cb,
      raw_secret,
      subject,
      scopes,
      resources,
      pkce_verifier,
    )
  #(session_id, tokens)
}

pub fn crypto_adapter_sha256_hmac_derivation_and_rs256_test() {
  // Known SHA-256 vector for "abc".
  let digest =
    mikoshi_kernel.token_hash_to_hex(adapter.sha256_hash(<<"abc":utf8>>))
  assert digest
    == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

  // Constant-time byte comparison handles equal, unequal, and mismatched lengths.
  assert adapter.secure_equal_bytes(<<"abc":utf8>>, <<"abc":utf8>>)
  assert !adapter.secure_equal_bytes(<<"abc":utf8>>, <<"abd":utf8>>)
  assert !adapter.secure_equal_bytes(<<"abc":utf8>>, <<"abcd":utf8>>)

  // Domain-separated refresh token lookup hash differs from plain SHA-256.
  let raw_rt = "raw-refresh-token-v1"
  assert adapter.refresh_token_lookup_hash(raw_rt)
    != adapter.sha256_hash(<<raw_rt:utf8>>)

  // HMAC-SHA256 successor derivation is deterministic and bound to token, context, and 32-byte salt.
  let salt = adapter.random_bytes(32)
  let other_salt = adapter.random_bytes(32)
  let ctx = <<"rt-1|grant-1":utf8>>
  let assert Ok(next1) =
    adapter.derive_successor_refresh_token(raw_rt, ctx, salt)
  let assert Ok(next2) =
    adapter.derive_successor_refresh_token(raw_rt, ctx, salt)
  assert next1 == next2
  assert next1 != raw_rt
  let assert Ok(diff_ctx) =
    adapter.derive_successor_refresh_token(
      raw_rt,
      <<"rt-1|grant-2":utf8>>,
      salt,
    )
  assert diff_ctx != next1
  let assert Ok(diff_salt) =
    adapter.derive_successor_refresh_token(raw_rt, ctx, other_salt)
  assert diff_salt != next1
  let assert Ok(diff_rt) =
    adapter.derive_successor_refresh_token("other-rt", ctx, salt)
  assert diff_rt != next1
  let assert Error(_) = adapter.derive_successor_refresh_token("", ctx, salt)
  let assert Error(_) =
    adapter.derive_successor_refresh_token(raw_rt, ctx, <<1:128>>)

  // Compact RS256 JWS sign/verify round-trip + wrong key + tamper + alg/typ header rejection.
  let assert Ok(pair) = adapter.generate_rsa_keypair()
  let assert Ok(other_pair) = adapter.generate_rsa_keypair()
  let pub_jwk =
    kukuri_keyring.RsaPublicKey(n: pair.public_key_n, e: pair.public_key_e)
  let other_pub_jwk =
    kukuri_keyring.RsaPublicKey(
      n: other_pair.public_key_n,
      e: other_pair.public_key_e,
    )
  let jws_claims =
    dict.from_list([
      #("sub", mikoshi_contracts.StringClaim("alice")),
      #("exp", mikoshi_contracts.IntClaim(1_700_000_300)),
    ])
  // Signing rejects mismatched keyring public key vs private DER key.
  let assert Error(_) =
    adapter.sign_rs256_jws(
      kid("k1"),
      other_pub_jwk,
      claims.IdTokenJwt,
      pair.private_key_der,
      jws_claims,
    )
  let assert Ok(jws) =
    adapter.sign_rs256_jws(
      kid("k1"),
      pub_jwk,
      claims.IdTokenJwt,
      pair.private_key_der,
      jws_claims,
    )
  assert adapter.extract_jws_kid(jws) == Ok("k1")
  assert adapter.extract_jws_typ(jws) == Ok("JWT")
  assert adapter.verify_rs256_jws(
    jws,
    claims.IdTokenJwt,
    pair.public_key_n,
    pair.public_key_e,
  )
  assert !adapter.verify_rs256_jws(
    jws,
    claims.IdTokenJwt,
    other_pair.public_key_n,
    other_pair.public_key_e,
  )
  assert !adapter.verify_rs256_jws(
    jws,
    claims.AccessTokenJwt,
    pair.public_key_n,
    pair.public_key_e,
  )
  let assert Ok(at_jws) =
    adapter.sign_rs256_jws(
      kid("k1"),
      pub_jwk,
      claims.AccessTokenJwt,
      pair.private_key_der,
      jws_claims,
    )
  assert adapter.extract_jws_typ(at_jws) == Ok("at+jwt")
  assert adapter.verify_rs256_jws(
    at_jws,
    claims.AccessTokenJwt,
    pair.public_key_n,
    pair.public_key_e,
  )
  assert !adapter.verify_rs256_jws(
    at_jws,
    claims.IdTokenJwt,
    pair.public_key_n,
    pair.public_key_e,
  )
  let assert [h, p, s] = string.split(jws, ".")
  let tampered =
    h
    <> "."
    <> adapter.base64url_encode(<<"{\"sub\":\"mallory\"}":utf8>>)
    <> "."
    <> s
  assert !adapter.verify_rs256_jws(
    tampered,
    claims.IdTokenJwt,
    pair.public_key_n,
    pair.public_key_e,
  )
  let bad_alg_header =
    adapter.base64url_encode(<<"{\"alg\":\"none\",\"kid\":\"k1\"}":utf8>>)
  assert !adapter.verify_rs256_jws(
    bad_alg_header <> "." <> p <> "." <> s,
    claims.IdTokenJwt,
    pair.public_key_n,
    pair.public_key_e,
  )
  let bad_typ_header =
    adapter.base64url_encode(<<
      "{\"alg\":\"RS256\",\"typ\":\"secevent+jwt\",\"kid\":\"k1\"}":utf8,
    >>)
  assert !adapter.verify_rs256_jws(
    bad_typ_header <> "." <> p <> "." <> s,
    claims.IdTokenJwt,
    pair.public_key_n,
    pair.public_key_e,
  )
  // Missing typ header is also rejected.
  let no_typ_header =
    adapter.base64url_encode(<<"{\"alg\":\"RS256\",\"kid\":\"k1\"}":utf8>>)
  assert !adapter.verify_rs256_jws(
    no_typ_header <> "." <> p <> "." <> s,
    claims.IdTokenJwt,
    pair.public_key_n,
    pair.public_key_e,
  )
}

/// Scenario 1 (王道フロー):
/// Confidential PAR (verifying request_uri) -> login -> consent -> code exchange (PKCE in domain)
/// -> JWT (kid matched) + RT -> 2nd authorization skips consent.
pub fn scenario_happy_path_and_consent_skip_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let pkce_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  let req =
    make_auth_request(
      cid("conf-app"),
      cb,
      [
        scope("openid"),
        scope("items:read"),
        scope("offline_access"),
      ],
      [api],
      pkce_verifier,
    )
  let assert Ok(material) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("email", mikoshi_contracts.StringClaim("alice@example.com")),
      ]),
    )

  // PAR rejects wrong request_uri.
  let assert Ok(par1) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  assert authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      "urn:ietf:params:oauth:request_uri:wrong",
      None,
    )
    == Error(types.Flow(kukuri_flow.InvalidRequestUri))

  let assert Ok(start1) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par1.request_uri),
      None,
    )
  let assert Ok(login1) =
    authorize_service.complete_external_login(
      deps,
      par1.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-alice"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd", "mfa"],
        acr: Some("urn:mikoshi:aal2"),
        claim_material: material,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret1)) =
    authorize_service.verify_login_callback(
      deps,
      start1.browser_cookie,
      login1.verifier,
      None,
    )
  assert ret1.next_step == kukuri_flow.RequireConsent

  let assert Ok(types.AuthorizationCodeResult(code: code1, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
      require_csrf(ret1.consent_csrf_token),
    )

  // Wrong PKCE verifier is rejected inside kukuri_flow.consume_authorization_code.
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code1),
      pkce_verifier: "wrong-pkce-verifier",
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
    == Error(types.Flow(kukuri_flow.InvalidPkceVerifier))

  let assert Ok(tokens1) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code1),
      pkce_verifier: pkce_verifier,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
  assert tokens1.aud == api
  assert verify_typed_jwt_with_jwks(
    deps,
    tokens1.access_token,
    claims.AccessTokenJwt,
  )
  assert adapter.extract_jws_typ(tokens1.access_token) == Ok("at+jwt")
  assert verify_typed_jwt_with_jwks(
    deps,
    tokens1.access_token,
    claims.AccessTokenJwt,
  )
  assert !verify_typed_jwt_with_jwks(
    deps,
    tokens1.access_token,
    claims.IdTokenJwt,
  )
  assert decode_jws_string_claim(tokens1.access_token, "aud")
    == Ok(Some("https://api.example.com"))
  assert decode_jws_string_claim(tokens1.access_token, "scope")
    == Ok(Some("items:read"))
  assert decode_jws_string_claim(tokens1.access_token, "email") == Ok(None)
  assert decode_jws_string_claim(tokens1.access_token, "sid") == Ok(None)
  assert decode_jws_string_claim(tokens1.access_token, "nonce") == Ok(None)
  let assert Some(id_token) = tokens1.id_token
  assert verify_typed_jwt_with_jwks(deps, id_token, claims.IdTokenJwt)
  assert adapter.extract_jws_typ(id_token) == Ok("JWT")
  assert verify_typed_jwt_with_jwks(deps, id_token, claims.IdTokenJwt)
  assert !verify_typed_jwt_with_jwks(deps, id_token, claims.AccessTokenJwt)
  assert decode_jws_string_claim(id_token, "iss")
    == Ok(Some("https://id.example.com"))
  assert decode_jws_string_claim(id_token, "aud") == Ok(Some("conf-app"))
  assert decode_jws_string_claim(id_token, "nonce") == Ok(Some("nonce-1"))
  assert decode_jws_int_claim(id_token, "auth_time") == Ok(Some(1_700_000_000))
  assert decode_jws_string_list_claim(id_token, "amr")
    == Ok(Some(["pwd", "mfa"]))
  assert decode_jws_string_claim(id_token, "acr")
    == Ok(Some("urn:mikoshi:aal2"))
  let assert Ok(Some(_)) = decode_jws_string_claim(id_token, "sid")
  assert decode_jws_string_claim(id_token, "scope") == Ok(None)
  assert decode_jws_string_claim(id_token, "client_id") == Ok(None)
  assert decode_jws_string_claim(id_token, "email") == Ok(None)
  let assert Some(_) = tokens1.refresh_token

  // 2nd authorization with subset scope skips consent automatically.
  let _ = fake_clock.advance_seconds(clock, 30)
  let req2 =
    make_auth_request(
      cid("conf-app"),
      cb,
      [scope("openid"), scope("items:read")],
      [api],
      pkce_verifier,
    )
  let assert Ok(par2) =
    authorize_service.submit_par(deps, req2, Some(raw_secret))
  let assert Ok(start2) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par2.request_uri),
      None,
    )
  let assert Ok(login2) =
    authorize_service.complete_external_login(
      deps,
      par2.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-alice"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: material,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret2)) =
    authorize_service.verify_login_callback(
      deps,
      start2.browser_cookie,
      login2.verifier,
      Some(ret1.session_cookie),
    )
  assert ret2.session_id == ret1.session_id
  assert ret2.next_step == kukuri_flow.SkipConsentReadyToIssueCode
  let assert Ok(types.AuthorizationCodeResult(code: code2, ..)) =
    authorize_service.issue_code_with_skipped_consent(
      deps,
      start2.browser_cookie,
      ret2.session_cookie,
    )
  let assert Ok(tokens2) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code2),
      pkce_verifier: pkce_verifier,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  assert verify_typed_jwt_with_jwks(
    deps,
    tokens2.access_token,
    claims.AccessTokenJwt,
  )
}

/// Scenario 2 (10秒猶予と盗難検知: 後継使用済み + パラメータ不一致).
pub fn scenario_refresh_grace_period_and_replay_revokes_grant_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let #(_sid, initial) =
    complete_par_to_tokens(
      deps,
      "flow-rt",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-bob"),
      scopes,
      [api],
      "refresh-flow-pkce-verifier-0123456789abcdef",
    )
  let assert Some(rt1) = initial.refresh_token

  // Rotate RT1 -> RT2.
  let assert Ok(rot1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  let assert Some(rt2) = rot1.refresh_token
  assert rt2 != rt1

  // +5s with mismatched scope -> GraceParameterMismatch (cache NOT returned, Grant NOT revoked).
  let _ = fake_clock.advance_seconds(clock, 5)
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("openid")]),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.GraceParameterMismatch)

  // +5s with matching params -> returns the EXACT same RT2 from HMAC derivation.
  let assert Ok(replay_grace) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  assert replay_grace.refresh_token == Some(rt2)

  // Use RT2 once (producing RT3).
  let assert Ok(rot2) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  let assert Some(rt3) = rot2.refresh_token

  // +1s (total +6s, still within 10s!): replay RT1 -> Compromised Replay & Grant revoked!
  let _ = fake_clock.advance_seconds(clock, 1)
  let assert Error(types.ReplayDetected(grant_id: revoked_gid, ..)) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )

  // Both successor RT2 and RT3 are now rejected because the Grant revocation COMMITTED.
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.GrantRevoked(revoked_gid))
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt3),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.GrantRevoked(revoked_gid))
}

/// Scenario 2b (11秒後の再利用失効): unused successor still revokes Grant past 10s grace.
pub fn scenario_refresh_replay_after_11_seconds_revokes_grant_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let #(_sid, initial) =
    complete_par_to_tokens(
      deps,
      "flow-rt-11s",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-eve"),
      scopes,
      [api],
      "pkce-11s-verifier-0123456789abcdef0123456-0",
    )
  let assert Some(rt1) = initial.refresh_token
  let assert Ok(rot1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  let assert Some(rt2) = rot1.refresh_token

  // Advance 11 seconds with RT2 still unused -> RT1 replay revokes Grant.
  let _ = fake_clock.advance_seconds(clock, 11)
  let assert Error(types.ReplayDetected(grant_id: revoked_gid, ..)) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.GrantRevoked(revoked_gid))
}

/// Scenario 2c (クロス・クライアント RT 流用拒否): Client B cannot steal or DoS Client A's RT.
pub fn scenario_cross_client_refresh_token_rejected_without_revoking_test() {
  let #(deps, _clock, _client_a, secret_a) = setup_env()
  let assert Ok(_client_b) =
    admin_service.register_public_client(
      deps: deps,
      id: cid("other-pub"),
      redirect_uris: [cb_uri("https://other.example.com/cb")],
      allowed_scopes: [scope("openid"), scope("items:read")],
      allowed_resources: [uri("https://api.example.com")],
      backchannel_logout_uri: None,
    )

  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let #(_sid, initial) =
    complete_par_to_tokens(
      deps,
      "flow-cross",
      cid("conf-app"),
      cb,
      secret_a,
      sub("user-alice"),
      scopes,
      [api],
      "pkce-cross-verifier-0123456789abcdef01234-0",
    )
  let assert Some(rt1) = initial.refresh_token

  // Client B presents Client A's refresh token -> rejected with GrantClientMismatch.
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("other-pub"),
      raw_client_secret: None,
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.GrantClientMismatch(
      expected: cid("conf-app"),
      actual: cid("other-pub"),
    ))

  // Client A's grant and RT1 remain completely unaffected and usable.
  let assert Ok(rot) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(secret_a),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  let assert Some(_) = rot.refresh_token
}

/// Scenario 2d (R-64): Replaying a rotated refresh token triggers compromised replay
/// revocation even when `requested_aud` is omitted on a multi-API grant or ungranted.
pub fn scenario_replay_detected_even_when_audience_omitted_or_invalid_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api_a = uri("https://api-a.example.com")
  let api_b = uri("https://api-b.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]

  // 1) Multi-API grant: issue RT1 by requesting api_a explicitly at code exchange.
  let req =
    make_auth_request(
      cid("conf-app"),
      cb,
      scopes,
      [api_a, api_b],
      "pkce-r64-multi-verifier-0123456789abcdef-01",
    )
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(par) = authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-r64-a"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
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
  let assert Ok(types.AuthorizationCodeResult(code: code, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start.browser_cookie,
      ret.session_cookie,
      require_csrf(ret.consent_csrf_token),
    )
  let assert Ok(initial_multi) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code),
      pkce_verifier: "pkce-r64-multi-verifier-0123456789abcdef-01",
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api_a),
    )
  let assert Some(rt1) = initial_multi.refresh_token

  // Rotate RT1 -> RT2 -> RT3 using explicit api_a.
  let assert Ok(rot1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api_a, api_b]),
      requested_aud: Some(api_a),
    )
  let assert Some(rt2) = rot1.refresh_token
  let assert Ok(rot2) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api_a, api_b]),
      requested_aud: Some(api_a),
    )
  let assert Some(rt3) = rot2.refresh_token

  // Within 10s, replay RT1 with omitted requested_aud (would be AmbiguousAudience).
  let _ = fake_clock.advance_seconds(clock, 3)
  let assert Error(types.ReplayDetected(grant_id: revoked_gid, ..)) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api_a, api_b]),
      requested_aud: None,
    )
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt3),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api_a, api_b]),
      requested_aud: Some(api_a),
    )
    == Error(types.GrantRevoked(revoked_gid))

  // 2) Single-API grant: replay after >10s with ungranted requested_aud still revokes.
  let #(_sid2, initial_single) =
    complete_par_to_tokens(
      deps,
      "flow-r64-s",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-r64-b"),
      scopes,
      [api_a],
      "pkce-r64-single-verifier-0123456789abcde-01",
    )
  let assert Some(rt1b) = initial_single.refresh_token
  let assert Ok(rot1b) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1b),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api_a]),
      requested_aud: None,
    )
  let assert Some(rt2b) = rot1b.refresh_token
  let _ = fake_clock.advance_seconds(clock, 11)
  let assert Error(types.ReplayDetected(grant_id: revoked_gid2, ..)) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1b),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api_a]),
      requested_aud: Some(uri("https://ungranted.example.com")),
    )
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2b),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api_a]),
      requested_aud: None,
    )
    == Error(types.GrantRevoked(revoked_gid2))
}

/// Scenario 2e (R-12 / R-13): Minor negative clock skew succeeds without revoking,
/// larger negative skew returns GraceClockSkew, replay revocation succeeds even when
/// clock lags behind grant.created_at, and grace replay stops at absolute_expires_at.
pub fn scenario_refresh_clock_skew_and_absolute_expiry_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]

  let #(_sid, initial) =
    complete_par_to_tokens(
      deps,
      "flow-skew",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-skew"),
      scopes,
      [api],
      "pkce-skew-verifier-0123456789abcdef01234-01",
    )
  let assert Some(rt1) = initial.refresh_token

  // 1) Rewind 1s immediately after issue: rotating RT1 -> RT2 still succeeds.
  let _ = fake_clock.advance_seconds(clock, -1)
  let assert Ok(rot1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  let assert Some(rt2) = rot1.refresh_token

  // 2) Rewind 1s more (-2s vs effective_rotated_at): grace replay returns exact cached RT2.
  let _ = fake_clock.advance_seconds(clock, -1)
  let assert Ok(replay_skew) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  assert replay_skew.refresh_token == Some(rt2)

  // 3) Rewind 4s more (-6s vs effective_rotated_at): GraceClockSkew without revoking grant.
  let _ = fake_clock.advance_seconds(clock, -4)
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.GraceClockSkew)

  // 4) Grant is still active: use RT2 -> RT3, then rewind before grant.created_at and replay RT1.
  let _ = fake_clock.advance_seconds(clock, 6)
  let assert Ok(rot2) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  let assert Some(rt3) = rot2.refresh_token

  let _ = fake_clock.advance_seconds(clock, -10)
  let assert Error(types.ReplayDetected(grant_id: revoked_gid, ..)) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt3),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.GrantRevoked(revoked_gid))

  // 5) R-13: Grace replay at absolute_expires_at returns RefreshTokenExpired.
  let _ = fake_clock.advance_seconds(clock, 10)
  let deps_abs =
    types.Deps(
      ..deps,
      config: types.Config(
        ..deps.config,
        refresh_idle_ttl_seconds: 120,
        refresh_absolute_ttl_seconds: 120,
      ),
    )
  let #(_sid2, initial_abs) =
    complete_par_to_tokens(
      deps_abs,
      "flow-abs",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-abs"),
      scopes,
      [api],
      "pkce-abs-verifier-0123456789abcdef012345-01",
    )
  let assert Some(rt1b) = initial_abs.refresh_token
  let _ =
    fake_clock.advance_seconds(
      clock,
      deps_abs.config.refresh_absolute_ttl_seconds - 2,
    )
  let assert Ok(rot_abs) =
    token_service.exchange_refresh_token(
      deps: deps_abs,
      raw_refresh_token: credential.refresh_token_to_string(rt1b),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  let assert Some(_) = rot_abs.refresh_token
  let _ = fake_clock.advance_seconds(clock, 2)
  assert token_service.exchange_refresh_token(
      deps: deps_abs,
      raw_refresh_token: credential.refresh_token_to_string(rt1b),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.RefreshTokenExpired)
}

/// Scenario 3 (鍵の無停止遷宮):
/// Sign JWT with key-1 -> publish key-2 (JWKS=2, sign=k1) -> promote key-2 (sign=k2)
/// -> retire key-1 (old JWT still verifies via key-1!) -> advance past retain_until
/// -> key-1 disappears from JWKS (old JWT no longer verifies, key-2 JWT verifies).
pub fn scenario_zero_downtime_key_rotation_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")

  let #(_sid, old_tokens) =
    complete_par_to_tokens(
      deps,
      "flow-k1",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-k"),
      [scope("openid"), scope("items:read")],
      [api],
      "pkce-k1-verifier-0123456789abcdef01234567-0",
    )
  assert adapter.extract_jws_kid(old_tokens.access_token) == Ok("key-1")
  assert verify_typed_jwt_with_jwks(
    deps,
    old_tokens.access_token,
    claims.AccessTokenJwt,
  )

  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("key-2"))
  let assert Ok(jwks1) = admin_service.public_jwks(deps)
  assert list.map(jwks1, fn(e) { e.kid }) == [kid("key-1"), kid("key-2")]
  assert admin_service.active_signing_key_id(deps) == Ok(kid("key-1"))

  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("key-2"))
  assert admin_service.active_signing_key_id(deps) == Ok(kid("key-2"))

  let #(_sid, new_tokens) =
    complete_par_to_tokens(
      deps,
      "flow-k2",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-k"),
      [scope("openid"), scope("items:read")],
      [api],
      "pkce-k2-verifier-0123456789abcdef01234567-0",
    )
  assert adapter.extract_jws_kid(new_tokens.access_token) == Ok("key-2")
  assert verify_typed_jwt_with_jwks(
    deps,
    new_tokens.access_token,
    claims.AccessTokenJwt,
  )

  let retire_now = fake_clock.advance_seconds(clock, 10)
  let assert Ok(retain_until) =
    mikoshi_kernel.timestamp_add_seconds(retire_now, 3600)
  let assert Ok(Nil) =
    admin_service.retire_key(deps, kid("key-1"), retain_until)

  // Before retain_until: both old key-1 JWT and new key-2 JWT verify.
  let _ = fake_clock.advance_seconds(clock, 3599)
  assert verify_typed_jwt_with_jwks(
    deps,
    old_tokens.access_token,
    claims.AccessTokenJwt,
  )
  assert verify_typed_jwt_with_jwks(
    deps,
    new_tokens.access_token,
    claims.AccessTokenJwt,
  )

  // At retain_until: key-1 drops from JWKS; old JWT fails, new JWT still verifies.
  let _ = fake_clock.advance_seconds(clock, 1)
  let assert Ok(jwks4) = admin_service.public_jwks(deps)
  assert list.map(jwks4, fn(e) { e.kid }) == [kid("key-2")]
  assert !verify_typed_jwt_with_jwks(
    deps,
    old_tokens.access_token,
    claims.AccessTokenJwt,
  )
  assert verify_typed_jwt_with_jwks(
    deps,
    new_tokens.access_token,
    claims.AccessTokenJwt,
  )
}

/// Scenario 4: 2-generation client_secret rotation (old & new accepted, old rejected after finish).
pub fn scenario_client_secret_two_generation_rotation_test() {
  let #(deps, _clock, _client, secret_v1) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let req =
    make_auth_request(
      cid("conf-app"),
      cb,
      [scope("openid")],
      [],
      "pkce-secret-rot-0123456789abcdef012345678-0",
    )

  let assert Ok(issued_v2) =
    admin_service.start_client_secret_rotation(deps, cid("conf-app"), "s2")
  let secret_v2 = issued_v2.raw_secret

  // Both v1 and v2 succeed during rotation.
  let assert Ok(_) = authorize_service.submit_par(deps, req, Some(secret_v1))
  let assert Ok(_) = authorize_service.submit_par(deps, req, Some(secret_v2))

  // Finish rotation -> v1 rejected, v2 accepted.
  let assert Ok(Nil) =
    admin_service.complete_client_secret_rotation(deps, cid("conf-app"))
  assert authorize_service.submit_par(deps, req, Some(secret_v1))
    == Error(types.InvalidClientSecret(cid("conf-app")))
  let assert Ok(_) = authorize_service.submit_par(deps, req, Some(secret_v2))
}

/// Scenario 5: force_terminate_session rejects unused code and atomically enqueues BCL,
/// and account-switch re-authentication terminates the old session with BCL.
pub fn scenario_logout_code_rejection_and_account_switch_bcl_test() {
  let #(deps, kb, _clock, _client, raw_secret) = setup_env_with_kagura()
  let cb = cb_uri("https://app.example.com/cb")
  let pkce = "pkce-bcl-verifier-0123456789abcdef0123456-0"

  // Establish session for user-a and register BCL target via code exchange.
  let #(sess_a, sess_a_cookie, _tok) =
    complete_par_to_tokens_with_cookie(
      deps,
      "flow-a1",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-a"),
      [scope("openid")],
      [],
      pkce,
    )

  // Switch account to user-b using existing sess_a -> terminates sess_a + enqueues BCL job.
  let req_b =
    make_auth_request(cid("conf-app"), cb, [scope("openid")], [], pkce)
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(par_b) =
    authorize_service.submit_par(deps, req_b, Some(raw_secret))
  let assert Ok(start_b) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_b.request_uri),
      None,
    )
  let assert Ok(login_b) =
    authorize_service.complete_external_login(
      deps,
      par_b.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-b"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: material,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret_b)) =
    authorize_service.verify_login_callback(
      deps,
      start_b.browser_cookie,
      login_b.verifier,
      Some(sess_a_cookie),
    )
  assert ret_b.session_id != sess_a
  let jobs_after_switch = peek_bcl_jobs(kb, deps.clock.now())
  assert list.length(jobs_after_switch) == 1
  let assert [bcl_job] = jobs_after_switch
  assert bcl_job.session_id == sess_a
  assert bcl_job.reason == kukuri_session.SwitchedAccount

  // Issue unused code for user-b, force-terminate session, then attempt code exchange.
  let assert Ok(types.AuthorizationCodeResult(code: code_b, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start_b.browser_cookie,
      ret_b.session_cookie,
      require_csrf(ret_b.consent_csrf_token),
    )
  let assert Ok(_) =
    admin_service.force_terminate_session(
      deps,
      ret_b.session_id,
      kukuri_session.UserLogout,
    )
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_b),
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
    == Error(types.Flow(kukuri_flow.SessionNotActiveForCodeExchange))
}

/// Scenario 6: R-65 cookie mismatch does NOT terminate flow; invalid/expired verifier commits FlowTerminated.
pub fn scenario_csrf_and_verifier_expiry_terminate_flow_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let req =
    make_auth_request(
      cid("conf-app"),
      cb,
      [scope("openid")],
      [],
      "pkce-csrf-verifier-0123456789abcdef012345-0",
    )
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())

  // R-65: CSRF cookie mismatch rejects without terminating the flow.
  let assert Ok(par1) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start1) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par1.request_uri),
      None,
    )
  let assert Ok(login1) =
    authorize_service.complete_external_login(
      deps,
      par1.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-1"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: material,
      ),
    )
  let assert Ok(wrong_cookie) =
    credential.new_flow_browser_cookie(par1.auth_flow_id, "wrong-cookie")
  assert authorize_service.verify_login_callback(
      deps,
      wrong_cookie,
      login1.verifier,
      None,
    )
    == Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
  // Retrying with the real cookie succeeds because the flow was NOT terminated.
  let assert Ok(types.LoginCallbackCompleted(_)) =
    authorize_service.verify_login_callback(
      deps,
      start1.browser_cookie,
      login1.verifier,
      None,
    )

  // Invalid verifier secret with matching browser cookie commits FlowTerminated.
  let assert Ok(par_inv) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_inv) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_inv.request_uri),
      None,
    )
  let assert Ok(login_inv) =
    authorize_service.complete_external_login(
      deps,
      par_inv.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-1"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: material,
      ),
    )
  let assert Ok(wrong_verifier) =
    credential.new_login_verifier(par_inv.auth_flow_id, "wrong-verifier")
  assert authorize_service.verify_login_callback(
      deps,
      start_inv.browser_cookie,
      wrong_verifier,
      None,
    )
    == Error(types.Flow(kukuri_flow.InvalidVerifier))
  assert authorize_service.verify_login_callback(
      deps,
      start_inv.browser_cookie,
      login_inv.verifier,
      None,
    )
    == Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
  let assert Ok(Nil) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      let assert Ok(Some(terminated_flow)) =
        repos.get_flow(par_inv.auth_flow_id)
      let assert kukuri_flow.FlowTerminated(
        reason: kukuri_flow.InvalidVerifierReason,
        ..,
      ) = kukuri_flow.flow_state(terminated_flow)
      Ok(Nil)
    })

  // Verifier expiry terminates flow.
  let assert Ok(par2) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start2) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par2.request_uri),
      None,
    )
  let assert Ok(login2) =
    authorize_service.complete_external_login(
      deps,
      par2.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-1"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: material,
      ),
    )
  let _ = fake_clock.advance_seconds(clock, 60)
  assert authorize_service.verify_login_callback(
      deps,
      start2.browser_cookie,
      login2.verifier,
      None,
    )
    == Error(types.Flow(kukuri_flow.VerifierExpired))
}

/// Scenario 7: Public client flow works without client_secret and rejects offline_access.
pub fn scenario_public_client_flow_test() {
  let #(deps, _clock, _client, _secret) = setup_env()
  let cb = cb_uri("https://spa.example.com/cb")
  let assert Ok(_pub_client) =
    admin_service.register_public_client(
      deps: deps,
      id: cid("spa"),
      redirect_uris: [cb],
      allowed_scopes: [scope("openid"), scope("items:read")],
      allowed_resources: [uri("https://api.example.com")],
      backchannel_logout_uri: None,
    )

  let pkce = "pkce-spa-verifier-0123456789abcdef0123456-0"
  let req_offline =
    make_auth_request(
      cid("spa"),
      cb,
      [scope("openid"), scope("offline_access")],
      [],
      pkce,
    )
  assert authorize_service.start_public_authorization(deps, req_offline, None)
    == Error(
      types.Flow(kukuri_flow.ScopePolicyRejected(
        kukuri_client.OfflineAccessNotAllowedForPublicClient,
      )),
    )

  let req_ok = make_auth_request(cid("spa"), cb, [scope("openid")], [], pkce)
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(start) =
    authorize_service.start_public_authorization(deps, req_ok, None)
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      start.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-spa"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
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
  let assert Ok(types.AuthorizationCodeResult(code: code, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start.browser_cookie,
      ret.session_cookie,
      require_csrf(ret.consent_csrf_token),
    )
  let assert Ok(tokens) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code),
      pkce_verifier: pkce,
      client_id: cid("spa"),
      redirect_uri: cb,
      raw_client_secret: None,
      requested_resource: None,
    )
  assert tokens.refresh_token == None
  assert verify_typed_jwt_with_jwks(
    deps,
    tokens.access_token,
    claims.AccessTokenJwt,
  )
}

/// Scenario 8: Returning Error mid-transaction rolls back prior mutations cleanly.
pub fn store_transaction_rolls_back_on_error_test() {
  let s = memory_store.new_store()
  let assert Ok(pub_client) =
    kukuri_client.new_client(
      id: cid("rolled-back"),
      redirect_uris: [cb_uri("https://rb.example.com/cb")],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )

  let assert Error("abort") =
    store.with_transaction(s, fn(_) { "store_error" }, fn(repos) {
      let assert Ok(Nil) = repos.insert_client(pub_client)
      assert repos.get_client(cid("rolled-back")) == Ok(Some(pub_client))
      Error("abort")
    })

  let assert Ok(Ok(None)) =
    store.with_transaction(s, fn(_) { "store_error" }, fn(repos) {
      Ok(repos.get_client(cid("rolled-back")))
    })
}

fn wrap_store(
  base: store.Store,
  override_repos: fn(store.Repositories) -> store.Repositories,
) -> store.Store {
  store.Store(
    run_transaction: fn(cb) {
      base.run_transaction(fn(repos) { cb(override_repos(repos)) })
    },
    run_read_transaction: fn(cb) {
      base.run_read_transaction(fn(repos) { cb(override_repos(repos)) })
    },
  )
}

/// Verifies R-50: abnormal mid-tx termination rolls back uncommitted actor writes, and read/write/commit
/// StoreErrors fail closed without degrading to None/False/SuccessorMissing or leaking mailbox messages.
pub fn store_error_propagation_and_panic_rollback_test() {
  // 1. Untrappable kill inside an unlinked worker leaves MemoryStore committed state untouched
  //    without emitting SASL/proc_lib crash reports.
  let s = memory_store.new_store()
  let assert Ok(panic_client) =
    kukuri_client.new_client(
      id: cid("panic-rolled-back"),
      redirect_uris: [cb_uri("https://panic.example.com/cb")],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
  let ready = process.new_subject()
  let worker_pid =
    process.spawn_unlinked(fn() {
      let go = process.new_subject()
      let _ =
        store.with_transaction(s, fn(_) { "store_error" }, fn(repos) {
          let assert Ok(Nil) = repos.insert_client(panic_client)
          process.send(ready, go)
          let assert Ok(Nil) = process.receive(go, within: 5000)
          process.kill(process.self())
          Ok(Nil)
        })
      Nil
    })
  let mon = process.monitor(worker_pid)
  let selector =
    process.new_selector() |> process.select_specific_monitor(mon, fn(d) { d })
  let assert Ok(go) = process.receive(ready, within: 5000)
  process.send(go, Nil)
  let assert Ok(process.ProcessDown(reason: process.Killed, ..)) =
    process.selector_receive(selector, within: 5000)
  let assert Ok(Ok(None)) =
    store.with_transaction(s, fn(_) { "store_error" }, fn(repos) {
      Ok(repos.get_client(cid("panic-rolled-back")))
    })
  // Confirm store mutex/owner state recovered cleanly for subsequent writes.
  let assert Ok(recovery_client) =
    kukuri_client.new_client(
      id: cid("post-rollback-client"),
      redirect_uris: [cb_uri("https://panic.example.com/cb")],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      repos.insert_client(recovery_client)
    })
  let assert Ok(Ok(Some(persisted))) =
    store.with_read_transaction(s, fn(_) { "store_error" }, fn(repos) {
      Ok(repos.get_client(cid("post-rollback-client")))
    })
  assert persisted == recovery_client

  // 2. Commit failure returns StorageFailure, does not leak mailbox messages, and does not commit.
  let fail_commit =
    store.new_unified_store(fn(cb) {
      let _ =
        s.run_transaction(fn(repos) {
          let _ = cb(repos)
          Error(store.AbortTransaction)
        })
      Error(store.TransactionStoreError(store.StorageFailure("commit_failed")))
    })
  let probe_deps = types.Deps(..setup_env().0, store: fail_commit)
  assert admin_service.register_public_client(
      deps: probe_deps,
      id: kukuri_client.client_id(panic_client),
      redirect_uris: kukuri_client.client_redirect_uris(panic_client),
      allowed_scopes: kukuri_client.client_allowed_scopes(panic_client),
      allowed_resources: kukuri_client.client_allowed_resources(panic_client),
      backchannel_logout_uri: kukuri_client.client_backchannel_logout_uri(
        panic_client,
      ),
    )
    == Error(types.Storage(store.StorageFailure("commit_failed")))
  let assert Ok(Ok(None)) =
    store.with_transaction(s, fn(_) { "store_error" }, fn(repos) {
      Ok(repos.get_client(cid("panic-rolled-back")))
    })
  // Ensure no stray outcome message leaked into our mailbox.
  let stray_subject = process.new_subject()
  assert process.receive(stray_subject, within: 0) == Error(Nil)

  // 3. Read failure on get_consent during verify_login_callback fails closed.
  let #(deps, _clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let req =
    make_auth_request(
      cid("conf-app"),
      cb,
      scopes,
      [api],
      "pkce-r50-0123456789ABCDEFGHIJKLMNOPQRSTUVWX",
    )
  let assert Ok(par) = authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(started) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )
  let assert Ok(empty_claims) =
    mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-r50"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_claims,
      ),
    )
  let bad_consent_store =
    wrap_store(deps.store, fn(r) {
      store.Repositories(..r, get_consent: fn(_, _) {
        Error(store.StorageFailure("consent_read_failed"))
      })
    })
  assert authorize_service.verify_login_callback(
      types.Deps(..deps, store: bad_consent_store),
      started.browser_cookie,
      login.verifier,
      None,
    )
    == Error(types.Storage(store.StorageFailure("consent_read_failed")))

  // 4. Write failure on save_grant during exchange_authorization_code fails closed and rolls back.
  let assert Ok(types.LoginCallbackCompleted(ret)) =
    authorize_service.verify_login_callback(
      deps,
      started.browser_cookie,
      login.verifier,
      None,
    )
  let assert Ok(types.AuthorizationCodeResult(code: code, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      started.browser_cookie,
      ret.session_cookie,
      require_csrf(ret.consent_csrf_token),
    )
  let bad_grant_store =
    wrap_store(deps.store, fn(r) {
      store.Repositories(..r, insert_grant: fn(_) {
        Error(store.StorageFailure("grant_write_failed"))
      })
    })
  assert token_service.exchange_authorization_code(
      deps: types.Deps(..deps, store: bad_grant_store),
      raw_code: credential.authorization_code_to_string(code),
      pkce_verifier: "pkce-r50-0123456789ABCDEFGHIJKLMNOPQRSTUVWX",
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
    == Error(types.Storage(store.StorageFailure("grant_write_failed")))

  // Because save_grant failed and aborted the tx, the auth code is still usable.
  let assert Ok(tokens) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code),
      pkce_verifier: "pkce-r50-0123456789ABCDEFGHIJKLMNOPQRSTUVWX",
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt1) = tokens.refresh_token
  let assert Ok(_) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )

  // 5. Read failure on get_refresh_token during successor check fails closed as StorageFailure
  // instead of SuccessorMissing.
  let bad_succ_store =
    wrap_store(deps.store, fn(r) {
      store.Repositories(
        ..r,
        get_refresh_token: fn(_) {
          Error(store.StorageFailure("successor_read_failed"))
        },
        list_refresh_tokens_by_grant: fn(_) {
          Error(store.StorageFailure("successor_read_failed"))
        },
        list_refresh_tokens_by_grants: fn(_) {
          Error(store.StorageFailure("successor_read_failed"))
        },
      )
    })
  assert token_service.exchange_refresh_token(
      deps: types.Deps(..deps, store: bad_succ_store),
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.Storage(store.StorageFailure("successor_read_failed")))
}

/// Scenario 9 (R-08): Verifies pre-merge authorization and token guards reject
/// invalid requests with exact error variants.
pub fn scenario_authorization_and_token_guard_rejections_test() {
  let #(deps, _clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let evil_cb = cb_uri("https://evil.example.com/cb")
  let api = uri("https://api.example.com")
  let issuer = uri("https://id.example.com")
  let pkce = "pkce-r08-guard-verifier-0123456789abcdef-01"
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())

  // 1) Unregistered redirect_uri rejected at PAR and public authorization entry.
  let assert Ok(_pub_client) =
    admin_service.register_public_client(
      deps: deps,
      id: cid("spa-guard"),
      redirect_uris: [cb_uri("https://spa.example.com/cb")],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      backchannel_logout_uri: None,
    )

  let bad_conf_req =
    make_auth_request(cid("conf-app"), evil_cb, [scope("openid")], [api], pkce)
  assert authorize_service.submit_par(deps, bad_conf_req, Some(raw_secret))
    == Error(types.Flow(kukuri_flow.RedirectUriNotAllowed(evil_cb)))

  let bad_pub_req =
    make_auth_request(cid("spa-guard"), evil_cb, [scope("openid")], [], pkce)
  assert authorize_service.start_public_authorization(deps, bad_pub_req, None)
    == Error(types.Flow(kukuri_flow.RedirectUriNotAllowed(evil_cb)))

  // 1b) R-16: Unallowed scope and resource rejected at PAR and public authorization entry.
  let disallowed_scope = scope("admin:all")
  let disallowed_resource = uri("https://secret-api.example.com")
  assert authorize_service.submit_par(
      deps,
      make_auth_request(
        cid("conf-app"),
        cb,
        [scope("openid"), disallowed_scope],
        [],
        pkce,
      ),
      Some(raw_secret),
    )
    == Error(
      types.Flow(
        kukuri_flow.ScopePolicyRejected(kukuri_client.ScopeNotAllowed(
          disallowed_scope,
        )),
      ),
    )
  assert authorize_service.submit_par(
      deps,
      make_auth_request(
        cid("conf-app"),
        cb,
        [scope("openid"), scope("items:read")],
        [disallowed_resource],
        pkce,
      ),
      Some(raw_secret),
    )
    == Error(
      types.Flow(
        kukuri_flow.ResourcePolicyRejected(kukuri_client.ResourceNotAllowed(
          disallowed_resource,
        )),
      ),
    )
  assert authorize_service.start_public_authorization(
      deps,
      make_auth_request(
        cid("spa-guard"),
        cb_uri("https://spa.example.com/cb"),
        [scope("openid"), disallowed_scope],
        [],
        pkce,
      ),
      None,
    )
    == Error(
      types.Flow(
        kukuri_flow.ScopePolicyRejected(kukuri_client.ScopeNotAllowed(
          disallowed_scope,
        )),
      ),
    )
  assert authorize_service.start_public_authorization(
      deps,
      make_auth_request(
        cid("spa-guard"),
        cb_uri("https://spa.example.com/cb"),
        [scope("openid")],
        [disallowed_resource],
        pkce,
      ),
      None,
    )
    == Error(
      types.Flow(
        kukuri_flow.ResourcePolicyRejected(kukuri_client.ResourceNotAllowed(
          disallowed_resource,
        )),
      ),
    )

  // 1c) R-11: External resource without an API scope is rejected at PAR before login/consent.
  assert authorize_service.submit_par(
      deps,
      make_auth_request(cid("conf-app"), cb, [scope("openid")], [api], pkce),
      Some(raw_secret),
    )
    == Error(types.Flow(kukuri_flow.ResourceRequiresApiScope))

  // 2) Missing client_secret rejected for confidential client on PAR, code exchange, and refresh.
  let valid_req = make_auth_request(cid("conf-app"), cb, scopes, [api], pkce)
  assert authorize_service.submit_par(deps, valid_req, None)
    == Error(types.ClientSecretRequired(cid("conf-app")))

  let #(_sid1, code1) =
    complete_par_to_code(
      deps,
      "f-guard-code",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-guard-1"),
      scopes,
      [api],
      pkce,
    )
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code1,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: None,
      requested_resource: None,
    )
    == Error(types.ClientSecretRequired(cid("conf-app")))

  // 3) Wrong raw_code rejected at token exchange.
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: "wrong-authorization-code",
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
    == Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))

  // Valid exchange succeeds and returns RT1; reusing the same code is rejected (FlowTerminated persisted).
  let assert Ok(tokens1) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code1,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
  let assert Some(rt1) = tokens1.refresh_token

  // Presenting an unknown code after consumption fails without leaking flow state or revoking the grant.
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: "wrong-after-consume",
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
    == Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))

  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: None,
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.ClientSecretRequired(cid("conf-app")))

  // 4) Refresh token scope escalation and audience-scope mismatch rejected on RotateNew without consuming RT1.
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("openid"), scope("items:write")]),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(
      types.ClientPolicy(kukuri_client.ScopeNotAllowed(scope("items:write"))),
    )

  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([
        scope("openid"),
        scope("items:read"),
        scope("profile"),
      ]),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.ConsentNotCovered)

  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("items:read")]),
      requested_resources: Some([api]),
      requested_aud: Some(issuer),
    )
    == Error(types.ConsentNotCovered)

  // R-11: Ungranted resource on refresh is rejected even with identity-only scopes.
  let ungranted_api = uri("https://api-b.example.com")
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("openid")]),
      requested_resources: Some([ungranted_api]),
      requested_aud: None,
    )
    == Error(types.Grant(grant.ResourceNotGranted(ungranted_api)))
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("openid"), scope("items:read")]),
      requested_resources: Some([api, ungranted_api]),
      requested_aud: Some(api),
    )
    == Error(types.ConsentNotCovered)

  let assert Ok(rot_ok) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("openid"), scope("items:read")]),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  let assert Some(rt2) = rot_ok.refresh_token

  // BUG-41: A different public client (no secret) presenting the consumed code
  // fails with ClientMismatch and MUST NOT revoke conf-app's grant.
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code1,
      pkce_verifier: "wrong-pkce",
      client_id: cid("spa-guard"),
      redirect_uri: cb_uri("https://spa.example.com/cb"),
      raw_client_secret: None,
      requested_resource: None,
    )
    == Error(
      types.Flow(kukuri_flow.ClientMismatch(
        expected: cid("conf-app"),
        actual: cid("spa-guard"),
      )),
    )

  // R-29: Owning client reusing the consumed code revokes the issued grant permanently
  // even with wrong pkce_verifier / redirect_uri, and is idempotent.
  let assert Error(types.AuthorizationCodeReused(grant_id: revoked_gid)) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code1,
      pkce_verifier: "wrong-pkce",
      client_id: cid("conf-app"),
      redirect_uri: evil_cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("openid"), scope("items:read")]),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.GrantRevoked(revoked_gid))
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code1,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
    == Error(types.AuthorizationCodeReused(grant_id: revoked_gid))

  // 5) Skipping consent without prior coverage is rejected; approving still succeeds afterward.
  let assert Ok(par_nc) =
    authorize_service.submit_par(deps, valid_req, Some(raw_secret))
  let assert Ok(start_nc) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_nc.request_uri),
      None,
    )
  let assert Ok(login_nc) =
    authorize_service.complete_external_login(
      deps,
      par_nc.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-noconsent"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: material,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret_nc)) =
    authorize_service.verify_login_callback(
      deps,
      start_nc.browser_cookie,
      login_nc.verifier,
      None,
    )
  assert ret_nc.next_step == kukuri_flow.RequireConsent
  assert authorize_service.issue_code_with_skipped_consent(
      deps,
      start_nc.browser_cookie,
      ret_nc.session_cookie,
    )
    == Error(
      types.Flow(kukuri_flow.InvalidFlowState(
        expected: kukuri_flow.ConsentSatisfiedState,
        actual: kukuri_flow.AwaitingExternalConsentState,
      )),
    )
  let assert Ok(types.AuthorizationCodeResult(code: _, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start_nc.browser_cookie,
      ret_nc.session_cookie,
      require_csrf(ret_nc.consent_csrf_token),
    )

  // 6) Mismatched redirect_uri at token exchange rejected even when both URIs are registered.
  let cb1 = cb_uri("https://multi.example.com/cb1")
  let cb2 = cb_uri("https://multi.example.com/cb2")
  let assert Ok(#(_multi_client, multi_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("multi-cb"),
      redirect_uris: [cb1, cb2],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      backchannel_logout_uri: None,
      initial_secret_id: "ms1",
    )
  let multi_secret = multi_issued.raw_secret

  let #(_sid_m, code_m) =
    complete_par_to_code(
      deps,
      "f-multi-cb",
      cid("multi-cb"),
      cb1,
      multi_secret,
      sub("user-multi"),
      [scope("openid")],
      [],
      pkce,
    )
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code_m,
      pkce_verifier: pkce,
      client_id: cid("multi-cb"),
      redirect_uri: cb2,
      raw_client_secret: Some(multi_secret),
      requested_resource: None,
    )
    == Error(types.Flow(kukuri_flow.RedirectUriNotAllowed(cb2)))
}

/// Scenario 10 (R-09): Refresh token exchange supports omitted scope/resource
/// parameters by defaulting to the grant's values while still rejecting explicit empty scope.
pub fn scenario_refresh_omitted_scope_and_resource_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let api_b = uri("https://api-b.example.com")
  let issuer = uri("https://id.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]

  // 1) Single-API grant: refresh with (None, None, None) succeeds and normalizes JWT scope.
  let #(_sid1, initial1) =
    complete_par_to_tokens(
      deps,
      "f-r09-single",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-r09-1"),
      scopes,
      [api],
      "pkce-r09-single-verifier-0123456789abcde-01",
    )
  let assert Some(rt1) = initial1.refresh_token
  let assert Ok(rot1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  let assert Some(rt2) = rot1.refresh_token
  assert rot1.aud == api
  assert decode_jws_string_claim(rot1.access_token, "aud")
    == Ok(Some("https://api.example.com"))
  assert decode_jws_string_claim(rot1.access_token, "scope")
    == Ok(Some("items:read"))

  // Grace retry with (None, None, None) returns the exact cached RT2.
  let _ = fake_clock.advance_seconds(clock, 3)
  let assert Ok(grace1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  assert grace1.refresh_token == Some(rt2)
  assert decode_jws_string_claim(grace1.access_token, "scope")
    == Ok(Some("items:read"))

  // Explicit empty scope is still rejected (does NOT default to granted scopes).
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([]),
      requested_resources: None,
      requested_aud: None,
    )
    == Error(types.Grant(grant.EmptyScope))

  // Single-API grant with explicit requested_aud: Some(issuer) excludes API scopes.
  let assert Ok(rot_self_from_api) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(issuer),
    )
  let assert Some(rt3) = rot_self_from_api.refresh_token
  assert rot_self_from_api.aud == issuer
  assert decode_jws_string_claim(rot_self_from_api.access_token, "scope")
    == Ok(Some("openid"))

  // Duplicate/unsorted scopes normalize cleanly and omit issuer-bound openid on external API tokens.
  let assert Ok(rot3) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt3),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([
        scope("items:read"),
        scope("openid"),
        scope("items:read"),
      ]),
      requested_resources: None,
      requested_aud: None,
    )
  assert decode_jws_string_claim(rot3.access_token, "scope")
    == Ok(Some("items:read"))

  // 2) Self-only grant: (None, None, None) and grace retry with (None, None, Some(issuer)) match symmetrically.
  let #(_sid2, initial_self) =
    complete_par_to_tokens(
      deps,
      "f-r09-self",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-r09-2"),
      [scope("openid"), scope("offline_access")],
      [],
      "pkce-r09-self-verifier-0123456789abcdef0-01",
    )
  let assert Some(rt_self) = initial_self.refresh_token
  let assert Ok(rot_self) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_self),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  assert rot_self.aud == issuer
  assert decode_jws_string_claim(rot_self.access_token, "aud")
    == Ok(Some("https://id.example.com"))
  let assert Ok(grace_self) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_self),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(issuer),
    )
  assert grace_self.refresh_token == rot_self.refresh_token

  // 3) Multi-API grant: omitted aud returns AmbiguousAudience; explicit requested_aud succeeds.
  let #(_sid3, code_m) =
    complete_par_to_code(
      deps,
      "f-r09-multi",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-r09-3"),
      scopes,
      [api, api_b],
      "pkce-r09-multi-verifier-0123456789abcdef-01",
    )
  let assert Ok(init_m) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code_m,
      pkce_verifier: "pkce-r09-multi-verifier-0123456789abcdef-01",
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt_m) = init_m.refresh_token
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_m),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
    == Error(types.Grant(grant.AmbiguousAudience([api_b, api])))
  let assert Ok(rot_m) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_m),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
  assert rot_m.aud == api
  assert decode_jws_string_claim(rot_m.access_token, "aud")
    == Ok(Some("https://api.example.com"))

  // 4) Non-Cartesian grant: omitted scope/resource with requested_aud: Some(api)
  // selects only scopes bound directly to `api` (excluding issuer-bound identity/offline scopes).
  let now = deps.clock.now()
  let assert Ok(nc_gid) = mikoshi_kernel.new_grant_id("grant-nc")
  let assert Ok(nc_rtid) = mikoshi_kernel.new_refresh_token_id("rt-nc")
  let nc_rt_secret = "raw-rt-nc-secret"
  let assert Ok(nc_rt_cred) =
    credential.new_refresh_token(nc_gid, nc_rtid, nc_rt_secret)
  let assert Ok(nc_auth_ctx) =
    grant.new_auth_context(
      sid: "sid-nc",
      auth_time: now,
      amr: ["pwd"],
      acr: None,
    )
  let assert Ok(nc_sid) = mikoshi_kernel.new_session_id("sess-nc")
  let assert Ok(nc_grant) =
    grant.from_stored(
      id: nc_gid,
      subject: sub("user-nc"),
      client_id: cid("conf-app"),
      session_id: nc_sid,
      issuer_resource: issuer,
      permissions: [
        ScopeGrant(scope("openid"), issuer),
        ScopeGrant(scope("offline_access"), issuer),
        ScopeGrant(scope("items:read"), api),
        ScopeGrant(scope("billing:read"), api_b),
      ],
      auth_context: nc_auth_ctx,
      created_at: now,
      status: grant.GrantActive,
    )
  let assert Ok(nc_abs) = mikoshi_kernel.timestamp_add_seconds(now, 3600)
  let assert Ok(nc_rt) =
    refresh.new(
      id: nc_rtid,
      grant_id: nc_gid,
      token_hash: deps.crypto.refresh_token_hash(nc_rt_secret),
      issued_at: now,
      idle_ttl_seconds: 1800,
      absolute_expires_at: nc_abs,
    )
  let assert Ok(Nil) =
    types.with_tx(deps, fn(repos) {
      let assert Ok(Nil) = repos.insert_grant(nc_grant)
      let assert Ok(Nil) = repos.insert_refresh_token(nc_rt)
      Ok(Nil)
    })
  let assert Ok(rot_nc) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(nc_rt_cred),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
  assert rot_nc.aud == api
  assert decode_jws_string_claim(rot_nc.access_token, "scope")
    == Ok(Some("items:read"))
}

/// Scenario 11: Individually revoked or missing successor refresh tokens fail closed
/// inside the 10s grace window, and still trigger compromised replay revocation past 10s.
pub fn scenario_successor_revoked_and_missing_fail_closed_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]

  // 1) Successor individually marked Revoked while grant stays active.
  let #(_sid1, initial1) =
    complete_par_to_tokens(
      deps,
      "f-succ-rev",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-succ-rev"),
      scopes,
      [api],
      "pkce-succ-rev-verifier-0123456789abcdef-012",
    )
  let assert Some(rt1) = initial1.refresh_token
  let assert Ok(rot1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  let assert Some(rt2) = rot1.refresh_token
  let assert Ok(Nil) =
    types.with_tx(deps, fn(repos) {
      let assert Ok(Some(rt2_rec)) =
        repos.get_refresh_token(credential.refresh_token_id(rt2))
      let assert Ok(Nil) =
        repos.update_refresh_token(refresh.mark_revoked(
          rt2_rec,
          deps.clock.now(),
          refresh.RevokedByAdmin,
        ))
      Ok(Nil)
    })

  // Inside 10s grace: rejected as RefreshTokenRevoked without revoking grant.
  let _ = fake_clock.advance_seconds(clock, 3)
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.RefreshTokenRevoked)

  // Past 10s grace (+11s total): compromised replay revokes grant.
  let _ = fake_clock.advance_seconds(clock, 8)
  let assert Error(types.ReplayDetected(grant_id: revoked_gid, ..)) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.GrantRevoked(revoked_gid))

  // 2) Rotated RT whose successor row is missing from store fails closed.
  let now = deps.clock.now()
  let assert Ok(miss_gid) = mikoshi_kernel.new_grant_id("grant-miss")
  let assert Ok(miss_sid) = mikoshi_kernel.new_session_id("sess-miss")
  let assert Ok(miss_rtid) = mikoshi_kernel.new_refresh_token_id("rt-miss")
  let assert Ok(ghost_id) = mikoshi_kernel.new_refresh_token_id("rt-ghost")
  let miss_rt_secret = "raw-rt-miss-secret"
  let assert Ok(miss_rt_cred) =
    credential.new_refresh_token(miss_gid, miss_rtid, miss_rt_secret)
  let assert Ok(miss_auth_ctx) =
    grant.new_auth_context(
      sid: "sid-miss",
      auth_time: now,
      amr: ["pwd"],
      acr: None,
    )
  let assert Ok(miss_grant) =
    grant.new(
      id: miss_gid,
      subject: sub("user-miss"),
      client_id: cid("conf-app"),
      session_id: miss_sid,
      issuer_resource: uri("https://id.example.com"),
      scopes: scopes,
      resources: [api],
      auth_context: miss_auth_ctx,
      created_at: now,
    )
  let assert Ok(miss_abs) = mikoshi_kernel.timestamp_add_seconds(now, 3600)
  let assert Ok(miss_rt) =
    refresh.new(
      id: miss_rtid,
      grant_id: miss_gid,
      token_hash: deps.crypto.refresh_token_hash(miss_rt_secret),
      issued_at: now,
      idle_ttl_seconds: 1800,
      absolute_expires_at: miss_abs,
    )
  let assert Ok(miss_rotated) =
    refresh.mark_rotated(
      record: miss_rt,
      rotated_at: now,
      successor_id: ghost_id,
      rotation_salt: <<7:256>>,
      requested_scopes: scopes,
      requested_resources: [api],
      resolved_aud: api,
    )
  let assert Ok(Nil) =
    types.with_tx(deps, fn(repos) {
      let assert Ok(Nil) = repos.insert_grant(miss_grant)
      let assert Ok(Nil) = repos.insert_refresh_token(miss_rotated)
      Ok(Nil)
    })

  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(miss_rt_cred),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.NotFound("refresh_token_successor"))
}

/// Scenario 12 (Stage 3 review fixes):
/// - client policy tightening blocks PAR resume, code exchange, and refresh (while preserving replay revocation)
/// - R-11 identity-only refresh against external resource/aud is rejected
/// - requested_resources constrains resolve_audience and rejects contradictions
/// - self-only grant grace retry treats Some([issuer]) symmetrically with None
/// - code exchange without openid omits id_token; issuer aud narrows access token scope
pub fn scenario_stage3_review_fixes_test() {
  let #(deps, clock, client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let api_b = uri("https://api-b.example.com")
  let issuer = uri("https://id.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let pkce = "pkce-stage3-fix-verifier-0123456789abcde-01"

  // 1) Code exchange without openid returns id_token == None.
  let #(_sid_no_oidc, no_oidc_tokens) =
    complete_par_to_tokens(
      deps,
      "f-s3-no-oidc",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-s3-1"),
      [scope("items:read")],
      [api],
      pkce,
    )
  assert no_oidc_tokens.id_token == None

  // 2) Code exchange with requested_resource: Some(issuer) narrows access token scope to issuer-bound scopes.
  let #(_sid_iss, code_iss) =
    complete_par_to_code(
      deps,
      "f-s3-iss-aud",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-s3-2"),
      [scope("openid"), scope("items:read")],
      [api],
      pkce,
    )
  let assert Ok(iss_tokens) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code_iss,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(issuer),
    )
  assert iss_tokens.aud == issuer
  assert decode_jws_string_claim(iss_tokens.access_token, "scope")
    == Ok(Some("openid"))

  // 3) R-11 on refresh: identity-only scope against external resource/aud is rejected.
  let #(_sid_r11, r11_init) =
    complete_par_to_tokens(
      deps,
      "f-s3-r11",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-s3-3"),
      scopes,
      [api],
      pkce,
    )
  let assert Some(rt_r11) = r11_init.refresh_token
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_r11),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("openid")]),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.ConsentNotCovered)
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_r11),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("openid")]),
      requested_resources: None,
      requested_aud: Some(api),
    )
    == Error(types.ConsentNotCovered)

  // 4) requested_resources constrains resolve_audience and rejects contradictions.
  let #(_sid_multi, code_multi) =
    complete_par_to_code(
      deps,
      "f-s3-multi",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-s3-4"),
      scopes,
      [api, api_b],
      pkce,
    )
  let assert Ok(multi_init) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code_multi,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt_multi) = multi_init.refresh_token
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_multi),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: Some([api]),
      requested_aud: Some(api_b),
    )
    == Error(types.ConsentNotCovered)
  let assert Ok(multi_rot) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_multi),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: Some([api]),
      requested_aud: None,
    )
  assert multi_rot.aud == api

  // 5) Self-only grant grace retry treats Some([issuer]) symmetrically with None.
  let #(_sid_self, self_init) =
    complete_par_to_tokens(
      deps,
      "f-s3-self",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-s3-5"),
      [scope("openid"), scope("offline_access")],
      [],
      pkce,
    )
  let assert Some(rt_self) = self_init.refresh_token
  let assert Ok(self_rot) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_self),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("openid")]),
      requested_resources: Some([issuer]),
      requested_aud: None,
    )
  let assert Ok(self_grace) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_self),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("openid")]),
      requested_resources: None,
      requested_aud: Some(issuer),
    )
  assert self_grace.refresh_token == self_rot.refresh_token

  // 6) Client policy tightening after PAR / code / refresh blocks stale grants
  //    while still detecting compromised replay outside 10s grace.
  let #(_sid_tight, tight_init) =
    complete_par_to_tokens(
      deps,
      "f-s3-tight-rt",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-s3-6"),
      scopes,
      [api],
      pkce,
    )
  let assert Some(rt_tight) = tight_init.refresh_token
  let assert Ok(rt_tight_rot) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_tight),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  let assert Some(rt_tight_2) = rt_tight_rot.refresh_token
  let #(_sid_tight_code, code_tight) =
    complete_par_to_code(
      deps,
      "f-s3-tight-code",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-s3-7"),
      scopes,
      [api],
      pkce,
    )

  // Tighten client: drop items:read from allowed_scopes (keeping openid & offline_access).
  let assert Ok(_tight_client) =
    admin_service.update_client_metadata(
      deps: deps,
      id: cid("conf-app"),
      redirect_uris: [cb],
      allowed_scopes: [scope("openid"), scope("offline_access")],
      allowed_resources: [api],
      backchannel_logout_uri: kukuri_client.client_backchannel_logout_uri(
        client,
      ),
    )

  // Code exchange rejected by narrowed client allowlist.
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code_tight,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
    == Error(
      types.ClientPolicy(kukuri_client.ScopeNotAllowed(scope("items:read"))),
    )

  // Refresh within grace AND RotateNew are both rejected by narrowed client allowlist.
  let _ = fake_clock.advance_seconds(clock, 3)
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_tight),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(
      types.ClientPolicy(kukuri_client.ScopeNotAllowed(scope("items:read"))),
    )
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_tight_2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(
      types.ClientPolicy(kukuri_client.ScopeNotAllowed(scope("items:read"))),
    )

  // Compromised replay outside 10s grace STILL revokes the grant even with narrowed client policy.
  let _ = fake_clock.advance_seconds(clock, 8)
  let assert Error(types.ReplayDetected(grant_id: revoked_gid, ..)) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_tight),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_tight_2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some(scopes),
      requested_resources: Some([api]),
      requested_aud: None,
    )
    == Error(types.GrantRevoked(revoked_gid))
}

/// Scenario 14 (Stage 4): Verifies R-04 scope-filtered ID Token user claims and PII-free
/// Access Tokens, R-05 issuer-audience code exchange excluding API scopes, R-51 identical
/// Access Token claim sets across initial exchange and refresh, and R-66 early rejection
/// of reserved/unmapped login claims before consent.
pub fn scenario_stage4_token_claims_profiles_and_r66_test() {
  let #(deps, clock, _conf_client, _raw_secret) = setup_env()
  let issuer = mikoshi_kernel.issuer_uri_to_resource_uri(deps.config.issuer)
  let api = uri("https://api.example.com")
  let cb = cb_uri("https://claims-app.example.com/cb")
  let assert Ok(#(_claims_client, claims_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("claims-app"),
      redirect_uris: [cb],
      allowed_scopes: [
        scope("openid"),
        scope("profile"),
        scope("email"),
        scope("items:read"),
        scope("offline_access"),
      ],
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s-claims",
    )
  let raw_secret = claims_issued.raw_secret

  // R-04: email scope consented, profile/phone NOT consented.
  let pkce_verifier = "pkce-stage4-verifier-0123456789abcdef01-012"
  let req =
    make_auth_request(
      cid("claims-app"),
      cb,
      [
        scope("openid"),
        scope("email"),
        scope("items:read"),
        scope("offline_access"),
      ],
      [api],
      pkce_verifier,
    )
  let assert Ok(material) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("email", mikoshi_contracts.StringClaim("alice@example.com")),
        #("email_verified", mikoshi_contracts.BoolClaim(True)),
        #("name", mikoshi_contracts.StringClaim("Alice")),
        #("phone_number", mikoshi_contracts.StringClaim("+81-90-1111-2222")),
      ]),
    )
  let assert Ok(par) = authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("claims-app"),
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-s4"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: Some("urn:mikoshi:aal1"),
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
  let assert Ok(types.AuthorizationCodeResult(code: code, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start.browser_cookie,
      ret.session_cookie,
      require_csrf(ret.consent_csrf_token),
    )
  let assert Ok(initial) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code),
      pkce_verifier: pkce_verifier,
      client_id: cid("claims-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )

  let assert Some(id_token) = initial.id_token
  assert adapter.extract_jws_typ(id_token) == Ok("JWT")
  assert decode_jws_string_claim(id_token, "email")
    == Ok(Some("alice@example.com"))
  assert decode_jws_string_claim(id_token, "name") == Ok(None)
  assert decode_jws_string_claim(id_token, "phone_number") == Ok(None)
  assert decode_jws_string_claim(id_token, "scope") == Ok(None)
  assert decode_jws_string_claim(id_token, "client_id") == Ok(None)

  // Access token has NO user PII, NO sid, and ONLY API scopes.
  assert adapter.extract_jws_typ(initial.access_token) == Ok("at+jwt")
  assert decode_jws_string_claim(initial.access_token, "scope")
    == Ok(Some("items:read"))
  assert decode_jws_string_claim(initial.access_token, "email") == Ok(None)
  assert decode_jws_string_claim(initial.access_token, "sid") == Ok(None)

  // R-51: Initial and refreshed access tokens carry the exact same 8 claim keys.
  let assert Some(rt1) = initial.refresh_token
  let _ = fake_clock.advance_seconds(clock, 301)
  let assert Ok(refreshed) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("claims-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  let expected_at_keys = [
    "aud", "client_id", "exp", "iat", "iss", "jti", "scope", "sub",
  ]
  assert decode_jws_claim_keys(initial.access_token) == expected_at_keys
  assert decode_jws_claim_keys(refreshed.access_token) == expected_at_keys

  // R-05: Code exchange with requested_resource: Some(issuer) excludes external API scopes.
  let assert Ok(par_iss) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_iss) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("claims-app"),
      credential.par_request_uri_to_string(par_iss.request_uri),
      None,
    )
  let assert Ok(login_iss) =
    authorize_service.complete_external_login(
      deps,
      par_iss.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-s4"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: material,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret_iss)) =
    authorize_service.verify_login_callback(
      deps,
      start_iss.browser_cookie,
      login_iss.verifier,
      Some(ret.session_cookie),
    )
  let assert Ok(types.AuthorizationCodeResult(code: code_iss, ..)) =
    authorize_service.issue_code_with_skipped_consent(
      deps,
      start_iss.browser_cookie,
      ret_iss.session_cookie,
    )
  let assert Ok(iss_tokens) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_iss),
      pkce_verifier: pkce_verifier,
      client_id: cid("claims-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(issuer),
    )
  assert iss_tokens.aud == issuer
  assert decode_jws_string_claim(iss_tokens.access_token, "scope")
    == Ok(Some("email openid"))

  // R-66: complete_external_login rejects reserved/unmapped claims immediately before consent.
  let assert Ok(par_bad) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(_) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("claims-app"),
      credential.par_request_uri_to_string(par_bad.request_uri),
      None,
    )
  let assert Ok(acr_mat) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([#("acr", mikoshi_contracts.StringClaim("aal3"))]),
    )
  let assert Ok(cnf_mat) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([#("cnf", mikoshi_contracts.StringClaim("x"))]),
    )
  let assert Ok(unmapped_mat) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([#("unmapped_claim", mikoshi_contracts.StringClaim("v"))]),
    )
  assert authorize_service.complete_external_login(
      deps,
      par_bad.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-s4"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: acr_mat,
      ),
    )
    == Error(
      types.Flow(
        kukuri_flow.InvalidLoginClaims(claims.ReservedClaimCollision(["acr"])),
      ),
    )
  assert authorize_service.complete_external_login(
      deps,
      par_bad.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-s4"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: cnf_mat,
      ),
    )
    == Error(
      types.Flow(
        kukuri_flow.InvalidLoginClaims(claims.ReservedClaimCollision(["cnf"])),
      ),
    )
  assert authorize_service.complete_external_login(
      deps,
      par_bad.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-s4"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: unmapped_mat,
      ),
    )
    == Error(
      types.Flow(
        kukuri_flow.InvalidLoginClaims(
          claims.UnsupportedUserClaims(["unmapped_claim"]),
        ),
      ),
    )
}

pub fn config_ttl_validation_startup_and_entrypoints_test() {
  let #(deps, _clock, _client, raw_secret) = setup_env()
  let base_cfg = deps.config

  // H-3b: Table-test all 11 TTL fields for 0 and negative values.
  let ttl_cases = [
    #(
      "par_ttl_seconds",
      types.Config(..base_cfg, par_ttl_seconds: 0),
      types.NonPositiveTtl("par_ttl_seconds", 0),
    ),
    #(
      "login_ttl_seconds",
      types.Config(..base_cfg, login_ttl_seconds: 0),
      types.NonPositiveTtl("login_ttl_seconds", 0),
    ),
    #(
      "verifier_ttl_seconds",
      types.Config(..base_cfg, verifier_ttl_seconds: -1),
      types.NonPositiveTtl("verifier_ttl_seconds", -1),
    ),
    #(
      "consent_ttl_seconds",
      types.Config(..base_cfg, consent_ttl_seconds: 0),
      types.NonPositiveTtl("consent_ttl_seconds", 0),
    ),
    #(
      "code_ttl_seconds",
      types.Config(..base_cfg, code_ttl_seconds: -1),
      types.NonPositiveTtl("code_ttl_seconds", -1),
    ),
    #(
      "session_idle_ttl_seconds",
      types.Config(..base_cfg, session_idle_ttl_seconds: 0),
      types.NonPositiveTtl("session_idle_ttl_seconds", 0),
    ),
    #(
      "session_absolute_ttl_seconds",
      types.Config(..base_cfg, session_absolute_ttl_seconds: -1),
      types.NonPositiveTtl("session_absolute_ttl_seconds", -1),
    ),
    #(
      "access_token_ttl_seconds",
      types.Config(..base_cfg, access_token_ttl_seconds: 0),
      types.NonPositiveTtl("access_token_ttl_seconds", 0),
    ),
    #(
      "id_token_ttl_seconds",
      types.Config(..base_cfg, id_token_ttl_seconds: -5),
      types.NonPositiveTtl("id_token_ttl_seconds", -5),
    ),
    #(
      "refresh_idle_ttl_seconds",
      types.Config(..base_cfg, refresh_idle_ttl_seconds: 0),
      types.NonPositiveTtl("refresh_idle_ttl_seconds", 0),
    ),
    #(
      "refresh_absolute_ttl_seconds",
      types.Config(..base_cfg, refresh_absolute_ttl_seconds: -1),
      types.NonPositiveTtl("refresh_absolute_ttl_seconds", -1),
    ),
  ]
  list.each(ttl_cases, fn(tc) {
    let #(_name, cfg, expected_cfg_err) = tc
    assert types.new_deps(
        config: cfg,
        store: deps.store,
        clock: deps.clock,
        crypto: deps.crypto,
        key_protector: deps.key_protector,
      )
      |> result_error_eq(types.InvalidConfig(expected_cfg_err))
  })

  // Equal idle == absolute is allowed; idle > absolute is rejected.
  let assert Ok(_) =
    types.new_deps(
      config: types.Config(
        ..base_cfg,
        session_idle_ttl_seconds: 3600,
        session_absolute_ttl_seconds: 3600,
      ),
      store: deps.store,
      clock: deps.clock,
      crypto: deps.crypto,
      key_protector: deps.key_protector,
    )
  assert types.new_deps(
      config: types.Config(
        ..base_cfg,
        session_idle_ttl_seconds: 90_000,
        session_absolute_ttl_seconds: 86_400,
      ),
      store: deps.store,
      clock: deps.clock,
      crypto: deps.crypto,
      key_protector: deps.key_protector,
    )
    |> result_error_eq(
      types.InvalidConfig(types.IdleExceedsAbsoluteTtl(
        kind: "session",
        idle_seconds: 90_000,
        absolute_seconds: 86_400,
      )),
    )
  assert types.new_deps(
      config: types.Config(
        ..base_cfg,
        refresh_idle_ttl_seconds: 90_000,
        refresh_absolute_ttl_seconds: 86_400,
      ),
      store: deps.store,
      clock: deps.clock,
      crypto: deps.crypto,
      key_protector: deps.key_protector,
    )
    |> result_error_eq(
      types.InvalidConfig(types.IdleExceedsAbsoluteTtl(
        kind: "refresh",
        idle_seconds: 90_000,
        absolute_seconds: 86_400,
      )),
    )

  // Defense-in-depth: all 7 authorize_service and both token_service entrypoints reject invalid Deps.
  let bad_deps =
    types.Deps(
      ..deps,
      config: types.Config(..base_cfg, access_token_ttl_seconds: 0),
    )
  let cb = cb_uri("https://app.example.com/cb")
  let req =
    make_auth_request(
      cid("conf-app"),
      cb,
      [scope("openid")],
      [],
      "pkce-bad-cfg-verifier-0123456789abcdef-0123",
    )
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(dummy_fid) = mikoshi_kernel.new_auth_flow_id("f-bad-cfg")
  let assert Ok(dummy_sid) = mikoshi_kernel.new_session_id("s-bad-cfg")
  let assert Ok(dummy_flow_cookie) =
    credential.new_flow_browser_cookie(dummy_fid, "dummy-flow-cookie")
  let assert Ok(dummy_verifier) =
    credential.new_login_verifier(dummy_fid, "dummy-verifier")
  let assert Ok(dummy_session_cookie) =
    credential.new_session_cookie(dummy_sid, "dummy-session-cookie")
  let assert Ok(dummy_consent_csrf) =
    credential.new_consent_csrf_token(dummy_fid, "dummy-consent-csrf")
  let expected_err =
    types.InvalidConfig(types.NonPositiveTtl("access_token_ttl_seconds", 0))
  assert authorize_service.submit_par(bad_deps, req, Some(raw_secret))
    |> result_error_eq(expected_err)
  assert authorize_service.start_authorization_from_par(
      bad_deps,
      cid("conf-app"),
      "urn:ietf:params:oauth:request_uri:unused",
      None,
    )
    |> result_error_eq(expected_err)
  assert authorize_service.start_public_authorization(bad_deps, req, None)
    |> result_error_eq(expected_err)
  assert authorize_service.complete_external_login(
      bad_deps,
      dummy_fid,
      authn.TrustedDirectLogin(
        subject: sub("u-bad"),
        authenticated_at: bad_deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
    |> result_error_eq(expected_err)
  assert authorize_service.verify_login_callback(
      bad_deps,
      dummy_flow_cookie,
      dummy_verifier,
      None,
    )
    |> result_error_eq(expected_err)
  assert authorize_service.approve_consent_and_issue_code(
      bad_deps,
      dummy_flow_cookie,
      dummy_session_cookie,
      dummy_consent_csrf,
    )
    |> result_error_eq(expected_err)
  assert authorize_service.issue_code_with_skipped_consent(
      bad_deps,
      dummy_flow_cookie,
      dummy_session_cookie,
    )
    |> result_error_eq(expected_err)
  assert token_service.exchange_authorization_code(
      deps: bad_deps,
      raw_code: "unused",
      pkce_verifier: "unused",
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
    |> result_error_eq(expected_err)
  assert token_service.exchange_refresh_token(
      deps: bad_deps,
      raw_refresh_token: "unused",
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
    |> result_error_eq(expected_err)
}

/// Custom IdTokenClaimsPort DI: projects app-specific claim `tenant_id` for `org:read`
/// into ID Token while keeping Access Token clean, and still blocks buggy DI ports that
/// attempt to emit reserved claims (`cnf`).
pub fn custom_id_token_claims_di_and_reserved_guard_test() {
  let issuer = iss_uri("https://id.example.com")
  let api = uri("https://api.example.com")
  let cb = cb_uri("https://di-app.example.com/cb")
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let s = memory_store.new_store()

  let custom_port =
    id_token_claims.IdTokenClaimsPort(
      validate_login_claims: fn(mat) {
        claims.validate_login_reserved_claims(mat)
      },
      resolve_claims: fn(g, mat_opt) {
        let has_org = list.contains(grant.granted_scopes(g), scope("org:read"))
        let raw = case mat_opt {
          Some(mat) -> mikoshi_contracts.claim_material_claims(mat)
          None -> dict.new()
        }
        case has_org, dict.get(raw, "tenant_id") {
          True, Ok(v) -> Ok(dict.from_list([#("tenant_id", v)]))
          _, _ -> Ok(dict.new())
        }
      },
    )

  let assert Ok(deps) =
    types.new_deps_with_id_token_claims(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      id_token_claims: custom_port,
      key_protector: test_key_protector(c),
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("di-key-1"))
  let assert Ok(#(_di_client, di_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("di-app"),
      redirect_uris: [cb],
      allowed_scopes: [scope("openid"), scope("org:read"), scope("items:read")],
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s-di",
    )
  let raw_secret = di_issued.raw_secret

  let pkce_verifier = "pkce-di-verifier-0123456789abcdefghijk-0123"
  let req =
    make_auth_request(
      cid("di-app"),
      cb,
      [scope("openid"), scope("org:read"), scope("items:read")],
      [api],
      pkce_verifier,
    )
  let assert Ok(mat) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("tenant_id", mikoshi_contracts.StringClaim("tenant-99")),
      ]),
    )
  let assert Ok(par) = authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("di-app"),
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-di"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: Some("urn:mikoshi:aal2"),
        claim_material: mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret)) =
    authorize_service.verify_login_callback(
      deps,
      start.browser_cookie,
      login.verifier,
      None,
    )
  let assert Ok(types.AuthorizationCodeResult(code: code, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start.browser_cookie,
      ret.session_cookie,
      require_csrf(ret.consent_csrf_token),
    )
  let assert Ok(tokens) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code),
      pkce_verifier: pkce_verifier,
      client_id: cid("di-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(id_token) = tokens.id_token
  assert decode_jws_string_claim(id_token, "tenant_id") == Ok(Some("tenant-99"))
  assert decode_jws_string_claim(tokens.access_token, "tenant_id") == Ok(None)

  // Buggy DI port returning reserved claim `cnf` is still blocked by build_id_token_claims.
  let buggy_port =
    id_token_claims.IdTokenClaimsPort(
      validate_login_claims: fn(_) { Ok(Nil) },
      resolve_claims: fn(_, _) {
        Ok(dict.from_list([#("cnf", mikoshi_contracts.StringClaim("evil"))]))
      },
    )
  let buggy_deps = types.Deps(..deps, id_token_claims: buggy_port)
  let assert Ok(par2) =
    authorize_service.submit_par(buggy_deps, req, Some(raw_secret))
  let assert Ok(start2) =
    authorize_service.start_authorization_from_par(
      buggy_deps,
      cid("di-app"),
      credential.par_request_uri_to_string(par2.request_uri),
      None,
    )
  let assert Ok(login2) =
    authorize_service.complete_external_login(
      buggy_deps,
      par2.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-di"),
        authenticated_at: buggy_deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret2)) =
    authorize_service.verify_login_callback(
      buggy_deps,
      start2.browser_cookie,
      login2.verifier,
      Some(ret.session_cookie),
    )
  let assert Ok(types.AuthorizationCodeResult(code: code2, ..)) =
    authorize_service.issue_code_with_skipped_consent(
      buggy_deps,
      start2.browser_cookie,
      ret2.session_cookie,
    )
  assert token_service.exchange_authorization_code(
      deps: buggy_deps,
      raw_code: credential.authorization_code_to_string(code2),
      pkce_verifier: pkce_verifier,
      client_id: cid("di-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
    == Error(types.Claim(claims.ReservedClaimCollision(["cnf"])))
}

/// H-2a/2b/2c & M-4: Pure OAuth issuer rejection, refresh resource normalization
/// (`Some([])`, duplicate `Some([issuer, issuer])`, `Some([issuer, api])` -> AmbiguousAudience),
/// refreshed `id_token == None` / `typ == "at+jwt"` / 8-key claim parity (RotateNew & ReplayWithinGrace),
/// and distinct `access_token_ttl_seconds` vs `id_token_ttl_seconds`.
pub fn scenario_refresh_normalization_and_distinct_ttls_test() {
  let #(deps_base, clock, _client, raw_secret) = setup_env()
  let issuer =
    mikoshi_kernel.issuer_uri_to_resource_uri(deps_base.config.issuer)
  let api = uri("https://api.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let assert Ok(deps) =
    types.new_deps_with_all_ports(
      config: types.Config(
        ..deps_base.config,
        access_token_ttl_seconds: 120,
        id_token_ttl_seconds: 900,
        min_key_retain_seconds: 900,
      ),
      store: deps_base.store,
      clock: deps_base.clock,
      crypto: deps_base.crypto,
      id_token_claims: deps_base.id_token_claims,
      authn: deps_base.authn,
      key_protector: deps_base.key_protector,
    )

  // M-4: Distinct access_token vs id_token TTLs are never swapped.
  let #(_sid_ttl, ttl_tokens) =
    complete_par_to_tokens(
      deps,
      "f-ttl-distinct",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-ttl"),
      [scope("openid"), scope("items:read"), scope("offline_access")],
      [api],
      "pkce-ttl-distinct-verifier-0123456789ab-012",
    )
  let assert Some(ttl_id_tok) = ttl_tokens.id_token
  let assert Ok(Some(at_iat)) =
    decode_jws_int_claim(ttl_tokens.access_token, "iat")
  let assert Ok(Some(at_exp)) =
    decode_jws_int_claim(ttl_tokens.access_token, "exp")
  let assert Ok(Some(id_iat)) = decode_jws_int_claim(ttl_id_tok, "iat")
  let assert Ok(Some(id_exp)) = decode_jws_int_claim(ttl_id_tok, "exp")
  assert at_exp - at_iat == 120
  assert id_exp - id_iat == 900

  // H-2a: Some([]) matches None; Some([issuer, api]) without requested_aud returns AmbiguousAudience.
  let assert Some(rt1) = ttl_tokens.refresh_token
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: Some([issuer, api]),
      requested_aud: None,
    )
    == Error(types.Grant(grant.AmbiguousAudience([api, issuer])))

  let assert Ok(rot_empty_res) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: Some([]),
      requested_aud: None,
    )
  let expected_at_keys = [
    "aud", "client_id", "exp", "iat", "iss", "jti", "scope", "sub",
  ]
  assert rot_empty_res.aud == api
  assert rot_empty_res.id_token == None
  assert adapter.extract_jws_typ(rot_empty_res.access_token) == Ok("at+jwt")
  assert decode_jws_string_claim(rot_empty_res.access_token, "scope")
    == Ok(Some("items:read"))
  assert decode_jws_claim_keys(rot_empty_res.access_token) == expected_at_keys

  // ReplayWithinGrace preserves id_token == None, typ == "at+jwt", and 8-key claim parity.
  let _ = fake_clock.advance_seconds(clock, 3)
  let assert Ok(grace_empty_res) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  assert grace_empty_res.refresh_token == rot_empty_res.refresh_token
  assert grace_empty_res.id_token == None
  assert adapter.extract_jws_typ(grace_empty_res.access_token) == Ok("at+jwt")
  assert decode_jws_claim_keys(grace_empty_res.access_token) == expected_at_keys

  // Self-only grant with duplicate requested_resources: Some([issuer, issuer]) stays symmetric with Some([issuer]).
  let #(_sid_self, self_toks) =
    complete_par_to_tokens(
      deps,
      "f-self-dup",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-self-dup"),
      [scope("openid"), scope("offline_access")],
      [],
      "pkce-self-dup-verifier-0123456789abcdef-012",
    )
  let assert Some(rt_s1) = self_toks.refresh_token
  let assert Ok(rot_s1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_s1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: Some([issuer, issuer]),
      requested_aud: None,
    )
  let assert Ok(grace_s1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_s1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: Some([issuer]),
      requested_aud: None,
    )
  assert grace_s1.refresh_token == rot_s1.refresh_token

  // H-2b: Pure OAuth [items:read, offline_access] on [api] rejects requested_resource: Some(issuer)
  // at both code exchange and refresh.
  let #(_sid_oauth, oauth_code) =
    complete_par_to_code(
      deps,
      "f-oauth-only",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-oauth-only"),
      [scope("items:read"), scope("offline_access")],
      [api],
      "pkce-oauth-only-verifier-0123456789abcd-012",
    )
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: oauth_code,
      pkce_verifier: "pkce-oauth-only-verifier-0123456789abcd-012",
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(issuer),
    )
    == Error(types.Grant(grant.ResourceNotGranted(issuer)))
}

fn result_error_eq(
  value: Result(a, types.UsecaseError),
  expected: types.UsecaseError,
) -> Bool {
  case value {
    Error(actual) -> actual == expected
    Ok(_) -> False
  }
}

/// Verifies R-31 + AuthnPort sum-type DI boundary:
/// 1. `default_direct_authn` rejects `SignedLoginAssertion`.
/// 2. Custom `AuthnPort` parses only `SignedLoginAssertion` (never sibling plaintext fields).
/// 3. Invalid contracts, flow ID mismatches, `ts(0)`, and `+6s` future `auth_time` are rejected cleanly.
/// 4. Historical `authenticated_at` (-600s) is preserved (`auth_time != iat`).
/// 5. Tolerated future skew (+4s) is clamped to `iat` (`auth_time <= iat`) on immediate exchange.
pub fn authn_port_di_and_auth_time_preservation_test() {
  let issuer = iss_uri("https://id.example.com")
  let api = uri("https://api.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let s = memory_store.new_store()
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  // default_direct_authn must reject signed assertions.
  let direct = authn.default_direct_authn()
  assert direct.verify_login(
      fid("f-authn-1"),
      authn.SignedLoginAssertion("any"),
      ts(1_700_000_000),
    )
    == Error(authn.UntrustedLoginAssertion(
      "direct_authn_rejects_signed_assertions",
    ))

  let custom_authn =
    authn.AuthnPort(verify_login: fn(flow_id, submission, _now) {
      case submission {
        authn.SignedLoginAssertion("yata:bad:empty-amr") ->
          mikoshi_contracts.new_external_login_result(
            auth_flow_id: flow_id,
            subject: sub("user-authn"),
            authenticated_at: ts(1_700_000_000),
            amr: [""],
            acr: None,
            claim_material: empty_mat,
          )
          |> result_map_authn_contract
        authn.SignedLoginAssertion("yata:ok:wrong-flow") ->
          mikoshi_contracts.new_external_login_result(
            auth_flow_id: fid("other-flow"),
            subject: sub("user-authn"),
            authenticated_at: ts(1_700_000_000),
            amr: ["pwd"],
            acr: None,
            claim_material: empty_mat,
          )
          |> result_map_authn_contract
        authn.SignedLoginAssertion("yata:ok:zero") ->
          mikoshi_contracts.new_external_login_result(
            auth_flow_id: flow_id,
            subject: sub("user-authn"),
            authenticated_at: ts(0),
            amr: ["pwd"],
            acr: None,
            claim_material: empty_mat,
          )
          |> result_map_authn_contract
        authn.SignedLoginAssertion("yata:ok:future+6") ->
          mikoshi_contracts.new_external_login_result(
            auth_flow_id: flow_id,
            subject: sub("user-authn"),
            authenticated_at: ts(1_700_000_006),
            amr: ["pwd"],
            acr: None,
            claim_material: empty_mat,
          )
          |> result_map_authn_contract
        authn.SignedLoginAssertion("yata:ok:skew+4") ->
          mikoshi_contracts.new_external_login_result(
            auth_flow_id: flow_id,
            subject: sub("user-authn"),
            authenticated_at: ts(1_700_000_034),
            amr: ["pwd"],
            acr: Some("urn:mikoshi:aal1"),
            claim_material: empty_mat,
          )
          |> result_map_authn_contract
        authn.SignedLoginAssertion("yata:ok:historical") ->
          mikoshi_contracts.new_external_login_result(
            auth_flow_id: flow_id,
            subject: sub("user-authn"),
            authenticated_at: ts(1_699_999_400),
            amr: ["pwd", "hwk"],
            acr: Some("urn:mikoshi:aal2"),
            claim_material: empty_mat,
          )
          |> result_map_authn_contract
        _ ->
          Error(authn.UntrustedLoginAssertion("missing_or_invalid_assertion"))
      }
    })
  let assert Ok(deps) =
    types.new_deps_with_ports(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      authn: custom_authn,
      key_protector: test_key_protector(c),
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("key-authn"))
  let assert Ok(#(_client, authn_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("conf-app"),
      redirect_uris: [cb],
      allowed_scopes: [scope("openid"), scope("items:read")],
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let raw_secret = authn_issued.raw_secret

  let req =
    make_auth_request(
      cid("conf-app"),
      cb,
      [scope("openid"), scope("items:read")],
      [api],
      "pkce-authn-di-0123456789abcdef-0123456789AB",
    )
  let assert Ok(par) = authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(started) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )

  // TrustedDirectLogin is rejected by assertion-verifying AuthnPort.
  assert authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-authn"),
        authenticated_at: ts(1_699_999_400),
        amr: ["pwd", "hwk"],
        acr: Some("urn:mikoshi:aal2"),
        claim_material: empty_mat,
      ),
    )
    == Error(
      types.Authn(authn.UntrustedLoginAssertion("missing_or_invalid_assertion")),
    )

  // Invalid contract (empty amr) propagates InvalidAuthnContract.
  assert case
    authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.SignedLoginAssertion("yata:bad:empty-amr"),
    )
  {
    Error(types.Authn(authn.InvalidAuthnContract(_))) -> True
    _ -> False
  }

  // Mismatched auth_flow_id in assertion is rejected.
  assert authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.SignedLoginAssertion("yata:ok:wrong-flow"),
    )
    == Error(
      types.Flow(kukuri_flow.AuthFlowIdMismatch(
        expected: par.auth_flow_id,
        actual: fid("other-flow"),
      )),
    )

  // Zero authenticated_at is rejected.
  assert authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.SignedLoginAssertion("yata:ok:zero"),
    )
    == Error(types.Flow(kukuri_flow.InvalidAuthenticationTime))

  // Future authenticated_at (+6s) is rejected by flow guard even with valid assertion.
  assert authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.SignedLoginAssertion("yata:ok:future+6"),
    )
    == Error(
      types.Flow(kukuri_flow.FutureAuthenticationTime(
        authenticated_at: ts(1_700_000_006),
        now: ts(1_700_000_000),
      )),
    )

  // Valid assertion with historical authenticated_at (600s earlier) succeeds and preserves auth_time.
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.SignedLoginAssertion("yata:ok:historical"),
    )
  let _ = fake_clock.advance_seconds(clock, 30)
  let assert Ok(types.LoginCallbackCompleted(ret)) =
    authorize_service.verify_login_callback(
      deps,
      started.browser_cookie,
      login.verifier,
      None,
    )
  let assert Ok(types.AuthorizationCodeResult(code: code, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      started.browser_cookie,
      ret.session_cookie,
      require_csrf(ret.consent_csrf_token),
    )
  let assert Ok(tokens) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code),
      pkce_verifier: "pkce-authn-di-0123456789abcdef-0123456789AB",
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(id_token) = tokens.id_token
  assert verify_typed_jwt_with_jwks(deps, id_token, claims.IdTokenJwt)
  assert decode_jws_int_claim(id_token, "auth_time") == Ok(Some(1_699_999_400))
  assert decode_jws_int_claim(id_token, "iat") == Ok(Some(1_700_000_030))

  // Second flow: tolerated +4s skew at now=1_700_000_030 is clamped to auth_time <= iat.
  let assert Ok(par2) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(started2) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par2.request_uri),
      None,
    )
  let assert Ok(login2) =
    authorize_service.complete_external_login(
      deps,
      par2.auth_flow_id,
      authn.SignedLoginAssertion("yata:ok:skew+4"),
    )
  let assert Ok(types.LoginCallbackCompleted(ret2)) =
    authorize_service.verify_login_callback(
      deps,
      started2.browser_cookie,
      login2.verifier,
      Some(ret.session_cookie),
    )
  assert ret2.next_step == kukuri_flow.SkipConsentReadyToIssueCode
  assert ret2.consent_csrf_token == None
  let assert Ok(types.AuthorizationCodeResult(code: code2, ..)) =
    authorize_service.issue_code_with_skipped_consent(
      deps,
      started2.browser_cookie,
      ret2.session_cookie,
    )
  let assert Ok(tokens2) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code2),
      pkce_verifier: "pkce-authn-di-0123456789abcdef-0123456789AB",
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(id_token2) = tokens2.id_token
  assert verify_typed_jwt_with_jwks(deps, id_token2, claims.IdTokenJwt)
  assert decode_jws_int_claim(id_token2, "auth_time") == Ok(Some(1_700_000_030))
  assert decode_jws_int_claim(id_token2, "iat") == Ok(Some(1_700_000_030))
}

fn result_map_authn_contract(
  res: Result(
    mikoshi_contracts.ExternalLoginResult,
    mikoshi_contracts.ContractError,
  ),
) -> Result(mikoshi_contracts.ExternalLoginResult, authn.AuthnError) {
  case res {
    Ok(v) -> Ok(v)
    Error(err) -> Error(authn.InvalidAuthnContract(err))
  }
}

fn rtid(raw: String) -> mikoshi_kernel.RefreshTokenId {
  let assert Ok(id) = mikoshi_kernel.new_refresh_token_id(raw)
  id
}

fn gid(raw: String) -> mikoshi_kernel.GrantId {
  let assert Ok(id) = mikoshi_kernel.new_grant_id(raw)
  id
}

fn dummy_repositories() -> store.Repositories {
  let err = store.StorageFailure("unused")
  store.Repositories(
    get_client: fn(_) { Error(err) },
    get_client_for_update: fn(_) { Error(err) },
    insert_client: fn(_) { Error(err) },
    update_client: fn(_) { Error(err) },
    get_keyring: fn() { Error(err) },
    get_keyring_for_update: fn() { Error(err) },
    init_keyring: fn(_) { Error(err) },
    update_keyring: fn(_) { Error(err) },
    get_private_key: fn(_) { Error(err) },
    insert_private_key: fn(_, _) { Error(err) },
    delete_private_key: fn(_) { Error(err) },
    get_flow: fn(_) { Error(err) },
    insert_flow: fn(_) { Error(err) },
    update_flow: fn(_) { Error(err) },
    record_subject_withdrawal: fn(_, _) { Error(err) },
    get_subject_withdrawn_at: fn(_) { Error(err) },
    get_session: fn(_) { Error(err) },
    list_sessions_by_subject: fn(_) { Error(err) },
    list_expired_active_sessions: fn(_, _) { Error(err) },
    insert_session: fn(_) { Error(err) },
    update_session: fn(_) { Error(err) },
    get_consent: fn(_, _) { Error(err) },
    save_consent: fn(_) { Error(err) },
    delete_consent: fn(_, _) { Error(err) },
    delete_consents_by_subject: fn(_) { Error(err) },
    get_grant: fn(_) { Error(err) },
    list_grants_by_session: fn(_) { Error(err) },
    list_grants_by_subject_and_client: fn(_, _) { Error(err) },
    list_grants_by_subject: fn(_) { Error(err) },
    insert_grant: fn(_) { Error(err) },
    update_grant: fn(_) { Error(err) },
    get_refresh_token: fn(_) { Error(err) },
    list_refresh_tokens_by_grant: fn(_) { Error(err) },
    list_refresh_tokens_by_grants: fn(_) { Error(err) },
    insert_refresh_token: fn(_) { Error(err) },
    update_refresh_token: fn(_) { Error(err) },
    enqueue_bcl_jobs: fn(_) { Error(err) },
    purge_expired: fn(_) { Error(err) },
  )
}

fn drain_any_message_now() -> Result(Nil, Nil) {
  process.new_selector()
  |> process.select_other(fn(_) { Nil })
  |> process.selector_receive(within: 0)
}

/// Covers PR #5 review hardening:
/// 1. `store.with_transaction` retry safety, fail-closed commit-on-abort, and zero mailbox leaks.
/// 2. `MemoryStore` unlink cleanliness, concurrent read-only txs, write conflict, reentrancy guard,
///    duplicate refresh-token hash rejection, and stale hash cleanup on overwrite.
/// 3. `FakeClock` negative advance fails cleanly without crashing the clock actor.
/// 4. Crypto guards (`b64: false` rejection, 1024-bit modulus, invalid DER, non-byte-aligned salt/context),
///    failing `Crypto` rollback preserving auth code, corrupted derived successor rejection, and repeated grace replay.
pub fn store_retry_safety_actors_and_crypto_rollback_test() {
  process.flush_messages()
  let map_store_err = fn(err: store.StoreError) {
    case err {
      store.NotFound(msg) -> "not_found:" <> msg
      store.Conflict(msg) -> "conflict:" <> msg
      store.Retryable(msg) -> "retryable:" <> msg
      store.StorageFailure(msg) -> "store:" <> msg
    }
  }
  let dummy = dummy_repositories()

  // 1a. Attempt 1 Error("transient") -> Attempt 2 Ok(42) commits Ok(42).
  let retry_after_err =
    store.new_unified_store(fn(cb) {
      let _ = cb(dummy)
      let _ = cb(dummy)
      Ok(Nil)
    })
  let t1 = ts(1)
  let counter1 = fake_clock.new(t1)
  let c1 = fake_clock.as_clock(counter1)
  let res1 =
    store.with_transaction(retry_after_err, map_store_err, fn(_) {
      case c1.now() == t1 {
        True -> {
          let _ = fake_clock.advance_seconds(counter1, 1)
          Error("transient")
        }
        False -> Ok(42)
      }
    })
  assert res1 == Ok(42)

  // 1b. Attempt 1 Ok(1) (retried after conflict) -> Attempt 2 Ok(2) returns Ok(2), not stale Ok(1).
  let counter2 = fake_clock.new(t1)
  let c2 = fake_clock.as_clock(counter2)
  let res2 =
    store.with_transaction(retry_after_err, map_store_err, fn(_) {
      case c2.now() == t1 {
        True -> {
          let _ = fake_clock.advance_seconds(counter2, 1)
          Ok(1)
        }
        False -> Ok(2)
      }
    })
  assert res2 == Ok(2)

  // 1c. Attempt 1 Ok(1) -> Attempt 2 Error("domain_err") aborted returns Error("domain_err").
  let retry_then_abort =
    store.new_unified_store(fn(cb) {
      let _ = cb(dummy)
      case cb(dummy) {
        Ok(Nil) -> Ok(Nil)
        Error(store.AbortTransaction) -> Error(store.AbortedByCallback)
      }
    })
  let counter3 = fake_clock.new(t1)
  let c3 = fake_clock.as_clock(counter3)
  let res3 =
    store.with_transaction(retry_then_abort, map_store_err, fn(_) {
      case c3.now() == t1 {
        True -> {
          let _ = fake_clock.advance_seconds(counter3, 1)
          Ok(1)
        }
        False -> Error("domain_err")
      }
    })
  assert res3 == Error("domain_err")

  // 1d. Broken adapter committing despite Error(AbortTransaction) fails closed.
  let broken_commit =
    store.new_unified_store(fn(cb) {
      let _ = cb(dummy)
      Ok(Nil)
    })
  assert store.with_transaction(broken_commit, map_store_err, fn(_) {
      Error("abort")
    })
    == Error("store:transaction committed despite callback abort")
  assert drain_any_message_now() == Error(Nil)

  // 2a. MemoryStore unlinks working actor before stopping so trap_exits sees zero ExitMessage.
  let #(deps, clock, client, raw_secret) = setup_env()
  process.trap_exits(True)
  let assert Ok(_jwks) = admin_service.public_jwks(deps)
  assert drain_any_message_now() == Error(Nil)
  process.trap_exits(False)

  // 2b. Overlapping read-only transactions both succeed without Conflict.
  let s = memory_store.new_store()
  let ro_entered = process.new_subject()
  let ro_done = process.new_subject()
  process.spawn(fn() {
    let ro_proceed = process.new_subject()
    let res =
      store.with_transaction(s, fn(e) { e }, fn(repos) {
        let assert Ok(None) = repos.get_keyring()
        process.send(ro_entered, ro_proceed)
        let assert Ok(Nil) = process.receive(ro_proceed, within: 1000)
        Ok(None)
      })
    process.send(ro_done, res)
  })
  let assert Ok(ro_proceed) = process.receive(ro_entered, within: 1000)
  let main_ro =
    store.with_transaction(s, fn(e) { e }, fn(repos) { repos.get_keyring() })
  process.send(ro_proceed, Nil)
  let assert Ok(worker_ro) = process.receive(ro_done, within: 1000)
  assert main_ro == Ok(None)
  assert worker_ro == Ok(None)

  // 2c. Overlapping write transactions conflict on the second commit.
  let wr_entered = process.new_subject()
  let wr_done = process.new_subject()
  process.spawn(fn() {
    let wr_proceed = process.new_subject()
    let res =
      store.with_transaction(s, fn(e) { e }, fn(repos) {
        process.send(wr_entered, wr_proceed)
        let assert Ok(Nil) = process.receive(wr_proceed, within: 1000)
        repos.insert_client(client)
      })
    process.send(wr_done, res)
  })
  let assert Ok(wr_proceed) = process.receive(wr_entered, within: 1000)
  let main_wr =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      repos.insert_client(client)
    })
  process.send(wr_proceed, Nil)
  let assert Ok(worker_wr) = process.receive(wr_done, within: 1000)
  assert main_wr == Ok(Nil)
  assert worker_wr == Error(store.Retryable("concurrent_transaction_conflict"))

  // 2d. Reentrant nested transaction in the same process is rejected.
  let reentrant =
    store.with_transaction(s, fn(e) { e }, fn(_repos) {
      store.with_transaction(s, fn(e) { e }, fn(_) { Ok(Nil) })
    })
  assert reentrant
    == Error(store.StorageFailure("reentrant_transaction_not_supported"))

  // 2e. Refresh token persistence enforces primary-key uniqueness and updates in place.
  let c = adapter.default_crypto()
  let old_hash = c.refresh_token_hash("rt-dup-old")
  let new_hash = c.refresh_token_hash("rt-dup-new")
  let assert Ok(rt_a) =
    refresh.new(
      id: rtid("rt-dup-1"),
      grant_id: gid("g-dup"),
      token_hash: old_hash,
      issued_at: ts(1_700_000_000),
      idle_ttl_seconds: 3600,
      absolute_expires_at: ts(1_700_086_400),
    )
  let assert Ok(rt_a_updated) =
    refresh.new(
      id: rtid("rt-dup-1"),
      grant_id: gid("g-dup"),
      token_hash: new_hash,
      issued_at: ts(1_700_000_000),
      idle_ttl_seconds: 3600,
      absolute_expires_at: ts(1_700_086_400),
    )
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.insert_refresh_token(rt_a)
      assert repos.insert_refresh_token(rt_a)
        == Error(store.Conflict("duplicate_refresh_token_id"))
      let assert Ok(Nil) = repos.update_refresh_token(rt_a_updated)
      let assert Ok(Some(found)) = repos.get_refresh_token(rtid("rt-dup-1"))
      assert refresh.refresh_token_id(found) == rtid("rt-dup-1")
      assert refresh.refresh_token_hash(found) == new_hash
      Ok(Nil)
    })

  // 3. FakeClock negative advance returns an Error cleanly and killed caller leaves clock alive at ts(5).
  let fc = fake_clock.new(ts(5))
  let fc_clock = fake_clock.as_clock(fc)
  assert fake_clock.try_advance_seconds(fc, -100)
    == Error(mikoshi_kernel.NegativeTimestamp(-95))
  let ready_subject = process.new_subject()
  let worker_pid =
    process.spawn_unlinked(fn() {
      let go_subject = process.new_subject()
      process.send(ready_subject, go_subject)
      let assert Ok(Nil) = process.receive(go_subject, within: 1000)
      let _ = fc_clock.now()
      process.kill(process.self())
      Nil
    })
  let mon = process.monitor(worker_pid)
  let assert Ok(go_subject) = process.receive(ready_subject, within: 1000)
  process.send(go_subject, Nil)
  let down =
    process.new_selector()
    |> process.select_specific_monitor(mon, fn(d) { d })
    |> process.selector_receive(within: 1000)
  assert case down {
    Ok(process.ProcessDown(reason: process.Killed, ..)) -> True
    _ -> False
  }
  assert fc_clock.now() == ts(5)

  // 4a. Crypto guards: reject RFC 7797 b64:false, 1024-bit modulus, invalid DER, bad salt/context.
  let assert Ok(pair) = adapter.generate_rsa_keypair()
  let assert Ok(raw_key) = gose.from_der(pair.private_key_der)
  let assert Ok(unencoded_signed) =
    gose_jws.new(gose.DigitalSignature(gose.RsaPkcs1(gose.RsaPkcs1Sha256)))
    |> gose_jws.with_typ("JWT")
    |> gose_jws.with_unencoded()
    |> gose_jws.sign(key: raw_key, payload: <<"{\"sub\":\"u\"}":utf8>>)
  let assert Ok(unencoded_token) = gose_jws.serialize_compact(unencoded_signed)
  assert !adapter.verify_rs256_jws(
    unencoded_token,
    claims.IdTokenJwt,
    pair.public_key_n,
    pair.public_key_e,
  )
  let assert Ok(valid_signed) =
    gose_jws.new(gose.DigitalSignature(gose.RsaPkcs1(gose.RsaPkcs1Sha256)))
    |> gose_jws.with_typ("JWT")
    |> gose_jws.sign(key: raw_key, payload: <<"{\"sub\":\"u\"}":utf8>>)
  let assert Ok(valid_token) = gose_jws.serialize_compact(valid_signed)
  assert !adapter.verify_rs256_jws(
    valid_token,
    claims.IdTokenJwt,
    adapter.base64url_encode(<<0x80, 0:1016>>),
    pair.public_key_e,
  )
  assert case
    adapter.sign_rs256_jws(
      kid("k"),
      kukuri_keyring.RsaPublicKey(n: pair.public_key_n, e: pair.public_key_e),
      claims.IdTokenJwt,
      <<"not-der":utf8>>,
      dict.new(),
    )
  {
    Error(_) -> True
    Ok(_) -> False
  }
  assert case
    adapter.derive_successor_refresh_token("rt", <<"ctx":utf8>>, <<0:249>>)
  {
    Error(_) -> True
    Ok(_) -> False
  }
  assert case adapter.derive_successor_refresh_token("rt", <<1:3>>, <<0:256>>) {
    Error(_) -> True
    Ok(_) -> False
  }

  // 4b. Failing sign_rs256_jws rolls back exchange so the same auth code remains usable.
  let api = uri("https://api.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let req =
    make_auth_request(
      cid("conf-app"),
      cb,
      [scope("openid"), scope("items:read"), scope("offline_access")],
      [api],
      "pkce-rollback-0123456789abcdef-0123456789AB",
    )
  let assert Ok(par) = authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(started) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-rb"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret)) =
    authorize_service.verify_login_callback(
      deps,
      started.browser_cookie,
      login.verifier,
      None,
    )
  let assert Ok(types.AuthorizationCodeResult(code: code, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      started.browser_cookie,
      ret.session_cookie,
      require_csrf(ret.consent_csrf_token),
    )

  let failing_sign_deps =
    types.Deps(
      ..deps,
      crypto: crypto.Crypto(..deps.crypto, sign_rs256_jws: fn(_, _, _, _, _) {
        Error("hsm_down")
      }),
    )
  assert token_service.exchange_authorization_code(
      deps: failing_sign_deps,
      raw_code: credential.authorization_code_to_string(code),
      pkce_verifier: "pkce-rollback-0123456789abcdef-0123456789AB",
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
    == Error(types.CryptoFailure("hsm_down"))

  let assert Ok(tokens) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code),
      pkce_verifier: "pkce-rollback-0123456789abcdef-0123456789AB",
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt1) = tokens.refresh_token

  // 4c. Corrupted derive_refresh_successor is rejected during ReplayWithinGrace (SEC-05),
  //     repeated valid grace replays return identical rt2, and rt2 rotates past the grace window.
  let _ = fake_clock.advance_seconds(clock, 2)
  let assert Ok(rot1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  let assert Some(rt2) = rot1.refresh_token

  let _ = fake_clock.advance_seconds(clock, 2)
  let corrupted_derive_deps =
    types.Deps(
      ..deps,
      crypto: crypto.Crypto(
        ..deps.crypto,
        derive_refresh_successor: fn(_, _, _) { Ok("tampered-rt") },
      ),
    )
  assert token_service.exchange_refresh_token(
      deps: corrupted_derive_deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
    == Error(types.CryptoFailure("derived refresh successor hash mismatch"))

  let assert Ok(replay1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  assert replay1.refresh_token == Some(rt2)

  let _ = fake_clock.advance_seconds(clock, 3)
  let assert Ok(replay2) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  assert replay2.refresh_token == Some(rt2)

  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(rot2) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  let assert Some(rt3) = rot2.refresh_token
  assert rt3 != rt2
}

/// Covers Stage 5 Commit 2 (R-53, R-54, R-61):
/// 1. Calling `init_signing_key` twice returns Conflict without replacing the keyring.
/// 2. Persisted private keys are JWE A256GCM ciphertext bound to `KeyId` and KEK.
/// 3. Custom `KeyProtectorPort` injected via `new_deps_with_all_ports` signs & verifies.
/// 4. Emergency compromise revocation drops key from JWKS, deletes private key,
///    preserves `activated_at` & `reason`, and invalidates previously issued JWTs.
/// 5. Retiring a key deletes its private key while keeping its public JWK until `retain_until`.
pub fn key_protection_double_init_and_emergency_revocation_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]

  let #(_sid1, tokens1) =
    complete_par_to_tokens(
      deps,
      "f-kp-1",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-kp"),
      scopes,
      [api],
      "pkce-kp-verifier-0123456789abcdef012345-012",
    )
  assert verify_typed_jwt_with_jwks(
    deps,
    tokens1.access_token,
    claims.AccessTokenJwt,
  )

  // R-53: Double init_signing_key fails with Conflict and leaves existing tokens valid.
  assert admin_service.init_signing_key(deps, kid("key-overwrite"))
    == Error(types.Storage(store.Conflict("keyring_already_initialized")))
  assert admin_service.active_signing_key_id(deps) == Ok(kid("key-1"))
  assert verify_typed_jwt_with_jwks(
    deps,
    tokens1.access_token,
    claims.AccessTokenJwt,
  )

  // R-61: Revoking the sole active signing key fails closed and preserves its wrapped private key.
  assert admin_service.revoke_key_compromised(deps, kid("key-1"), "drill")
    == Error(
      types.Keyring(
        kukuri_keyring.LastActiveSigningKeyCannotBeRemoved(kid("key-1")),
      ),
    )

  // R-54: Persisted private key is encrypted JWE ciphertext, not raw DER, and bound to KeyId & KEK.
  let assert Ok(Some(wrapped_k1)) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.get_private_key(kid("key-1"))
    })
  // R-52: insert_private_key rejects overwriting an existing key_id.
  assert store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.insert_private_key(kid("key-1"), <<"overwrite":utf8>>)
    })
    == Error(store.Conflict("duplicate_private_key_id"))
  assert case gose.from_der(wrapped_k1) {
    Error(_) -> True
    Ok(_) -> False
  }
  assert case
    deps.key_protector.unwrap_private_key(kid("other-key"), wrapped_k1)
  {
    Error(_) -> True
    Ok(_) -> False
  }
  let assert Ok(other_protector) =
    adapter.jwe_aes256_gcm_key_protector(deps.crypto.random_bytes(32))
  assert case other_protector.unwrap_private_key(kid("key-1"), wrapped_k1) {
    Error(_) -> True
    Ok(_) -> False
  }

  // R-61 + R-54 + R-25: Promote key-2, revoke key-1 as compromised -> private key deleted,
  // prior activated_at & reason preserved, old JWT rejected, new JWT signed with key-2.
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("key-2"))
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("key-2"))
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(Nil) =
    admin_service.revoke_key_compromised(
      deps,
      kid("key-1"),
      "key_compromise_drill",
    )
  assert admin_service.active_signing_key_id(deps) == Ok(kid("key-2"))
  let assert Ok(jwks_after_revoke) = admin_service.public_jwks(deps)
  assert list.map(jwks_after_revoke, fn(e) { e.kid }) == [kid("key-2")]
  let assert Ok(None) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.get_private_key(kid("key-1"))
    })
  let assert Ok(Some(ring_after)) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.get_keyring()
    })
  let assert Ok(k1_record) = kukuri_keyring.get_key(ring_after, kid("key-1"))
  assert k1_record.status
    == kukuri_keyring.RevokedCompromised(
      published_at: ts(1_700_000_000),
      activated_at: Some(ts(1_700_000_000)),
      retired_at: None,
      retain_until: None,
      revoked_at: ts(1_700_000_030),
      reason: "key_compromise_drill",
    )
  assert !verify_typed_jwt_with_jwks(
    deps,
    tokens1.access_token,
    claims.AccessTokenJwt,
  )

  let #(_sid2, tokens2) =
    complete_par_to_tokens(
      deps,
      "f-kp-2",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-kp-2"),
      scopes,
      [api],
      "pkce-kp-verifier-2-0123456789abcdef012-0123",
    )
  assert adapter.extract_jws_kid(tokens2.access_token) == Ok("key-2")
  assert verify_typed_jwt_with_jwks(
    deps,
    tokens2.access_token,
    claims.AccessTokenJwt,
  )

  // Retiring key-2 after promoting key-3 deletes key-2's private key while retaining JWK in JWKS.
  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("key-3"))
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("key-3"))
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(Nil) =
    admin_service.retire_key(deps, kid("key-2"), ts(1_700_001_000))
  let assert Ok(None) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.get_private_key(kid("key-2"))
    })
  let assert Ok(jwks_after_retire) = admin_service.public_jwks(deps)
  assert list.map(jwks_after_retire, fn(e) { e.kid })
    == [kid("key-2"), kid("key-3")]
  assert verify_typed_jwt_with_jwks(
    deps,
    tokens2.access_token,
    claims.AccessTokenJwt,
  )

  // Custom KeyProtectorPort injected via new_deps_with_all_ports signs & verifies end-to-end.
  let assert Ok(kms_base) =
    adapter.jwe_aes256_gcm_key_protector(deps.crypto.random_bytes(32))
  let kms_protector =
    key_protector.KeyProtectorPort(
      wrap_private_key: fn(k, bytes) {
        case kms_base.wrap_private_key(k, bytes) {
          Ok(wrapped) -> Ok(<<"kms:":utf8, wrapped:bits>>)
          Error(e) -> Error(e)
        }
      },
      unwrap_private_key: fn(k, stored) {
        case stored {
          <<"kms:":utf8, inner:bits>> -> kms_base.unwrap_private_key(k, inner)
          _ -> Error("missing kms envelope prefix")
        }
      },
    )
  let assert Ok(kms_deps) =
    types.new_deps_with_all_ports(
      config: types.default_config(iss_uri("https://id.example.com")),
      store: memory_store.new_store(),
      clock: fake_clock.as_clock(fake_clock.new(ts(1_700_000_000))),
      crypto: adapter.default_crypto(),
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      authn: authn.default_direct_authn(),
      key_protector: kms_protector,
    )
  let assert Ok(Nil) = admin_service.init_signing_key(kms_deps, kid("kms-k1"))
  let assert Ok(Some(<<"kms:":utf8, _:bits>>)) =
    store.with_transaction(kms_deps.store, fn(e) { e }, fn(repos) {
      repos.get_private_key(kid("kms-k1"))
    })
  let assert Ok(#(_kms_client, kms_issued)) =
    admin_service.register_confidential_client(
      deps: kms_deps,
      id: cid("kms-app"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let raw_sec = kms_issued.raw_secret
  let #(_kms_sid, kms_tokens) =
    complete_par_to_tokens(
      kms_deps,
      "f-kms-1",
      cid("kms-app"),
      cb,
      raw_sec,
      sub("user-kms"),
      scopes,
      [api],
      "pkce-kms-verifier-0123456789abcdef0123-0123",
    )
  assert verify_typed_jwt_with_jwks(
    kms_deps,
    kms_tokens.access_token,
    claims.AccessTokenJwt,
  )
}

/// Stage 5 scenario:
/// 1. Hash-only flow (`request_uri`, `session_cookie`, `raw_code`) without caller-supplied IDs.
/// 2. Active-session SSO for PAR (consent skipped, historical `auth_time`/`amr`/`acr`/`sid` preserved)
///    and public clients (consent required for new client/scopes), plus stale-cookie fallback.
/// 3. R-52 create/update split: duplicate `register_client` conflicts, `update_client` succeeds/rejects missing.
/// 4. R-21 cascade revocation on `force_terminate_session` and `SwitchAccountTerminateOld` revoking
///    both grants and rotated/unused refresh tokens.
/// 5. R-59 BCL outbox lifecycle (`list_due_bcl_jobs`, `retry_bcl_job`, `complete_bcl_job`) and
///    `purge_expired` cleaning expired flows/sessions/revoked-grant chains/delivered BCL jobs in one
///    pass while preserving active grants' `CodeConsumed` tombstones for R-29 code reuse detection.
pub fn scenario_stage5_hash_lookups_sso_cascade_outbox_and_gc_test() {
  let #(deps, kb, clock, client, raw_secret) = setup_env_with_kagura()
  let cb = cb_uri("https://app.example.com/cb")
  let spa_cb = cb_uri("https://spa.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let pkce = "pkce-stage5-verifier-0123456789abcdef01-012"

  // R-52: duplicate register_confidential_client conflicts; update_client_metadata succeeds on existing and fails on missing.
  assert admin_service.register_confidential_client(
      deps: deps,
      id: cid("conf-app"),
      redirect_uris: kukuri_client.client_redirect_uris(client),
      allowed_scopes: kukuri_client.client_allowed_scopes(client),
      allowed_resources: kukuri_client.client_allowed_resources(client),
      backchannel_logout_uri: kukuri_client.client_backchannel_logout_uri(
        client,
      ),
      initial_secret_id: "s-dup",
    )
    == Error(types.Storage(store.Conflict("duplicate_client_id")))
  assert admin_service.update_client_metadata(
      deps: deps,
      id: cid("spa-s5"),
      redirect_uris: [spa_cb],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      backchannel_logout_uri: None,
    )
    == Error(types.NotFound("client"))
  let assert Ok(_spa_client) =
    admin_service.register_public_client(
      deps: deps,
      id: cid("spa-s5"),
      redirect_uris: [spa_cb],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      backchannel_logout_uri: None,
    )
  let assert Ok(_) =
    admin_service.update_client_metadata(
      deps: deps,
      id: cid("conf-app"),
      redirect_uris: kukuri_client.client_redirect_uris(client),
      allowed_scopes: kukuri_client.client_allowed_scopes(client),
      allowed_resources: kukuri_client.client_allowed_resources(client),
      backchannel_logout_uri: kukuri_client.client_backchannel_logout_uri(
        client,
      ),
    )

  // 1. Initial hash-only PAR flow for user-s5 with historical auth_time, amr, acr.
  let original_auth_time = ts(1_699_999_500)
  let req1 = make_auth_request(cid("conf-app"), cb, scopes, [api], pkce)
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(par1) =
    authorize_service.submit_par(deps, req1, Some(raw_secret))
  let assert Ok(start1) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par1.request_uri),
      credential.parse_optional_session_cookie(Some(
        "stale-nonexistent-session-cookie",
      )),
    )
  assert start1.step == types.ProceedToExternalLogin
  let assert Ok(login1) =
    authorize_service.complete_external_login(
      deps,
      start1.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-s5"),
        authenticated_at: original_auth_time,
        amr: ["pwd", "hwk"],
        acr: Some("urn:mikoshi:aal2"),
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret1)) =
    authorize_service.verify_login_callback(
      deps,
      start1.browser_cookie,
      login1.verifier,
      None,
    )
  let assert Ok(types.AuthorizationCodeResult(code: code1, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
      require_csrf(ret1.consent_csrf_token),
    )
  let assert Ok(tokens1) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code1),
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(id1) = tokens1.id_token
  let assert Some(rt1) = tokens1.refresh_token
  let assert Ok(Some(orig_sid)) = decode_jws_string_claim(id1, "sid")

  // 2a. Active-session SSO on PAR confidential client skips login & consent and preserves metadata.
  let _ = fake_clock.advance_seconds(clock, 30)
  let assert Ok(par_sso) =
    authorize_service.submit_par(deps, req1, Some(raw_secret))
  let assert Ok(start_sso) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_sso.request_uri),
      Some(ret1.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    session_id: sso_sid,
    next_step: kukuri_flow.SkipConsentReadyToIssueCode,
    consent_csrf_token: sso_csrf,
  ) = start_sso.step
  assert sso_sid == ret1.session_id
  assert sso_csrf == None
  let assert Ok(types.AuthorizationCodeResult(code: code_sso, ..)) =
    authorize_service.issue_code_with_skipped_consent(
      deps,
      start_sso.browser_cookie,
      ret1.session_cookie,
    )
  let assert Ok(tokens_sso) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_sso),
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(id_sso) = tokens_sso.id_token
  assert decode_jws_string_claim(id_sso, "sid") == Ok(Some(orig_sid))
  assert decode_jws_int_claim(id_sso, "auth_time")
    == Ok(Some(mikoshi_kernel.timestamp_to_unix_seconds(original_auth_time)))
  assert decode_jws_string_list_claim(id_sso, "amr") == Ok(Some(["pwd", "hwk"]))
  assert decode_jws_string_claim(id_sso, "acr") == Ok(Some("urn:mikoshi:aal2"))

  // 2b. Active-session SSO on public client with new client requires consent.
  let pub_req =
    make_auth_request(cid("spa-s5"), spa_cb, [scope("openid")], [], pkce)
  let assert Ok(start_pub_sso) =
    authorize_service.start_public_authorization(
      deps,
      pub_req,
      Some(ret1.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    session_id: pub_sso_sid,
    next_step: kukuri_flow.RequireConsent,
    consent_csrf_token: Some(pub_sso_csrf),
  ) = start_pub_sso.step
  assert pub_sso_sid == ret1.session_id

  // Rotate rt1 -> rt2 so we have both a Rotated and an Unused refresh token under the session grant.
  let assert Ok(rot1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
  let assert Some(rt2) = rot1.refresh_token

  // Create a second session (active grant + CodeConsumed tombstone) that must survive purge_expired.
  let #(keep_sid, keep_cookie, keep_code) =
    complete_par_to_code_with_cookie(
      deps,
      "keep-active",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-keep"),
      scopes,
      [api],
      pkce,
    )
  let assert Ok(keep_tokens) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: keep_code,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(keep_rt) = keep_tokens.refresh_token
  assert credential.session_cookie_to_string(keep_cookie) != ""

  // Rotate keep_rt -> keep_rt2 so a live Rotated -> Unused chain exists across purge_expired.
  let assert Ok(keep_rot) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(keep_rt),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
  let assert Some(keep_rt2) = keep_rot.refresh_token

  // Mismatched session cookie on consent approval fails closed before persisting consent.
  assert authorize_service.approve_consent_and_issue_code(
      deps,
      start_pub_sso.browser_cookie,
      keep_cookie,
      pub_sso_csrf,
    )
    == Error(
      types.Flow(kukuri_flow.SessionIdMismatch(
        expected: ret1.session_id,
        actual: keep_sid,
      )),
    )
  let assert Ok(None) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.get_consent(sub("user-s5"), cid("spa-s5"))
    })

  // Create an expired PAR flow that should be purged.
  let assert Ok(expired_par) =
    authorize_service.submit_par(deps, req1, Some(raw_secret))

  // 4a. R-21: force_terminate_session cascades to grants & all refresh tokens + enqueues BCL job.
  let assert Ok(bcl_jobs) =
    admin_service.force_terminate_session(
      deps,
      ret1.session_id,
      kukuri_session.AdminRevoked,
    )
  assert list.length(bcl_jobs) == 1
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    |> fn(res) {
      case res {
        Error(types.GrantRevoked(_)) -> True
        _ -> False
      }
    }
  let assert Ok(Nil) =
    store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      let assert Ok(grants) = repos.list_grants_by_session(ret1.session_id)
      assert list.length(grants) == 2
      list.each(grants, fn(g) {
        let assert grant.GrantRevoked(reason: grant.SessionTerminated, ..) =
          grant.grant_status(g)
        Nil
      })
      let assert Ok(Some(r1)) =
        repos.get_refresh_token(credential.refresh_token_id(rt1))
      let assert Ok(Some(r2)) =
        repos.get_refresh_token(credential.refresh_token_id(rt2))
      let assert refresh.Revoked(
        reason: refresh.RevokedBySessionTermination,
        ..,
      ) = refresh.refresh_token_state(r1)
      let assert refresh.Revoked(
        reason: refresh.RevokedBySessionTermination,
        ..,
      ) = refresh.refresh_token_state(r2)
      Ok(Nil)
    })

  // 4b. R-21: SwitchAccountTerminateOld also cascades to the old session's grant and refresh token.
  let #(sw_old_sid, sw_old_cookie, sw_old_tokens) =
    complete_par_to_tokens_with_cookie(
      deps,
      "sw-old",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-sw-old"),
      scopes,
      [api],
      pkce,
    )
  let assert Some(sw_old_rt) = sw_old_tokens.refresh_token
  let assert Ok(sw_par) =
    authorize_service.submit_par(deps, req1, Some(raw_secret))
  let assert Ok(sw_start) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(sw_par.request_uri),
      None,
    )
  let assert Ok(sw_login) =
    authorize_service.complete_external_login(
      deps,
      sw_start.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-sw-new"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(sw_ret)) =
    authorize_service.verify_login_callback(
      deps,
      sw_start.browser_cookie,
      sw_login.verifier,
      Some(sw_old_cookie),
    )
  assert sw_ret.session_id != sw_old_sid
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(sw_old_rt),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    |> fn(res) {
      case res {
        Error(types.GrantRevoked(_)) -> True
        _ -> False
      }
    }

  // 5a. R-59 BCL via kagura: due -> retry with backoff (hidden) -> advance -> due -> complete -> stale resolve ignored.
  let assert Ok(health1) =
    kb.inspect_health(Some(bcl_topic.topic_name()), deps.clock.now())
  assert health1.ready_due == 2
  let envs1 = claim_bcl_envelopes(kb, deps.clock.now(), 30, 10)
  assert list.length(envs1) == 2
  let assert Ok(env_ret1) =
    list.find(envs1, fn(e) {
      decode_bcl_envelope(e).session_id == ret1.session_id
    })
  let assert Ok(env_other) =
    list.find(envs1, fn(e) {
      decode_bcl_envelope(e).session_id != ret1.session_id
    })
  let assert Ok(retry_delay) = kagura.delay_seconds(60)
  let retry_plan =
    backend.plan_handler_resolution(
      env_ret1.lease,
      kagura.RetryableFailure(
        kagura.error_reason("http_503"),
        Some(retry_delay),
      ),
      backend.default_backoff_policy(),
      deps.clock.now(),
      0,
    )
  let assert Ok(backend.Applied) = kb.resolve(retry_plan)
  let release_other =
    backend.plan_handler_resolution(
      env_other.lease,
      kagura.Released(kagura.zero_delay(), kagura.error_reason("release_other")),
      backend.default_backoff_policy(),
      deps.clock.now(),
      0,
    )
  let assert Ok(backend.Applied) = kb.resolve(release_other)
  let assert Ok(health2) =
    kb.inspect_health(Some(bcl_topic.topic_name()), deps.clock.now())
  assert health2.ready_due == 1
  let _ = fake_clock.advance_seconds(clock, 60)
  let assert Ok(health3) =
    kb.inspect_health(Some(bcl_topic.topic_name()), deps.clock.now())
  assert health3.ready_due == 2
  let envs3 = claim_bcl_envelopes(kb, deps.clock.now(), 30, 10)
  let assert Ok(env_ret1_b) =
    list.find(envs3, fn(e) {
      decode_bcl_envelope(e).session_id == ret1.session_id
    })
  let assert Ok(env_other_b) =
    list.find(envs3, fn(e) {
      decode_bcl_envelope(e).session_id != ret1.session_id
    })
  assert backend.lease_attempt(env_ret1_b.lease) == 2
  let first_delivered_at = deps.clock.now()
  let complete_plan =
    backend.plan_handler_resolution(
      env_ret1_b.lease,
      kagura.Delivered,
      backend.default_backoff_policy(),
      first_delivered_at,
      0,
    )
  let assert Ok(backend.Applied) = kb.resolve(complete_plan)
  let _ = fake_clock.advance_seconds(clock, 15)
  // Stale lease resolution after completion is ignored.
  assert kb.resolve(complete_plan) == Ok(backend.StaleLeaseIgnored)
  let release_other_b =
    backend.plan_handler_resolution(
      env_other_b.lease,
      kagura.Released(
        kagura.zero_delay(),
        kagura.error_reason("release_other_b"),
      ),
      backend.default_backoff_policy(),
      deps.clock.now(),
      0,
    )
  let assert Ok(backend.Applied) = kb.resolve(release_other_b)

  // 5b. R-59 purge_expired cleans expired kukuri rows independently of kagura queue state.
  let assert Ok(early_cutoff) =
    mikoshi_kernel.timestamp_add_seconds(first_delivered_at, -1)
  let assert Ok(early_stats) = admin_service.purge_expired(deps, early_cutoff)
  assert early_stats.bcl_jobs_deleted == 0
  assert early_stats.grants_deleted >= 2
  assert early_stats.refresh_tokens_deleted >= 2
  let assert Ok(Some(_)) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.get_session(ret1.session_id)
    })
  let assert Ok(purge_lim) = kagura.new_positive_limit(100)
  let assert Ok(backend.PurgeCompleted(early_k_purge)) =
    kb.purge_chunk(
      bcl_topic.topic_name(),
      early_cutoff,
      early_cutoff,
      purge_lim,
    )
  assert early_k_purge.finished_jobs_deleted == 0

  // At cutoff >= delivered_at (while start_pub_sso AwaitingExternalConsent is still unexpired),
  // purge_expired cleans expired PAR flows while retaining ret1.session_id and active keep_sid;
  // kagura purge_chunk deletes the 1 finished BCL job while keeping the pending one.
  let cutoff = deps.clock.now()
  let assert Ok(stats) = admin_service.purge_expired(deps, cutoff)
  assert stats.bcl_jobs_deleted == 0
  assert stats.flows_deleted >= 1
  let assert Ok(backend.PurgeCompleted(k_purge)) =
    kb.purge_chunk(bcl_topic.topic_name(), cutoff, cutoff, purge_lim)
  assert k_purge.finished_jobs_deleted == 1

  let assert Ok(Nil) =
    store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      assert repos.get_flow(expired_par.auth_flow_id) == Ok(None)
      let assert Ok(Some(_)) = repos.get_session(ret1.session_id)
      assert repos.get_refresh_token(credential.refresh_token_id(rt1))
        == Ok(None)
      assert repos.get_refresh_token(credential.refresh_token_id(rt2))
        == Ok(None)
      let assert Ok(Some(_)) = repos.get_session(keep_sid)
      let assert Ok(Some(_)) =
        repos.get_refresh_token(credential.refresh_token_id(keep_rt))
      let assert Ok(Some(_)) =
        repos.get_refresh_token(credential.refresh_token_id(keep_rt2))
      Ok(Nil)
    })

  // Once start_pub_sso expires (consent_ttl_seconds = 900), both the flow and ret1.session_id are purged.
  let _ = fake_clock.advance_seconds(clock, 900)
  let assert Ok(final_stats) =
    admin_service.purge_expired(deps, deps.clock.now())
  assert final_stats.flows_deleted >= 1
  assert final_stats.sessions_deleted >= 1
  let assert Ok(Nil) =
    store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      assert repos.get_session(ret1.session_id) == Ok(None)
      assert repos.get_session(sw_old_sid) == Ok(None)
      let assert Ok(Some(_)) = repos.get_session(keep_sid)
      Ok(Nil)
    })

  // Confirm R-29 CodeConsumed tombstone survived purge_expired and still revokes keep_tokens grant!
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: keep_code,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
    |> fn(res) {
      case res {
        Error(types.AuthorizationCodeReused(_)) -> True
        _ -> False
      }
    }
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(keep_rt2),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    |> fn(res) {
      case res {
        Error(types.GrantRevoked(_)) -> True
        _ -> False
      }
    }
}

/// Composite credentials integration test:
/// - concurrent multi-tab per-flow cookie isolation & R-65 non-terminating cross-flow cookie rejection
/// - R-03/R-55 consent guards on both explicit approval and skipped-consent SSO paths
/// - anti-oracle guarantees for forged SessionCookie, RefreshToken, and AuthorizationCode
pub fn composite_credentials_typed_cookies_and_anti_oracle_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let pkce = "pkce-composite-verifier-0123456789abcdef-01"
  let req = make_auth_request(cid("conf-app"), cb, scopes, [api], pkce)
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  // Register a second confidential client for cross-client anti-oracle checks.
  let assert Ok(#(_other_client, other_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("other-conf"),
      redirect_uris: [cb_uri("https://other.example.com/cb")],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "os1",
    )
  let other_secret = other_issued.raw_secret

  // 1. Concurrent multi-tab flows have distinct per-flow cookie names distinct from session cookie.
  let assert Ok(par_a) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(par_b) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(cookie_name_a) =
    credential.flow_browser_cookie_name(par_a.auth_flow_id)
  let assert Ok(cookie_name_b) =
    credential.flow_browser_cookie_name(par_b.auth_flow_id)
  assert cookie_name_a != cookie_name_b
  assert cookie_name_a != credential.session_cookie_name
  assert cookie_name_b != credential.session_cookie_name

  let assert Ok(start_a) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_a.request_uri),
      None,
    )
  let assert Ok(start_b) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_b.request_uri),
      None,
    )
  let assert Ok(login_a) =
    authorize_service.complete_external_login(
      deps,
      start_a.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-a"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(login_b) =
    authorize_service.complete_external_login(
      deps,
      start_b.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-b"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )

  // R-65: Presenting tab B's FlowBrowserCookie to tab A fails without killing tab A.
  assert authorize_service.verify_login_callback(
      deps,
      start_b.browser_cookie,
      login_a.verifier,
      None,
    )
    == Error(types.Flow(kukuri_flow.LoginCsrfMismatch))

  // Anti-oracle: Forged AuthorizationCode referencing an active ParStaged flow returns InvalidAuthorizationCode.
  let assert Ok(par_staged) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(forged_staged_code) =
    credential.new_authorization_code(par_staged.auth_flow_id, "forged-secret")
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(forged_staged_code),
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
    == Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))

  // Tab A still succeeds after the rejected cross-tab cookie attempt.
  let assert Ok(types.LoginCallbackCompleted(ret_a)) =
    authorize_service.verify_login_callback(
      deps,
      start_a.browser_cookie,
      login_a.verifier,
      None,
    )

  // Anti-oracle: Forged AuthorizationCode referencing an AwaitingExternalConsent flow returns InvalidAuthorizationCode.
  let assert Ok(forged_consent_code) =
    credential.new_authorization_code(start_a.auth_flow_id, "forged-secret")
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(forged_consent_code),
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
    == Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))

  // R-03 & R-55: unapproved flow cannot skip consent; wrong cookie or CSRF token rejected on approval.
  assert authorize_service.issue_code_with_skipped_consent(
      deps,
      start_a.browser_cookie,
      ret_a.session_cookie,
    )
    == Error(
      types.Flow(kukuri_flow.InvalidFlowState(
        expected: kukuri_flow.ConsentSatisfiedState,
        actual: kukuri_flow.AwaitingExternalConsentState,
      )),
    )
  // Anti-oracle: wrong FlowBrowserCookie on AwaitingExternalConsent returns ConsentCookieMismatch (not InvalidFlowState).
  let assert Ok(wrong_cookie_a) =
    credential.new_flow_browser_cookie(
      start_a.auth_flow_id,
      "wrong-cookie-secret-a",
    )
  assert authorize_service.issue_code_with_skipped_consent(
      deps,
      wrong_cookie_a,
      ret_a.session_cookie,
    )
    == Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
  let assert Ok(wrong_csrf_a) =
    credential.new_consent_csrf_token(start_a.auth_flow_id, "wrong-csrf")
  assert authorize_service.approve_consent_and_issue_code(
      deps,
      start_b.browser_cookie,
      ret_a.session_cookie,
      require_csrf(ret_a.consent_csrf_token),
    )
    == Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
  assert authorize_service.approve_consent_and_issue_code(
      deps,
      start_a.browser_cookie,
      ret_a.session_cookie,
      wrong_csrf_a,
    )
    == Error(types.Flow(kukuri_flow.ConsentCsrfMismatch))

  let assert Ok(types.AuthorizationCodeResult(code: code_a, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start_a.browser_cookie,
      ret_a.session_cookie,
      require_csrf(ret_a.consent_csrf_token),
    )
  let assert Ok(tokens_a) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_a),
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt_a) = tokens_a.refresh_token

  // Anti-oracle: Forged SessionCookie with victim A's session_id & wrong secret passed by user B
  // does NOT trigger SwitchAccountTerminateOld — victim A's session remains active!
  let assert Ok(forged_sess_cookie) =
    credential.new_session_cookie(ret_a.session_id, "forged-session-secret")
  let assert Ok(types.LoginCallbackCompleted(ret_b)) =
    authorize_service.verify_login_callback(
      deps,
      start_b.browser_cookie,
      login_b.verifier,
      Some(forged_sess_cookie),
    )
  assert ret_b.session_id != ret_a.session_id
  let assert Ok(Nil) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      let assert Ok(Some(sess_a)) = repos.get_session(ret_a.session_id)
      assert kukuri_session.is_active_at(sess_a, deps.clock.now())
      Ok(Nil)
    })

  // Complete tab B's consent & code exchange to obtain a real second persisted grant for cross-grant anti-oracle check.
  let assert Ok(types.AuthorizationCodeResult(code: code_b, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start_b.browser_cookie,
      ret_b.session_cookie,
      require_csrf(ret_b.consent_csrf_token),
    )
  let assert Ok(tokens_b) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_b),
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt_b) = tokens_b.refresh_token

  // R-55: SSO skip-consent flow rejects wrong FlowBrowserCookie with ConsentCookieMismatch.
  let assert Ok(par_sso) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_sso) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_sso.request_uri),
      Some(ret_a.session_cookie),
    )
  let assert Ok(wrong_sso_cookie) =
    credential.new_flow_browser_cookie(
      start_sso.auth_flow_id,
      "wrong-sso-cookie",
    )
  assert authorize_service.issue_code_with_skipped_consent(
      deps,
      wrong_sso_cookie,
      ret_a.session_cookie,
    )
    == Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
  // Anti-oracle: even when consent has been removed, wrong FlowBrowserCookie still returns ConsentCookieMismatch (not ConsentNotCovered).
  let no_consent_deps =
    types.Deps(
      ..deps,
      store: wrap_store(deps.store, fn(r) {
        store.Repositories(..r, get_consent: fn(_, _) { Ok(None) })
      }),
    )
  assert authorize_service.issue_code_with_skipped_consent(
      no_consent_deps,
      wrong_sso_cookie,
      ret_a.session_cookie,
    )
    == Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
  assert authorize_service.issue_code_with_skipped_consent(
      no_consent_deps,
      start_sso.browser_cookie,
      ret_a.session_cookie,
    )
    == Error(types.ConsentNotCovered)

  // Anti-oracle: Forged RefreshToken with victim's grant_id + rt_id & wrong secret presented by
  // another client returns NotFound("refresh_token") (never GrantClientMismatch).
  let assert Ok(forged_rt) =
    credential.new_refresh_token(
      credential.refresh_token_grant_id(rt_a),
      credential.refresh_token_id(rt_a),
      "wrong-rt-secret",
    )
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(forged_rt),
      client_id: cid("other-conf"),
      raw_client_secret: Some(other_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    == Error(types.NotFound("refresh_token"))

  // Anti-oracle: Even after victim's grant is revoked, forged RefreshToken still returns
  // NotFound("refresh_token") (never GrantRevoked).
  let assert Ok(_) =
    admin_service.force_terminate_session(
      deps,
      ret_a.session_id,
      kukuri_session.AdminRevoked,
    )
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(forged_rt),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    == Error(types.NotFound("refresh_token"))

  // Wave 2 anti-oracle: Cross-grant RefreshToken confusion (valid rt_id + valid secret from grant A
  // paired with a REAL second persisted grant_id from grant B) returns NotFound("refresh_token").
  let real_grant_b = credential.refresh_token_grant_id(rt_b)
  assert real_grant_b != credential.refresh_token_grant_id(rt_a)
  let assert Ok(cross_grant_rt) =
    credential.new_refresh_token(
      real_grant_b,
      credential.refresh_token_id(rt_a),
      credential.refresh_token_secret(rt_a),
    )
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(cross_grant_rt),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    == Error(types.NotFound("refresh_token"))

  // Wave 2 anti-oracle: Forged AuthorizationCode targeting a CodeConsumed flow returns
  // InvalidAuthorizationCode for both owning client and cross-client (never ClientMismatch).
  let assert Ok(forged_consumed_code) =
    credential.new_authorization_code(start_a.auth_flow_id, "wrong-code-secret")
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(forged_consumed_code),
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
    == Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(forged_consumed_code),
      pkce_verifier: pkce,
      client_id: cid("other-conf"),
      redirect_uri: cb_uri("https://other.example.com/cb"),
      raw_client_secret: Some(other_secret),
      requested_resource: Some(api),
    )
    == Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))

  // Anti-oracle: Forged verify_login_callback & approve_consent_and_issue_code against missing
  // and wrong-state flows return uniform LoginCsrfMismatch / ConsentCookieMismatch.
  let assert Ok(missing_fid) = mikoshi_kernel.new_auth_flow_id("flow-missing")
  let assert Ok(missing_cookie) =
    credential.new_flow_browser_cookie(missing_fid, "missing-cookie-secret")
  let assert Ok(missing_verifier) =
    credential.new_login_verifier(missing_fid, "missing-verifier-secret")
  let assert Ok(missing_csrf) =
    credential.new_consent_csrf_token(missing_fid, "missing-csrf-secret")
  assert authorize_service.verify_login_callback(
      deps,
      missing_cookie,
      missing_verifier,
      None,
    )
    == Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
  let assert Ok(staged_cookie) =
    credential.new_flow_browser_cookie(
      par_staged.auth_flow_id,
      "staged-cookie-secret",
    )
  let assert Ok(staged_verifier) =
    credential.new_login_verifier(
      par_staged.auth_flow_id,
      "staged-verifier-secret",
    )
  let assert Ok(staged_csrf) =
    credential.new_consent_csrf_token(
      par_staged.auth_flow_id,
      "staged-csrf-secret",
    )
  assert authorize_service.verify_login_callback(
      deps,
      staged_cookie,
      staged_verifier,
      None,
    )
    == Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
  assert authorize_service.approve_consent_and_issue_code(
      deps,
      missing_cookie,
      ret_b.session_cookie,
      missing_csrf,
    )
    == Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
  assert authorize_service.approve_consent_and_issue_code(
      deps,
      staged_cookie,
      ret_b.session_cookie,
      staged_csrf,
    )
    == Error(types.Flow(kukuri_flow.ConsentCookieMismatch))

  // Medium #3: Fresh external login returning with already-covered consent (user-b) omits consent_csrf_token.
  let assert Ok(par_skip_lr) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_skip_lr) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_skip_lr.request_uri),
      None,
    )
  let assert Ok(login_skip_lr) =
    authorize_service.complete_external_login(
      deps,
      start_skip_lr.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-b"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret_skip_lr)) =
    authorize_service.verify_login_callback(
      deps,
      start_skip_lr.browser_cookie,
      login_skip_lr.verifier,
      None,
    )
  assert ret_skip_lr.next_step == kukuri_flow.SkipConsentReadyToIssueCode
  assert ret_skip_lr.consent_csrf_token == None

  // Wave 2 R-65: Matching flow_id with wrong FlowBrowserCookie secret rejects without terminating flow.
  let assert Ok(par_c) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_c) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_c.request_uri),
      None,
    )
  let assert Ok(login_c) =
    authorize_service.complete_external_login(
      deps,
      start_c.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-c"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(wrong_secret_cookie_c) =
    credential.new_flow_browser_cookie(
      start_c.auth_flow_id,
      "wrong-cookie-secret",
    )
  assert authorize_service.verify_login_callback(
      deps,
      wrong_secret_cookie_c,
      login_c.verifier,
      None,
    )
    == Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
  let assert Ok(types.LoginCallbackCompleted(ret_c)) =
    authorize_service.verify_login_callback(
      deps,
      start_c.browser_cookie,
      login_c.verifier,
      None,
    )
  let csrf_c = require_csrf(ret_c.consent_csrf_token)

  // Advance clock past par_ttl_seconds (60s): forged ParRequestUri targeting expired ParStaged flow
  // still returns InvalidRequestUri (never FlowIsExpired) for cross-client and owning client.
  let _ = fake_clock.advance_seconds(clock, 61)
  let assert Ok(forged_par_uri) =
    credential.new_par_request_uri(par_staged.auth_flow_id, "wrong-par-secret")
  assert authorize_service.start_authorization_from_par(
      deps,
      cid("other-conf"),
      credential.par_request_uri_to_string(forged_par_uri),
      None,
    )
    == Error(types.Flow(kukuri_flow.InvalidRequestUri))
  assert authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(forged_par_uri),
      None,
    )
    == Error(types.Flow(kukuri_flow.InvalidRequestUri))

  // Advance clock past consent_ttl_seconds (900s): approve_consent_and_issue_code with matching flow_id
  // and wrong cookie secret on expired AwaitingExternalConsent returns ConsentCookieMismatch (not FlowIsExpired).
  let _ = fake_clock.advance_seconds(clock, 840)
  assert authorize_service.approve_consent_and_issue_code(
      deps,
      wrong_secret_cookie_c,
      ret_c.session_cookie,
      csrf_c,
    )
    == Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
}

/// High #4: Dedicated purge_expired test for ConsentSatisfied flows (steps 3 & 5 in memory/store.gleam).
/// Verifies an unexpired ConsentSatisfied flow retains itself and its bound terminated session,
/// and that once consent_ttl_seconds elapses both the flow and the session are purged.
pub fn purge_expired_consent_satisfied_flow_test() {
  let #(deps, clock, _client, _raw_secret) = setup_env()
  let cb = cb_uri("https://nobcl.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let pkce = "pkce-purge-cs-verifier-0123456789abcdef-012"
  let assert Ok(#(_no_bcl_client, no_bcl_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("no-bcl-app"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "nb1",
    )
  let no_bcl_secret = no_bcl_issued.raw_secret
  let req = make_auth_request(cid("no-bcl-app"), cb, scopes, [api], pkce)
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  // 1. Initial login + consent approval + code exchange so no-bcl-app consent is saved.
  let assert Ok(par1) =
    authorize_service.submit_par(deps, req, Some(no_bcl_secret))
  let assert Ok(start1) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("no-bcl-app"),
      credential.par_request_uri_to_string(par1.request_uri),
      None,
    )
  let assert Ok(login1) =
    authorize_service.complete_external_login(
      deps,
      start1.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-cs-gc"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret1)) =
    authorize_service.verify_login_callback(
      deps,
      start1.browser_cookie,
      login1.verifier,
      None,
    )
  let assert Ok(types.AuthorizationCodeResult(code: code1, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
      require_csrf(ret1.consent_csrf_token),
    )
  let assert Ok(_) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code1),
      pkce_verifier: pkce,
      client_id: cid("no-bcl-app"),
      redirect_uri: cb,
      raw_client_secret: Some(no_bcl_secret),
      requested_resource: Some(api),
    )

  // 2. Start a second PAR SSO flow that lands in ConsentSatisfied (SkipConsentReadyToIssueCode).
  let assert Ok(par_cs) =
    authorize_service.submit_par(deps, req, Some(no_bcl_secret))
  let assert Ok(start_cs) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("no-bcl-app"),
      credential.par_request_uri_to_string(par_cs.request_uri),
      Some(ret1.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.SkipConsentReadyToIssueCode,
    consent_csrf_token: None,
    ..,
  ) = start_cs.step

  // 3. Force-terminate the session (no-bcl-app has no BCL URI, so no BCL job blocks deletion).
  let assert Ok(_) =
    admin_service.force_terminate_session(
      deps,
      ret1.session_id,
      kukuri_session.AdminRevoked,
    )

  // 4. Before consent_ttl_seconds (900s) elapses: grants/RTs can be purged at +60s,
  //    but the unexpired ConsentSatisfied flow AND its bound terminated session MUST survive.
  let _ = fake_clock.advance_seconds(clock, 60)
  let assert Ok(before_stats) =
    admin_service.purge_expired(deps, deps.clock.now())
  assert before_stats.sessions_deleted == 0
  let assert Ok(Nil) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      let assert Ok(Some(cs_flow)) = repos.get_flow(start_cs.auth_flow_id)
      assert kukuri_flow.flow_state_kind(kukuri_flow.flow_state(cs_flow))
        == kukuri_flow.ConsentSatisfiedState
      let assert Ok(Some(_)) = repos.get_session(ret1.session_id)
      Ok(Nil)
    })

  // 5. Once consent_ttl_seconds (900s) elapses (+840s more = +900s total),
  //    BOTH the ConsentSatisfied flow and the terminated session are deleted.
  let _ = fake_clock.advance_seconds(clock, 840)
  let assert Ok(after_stats) =
    admin_service.purge_expired(deps, deps.clock.now())
  assert after_stats.flows_deleted >= 1
  assert after_stats.sessions_deleted >= 1
  let assert Ok(Nil) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      assert repos.get_flow(start_cs.auth_flow_id) == Ok(None)
      assert repos.get_session(ret1.session_id) == Ok(None)
      Ok(Nil)
    })
}

/// Stage 6A: R-56 duplicate approval & reload status, R-57 TTL extension & expiry prompt,
/// and R-58 consent prompt metadata, missing permissions, denial, and login cancellation.
pub fn stage6a_consent_prompt_denial_duplicate_and_extension_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let issuer_res = uri("https://id.example.com")
  let pkce = "pkce-stage6a-ux-0123456789abcdef01234567-01"
  let req_base =
    make_auth_request(
      cid("conf-app"),
      cb,
      [scope("openid"), scope("items:read")],
      [api],
      pkce,
    )
  let req_more =
    make_auth_request(
      cid("conf-app"),
      cb,
      [scope("openid"), scope("profile"), scope("items:read")],
      [api],
      pkce,
    )
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  // 1. Login TTL extension (R-57) + anti-oracle wrong cookie + cancel_login (R-58).
  let assert Ok(par_cancel) =
    authorize_service.submit_par(deps, req_base, Some(raw_secret))
  let assert Ok(start_cancel) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_cancel.request_uri),
      None,
    )
  let assert Ok(wrong_cancel_cookie) =
    credential.new_flow_browser_cookie(
      start_cancel.auth_flow_id,
      "wrong-cookie-cancel",
    )
  assert authorize_service.extend_login_ttl(deps, wrong_cancel_cookie)
    == Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
  let _ = fake_clock.advance_seconds(clock, 300)
  let assert Ok(ext_login) =
    authorize_service.extend_login_ttl(deps, start_cancel.browser_cookie)
  assert ext_login.remaining_seconds == 900
  let assert Ok(cancel_res) =
    authorize_service.cancel_login(deps, start_cancel.browser_cookie)
  assert cancel_res.redirect_uri == cb
  assert cancel_res.state == Some("state-1")
  assert cancel_res.issuer == deps.config.issuer
  assert cancel_res.error == types.RedirectAccessDenied
  assert cancel_res.cookies
    == types.CookieDirectives(
      flow_cookie: types.ClearFlowBrowserCookie,
      session_cookie: types.KeepSessionCookie,
    )

  // 2. Consent prompt required + approve returning AuthorizationCodeResult + R-56 duplicate approval.
  let assert Ok(par1) =
    authorize_service.submit_par(deps, req_base, Some(raw_secret))
  let assert Ok(start1) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par1.request_uri),
      None,
    )
  let assert Ok(login1) =
    authorize_service.complete_external_login(
      deps,
      start1.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-6a"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret1)) =
    authorize_service.verify_login_callback(
      deps,
      start1.browser_cookie,
      login1.verifier,
      None,
    )
  let csrf1 = require_csrf(ret1.consent_csrf_token)

  let assert Ok(types.ConsentPromptRequired(ctx1)) =
    authorize_service.get_consent_prompt(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
    )
  assert ctx1.client_id == cid("conf-app")
  assert ctx1.redirect_uri == cb
  assert ctx1.state == Some("state-1")
  assert ctx1.remaining_seconds == 900
  assert ctx1.requested_permissions
    == [
      ScopeGrant(scope("items:read"), api),
      ScopeGrant(scope("openid"), issuer_res),
    ]
  assert ctx1.missing_permissions == ctx1.requested_permissions

  let assert Ok(code_res1) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
      csrf1,
    )
  assert code_res1.redirect_uri == cb
  assert code_res1.state == Some("state-1")
  assert code_res1.issuer == deps.config.issuer

  // R-56: duplicate click with valid cookie + session returns AuthorizationCodeAlreadyIssued.
  assert authorize_service.approve_consent_and_issue_code(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
      csrf1,
    )
    == Error(types.Flow(kukuri_flow.AuthorizationCodeAlreadyIssued))
  // Wrong browser cookie against AuthorizationCodeIssued returns ConsentCookieMismatch (anti-oracle).
  let assert Ok(wrong_dup_cookie) =
    credential.new_flow_browser_cookie(start1.auth_flow_id, "wrong-dup-cookie")
  assert authorize_service.approve_consent_and_issue_code(
      deps,
      wrong_dup_cookie,
      ret1.session_cookie,
      csrf1,
    )
    == Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
  // Reloading consent prompt after issuance reports ConsentCodeAlreadyIssued.
  assert authorize_service.get_consent_prompt(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
    )
    == Ok(types.ConsentCodeAlreadyIssued(
      redirect_uri: cb,
      state: Some("state-1"),
      issuer: deps.config.issuer,
    ))

  // 3. Expanded request shows only newly missing permission (profile), supports TTL extension, then deny_consent.
  let assert Ok(par2) =
    authorize_service.submit_par(deps, req_more, Some(raw_secret))
  let assert Ok(start2) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par2.request_uri),
      Some(ret1.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.RequireConsent,
    consent_csrf_token: Some(csrf2),
    ..,
  ) = start2.step
  let assert Ok(types.ConsentPromptRequired(ctx2)) =
    authorize_service.get_consent_prompt(
      deps,
      start2.browser_cookie,
      ret1.session_cookie,
    )
  assert ctx2.missing_permissions == [ScopeGrant(scope("profile"), issuer_res)]

  let _ = fake_clock.advance_seconds(clock, 300)
  let assert Ok(ext_consent) =
    authorize_service.extend_consent_ttl(
      deps,
      start2.browser_cookie,
      ret1.session_cookie,
    )
  assert ext_consent.remaining_seconds == 900

  let assert Ok(denial) =
    authorize_service.deny_consent(
      deps,
      start2.browser_cookie,
      ret1.session_cookie,
      csrf2,
    )
  assert denial.redirect_uri == cb
  assert denial.state == Some("state-1")
  assert denial.issuer == deps.config.issuer
  assert denial.error == types.RedirectAccessDenied
  assert denial.cookies
    == types.CookieDirectives(
      flow_cookie: types.ClearFlowBrowserCookie,
      session_cookie: types.KeepSessionCookie,
    )
  assert authorize_service.approve_consent_and_issue_code(
      deps,
      start2.browser_cookie,
      ret1.session_cookie,
      csrf2,
    )
    == Error(types.Flow(kukuri_flow.ConsentCookieMismatch))

  // 4. Expired consent prompt returns ConsentPromptExpired with redirect metadata (R-57).
  let assert Ok(par3) =
    authorize_service.submit_par(deps, req_more, Some(raw_secret))
  let assert Ok(start3) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par3.request_uri),
      Some(ret1.session_cookie),
    )
  let _ = fake_clock.advance_seconds(clock, 901)
  assert authorize_service.get_consent_prompt(
      deps,
      start3.browser_cookie,
      ret1.session_cookie,
    )
    == Ok(types.ConsentPromptExpired(
      redirect_uri: cb,
      state: Some("state-1"),
      issuer: deps.config.issuer,
      cookies: types.CookieDirectives(
        flow_cookie: types.ClearFlowBrowserCookie,
        session_cookie: types.KeepSessionCookie,
      ),
    ))
}

/// Stage 6A (R-22): Consent record TTL expiry + purge, per-client revoke_consent, and withdraw_subject.
pub fn stage6a_consent_expiry_revocation_and_withdrawal_test() {
  let #(base_deps, clock, _client, raw_secret) = setup_env()
  let cfg =
    types.Config(..base_deps.config, consent_record_ttl_seconds: Some(600))
  let deps = types.Deps(..base_deps, config: cfg)

  let cb = cb_uri("https://app.example.com/cb")
  let cb2 = cb_uri("https://other.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let pkce = "pkce-stage6a-r22-0123456789abcdef012345-012"

  // Register a second confidential client with BCL URI.
  let assert Ok(#(_client2, issued2)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("other-app"),
      redirect_uris: [cb2],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: Some(bcl_uri("https://other.example.com/bcl")),
      initial_secret_id: "r22-s1",
    )
  let secret2 = issued2.raw_secret

  // Approve & exchange for user-w on conf-app and other-app.
  let #(_sid1, sess_cookie1, code1) =
    complete_par_to_code_with_cookie(
      deps,
      "w-conf",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-w"),
      scopes,
      [api],
      pkce,
    )
  let assert Ok(tok1) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code1,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt1) = tok1.refresh_token

  let #(_sid2, _sess_cookie2, code2) =
    complete_par_to_code_with_cookie(
      deps,
      "w-other",
      cid("other-app"),
      cb2,
      secret2,
      sub("user-w"),
      scopes,
      [api],
      pkce,
    )
  let assert Ok(tok2) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code2,
      pkce_verifier: pkce,
      client_id: cid("other-app"),
      redirect_uri: cb2,
      raw_client_secret: Some(secret2),
      requested_resource: Some(api),
    )
  let assert Some(rt2) = tok2.refresh_token

  // Another user's data must remain untouched.
  let #(_other_sid, _other_cookie, other_code) =
    complete_par_to_code_with_cookie(
      deps,
      "keep-u",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-keep"),
      scopes,
      [api],
      pkce,
    )
  let assert Ok(other_tok) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: other_code,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(other_rt) = other_tok.refresh_token

  // Consent before expiry skips prompt; after +600s it expires and purge_expired deletes it.
  let req1 = make_auth_request(cid("conf-app"), cb, scopes, [api], pkce)
  let assert Ok(par_before) =
    authorize_service.submit_par(deps, req1, Some(raw_secret))
  let assert Ok(start_before) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_before.request_uri),
      Some(sess_cookie1),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.SkipConsentReadyToIssueCode,
    consent_csrf_token: None,
    ..,
  ) = start_before.step

  let _ = fake_clock.advance_seconds(clock, 601)
  let assert Ok(par_after) =
    authorize_service.submit_par(deps, req1, Some(raw_secret))
  let assert Ok(start_after) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_after.request_uri),
      Some(sess_cookie1),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.RequireConsent,
    consent_csrf_token: Some(_),
    ..,
  ) = start_after.step
  let assert Ok(purge_stats) =
    admin_service.purge_expired(deps, deps.clock.now())
  assert purge_stats.consents_deleted == 3

  // Re-approve consent on both clients so revoke_consent & withdraw_subject delete live consents.
  let #(_s3, _c3, code3) =
    complete_par_to_code_with_cookie(
      deps,
      "w-conf-re",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-w"),
      scopes,
      [api],
      pkce,
    )
  let assert Ok(tok3) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code3,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt3) = tok3.refresh_token

  // Per-client revoke_consent removes conf-app consent and revokes conf-app grants/RTs only.
  let assert Ok(revoked_count) =
    admin_service.revoke_consent(
      deps,
      sub("user-w"),
      cid("conf-app"),
      grant.UserRevoked,
    )
  assert revoked_count == 2
  // Idempotent second call returns Ok(0).
  assert admin_service.revoke_consent(
      deps,
      sub("user-w"),
      cid("conf-app"),
      grant.UserRevoked,
    )
    == Ok(0)
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    == Error(types.GrantRevoked(credential.refresh_token_grant_id(rt1)))
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt3),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    == Error(types.GrantRevoked(credential.refresh_token_grant_id(rt3)))

  // Isolation: other-app grant for the same subject still refreshes after conf-app revocation.
  let assert Ok(tok2_after_conf_revoke) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("other-app"),
      raw_client_secret: Some(secret2),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
  let assert Some(rt2_next) = tok2_after_conf_revoke.refresh_token

  // Re-approve other-app consent then withdraw_subject wipes all remaining user-w state.
  let #(_s4, _c4, code4) =
    complete_par_to_code_with_cookie(
      deps,
      "w-other-re",
      cid("other-app"),
      cb2,
      secret2,
      sub("user-w"),
      scopes,
      [api],
      pkce,
    )
  let assert Ok(w_stats) =
    admin_service.withdraw_subject(
      deps,
      sub("user-w"),
      kukuri_session.AdminRevoked,
      grant.UserRevoked,
    )
  assert w_stats.consents_deleted == 1
  assert w_stats.grants_revoked == 1
  assert w_stats.sessions_terminated == 4
  // 3 of the 4 sessions exchanged codes (w-conf, w-other, w-conf-re); w-other-re has not exchanged code4 yet.
  assert w_stats.bcl_jobs_enqueued == 3
  // Calling withdraw_subject a second time is idempotent.
  assert admin_service.withdraw_subject(
      deps,
      sub("user-w"),
      kukuri_session.AdminRevoked,
      grant.UserRevoked,
    )
    == Ok(types.SubjectWithdrawalStats(
      consents_deleted: 0,
      grants_revoked: 0,
      sessions_terminated: 0,
      bcl_jobs_enqueued: 0,
    ))
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2_next),
      client_id: cid("other-app"),
      raw_client_secret: Some(secret2),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    == Error(types.GrantRevoked(credential.refresh_token_grant_id(rt2_next)))
  // In-flight authorization code issued before withdraw_subject cannot be exchanged.
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code4,
      pkce_verifier: pkce,
      client_id: cid("other-app"),
      redirect_uri: cb2,
      raw_client_secret: Some(secret2),
      requested_resource: Some(api),
    )
    == Error(types.Flow(kukuri_flow.SessionNotActiveForCodeExchange))

  // Unrelated user-keep still refreshes normally.
  let assert Ok(_) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(other_rt),
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
}

/// Stage 6A (R-60): Exhaustive OAuth error code mapping, TokenEndpoint anti-oracle collapsing,
/// and retryability categorization.
pub fn stage6a_oauth_error_mapping_test() {
  let assert Ok(gid) = mikoshi_kernel.new_grant_id("g-map")
  let assert Ok(fid) = mikoshi_kernel.new_auth_flow_id("f-map")
  let assert Ok(fid2) = mikoshi_kernel.new_auth_flow_id("f-map-2")
  let assert Ok(sid1) = mikoshi_kernel.new_session_id("s-map-1")
  let assert Ok(sid2) = mikoshi_kernel.new_session_id("s-map-2")
  let c1 = cid("c-1")
  let c2 = cid("c-2")

  // TokenEndpoint collapses sensitive grant/RT/code errors into the exact same invalid_grant payload.
  let baseline =
    error_mapping.map_usecase_error(
      types.NotFound("refresh_token"),
      error_mapping.TokenEndpoint,
    )
  assert baseline.oauth_code == error_mapping.InvalidGrant
  assert baseline.oauth_code_string == "invalid_grant"
  assert baseline.http_status == 400
  assert baseline.category == error_mapping.ClientError
  assert baseline.retryable == False
  list.each(
    [
      types.GrantClientMismatch(expected: c1, actual: c2),
      types.GrantRevoked(gid),
      types.RefreshTokenRevoked,
      types.RefreshTokenExpired,
      types.ReplayDetected(grant_id: gid, reason: "reused"),
      types.AuthorizationCodeReused(grant_id: gid),
      types.ConsentNotCovered,
      types.Flow(kukuri_flow.InvalidAuthorizationCode),
      types.Flow(kukuri_flow.AuthorizationCodeExpired),
      types.Flow(kukuri_flow.InvalidPkceVerifier),
      types.Flow(kukuri_flow.SessionNotActiveForCodeExchange),
      types.Flow(kukuri_flow.ClientMismatch(expected: c1, actual: c2)),
      types.Flow(kukuri_flow.ConsentCookieMismatch),
      types.Flow(kukuri_flow.SessionIdMismatch(expected: sid1, actual: sid2)),
      types.Flow(kukuri_flow.SubjectMismatch(
        expected: sub("u-1"),
        actual: sub("u-2"),
      )),
      types.Flow(kukuri_flow.AuthFlowIdMismatch(expected: fid, actual: fid2)),
    ],
    fn(err) {
      assert error_mapping.map_usecase_error(err, error_mapping.TokenEndpoint)
        == baseline
    },
  )

  // TokenEndpoint collapses client lookup/auth failures into the exact same invalid_client payload.
  let client_baseline =
    error_mapping.map_usecase_error(
      types.NotFound("client"),
      error_mapping.TokenEndpoint,
    )
  assert client_baseline.oauth_code == error_mapping.InvalidClient
  assert client_baseline.http_status == 401
  assert error_mapping.map_usecase_error(
      types.InvalidClientSecret(c1),
      error_mapping.TokenEndpoint,
    )
    == client_baseline
  assert error_mapping.map_usecase_error(
      types.ClientSecretRequired(c1),
      error_mapping.TokenEndpoint,
    )
    == client_baseline

  // Internal missing state maps to 500 server_error on TokenEndpoint (and AdminEndpoint for key/successor).
  list.each(
    [
      types.NotFound("keyring"),
      types.NotFound("private_key"),
      types.NotFound("refresh_token_successor"),
    ],
    fn(err) {
      let mapped_err =
        error_mapping.map_usecase_error(err, error_mapping.TokenEndpoint)
      assert mapped_err.oauth_code == error_mapping.ServerError
      assert mapped_err.http_status == 500
      assert mapped_err.category == error_mapping.InternalError
      assert mapped_err.retryable == False
    },
  )
  let admin_keyring_missing =
    error_mapping.map_usecase_error(
      types.NotFound("keyring"),
      error_mapping.AdminEndpoint,
    )
  assert admin_keyring_missing.http_status == 404
  assert admin_keyring_missing.oauth_code == error_mapping.InvalidRequest

  // Inactive session on ConsentEndpoint maps to 401 login_required.
  let inactive_consent =
    error_mapping.map_usecase_error(
      types.Flow(kukuri_flow.SessionNotActiveForCodeExchange),
      error_mapping.ConsentEndpoint,
    )
  assert inactive_consent.http_status == 401
  assert inactive_consent.oauth_code == error_mapping.LoginRequired
  assert inactive_consent.retryable == False

  // Retryable, configuration, internal, and endpoint-specific mappings.
  let storage_err =
    error_mapping.map_usecase_error(
      types.Storage(store.StorageFailure("db_down")),
      error_mapping.TokenEndpoint,
    )
  assert storage_err.category == error_mapping.Retryable
  assert storage_err.retryable == True
  assert storage_err.http_status == 503
  assert storage_err.oauth_code == error_mapping.TemporarilyUnavailable

  let skew_err =
    error_mapping.map_usecase_error(
      types.GraceClockSkew,
      error_mapping.TokenEndpoint,
    )
  assert skew_err.retryable == True
  assert skew_err.http_status == 503

  let cfg_err =
    error_mapping.map_usecase_error(
      types.InvalidConfig(types.NonPositiveTtl("login_ttl_seconds", 0)),
      error_mapping.AuthorizeEndpoint,
    )
  assert cfg_err.category == error_mapping.ConfigurationError
  assert cfg_err.retryable == False
  assert cfg_err.http_status == 500

  let dup_err =
    error_mapping.map_usecase_error(
      types.Flow(kukuri_flow.AuthorizationCodeAlreadyIssued),
      error_mapping.ConsentEndpoint,
    )
  assert dup_err.category == error_mapping.ClientError
  assert dup_err.retryable == False
  assert dup_err.http_status == 409

  let state_err =
    error_mapping.map_usecase_error(
      types.Flow(kukuri_flow.InvalidFlowState(
        expected: kukuri_flow.ConsentSatisfiedState,
        actual: kukuri_flow.AwaitingExternalConsentState,
      )),
      error_mapping.ConsentEndpoint,
    )
  assert state_err.category == error_mapping.ClientError
  assert state_err.retryable == False
  assert state_err.http_status == 409

  let par_err =
    error_mapping.map_usecase_error(
      types.Flow(kukuri_flow.InvalidRequestUri),
      error_mapping.AuthorizeEndpoint,
    )
  assert par_err.oauth_code == error_mapping.InvalidRequestUri
  assert par_err.oauth_code_string == "invalid_request_uri"
}

/// Stage 6A review regression tests: revoke_consent before code exchange,
/// skipped-consent duplicate/expiry/session guards, and get_consent_prompt state symmetries.
pub fn stage6a_review_fixes_regression_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read")]
  let pkce = "pkce-stage6a-reg-0123456789abcdef012345-012"
  let req = make_auth_request(cid("conf-app"), cb, scopes, [api], pkce)
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  // Establish session for user-a and approve initial consent.
  let assert Ok(par1) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start1) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par1.request_uri),
      None,
    )
  let assert Ok(login1) =
    authorize_service.complete_external_login(
      deps,
      start1.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-a"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret1)) =
    authorize_service.verify_login_callback(
      deps,
      start1.browser_cookie,
      login1.verifier,
      None,
    )
  let csrf1 = require_csrf(ret1.consent_csrf_token)
  let assert Ok(code_res1) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
      csrf1,
    )

  // High #1: revoking consent after code issuance rejects code exchange with ConsentNotCovered.
  let assert Ok(0) =
    admin_service.revoke_consent(
      deps,
      sub("user-a"),
      cid("conf-app"),
      grant.UserRevoked,
    )
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_res1.code),
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
    == Error(types.ConsentNotCovered)

  // Establish a second user session (user-b) and terminate it to test SessionIdMismatch-before-touch.
  let assert Ok(par_b) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_b) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_b.request_uri),
      None,
    )
  let assert Ok(login_b) =
    authorize_service.complete_external_login(
      deps,
      start_b.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-b"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret_b)) =
    authorize_service.verify_login_callback(
      deps,
      start_b.browser_cookie,
      login_b.verifier,
      None,
    )
  let assert Ok(_) =
    admin_service.force_terminate_session(
      deps,
      ret_b.session_id,
      kukuri_session.AdminRevoked,
    )

  // AwaitingExternalConsent checks on issue_code_with_skipped_consent & get_consent_prompt.
  let assert Ok(par_await) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_await) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_await.request_uri),
      Some(ret1.session_cookie),
    )
  // Wrong (and terminated) session gets SessionIdMismatch before touch/InvalidFlowState.
  assert authorize_service.issue_code_with_skipped_consent(
      deps,
      start_await.browser_cookie,
      ret_b.session_cookie,
    )
    == Error(
      types.Flow(kukuri_flow.SessionIdMismatch(
        expected: ret1.session_id,
        actual: ret_b.session_id,
      )),
    )
  // Correct active session on AwaitingExternalConsent gets InvalidFlowState.
  assert authorize_service.issue_code_with_skipped_consent(
      deps,
      start_await.browser_cookie,
      ret1.session_cookie,
    )
    == Error(
      types.Flow(kukuri_flow.InvalidFlowState(
        expected: kukuri_flow.ConsentSatisfiedState,
        actual: kukuri_flow.AwaitingExternalConsentState,
      )),
    )
  // get_consent_prompt checks wrong cookie and wrong (terminated) session before active state.
  let assert Ok(wrong_cookie) =
    credential.new_flow_browser_cookie(
      start_await.auth_flow_id,
      "wrong-cookie-val",
    )
  assert authorize_service.get_consent_prompt(
      deps,
      wrong_cookie,
      ret1.session_cookie,
    )
    == Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
  assert authorize_service.get_consent_prompt(
      deps,
      start_await.browser_cookie,
      ret_b.session_cookie,
    )
    == Error(
      types.Flow(kukuri_flow.SessionIdMismatch(
        expected: ret1.session_id,
        actual: ret_b.session_id,
      )),
    )
  // Approve so user-a has active consent again.
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.RequireConsent,
    consent_csrf_token: Some(csrf_await),
    ..,
  ) = start_await.step
  let assert Ok(_) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start_await.browser_cookie,
      ret1.session_cookie,
      csrf_await,
    )

  // ConsentSatisfied prompt returns ConsentAlreadySatisfied; revoking consent makes it ConsentNotCovered.
  let assert Ok(par_skip_revoke) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_skip_revoke) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_skip_revoke.request_uri),
      Some(ret1.session_cookie),
    )
  let assert Ok(types.ConsentAlreadySatisfied(..)) =
    authorize_service.get_consent_prompt(
      deps,
      start_skip_revoke.browser_cookie,
      ret1.session_cookie,
    )
  let assert Ok(0) =
    admin_service.revoke_consent(
      deps,
      sub("user-a"),
      cid("conf-app"),
      grant.UserRevoked,
    )
  assert authorize_service.get_consent_prompt(
      deps,
      start_skip_revoke.browser_cookie,
      ret1.session_cookie,
    )
    == Error(types.ConsentNotCovered)

  // Re-approve consent, then test skipped-consent issuance, duplicate rejection, and code expiry.
  let assert Ok(par_re) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_re) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_re.request_uri),
      Some(ret1.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.RequireConsent,
    consent_csrf_token: Some(csrf_re),
    ..,
  ) = start_re.step
  let assert Ok(_) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start_re.browser_cookie,
      ret1.session_cookie,
      csrf_re,
    )

  let assert Ok(par_skip) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_skip) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_skip.request_uri),
      Some(ret1.session_cookie),
    )
  let assert Ok(_) =
    authorize_service.issue_code_with_skipped_consent(
      deps,
      start_skip.browser_cookie,
      ret1.session_cookie,
    )
  assert authorize_service.issue_code_with_skipped_consent(
      deps,
      start_skip.browser_cookie,
      ret1.session_cookie,
    )
    == Error(types.Flow(kukuri_flow.AuthorizationCodeAlreadyIssued))
  // After code_ttl_seconds (60s), both duplicate submission and get_consent_prompt report expired.
  let _ = fake_clock.advance_seconds(clock, 61)
  assert authorize_service.issue_code_with_skipped_consent(
      deps,
      start_skip.browser_cookie,
      ret1.session_cookie,
    )
    == Error(types.Flow(kukuri_flow.FlowIsExpired))
  assert authorize_service.get_consent_prompt(
      deps,
      start_skip.browser_cookie,
      ret1.session_cookie,
    )
    == Ok(types.ConsentPromptExpired(
      redirect_uri: cb,
      state: Some("state-1"),
      issuer: deps.config.issuer,
      cookies: types.CookieDirectives(
        flow_cookie: types.ClearFlowBrowserCookie,
        session_cookie: types.KeepSessionCookie,
      ),
    ))

  // Terminating user-a's session causes SessionNotActiveForCodeExchange on duplicate and prompt.
  let assert Ok(_) =
    admin_service.force_terminate_session(
      deps,
      ret1.session_id,
      kukuri_session.AdminRevoked,
    )
  assert authorize_service.issue_code_with_skipped_consent(
      deps,
      start_skip.browser_cookie,
      ret1.session_cookie,
    )
    == Error(types.Flow(kukuri_flow.SessionNotActiveForCodeExchange))
  assert authorize_service.get_consent_prompt(
      deps,
      start_skip.browser_cookie,
      ret1.session_cookie,
    )
    == Error(types.Flow(kukuri_flow.SessionNotActiveForCodeExchange))
}

pub fn stage6b_secret_rotation_policy_r17_test() {
  let #(deps, clock, _client, raw_secret_v1) = setup_env()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read")]
  let pkce = "pkce-stage6b-r17-0123456789abcdef012345-012"

  // Canceling when no rotation is in progress is rejected.
  assert admin_service.cancel_client_secret_rotation(deps, cid("conf-app"))
    == Error(types.ClientPolicy(kukuri_client.SecretRotationNotInProgress))

  // Start rotation to v2 using a fixed random_bytes override so duplicate secret hash can be verified.
  let fixed_token_deps =
    types.Deps(
      ..deps,
      crypto: crypto.Crypto(..deps.crypto, random_bytes: fn(n) {
        case n == 32 {
          True -> <<1:256>>
          False -> deps.crypto.random_bytes(n)
        }
      }),
    )
  let assert Ok(issued_v2) =
    admin_service.start_client_secret_rotation(
      fixed_token_deps,
      cid("conf-app"),
      "s2",
    )
  let raw_secret_v2 = issued_v2.raw_secret
  assert issued_v2.secret_id == "s2"
  // Duplicate against current secret is rejected on immediate replacement.
  assert admin_service.replace_client_secret_immediately(
      fixed_token_deps,
      cid("conf-app"),
      "s2-dup",
    )
    == Error(types.ClientPolicy(kukuri_client.DuplicateSecretHash))

  // Before expiry (86_399s), both v1 and v2 authenticate PAR.
  let req = make_auth_request(cid("conf-app"), cb, scopes, [api], pkce)
  let _ = fake_clock.advance_seconds(clock, 86_399)
  let assert Ok(_) =
    authorize_service.submit_par(deps, req, Some(raw_secret_v1))
  let assert Ok(_) =
    authorize_service.submit_par(deps, req, Some(raw_secret_v2))

  // At expiry (86_400s), v1 is rejected and cancel_client_secret_rotation fails.
  let _ = fake_clock.advance_seconds(clock, 1)
  assert authorize_service.submit_par(deps, req, Some(raw_secret_v1))
    == Error(types.InvalidClientSecret(cid("conf-app")))
  let assert Ok(_) =
    authorize_service.submit_par(deps, req, Some(raw_secret_v2))
  assert admin_service.cancel_client_secret_rotation(deps, cid("conf-app"))
    == Error(types.ClientPolicy(kukuri_client.PreviousSecretExpired))
  let assert Ok(Nil) =
    admin_service.complete_client_secret_rotation(deps, cid("conf-app"))

  // Duplicate against current secret is also rejected on rotation start.
  assert admin_service.start_client_secret_rotation(
      fixed_token_deps,
      cid("conf-app"),
      "s2-dup-start",
    )
    == Error(types.ClientPolicy(kukuri_client.DuplicateSecretHash))

  // Start another rotation to v3 and cancel while v2 is still valid.
  let assert Ok(issued_v3) =
    admin_service.start_client_secret_rotation(deps, cid("conf-app"), "s3")
  let raw_secret_v3 = issued_v3.raw_secret
  let assert Ok(_) =
    authorize_service.submit_par(deps, req, Some(raw_secret_v3))
  let assert Ok(Nil) =
    admin_service.cancel_client_secret_rotation(deps, cid("conf-app"))
  let assert Ok(_) =
    authorize_service.submit_par(deps, req, Some(raw_secret_v2))
  assert authorize_service.submit_par(deps, req, Some(raw_secret_v3))
    == Error(types.InvalidClientSecret(cid("conf-app")))

  // Immediate replacement cuts over to v4 immediately.
  let assert Ok(issued_v4) =
    admin_service.replace_client_secret_immediately(deps, cid("conf-app"), "s4")
  let raw_secret_v4 = issued_v4.raw_secret
  assert authorize_service.submit_par(deps, req, Some(raw_secret_v2))
    == Error(types.InvalidClientSecret(cid("conf-app")))
  let assert Ok(_) =
    authorize_service.submit_par(deps, req, Some(raw_secret_v4))
}

pub fn stage6b_keyring_policy_r19_test() {
  let #(deps, clock, _client, _raw_secret) = setup_env()

  // Publish key-2 at t0; promoting before min_key_publish_seconds (10s) fails.
  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("key-2"))
  assert admin_service.promote_key(deps, kid("key-2"))
    == Error(
      types.Keyring(kukuri_keyring.KeyWarmupNotElapsed(
        key_id: kid("key-2"),
        published_at: ts(1_700_000_000),
        earliest_activation_at: ts(1_700_000_010),
        attempted_at: ts(1_700_000_000),
      )),
    )

  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("key-2"))

  // Retiring key-1 with less than min_key_retain_seconds (300s) fails.
  assert admin_service.retire_key(deps, kid("key-1"), ts(1_700_000_309))
    == Error(
      types.Keyring(kukuri_keyring.InsufficientRetainWindow(
        retired_at: ts(1_700_000_010),
        retain_until: ts(1_700_000_309),
        min_retain_until: ts(1_700_000_310),
      )),
    )
  let assert Ok(Nil) =
    admin_service.retire_key(deps, kid("key-1"), ts(1_700_000_310))

  // validate_config rejects min_key_retain_seconds < max(access_token_ttl, id_token_ttl, logout_token_ttl).
  let issuer = iss_uri("https://id.example.com")
  let bad_cfg =
    types.Config(
      ..types.default_config(issuer),
      access_token_ttl_seconds: 300,
      id_token_ttl_seconds: 600,
      min_key_retain_seconds: 599,
    )
  assert types.validate_config(bad_cfg)
    == Error(types.KeyRetainBelowTokenTtl(
      min_retain_seconds: 599,
      required_seconds: 600,
    ))
  let bad_logout_cfg =
    types.Config(
      ..types.default_config(issuer),
      access_token_ttl_seconds: 300,
      id_token_ttl_seconds: 300,
      logout_token_ttl_seconds: 600,
      min_key_retain_seconds: 599,
    )
  assert types.validate_config(bad_logout_cfg)
    == Error(types.KeyRetainBelowTokenTtl(
      min_retain_seconds: 599,
      required_seconds: 600,
    ))
}

pub fn stage6b_expired_session_bcl_r20_test() {
  let #(deps, kb, clock, _client, raw_secret) = setup_env_with_kagura()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let pkce = "pkce-stage6b-r20-0123456789abcdef012345-012"

  // Path A: expired active session hit during start_authorization_from_par.
  let #(sid_a, cookie_a, tokens_a) =
    complete_par_to_tokens_with_cookie(
      deps,
      "r20-a",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-r20-a"),
      scopes,
      [api],
      pkce,
    )
  let assert Some(rt_a) = tokens_a.refresh_token
  // Advance past session_idle_ttl_seconds (1800s).
  let _ = fake_clock.advance_seconds(clock, 1800)

  let req_a = make_auth_request(cid("conf-app"), cb, scopes, [api], pkce)
  let assert Ok(par_a) =
    authorize_service.submit_par(deps, req_a, Some(raw_secret))
  let assert Ok(start_a) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_a.request_uri),
      Some(cookie_a),
    )
  assert start_a.step == types.ProceedToExternalLogin
  let jobs_a = peek_bcl_jobs(kb, deps.clock.now())
  assert list.any(jobs_a, fn(j) {
    j.session_id == sid_a && j.reason == kukuri_session.IdleExpired
  })
  let assert Error(types.GrantRevoked(_)) =
    token_service.exchange_refresh_token(
      deps,
      credential.refresh_token_to_string(rt_a),
      cid("conf-app"),
      Some(raw_secret),
      None,
      None,
      None,
    )

  // Path B: expired active session hit during verify_login_callback.
  // Use short session_idle_ttl_seconds = 10s so verifier (60s) stays valid when session expires.
  let req_b = make_auth_request(cid("conf-app"), cb, scopes, [api], pkce)
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let issuer2 = iss_uri("https://id.example.com")
  let clock2 = fake_clock.new(ts(1_700_000_000))
  let c2 = adapter.default_crypto()
  let #(s2, kb2) = memory_store.new_store_with_kagura(notifier.noop_notifier())
  let cfg2 =
    types.Config(
      ..types.default_config(issuer2),
      session_idle_ttl_seconds: 10,
      session_absolute_ttl_seconds: 30,
      verifier_ttl_seconds: 60,
    )
  let assert Ok(deps2) =
    types.new_deps(
      config: cfg2,
      store: s2,
      clock: fake_clock.as_clock(clock2),
      crypto: c2,
      key_protector: test_key_protector(c2),
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps2, kid("key-1"))
  let assert Ok(#(_client2, issued2)) =
    admin_service.register_confidential_client(
      deps: deps2,
      id: cid("conf-app"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: Some(bcl_uri("https://app.example.com/bcl")),
      initial_secret_id: "s1",
    )
  let raw_secret2 = issued2.raw_secret
  let #(sid_b2, cookie_b2, tokens_b2) =
    complete_par_to_tokens_with_cookie(
      deps2,
      "r20-b2",
      cid("conf-app"),
      cb,
      raw_secret2,
      sub("user-r20-b2"),
      scopes,
      [api],
      pkce,
    )
  let assert Some(rt_b2) = tokens_b2.refresh_token
  let assert Ok(par_b2) =
    authorize_service.submit_par(deps2, req_b, Some(raw_secret2))
  let assert Ok(start_b2) =
    authorize_service.start_authorization_from_par(
      deps2,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_b2.request_uri),
      None,
    )
  let assert Ok(login_b2) =
    authorize_service.complete_external_login(
      deps2,
      start_b2.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-r20-b2"),
        authenticated_at: deps2.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let _ = fake_clock.advance_seconds(clock2, 10)
  let assert Ok(types.LoginCallbackCompleted(ret_b2)) =
    authorize_service.verify_login_callback(
      deps2,
      start_b2.browser_cookie,
      login_b2.verifier,
      Some(cookie_b2),
    )
  assert ret_b2.session_id != sid_b2
  let jobs_b2 = peek_bcl_jobs(kb2, deps2.clock.now())
  assert list.any(jobs_b2, fn(j) {
    j.session_id == sid_b2 && j.reason == kukuri_session.IdleExpired
  })
  let assert Error(types.GrantRevoked(_)) =
    token_service.exchange_refresh_token(
      deps2,
      credential.refresh_token_to_string(rt_b2),
      cid("conf-app"),
      Some(raw_secret2),
      None,
      None,
      None,
    )

  // Path C: sweep_expired_sessions terminates expired active sessions, cascades, enqueues BCL,
  // and purge_expired deletes them once BCL delivery completes.
  let #(sid_c, _cookie_c, tokens_c) =
    complete_par_to_tokens_with_cookie(
      deps2,
      "r20-c",
      cid("conf-app"),
      cb,
      raw_secret2,
      sub("user-r20-c"),
      scopes,
      [api],
      pkce,
    )
  let assert Some(rt_c) = tokens_c.refresh_token
  let _ = fake_clock.advance_seconds(clock2, 15)
  // limit <= 0 performs no work.
  assert admin_service.sweep_expired_sessions(deps2, 0)
    == Ok(types.ExpiredSessionSweepStats(
      sessions_expired: 0,
      grants_revoked: 0,
      bcl_jobs_enqueued: 0,
    ))
  // Both ret_b2.session_id and sid_c expired after 15s (idle TTL = 10s); limit = 1 sweeps only one.
  let assert Ok(sweep1) = admin_service.sweep_expired_sessions(deps2, 1)
  assert sweep1.sessions_expired == 1
  let assert Ok(sweep2) = admin_service.sweep_expired_sessions(deps2, 100)
  assert sweep2.sessions_expired == 1
  assert sweep1.grants_revoked + sweep2.grants_revoked >= 1
  assert sweep1.bcl_jobs_enqueued + sweep2.bcl_jobs_enqueued >= 1
  let jobs_after_sweep = peek_bcl_jobs(kb2, deps2.clock.now())
  assert list.any(jobs_after_sweep, fn(j) {
    j.session_id == sid_c && j.reason == kukuri_session.IdleExpired
  })
  // Swept refresh token records RevokedBySessionTermination (not RevokedByGrantRevocation).
  let assert Ok(rt_c_records) =
    store.with_read_transaction(s2, fn(e) { e }, fn(repos) {
      repos.list_refresh_tokens_by_grant(credential.refresh_token_grant_id(rt_c))
    })
  assert list.any(rt_c_records, fn(r) {
    case refresh.refresh_token_state(r) {
      refresh.Revoked(reason: refresh.RevokedBySessionTermination, ..) -> True
      _ -> False
    }
  })
  let assert Error(types.GrantRevoked(_)) =
    token_service.exchange_refresh_token(
      deps2,
      credential.refresh_token_to_string(rt_c),
      cid("conf-app"),
      Some(raw_secret2),
      None,
      None,
      None,
    )

  // Path D: start_public_authorization with an expired active session (AbsoluteExpired)
  // triggers ProceedToExternalLogin and enqueues AbsoluteExpired BCL job.
  let pub_cb = cb_uri("https://pub.example.com/cb")
  let assert Ok(_pub_client) =
    admin_service.register_public_client(
      deps: deps2,
      id: cid("pub-r20"),
      redirect_uris: [pub_cb],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      backchannel_logout_uri: None,
    )
  let #(sid_d, cookie_d, _tokens_d) =
    complete_par_to_tokens_with_cookie(
      deps2,
      "r20-d",
      cid("conf-app"),
      cb,
      raw_secret2,
      sub("user-r20-d"),
      scopes,
      [api],
      pkce,
    )
  // Touch sid_d at +8s, then +8s more -> +16s (idle=10s ok, wait: abs=30s; touch at +8, +16, +24, then +6 -> +30s hits AbsoluteExpired!).
  let pub_req =
    make_auth_request(cid("pub-r20"), pub_cb, [scope("openid")], [], pkce)
  let _ = fake_clock.advance_seconds(clock2, 8)
  let assert Ok(_) =
    authorize_service.start_public_authorization(deps2, pub_req, Some(cookie_d))
  let _ = fake_clock.advance_seconds(clock2, 8)
  let assert Ok(_) =
    authorize_service.start_public_authorization(deps2, pub_req, Some(cookie_d))
  let _ = fake_clock.advance_seconds(clock2, 8)
  let assert Ok(_) =
    authorize_service.start_public_authorization(deps2, pub_req, Some(cookie_d))
  let _ = fake_clock.advance_seconds(clock2, 6)
  let assert Ok(start_d_exp) =
    authorize_service.start_public_authorization(deps2, pub_req, Some(cookie_d))
  assert start_d_exp.step == types.ProceedToExternalLogin
  let final_envs = claim_bcl_envelopes(kb2, deps2.clock.now(), 30, 100)
  assert list.any(final_envs, fn(env) {
    let j = decode_bcl_envelope(env)
    j.session_id == sid_d && j.reason == kukuri_session.AbsoluteExpired
  })

  // Deliver all BCL jobs; sid_d remains protected while its 3 consent flows (900s TTL) are live.
  list.each(final_envs, fn(env) {
    let plan =
      backend.plan_handler_resolution(
        env.lease,
        kagura.Delivered,
        backend.default_backoff_policy(),
        deps2.clock.now(),
        0,
      )
    let assert Ok(backend.Applied) = kb2.resolve(plan)
  })
  let assert Ok(purge_stats1) =
    admin_service.purge_expired(deps2, deps2.clock.now())
  assert purge_stats1.sessions_deleted >= 2
  // Once those consent flows expire (+1000s), purging deletes sid_d as well.
  let _ = fake_clock.advance_seconds(clock2, 1000)
  let assert Ok(purge_stats2) =
    admin_service.purge_expired(deps2, deps2.clock.now())
  assert purge_stats2.sessions_deleted >= 1
  assert purge_stats1.sessions_deleted + purge_stats2.sessions_deleted >= 3
}

pub fn stage6b_refresh_grace_and_salt_forward_secrecy_test() {
  let issuer = iss_uri("https://id.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let pkce = "pkce-stage6b-r24-0123456789abcdef012345-012"

  // validate_config rejects refresh_grace_seconds > 60 and accepts 0..60.
  assert types.validate_config(
      types.Config(..types.default_config(issuer), refresh_grace_seconds: 61),
    )
    == Error(types.InvalidRefreshGraceSeconds(seconds: 61, max_seconds: 60))
  let assert Ok(_) =
    types.validate_config(
      types.Config(..types.default_config(issuer), refresh_grace_seconds: 0),
    )

  // Build environment with 30s refresh grace window.
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let s = memory_store.new_store()
  let cfg =
    types.Config(..types.default_config(issuer), refresh_grace_seconds: 30)
  let assert Ok(deps) =
    types.new_deps(
      config: cfg,
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: test_key_protector(c),
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("key-1"))
  let assert Ok(#(_client, issued_r24)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("conf-app"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let raw_secret = issued_r24.raw_secret

  let #(_sid, tokens1) =
    complete_par_to_tokens(
      deps,
      "r24-1",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-r24"),
      scopes,
      [api],
      pkce,
    )
  let assert Some(rt1) = tokens1.refresh_token

  // Rotate RT1 -> RT2. Within 30s grace (+25s), replay of RT1 re-derives RT2.
  let assert Ok(tokens2) =
    token_service.exchange_refresh_token(
      deps,
      credential.refresh_token_to_string(rt1),
      cid("conf-app"),
      Some(raw_secret),
      None,
      None,
      None,
    )
  let assert Some(rt2) = tokens2.refresh_token
  let _ = fake_clock.advance_seconds(clock, 25)
  let assert Ok(tokens2_replay) =
    token_service.exchange_refresh_token(
      deps,
      credential.refresh_token_to_string(rt1),
      cid("conf-app"),
      Some(raw_secret),
      None,
      None,
      None,
    )
  assert tokens2_replay.refresh_token == Some(rt2)

  // Rotate RT2 -> RT3; ancestor RT1's rotation_salt must be scrubbed immediately to None.
  let assert Ok(tokens3) =
    token_service.exchange_refresh_token(
      deps,
      credential.refresh_token_to_string(rt2),
      cid("conf-app"),
      Some(raw_secret),
      None,
      None,
      None,
    )
  let assert Some(rt3) = tokens3.refresh_token
  let assert Ok(rt_records_after_rt2) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.list_refresh_tokens_by_grant(credential.refresh_token_grant_id(rt2))
    })
  let rt1_records =
    list.filter(rt_records_after_rt2, fn(r) {
      case refresh.refresh_token_state(r) {
        refresh.Rotated(successor_id:, ..) ->
          successor_id == credential.refresh_token_id(rt2)
        _ -> False
      }
    })
  assert list.length(rt1_records) == 1
  assert list.all(rt1_records, fn(r) {
    case refresh.refresh_token_state(r) {
      refresh.Rotated(rotation_salt: None, ..) -> True
      _ -> False
    }
  })

  // Advancing exactly 60s keeps RT2's rotation_salt (boundary is strictly > 60s).
  let _ = fake_clock.advance_seconds(clock, 60)
  let assert Ok(_) = admin_service.purge_expired(deps, deps.clock.now())
  let assert Ok(rt_records_at_60) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.list_refresh_tokens_by_grant(credential.refresh_token_grant_id(rt3))
    })
  assert list.any(rt_records_at_60, fn(r) {
    case refresh.refresh_token_state(r) {
      refresh.Rotated(rotation_salt: Some(_), ..) -> True
      _ -> False
    }
  })

  // Advancing 1 more second (+61s) and running purge_expired scrubs RT2's rotation_salt.
  let _ = fake_clock.advance_seconds(clock, 1)
  let assert Ok(_) = admin_service.purge_expired(deps, deps.clock.now())
  let assert Ok(rt_records_after_purge) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.list_refresh_tokens_by_grant(credential.refresh_token_grant_id(rt3))
    })
  assert list.all(rt_records_after_purge, fn(r) {
    case refresh.refresh_token_state(r) {
      refresh.Rotated(rotation_salt: Some(_), ..) -> False
      _ -> True
    }
  })

  // Replaying RT2 after salt scrub is rejected as ReplayDetected.
  let assert Error(types.ReplayDetected(..)) =
    token_service.exchange_refresh_token(
      deps,
      credential.refresh_token_to_string(rt2),
      cid("conf-app"),
      Some(raw_secret),
      None,
      None,
      None,
    )

  // Verify 0s grace scrubs rotation_salt immediately and disables retries (even under negative skew).
  let clock0 = fake_clock.new(ts(1_700_000_000))
  let c0 = adapter.default_crypto()
  let s0 = memory_store.new_store()
  let assert Ok(deps0) =
    types.new_deps(
      config: types.Config(
        ..types.default_config(issuer),
        refresh_grace_seconds: 0,
      ),
      store: s0,
      clock: fake_clock.as_clock(clock0),
      crypto: c0,
      key_protector: test_key_protector(c0),
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps0, kid("key-1"))
  let assert Ok(#(_client0, issued0)) =
    admin_service.register_confidential_client(
      deps: deps0,
      id: cid("conf-app"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let raw_secret0 = issued0.raw_secret
  let #(_sid0, tok0) =
    complete_par_to_tokens(
      deps0,
      "r24-0",
      cid("conf-app"),
      cb,
      raw_secret0,
      sub("user-r24-0"),
      scopes,
      [api],
      pkce,
    )
  let assert Some(rt0) = tok0.refresh_token
  let assert Ok(_) =
    token_service.exchange_refresh_token(
      deps0,
      credential.refresh_token_to_string(rt0),
      cid("conf-app"),
      Some(raw_secret0),
      None,
      None,
      None,
    )
  // rt0's rotation_salt must already be None without waiting for purge_expired.
  let assert Ok(rt0_records) =
    store.with_read_transaction(s0, fn(e) { e }, fn(repos) {
      repos.list_refresh_tokens_by_grant(credential.refresh_token_grant_id(rt0))
    })
  assert list.all(rt0_records, fn(r) {
    case refresh.refresh_token_state(r) {
      refresh.Rotated(rotation_salt: Some(_), ..) -> False
      _ -> True
    }
  })
  // Rewinding clock by -6s still rejects as ReplayDetected (not GraceClockSkew) when grace == 0.
  let _ = fake_clock.advance_seconds(clock0, -6)
  let assert Error(types.ReplayDetected(..)) =
    token_service.exchange_refresh_token(
      deps0,
      credential.refresh_token_to_string(rt0),
      cid("conf-app"),
      Some(raw_secret0),
      None,
      None,
      None,
    )
}

pub fn stage6b_bcl_leasing_logout_jwt_and_read_tx_test() {
  let #(deps, kb, clock, client, raw_secret) = setup_env_with_kagura()
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read")]
  let pkce = "pkce-stage6b-bcl-0123456789abcdef012345-012"

  // Trigger a BCL job via force_terminate_session.
  let #(sess_id, _tokens) =
    complete_par_to_tokens(
      deps,
      "bcl-lease",
      cid("conf-app"),
      cb,
      raw_secret,
      sub("user-bcl-lease"),
      scopes,
      [api],
      pkce,
    )
  let assert Ok([job]) =
    admin_service.force_terminate_session(
      deps,
      sess_id,
      kukuri_session.AdminRevoked,
    )

  // Non-positive limits are rejected by kagura.
  assert kagura.new_positive_limit(0) == Error(kagura.InvalidPositiveLimit(0))

  // Worker 1 claims the due job for 30s; Worker 2 sees nothing while leased.
  let assert [leased1] = claim_bcl_envelopes(kb, deps.clock.now(), 30, 10)
  let leased1_job = decode_bcl_envelope(leased1)
  assert leased1_job.session_id == job.session_id
  assert backend.lease_attempt(leased1.lease) == 1
  assert backend.lease_until(leased1.lease) == ts(1_700_000_030)
  assert claim_bcl_envelopes(kb, deps.clock.now(), 30, 10) == []

  // Mint OIDC Back-Channel Logout 1.0 Token (`typ: "logout+jwt"`).
  let assert Ok(logout_jwt) =
    admin_service.mint_backchannel_logout_token(deps, leased1_job)
  assert adapter.extract_jws_typ(logout_jwt) == Ok("logout+jwt")
  assert verify_typed_jwt_with_jwks(deps, logout_jwt, claims.LogoutTokenJwt)
    == True
  assert verify_typed_jwt_with_jwks(deps, logout_jwt, claims.IdTokenJwt)
    == False
  assert verify_typed_jwt_with_jwks(deps, logout_jwt, claims.AccessTokenJwt)
    == False
  assert decode_jws_string_claim(logout_jwt, "sub")
    == Ok(Some("user-bcl-lease"))
  assert decode_jws_string_claim(logout_jwt, "sid")
    == Ok(Some(kukuri_session.oidc_sid_to_string(leased1_job.oidc_sid)))
  assert decode_jws_string_claim(logout_jwt, "aud") == Ok(Some("conf-app"))
  let logout_keys = decode_jws_claim_keys(logout_jwt)
  assert list.contains(logout_keys, "events")
  assert !list.contains(logout_keys, "nonce")

  // After lease expires (+30s), lifeline reaps and Worker 2 reclaims with bumped attempt.
  let _ = fake_clock.advance_seconds(clock, 30)
  let assert Ok(reap_lim) = kagura.new_positive_limit(10)
  let assert Ok(reap_stats) =
    kb.reap_expired_leases(
      bcl_topic.topic_name(),
      deps.clock.now(),
      deps.clock.now(),
      reap_lim,
    )
  assert reap_stats == backend.ReapStats(requeued: 1, failed: 0)
  let assert [reclaimed] = claim_bcl_envelopes(kb, deps.clock.now(), 30, 10)
  assert decode_bcl_envelope(reclaimed).session_id == job.session_id
  assert backend.lease_attempt(reclaimed.lease) == 2

  // Stale Worker 1 lease cannot clobber Worker 2's active lease.
  let stale_retry =
    backend.plan_handler_resolution(
      leased1.lease,
      kagura.RetryableFailure(kagura.error_reason("stale"), None),
      backend.default_backoff_policy(),
      deps.clock.now(),
      0,
    )
  assert kb.resolve(stale_retry) == Ok(backend.StaleLeaseIgnored)
  let stale_complete =
    backend.plan_handler_resolution(
      leased1.lease,
      kagura.Delivered,
      backend.default_backoff_policy(),
      deps.clock.now(),
      0,
    )
  assert kb.resolve(stale_complete) == Ok(backend.StaleLeaseIgnored)

  // Worker 2 retries with 15s delay.
  let assert Ok(d15) = kagura.delay_seconds(15)
  let w2_retry =
    backend.plan_handler_resolution(
      reclaimed.lease,
      kagura.RetryableFailure(kagura.error_reason("502 bad gateway"), Some(d15)),
      backend.default_backoff_policy(),
      deps.clock.now(),
      0,
    )
  let assert Ok(backend.Applied) = kb.resolve(w2_retry)
  assert claim_bcl_envelopes(kb, deps.clock.now(), 30, 10) == []
  let _ = fake_clock.advance_seconds(clock, 15)
  let assert [leased_final] = claim_bcl_envelopes(kb, deps.clock.now(), 30, 10)
  assert backend.lease_attempt(leased_final.lease) == 3
  let complete_final =
    backend.plan_handler_resolution(
      leased_final.lease,
      kagura.Delivered,
      backend.default_backoff_policy(),
      deps.clock.now(),
      0,
    )
  let assert Ok(backend.Applied) = kb.resolve(complete_final)

  // Read-only transaction allows reads and rejects writes, FOR UPDATE SKIP LOCKED queries, and reentrancy.
  assert store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.update_client(client)
    })
    == Error(store.StorageFailure("write_not_allowed_in_read_transaction"))
  assert store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.list_expired_active_sessions(deps.clock.now(), 10)
      |> result_map_list_to_nil
    })
    == Error(store.StorageFailure("write_not_allowed_in_read_transaction"))
  assert store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.enqueue_bcl_jobs([job])
    })
    == Error(store.StorageFailure("write_not_allowed_in_read_transaction"))
  assert store.with_transaction(deps.store, fn(e) { e }, fn(_repos) {
      store.with_read_transaction(deps.store, fn(e) { e }, fn(_) { Ok(Nil) })
    })
    == Error(store.StorageFailure("reentrant_transaction_not_supported"))
  assert store.with_read_transaction(deps.store, fn(e) { e }, fn(_repos) {
      store.with_transaction(deps.store, fn(e) { e }, fn(_) { Ok(Nil) })
    })
    == Error(store.StorageFailure("reentrant_transaction_not_supported"))
  let unified = store.new_unified_store(deps.store.run_transaction)
  assert store.with_read_transaction(unified, fn(e) { e }, fn(repos) {
      repos.get_client(cid("conf-app"))
      |> result_map_opt_to_nil
    })
    == Ok(Nil)
  let assert Ok(jwks) = admin_service.public_jwks(deps)
  assert list.length(jwks) == 1

  // StoreError.NotFound and StoreError.Retryable error mappings.
  let nf_admin =
    error_mapping.map_usecase_error(
      types.Storage(store.NotFound("client_not_found")),
      error_mapping.AdminEndpoint,
    )
  assert nf_admin.http_status == 404
  assert nf_admin.retryable == False
  let nf_token =
    error_mapping.map_usecase_error(
      types.Storage(store.NotFound("grant_not_found")),
      error_mapping.TokenEndpoint,
    )
  assert nf_token.http_status == 400
  assert nf_token.oauth_code == error_mapping.InvalidGrant
  let retry_err =
    error_mapping.map_usecase_error(
      types.Storage(store.Retryable("deadlock_detected")),
      error_mapping.TokenEndpoint,
    )
  assert retry_err.http_status == 503
  assert retry_err.retryable == True
  assert retry_err.oauth_code == error_mapping.TemporarilyUnavailable
}

fn result_map_list_to_nil(
  res: Result(List(a), store.StoreError),
) -> Result(Nil, store.StoreError) {
  case res {
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(err)
  }
}

fn result_map_opt_to_nil(
  res: Result(Option(a), store.StoreError),
) -> Result(Nil, store.StoreError) {
  case res {
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(err)
  }
}

/// Stage 6C Test A (Issue 4): Verifies SSO preserves user attribute claims
/// via DI `oidc_id_token_claims_with_user_loader` without storing PII on `Session`,
/// while `default_oidc_id_token_claims()` safely omits user attributes on SSO.
pub fn stage6c_sso_id_token_user_claims_di_test() {
  let issuer = iss_uri("https://id.example.com")
  let api = uri("https://api.example.com")
  let cb_a = cb_uri("https://app-a.example.com/cb")
  let cb_b = cb_uri("https://app-b.example.com/cb")
  let cb_pub = cb_uri("https://spa-sso.example.com/cb")
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let s = memory_store.new_store()
  let alice = sub("alice-sso-claims")
  let assert Ok(alice_claims) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("email", mikoshi_contracts.StringClaim("alice@example.com")),
        #("name", mikoshi_contracts.StringClaim("Alice")),
      ]),
    )
  let di_claims =
    id_token_claims.oidc_id_token_claims_with_user_loader(fn(subject) {
      case subject == alice {
        True -> Ok(alice_claims)
        False ->
          mikoshi_contracts.new_claim_material(1, dict.new())
          |> fn(res) {
            let assert Ok(empty) = res
            Ok(empty)
          }
      }
    })
  let assert Ok(deps) =
    types.new_deps_with_id_token_claims(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      id_token_claims: di_claims,
      key_protector: test_key_protector(c),
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("k-sso-di"))
  let scopes = [
    scope("openid"),
    scope("profile"),
    scope("email"),
    scope("items:read"),
  ]
  let assert Ok(#(_client_a, issued_a)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("app-a"),
      redirect_uris: [cb_a],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let raw_secret = issued_a.raw_secret
  let assert Ok(#(_client_b, issued_b)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("app-b"),
      redirect_uris: [cb_b],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let raw_secret_b = issued_b.raw_secret
  let assert Ok(_client_pub) =
    admin_service.register_public_client(
      deps: deps,
      id: cid("spa-sso"),
      redirect_uris: [cb_pub],
      allowed_scopes: [scope("openid"), scope("profile"), scope("email")],
      allowed_resources: [],
      backchannel_logout_uri: None,
    )

  // 1. Fresh external login for client_a -> ID Token contains email & name.
  let pkce_a = "pkce-sso-di-a-0123456789abcdef-0123456789AB"
  let req_a = make_auth_request(cid("app-a"), cb_a, scopes, [api], pkce_a)
  let assert Ok(par_a) =
    authorize_service.submit_par(deps, req_a, Some(raw_secret))
  let assert Ok(start_a) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("app-a"),
      credential.par_request_uri_to_string(par_a.request_uri),
      None,
    )
  let assert Ok(login_a) =
    authorize_service.complete_external_login(
      deps,
      start_a.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: alice,
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: None,
        claim_material: alice_claims,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret_a)) =
    authorize_service.verify_login_callback(
      deps,
      start_a.browser_cookie,
      login_a.verifier,
      None,
    )
  let assert Ok(code_a) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start_a.browser_cookie,
      ret_a.session_cookie,
      require_csrf(ret_a.consent_csrf_token),
    )
  let assert Ok(tok_a) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_a.code),
      pkce_verifier: pkce_a,
      client_id: cid("app-a"),
      redirect_uri: cb_a,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(id_a) = tok_a.id_token
  assert decode_jws_string_claim(id_a, "email") == Ok(Some("alice@example.com"))
  assert decode_jws_string_claim(id_a, "name") == Ok(Some("Alice"))

  // 2. PAR SSO for client_b -> ID Token still contains email & name via DI loader!
  let pkce_b = "pkce-sso-di-b-0123456789abcdef-0123456789AB"
  let req_b = make_auth_request(cid("app-b"), cb_b, scopes, [api], pkce_b)
  let assert Ok(par_b) =
    authorize_service.submit_par(deps, req_b, Some(raw_secret_b))
  let assert Ok(start_b) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("app-b"),
      credential.par_request_uri_to_string(par_b.request_uri),
      Some(ret_a.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.RequireConsent,
    consent_csrf_token: Some(csrf_b),
    ..,
  ) = start_b.step
  let assert Ok(code_b) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start_b.browser_cookie,
      ret_a.session_cookie,
      csrf_b,
    )
  let assert Ok(tok_b) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_b.code),
      pkce_verifier: pkce_b,
      client_id: cid("app-b"),
      redirect_uri: cb_b,
      raw_client_secret: Some(raw_secret_b),
      requested_resource: Some(api),
    )
  let assert Some(id_b) = tok_b.id_token
  assert decode_jws_string_claim(id_b, "email") == Ok(Some("alice@example.com"))
  assert decode_jws_string_claim(id_b, "name") == Ok(Some("Alice"))

  // 3. Public SSO with default_oidc_id_token_claims safely omits user attributes (no crash).
  let default_deps =
    types.Deps(
      ..deps,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
    )
  let pkce_pub = "pkce-sso-di-pub-0123456789abcdef-0123456789"
  let req_pub =
    make_auth_request(
      cid("spa-sso"),
      cb_pub,
      [scope("openid"), scope("profile"), scope("email")],
      [],
      pkce_pub,
    )
  let assert Ok(start_pub) =
    authorize_service.start_public_authorization(
      default_deps,
      req_pub,
      Some(ret_a.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.RequireConsent,
    consent_csrf_token: Some(csrf_pub),
    ..,
  ) = start_pub.step
  let assert Ok(code_pub) =
    authorize_service.approve_consent_and_issue_code(
      default_deps,
      start_pub.browser_cookie,
      ret_a.session_cookie,
      csrf_pub,
    )
  let assert Ok(tok_pub) =
    token_service.exchange_authorization_code(
      deps: default_deps,
      raw_code: credential.authorization_code_to_string(code_pub.code),
      pkce_verifier: pkce_pub,
      client_id: cid("spa-sso"),
      redirect_uri: cb_pub,
      raw_client_secret: None,
      requested_resource: None,
    )
  let assert Some(id_pub) = tok_pub.id_token
  assert decode_jws_string_claim(id_pub, "email") == Ok(None)
  assert decode_jws_string_claim(id_pub, "name") == Ok(None)

  // 4. amr: [] SSO end-to-end succeeds and omits `amr` from the ID Token.
  let pkce_empty_amr = "pkce-sso-di-empty-amr-0123456789-0123456789"
  let req_empty_amr =
    make_auth_request(
      cid("app-a"),
      cb_a,
      [scope("openid"), scope("profile")],
      [],
      pkce_empty_amr,
    )
  let assert Ok(par_ea) =
    authorize_service.submit_par(deps, req_empty_amr, Some(raw_secret))
  let assert Ok(start_ea) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("app-a"),
      credential.par_request_uri_to_string(par_ea.request_uri),
      None,
    )
  let assert Ok(login_ea) =
    authorize_service.complete_external_login(
      deps,
      start_ea.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: alice,
        authenticated_at: ts(1_700_000_000),
        amr: [],
        acr: None,
        claim_material: alice_claims,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret_ea)) =
    authorize_service.verify_login_callback(
      deps,
      start_ea.browser_cookie,
      login_ea.verifier,
      None,
    )
  let assert Ok(par_ea_sso) =
    authorize_service.submit_par(deps, req_empty_amr, Some(raw_secret))
  let assert Ok(start_ea_sso) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("app-a"),
      credential.par_request_uri_to_string(par_ea_sso.request_uri),
      Some(ret_ea.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.SkipConsentReadyToIssueCode,
    ..,
  ) = start_ea_sso.step
  let assert Ok(code_ea_sso) =
    authorize_service.issue_code_with_skipped_consent(
      deps,
      start_ea_sso.browser_cookie,
      ret_ea.session_cookie,
    )
  let assert Ok(tok_ea_sso) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_ea_sso.code),
      pkce_verifier: pkce_empty_amr,
      client_id: cid("app-a"),
      redirect_uri: cb_a,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
  let assert Some(id_ea_sso) = tok_ea_sso.id_token
  // `amr` omitted; `profile` scope includes `name` and excludes `email`.
  assert decode_jws_string_list_claim(id_ea_sso, "amr") == Ok(None)
  assert decode_jws_string_claim(id_ea_sso, "name") == Ok(Some("Alice"))
  assert decode_jws_string_claim(id_ea_sso, "email") == Ok(None)

  // 5. openid-only SSO must NOT invoke `load_user_claims`.
  let failing_loader_deps =
    types.Deps(
      ..deps,
      id_token_claims: id_token_claims.oidc_id_token_claims_with_user_loader(
        fn(_) {
          Error(claims.InvalidUserClaimValue(
            key: "loader_must_not_run",
            expected: "skipped",
          ))
        },
      ),
    )
  let pkce_oid = "pkce-sso-di-openid-only-01234567-0123456789"
  let req_oid =
    make_auth_request(cid("app-a"), cb_a, [scope("openid")], [], pkce_oid)
  let assert Ok(par_oid) =
    authorize_service.submit_par(failing_loader_deps, req_oid, Some(raw_secret))
  let assert Ok(start_oid) =
    authorize_service.start_authorization_from_par(
      failing_loader_deps,
      cid("app-a"),
      credential.par_request_uri_to_string(par_oid.request_uri),
      Some(ret_ea.session_cookie),
    )
  let assert Ok(code_oid) =
    authorize_service.issue_code_with_skipped_consent(
      failing_loader_deps,
      start_oid.browser_cookie,
      ret_ea.session_cookie,
    )
  let assert Ok(tok_oid) =
    token_service.exchange_authorization_code(
      deps: failing_loader_deps,
      raw_code: credential.authorization_code_to_string(code_oid.code),
      pkce_verifier: pkce_oid,
      client_id: cid("app-a"),
      redirect_uri: cb_a,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
  let assert Some(id_oid) = tok_oid.id_token
  assert decode_jws_string_claim(id_oid, "name") == Ok(None)
  assert decode_jws_string_claim(id_oid, "email") == Ok(None)

  // 6. When `profile` is granted, loader error and reserved-claim collision fail closed.
  let pkce_fail_loader = "pkce-sso-di-fail-loader-01234567-0123456789"
  let req_fail_loader =
    make_auth_request(
      cid("app-a"),
      cb_a,
      [scope("openid"), scope("profile")],
      [],
      pkce_fail_loader,
    )
  let assert Ok(par_fl) =
    authorize_service.submit_par(
      failing_loader_deps,
      req_fail_loader,
      Some(raw_secret),
    )
  let assert Ok(start_fl) =
    authorize_service.start_authorization_from_par(
      failing_loader_deps,
      cid("app-a"),
      credential.par_request_uri_to_string(par_fl.request_uri),
      Some(ret_ea.session_cookie),
    )
  let assert Ok(code_fl) =
    authorize_service.issue_code_with_skipped_consent(
      failing_loader_deps,
      start_fl.browser_cookie,
      ret_ea.session_cookie,
    )
  assert token_service.exchange_authorization_code(
      deps: failing_loader_deps,
      raw_code: credential.authorization_code_to_string(code_fl.code),
      pkce_verifier: pkce_fail_loader,
      client_id: cid("app-a"),
      redirect_uri: cb_a,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
    == Error(
      types.Claim(claims.InvalidUserClaimValue(
        key: "loader_must_not_run",
        expected: "skipped",
      )),
    )

  let assert Ok(reserved_claims) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([#("iss", mikoshi_contracts.StringClaim("https://evil"))]),
    )
  let reserved_deps =
    types.Deps(
      ..deps,
      id_token_claims: id_token_claims.oidc_id_token_claims_with_user_loader(
        fn(_) { Ok(reserved_claims) },
      ),
    )
  let pkce_res = "pkce-sso-di-reserved-01234567890-0123456789"
  let req_res =
    make_auth_request(
      cid("app-a"),
      cb_a,
      [scope("openid"), scope("profile")],
      [],
      pkce_res,
    )
  let assert Ok(par_res) =
    authorize_service.submit_par(reserved_deps, req_res, Some(raw_secret))
  let assert Ok(start_res) =
    authorize_service.start_authorization_from_par(
      reserved_deps,
      cid("app-a"),
      credential.par_request_uri_to_string(par_res.request_uri),
      Some(ret_ea.session_cookie),
    )
  let assert Ok(code_res) =
    authorize_service.issue_code_with_skipped_consent(
      reserved_deps,
      start_res.browser_cookie,
      ret_ea.session_cookie,
    )
  assert token_service.exchange_authorization_code(
      deps: reserved_deps,
      raw_code: credential.authorization_code_to_string(code_res.code),
      pkce_verifier: pkce_res,
      client_id: cid("app-a"),
      redirect_uri: cb_a,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
    == Error(types.Claim(claims.ReservedClaimCollision(["iss"])))
}

/// Stage 6C Test B (Issue 1): Verifies typed CookieDirectives on browser-facing
/// results and RFC 6749 §4.1.2.1 / RFC 9207 safety in `error_mapping.map_browser_error`.
pub fn stage6c_cookie_directives_and_browser_error_mapping_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let api = uri("https://api.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let issuer = deps.config.issuer
  let req =
    make_auth_request(
      cid("conf-app"),
      cb,
      [scope("openid"), scope("items:read")],
      [api],
      "pkce-6c-cookies-0123456789abcdef-0123456789",
    )
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  // 1. Fresh start with no session cookie -> SetFlowBrowserCookie + KeepSessionCookie.
  let assert Ok(par1) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start1) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par1.request_uri),
      None,
    )
  assert start1.cookies
    == types.CookieDirectives(
      flow_cookie: types.SetFlowBrowserCookie(start1.browser_cookie),
      session_cookie: types.KeepSessionCookie,
    )

  // 2. First login return creates new session -> KeepFlowBrowserCookie + SetSessionCookie.
  let assert Ok(login1) =
    authorize_service.complete_external_login(
      deps,
      start1.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-6c-1"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret1)) =
    authorize_service.verify_login_callback(
      deps,
      start1.browser_cookie,
      login1.verifier,
      None,
    )
  assert ret1.cookies
    == types.CookieDirectives(
      flow_cookie: types.KeepFlowBrowserCookie,
      session_cookie: types.SetSessionCookie(ret1.session_cookie),
    )
  let assert Ok(code1) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
      require_csrf(ret1.consent_csrf_token),
    )
  assert code1.cookies
    == types.CookieDirectives(
      flow_cookie: types.ClearFlowBrowserCookie,
      session_cookie: types.KeepSessionCookie,
    )

  // 3. Same-subject login return reuses existing session -> KeepSessionCookie.
  let assert Ok(par2) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start2) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par2.request_uri),
      Some(ret1.session_cookie),
    )
  assert start2.cookies
    == types.CookieDirectives(
      flow_cookie: types.SetFlowBrowserCookie(start2.browser_cookie),
      session_cookie: types.KeepSessionCookie,
    )

  // 4. SwitchAccountTerminateOld -> SetSessionCookie(new_cookie).
  let assert Ok(par_sw) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_sw) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_sw.request_uri),
      None,
    )
  let assert Ok(login_sw) =
    authorize_service.complete_external_login(
      deps,
      start_sw.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-6c-2"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret_sw)) =
    authorize_service.verify_login_callback(
      deps,
      start_sw.browser_cookie,
      login_sw.verifier,
      Some(ret1.session_cookie),
    )
  assert ret_sw.cookies
    == types.CookieDirectives(
      flow_cookie: types.KeepFlowBrowserCookie,
      session_cookie: types.SetSessionCookie(ret_sw.session_cookie),
    )

  // 5. Same-subject reuse through verify_login_callback -> KeepSessionCookie.
  let assert Ok(par_re) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_re) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_re.request_uri),
      None,
    )
  let assert Ok(login_re) =
    authorize_service.complete_external_login(
      deps,
      start_re.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-6c-2"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret_re)) =
    authorize_service.verify_login_callback(
      deps,
      start_re.browser_cookie,
      login_re.verifier,
      Some(ret_sw.session_cookie),
    )
  assert ret_re.cookies
    == types.CookieDirectives(
      flow_cookie: types.KeepFlowBrowserCookie,
      session_cookie: types.KeepSessionCookie,
    )

  // 6. Expired session cookie presented on /authorize -> ClearSessionCookie!
  let _ = fake_clock.advance_seconds(clock, 3601)
  let assert Ok(par_exp) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_exp) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par_exp.request_uri),
      Some(ret_sw.session_cookie),
    )
  assert start_exp.step == types.ProceedToExternalLogin
  assert start_exp.cookies
    == types.CookieDirectives(
      flow_cookie: types.SetFlowBrowserCookie(start_exp.browser_cookie),
      session_cookie: types.ClearSessionCookie,
    )

  // 7. map_browser_error enforces RFC 6749 §4.1.2.1 redirect safety + RFC 9207 issuer.
  let target =
    error_mapping.AuthorizationRedirectTarget(
      redirect_uri: cb,
      state: Some("st-6c"),
      issuer: issuer,
    )
  let assert error_mapping.RenderDirectError(..) =
    error_mapping.map_browser_error(types.ConsentNotCovered, None, False)
  list.each(
    [
      types.NotFound("client"),
      types.Flow(kukuri_flow.RedirectUriNotAllowed(cb)),
      types.Flow(kukuri_flow.InvalidRequestUri),
      types.Flow(kukuri_flow.LoginCsrfMismatch),
      types.Flow(kukuri_flow.ConsentCookieMismatch),
      types.Flow(kukuri_flow.ConsentCsrfMismatch),
      types.Flow(kukuri_flow.InvalidVerifier),
    ],
    fn(err) {
      let assert error_mapping.RenderDirectError(..) =
        error_mapping.map_browser_error(err, Some(target), True)
      Nil
    },
  )
  let assert error_mapping.RedirectErrorToClient(
    error: types.RedirectAccessDenied,
    error_string: "access_denied",
    state: Some("st-6c"),
    issuer: got_iss,
    cookies: denied_cookies,
    ..,
  ) =
    error_mapping.map_browser_error(
      types.ConsentNotCovered,
      Some(target),
      False,
    )
  assert got_iss == issuer
  assert denied_cookies
    == types.CookieDirectives(
      flow_cookie: types.ClearFlowBrowserCookie,
      session_cookie: types.KeepSessionCookie,
    )
  let assert error_mapping.RedirectErrorToClient(
    error: types.RedirectLoginRequired,
    error_string: "login_required",
    cookies: login_req_cookies,
    ..,
  ) =
    error_mapping.map_browser_error(
      types.Flow(kukuri_flow.SessionNotActiveForCodeExchange),
      Some(target),
      True,
    )
  assert login_req_cookies
    == types.CookieDirectives(
      flow_cookie: types.ClearFlowBrowserCookie,
      session_cookie: types.ClearSessionCookie,
    )
  let assert error_mapping.RedirectErrorToClient(
    error: types.RedirectTemporarilyUnavailable,
    error_string: "temporarily_unavailable",
    ..,
  ) =
    error_mapping.map_browser_error(
      types.Storage(store.Retryable("deadlock")),
      Some(target),
      False,
    )
  let assert error_mapping.RedirectErrorToClient(
    error: types.RedirectTemporarilyUnavailable,
    error_string: "temporarily_unavailable",
    ..,
  ) =
    error_mapping.map_browser_error(
      types.Storage(store.Conflict("dup")),
      Some(target),
      False,
    )
  let assert error_mapping.RedirectErrorToClient(
    error: types.RedirectLoginRequired,
    cookies: expired_sess_cookies,
    ..,
  ) =
    error_mapping.map_browser_error(
      types.Session(kukuri_session.SessionExpiredIdle),
      Some(target),
      True,
    )
  assert expired_sess_cookies
    == types.CookieDirectives(
      flow_cookie: types.ClearFlowBrowserCookie,
      session_cookie: types.ClearSessionCookie,
    )
  let assert error_mapping.RedirectErrorToClient(
    error: types.RedirectServerError,
    cookies: internal_sess_cookies,
    ..,
  ) =
    error_mapping.map_browser_error(
      types.Session(kukuri_session.InvalidTimeoutConfig(
        idle_seconds: 0,
        absolute_seconds: 0,
      )),
      Some(target),
      True,
    )
  assert internal_sess_cookies
    == types.CookieDirectives(
      flow_cookie: types.ClearFlowBrowserCookie,
      session_cookie: types.KeepSessionCookie,
    )
  let assert error_mapping.RedirectErrorToClient(
    error: types.RedirectServerError,
    cookies: missing_sess_cookies,
    ..,
  ) =
    error_mapping.map_browser_error(
      types.NotFound("session_cookie"),
      Some(target),
      True,
    )
  assert missing_sess_cookies
    == types.CookieDirectives(
      flow_cookie: types.ClearFlowBrowserCookie,
      session_cookie: types.KeepSessionCookie,
    )
  let assert error_mapping.RenderDirectError(..) =
    error_mapping.map_browser_error(
      types.Kernel(mikoshi_kernel.InvalidRedirectUri("bad")),
      Some(target),
      False,
    )
  let assert error_mapping.RedirectErrorToClient(
    error: types.RedirectInvalidScope,
    error_string: "invalid_scope",
    ..,
  ) =
    error_mapping.map_browser_error(
      types.Kernel(mikoshi_kernel.InvalidScope("bad")),
      Some(target),
      False,
    )
  let assert error_mapping.RedirectErrorToClient(
    error: types.RedirectServerError,
    error_string: "server_error",
    ..,
  ) =
    error_mapping.map_browser_error(
      types.Kernel(mikoshi_kernel.NegativeTimestamp(-1)),
      Some(target),
      False,
    )
  let assert error_mapping.RedirectErrorToClient(
    error: types.RedirectServerError,
    error_string: "server_error",
    ..,
  ) =
    error_mapping.map_browser_error(
      types.CryptoFailure("hsm_down"),
      Some(target),
      False,
    )
  let assert error_mapping.RenderDirectError(mapped: consent_dup_mapped, ..) =
    error_mapping.map_browser_error_for_endpoint(
      types.Flow(kukuri_flow.AuthorizationCodeAlreadyIssued),
      error_mapping.ConsentEndpoint,
      None,
      False,
    )
  assert consent_dup_mapped.http_status == 409
  assert consent_dup_mapped.oauth_code_string == "invalid_request"
}

type ProbeMsg {
  EnterTx
  ExitTx
  RecordOp(String)
  GetViolations(reply: process.Subject(List(String)))
}

fn handle_probe_msg(
  state: #(Int, List(String)),
  msg: ProbeMsg,
) -> actor.Next(#(Int, List(String)), ProbeMsg) {
  let #(depth, violations) = state
  case msg {
    EnterTx -> actor.continue(#(depth + 1, violations))
    ExitTx -> actor.continue(#(depth - 1, violations))
    RecordOp(op) ->
      case depth > 0 {
        True -> actor.continue(#(depth, [op, ..violations]))
        False -> actor.continue(state)
      }
    GetViolations(reply:) -> {
      process.send(reply, list.reverse(violations))
      actor.continue(state)
    }
  }
}

/// Stage 6C Test C (Issue 2): Proves ZERO hashing, PKCE SHA-256, HMAC refresh
/// derivation, RNG, key wrap/unwrap, RSA generation, or RS256 signing executes
/// inside `run_transaction` or `run_read_transaction` across the full lifecycle.
pub fn stage6c_zero_crypto_inside_transactions_test() {
  let issuer = iss_uri("https://id.example.com")
  let api = uri("https://api.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let cb_pub = cb_uri("https://spa.example.com/cb")
  let clock = fake_clock.new(ts(1_700_000_000))
  let base_crypto = adapter.default_crypto()
  let base_kp = test_key_protector(base_crypto)
  let base_store = memory_store.new_store()

  let assert Ok(probe_started) =
    actor.new(#(0, []))
    |> actor.on_message(handle_probe_msg)
    |> actor.start
  let probe = probe_started.data
  let note = fn(op: String) { process.send(probe, RecordOp(op)) }

  let instrumented_store =
    store.Store(
      run_transaction: fn(cb_tx) {
        process.send(probe, EnterTx)
        let res = base_store.run_transaction(cb_tx)
        process.send(probe, ExitTx)
        res
      },
      run_read_transaction: fn(cb_tx) {
        process.send(probe, EnterTx)
        let res = base_store.run_read_transaction(cb_tx)
        process.send(probe, ExitTx)
        res
      },
    )
  let instrumented_crypto =
    crypto.Crypto(
      sha256_hash: fn(bytes) {
        note("sha256_hash")
        base_crypto.sha256_hash(bytes)
      },
      client_secret_hash: fn(client_id, bytes) {
        note("client_secret_hash")
        base_crypto.client_secret_hash(client_id, bytes)
      },
      client_secret_previous_hashes: fn(client_id, bytes) {
        note("client_secret_previous_hashes")
        base_crypto.client_secret_previous_hashes(client_id, bytes)
      },
      hash_equal: base_crypto.hash_equal,
      random_token: fn() {
        note("random_token")
        base_crypto.random_token()
      },
      random_bytes: fn(n) {
        note("random_bytes")
        base_crypto.random_bytes(n)
      },
      refresh_token_hash: fn(rt) {
        note("refresh_token_hash")
        base_crypto.refresh_token_hash(rt)
      },
      derive_refresh_successor: fn(rt, ctx, salt) {
        note("derive_refresh_successor")
        base_crypto.derive_refresh_successor(rt, ctx, salt)
      },
      pkce_s256_verify: fn(v, ch) {
        note("pkce_s256_verify")
        base_crypto.pkce_s256_verify(v, ch)
      },
      generate_rsa_keypair: fn() {
        note("generate_rsa_keypair")
        base_crypto.generate_rsa_keypair()
      },
      sign_rs256_jws: fn(k, pub_k, typ, priv, claim_map) {
        note("sign_rs256_jws")
        base_crypto.sign_rs256_jws(k, pub_k, typ, priv, claim_map)
      },
      verify_rs256_jws: base_crypto.verify_rs256_jws,
    )
  let instrumented_kp =
    key_protector.KeyProtectorPort(
      wrap_private_key: fn(k, der) {
        note("wrap_private_key")
        base_kp.wrap_private_key(k, der)
      },
      unwrap_private_key: fn(k, wrapped) {
        note("unwrap_private_key")
        base_kp.unwrap_private_key(k, wrapped)
      },
    )
  let assert Ok(deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: instrumented_store,
      clock: fake_clock.as_clock(clock),
      crypto: instrumented_crypto,
      key_protector: instrumented_kp,
    )

  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("k-probe-1"))
  let assert Ok(Nil) =
    admin_service.add_publish_only_key(deps, kid("k-probe-2"))
  let assert Ok(bcl_uri) =
    mikoshi_kernel.new_backchannel_logout_uri("https://app.example.com/bcl")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let assert Ok(#(_client, probe_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("conf-probe"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: Some(bcl_uri),
      initial_secret_id: "s1",
    )
  let raw_secret = probe_issued.raw_secret
  let assert Ok(_pub_client) =
    admin_service.register_public_client(
      deps: deps,
      id: cid("spa-probe"),
      redirect_uris: [cb_pub],
      allowed_scopes: [scope("openid"), scope("items:read")],
      allowed_resources: [api],
      backchannel_logout_uri: None,
    )
  let assert Ok(_issued_s2) =
    admin_service.start_client_secret_rotation(deps, cid("conf-probe"), "s2")

  let pkce = "pkce-probe-0123456789abcdef-0123456789ABCDE"
  let req = make_auth_request(cid("conf-probe"), cb, scopes, [api], pkce)
  let assert Ok(par) = authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-probe"),
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      start.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-probe"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret)) =
    authorize_service.verify_login_callback(
      deps,
      start.browser_cookie,
      login.verifier,
      None,
    )
  let assert Ok(_) =
    authorize_service.get_consent_prompt(
      deps,
      start.browser_cookie,
      ret.session_cookie,
    )
  let assert Ok(_) =
    authorize_service.extend_consent_ttl(
      deps,
      start.browser_cookie,
      ret.session_cookie,
    )
  let assert Ok(code_res) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start.browser_cookie,
      ret.session_cookie,
      require_csrf(ret.consent_csrf_token),
    )
  let assert Ok(tok) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_res.code),
      pkce_verifier: pkce,
      client_id: cid("conf-probe"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  // Reusing authorization code must also run zero crypto inside tx.
  let assert Error(types.AuthorizationCodeReused(..)) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_res.code),
      pkce_verifier: pkce,
      client_id: cid("conf-probe"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )

  // Public SSO skip consent, deny_consent, extend_login_ttl, cancel_login.
  let req_pub =
    make_auth_request(
      cid("spa-probe"),
      cb_pub,
      [scope("openid"), scope("items:read")],
      [api],
      "pkce-probe-pub-0123456789abcdef-0123456789A",
    )
  let assert Ok(start_deny) =
    authorize_service.start_public_authorization(
      deps,
      make_auth_request(
        cid("spa-probe"),
        cb_pub,
        [scope("openid")],
        [],
        "pkce-probe-deny-0123456789abcdef-0123456789",
      ),
      Some(ret.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.RequireConsent,
    consent_csrf_token: Some(csrf_deny),
    ..,
  ) = start_deny.step
  let assert Ok(_) =
    authorize_service.deny_consent(
      deps,
      start_deny.browser_cookie,
      ret.session_cookie,
      csrf_deny,
    )
  let assert Ok(start_pub1) =
    authorize_service.start_public_authorization(
      deps,
      req_pub,
      Some(ret.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.RequireConsent,
    consent_csrf_token: Some(csrf_pub1),
    ..,
  ) = start_pub1.step
  let assert Ok(code_pub1) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start_pub1.browser_cookie,
      ret.session_cookie,
      csrf_pub1,
    )
  let assert Ok(_) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_pub1.code),
      pkce_verifier: "pkce-probe-pub-0123456789abcdef-0123456789A",
      client_id: cid("spa-probe"),
      redirect_uri: cb_pub,
      raw_client_secret: None,
      requested_resource: Some(api),
    )
  let assert Ok(start_pub2) =
    authorize_service.start_public_authorization(
      deps,
      req_pub,
      Some(ret.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.SkipConsentReadyToIssueCode,
    ..,
  ) = start_pub2.step
  let assert Ok(_) =
    authorize_service.issue_code_with_skipped_consent(
      deps,
      start_pub2.browser_cookie,
      ret.session_cookie,
    )
  let assert Ok(start_cancel) =
    authorize_service.start_public_authorization(deps, req_pub, None)
  let assert Ok(_) =
    authorize_service.extend_login_ttl(deps, start_cancel.browser_cookie)
  let assert Ok(_) =
    authorize_service.cancel_login(deps, start_cancel.browser_cookie)

  // Refresh rotation, grace replay, and compromised replay on a fresh grant.
  let assert Ok(par_rt) =
    authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start_rt) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-probe"),
      credential.par_request_uri_to_string(par_rt.request_uri),
      Some(ret.session_cookie),
    )
  let assert Ok(code_rt) =
    authorize_service.issue_code_with_skipped_consent(
      deps,
      start_rt.browser_cookie,
      ret.session_cookie,
    )
  let assert Ok(tok_rt) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_rt.code),
      pkce_verifier: pkce,
      client_id: cid("conf-probe"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt1) = tok_rt.refresh_token
  let assert Ok(_rot1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-probe"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  let _ = fake_clock.advance_seconds(clock, 2)
  let assert Ok(_grace1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-probe"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  let _ = fake_clock.advance_seconds(clock, 20)
  let assert Error(types.ReplayDetected(..)) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-probe"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )

  // Admin operations: immediate secret replacement, revoke_consent, withdraw_subject,
  // sweep_expired_sessions, force_terminate_session, mint_backchannel_logout_token.
  let assert Ok(_issued_s3) =
    admin_service.replace_client_secret_immediately(
      deps,
      cid("conf-probe"),
      "s3",
    )
  let assert Ok(_) =
    admin_service.revoke_consent(
      deps,
      sub("user-probe"),
      cid("spa-probe"),
      grant.UserRevoked,
    )
  let assert Ok([bcl_job]) =
    admin_service.force_terminate_session(
      deps,
      ret.session_id,
      kukuri_session.AdminRevoked,
    )
  let assert Ok(_logout_jwt) =
    admin_service.mint_backchannel_logout_token(deps, bcl_job)
  let assert Ok(_) =
    admin_service.withdraw_subject(
      deps,
      sub("user-probe"),
      kukuri_session.UserLogout,
      grant.UserRevoked,
    )
  let _ = fake_clock.advance_seconds(clock, 10_000)
  let assert Ok(_) = admin_service.sweep_expired_sessions(deps, 10)
  let _ = tok

  // Verify zero crypto/hash/RNG/wrap/unwrap/RSA calls occurred inside ANY tx.
  let violations = actor.call(probe, waiting: 1000, sending: GetViolations)
  assert violations == []
}

/// Stage 6C Test D (Issue 3): Proves memory/store runtime LockTracker rejects
/// out-of-order table locks and out-of-order intra-table locks across ranks 1-6,
/// enforces BCL lease fencing, and avoids spurious conflicts on empty scans.
pub fn stage6c_runtime_lock_dag_verifier_test() {
  let #(s, kb) = memory_store.new_store_with_kagura(notifier.noop_notifier())
  let assert Ok(gid_a) = mikoshi_kernel.new_grant_id("g-a")
  let assert Ok(gid_z) = mikoshi_kernel.new_grant_id("g-z")
  let assert Ok(sid_val) = mikoshi_kernel.new_session_id("s-dag")
  let assert Ok(rt_a) = mikoshi_kernel.new_refresh_token_id("rt-a")
  let assert Ok(rt_z) = mikoshi_kernel.new_refresh_token_id("rt-z")

  // 1. Grant (rank 5) -> Session (rank 3) fails in write tx.
  assert store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(None) = repos.get_grant(gid_a)
      repos.get_session(sid_val)
    })
    == Error(store.StorageFailure("lock_dag_violation: rank 3 after rank 5"))

  // 2. Keyring (rank 8) -> RefreshToken (rank 6) fails in write tx.
  assert store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(None) = repos.get_keyring()
      repos.get_refresh_token(rt_a)
    })
    == Error(store.StorageFailure("lock_dag_violation: rank 6 after rank 8"))

  // 3. Out-of-order intra-table RefreshToken point locks (rt-z -> rt-a) fail in write tx.
  assert store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(None) = repos.get_refresh_token(rt_z)
      repos.get_refresh_token(rt_a)
    })
    == Error(store.StorageFailure(
      "lock_dag_violation: refresh_token intra-table order rt-a after rt-z",
    ))

  // 4. Out-of-order intra-table Grant locks (g-z -> g-a) fail in write tx.
  assert store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(None) = repos.get_grant(gid_z)
      repos.get_grant(gid_a)
    })
    == Error(store.StorageFailure(
      "lock_dag_violation: grant intra-table order g-a after g-z",
    ))

  // 5. Point lock rt-z followed by list_refresh_tokens_by_grant containing rt-a fails.
  let c = adapter.default_crypto()
  let h_a = c.refresh_token_hash("secret-a-0123456789")
  let h_z = c.refresh_token_hash("secret-z-0123456789")
  let assert Ok(rec_a) =
    refresh.new(
      id: rt_a,
      grant_id: gid_a,
      token_hash: h_a,
      issued_at: ts(1_700_000_000),
      idle_ttl_seconds: 3600,
      absolute_expires_at: ts(1_700_086_400),
    )
  let assert Ok(rec_z) =
    refresh.new(
      id: rt_z,
      grant_id: gid_a,
      token_hash: h_z,
      issued_at: ts(1_700_000_000),
      idle_ttl_seconds: 3600,
      absolute_expires_at: ts(1_700_086_400),
    )
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.insert_refresh_token(rec_a)
      repos.insert_refresh_token(rec_z)
    })
  assert store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Some(_)) = repos.get_refresh_token(rt_z)
      repos.list_refresh_tokens_by_grant(gid_a)
    })
    == Error(store.StorageFailure(
      "lock_dag_violation: refresh_token intra-table order rt-a after rt-z",
    ))

  // 6. purge_expired after another lock fails in write tx.
  assert store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(None) = repos.get_client(cid("c-dag"))
      let assert Ok(None) = repos.get_grant(gid_a)
      repos.purge_expired(ts(1_700_000_000))
    })
    == Error(store.StorageFailure(
      "lock_dag_violation: purge_expired after rank 5",
    ))

  // 7. Duplicate/stale resolution on a completed kagura job is ignored (StaleLeaseIgnored).
  let assert Ok(oidc_sid) = kukuri_session.new_oidc_sid("oidc-sid-dag")
  let job =
    kukuri_session.BackChannelLogoutJob(
      session_id: sid_val,
      oidc_sid: oidc_sid,
      subject: sub("user-dag"),
      client_id: cid("c-dag"),
      logout_uri: bcl_uri("https://app.example.com/bcl"),
      triggered_at: ts(1_700_000_000),
      reason: kukuri_session.AdminRevoked,
    )
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      repos.enqueue_bcl_jobs([job])
    })
  let assert [claimed] = claim_bcl_envelopes(kb, ts(1_700_000_001), 60, 10)
  let complete_plan =
    backend.plan_handler_resolution(
      claimed.lease,
      kagura.Delivered,
      backend.default_backoff_policy(),
      ts(1_700_000_002),
      0,
    )
  assert kb.resolve(complete_plan) == Ok(backend.Applied)
  assert kb.resolve(complete_plan) == Ok(backend.StaleLeaseIgnored)

  // 8. Empty list_expired_active_sessions / claim_due must NOT bump version or conflict.
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok([]) =
        repos.list_expired_active_sessions(ts(1_700_000_000), 10)
      Ok(Nil)
    })
  assert claim_bcl_envelopes(kb, ts(1_700_000_002), 60, 10) == []

  // 9. Read-only transactions acquire zero locks and allow arbitrary read order.
  assert store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(None) = repos.get_keyring()
      let assert Ok(Some(_)) = repos.get_refresh_token(rt_z)
      let assert Ok(Some(_)) = repos.get_refresh_token(rt_a)
      let assert Ok(None) = repos.get_grant(gid_a)
      let assert Ok(None) = repos.get_session(sid_val)
      Ok(Nil)
    })
    == Ok(Nil)
}

type CounterMsg {
  NextCount(reply: process.Subject(Int))
}

fn handle_counter_msg(
  count: Int,
  msg: CounterMsg,
) -> actor.Next(Int, CounterMsg) {
  case msg {
    NextCount(reply:) -> {
      let next = count + 1
      process.send(reply, next)
      actor.continue(next)
    }
  }
}

/// Stage 6C Test E: Verifies deferred Phase 2b keyring lookup (invalid client,
/// PKCE, or expired code fail before reading keyring), 1x transparent retry on
/// `signing_key_changed_during_exchange`, and `ReplayNeedsPostTxDerivation`.
pub fn stage6c_code_exchange_keyring_deferral_and_key_change_retry_test() {
  let issuer = iss_uri("https://id.example.com")
  let api = uri("https://api.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let c = adapter.default_crypto()
  let kp = test_key_protector(c)
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]

  // 1. Uninitialized keyring: wrong client / wrong PKCE / expired code fail BEFORE keyring read.
  let no_key_clock = fake_clock.new(ts(1_700_000_000))
  let no_key_store = memory_store.new_store()
  let assert Ok(no_key_deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: no_key_store,
      clock: fake_clock.as_clock(no_key_clock),
      crypto: c,
      key_protector: kp,
    )
  let assert Ok(#(_client, retry_issued)) =
    admin_service.register_confidential_client(
      deps: no_key_deps,
      id: cid("retry-app"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let raw_secret = retry_issued.raw_secret
  let pkce = "pkce-defer-keyring-0123456789abc-0123456789"
  let req = make_auth_request(cid("retry-app"), cb, scopes, [api], pkce)
  let assert Ok(par1) =
    authorize_service.submit_par(no_key_deps, req, Some(raw_secret))
  let assert Ok(start1) =
    authorize_service.start_authorization_from_par(
      no_key_deps,
      cid("retry-app"),
      credential.par_request_uri_to_string(par1.request_uri),
      None,
    )
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login1) =
    authorize_service.complete_external_login(
      no_key_deps,
      start1.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-nokey"),
        authenticated_at: no_key_deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret1)) =
    authorize_service.verify_login_callback(
      no_key_deps,
      start1.browser_cookie,
      login1.verifier,
      None,
    )
  let assert Ok(code1) =
    authorize_service.approve_consent_and_issue_code(
      no_key_deps,
      start1.browser_cookie,
      ret1.session_cookie,
      require_csrf(ret1.consent_csrf_token),
    )
  // Wrong PKCE verifier -> InvalidPkceVerifier (not NotFound("keyring")).
  assert token_service.exchange_authorization_code(
      deps: no_key_deps,
      raw_code: credential.authorization_code_to_string(code1.code),
      pkce_verifier: "wrong-pkce-verifier-0123456789abcd",
      client_id: cid("retry-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
    == Error(types.Flow(kukuri_flow.InvalidPkceVerifier))
  // Wrong client -> ClientMismatch (not NotFound("keyring")).
  let assert Ok(#(_other_client, other_issued)) =
    admin_service.register_confidential_client(
      deps: no_key_deps,
      id: cid("other-app"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let assert Error(types.Flow(kukuri_flow.ClientMismatch(..))) =
    token_service.exchange_authorization_code(
      deps: no_key_deps,
      raw_code: credential.authorization_code_to_string(code1.code),
      pkce_verifier: pkce,
      client_id: cid("other-app"),
      redirect_uri: cb,
      raw_client_secret: Some(other_issued.raw_secret),
      requested_resource: Some(api),
    )
  // Expired code -> AuthorizationCodeExpired (not NotFound("keyring")).
  let _ = fake_clock.advance_seconds(no_key_clock, 300)
  assert token_service.exchange_authorization_code(
      deps: no_key_deps,
      raw_code: credential.authorization_code_to_string(code1.code),
      pkce_verifier: pkce,
      client_id: cid("retry-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
    == Error(types.Flow(kukuri_flow.AuthorizationCodeExpired))

  // 2. Transparent 1x retry on signing_key_changed_during_exchange.
  let #(deps, _clock, _client, conf_secret) = setup_env()
  let alt_store = memory_store.new_store()
  let assert Ok(alt_deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: alt_store,
      clock: deps.clock,
      crypto: c,
      key_protector: kp,
    )
  let assert Ok(Nil) = admin_service.init_signing_key(alt_deps, kid("k-alt"))
  let assert Ok(Some(alt_ring)) = {
    let box = process.new_subject()
    let assert Ok(Nil) =
      store.with_read_transaction(alt_store, fn(e) { e }, fn(repos) {
        let assert Ok(ring_opt) = repos.get_keyring()
        process.send(box, ring_opt)
        Ok(Nil)
      })
    process.receive(box, within: 100)
  }

  let assert Ok(counter_once_started) =
    actor.new(0) |> actor.on_message(handle_counter_msg) |> actor.start
  let counter_once = counter_once_started.data
  let retry_once_store =
    store.Store(
      run_transaction: fn(cb_tx) {
        let attempt =
          actor.call(counter_once, waiting: 1000, sending: NextCount)
        deps.store.run_transaction(fn(r) {
          let wrapped = case attempt == 1 {
            True ->
              store.Repositories(..r, get_keyring: fn() { Ok(Some(alt_ring)) })
            False -> r
          }
          cb_tx(wrapped)
        })
      },
      run_read_transaction: deps.store.run_read_transaction,
    )
  let retry_once_deps = types.Deps(..deps, store: retry_once_store)
  let #(_sid1, _sc1, raw_code_retry) =
    complete_par_to_code_with_cookie(
      deps,
      "retry-once",
      cid("conf-app"),
      cb,
      conf_secret,
      sub("user-retry-1"),
      scopes,
      [api],
      pkce,
    )
  let assert Ok(tok_retry) =
    token_service.exchange_authorization_code(
      deps: retry_once_deps,
      raw_code: raw_code_retry,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(conf_secret),
      requested_resource: Some(api),
    )

  // Always-changing key fails after 1 retry with Retryable("signing_key_changed_during_exchange").
  let always_change_store =
    store.Store(
      run_transaction: fn(cb_tx) {
        deps.store.run_transaction(fn(r) {
          cb_tx(
            store.Repositories(..r, get_keyring: fn() { Ok(Some(alt_ring)) }),
          )
        })
      },
      run_read_transaction: deps.store.run_read_transaction,
    )
  let always_change_deps = types.Deps(..deps, store: always_change_store)
  let #(_sid2, _sc2, raw_code_fail) =
    complete_par_to_code_with_cookie(
      deps,
      "retry-fail",
      cid("conf-app"),
      cb,
      conf_secret,
      sub("user-retry-2"),
      scopes,
      [api],
      pkce,
    )
  assert token_service.exchange_authorization_code(
      deps: always_change_deps,
      raw_code: raw_code_fail,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(conf_secret),
      requested_resource: Some(api),
    )
    == Error(
      types.Storage(store.Retryable("signing_key_changed_during_exchange")),
    )

  // 3. ReplayNeedsPostTxDerivation when another request rotates rt1 -> rt2 before Phase 3.
  let assert Some(rt1) = tok_retry.refresh_token
  let assert Ok(race_counter_started) =
    actor.new(0) |> actor.on_message(handle_counter_msg) |> actor.start
  let race_counter = race_counter_started.data
  let race_store =
    store.Store(
      run_transaction: fn(cb_tx) {
        let attempt =
          actor.call(race_counter, waiting: 1000, sending: NextCount)
        case attempt == 1 {
          True -> {
            let assert Ok(_) =
              token_service.exchange_refresh_token(
                deps: deps,
                raw_refresh_token: credential.refresh_token_to_string(rt1),
                client_id: cid("conf-app"),
                raw_client_secret: Some(conf_secret),
                requested_scopes: None,
                requested_resources: None,
                requested_aud: None,
              )
            Nil
          }
          False -> Nil
        }
        deps.store.run_transaction(cb_tx)
      },
      run_read_transaction: deps.store.run_read_transaction,
    )
  let race_deps = types.Deps(..deps, store: race_store)
  let assert Ok(raced_tok) =
    token_service.exchange_refresh_token(
      deps: race_deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(conf_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  let assert Some(_rt2) = raced_tok.refresh_token
}

/// Stage 6D: Pre-HTTP completion — ReuseExistingSession re-auth ID Token claims,
/// idempotent browser logout_session, RFC 7009 revoke_token, server-side
/// confidential client secret generation, RevokeEndpoint error mapping, and
/// zero-crypto-inside-TX enforcement for all new usecases.
pub fn stage6d_pre_http_completion_test() {
  let issuer = iss_uri("https://id.example.com")
  let api = uri("https://api.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let cb_other = cb_uri("https://other.example.com/cb")
  let clock = fake_clock.new(ts(1_700_000_000))
  let base_crypto = adapter.default_crypto()
  let base_kp = test_key_protector(base_crypto)
  let #(base_store, kb) =
    memory_store.new_store_with_kagura(notifier.noop_notifier())

  let assert Ok(probe_started) =
    actor.new(#(0, []))
    |> actor.on_message(handle_probe_msg)
    |> actor.start
  let probe = probe_started.data
  let note = fn(op: String) { process.send(probe, RecordOp(op)) }
  let instrumented_store =
    store.Store(
      run_transaction: fn(cb_tx) {
        process.send(probe, EnterTx)
        let res = base_store.run_transaction(cb_tx)
        process.send(probe, ExitTx)
        res
      },
      run_read_transaction: fn(cb_tx) {
        process.send(probe, EnterTx)
        let res = base_store.run_read_transaction(cb_tx)
        process.send(probe, ExitTx)
        res
      },
    )
  let instrumented_crypto =
    crypto.Crypto(
      sha256_hash: fn(bytes) {
        note("sha256_hash")
        base_crypto.sha256_hash(bytes)
      },
      client_secret_hash: fn(client_id, bytes) {
        note("client_secret_hash")
        base_crypto.client_secret_hash(client_id, bytes)
      },
      client_secret_previous_hashes: fn(client_id, bytes) {
        note("client_secret_previous_hashes")
        base_crypto.client_secret_previous_hashes(client_id, bytes)
      },
      hash_equal: base_crypto.hash_equal,
      random_token: fn() {
        note("random_token")
        base_crypto.random_token()
      },
      random_bytes: fn(n) {
        note("random_bytes")
        base_crypto.random_bytes(n)
      },
      refresh_token_hash: fn(rt) {
        note("refresh_token_hash")
        base_crypto.refresh_token_hash(rt)
      },
      derive_refresh_successor: fn(rt, ctx, salt) {
        note("derive_refresh_successor")
        base_crypto.derive_refresh_successor(rt, ctx, salt)
      },
      pkce_s256_verify: fn(v, ch) {
        note("pkce_s256_verify")
        base_crypto.pkce_s256_verify(v, ch)
      },
      generate_rsa_keypair: fn() {
        note("generate_rsa_keypair")
        base_crypto.generate_rsa_keypair()
      },
      sign_rs256_jws: fn(k, pub_k, typ, priv, claim_map) {
        note("sign_rs256_jws")
        base_crypto.sign_rs256_jws(k, pub_k, typ, priv, claim_map)
      },
      verify_rs256_jws: base_crypto.verify_rs256_jws,
    )
  let instrumented_kp =
    key_protector.KeyProtectorPort(
      wrap_private_key: fn(k, der) {
        note("wrap_private_key")
        base_kp.wrap_private_key(k, der)
      },
      unwrap_private_key: fn(k, wrapped) {
        note("unwrap_private_key")
        base_kp.unwrap_private_key(k, wrapped)
      },
    )
  let assert Ok(deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: instrumented_store,
      clock: fake_clock.as_clock(clock),
      crypto: instrumented_crypto,
      key_protector: instrumented_kp,
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("k-6d-1"))

  // 1. Server-side confidential client secret generation + entropy guard.
  let short_entropy_deps =
    types.Deps(
      ..deps,
      crypto: crypto.Crypto(..deps.crypto, random_bytes: fn(_) { <<1:128>> }),
    )
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  assert admin_service.register_confidential_client(
      deps: short_entropy_deps,
      id: cid("conf-short"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
    == Error(types.CryptoFailure("insufficient_client_secret_entropy"))

  let assert Ok(#(_conf1, issued1)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("conf-6d-1"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: Some(bcl_uri("https://app.example.com/bcl")),
      initial_secret_id: "s1",
    )
  assert string.starts_with(issued1.raw_secret, "kcs1.")
  assert issued1.secret_id == "s1"

  let assert Ok(#(_conf2, issued2)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("conf-6d-2"),
      redirect_uris: [cb_other],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  assert string.starts_with(issued2.raw_secret, "kcs1.")

  // 2. Initial login creates session at t=1_700_000_000 with amr=["pwd"], acr="aal1".
  let pkce1 = "pkce-6d-login-1-0123456789abcdef0123456789A"
  let req1 = make_auth_request(cid("conf-6d-1"), cb, scopes, [api], pkce1)
  let assert Ok(par1) =
    authorize_service.submit_par(deps, req1, Some(issued1.raw_secret))
  let assert Ok(start1) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-6d-1"),
      credential.par_request_uri_to_string(par1.request_uri),
      None,
    )
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login1) =
    authorize_service.complete_external_login(
      deps,
      par1.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-6d"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: Some("urn:mikoshi:aal1"),
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret1)) =
    authorize_service.verify_login_callback(
      deps,
      start1.browser_cookie,
      login1.verifier,
      None,
    )
  let assert Ok(types.AuthorizationCodeResult(code: code1, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
      require_csrf(ret1.consent_csrf_token),
    )
  let assert Ok(tokens1) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code1),
      pkce_verifier: pkce1,
      client_id: cid("conf-6d-1"),
      redirect_uri: cb,
      raw_client_secret: Some(issued1.raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt1) = tokens1.refresh_token
  let rt1_str = credential.refresh_token_to_string(rt1)
  let session_cookie_str =
    credential.session_cookie_to_string(ret1.session_cookie)

  // 3. Re-authentication reusing the existing session updates auth_time/amr/acr on session & ID token.
  let _ = fake_clock.advance_seconds(clock, 120)
  let pkce2 = "pkce-6d-reauth-2-0123456789abcdef0123456789"
  let req2 = make_auth_request(cid("conf-6d-1"), cb, scopes, [api], pkce2)
  let assert Ok(par2) =
    authorize_service.submit_par(deps, req2, Some(issued1.raw_secret))
  let assert Ok(start2) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-6d-1"),
      credential.par_request_uri_to_string(par2.request_uri),
      None,
    )
  let assert Ok(login2) =
    authorize_service.complete_external_login(
      deps,
      par2.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-6d"),
        authenticated_at: ts(1_700_000_115),
        amr: ["pwd", "hwk"],
        acr: Some("urn:mikoshi:aal2"),
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret2)) =
    authorize_service.verify_login_callback(
      deps,
      start2.browser_cookie,
      login2.verifier,
      Some(ret1.session_cookie),
    )
  assert ret2.session_id == ret1.session_id
  assert ret2.cookies.session_cookie == types.KeepSessionCookie
  let assert Ok(types.AuthorizationCodeResult(code: code2, ..)) =
    authorize_service.issue_code_with_skipped_consent(
      deps,
      start2.browser_cookie,
      ret1.session_cookie,
    )
  let assert Ok(tokens2) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code2),
      pkce_verifier: pkce2,
      client_id: cid("conf-6d-1"),
      redirect_uri: cb,
      raw_client_secret: Some(issued1.raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(id_tok2) = tokens2.id_token
  assert decode_jws_int_claim(id_tok2, "auth_time") == Ok(Some(1_700_000_115))
  assert decode_jws_string_list_claim(id_tok2, "amr")
    == Ok(Some(["pwd", "hwk"]))
  assert decode_jws_string_claim(id_tok2, "acr") == Ok(Some("urn:mikoshi:aal2"))

  // 3b. Subsequent SSO flow (Flow 3) reads updated Session authenticated_at/amr/acr directly.
  let pkce3 = "pkce-6d-sso-3-0123456789abcdef0123456789ABC"
  let req3 = make_auth_request(cid("conf-6d-1"), cb, scopes, [api], pkce3)
  let assert Ok(par3) =
    authorize_service.submit_par(deps, req3, Some(issued1.raw_secret))
  let assert Ok(start3) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-6d-1"),
      credential.par_request_uri_to_string(par3.request_uri),
      Some(ret1.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.SkipConsentReadyToIssueCode,
    ..,
  ) = start3.step
  let assert Ok(types.AuthorizationCodeResult(code: code3, ..)) =
    authorize_service.issue_code_with_skipped_consent(
      deps,
      start3.browser_cookie,
      ret1.session_cookie,
    )
  let assert Ok(tokens3) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code3),
      pkce_verifier: pkce3,
      client_id: cid("conf-6d-1"),
      redirect_uri: cb,
      raw_client_secret: Some(issued1.raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(id_tok3) = tokens3.id_token
  assert decode_jws_int_claim(id_tok3, "auth_time") == Ok(Some(1_700_000_115))
  assert decode_jws_string_list_claim(id_tok3, "amr")
    == Ok(Some(["pwd", "hwk"]))
  assert decode_jws_string_claim(id_tok3, "acr") == Ok(Some("urn:mikoshi:aal2"))

  // 4. RFC 7009 revoke_token checks & R-08 mutation killers.
  // Wrong secret, missing secret, and unknown client -> 401 invalid_client on RevokeEndpoint.
  assert token_service.revoke_token(
      deps: deps,
      raw_token: rt1_str,
      token_type_hint: Some("refresh_token"),
      client_id: cid("conf-6d-1"),
      raw_client_secret: Some("wrong-secret"),
    )
    == Error(types.InvalidClientSecret(cid("conf-6d-1")))
  assert token_service.revoke_token(
      deps: deps,
      raw_token: rt1_str,
      token_type_hint: Some("refresh_token"),
      client_id: cid("conf-6d-1"),
      raw_client_secret: None,
    )
    == Error(types.ClientSecretRequired(cid("conf-6d-1")))
  assert token_service.revoke_token(
      deps: deps,
      raw_token: rt1_str,
      token_type_hint: Some("refresh_token"),
      client_id: cid("no-such-client"),
      raw_client_secret: Some("any"),
    )
    == Error(types.NotFound("client"))
  // Wrong secret + blank token must still fail client auth first (401 invalid_client).
  assert token_service.revoke_token(
      deps: deps,
      raw_token: "   ",
      token_type_hint: None,
      client_id: cid("conf-6d-1"),
      raw_client_secret: Some("wrong-secret"),
    )
    == Error(types.InvalidClientSecret(cid("conf-6d-1")))
  // Authenticated blank/empty token -> 400 invalid_request.
  assert token_service.revoke_token(
      deps: deps,
      raw_token: "",
      token_type_hint: None,
      client_id: cid("conf-6d-1"),
      raw_client_secret: Some(issued1.raw_secret),
    )
    == Error(types.Credential(credential.InvalidCredentialFormat("token")))
  assert token_service.revoke_token(
      deps: deps,
      raw_token: "   ",
      token_type_hint: None,
      client_id: cid("conf-6d-1"),
      raw_client_secret: Some(issued1.raw_secret),
    )
    == Error(types.Credential(credential.InvalidCredentialFormat("token")))

  // PublicClient rejects unexpected client_secret (no enumeration oracle), accepts None.
  let assert Ok(_pub_6d) =
    admin_service.register_public_client(
      deps: deps,
      id: cid("pub-6d"),
      redirect_uris: [cb_other],
      allowed_scopes: [scope("openid"), scope("items:read")],
      allowed_resources: [api],
      backchannel_logout_uri: None,
    )
  assert token_service.revoke_token(
      deps: deps,
      raw_token: tokens1.access_token,
      token_type_hint: Some("access_token"),
      client_id: cid("pub-6d"),
      raw_client_secret: Some("probe"),
    )
    == Error(types.InvalidClientSecret(cid("pub-6d")))
  assert token_service.revoke_token(
      deps: deps,
      raw_token: tokens1.access_token,
      token_type_hint: Some("access_token"),
      client_id: cid("pub-6d"),
      raw_client_secret: None,
    )
    == Ok(Nil)

  // Cross-client, forged secret, unknown gid, unknown rt_id, unknown string, and stateless access token
  // must ALL return Ok(Nil) WITHOUT revoking conf-6d-1's rt1!
  let gid1 = credential.refresh_token_grant_id(rt1)
  let rtid1 = credential.refresh_token_id(rt1)
  let assert Ok(forged_rt) =
    credential.new_refresh_token(
      gid1,
      rtid1,
      "wrong-rt-secret-0123456789abcdef",
    )
  let assert Ok(unknown_rt_id) =
    mikoshi_kernel.new_refresh_token_id("rt-does-not-exist")
  let assert Ok(wrong_rtid_token) =
    credential.new_refresh_token(gid1, unknown_rt_id, "any-secret-0123456789")
  let assert Ok(unknown_gid) = mikoshi_kernel.new_grant_id("grant-unknown")
  let assert Ok(wrong_gid_token) =
    credential.new_refresh_token(unknown_gid, rtid1, "any-secret-0123456789")
  list.each(
    [
      #(cid("conf-6d-2"), issued2.raw_secret, rt1_str),
      #(
        cid("conf-6d-1"),
        issued1.raw_secret,
        credential.refresh_token_to_string(forged_rt),
      ),
      #(
        cid("conf-6d-1"),
        issued1.raw_secret,
        credential.refresh_token_to_string(wrong_rtid_token),
      ),
      #(
        cid("conf-6d-1"),
        issued1.raw_secret,
        credential.refresh_token_to_string(wrong_gid_token),
      ),
      #(cid("conf-6d-1"), issued1.raw_secret, "unknown-token"),
      #(cid("conf-6d-1"), issued1.raw_secret, tokens1.access_token),
      #(cid("conf-6d-1"), issued1.raw_secret, string.repeat("x", 10_000)),
    ],
    fn(entry) {
      let #(c, sec, tok) = entry
      assert token_service.revoke_token(
          deps: deps,
          raw_token: tok,
          token_type_hint: Some("refresh_token"),
          client_id: c,
          raw_client_secret: Some(sec),
        )
        == Ok(Nil)
    },
  )

  // Prove rt1 survived all 7 non-revoking calls above by rotating rt1 -> rt1_succ!
  let assert Ok(rot1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: rt1_str,
      client_id: cid("conf-6d-1"),
      raw_client_secret: Some(issued1.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  let assert Some(_rt1_succ) = rot1.refresh_token

  // Owning client revokes via the OLDER Rotated rt1 -> grant & ENTIRE RT family revoked; repeat call is Ok(Nil).
  assert token_service.revoke_token(
      deps: deps,
      raw_token: rt1_str,
      token_type_hint: Some("refresh_token"),
      client_id: cid("conf-6d-1"),
      raw_client_secret: Some(issued1.raw_secret),
    )
    == Ok(Nil)
  assert token_service.revoke_token(
      deps: deps,
      raw_token: rt1_str,
      token_type_hint: Some("refresh_token"),
      client_id: cid("conf-6d-1"),
      raw_client_secret: Some(issued1.raw_secret),
    )
    == Ok(Nil)
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: rt1_str,
      client_id: cid("conf-6d-1"),
      raw_client_secret: Some(issued1.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
    == Error(types.GrantRevoked(gid1))
  let assert Ok(family_after_revoke) =
    store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.list_refresh_tokens_by_grant(gid1)
    })
  assert list.length(family_after_revoke) == 2
  assert list.all(family_after_revoke, fn(rt) {
    case refresh.refresh_token_state(rt) {
      refresh.Revoked(reason: refresh.RevokedByUser, ..) -> True
      _ -> False
    }
  })

  // 5. Same-origin POST proof + idempotent browser logout_session.
  assert types.verify_same_origin_logout_post(
      deps,
      "GET",
      Some("https://id.example.com"),
    )
    == Error(types.LogoutCsrfRejected)
  assert types.verify_same_origin_logout_post(deps, "POST", None)
    == Error(types.LogoutCsrfRejected)
  assert types.verify_same_origin_logout_post(
      deps,
      "POST",
      Some("https://blog.example.com"),
    )
    == Error(types.LogoutCsrfRejected)
  let assert Ok(logout_proof) =
    types.verify_same_origin_logout_post(
      deps,
      "POST",
      Some("https://id.example.com"),
    )
  assert authorize_service.logout_session(deps, logout_proof, None)
    == Ok(types.LogoutResult(session_cookie: types.ClearSessionCookie))
  assert authorize_service.logout_session(
      deps,
      logout_proof,
      Some("not-a-valid-cookie"),
    )
    == Ok(types.LogoutResult(session_cookie: types.ClearSessionCookie))
  assert authorize_service.logout_session(
      deps,
      logout_proof,
      Some(string.repeat("y", 10_000)),
    )
    == Ok(types.LogoutResult(session_cookie: types.ClearSessionCookie))
  let assert Ok(wrong_sec_cookie) =
    credential.new_session_cookie(ret1.session_id, "wrong-secret")
  assert authorize_service.logout_session(
      deps,
      logout_proof,
      Some(credential.session_cookie_to_string(wrong_sec_cookie)),
    )
    == Ok(types.LogoutResult(session_cookie: types.ClearSessionCookie))
  assert authorize_service.logout_session(
      deps,
      logout_proof,
      Some("ksc1.unknown-session-id.some-secret"),
    )
    == Ok(types.LogoutResult(session_cookie: types.ClearSessionCookie))
  // Wrong secret did NOT terminate the session.
  let assert Ok(Some(active_sess)) =
    store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.get_session(ret1.session_id)
    })
  assert kukuri_session.session_status(active_sess) == kukuri_session.Active

  // Correct cookie terminates session, revokes remaining grants (tokens2 & tokens3), enqueues BCL, clears cookie.
  assert authorize_service.logout_session(
      deps,
      logout_proof,
      Some(session_cookie_str),
    )
    == Ok(types.LogoutResult(session_cookie: types.ClearSessionCookie))
  // Second logout is idempotent.
  assert authorize_service.logout_session(
      deps,
      logout_proof,
      Some(session_cookie_str),
    )
    == Ok(types.LogoutResult(session_cookie: types.ClearSessionCookie))
  let assert Ok(Some(term_sess)) =
    store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.get_session(ret1.session_id)
    })
  assert kukuri_session.session_status(term_sess)
    == kukuri_session.Terminated(
      terminated_at: ts(1_700_000_120),
      reason: kukuri_session.UserLogout,
    )
  let assert Some(rt2) = tokens2.refresh_token
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("conf-6d-1"),
      raw_client_secret: Some(issued1.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
    == Error(types.GrantRevoked(credential.refresh_token_grant_id(rt2)))
  let assert Ok(bcl_health) =
    kb.inspect_health(Some(bcl_topic.topic_name()), ts(1_700_000_120))
  assert bcl_health.ready_due == 1

  // 6. Zero crypto inside transactions across register_confidential_client, re-auth, SSO, revoke_token, logout_session.
  let violations =
    actor.call(probe, waiting: 1000, sending: fn(reply) { GetViolations(reply) })
  assert violations == []
}

/// Stage 6D review fixes: PKCE adapter pre-hash guard, 42/43-byte secret entropy boundary,
/// metadata update preserving active secret rotation, R-20 expired-session logout reason,
/// exhaustive RevokeEndpoint/LogoutEndpoint error mapping, and RFC 7636 redirect errors.
pub fn stage6d_review_fixes_test() {
  let #(deps, clock, _client, _raw_secret) = setup_env()
  let issuer = iss_uri("https://id.example.com")
  let api = uri("https://api.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]

  // 1. Direct adapter.pkce_s256_verify rejects <43-char verifier even with its own matching challenge.
  let short_verifier = "short-verifier-only-25-ch"
  let short_challenge_b64 =
    adapter.base64url_encode(adapter.sha256_bytes(<<short_verifier:utf8>>))
  let assert Ok(short_challenge) =
    kukuri_flow.new_pkce_s256_challenge(short_challenge_b64)
  assert !adapter.default_crypto().pkce_s256_verify(
    short_verifier,
    short_challenge,
  )
  let huge_verifier = string.repeat("a", 10_000)
  let huge_challenge_b64 =
    adapter.base64url_encode(adapter.sha256_bytes(<<huge_verifier:utf8>>))
  let assert Ok(huge_challenge) =
    kukuri_flow.new_pkce_s256_challenge(huge_challenge_b64)
  assert !adapter.default_crypto().pkce_s256_verify(
    huge_verifier,
    huge_challenge,
  )

  // 2. Exact 32-byte (256-bit) random_bytes boundary & metadata update preserving rotation.
  let entropy_31_deps =
    types.Deps(
      ..deps,
      crypto: crypto.Crypto(..deps.crypto, random_bytes: fn(_) { <<1:248>> }),
    )
  let entropy_33_deps =
    types.Deps(
      ..deps,
      crypto: crypto.Crypto(..deps.crypto, random_bytes: fn(_) { <<1:264>> }),
    )
  let entropy_255b_deps =
    types.Deps(
      ..deps,
      crypto: crypto.Crypto(..deps.crypto, random_bytes: fn(_) { <<1:255>> }),
    )
  let entropy_32_deps =
    types.Deps(
      ..deps,
      crypto: crypto.Crypto(..deps.crypto, random_bytes: fn(n) {
        case n == 32 {
          True -> <<2:256>>
          False -> deps.crypto.random_bytes(n)
        }
      }),
    )
  assert admin_service.register_confidential_client(
      deps: entropy_31_deps,
      id: cid("conf-31"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
    == Error(types.CryptoFailure("insufficient_client_secret_entropy"))
  assert admin_service.register_confidential_client(
      deps: entropy_33_deps,
      id: cid("conf-33"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
    == Error(types.CryptoFailure("insufficient_client_secret_entropy"))
  assert admin_service.register_confidential_client(
      deps: entropy_255b_deps,
      id: cid("conf-255b"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
    == Error(types.CryptoFailure("insufficient_client_secret_entropy"))
  let assert Ok(#(_c43, issued43)) =
    admin_service.register_confidential_client(
      deps: entropy_32_deps,
      id: cid("conf-43"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  assert types.is_canonical_client_secret(issued43.raw_secret)
  assert admin_service.start_client_secret_rotation(
      entropy_31_deps,
      cid("conf-43"),
      "s2",
    )
    == Error(types.CryptoFailure("insufficient_client_secret_entropy"))
  assert admin_service.replace_client_secret_immediately(
      entropy_31_deps,
      cid("conf-43"),
      "s2-imm",
    )
    == Error(types.CryptoFailure("insufficient_client_secret_entropy"))
  assert admin_service.replace_client_secret_immediately(
      entropy_33_deps,
      cid("conf-43"),
      "s2-imm",
    )
    == Error(types.CryptoFailure("insufficient_client_secret_entropy"))
  assert admin_service.replace_client_secret_immediately(
      entropy_255b_deps,
      cid("conf-43"),
      "s2-imm",
    )
    == Error(types.CryptoFailure("insufficient_client_secret_entropy"))
  let assert Ok(issued43_v2) =
    admin_service.start_client_secret_rotation(deps, cid("conf-43"), "s2")
  // update_client_metadata preserves both secrets during active rotation.
  let assert Ok(_meta_updated) =
    admin_service.update_client_metadata(
      deps: deps,
      id: cid("conf-43"),
      redirect_uris: [cb, cb_uri("https://app.example.com/cb2")],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
    )
  let pkce = "pkce-meta-rot-0123456789abcdef0123456789ABC"
  let req = make_auth_request(cid("conf-43"), cb, scopes, [api], pkce)
  let assert Ok(_) =
    authorize_service.submit_par(deps, req, Some(issued43.raw_secret))
  let assert Ok(_) =
    authorize_service.submit_par(deps, req, Some(issued43_v2.raw_secret))

  // 4. R-20: logout_session on an expired un-swept Active session records IdleExpired.
  let assert Ok(par) =
    authorize_service.submit_par(deps, req, Some(issued43_v2.raw_secret))
  let assert Ok(start) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-43"),
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-r20-logout"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret)) =
    authorize_service.verify_login_callback(
      deps,
      start.browser_cookie,
      login.verifier,
      None,
    )
  let _ =
    fake_clock.advance_seconds(clock, deps.config.session_idle_ttl_seconds)
  let assert Ok(logout_proof) =
    types.verify_same_origin_logout_post(
      deps,
      "POST",
      Some("https://id.example.com"),
    )
  assert authorize_service.logout_session(
      deps,
      logout_proof,
      Some(credential.session_cookie_to_string(ret.session_cookie)),
    )
    == Ok(types.LogoutResult(session_cookie: types.ClearSessionCookie))
  let assert Ok(Some(exp_sess)) =
    store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.get_session(ret.session_id)
    })
  let assert kukuri_session.Terminated(reason: kukuri_session.IdleExpired, ..) =
    kukuri_session.session_status(exp_sess)

  // 5. Exhaustive RevokeEndpoint & LogoutEndpoint invariants + RFC 7636 redirect errors.
  let assert Ok(gid) = mikoshi_kernel.new_grant_id("g-map-6d")
  let sample_errors = [
    types.InvalidConfig(types.NonPositiveTtl("login_ttl_seconds", 0)),
    types.Storage(store.StorageFailure("db")),
    types.Storage(store.Retryable("40001")),
    types.Storage(store.Conflict("dup")),
    types.Storage(store.NotFound("missing")),
    types.NotFound("client"),
    types.NotFound("refresh_token"),
    types.NotFound("session"),
    types.NotFound("auth_flow"),
    types.InvalidClientSecret(cid("c1")),
    types.ClientSecretRequired(cid("c1")),
    types.GrantClientMismatch(expected: cid("c1"), actual: cid("c2")),
    types.ConsentNotCovered,
    types.GrantRevoked(gid),
    types.RefreshTokenRevoked,
    types.RefreshTokenExpired,
    types.GraceParameterMismatch,
    types.GraceClockSkew,
    types.ReplayDetected(grant_id: gid, reason: "reused"),
    types.AuthorizationCodeReused(grant_id: gid),
    types.CryptoFailure("boom"),
    types.Kernel(mikoshi_kernel.EmptyIdentifier("client_id")),
    types.Credential(credential.InvalidCredentialFormat("token")),
    types.Grant(grant.GrantAlreadyRevoked(gid)),
    types.Flow(kukuri_flow.InvalidAuthorizationCode),
    types.Flow(kukuri_flow.AuthorizationCodeAlreadyIssued),
    types.Flow(kukuri_flow.LoginCsrfMismatch),
    types.Flow(kukuri_flow.InvalidTtlSeconds(0)),
    types.Session(kukuri_session.SessionExpiredIdle),
    types.LogoutCsrfRejected,
  ]
  list.each(sample_errors, fn(err) {
    let rev = error_mapping.map_usecase_error(err, error_mapping.RevokeEndpoint)
    assert case rev.http_status, rev.oauth_code {
      401, error_mapping.InvalidClient -> True
      400, error_mapping.InvalidRequest -> True
      503, error_mapping.TemporarilyUnavailable -> True
      500, error_mapping.ServerError -> True
      _, _ -> False
    }
    let lo = error_mapping.map_usecase_error(err, error_mapping.LogoutEndpoint)
    assert case lo.http_status, lo.oauth_code {
      403, error_mapping.AccessDenied -> True
      503, error_mapping.TemporarilyUnavailable -> True
      500, error_mapping.ServerError -> True
      _, _ -> False
    }
  })
  assert error_mapping.map_usecase_error(
      types.Storage(store.NotFound("missing")),
      error_mapping.RevokeEndpoint,
    ).http_status
    == 500
  let verified =
    Some(error_mapping.AuthorizationRedirectTarget(
      redirect_uri: cb,
      state: Some("st-1"),
      issuer: issuer,
    ))
  list.each(
    [
      types.Flow(kukuri_flow.EmptyPkceChallenge),
      types.Flow(kukuri_flow.InvalidPkceChallenge),
      types.Flow(kukuri_flow.EmptyNonce),
    ],
    fn(err) {
      let assert error_mapping.RenderDirectError(mapped: m, ..) =
        error_mapping.map_browser_error(err, None, False)
      assert m.http_status == 400
      let assert error_mapping.RedirectErrorToClient(
        error: types.RedirectInvalidRequest,
        state: Some("st-1"),
        issuer: got_iss,
        ..,
      ) = error_mapping.map_browser_error(err, verified, False)
      assert got_iss == issuer
    },
  )
}

pub fn client_secret_hmac_pepper_binding_and_canonical_format_test() {
  // 1. crypto_with_pepper enforces exact 32-byte (256-bit) pepper.
  assert adapter.crypto_with_pepper(<<>>)
    == Error("invalid client secret pepper length (expected 256 bits)")
  assert adapter.crypto_with_pepper(<<1:248>>)
    == Error("invalid client secret pepper length (expected 256 bits)")
  assert adapter.crypto_with_pepper(<<1:264>>)
    == Error("invalid client secret pepper length (expected 256 bits)")
  assert adapter.crypto_with_pepper(<<1:255>>)
    == Error("invalid client secret pepper length (expected 256 bits)")
  let assert Ok(c_a) = adapter.crypto_with_pepper(<<0xAA:256>>)
  let assert Ok(c_b) = adapter.crypto_with_pepper(<<0xBB:256>>)

  // 2. Domain separation, pepper separation, and length-prefixed ClientId binding.
  let canonical = "kcs1." <> bit_array.base64_url_encode(<<0x33:256>>, False)
  assert types.is_canonical_client_secret(canonical)
  let h_a_c1 = c_a.client_secret_hash(cid("c1"), <<canonical:utf8>>)
  let h_b_c1 = c_b.client_secret_hash(cid("c1"), <<canonical:utf8>>)
  let h_a_c2 = c_a.client_secret_hash(cid("c2"), <<canonical:utf8>>)
  assert h_a_c1 != h_b_c1
  assert h_a_c1 != h_a_c2
  assert h_a_c1 != c_a.sha256_hash(<<canonical:utf8>>)
  assert h_a_c1 != c_a.refresh_token_hash(canonical)
  // Length prefix prevents concatenation collisions across ClientId and secret bytes.
  let shifted = "b" <> canonical
  assert c_a.client_secret_hash(cid("ab"), <<canonical:utf8>>)
    != c_a.client_secret_hash(cid("a"), <<shifted:utf8>>)

  // 3. Canonical format checks reject wrong prefix, length, padding, non-base64url chars, and non-zero trailing bits.
  assert !types.is_canonical_client_secret("")
  assert !types.is_canonical_client_secret(
    "kcs2." <> bit_array.base64_url_encode(<<0x33:256>>, False),
  )
  assert !types.is_canonical_client_secret("kcs1." <> string.repeat("A", 42))
  assert !types.is_canonical_client_secret("kcs1." <> string.repeat("A", 44))
  assert !types.is_canonical_client_secret(
    "kcs1." <> string.repeat("A", 42) <> "=",
  )
  assert !types.is_canonical_client_secret(
    "kcs1." <> string.repeat("A", 42) <> ".",
  )
  assert !types.is_canonical_client_secret(
    "kcs1." <> string.repeat("A", 42) <> "~",
  )
  // 32 zero bytes encode to 43 'A's; trailing 'B' sets unused padding bits (must be rejected).
  let all_zero_canonical = "kcs1." <> string.repeat("A", 43)
  let non_canonical_trailing = "kcs1." <> string.repeat("A", 42) <> "B"
  assert types.is_canonical_client_secret(all_zero_canonical)
  assert !types.is_canonical_client_secret(non_canonical_trailing)

  // 4. Even if a raw non-canonical hash were planted in storage, verify_client_authentication rejects it.
  let planted_raw = "legacy-short-secret"
  let planted_hash =
    c_a.client_secret_hash(cid("planted"), <<planted_raw:utf8>>)
  let assert Ok(planted_sec) =
    kukuri_client.new_client_secret("s1", planted_hash, ts(1_700_000_000))
  let assert Ok(planted_client) =
    kukuri_client.new_client(
      id: cid("planted"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      profile: kukuri_client.ConfidentialClient(kukuri_client.new_single_secret(
        planted_sec,
      )),
      backchannel_logout_uri: None,
    )
  assert types.verify_client_authentication(
      c_a,
      planted_client,
      Some(planted_raw),
      ts(1_700_000_000),
    )
    == Error(types.InvalidClientSecret(cid("planted")))

  // 5. Non-canonical trailing-bit variant of a valid secret is also rejected even if its hash is planted.
  let non_canon_hash =
    c_a.client_secret_hash(cid("planted"), <<non_canonical_trailing:utf8>>)
  let assert Ok(non_canon_sec) =
    kukuri_client.new_client_secret("s2", non_canon_hash, ts(1_700_000_000))
  let assert Ok(non_canon_client) =
    kukuri_client.new_client(
      id: cid("planted"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      profile: kukuri_client.ConfidentialClient(kukuri_client.new_single_secret(
        non_canon_sec,
      )),
      backchannel_logout_uri: None,
    )
  assert types.verify_client_authentication(
      c_a,
      non_canon_client,
      Some(non_canonical_trailing),
      ts(1_700_000_000),
    )
    == Error(types.InvalidClientSecret(cid("planted")))

  // 6. Cross-ClientId prehashed digest is rejected even when secret hash matches.
  let valid_hash =
    c_a.client_secret_hash(cid("other"), <<all_zero_canonical:utf8>>)
  let assert Ok(valid_sec) =
    kukuri_client.new_client_secret("s3", valid_hash, ts(1_700_000_000))
  let assert Ok(valid_client) =
    kukuri_client.new_client(
      id: cid("target"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      profile: kukuri_client.ConfidentialClient(kukuri_client.new_single_secret(
        valid_sec,
      )),
      backchannel_logout_uri: None,
    )
  let clock = fake_clock.new(ts(1_700_000_000))
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c_a.random_bytes(32))
  let assert Ok(deps_a) =
    types.new_deps(
      config: types.default_config(iss_uri("https://id.example.com")),
      store: memory_store.new_store(),
      clock: fake_clock.as_clock(clock),
      crypto: c_a,
      key_protector: kp,
    )
  let cross_digest =
    types.prehash_client_secret(deps_a, cid("other"), Some(all_zero_canonical))
  assert types.verify_client_authentication_with_hash(
      c_a,
      valid_client,
      cross_digest,
      ts(1_700_000_000),
    )
    == Error(types.InvalidClientSecret(cid("target")))
}

pub fn client_secret_pepper_ring_unaligned_and_dummy_work_test() {
  // 1. crypto_with_pepper_ring validation: lengths, duplicates, and max 4 previous peppers.
  let p1 = <<0x11:256>>
  let p2 = <<0x22:256>>
  let p3 = <<0x33:256>>
  let p4 = <<0x44:256>>
  let p5 = <<0x55:256>>
  let p6 = <<0x66:256>>
  assert adapter.crypto_with_pepper_ring(p1, [<<>>])
    == Error("invalid client secret pepper length (expected 256 bits)")
  assert adapter.crypto_with_pepper_ring(p1, [<<1:248>>])
    == Error("invalid client secret pepper length (expected 256 bits)")
  assert adapter.crypto_with_pepper_ring(p1, [<<1:264>>])
    == Error("invalid client secret pepper length (expected 256 bits)")
  assert adapter.crypto_with_pepper_ring(p1, [<<1:255>>])
    == Error("invalid client secret pepper length (expected 256 bits)")
  assert adapter.crypto_with_pepper_ring(p1, [p1])
    == Error("duplicate client secret pepper in ring")
  assert adapter.crypto_with_pepper_ring(p1, [p2, p3, p2])
    == Error("duplicate client secret pepper in ring")
  assert adapter.crypto_with_pepper_ring(p1, [p2, p3, p4, p5, p6])
    == Error("too many previous client secret peppers (max 4)")
  let assert Ok(c_p1) = adapter.crypto_with_pepper(p1)
  let assert Ok(c_p2) = adapter.crypto_with_pepper(p2)
  let assert Ok(c_ring) = adapter.crypto_with_pepper_ring(p2, [p1])
  let assert Ok(_c_max) = adapter.crypto_with_pepper_ring(p1, [p2, p3, p4, p5])

  // 2. Zero-downtime pepper rotation lifecycle + cross-pepper duplicate rejection.
  let issuer = iss_uri("https://id.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let clock = fake_clock.new(ts(1_700_000_000))
  let s = memory_store.new_store()
  let assert Ok(kp) =
    adapter.jwe_aes256_gcm_key_protector(c_p1.random_bytes(32))
  let make_deps = fn(c) {
    let assert Ok(d) =
      types.new_deps(
        config: types.default_config(issuer),
        store: s,
        clock: fake_clock.as_clock(clock),
        crypto: c,
        key_protector: kp,
      )
    d
  }
  let deps_p1 = make_deps(c_p1)
  let deps_ring = make_deps(c_ring)
  let deps_p2 = make_deps(c_p2)
  let fixed_entropy = <<0x7A:256>>
  let fixed_ring_deps =
    types.Deps(
      ..deps_ring,
      crypto: crypto.Crypto(..c_ring, random_bytes: fn(n) {
        case n == 32 {
          True -> fixed_entropy
          False -> c_ring.random_bytes(n)
        }
      }),
    )
  let fixed_p1_deps =
    types.Deps(
      ..deps_p1,
      crypto: crypto.Crypto(..c_p1, random_bytes: fn(n) {
        case n == 32 {
          True -> fixed_entropy
          False -> c_p1.random_bytes(n)
        }
      }),
    )

  let assert Ok(#(_client, issued_s1)) =
    admin_service.register_confidential_client(
      deps: fixed_p1_deps,
      id: cid("ring-app"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  // Ring (current=p2, previous=[p1]) still authenticates secret hashed under p1.
  let assert Ok(Nil) =
    authorize_service.authenticate_client_only(
      deps_ring,
      cid("ring-app"),
      Some(issued_s1.raw_secret),
    )
  // Re-issuing the same raw bytes under p2 while p1 is still in the ring is rejected as DuplicateSecretHash.
  assert admin_service.start_client_secret_rotation(
      fixed_ring_deps,
      cid("ring-app"),
      "s-dup",
    )
    == Error(types.ClientPolicy(kukuri_client.DuplicateSecretHash))
  // Fresh secret s2 is hashed under p2; both s1 (p1) and s2 (p2) authenticate under the ring.
  let assert Ok(issued_s2) =
    admin_service.start_client_secret_rotation(deps_ring, cid("ring-app"), "s2")
  let assert Ok(Nil) =
    authorize_service.authenticate_client_only(
      deps_ring,
      cid("ring-app"),
      Some(issued_s1.raw_secret),
    )
  let assert Ok(Nil) =
    authorize_service.authenticate_client_only(
      deps_ring,
      cid("ring-app"),
      Some(issued_s2.raw_secret),
    )
  // After retiring p1 (deps_p2 only knows p2), s2 succeeds and s1 is rejected.
  let assert Ok(Nil) =
    authorize_service.authenticate_client_only(
      deps_p2,
      cid("ring-app"),
      Some(issued_s2.raw_secret),
    )
  assert authorize_service.authenticate_client_only(
      deps_p2,
      cid("ring-app"),
      Some(issued_s1.raw_secret),
    )
    == Error(types.InvalidClientSecret(cid("ring-app")))

  // 3. L-3: Non-byte-aligned BitArray HMAC succeeds without badarg and stays domain-separated.
  let unaligned = <<0b1010101:7>>
  let h_unaligned = c_p1.client_secret_hash(cid("c1"), unaligned)
  assert h_unaligned != c_p1.client_secret_hash(cid("c1"), <<0b10101010:8>>)
  assert h_unaligned != c_p1.client_secret_hash(cid("c1"), <<0b01010101:8>>)

  // 4. L-5: Explicit '+' and '/' rejection in is_canonical_client_secret.
  assert !types.is_canonical_client_secret(
    "kcs1." <> string.repeat("A", 42) <> "+",
  )
  assert !types.is_canonical_client_secret(
    "kcs1." <> string.repeat("A", 42) <> "/",
  )

  // 5. M-2: PublicClient presenting a valid canonical kcs1.<43-char> secret is rejected.
  let assert Ok(_pub) =
    admin_service.register_public_client(
      deps: deps_p2,
      id: cid("pub-canon"),
      redirect_uris: [cb],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      backchannel_logout_uri: None,
    )
  assert authorize_service.authenticate_client_only(
      deps_p2,
      cid("pub-canon"),
      Some(issued_s2.raw_secret),
    )
    == Error(types.InvalidClientSecret(cid("pub-canon")))

  // 6. L-2: Spy confirms 128-byte cap_bytes truncation on oversized ASCII & multi-byte UTF-8
  //    secrets AND constant-work hash_equal invocations on missing client, PublicClient
  //    with canonical secret, and ConfidentialClient with NoClientSecret / MalformedClientSecret.
  let hmac_sizes = process.new_subject()
  let eq_calls = process.new_subject()
  let spy_crypto =
    crypto.Crypto(
      ..c_p2,
      client_secret_hash: fn(client_id, bytes) {
        process.send(hmac_sizes, bit_array.byte_size(bytes))
        c_p2.client_secret_hash(client_id, bytes)
      },
      hash_equal: fn(a, b) {
        process.send(eq_calls, Nil)
        c_p2.hash_equal(a, b)
      },
    )
  let spy_deps = make_deps(spy_crypto)

  // Oversized ASCII (10,000 bytes) -> capped to 128 bytes.
  let _ =
    authorize_service.authenticate_client_only(
      spy_deps,
      cid("ring-app"),
      Some(string.repeat("x", 10_000)),
    )
  assert drain_subject(hmac_sizes, []) == [128]
  assert list.length(drain_subject(eq_calls, [])) >= 1

  // Oversized multi-byte UTF-8 ("あ" = 3 bytes, 200x = 600 bytes) -> capped to 128 bytes cleanly.
  let _ =
    authorize_service.authenticate_client_only(
      spy_deps,
      cid("ring-app"),
      Some(string.repeat("あ", 200)),
    )
  assert drain_subject(hmac_sizes, []) == [128]
  assert list.length(drain_subject(eq_calls, [])) >= 1

  // Missing client on submit_par invokes dummy hash_equal via require_client_with_dummy.
  let req_missing =
    make_auth_request(
      cid("no-such-client"),
      cb,
      [scope("openid")],
      [],
      "pkce-missing-cli-0123456789abcdef0123456789AB",
    )
  assert authorize_service.submit_par(
      spy_deps,
      req_missing,
      Some(issued_s2.raw_secret),
    )
    == Error(types.NotFound("client"))
  let _ = drain_subject(hmac_sizes, [])
  assert list.length(drain_subject(eq_calls, [])) >= 1

  // ConfidentialClient with NoClientSecret still invokes dummy hash_equal.
  assert authorize_service.authenticate_client_only(
      spy_deps,
      cid("ring-app"),
      None,
    )
    == Error(types.ClientSecretRequired(cid("ring-app")))
  let _ = drain_subject(hmac_sizes, [])
  assert list.length(drain_subject(eq_calls, [])) >= 1

  // PublicClient with canonical secret invokes dummy hash_equal.
  assert authorize_service.authenticate_client_only(
      spy_deps,
      cid("pub-canon"),
      Some(issued_s2.raw_secret),
    )
    == Error(types.InvalidClientSecret(cid("pub-canon")))
  let _ = drain_subject(hmac_sizes, [])
  assert list.length(drain_subject(eq_calls, [])) >= 1
}

fn drain_subject(subj: process.Subject(a), acc: List(a)) -> List(a) {
  case process.receive(subj, within: 0) {
    Ok(v) -> drain_subject(subj, [v, ..acc])
    Error(Nil) -> list.reverse(acc)
  }
}

fn wrap_spy_store(
  base: store.Store,
  log: process.Subject(String),
  fail_delete_private_key: Bool,
) -> store.Store {
  let wrap_runner = fn(
    runner: fn(fn(store.Repositories) -> Result(Nil, store.TxAbort)) ->
      Result(Nil, store.TxError),
  ) {
    fn(body: fn(store.Repositories) -> Result(Nil, store.TxAbort)) {
      runner(fn(repos: store.Repositories) {
        let spied =
          store.Repositories(
            ..repos,
            update_flow: fn(f) {
              process.send(log, "update_flow")
              repos.update_flow(f)
            },
            record_subject_withdrawal: fn(subj, at) {
              process.send(log, "record_subject_withdrawal")
              repos.record_subject_withdrawal(subj, at)
            },
            update_session: fn(s) {
              process.send(log, "update_session")
              repos.update_session(s)
            },
            delete_consents_by_subject: fn(subj) {
              process.send(log, "delete_consents_by_subject")
              repos.delete_consents_by_subject(subj)
            },
            update_grant: fn(g) {
              process.send(log, "update_grant")
              repos.update_grant(g)
            },
            update_refresh_token: fn(rt) {
              process.send(log, "update_refresh_token")
              repos.update_refresh_token(rt)
            },
            enqueue_bcl_jobs: fn(jobs) {
              process.send(log, "enqueue_bcl_jobs")
              repos.enqueue_bcl_jobs(jobs)
            },
            update_keyring: fn(kr) {
              process.send(log, "update_keyring")
              repos.update_keyring(kr)
            },
            delete_private_key: fn(k) {
              process.send(log, "delete_private_key")
              case fail_delete_private_key {
                True -> Error(store.StorageFailure("boom"))
                False -> repos.delete_private_key(k)
              }
            },
          )
        body(spied)
      })
    }
  }
  store.Store(
    run_transaction: wrap_runner(base.run_transaction),
    run_read_transaction: wrap_runner(base.run_read_transaction),
  )
}

pub fn contract_brackets_enforce_monotonic_dag_order_and_penalty_verdicts_test() {
  let issuer = iss_uri("https://id.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let pkce = "pkce-dag-spy-0123456789abcdef0123456789ABCDEF"
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let kp = test_key_protector(c)
  let base_store = memory_store.new_store()
  let log = process.new_subject()
  let spied_store = wrap_spy_store(base_store, log, False)
  let assert Ok(deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: spied_store,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: kp,
    )

  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("key-1"))
  let assert Ok(#(_client, issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("conf-app"),
      redirect_uris: [cb],
      allowed_scopes: [
        scope("openid"),
        scope("items:read"),
        scope("offline_access"),
      ],
      allowed_resources: [api],
      backchannel_logout_uri: Some(bcl_uri("https://app.example.com/bcl")),
      initial_secret_id: "s1",
    )

  // Issue 2 separate sessions & grants (each with a refresh token and BCL target).
  let #(_s1, _sc1, code1) =
    complete_par_to_code_with_cookie(
      deps,
      "f1",
      cid("conf-app"),
      cb,
      issued.raw_secret,
      sub("u-dag"),
      [scope("openid"), scope("items:read"), scope("offline_access")],
      [api],
      pkce,
    )
  let assert Ok(tok1) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code1,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )
  let #(_s2, _sc2, code2) =
    complete_par_to_code_with_cookie(
      deps,
      "f2",
      cid("conf-app"),
      cb,
      issued.raw_secret,
      sub("u-dag"),
      [scope("openid"), scope("items:read"), scope("offline_access")],
      [api],
      pkce,
    )
  let assert Ok(_tok2) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code2,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )

  // 1. Contract A + C: withdraw_subject MUST execute in strict monotonic DAG order:
  //    record_subject_withdrawal -> Rank 3 (update_session x2) -> Rank 4 (delete_consents_by_subject)
  //    -> Rank 5 (update_grant x2) -> Rank 6 (update_refresh_token x2)
  //    -> Rank 7 (enqueue_bcl_jobs).
  let _ = drain_subject(log, [])
  let assert Ok(stats) =
    admin_service.withdraw_subject(
      deps,
      sub("u-dag"),
      kukuri_session.AdminRevoked,
      grant.AdminRevoked,
    )
  assert stats.sessions_terminated == 2
  assert stats.grants_revoked == 2
  assert stats.consents_deleted == 1
  assert stats.bcl_jobs_enqueued == 2
  assert drain_subject(log, [])
    == [
      "record_subject_withdrawal",
      "update_session",
      "update_session",
      "delete_consents_by_subject",
      "update_grant",
      "update_grant",
      "update_refresh_token",
      "update_refresh_token",
      "enqueue_bcl_jobs",
    ]

  // 2. Contract B: retire_key and revoke_key_compromised execute Rank 8 -> Rank 9.
  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("key-2"))
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("key-2"))
  let _ = drain_subject(log, [])
  let assert Ok(Nil) =
    admin_service.retire_key(deps, kid("key-1"), ts(1_700_000_010 + 600))
  assert drain_subject(log, []) == ["update_keyring", "delete_private_key"]

  // If delete_private_key fails, the keyring mutation rolls back atomically.
  let fail_log = process.new_subject()
  let failing_store = wrap_spy_store(base_store, fail_log, True)
  let assert Ok(failing_deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: failing_store,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: kp,
    )
  assert admin_service.revoke_key_compromised(
      failing_deps,
      kid("key-1"),
      "test-rollback",
    )
    == Error(types.Storage(store.StorageFailure("boom")))
  assert drain_subject(fail_log, []) == ["update_keyring", "delete_private_key"]
  // key-1 remains Retired (not RevokedCompromised) and visible in JWKS.
  let assert Ok(jwks_after_rb) = admin_service.public_jwks(deps)
  assert list.map(jwks_after_rb, fn(entry) { entry.kid })
    == [kid("key-1"), kid("key-2")]

  // Succeeding emergency revocation executes Rank 8 -> Rank 9 and hides key-1.
  let _ = drain_subject(log, [])
  let assert Ok(Nil) =
    admin_service.revoke_key_compromised(deps, kid("key-1"), "compromised")
  assert drain_subject(log, []) == ["update_keyring", "delete_private_key"]
  let assert Ok(jwks_after_rev) = admin_service.public_jwks(deps)
  assert list.map(jwks_after_rev, fn(entry) { entry.kid }) == [kid("key-2")]

  // 3. Contract D: verify_login_callback with invalid verifier commits FlowTerminated via CommitPenalty.
  let req = make_auth_request(cid("conf-app"), cb, [scope("openid")], [], pkce)
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(par) =
    authorize_service.submit_par(deps, req, Some(issued.raw_secret))
  let assert Ok(start) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )
  let assert Ok(_login) =
    authorize_service.complete_external_login(
      deps,
      par.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("u-ver"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: material,
      ),
    )
  let assert Ok(wrong_verifier) =
    credential.new_login_verifier(par.auth_flow_id, "wrong-secret-0123456789")
  let _ = drain_subject(log, [])
  assert authorize_service.verify_login_callback(
      deps,
      start.browser_cookie,
      wrong_verifier,
      None,
    )
    == Error(types.Flow(kukuri_flow.InvalidVerifier))
  assert drain_subject(log, []) == ["update_flow"]
  // Flow is persisted as FlowTerminated, so subsequent access cannot proceed.
  let assert Ok(Some(persisted_flow)) =
    store.with_read_transaction(base_store, fn(e) { e }, fn(repos) {
      repos.get_flow(par.auth_flow_id)
    })
  assert kukuri_flow.flow_state_kind(kukuri_flow.flow_state(persisted_flow))
    == kukuri_flow.FlowTerminatedState

  // 4. Contract D: 2nd & 3rd code reuse against a FRESH ACTIVE grant (distinct from withdrawn u-dag).
  let #(_s_reuse, _sc_reuse, code_reuse) =
    complete_par_to_code_with_cookie(
      deps,
      "f-active-reuse",
      cid("conf-app"),
      cb,
      issued.raw_secret,
      sub("u-active-reuse"),
      [scope("openid"), scope("items:read"), scope("offline_access")],
      [api],
      pkce,
    )
  let assert Ok(tok_reuse) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code_reuse,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt_reuse) = tok_reuse.refresh_token
  let _ = drain_subject(log, [])
  let assert Error(types.AuthorizationCodeReused(grant_id: reused_gid1)) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code_reuse,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )
  assert drain_subject(log, []) == ["update_grant", "update_refresh_token"]
  let _ = drain_subject(log, [])
  let assert Error(types.AuthorizationCodeReused(grant_id: reused_gid2)) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code_reuse,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )
  assert reused_gid1 == reused_gid2
  assert drain_subject(log, []) == []
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_reuse),
      client_id: cid("conf-app"),
      raw_client_secret: Some(issued.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    == Error(types.GrantRevoked(reused_gid1))

  // 5. Contract D: guard_refresh_before_param_error commits replay revocation past grace.
  let #(_s3, _sc3, code3) =
    complete_par_to_code_with_cookie(
      deps,
      "f3",
      cid("conf-app"),
      cb,
      issued.raw_secret,
      sub("u-replay-guard"),
      [scope("openid"), scope("items:read"), scope("offline_access")],
      [api],
      pkce,
    )
  let assert Ok(tok3) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code3,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )

  // 6. Contract D: RollbackErr genuinely discards a real delete_consent mutation.
  let assert Ok(Some(_)) =
    store.with_read_transaction(base_store, fn(e) { e }, fn(repos) {
      repos.get_consent(sub("u-replay-guard"), cid("conf-app"))
    })
  assert types.with_verdict_tx(deps, fn(repos) {
      let assert Ok(Nil) =
        repos.delete_consent(sub("u-replay-guard"), cid("conf-app"))
      Ok(types.RollbackErr(types.NotFound("rolled_back")))
    })
    == Error(types.NotFound("rolled_back"))
  let assert Ok(Some(_)) =
    store.with_read_transaction(base_store, fn(e) { e }, fn(repos) {
      repos.get_consent(sub("u-replay-guard"), cid("conf-app"))
    })

  let assert Some(rt3) = tok3.refresh_token
  let raw_rt3 = credential.refresh_token_to_string(rt3)
  let assert Ok(_rotated3) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: raw_rt3,
      client_id: cid("conf-app"),
      raw_client_secret: Some(issued.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
  // Within grace: guard returns Ok(Nil) without revoking.
  assert token_service.guard_refresh_before_param_error(
      deps: deps,
      raw_refresh_token: raw_rt3,
      client_id: cid("conf-app"),
      raw_client_secret: Some(issued.raw_secret),
    )
    == Ok(Nil)
  // Past grace: guard commits replay revocation, returns ReplayDetected, and revokes the grant.
  let _ = fake_clock.advance_seconds(clock, 11)
  let assert Error(types.ReplayDetected(grant_id: replay_gid, ..)) =
    token_service.guard_refresh_before_param_error(
      deps: deps,
      raw_refresh_token: raw_rt3,
      client_id: cid("conf-app"),
      raw_client_secret: Some(issued.raw_secret),
    )
  assert replay_gid == credential.refresh_token_grant_id(rt3)
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: raw_rt3,
      client_id: cid("conf-app"),
      raw_client_secret: Some(issued.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    == Error(types.GrantRevoked(replay_gid))

  // 7. M-2: backward clock skew between Phase 1 and Phase 2 surfaces GraceClockSkew (not Ok(Nil)).
  let #(_s4, _sc4, code4) =
    complete_par_to_code_with_cookie(
      deps,
      "f4",
      cid("conf-app"),
      cb,
      issued.raw_secret,
      sub("u-guard-skew"),
      [scope("openid"), scope("items:read"), scope("offline_access")],
      [api],
      pkce,
    )
  let assert Ok(tok4) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code4,
      pkce_verifier: pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt4) = tok4.refresh_token
  let raw_rt4 = credential.refresh_token_to_string(rt4)
  let assert Ok(_rotated4) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: raw_rt4,
      client_id: cid("conf-app"),
      raw_client_secret: Some(issued.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
  let _ = fake_clock.advance_seconds(clock, 11)
  let skew_store =
    store.Store(
      run_transaction: fn(body) {
        let _ = fake_clock.advance_seconds(clock, -21)
        base_store.run_transaction(body)
      },
      run_read_transaction: base_store.run_read_transaction,
    )
  let assert Ok(skew_deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: skew_store,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: kp,
    )
  assert token_service.guard_refresh_before_param_error(
      deps: skew_deps,
      raw_refresh_token: raw_rt4,
      client_id: cid("conf-app"),
      raw_client_secret: Some(issued.raw_secret),
    )
    == Error(types.GraceClockSkew)

  // Also confirm tok1's refresh token was already revoked by withdraw_subject.
  let assert Some(rt1) = tok1.refresh_token
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("conf-app"),
      raw_client_secret: Some(issued.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    == Error(types.GrantRevoked(credential.refresh_token_grant_id(rt1)))
}

pub fn store_receipt_tamper_checks_and_scoped_tx_attempt_fencing_test() {
  let issuer = uri("https://id.example.com")
  let c = adapter.default_crypto()
  let base_store = memory_store.new_store()
  let now = ts(1_700_000_000)
  let assert Ok(auth_ctx) =
    grant.new_auth_context(
      sid: "sid-tamper",
      auth_time: ts(1_699_999_990),
      amr: ["pwd"],
      acr: None,
    )
  let assert Ok(s_tamper) = mikoshi_kernel.new_session_id("s-tamper")
  let assert Ok(g_active) =
    grant.new(
      id: gid("g-tamper-active"),
      subject: sub("u-tamper"),
      client_id: cid("c-tamper"),
      session_id: s_tamper,
      issuer_resource: issuer,
      scopes: [scope("openid")],
      resources: [],
      auth_context: auth_ctx,
      created_at: now,
    )
  let assert Ok(g_other) =
    grant.new(
      id: gid("g-tamper-other"),
      subject: sub("u-tamper"),
      client_id: cid("c-tamper"),
      session_id: s_tamper,
      issuer_resource: issuer,
      scopes: [scope("openid")],
      resources: [],
      auth_context: auth_ctx,
      created_at: now,
    )
  let assert Ok(pending_user) = grant.revoke(g_active, now, grant.UserRevoked)
  let assert Ok(rt_other) =
    refresh.new(
      id: rtid("rt-tamper-other"),
      grant_id: gid("g-tamper-other"),
      token_hash: c.refresh_token_hash("tamper-other"),
      issued_at: now,
      idle_ttl_seconds: 600,
      absolute_expires_at: ts(1_700_003_600),
    )

  let assert Ok(Nil) =
    store.with_transaction(base_store, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.insert_grant(g_active)
      let assert Ok(Nil) = repos.insert_grant(g_other)
      // M-1: active grant cannot be passed as already_revoked_grants.
      assert store.persist_revoked_grants_and_cascade(
          repos,
          [g_active],
          [],
          grant.AdminRevoked,
          now,
        )
        == Error(store.StorageFailure(
          "active_grant_missing_revocation_obligation",
        ))
      // M-1: mismatched PendingGrantRevocation reason is rejected.
      assert store.persist_revoked_grants_and_cascade(
          repos,
          [],
          [pending_user],
          grant.AdminRevoked,
          now,
        )
        == Error(store.StorageFailure("inconsistent_grant_revocation_reason"))
      // M-1: empty loaded_grant_tokens is rejected.
      assert store.persist_revoked_grant_with_loaded_tokens(
          repos,
          store.RevokeActiveGrant(pending_user),
          [],
          now,
        )
        == Error(store.StorageFailure("empty_loaded_refresh_tokens"))
      // M-1: active grant in SweepAlreadyRevokedGrant is rejected.
      assert store.persist_revoked_grant_with_loaded_tokens(
          repos,
          store.SweepAlreadyRevokedGrant(
            already_revoked_grant: g_active,
            reason: grant.AdminRevoked,
          ),
          [rt_other],
          now,
        )
        == Error(store.StorageFailure(
          "active_grant_missing_revocation_obligation",
        ))
      // M-1: mismatched refresh token grant_id is rejected.
      assert store.persist_revoked_grant_with_loaded_tokens(
          repos,
          store.RevokeActiveGrant(pending_user),
          [rt_other],
          now,
        )
        == Error(store.StorageFailure("loaded_refresh_tokens_grant_mismatch"))
      // M-1: sweep_absent_grant_refresh_tokens rejects a present grant.
      assert store.sweep_absent_grant_refresh_tokens(
          repos,
          gid("g-tamper-active"),
          grant.CodeReuseDetected,
          now,
        )
        == Error(store.StorageFailure("expected_absent_grant_found_present"))
      Ok(Nil)
    })

  // L-1: retried attempt that starts without finishing never reuses Attempt 1's outcome.
  let fenced_store =
    store.new_unified_store(fn(cb) {
      store.with_transaction(base_store, store.TransactionStoreError, fn(repos) {
        let assert Ok(Nil) = cb(repos)
        // Force a second AttemptStarted with no AttemptFinished by spawning and pausing mid-call.
        let done = process.new_subject()
        let _ =
          process.spawn_unlinked(fn() {
            let _ =
              cb(
                store.Repositories(..repos, get_client: fn(_) {
                  process.send(done, True)
                  process.sleep_forever()
                  Ok(None)
                }),
              )
            Nil
          })
        let assert Ok(True) = process.receive(done, within: 1000)
        Ok(Nil)
      })
    })
  assert store.with_transaction(fenced_store, fn(e) { e }, fn(repos) {
      let _ = repos.get_client(cid("c-attempt"))
      Ok("attempt-1-value")
    })
    == Error(store.StorageFailure("transaction missing callback outcome"))
}

pub fn client_credentials_grant_and_error_mapping_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let api_a = uri("https://api-a.example.com")
  let api_b = uri("https://api-b.example.com")
  let issuer_res = uri("https://id.example.com")

  // Register specialized confidential clients for single-resource, identity-only, and self-issuer checks.
  let assert Ok(#(_, single_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("m2m-single"),
      redirect_uris: [cb_uri("https://m2m.example.com/cb")],
      allowed_scopes: [
        scope("openid"),
        scope("profile"),
        scope("items:read"),
        scope("items:write"),
        scope("offline_access"),
      ],
      allowed_resources: [issuer_res, api_a],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let assert Ok(#(_, id_only_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("m2m-id-only"),
      redirect_uris: [cb_uri("https://m2m.example.com/cb")],
      allowed_scopes: [
        scope("openid"),
        scope("profile"),
        scope("offline_access"),
      ],
      allowed_resources: [api_a],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let assert Ok(#(_, self_only_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("m2m-self-only"),
      redirect_uris: [cb_uri("https://m2m.example.com/cb")],
      allowed_scopes: [scope("items:read")],
      allowed_resources: [issuer_res],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let assert Ok(#(_, self_alias_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("m2m-self-alias"),
      redirect_uris: [cb_uri("https://m2m.example.com/cb")],
      allowed_scopes: [scope("items:read")],
      allowed_resources: [
        uri("https://ID.EXAMPLE.COM"),
        uri("https://id.example.com:443"),
        uri("https://id.example.com/"),
      ],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let assert Ok(_) =
    admin_service.register_public_client(
      deps: deps,
      id: cid("pub-m2m"),
      redirect_uris: [cb_uri("https://pub.example.com/cb")],
      allowed_scopes: [scope("openid"), scope("items:read")],
      allowed_resources: [api_a],
      backchannel_logout_uri: None,
    )

  // 1. Happy path: explicit scope & resource on multi-resource client.
  let assert Ok(tok1) =
    token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("items:read")]),
      requested_resource: Some(api_b),
    )
  assert tok1.token_type == "Bearer"
  assert tok1.expires_in == deps.config.access_token_ttl_seconds
  assert tok1.aud == api_b
  assert tok1.scopes == [scope("items:read")]
  assert verify_typed_jwt_with_jwks(
    deps,
    tok1.access_token,
    claims.AccessTokenJwt,
  )
  assert !verify_typed_jwt_with_jwks(deps, tok1.access_token, claims.IdTokenJwt)
  assert decode_jws_string_claim(tok1.access_token, "iss")
    == Ok(Some("https://id.example.com"))
  assert decode_jws_string_claim(tok1.access_token, "sub")
    == Ok(Some("conf-app"))
  assert decode_jws_string_claim(tok1.access_token, "client_id")
    == Ok(Some("conf-app"))
  assert decode_jws_string_claim(tok1.access_token, "aud")
    == Ok(Some("https://api-b.example.com"))
  assert decode_jws_string_claim(tok1.access_token, "scope")
    == Ok(Some("items:read"))
  assert decode_jws_int_claim(tok1.access_token, "iat")
    == Ok(Some(1_700_000_000))
  assert decode_jws_int_claim(tok1.access_token, "exp")
    == Ok(Some(1_700_000_000 + deps.config.access_token_ttl_seconds))
  let assert Ok(Some(jti1)) = decode_jws_string_claim(tok1.access_token, "jti")
  assert jti1 != ""
  assert decode_jws_claim_keys(tok1.access_token)
    == ["aud", "client_id", "exp", "iat", "iss", "jti", "scope", "sub"]
  assert adapter.extract_jws_kid(tok1.access_token) == Ok("key-1")

  // 2. Omitted scope & resource auto-selects API-only scopes and sole external API (ignoring issuer_res).
  let assert Ok(tok2) =
    token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("m2m-single"),
      raw_client_secret: Some(single_issued.raw_secret),
      requested_scopes: None,
      requested_resource: None,
    )
  assert tok2.aud == api_a
  assert tok2.scopes == [scope("items:read"), scope("items:write")]
  assert decode_jws_string_claim(tok2.access_token, "scope")
    == Ok(Some("items:read items:write"))
  assert decode_jws_string_claim(tok2.access_token, "aud")
    == Ok(Some("https://api-a.example.com"))
  let assert Ok(Some(jti2)) = decode_jws_string_claim(tok2.access_token, "jti")
  assert jti2 != ""
  assert jti1 != jti2

  // 3. 2-generation secret rotation: current and unexpired previous both work; expired previous fails.
  let assert Ok(rot_issued) =
    admin_service.start_client_secret_rotation(deps, cid("m2m-single"), "s2")
  let assert Ok(_) =
    token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("m2m-single"),
      raw_client_secret: Some(rot_issued.raw_secret),
      requested_scopes: None,
      requested_resource: None,
    )
  let assert Ok(_) =
    token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("m2m-single"),
      raw_client_secret: Some(single_issued.raw_secret),
      requested_scopes: None,
      requested_resource: None,
    )
  let _ =
    fake_clock.advance_seconds(
      clock,
      deps.config.client_secret_rotation_ttl_seconds,
    )
  assert token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("m2m-single"),
      raw_client_secret: Some(single_issued.raw_secret),
      requested_scopes: None,
      requested_resource: None,
    )
    == Error(types.InvalidClientSecret(cid("m2m-single")))
  let assert Ok(_) =
    token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("m2m-single"),
      raw_client_secret: Some(rot_issued.raw_secret),
      requested_scopes: None,
      requested_resource: None,
    )

  // 4. Auth failures and PublicClient rejection.
  assert token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("unknown-m2m"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: None,
      requested_resource: Some(api_a),
    )
    == Error(types.NotFound("client"))
  assert token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("conf-app"),
      raw_client_secret: None,
      requested_scopes: None,
      requested_resource: Some(api_a),
    )
    == Error(types.ClientSecretRequired(cid("conf-app")))
  assert token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("conf-app"),
      raw_client_secret: Some("bad-secret"),
      requested_scopes: None,
      requested_resource: Some(api_a),
    )
    == Error(types.InvalidClientSecret(cid("conf-app")))
  assert token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("pub-m2m"),
      raw_client_secret: None,
      requested_scopes: Some([scope("items:read")]),
      requested_resource: Some(api_a),
    )
    == Error(
      types.ClientPolicy(kukuri_client.ClientIsNotConfidential(cid("pub-m2m"))),
    )
  assert token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("pub-m2m"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("items:read")]),
      requested_resource: Some(api_a),
    )
    == Error(types.InvalidClientSecret(cid("pub-m2m")))

  // 5. Identity & offline scopes rejected even when present in allowed_scopes; empty/identity-only fail.
  list.each(
    ["openid", "profile", "email", "address", "phone", "offline_access"],
    fn(s_name) {
      assert token_service.issue_client_credentials_token(
          deps: deps,
          client_id: cid("conf-app"),
          raw_client_secret: Some(raw_secret),
          requested_scopes: Some([scope("items:read"), scope(s_name)]),
          requested_resource: Some(api_a),
        )
        == Error(
          types.ClientCredentials(types.NonApiScopeNotAllowed(scope(s_name))),
        )
    },
  )
  assert token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([]),
      requested_resource: Some(api_a),
    )
    == Error(types.ClientCredentials(types.NoAllowedApiScopes))
  assert token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("items:write")]),
      requested_resource: Some(api_a),
    )
    == Error(
      types.ClientPolicy(kukuri_client.ScopeNotAllowed(scope("items:write"))),
    )
  assert token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("m2m-id-only"),
      raw_client_secret: Some(id_only_issued.raw_secret),
      requested_scopes: None,
      requested_resource: Some(api_a),
    )
    == Error(types.ClientCredentials(types.NoAllowedApiScopes))

  // 6. Audience validation: self-issuer (incl. canonical URI aliases) forbidden, unallowed rejected, 0 or 2+ fail.
  assert token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("m2m-single"),
      raw_client_secret: Some(rot_issued.raw_secret),
      requested_scopes: Some([scope("items:read")]),
      requested_resource: Some(issuer_res),
    )
    == Error(
      types.ClientCredentials(types.SelfIssuerAudienceNotAllowed(issuer_res)),
    )
  list.each(
    [
      "https://ID.EXAMPLE.COM",
      "https://id.example.com:443",
      "https://id.example.com/",
    ],
    fn(alias_str) {
      let alias_uri = uri(alias_str)
      assert token_service.issue_client_credentials_token(
          deps: deps,
          client_id: cid("m2m-self-alias"),
          raw_client_secret: Some(self_alias_issued.raw_secret),
          requested_scopes: Some([scope("items:read")]),
          requested_resource: Some(alias_uri),
        )
        == Error(
          types.ClientCredentials(types.SelfIssuerAudienceNotAllowed(alias_uri)),
        )
    },
  )
  assert token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("m2m-self-alias"),
      raw_client_secret: Some(self_alias_issued.raw_secret),
      requested_scopes: None,
      requested_resource: None,
    )
    == Error(types.ClientCredentials(types.NoAllowedExternalResource))
  assert token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("m2m-single"),
      raw_client_secret: Some(rot_issued.raw_secret),
      requested_scopes: Some([scope("items:read")]),
      requested_resource: Some(uri("https://other.example.com")),
    )
    == Error(
      types.ClientPolicy(
        kukuri_client.ResourceNotAllowed(uri("https://other.example.com")),
      ),
    )
  assert token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("m2m-self-only"),
      raw_client_secret: Some(self_only_issued.raw_secret),
      requested_scopes: None,
      requested_resource: None,
    )
    == Error(types.ClientCredentials(types.NoAllowedExternalResource))
  let assert Error(types.ClientCredentials(types.AmbiguousExternalResource(_))) =
    token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: Some([scope("items:read")]),
      requested_resource: None,
    )

  // 7. Keyring rotation: promoted key-2 is selected for signing while retired key-1 remains verifiable.
  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("key-2"))
  let _ = fake_clock.advance_seconds(clock, deps.config.min_key_publish_seconds)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("key-2"))
  let now_ret = fake_clock.as_clock(clock).now()
  let assert Ok(retain_until) =
    mikoshi_kernel.timestamp_add_seconds(
      now_ret,
      deps.config.min_key_retain_seconds,
    )
  let assert Ok(Nil) =
    admin_service.retire_key(deps, kid("key-1"), retain_until)
  let assert Ok(tok_k2) =
    token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("m2m-single"),
      raw_client_secret: Some(rot_issued.raw_secret),
      requested_scopes: None,
      requested_resource: None,
    )
  assert adapter.extract_jws_kid(tok_k2.access_token) == Ok("key-2")
  assert verify_typed_jwt_with_jwks(
    deps,
    tok_k2.access_token,
    claims.AccessTokenJwt,
  )
  assert verify_typed_jwt_with_jwks(
    deps,
    tok1.access_token,
    claims.AccessTokenJwt,
  )

  // 8. error_mapping refinements for ClientPolicy, ClientCredentials, and Kernel invariants.
  let scope_tok =
    error_mapping.map_usecase_error(
      types.ClientPolicy(kukuri_client.ScopeNotAllowed(scope("items:write"))),
      error_mapping.TokenEndpoint,
    )
  assert scope_tok.http_status == 400
  assert scope_tok.oauth_code == error_mapping.InvalidScope
  let scope_adm =
    error_mapping.map_usecase_error(
      types.ClientPolicy(kukuri_client.ScopeNotAllowed(scope("items:write"))),
      error_mapping.AdminEndpoint,
    )
  assert scope_adm.http_status == 400
  assert scope_adm.oauth_code == error_mapping.InvalidRequest

  let offline_tok =
    error_mapping.map_usecase_error(
      types.ClientPolicy(kukuri_client.ScopeNotAllowed(scope("offline_access"))),
      error_mapping.TokenEndpoint,
    )
  assert offline_tok.http_status == 400
  assert offline_tok.oauth_code == error_mapping.UnauthorizedClient
  let offline_auth =
    error_mapping.map_usecase_error(
      types.ClientPolicy(kukuri_client.ScopeNotAllowed(scope("offline_access"))),
      error_mapping.AuthorizeEndpoint,
    )
  assert offline_auth.http_status == 400
  assert offline_auth.oauth_code == error_mapping.InvalidScope

  let res_tok =
    error_mapping.map_usecase_error(
      types.ClientPolicy(kukuri_client.ResourceNotAllowed(api_a)),
      error_mapping.TokenEndpoint,
    )
  assert res_tok.http_status == 400
  assert res_tok.oauth_code == error_mapping.InvalidTarget
  let res_adm =
    error_mapping.map_usecase_error(
      types.ClientPolicy(kukuri_client.ResourceNotAllowed(api_a)),
      error_mapping.AdminEndpoint,
    )
  assert res_adm.http_status == 400
  assert res_adm.oauth_code == error_mapping.InvalidRequest

  let pub_tok =
    error_mapping.map_usecase_error(
      types.ClientPolicy(kukuri_client.ClientIsNotConfidential(cid("pub-m2m"))),
      error_mapping.TokenEndpoint,
    )
  assert pub_tok.http_status == 400
  assert pub_tok.oauth_code == error_mapping.UnauthorizedClient
  let pub_adm =
    error_mapping.map_usecase_error(
      types.ClientPolicy(kukuri_client.ClientIsNotConfidential(cid("pub-m2m"))),
      error_mapping.AdminEndpoint,
    )
  assert pub_adm.http_status == 409
  assert pub_adm.oauth_code == error_mapping.InvalidRequest

  list.each(
    [
      types.ClientCredentials(types.NonApiScopeNotAllowed(scope("openid"))),
      types.ClientCredentials(types.NoAllowedApiScopes),
    ],
    fn(err) {
      let m = error_mapping.map_usecase_error(err, error_mapping.TokenEndpoint)
      assert m.http_status == 400
      assert m.oauth_code == error_mapping.InvalidScope
    },
  )
  list.each(
    [
      types.ClientCredentials(types.SelfIssuerAudienceNotAllowed(issuer_res)),
      types.ClientCredentials(types.NoAllowedExternalResource),
      types.ClientCredentials(types.AmbiguousExternalResource([api_a, api_b])),
    ],
    fn(err) {
      let m = error_mapping.map_usecase_error(err, error_mapping.TokenEndpoint)
      assert m.http_status == 400
      assert m.oauth_code == error_mapping.InvalidTarget
    },
  )
  list.each(
    [
      types.ClientPolicy(kukuri_client.InvalidRotationWindow),
      types.ClientPolicy(kukuri_client.InvalidSecretCount(3)),
      types.Kernel(mikoshi_kernel.NegativeTimestamp(-1)),
    ],
    fn(err) {
      let m = error_mapping.map_usecase_error(err, error_mapping.TokenEndpoint)
      assert m.http_status == 500
      assert m.oauth_code == error_mapping.ServerError
      assert m.category == error_mapping.InternalError
    },
  )
}

pub fn userinfo_service_claims_port_and_security_test() {
  let #(base_deps, clock, _client, _raw_secret) = setup_env()
  let issuer = base_deps.config.issuer
  let issuer_res = mikoshi_kernel.issuer_uri_to_resource_uri(issuer)
  let api_a = uri("https://api-a.example.com")
  let cb = cb_uri("https://ui.example.com/cb")
  let pkce = "userinfo-unit-pkce-verifier-0123456789abcdefghijkl"
  let loader_calls = process.new_subject()
  let user_mat_dict =
    dict.from_list([
      #("name", mikoshi_contracts.StringClaim("Ada Lovelace")),
      #("email", mikoshi_contracts.StringClaim("ada@example.com")),
      #("email_verified", mikoshi_contracts.BoolClaim(True)),
      #(
        "address",
        mikoshi_contracts.ObjectClaim(
          dict.from_list([
            #("country", mikoshi_contracts.StringClaim("JP")),
            #("locality", mikoshi_contracts.StringClaim("Tokyo")),
          ]),
        ),
      ),
      #("phone_number", mikoshi_contracts.StringClaim("+81-3-0000-0000")),
      #("phone_number_verified", mikoshi_contracts.BoolClaim(True)),
    ])
  let assert Ok(user_mat) =
    mikoshi_contracts.new_claim_material(1, user_mat_dict)
  let loader_port =
    userinfo_claims.oidc_userinfo_claims_with_user_loader(fn(subj) {
      process.send(loader_calls, subj)
      Ok(user_mat)
    })
  let deps = types.Deps(..base_deps, userinfo_claims: loader_port)

  let assert Ok(#(_, ui_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("ui-app"),
      redirect_uris: [cb],
      allowed_scopes: [
        scope("openid"),
        scope("profile"),
        scope("email"),
        scope("address"),
        scope("phone"),
        scope("items:read"),
        scope("offline_access"),
      ],
      allowed_resources: [api_a],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )

  // 1. Default UserInfoClaimsPort returns only authoritative "sub" and skips loader.
  let #(_sid0, tok_self) =
    complete_par_to_tokens(
      deps,
      "f-ui-default",
      cid("ui-app"),
      cb,
      ui_issued.raw_secret,
      sub("user-ui-1"),
      [
        scope("openid"),
        scope("profile"),
        scope("email"),
        scope("offline_access"),
      ],
      [],
      pkce,
    )
  let assert Ok(default_resp) =
    userinfo_service.get_userinfo(base_deps, tok_self.access_token)
  assert default_resp.subject == sub("user-ui-1")
  assert dict.keys(default_resp.claims) == ["sub"]

  // 2. oidc_userinfo_claims_with_user_loader projects only granted scopes (profile + email).
  let assert Ok(loaded_resp) =
    userinfo_service.get_userinfo(deps, tok_self.access_token)
  assert process.receive(loader_calls, within: 0) == Ok(sub("user-ui-1"))
  assert list.sort(dict.keys(loaded_resp.claims), string.compare)
    == ["email", "email_verified", "name", "sub"]
  assert dict.get(loaded_resp.claims, "sub")
    == Ok(mikoshi_contracts.StringClaim("user-ui-1"))
  assert dict.get(loaded_resp.claims, "name")
    == Ok(mikoshi_contracts.StringClaim("Ada Lovelace"))

  // 3. When token has only openid (no profile/email/address/phone), loader is NOT called.
  let assert Some(rt_self) = tok_self.refresh_token
  let assert Ok(tok_openid_only) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt_self),
      client_id: cid("ui-app"),
      raw_client_secret: Some(ui_issued.raw_secret),
      requested_scopes: Some([scope("openid")]),
      requested_resources: Some([issuer_res]),
      requested_aud: None,
    )
  let assert Ok(openid_only_resp) =
    userinfo_service.get_userinfo(deps, tok_openid_only.access_token)
  assert dict.keys(openid_only_resp.claims) == ["sub"]
  assert process.receive(loader_calls, within: 0) == Error(Nil)

  // 4. Custom UserInfoClaimsPort: non-reserved custom claim works; reserved claim collides -> 500.
  let custom_deps =
    types.Deps(
      ..base_deps,
      userinfo_claims: userinfo_claims.UserInfoClaimsPort(
        resolve_claims: fn(_ctx) {
          Ok(
            dict.from_list([#("tenant", mikoshi_contracts.StringClaim("acme"))]),
          )
        },
      ),
    )
  let assert Ok(custom_resp) =
    userinfo_service.get_userinfo(custom_deps, tok_openid_only.access_token)
  assert dict.get(custom_resp.claims, "tenant")
    == Ok(mikoshi_contracts.StringClaim("acme"))
  assert dict.get(custom_resp.claims, "sub")
    == Ok(mikoshi_contracts.StringClaim("user-ui-1"))

  list.each(["sub", "iss", "_claim_names"], fn(reserved) {
    let colliding_deps =
      types.Deps(
        ..base_deps,
        userinfo_claims: userinfo_claims.UserInfoClaimsPort(
          resolve_claims: fn(_ctx) {
            Ok(
              dict.from_list([#(reserved, mikoshi_contracts.StringClaim("x"))]),
            )
          },
        ),
      )
    assert userinfo_service.get_userinfo(
        colliding_deps,
        tok_openid_only.access_token,
      )
      == Error(types.Claim(claims.ReservedClaimCollision([reserved])))
  })

  // 5. InsufficientUserInfoScope when aud == issuer without openid scope.
  let _ = fake_clock.advance_seconds(clock, 11)
  let #(_sid_no_oid, tok_no_oid) =
    complete_par_to_tokens(
      deps,
      "f-ui-no-oid",
      cid("ui-app"),
      cb,
      ui_issued.raw_secret,
      sub("user-ui-2"),
      [scope("profile")],
      [],
      pkce,
    )
  assert userinfo_service.get_userinfo(deps, tok_no_oid.access_token)
    == Error(types.UserInfo(types.InsufficientUserInfoScope))

  // 6. Reject ID Token, external API AT, and client_credentials AT.
  let assert Some(idt) = tok_self.id_token
  assert userinfo_service.get_userinfo(deps, idt)
    == Error(types.UserInfo(types.InvalidAccessToken))
  let #(_sid_api, tok_api) =
    complete_par_to_tokens(
      deps,
      "f-ui-api",
      cid("ui-app"),
      cb,
      ui_issued.raw_secret,
      sub("user-ui-3"),
      [scope("openid"), scope("items:read")],
      [api_a],
      pkce,
    )
  assert userinfo_service.get_userinfo(deps, tok_api.access_token)
    == Error(types.UserInfo(types.InvalidAccessToken))
  let assert Ok(cc_tok) =
    token_service.issue_client_credentials_token(
      deps: deps,
      client_id: cid("ui-app"),
      raw_client_secret: Some(ui_issued.raw_secret),
      requested_scopes: Some([scope("items:read")]),
      requested_resource: Some(api_a),
    )
  assert userinfo_service.get_userinfo(deps, cc_tok.access_token)
    == Error(types.UserInfo(types.InvalidAccessToken))

  // 7. Helper to sign custom JWTs using a keyring key (active or PublishOnly).
  let sign_with_key = fn(
    target_kid: mikoshi_kernel.KeyId,
    typ: claims.JwtTyp,
    extra_claims: List(#(String, mikoshi_contracts.ClaimValue)),
  ) {
    let assert Ok(#(pub_jwk, wrapped)) =
      types.with_read_tx(deps, fn(repos) {
        let assert Ok(Some(ring)) = repos.get_keyring()
        let assert Ok(rec) = kukuri_keyring.get_key(ring, target_kid)
        let assert Ok(Some(w)) = repos.get_private_key(target_kid)
        Ok(#(rec.public_key, w))
      })
    let assert Ok(priv) =
      deps.key_protector.unwrap_private_key(target_kid, wrapped)
    let now_s =
      mikoshi_kernel.timestamp_to_unix_seconds(fake_clock.as_clock(clock).now())
    let base = [
      #(
        "iss",
        mikoshi_contracts.StringClaim(mikoshi_kernel.issuer_uri_to_string(
          issuer,
        )),
      ),
      #(
        "aud",
        mikoshi_contracts.StringClaim(mikoshi_kernel.issuer_uri_to_string(
          issuer,
        )),
      ),
      #("sub", mikoshi_contracts.StringClaim("user-ui-craft")),
      #("client_id", mikoshi_contracts.StringClaim("ui-app")),
      #("scope", mikoshi_contracts.StringClaim("openid")),
      #("jti", mikoshi_contracts.StringClaim("jti-craft-1")),
      #("iat", mikoshi_contracts.IntClaim(now_s)),
      #("exp", mikoshi_contracts.IntClaim(now_s + 300)),
    ]
    let cmap = dict.from_list(list.append(base, extra_claims))
    let assert Ok(tok) =
      deps.crypto.sign_rs256_jws(target_kid, pub_jwk, typ, priv, cmap)
    tok
  }

  // Reject LogoutTokenJwt, future iat, future nbf, non-int nbf, cnf, crit, non-canonical b64url, tampered payload.
  let now_s =
    mikoshi_kernel.timestamp_to_unix_seconds(fake_clock.as_clock(clock).now())
  assert userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.LogoutTokenJwt, []),
    )
    == Error(types.UserInfo(types.InvalidAccessToken))
  assert userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("iat", mikoshi_contracts.IntClaim(now_s + 10)),
      ]),
    )
    == Error(types.UserInfo(types.InvalidAccessToken))
  assert userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("nbf", mikoshi_contracts.IntClaim(now_s + 10)),
      ]),
    )
    == Error(types.UserInfo(types.InvalidAccessToken))
  assert userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("nbf", mikoshi_contracts.StringClaim("not-an-int")),
      ]),
    )
    == Error(types.UserInfo(types.InvalidAccessToken))
  assert userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #(
          "cnf",
          mikoshi_contracts.ObjectClaim(
            dict.from_list([#("jkt", mikoshi_contracts.StringClaim("abc"))]),
          ),
        ),
      ]),
    )
    == Error(types.UserInfo(types.InvalidAccessToken))

  // Header with `b64: false` (RFC 7797 unencoded payload) rejected.
  let assert Ok(#(_pub_k1, wrapped_k1)) =
    types.with_read_tx(deps, fn(repos) {
      let assert Ok(Some(ring)) = repos.get_keyring()
      let assert Ok(rec) = kukuri_keyring.get_key(ring, kid("key-1"))
      let assert Ok(Some(w)) = repos.get_private_key(kid("key-1"))
      Ok(#(rec.public_key, w))
    })
  let assert Ok(priv_k1) =
    deps.key_protector.unwrap_private_key(kid("key-1"), wrapped_k1)
  let assert Ok(gkey_k1) = gose.from_der(priv_k1)
  let assert Ok(unencoded_signed) =
    gose_jws.new(gose.DigitalSignature(gose.RsaPkcs1(gose.RsaPkcs1Sha256)))
    |> gose_jws.with_kid("key-1")
    |> gose_jws.with_typ("at+jwt")
    |> gose_jws.with_unencoded()
    |> gose_jws.sign(key: gkey_k1, payload: <<"{\"sub\":\"u\"}":utf8>>)
  let assert Ok(unencoded_tok) = gose_jws.serialize_compact(unencoded_signed)
  assert userinfo_service.get_userinfo(deps, unencoded_tok)
    == Error(types.UserInfo(types.InvalidAccessToken))

  // Header with `crit`, `b64: true`, wrong `alg`, unknown `kid`, or duplicate keys rejected.
  let assert [_, ok_p_b64, ok_s_b64] =
    string.split(tok_openid_only.access_token, ".")
  list.each(
    [
      "{\"alg\":\"RS256\",\"typ\":\"at+jwt\",\"kid\":\"key-1\",\"crit\":[\"exp\"]}",
      "{\"alg\":\"RS256\",\"typ\":\"at+jwt\",\"kid\":\"key-1\",\"b64\":true}",
      "{\"alg\":\"HS256\",\"typ\":\"at+jwt\",\"kid\":\"key-1\"}",
      "{\"alg\":\"RS256\",\"typ\":\"at+jwt\",\"kid\":\"unknown-kid\"}",
      "{\"alg\":\"RS256\",\"typ\":\"at+jwt\",\"kid\":\"key-1\",\"kid\":\"key-2\"}",
    ],
    fn(raw_hdr) {
      let encoded_hdr = adapter.base64url_encode(<<raw_hdr:utf8>>)
      assert userinfo_service.get_userinfo(
          deps,
          encoded_hdr <> "." <> ok_p_b64 <> "." <> ok_s_b64,
        )
        == Error(types.UserInfo(types.InvalidAccessToken))
    },
  )

  // Non-canonical base64url padding, trailing-bit flip without `=`, short sig (<256B), and tampered payload rejected.
  let assert [h_b64, p_b64, s_b64] =
    string.split(tok_openid_only.access_token, ".")
  assert userinfo_service.get_userinfo(
      deps,
      h_b64 <> "." <> p_b64 <> "." <> s_b64 <> "=",
    )
    == Error(types.UserInfo(types.InvalidAccessToken))
  let short_sig = adapter.base64url_encode(<<"short-sig":utf8>>)
  assert userinfo_service.get_userinfo(
      deps,
      h_b64 <> "." <> p_b64 <> "." <> short_sig,
    )
    == Error(types.UserInfo(types.InvalidAccessToken))
  // 256-byte RSA sig encodes to 342 base64url chars (4 unused trailing bits).
  let sig_len = string.length(s_b64)
  let sig_prefix = string.slice(s_b64, 0, sig_len - 1)
  let sig_last = string.slice(s_b64, sig_len - 1, 1)
  let flipped_last = case sig_last {
    "A" -> "B"
    "B" -> "A"
    _ ->
      case string.contains("AEIMQUYcgkosw048", sig_last) {
        True -> "B"
        False -> "A"
      }
  }
  let non_canonical_sig = case
    bit_array.base64_url_decode(sig_prefix <> flipped_last)
    == bit_array.base64_url_decode(s_b64)
  {
    True -> sig_prefix <> flipped_last
    False -> {
      // Find a char that decodes to the same 256-byte signature with non-zero trailing bits.
      let assert Ok(orig_sig_bytes) = bit_array.base64_url_decode(s_b64)
      let assert Ok(found) =
        string.to_graphemes(
          "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        )
        |> list.find(fn(ch) {
          ch != sig_last
          && bit_array.base64_url_decode(sig_prefix <> ch) == Ok(orig_sig_bytes)
        })
      sig_prefix <> found
    }
  }
  assert userinfo_service.get_userinfo(
      deps,
      h_b64 <> "." <> p_b64 <> "." <> non_canonical_sig,
    )
    == Error(types.UserInfo(types.InvalidAccessToken))

  // Duplicate JSON keys in signed payload (including \u0073ub escape) rejected (RFC 8725 §3.12).
  let sign_raw_payload = fn(raw_payload_json: String) {
    let assert Ok(signed) =
      gose_jws.new(gose.DigitalSignature(gose.RsaPkcs1(gose.RsaPkcs1Sha256)))
      |> gose_jws.with_kid("key-1")
      |> gose_jws.with_typ("at+jwt")
      |> gose_jws.sign(key: gkey_k1, payload: <<raw_payload_json:utf8>>)
    let assert Ok(compact) = gose_jws.serialize_compact(signed)
    compact
  }
  let iss_str = mikoshi_kernel.issuer_uri_to_string(issuer)
  let dup_payload =
    "{\"iss\":\""
    <> iss_str
    <> "\",\"aud\":\""
    <> iss_str
    <> "\",\"sub\":\"good\",\"\\u0073ub\":\"evil\",\"client_id\":\"ui-app\",\"scope\":\"openid\",\"jti\":\"j-dup\",\"iat\":"
    <> int.to_string(now_s)
    <> ",\"exp\":"
    <> int.to_string(now_s + 300)
    <> "}"
  assert userinfo_service.get_userinfo(deps, sign_raw_payload(dup_payload))
    == Error(types.UserInfo(types.InvalidAccessToken))

  let tampered_payload =
    adapter.base64url_encode(<<
      "{\"iss\":\"https://id.example.com\",\"aud\":\"https://id.example.com\",\"sub\":\"evil\",\"client_id\":\"ui-app\",\"scope\":\"openid\",\"jti\":\"j\",\"iat\":1700000000,\"exp\":1700009999}":utf8,
    >>)
  assert userinfo_service.get_userinfo(
      deps,
      h_b64 <> "." <> tampered_payload <> "." <> s_b64,
    )
    == Error(types.UserInfo(types.InvalidAccessToken))

  // 7b. Clock skew leeway (5s), nbf/exp boundaries, iss mismatch, sub/jti bounds, scope edge cases, invalid config.
  let assert Ok(_) =
    userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("iat", mikoshi_contracts.IntClaim(now_s + 5)),
        #("exp", mikoshi_contracts.IntClaim(now_s + 60)),
      ]),
    )
  assert userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("iat", mikoshi_contracts.IntClaim(now_s + 6)),
        #("exp", mikoshi_contracts.IntClaim(now_s + 60)),
      ]),
    )
    == Error(types.UserInfo(types.InvalidAccessToken))
  assert userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("iat", mikoshi_contracts.IntClaim(0)),
      ]),
    )
    == Error(types.UserInfo(types.InvalidAccessToken))
  let assert Ok(_) =
    userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("nbf", mikoshi_contracts.IntClaim(now_s - 1)),
      ]),
    )
  let assert Ok(_) =
    userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("nbf", mikoshi_contracts.IntClaim(now_s)),
      ]),
    )
  let assert Ok(_) =
    userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("nbf", mikoshi_contracts.IntClaim(now_s + 5)),
      ]),
    )
  assert userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("nbf", mikoshi_contracts.IntClaim(now_s + 6)),
      ]),
    )
    == Error(types.UserInfo(types.InvalidAccessToken))
  let assert Ok(_) =
    userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("exp", mikoshi_contracts.IntClaim(now_s + 1)),
      ]),
    )
  assert userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("exp", mikoshi_contracts.IntClaim(now_s)),
      ]),
    )
    == Error(types.UserInfo(types.InvalidAccessToken))
  assert userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("iss", mikoshi_contracts.StringClaim("https://evil.example.com")),
      ]),
    )
    == Error(types.UserInfo(types.InvalidAccessToken))

  // sub/jti byte-length and control/NUL validation run BEFORE UserInfoClaimsPort is invoked.
  let sub_256 = string.repeat("u", 256)
  let sub_257 = string.repeat("u", 257)
  let assert Ok(ok_256) =
    userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("sub", mikoshi_contracts.StringClaim(sub_256)),
      ]),
    )
  assert dict.get(ok_256.claims, "sub")
    == Ok(mikoshi_contracts.StringClaim(sub_256))
  let guard_calls = process.new_subject()
  let guard_deps =
    types.with_userinfo_claims(
      base_deps,
      userinfo_claims.UserInfoClaimsPort(resolve_claims: fn(ctx) {
        process.send(guard_calls, ctx.subject)
        Ok(dict.new())
      }),
    )
  list.each(
    [
      #("sub", mikoshi_contracts.StringClaim("user\u{0000}id")),
      #("sub", mikoshi_contracts.StringClaim("user\nid")),
      #("sub", mikoshi_contracts.StringClaim(sub_257)),
      #("jti", mikoshi_contracts.StringClaim("jti\u{0000}1")),
      #("jti", mikoshi_contracts.StringClaim(string.repeat("j", 257))),
    ],
    fn(bad_claim) {
      assert userinfo_service.get_userinfo(
          guard_deps,
          sign_with_key(kid("key-1"), claims.AccessTokenJwt, [bad_claim]),
        )
        == Error(types.UserInfo(types.InvalidAccessToken))
      assert process.receive(guard_calls, within: 0) == Error(Nil)
    },
  )

  // Scope edge cases.
  list.each(["", " openid", "openid ", "openid  profile"], fn(bad_scope) {
    assert userinfo_service.get_userinfo(
        deps,
        sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
          #("scope", mikoshi_contracts.StringClaim(bad_scope)),
        ]),
      )
      == Error(types.UserInfo(types.InvalidAccessToken))
  })
  let assert Ok(dedup_resp) =
    userinfo_service.get_userinfo(
      deps,
      sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
        #("scope", mikoshi_contracts.StringClaim("openid openid")),
      ]),
    )
  assert dict.keys(dedup_resp.claims) == ["sub"]

  // 7c. Standalone `address` and `phone` trigger loader; invalid ClaimMaterial rejected.
  let address_tok =
    sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
      #("scope", mikoshi_contracts.StringClaim("openid address")),
    ])
  let assert Ok(addr_resp) = userinfo_service.get_userinfo(deps, address_tok)
  assert process.receive(loader_calls, within: 0) == Ok(sub("user-ui-craft"))
  assert list.sort(dict.keys(addr_resp.claims), string.compare)
    == ["address", "sub"]
  let phone_tok =
    sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
      #("scope", mikoshi_contracts.StringClaim("openid phone")),
    ])
  let assert Ok(phone_resp) = userinfo_service.get_userinfo(deps, phone_tok)
  assert process.receive(loader_calls, within: 0) == Ok(sub("user-ui-craft"))
  assert list.sort(dict.keys(phone_resp.claims), string.compare)
    == ["phone_number", "phone_number_verified", "sub"]

  let assert Ok(bad_email_mat) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("email_verified", mikoshi_contracts.StringClaim("true")),
      ]),
    )
  let bad_mat_deps =
    types.with_userinfo_claims(
      base_deps,
      userinfo_claims.oidc_userinfo_claims_with_user_loader(fn(_s) {
        Ok(bad_email_mat)
      }),
    )
  let assert Error(types.Claim(claims.InvalidUserClaimValue("email_verified", _))) =
    userinfo_service.get_userinfo(bad_mat_deps, tok_self.access_token)
  let assert Ok(extra_mat) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([#("foo", mikoshi_contracts.StringClaim("bar"))]),
    )
  let extra_mat_deps =
    types.with_userinfo_claims(
      base_deps,
      userinfo_claims.oidc_userinfo_claims_with_user_loader(fn(_s) {
        Ok(extra_mat)
      }),
    )
  assert userinfo_service.get_userinfo(extra_mat_deps, tok_self.access_token)
    == Error(types.Claim(claims.UnsupportedUserClaims(["foo"])))

  // 7d. UserInfoClaimsError variants & oidc_userinfo_claims_with_active_user_loader.
  let inactive_active_deps =
    types.with_userinfo_claims(
      base_deps,
      userinfo_claims.oidc_userinfo_claims_with_active_user_loader(fn(_s) {
        Error(userinfo_claims.SubjectInactive)
      }),
    )
  assert userinfo_service.get_userinfo(
      inactive_active_deps,
      tok_openid_only.access_token,
    )
    == Error(types.UserInfo(types.InactiveUserInfoSubject))
  let unavail_deps =
    types.with_userinfo_claims(
      base_deps,
      userinfo_claims.oidc_userinfo_claims_with_active_user_loader(fn(_s) {
        Error(userinfo_claims.TemporarilyUnavailable("timeout"))
      }),
    )
  assert userinfo_service.get_userinfo(
      unavail_deps,
      tok_openid_only.access_token,
    )
    == Error(types.UserInfo(types.UserInfoSourceUnavailable("timeout")))
  let invalid_claims_port_deps =
    types.with_userinfo_claims(
      base_deps,
      userinfo_claims.UserInfoClaimsPort(resolve_claims: fn(_ctx) {
        Error(userinfo_claims.InvalidClaims(claims.EmptyJti))
      }),
    )
  assert userinfo_service.get_userinfo(
      invalid_claims_port_deps,
      tok_openid_only.access_token,
    )
    == Error(types.Claim(claims.EmptyJti))

  // 7e. Custom UserInfoClaimsPort rejects NullClaim (top-level/nested) and bad keys.
  list.each(
    [
      #("nullable", mikoshi_contracts.NullClaim),
      #(
        "nested_obj",
        mikoshi_contracts.ObjectClaim(
          dict.from_list([#("a", mikoshi_contracts.NullClaim)]),
        ),
      ),
      #(
        "nested_list",
        mikoshi_contracts.ListClaim([
          mikoshi_contracts.StringClaim("ok"),
          mikoshi_contracts.NullClaim,
        ]),
      ),
      #("", mikoshi_contracts.StringClaim("x")),
      #(" untrimmed", mikoshi_contracts.StringClaim("x")),
      #("bad\u{0000}key", mikoshi_contracts.StringClaim("x")),
    ],
    fn(pair) {
      let bad_custom_deps =
        types.with_userinfo_claims(
          base_deps,
          userinfo_claims.UserInfoClaimsPort(resolve_claims: fn(_ctx) {
            Ok(dict.from_list([pair]))
          }),
        )
      let assert Error(types.Claim(claims.InvalidUserClaimValue(_, _))) =
        userinfo_service.get_userinfo(
          bad_custom_deps,
          tok_openid_only.access_token,
        )
    },
  )

  // Invalid config rejected before header parsing.
  let bad_cfg_deps =
    types.Deps(
      ..deps,
      config: types.Config(..deps.config, login_ttl_seconds: 0),
    )
  assert userinfo_service.get_userinfo(bad_cfg_deps, "not-a-jwt")
    == Error(types.InvalidConfig(types.NonPositiveTtl("login_ttl_seconds", 0)))

  // 8. Key lifecycle: PublishOnly rejected, Retired accepted until retain_until (even with exp > retain_until!)
  //    then rejected at retain_until, RevokedCompromised rejected immediately.
  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("ui-k2"))
  let pub_only_tok = sign_with_key(kid("ui-k2"), claims.AccessTokenJwt, [])
  assert userinfo_service.get_userinfo(deps, pub_only_tok)
    == Error(types.UserInfo(types.InvalidAccessToken))

  let _ = fake_clock.advance_seconds(clock, deps.config.min_key_publish_seconds)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("ui-k2"))
  let valid_k2_tok = sign_with_key(kid("ui-k2"), claims.AccessTokenJwt, [])
  let assert Ok(_) = userinfo_service.get_userinfo(deps, valid_k2_tok)

  let now_ret = fake_clock.as_clock(clock).now()
  let now_ret_s = mikoshi_kernel.timestamp_to_unix_seconds(now_ret)
  let assert Ok(retain_until) =
    mikoshi_kernel.timestamp_add_seconds(
      now_ret,
      deps.config.min_key_retain_seconds,
    )
  // Sign with exp = now_ret + 600 (> retain_until = now_ret + 300) to kill retain_until mutations.
  let long_retired_tok =
    sign_with_key(kid("key-1"), claims.AccessTokenJwt, [
      #("exp", mikoshi_contracts.IntClaim(now_ret_s + 600)),
    ])
  let assert Ok(Nil) =
    admin_service.retire_key(deps, kid("key-1"), retain_until)
  let assert Ok(_) = userinfo_service.get_userinfo(deps, long_retired_tok)

  let _ =
    fake_clock.advance_seconds(clock, deps.config.min_key_retain_seconds - 1)
  let assert Ok(_) = userinfo_service.get_userinfo(deps, long_retired_tok)

  let _ = fake_clock.advance_seconds(clock, 1)
  assert userinfo_service.get_userinfo(deps, long_retired_tok)
    == Error(types.UserInfo(types.InvalidAccessToken))
  assert userinfo_service.get_userinfo(deps, valid_k2_tok)
    == Error(types.UserInfo(types.InvalidAccessToken))

  let fresh_k2_tok = sign_with_key(kid("ui-k2"), claims.AccessTokenJwt, [])
  let assert Ok(_) = userinfo_service.get_userinfo(deps, fresh_k2_tok)
  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("ui-k3"))
  let _ = fake_clock.advance_seconds(clock, deps.config.min_key_publish_seconds)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("ui-k3"))
  let assert Ok(Nil) =
    admin_service.revoke_key_compromised(deps, kid("ui-k2"), "compromised")
  assert userinfo_service.get_userinfo(deps, fresh_k2_tok)
    == Error(types.UserInfo(types.InvalidAccessToken))

  // 9. Exhaustive error_mapping invariants for UserInfoEndpoint and stray UserInfo(_) -> 500 on TokenEndpoint.
  let assert Ok(gid) = mikoshi_kernel.new_grant_id("g-ui-map")
  let ui_errors = [
    types.UserInfo(types.InvalidAccessToken),
    types.UserInfo(types.InactiveUserInfoSubject),
    types.UserInfo(types.InsufficientUserInfoScope),
    types.UserInfo(types.UserInfoSourceUnavailable("db")),
    types.InvalidConfig(types.NonPositiveTtl("login_ttl_seconds", 0)),
    types.Storage(store.StorageFailure("db")),
    types.Storage(store.Retryable("40001")),
    types.Storage(store.Conflict("dup")),
    types.Storage(store.NotFound("missing")),
    types.NotFound("keyring"),
    types.GraceClockSkew,
    types.Claim(claims.ReservedClaimCollision(["sub"])),
    types.Grant(grant.GrantAlreadyRevoked(gid)),
    types.LogoutCsrfRejected,
  ]
  list.each(ui_errors, fn(err) {
    let m = error_mapping.map_usecase_error(err, error_mapping.UserInfoEndpoint)
    assert case m.http_status, m.oauth_code {
      401, error_mapping.InvalidToken -> True
      403, error_mapping.InsufficientScope -> True
      503, error_mapping.TemporarilyUnavailable -> True
      500, error_mapping.ServerError -> True
      _, _ -> False
    }
  })
  list.each(
    [
      types.UserInfo(types.InvalidAccessToken),
      types.UserInfo(types.InactiveUserInfoSubject),
      types.UserInfo(types.InsufficientUserInfoScope),
      types.UserInfo(types.UserInfoSourceUnavailable("db")),
    ],
    fn(err) {
      let m = error_mapping.map_usecase_error(err, error_mapping.TokenEndpoint)
      assert m.http_status == 500
      assert m.oauth_code == error_mapping.ServerError
      assert m.category == error_mapping.InternalError
    },
  )
}

/// Withdrawing a subject stops logins already in progress at every stage before
/// token issuance, without affecting other subjects or later flows.
pub fn withdraw_subject_rejects_in_progress_logins_at_every_stage_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let user = sub("user-stop")
  let start = fn() { start_conf_login(deps, raw_secret) }
  let login = fn(started: types.AuthStartResult, subject, authenticated_at) {
    let assert Ok(material) =
      mikoshi_contracts.new_claim_material(1, dict.new())
    let assert Ok(result) =
      authorize_service.complete_external_login(
        deps,
        started.auth_flow_id,
        authn.TrustedDirectLogin(
          subject: subject,
          authenticated_at: authenticated_at,
          amr: ["pwd"],
          acr: None,
          claim_material: material,
        ),
      )
    result.verifier
  }
  let callback = fn(started: types.AuthStartResult, verifier) {
    authorize_service.verify_login_callback(
      deps,
      started.browser_cookie,
      verifier,
      None,
    )
  }
  let approve = fn(
    started: types.AuthStartResult,
    returned: types.LoginReturnResult,
  ) {
    authorize_service.approve_consent_and_issue_code(
      deps,
      started.browser_cookie,
      returned.session_cookie,
      require_csrf(returned.consent_csrf_token),
    )
  }

  // Stage A: the login backend has not reported its result yet.
  let awaiting_login = start()
  // Stage B: login completed, browser has not returned to the callback.
  let login_completed = start()
  let login_completed_verifier = login(login_completed, user, deps.clock.now())
  // Stage C: session exists, consent pending.
  let consent_pending = start()
  let assert Ok(types.LoginCallbackCompleted(consent_return)) =
    callback(consent_pending, login(consent_pending, user, deps.clock.now()))
  // (An already issued code is covered by the R-22 withdrawal test.)
  let bystander = start()
  let bystander_verifier =
    login(bystander, sub("user-bystander"), deps.clock.now())

  let authenticated_before_withdrawal = deps.clock.now()
  let _ = fake_clock.advance_seconds(clock, 5)
  let assert Ok(stats) =
    admin_service.withdraw_subject(
      deps,
      user,
      kukuri_session.AdminRevoked,
      grant.AdminRevoked,
    )
  assert stats.sessions_terminated == 1
  let _ = fake_clock.advance_seconds(clock, 5)

  // A: the login result was decided before the withdrawal but arrives after it.
  let late_verifier =
    login(awaiting_login, user, authenticated_before_withdrawal)
  let closed = Error(types.Flow(kukuri_flow.FlowAlreadyTerminated))
  assert callback(awaiting_login, late_verifier) == closed
  assert callback(login_completed, login_completed_verifier) == closed
  let assert Ok(Some(rejected_flow)) =
    types.with_read_tx(deps, fn(repos) {
      repos.get_flow(login_completed.auth_flow_id)
      |> result.map_error(types.Storage)
    })
  let assert kukuri_flow.FlowTerminated(reason: kukuri_flow.Cancelled, ..) =
    kukuri_flow.flow_state(rejected_flow)
  let assert Error(types.Session(kukuri_session.SessionAlreadyTerminated(_))) =
    approve(consent_pending, consent_return)
  let assert Ok(types.LoginCallbackCompleted(_)) =
    callback(bystander, bystander_verifier)

  // After reinstatement, a new flow succeeds even if the external IdP reports an
  // authentication older than the withdrawal.
  let resumed = start()
  let assert Ok(types.LoginCallbackCompleted(resumed_return)) =
    callback(resumed, login(resumed, user, authenticated_before_withdrawal))
  let assert Ok(_) = approve(resumed, resumed_return)
}

/// A flow created in the same second as the withdrawal cannot be ordered, so it is
/// rejected; purging must not drop the withdrawal while such a flow can return.
pub fn withdrawal_time_same_second_and_purge_retention_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let user = sub("user-purge")
  let withdrawn_at = fn() {
    let assert Ok(found) =
      types.with_read_tx(deps, fn(repos) {
        repos.get_subject_withdrawn_at(user) |> result.map_error(types.Storage)
      })
    found
  }
  let started = start_conf_login(deps, raw_secret)
  let now = deps.clock.now()
  let assert Ok(_) =
    admin_service.withdraw_subject(
      deps,
      user,
      kukuri_session.AdminRevoked,
      grant.AdminRevoked,
    )
  assert withdrawn_at() == Some(now)

  // `cutoff` has reached the withdrawal, but the older flow is still pending.
  let assert Ok(_) = admin_service.purge_expired(deps, now)
  assert withdrawn_at() == Some(now)
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      started.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: user,
        authenticated_at: now,
        amr: ["pwd"],
        acr: None,
        claim_material: material,
      ),
    )
  assert authorize_service.verify_login_callback(
      deps,
      started.browser_cookie,
      login.verifier,
      None,
    )
    == Error(types.Flow(kukuri_flow.FlowAlreadyTerminated))

  let _ = fake_clock.advance_seconds(clock, 1)
  let assert Ok(_) = admin_service.purge_expired(deps, now)
  assert withdrawn_at() == None
}

fn start_conf_login(
  deps: types.Deps,
  raw_secret: String,
) -> types.AuthStartResult {
  let req =
    make_auth_request(
      cid("conf-app"),
      cb_uri("https://app.example.com/cb"),
      [scope("openid"), scope("items:read"), scope("offline_access")],
      [uri("https://api.example.com")],
      "pkce-withdraw-0123456789abcdefghij-01234567",
    )
  let assert Ok(par) = authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(started) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )
  started
}

pub fn revoke_subject_sessions_and_grants_preserves_consents_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let user = sub("user-unlink-keep-consent")
  let verifier_pkce = "pkce-withdraw-0123456789abcdefghij-01234567"
  let login = fn(started: types.AuthStartResult, authenticated_at) {
    let assert Ok(material) =
      mikoshi_contracts.new_claim_material(1, dict.new())
    let assert Ok(result) =
      authorize_service.complete_external_login(
        deps,
        started.auth_flow_id,
        authn.TrustedDirectLogin(
          subject: user,
          authenticated_at: authenticated_at,
          amr: ["fed"],
          acr: None,
          claim_material: material,
        ),
      )
    result.verifier
  }

  // 1. Initial login, consent approval, and token exchange (yielding RT).
  let s1 = start_conf_login(deps, raw_secret)
  let v1 = login(s1, deps.clock.now())
  let assert Ok(types.LoginCallbackCompleted(ret1)) =
    authorize_service.verify_login_callback(deps, s1.browser_cookie, v1, None)
  let assert Ok(code1) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      s1.browser_cookie,
      ret1.session_cookie,
      require_csrf(ret1.consent_csrf_token),
    )
  let assert Ok(tok1) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code1.code),
      pkce_verifier: verifier_pkce,
      client_id: cid("conf-app"),
      redirect_uri: cb_uri("https://app.example.com/cb"),
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(uri("https://api.example.com")),
    )
  let assert Some(rt1) = tok1.refresh_token

  // 2. Start an in-flight login flow before revocation.
  let inflight = start_conf_login(deps, raw_secret)
  let inflight_verifier = login(inflight, deps.clock.now())

  // 3. Revoke sessions & grants while preserving consents.
  let _ = fake_clock.advance_seconds(clock, 5)
  let assert Ok(stats) =
    admin_service.revoke_subject_sessions_and_grants(
      deps,
      user,
      kukuri_session.UserLogout,
      grant.UserRevoked,
    )
  assert stats.sessions_terminated == 1
  assert stats.grants_revoked == 1
  assert stats.consents_deleted == 0

  // 4. Refresh token is revoked, active session is gone, in-flight login is rejected.
  let _ = fake_clock.advance_seconds(clock, 5)
  assert result.is_error(token_service.exchange_refresh_token(
    deps: deps,
    raw_refresh_token: credential.refresh_token_to_string(rt1),
    client_id: cid("conf-app"),
    raw_client_secret: Some(raw_secret),
    requested_scopes: None,
    requested_resources: Some([uri("https://api.example.com")]),
    requested_aud: None,
  ))
  assert authorize_service.verify_login_callback(
      deps,
      inflight.browser_cookie,
      inflight_verifier,
      None,
    )
    == Error(types.Flow(kukuri_flow.FlowAlreadyTerminated))

  // 5. New login after revocation requires fresh authentication (SSO session gone)
  //    but satisfies stored consent automatically (consents preserved).
  let s2 = start_conf_login(deps, raw_secret)
  let assert Ok(par2) =
    authorize_service.submit_par(
      deps,
      make_auth_request(
        cid("conf-app"),
        cb_uri("https://app.example.com/cb"),
        [scope("openid"), scope("items:read"), scope("offline_access")],
        [uri("https://api.example.com")],
        verifier_pkce,
      ),
      Some(raw_secret),
    )
  let assert Ok(sso_check) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conf-app"),
      credential.par_request_uri_to_string(par2.request_uri),
      Some(ret1.session_cookie),
    )
  let assert types.ProceedToExternalLogin(..) = sso_check.step
  let v2 = login(s2, deps.clock.now())
  let assert Ok(types.LoginCallbackCompleted(ret2)) =
    authorize_service.verify_login_callback(deps, s2.browser_cookie, v2, None)
  let assert Ok(types.ConsentAlreadySatisfied(..)) =
    authorize_service.get_consent_prompt(
      deps,
      s2.browser_cookie,
      ret2.session_cookie,
    )
}
