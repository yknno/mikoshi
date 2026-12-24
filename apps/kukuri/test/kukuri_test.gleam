import gleam/bit_array
import gleam/dict
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleeunit
import kukuri/crypto/adapter
import kukuri/memory/fake_clock
import kukuri/memory/store as memory_store
import kukuri/port/crypto
import kukuri/usecase/admin_service
import kukuri/usecase/authorize_service
import kukuri/usecase/token_service
import kukuri/usecase/types
import kukuri_client
import kukuri_flow
import kukuri_keyring
import mikoshi_contracts
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

fn uri(raw: String) -> mikoshi_kernel.ResourceUri {
  let assert Ok(u) = mikoshi_kernel.new_resource_uri(raw)
  u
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

fn setup_env() -> #(
  types.Deps,
  fake_clock.FakeClock,
  kukuri_client.Client,
  String,
) {
  let issuer = uri("https://id.example.com")
  let clock = fake_clock.new(ts(1_700_000_000))
  let aead_key = adapter.random_bytes(32)
  let c = crypto.default_crypto(aead_key)
  let store = memory_store.new_store()
  let deps =
    types.Deps(
      config: types.default_config(issuer),
      store: store,
      clock: fake_clock.as_clock(clock),
      crypto: c,
    )

  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("key-1"))

  let raw_secret = "super-secret-v1"
  let assert Ok(secret) =
    kukuri_client.new_client_secret(
      "s1",
      c.sha256_hash(<<raw_secret:utf8>>),
      ts(1_700_000_000),
    )
  let assert Ok(client) =
    kukuri_client.new_client(
      id: cid("conf-app"),
      redirect_uris: [uri("https://app.example.com/cb")],
      profile: kukuri_client.ConfidentialClient(kukuri_client.new_single_secret(
        secret,
      )),
      backchannel_logout_uri: Some(uri("https://app.example.com/bcl")),
    )
  let assert Ok(Nil) = admin_service.register_client(deps, client)
  #(deps, clock, client, raw_secret)
}

fn make_auth_request(
  client_id: mikoshi_kernel.ClientId,
  redirect_uri: mikoshi_kernel.ResourceUri,
  scopes: List(String),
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

fn verify_jwt_with_jwks(deps: types.Deps, jwt: String) -> Bool {
  let assert Ok(jwks) = admin_service.public_jwks(deps)
  list.any(jwks, fn(entry: kukuri_keyring.JwkEntry) {
    case adapter.base64url_decode(entry.x), adapter.base64url_decode(entry.y) {
      Ok(x), Ok(y) -> adapter.verify_es256_jws(jwt, x, y)
      _, _ -> False
    }
  })
}

pub fn crypto_ffi_sha256_constant_time_aead_and_es256_test() {
  // Known SHA-256 vector for "abc".
  let digest =
    mikoshi_kernel.token_hash_to_hex(adapter.sha256_hash(<<"abc":utf8>>))
  assert digest
    == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

  // Constant-time byte comparison handles equal, unequal, and mismatched lengths.
  assert adapter.secure_equal_bytes(<<"abc":utf8>>, <<"abc":utf8>>)
  assert !adapter.secure_equal_bytes(<<"abc":utf8>>, <<"abd":utf8>>)
  assert !adapter.secure_equal_bytes(<<"abc":utf8>>, <<"abcd":utf8>>)

  // AES-256-GCM with AAD binding.
  let key = adapter.random_bytes(32)
  let aad = <<"rt-1|grant-1":utf8>>
  let assert Ok(sealed) =
    adapter.aead_encrypt_with_aad(key, <<"secret-rt2":utf8>>, aad)
  assert adapter.aead_decrypt_with_aad(key, sealed, aad)
    == Ok(<<"secret-rt2":utf8>>)
  let assert Error(_) =
    adapter.aead_decrypt_with_aad(key, sealed, <<"rt-1|grant-2":utf8>>)

  // ES256 raw 64-byte IEEE P1363 signature (RFC 7515) & verification.
  let pair = adapter.generate_es256_keypair()
  let raw_sig = adapter.sign_es256_raw(pair.private_key, <<"hello":utf8>>)
  assert bit_array.byte_size(raw_sig) == 64
  assert adapter.verify_es256_raw(
    pair.public_key_x,
    pair.public_key_y,
    <<"hello":utf8>>,
    raw_sig,
  )
  assert !adapter.verify_es256_raw(
    pair.public_key_x,
    pair.public_key_y,
    <<"tampered":utf8>>,
    raw_sig,
  )

  // Compact JWS sign/verify round-trip + tamper rejection.
  let claims =
    dict.from_list([
      #("sub", mikoshi_contracts.StringClaim("alice")),
      #("exp", mikoshi_contracts.IntClaim(1_700_000_300)),
    ])
  let jws = adapter.sign_es256_jws(kid("k1"), pair.private_key, claims)
  assert adapter.verify_es256_jws(jws, pair.public_key_x, pair.public_key_y)
  let assert [h, _p, s] = string.split(jws, ".")
  let tampered =
    h
    <> "."
    <> adapter.base64url_encode(<<"{\"sub\":\"mallory\"}":utf8>>)
    <> "."
    <> s
  assert !adapter.verify_es256_jws(
    tampered,
    pair.public_key_x,
    pair.public_key_y,
  )
}

/// Scenario 1 (王道フロー):
/// Confidential client PAR -> login -> consent -> code exchange -> JWT + RT
/// -> 2nd authorization skips consent.
pub fn scenario_happy_path_and_consent_skip_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let pkce_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  let req =
    make_auth_request(
      cid("conf-app"),
      cb,
      ["openid", "items:read", "offline_access"],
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

  // 1st authorization flow requires consent.
  let assert Ok(_) =
    authorize_service.submit_par(deps, fid("flow-1"), req, Some(raw_secret))
  let assert Ok(start1) =
    authorize_service.start_authorization_from_par(
      deps,
      fid("flow-1"),
      cid("conf-app"),
    )
  let assert Ok(login1) =
    authorize_service.complete_external_login(
      deps,
      fid("flow-1"),
      sub("user-alice"),
      ["pwd", "mfa"],
      Some("urn:mikoshi:aal2"),
      material,
    )
  let assert Ok(ret1) =
    authorize_service.verify_login_return(
      deps,
      fid("flow-1"),
      start1.browser_cookie,
      login1.verifier,
      None,
    )
  assert ret1.next_step == kukuri_flow.RequireConsent

  let assert Ok(code1) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      fid("flow-1"),
      ret1.session_id,
    )

  let assert Ok(tokens1) =
    token_service.exchange_authorization_code(
      deps: deps,
      auth_flow_id: fid("flow-1"),
      raw_code: code1,
      pkce_verifier: pkce_verifier,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
  assert tokens1.aud == api
  assert verify_jwt_with_jwks(deps, tokens1.access_token)
  let assert Some(id_token) = tokens1.id_token
  assert verify_jwt_with_jwks(deps, id_token)
  let assert Some(_) = tokens1.refresh_token

  // 2nd authorization with subset scope skips consent automatically.
  let _ = fake_clock.advance_seconds(clock, 30)
  let req2 =
    make_auth_request(
      cid("conf-app"),
      cb,
      ["openid", "items:read"],
      [api],
      pkce_verifier,
    )
  let assert Ok(_) =
    authorize_service.submit_par(deps, fid("flow-2"), req2, Some(raw_secret))
  let assert Ok(start2) =
    authorize_service.start_authorization_from_par(
      deps,
      fid("flow-2"),
      cid("conf-app"),
    )
  let assert Ok(login2) =
    authorize_service.complete_external_login(
      deps,
      fid("flow-2"),
      sub("user-alice"),
      ["pwd"],
      None,
      material,
    )
  let assert Ok(ret2) =
    authorize_service.verify_login_return(
      deps,
      fid("flow-2"),
      start2.browser_cookie,
      login2.verifier,
      Some(ret1.session_id),
    )
  assert ret2.session_id == ret1.session_id
  assert ret2.next_step == kukuri_flow.SkipConsentReadyToIssueCode
  let assert Ok(code2) =
    authorize_service.issue_code_with_skipped_consent(
      deps,
      fid("flow-2"),
      ret2.session_id,
    )
  let assert Ok(tokens2) =
    token_service.exchange_authorization_code(
      deps: deps,
      auth_flow_id: fid("flow-2"),
      raw_code: code2,
      pkce_verifier: pkce_verifier,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  assert verify_jwt_with_jwks(deps, tokens2.access_token)
}

/// Scenario 2 (10秒猶予と盗難検知):
/// Replay RT1 at +5s -> returns identical encrypted-cache RT2.
/// Use RT2 once (producing RT3).
/// Replay RT1 at +6s (still inside 10s!) -> commits Grant revocation and returns ReplayDetected.
/// Subsequent use of RT2 AND RT3 is rejected with GrantRevoked.
pub fn scenario_refresh_grace_period_and_replay_revokes_grant_test() {
  let #(deps, clock, _client, raw_secret) = setup_env()
  let cb = uri("https://app.example.com/cb")
  let api = uri("https://api.example.com")
  let scopes = ["openid", "items:read", "offline_access"]
  let pkce_verifier = "refresh-flow-pkce-verifier-0123456789abcdef"
  let req = make_auth_request(cid("conf-app"), cb, scopes, [api], pkce_verifier)
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())

  let assert Ok(_) =
    authorize_service.submit_par(deps, fid("flow-rt"), req, Some(raw_secret))
  let assert Ok(start) =
    authorize_service.start_authorization_from_par(
      deps,
      fid("flow-rt"),
      cid("conf-app"),
    )
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      fid("flow-rt"),
      sub("user-bob"),
      ["pwd"],
      None,
      material,
    )
  let assert Ok(ret) =
    authorize_service.verify_login_return(
      deps,
      fid("flow-rt"),
      start.browser_cookie,
      login.verifier,
      None,
    )
  let assert Ok(code) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      fid("flow-rt"),
      ret.session_id,
    )
  let assert Ok(initial) =
    token_service.exchange_authorization_code(
      deps: deps,
      auth_flow_id: fid("flow-rt"),
      raw_code: code,
      pkce_verifier: pkce_verifier,
      client_id: cid("conf-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: None,
    )
  let assert Some(rt1) = initial.refresh_token

  // Rotate RT1 -> RT2.
  let assert Ok(rot1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: rt1,
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: scopes,
      requested_resources: [api],
      requested_aud: None,
    )
  let assert Some(rt2) = rot1.refresh_token
  assert rt2 != rt1

  // +5s: replay RT1 returns the EXACT same RT2 from AES-256-GCM cache.
  let _ = fake_clock.advance_seconds(clock, 5)
  let assert Ok(replay_grace) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: rt1,
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: scopes,
      requested_resources: [api],
      requested_aud: None,
    )
  assert replay_grace.refresh_token == Some(rt2)

  // Use RT2 once (producing RT3).
  let assert Ok(rot2) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: rt2,
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: scopes,
      requested_resources: [api],
      requested_aud: None,
    )
  let assert Some(rt3) = rot2.refresh_token

  // +1s (total +6s, still within 10s!): replay RT1 -> Compromised Replay & Grant revoked!
  let _ = fake_clock.advance_seconds(clock, 1)
  let assert Error(types.ReplayDetected(grant_id: revoked_gid, ..)) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: rt1,
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: scopes,
      requested_resources: [api],
      requested_aud: None,
    )

  // Both successor RT2 and RT3 are now rejected because the Grant revocation COMMITTED.
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: rt2,
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: scopes,
      requested_resources: [api],
      requested_aud: None,
    )
    == Error(types.GrantRevoked(revoked_gid))
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: rt3,
      client_id: cid("conf-app"),
      raw_client_secret: Some(raw_secret),
      requested_scopes: scopes,
      requested_resources: [api],
      requested_aud: None,
    )
    == Error(types.GrantRevoked(revoked_gid))
}

/// Scenario 3 (鍵の無停止遷宮):
/// Publish k2 (JWKS=2, sign=k1) -> promote k2 (sign=k2) -> retire k1 (JWKS=2)
/// -> advance FakeClock past retain_until -> k1 drops from JWKS (JWKS=1, only k2).
pub fn scenario_zero_downtime_key_rotation_test() {
  let #(deps, clock, _client, _raw_secret) = setup_env()

  // Initially only key-1.
  assert admin_service.active_signing_key_id(deps) == Ok(kid("key-1"))
  let assert Ok(jwks0) = admin_service.public_jwks(deps)
  assert list.map(jwks0, fn(e) { e.kid }) == [kid("key-1")]

  // Add key-2 as PublishOnly -> JWKS has 2 keys, signing still uses key-1.
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("key-2"))
  let assert Ok(jwks1) = admin_service.public_jwks(deps)
  assert list.map(jwks1, fn(e) { e.kid }) == [kid("key-1"), kid("key-2")]
  assert admin_service.active_signing_key_id(deps) == Ok(kid("key-1"))

  // Promote key-2 -> signing switches to key-2.
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("key-2"))
  assert admin_service.active_signing_key_id(deps) == Ok(kid("key-2"))

  // Retire key-1 with 3600s grace -> still in JWKS before retain_until.
  let retire_now = fake_clock.advance_seconds(clock, 10)
  let assert Ok(retain_until) =
    mikoshi_kernel.timestamp_add_seconds(retire_now, 3600)
  let assert Ok(Nil) =
    admin_service.retire_key(deps, kid("key-1"), retain_until)
  let assert Ok(jwks2) = admin_service.public_jwks(deps)
  assert list.map(jwks2, fn(e) { e.kid }) == [kid("key-1"), kid("key-2")]

  // Advance clock just before retain_until -> still 2 keys.
  let _ = fake_clock.advance_seconds(clock, 3599)
  let assert Ok(jwks3) = admin_service.public_jwks(deps)
  assert list.map(jwks3, fn(e) { e.kid }) == [kid("key-1"), kid("key-2")]

  // Advance 1 more second to retain_until -> key-1 disappears from JWKS.
  let _ = fake_clock.advance_seconds(clock, 1)
  let assert Ok(jwks4) = admin_service.public_jwks(deps)
  assert list.map(jwks4, fn(e) { e.kid }) == [kid("key-2")]
}
