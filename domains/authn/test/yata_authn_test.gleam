import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleeunit
import mikoshi_contracts
import mikoshi_kernel
import mikoshi_kernel/credential
import yata_authn
import yata_authn/attempt
import yata_authn/cbor
import yata_authn/google_id_token
import yata_authn/jwks_cache
import yata_authn/webauthn

pub fn main() -> Nil {
  gleeunit.main()
}

/// Deterministic 32-byte pure-Gleam digest used to test `yata_authn` without
/// introducing any Erlang FFI into the pure domain package.
fn test_sha256(input: BitArray) -> BitArray {
  let seed = fold_bytes(input, 0x9e3779b9, 1)
  build_digest(seed, input, 0, <<>>)
}

fn test_hmac_sha256(key: BitArray, msg: BitArray) -> BitArray {
  let k_hash = test_sha256(key)
  test_sha256(<<k_hash:bits, 0x5c, msg:bits>>)
}

fn fold_bytes(bytes: BitArray, acc: Int, idx: Int) -> Int {
  case bytes {
    <<>> -> acc
    <<b, rest:bits>> -> {
      let next =
        int.bitwise_and(
          acc * 1_103_515_245 + b * 26_544_357 + idx * 12_345,
          0x7FFFFFFF,
        )
      fold_bytes(rest, next, idx + 1)
    }
    _ -> acc
  }
}

fn build_digest(seed: Int, input: BitArray, i: Int, acc: BitArray) -> BitArray {
  case i >= 32 {
    True -> acc
    False -> {
      let h = fold_bytes(input, int.bitwise_and(seed + i * 7919, 0x7FFFFFFF), i)
      let byte = int.bitwise_and(h + i * 31, 0xFF)
      build_digest(seed, input, i + 1, <<acc:bits, byte>>)
    }
  }
}

fn test_hash_equal(
  a: mikoshi_kernel.TokenHash,
  b: mikoshi_kernel.TokenHash,
) -> Bool {
  mikoshi_kernel.token_hash_to_bytes(a) == mikoshi_kernel.token_hash_to_bytes(b)
}

fn test_crypto() -> attempt.AttemptCrypto {
  attempt.AttemptCrypto(
    sha256: test_sha256,
    hmac_sha256: test_hmac_sha256,
    base64url_encode: fn(b) { bit_array.base64_url_encode(b, False) },
    hash_equal: test_hash_equal,
  )
}

fn ts(sec: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(sec)
  t
}

fn valid_claims(now_sec: Int) -> google_id_token.GoogleIdTokenClaimsInput {
  google_id_token.GoogleIdTokenClaimsInput(
    iss: "https://accounts.google.com",
    aud: ["google-client-1.apps.googleusercontent.com"],
    azp: None,
    sub: "109876543210987654321",
    nonce: Some("expected-nonce-abc"),
    iat: now_sec - 30,
    exp: now_sec + 3570,
    auth_time: Some(now_sec - 120),
    email: Some("Alice.Smith@Example.COM"),
    email_verified: Some(True),
    name: Some("Alice Smith"),
    given_name: Some("Alice"),
    family_name: Some("Smith"),
    picture: Some("https://lh3.googleusercontent.com/a/photo"),
    locale: Some("ja"),
  )
}

pub fn attempt_lifecycle_and_non_destructive_csrf_test() {
  let crypto = test_crypto()
  let assert Ok(aid) = mikoshi_kernel.new_login_attempt_id("att-1")
  let assert Ok(fid) = mikoshi_kernel.new_auth_flow_id("flow-1")
  let assert Ok(cookie) =
    credential.new_login_attempt_cookie(aid, "cookie-secret-0123456789abcdef")
  let assert Ok(wrong_cookie) =
    credential.new_login_attempt_cookie(aid, "wrong-secret-0123456789abcdef")
  let assert Ok(state) =
    credential.new_login_state_token(aid, "state-secret-0123456789abcdef")
  let assert Ok(wrong_state) =
    credential.new_login_state_token(aid, "bad-state-secret-0123456789abcd")
  let assert Ok(tid) = mikoshi_kernel.new_onboarding_ticket_id("inv-1")
  // 80-byte secret forces multi-block XOR keystream (> 2 SHA-256 blocks).
  let long_secret =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  let assert Ok(ticket) = credential.new_onboarding_ticket(tid, long_secret)

  let assert Ok(att) =
    attempt.new_attempt(
      id: aid,
      auth_flow_id: fid,
      cookie: cookie,
      state_token: state,
      onboarding_ticket: Some(ticket),
      created_at: ts(1_700_000_000),
      expires_at: ts(1_700_000_600),
      crypto: crypto,
    )

  // Stored ticket ciphertext must never contain the raw ticket secret.
  let assert Some(masked) = attempt.attempt_bound_ticket(att)
  assert attempt.masked_ticket_ciphertext(masked) != <<long_secret:utf8>>
  assert attempt.unmask_onboarding_ticket(crypto, wrong_cookie, masked)
    == Error(attempt.TicketUnmaskFailed)

  // Wrong cookie or wrong state returns AttemptCsrfMismatch and leaves `att` intact.
  assert attempt.consume_attempt(
      att,
      wrong_cookie,
      state,
      ts(1_700_000_010),
      crypto,
    )
    == Error(attempt.AttemptCsrfMismatch)
  assert attempt.consume_attempt(
      att,
      cookie,
      wrong_state,
      ts(1_700_000_010),
      crypto,
    )
    == Error(attempt.AttemptCsrfMismatch)
  assert attempt.attempt_state(att) == attempt.AttemptPending

  // Mismatched attempt_id on cookie is rejected.
  let assert Ok(other_aid) = mikoshi_kernel.new_login_attempt_id("att-2")
  let assert Ok(other_cookie) =
    credential.new_login_attempt_cookie(
      other_aid,
      "cookie-secret-0123456789abcdef",
    )
  assert attempt.consume_attempt(
      att,
      other_cookie,
      state,
      ts(1_700_000_010),
      crypto,
    )
    == Error(attempt.AttemptCsrfMismatch)

  // Expired attempt is rejected cleanly.
  assert attempt.consume_attempt(att, cookie, state, ts(1_700_000_600), crypto)
    == Error(attempt.AttemptExpired)

  // Legitimate browser succeeds and recovers exact PKCE verifier, nonce, and ticket.
  let assert Ok(consumed) =
    attempt.consume_attempt(att, cookie, state, ts(1_700_000_010), crypto)
  assert consumed.onboarding_ticket == Some(ticket)
  assert consumed.pkce_verifier == attempt.derive_pkce_verifier(crypto, cookie)
  assert consumed.expected_nonce == attempt.derive_oidc_nonce(crypto, cookie)
  assert consumed.pkce_verifier != consumed.expected_nonce
  assert attempt.attempt_state(consumed.attempt)
    == attempt.AttemptConsumed(ts(1_700_000_010))

  // Replaying consumed attempt is rejected.
  assert attempt.consume_attempt(
      consumed.attempt,
      cookie,
      state,
      ts(1_700_000_011),
      crypto,
    )
    == Error(attempt.AttemptAlreadyConsumed)

  // Tampered ciphertext fails integrity check.
  let assert Ok(tampered) =
    attempt.new_masked_onboarding_ticket(
      tid,
      <<0xFF, 0x00, 0xAA>>,
      attempt.masked_ticket_hash(masked),
    )
  assert attempt.unmask_onboarding_ticket(crypto, cookie, tampered)
    == Error(attempt.TicketUnmaskFailed)
}

pub fn google_id_token_header_validation_test() {
  let ok_hdr =
    google_id_token.JwsHeaderInput(
      alg: "RS256",
      typ: Some("JWT"),
      kid: Some("google-kid-1"),
      has_crit: False,
    )
  assert google_id_token.validate_jws_header(ok_hdr) == Ok("google-kid-1")
  assert google_id_token.validate_jws_header(
      google_id_token.JwsHeaderInput(..ok_hdr, typ: None),
    )
    == Ok("google-kid-1")
  assert google_id_token.validate_jws_header(
      google_id_token.JwsHeaderInput(..ok_hdr, alg: "HS256"),
    )
    == Error(google_id_token.UnsupportedAlgorithm("HS256"))
  assert google_id_token.validate_jws_header(
      google_id_token.JwsHeaderInput(..ok_hdr, typ: Some("at+jwt")),
    )
    == Error(google_id_token.UnsupportedHeaderTyp("at+jwt"))
  assert google_id_token.validate_jws_header(
      google_id_token.JwsHeaderInput(..ok_hdr, has_crit: True),
    )
    == Error(google_id_token.CriticalHeaderNotSupported)
  assert google_id_token.validate_jws_header(
      google_id_token.JwsHeaderInput(..ok_hdr, kid: None),
    )
    == Error(google_id_token.MissingKid)
  assert google_id_token.validate_jws_header(
      google_id_token.JwsHeaderInput(..ok_hdr, kid: Some(" bad")),
    )
    == Error(google_id_token.InvalidKid)
}

pub fn google_id_token_claims_validation_matrix_test() {
  let now_sec = 1_700_000_000
  let now = ts(now_sec)
  let cid = "google-client-1.apps.googleusercontent.com"
  let nonce = "expected-nonce-abc"
  let base = valid_claims(now_sec)
  let validate = fn(c) {
    google_id_token.validate_id_token_claims(
      claims: c,
      expected_client_id: cid,
      expected_nonce: nonce,
      now: now,
      sha256: test_sha256,
      hash_equal: test_hash_equal,
    )
  }

  // Both Google issuer forms accepted.
  let assert Ok(id_https) = validate(base)
  assert mikoshi_contracts.verified_identity_provider(id_https)
    == yata_authn.google_provider
  assert mikoshi_contracts.inspect_asserted_email(
      mikoshi_contracts.verified_identity_email(id_https),
    )
    == mikoshi_contracts.VerifiedEmailView(
      raw: "Alice.Smith@Example.COM",
      normalized: "alice.smith@example.com",
    )
  assert mikoshi_contracts.verified_identity_authenticated_at(id_https)
    == ts(now_sec - 120)

  let assert Ok(_) =
    validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        iss: "accounts.google.com",
      ),
    )

  // Invalid issuer rejected.
  assert validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        iss: "https://evil.example.com",
      ),
    )
    == Error(google_id_token.InvalidIssuer)

  // Audience & azp matrix.
  assert validate(google_id_token.GoogleIdTokenClaimsInput(..base, aud: []))
    == Error(google_id_token.MissingAudience)
  assert validate(
      google_id_token.GoogleIdTokenClaimsInput(..base, aud: ["other"]),
    )
    == Error(google_id_token.AudienceMismatch)
  assert validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        aud: [cid, "other"],
        azp: None,
      ),
    )
    == Error(google_id_token.MissingAuthorizedParty)
  assert validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        aud: [cid, "other"],
        azp: Some("other"),
      ),
    )
    == Error(google_id_token.AuthorizedPartyMismatch)
  let assert Ok(_) =
    validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        aud: [cid, "other"],
        azp: Some(cid),
      ),
    )
  assert validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        aud: [cid],
        azp: Some("other"),
      ),
    )
    == Error(google_id_token.AuthorizedPartyMismatch)

  // Nonce validation.
  assert validate(google_id_token.GoogleIdTokenClaimsInput(..base, nonce: None))
    == Error(google_id_token.MissingNonce)
  assert validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        nonce: Some("wrong-nonce"),
      ),
    )
    == Error(google_id_token.NonceMismatch)

  // Timestamp skew (60s) and max age (600s).
  let assert Ok(_) =
    validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        exp: now_sec - 60,
        iat: now_sec - 600,
        auth_time: None,
      ),
    )
  assert validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        exp: now_sec - 61,
        iat: now_sec - 100,
      ),
    )
    == Error(google_id_token.TokenExpired)
  assert validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        iat: now_sec - 601,
        exp: now_sec + 100,
      ),
    )
    == Error(google_id_token.TokenTooOld)
  assert validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        iat: now_sec + 61,
        exp: now_sec + 3600,
      ),
    )
    == Error(google_id_token.TokenIssuedInFuture)

  // auth_time fallback to iat and clamping future-within-skew to `now`.
  let assert Ok(id_fallback) =
    validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        iat: now_sec - 45,
        auth_time: None,
      ),
    )
  assert mikoshi_contracts.verified_identity_authenticated_at(id_fallback)
    == ts(now_sec - 45)
  let assert Ok(id_clamped) =
    validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        auth_time: Some(now_sec + 30),
      ),
    )
  assert mikoshi_contracts.verified_identity_authenticated_at(id_clamped) == now
  assert validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        auth_time: Some(now_sec + 61),
      ),
    )
    == Error(google_id_token.InvalidAuthTime)

  // Subject length & control checks.
  assert validate(google_id_token.GoogleIdTokenClaimsInput(..base, sub: ""))
    == Error(google_id_token.InvalidSubject)
  let too_long_sub = list.repeat("a", 256) |> bit_array_join_strings
  assert validate(
      google_id_token.GoogleIdTokenClaimsInput(..base, sub: too_long_sub),
    )
    == Error(google_id_token.InvalidSubject)

  // email_verified -> AssertedEmail mapping.
  let assert Ok(id_unverified) =
    validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        email: Some("victim@example.com"),
        email_verified: Some(False),
      ),
    )
  assert mikoshi_contracts.inspect_asserted_email(
      mikoshi_contracts.verified_identity_email(id_unverified),
    )
    == mikoshi_contracts.UnverifiedEmailView("victim@example.com")

  let assert Ok(id_missing_flag) =
    validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        email: Some("victim@example.com"),
        email_verified: None,
      ),
    )
  assert mikoshi_contracts.inspect_asserted_email(
      mikoshi_contracts.verified_identity_email(id_missing_flag),
    )
    == mikoshi_contracts.UnverifiedEmailView("victim@example.com")

  let assert Ok(id_no_email) =
    validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        email: None,
        email_verified: None,
      ),
    )
  assert mikoshi_contracts.inspect_asserted_email(
      mikoshi_contracts.verified_identity_email(id_no_email),
    )
    == mikoshi_contracts.NoEmailView

  let assert Error(google_id_token.InvalidEmailClaim(_)) =
    validate(
      google_id_token.GoogleIdTokenClaimsInput(
        ..base,
        email: Some("not-an-email"),
        email_verified: Some(True),
      ),
    )
}

pub fn jwks_cache_rotation_cooldown_and_stale_grace_test() {
  let k1 = jwks_cache.CachedJwk(kid: "k1", n: "n1", e: "AQAB")
  let k2 = jwks_cache.CachedJwk(kid: "k2", n: "n2", e: "AQAB")
  let t0 = ts(1_700_000_000)

  assert jwks_cache.parse_cache_control_max_age(None) == 3600
  assert jwks_cache.parse_cache_control_max_age(Some("public, max-age=1800"))
    == 1800
  assert jwks_cache.parse_cache_control_max_age(Some("no-store, max-age=900"))
    == 0
  assert jwks_cache.parse_cache_control_max_age(Some("max-age=999999"))
    == 86_400

  let s0 = jwks_cache.empty()
  assert jwks_cache.resolve_kid(s0, "k1", t0)
    == jwks_cache.RefreshAndLookup(jwks_cache.CacheEmpty)

  let s1 =
    jwks_cache.apply_fetch_success(s0, [k1], 3600, t0, jwks_cache.CacheEmpty)
  assert jwks_cache.resolve_kid(s1, "k1", ts(1_700_000_100))
    == jwks_cache.CacheHit(k1)

  // Unknown kid triggers refresh, then enforces 60s cooldown.
  assert jwks_cache.resolve_kid(s1, "k2", ts(1_700_000_100))
    == jwks_cache.RefreshAndLookup(jwks_cache.UnknownKid)
  let #(s2, fail_unknown) =
    jwks_cache.apply_fetch_failure(
      s1,
      "k2",
      ts(1_700_000_100),
      jwks_cache.UnknownKid,
    )
  assert fail_unknown == Error(jwks_cache.UnknownKidAfterRefresh)
  assert jwks_cache.resolve_kid(s2, "k2", ts(1_700_000_159))
    == jwks_cache.CooldownActiveRejectUnknownKid
  assert jwks_cache.resolve_kid(s2, "k2", ts(1_700_000_160))
    == jwks_cache.RefreshAndLookup(jwks_cache.UnknownKid)

  // Successful rotation exposes k2.
  let s3 =
    jwks_cache.apply_fetch_success(
      s2,
      [k1, k2],
      600,
      ts(1_700_000_160),
      jwks_cache.UnknownKid,
    )
  assert jwks_cache.lookup_after_success(s3, "k2") == Ok(k2)

  // Expired cache refresh failure: known kid allowed up to 24h stale grace, rejected after.
  assert jwks_cache.resolve_kid(s3, "k1", ts(1_700_001_000))
    == jwks_cache.RefreshAndLookup(jwks_cache.CacheExpired)
  let #(s4, stale_ok) =
    jwks_cache.apply_fetch_failure(
      s3,
      "k1",
      ts(1_700_001_000),
      jwks_cache.CacheExpired,
    )
  assert stale_ok == Ok(k1)
  // During 60s failure backoff, known kid hits stale grace and unknown kid is rejected without hammering upstream.
  assert jwks_cache.resolve_kid(s4, "k1", ts(1_700_001_059))
    == jwks_cache.CacheHit(k1)
  assert jwks_cache.resolve_kid(s4, "k-missing", ts(1_700_001_059))
    == jwks_cache.CooldownActiveRejectUnknownKid
  // After 60s backoff expires, refresh is attempted again.
  assert jwks_cache.resolve_kid(s4, "k1", ts(1_700_001_060))
    == jwks_cache.RefreshAndLookup(jwks_cache.CacheExpired)
  let #(_, stale_expired) =
    jwks_cache.apply_fetch_failure(
      s3,
      "k1",
      ts(1_700_000_160 + 86_401),
      jwks_cache.CacheExpired,
    )
  assert stale_expired == Error(jwks_cache.CacheExpiredBeyondGrace)

  // Empty keys response must not wipe existing cached keys and enters backoff.
  let s5 =
    jwks_cache.apply_fetch_success(
      s3,
      [],
      3600,
      ts(1_700_001_000),
      jwks_cache.CacheExpired,
    )
  assert jwks_cache.cached_key_count(s5) == 2
  assert jwks_cache.resolve_kid(s5, "k1", ts(1_700_001_030))
    == jwks_cache.CacheHit(k1)
}

fn bit_array_join_strings(items: List(String)) -> String {
  list.fold(items, "", fn(acc, s) { acc <> s })
}

pub fn cbor_decoder_edge_cases_test() {
  // Empty input rejected.
  assert cbor.decode(<<>>) == Error(cbor.EmptyInput)
  // Indefinite-length array rejected.
  assert cbor.decode(<<0x9f, 0xff>>) == Error(cbor.IndefiniteLengthUnsupported)
  // Float rejected.
  assert cbor.decode(<<0xfb, 0:64>>) == Error(cbor.UnsupportedSimpleOrFloat)
  // Trailing bytes rejected by decode, returned by decode_prefix.
  assert cbor.decode(<<0x01, 0x02>>) == Error(cbor.TrailingBytes)
  assert cbor.decode_prefix(<<0x01, 0x02>>) == Ok(#(cbor.CborInt(1), <<0x02>>))
  // Negative int: -7 -> major 1, arg 6 (0x26); -257 -> major 1, info 25, arg 256 (0x39, 0x01, 0x00).
  assert cbor.decode(<<0x26>>) == Ok(cbor.CborInt(-7))
  assert cbor.decode(<<0x39, 0x01, 0x00>>) == Ok(cbor.CborInt(-257))
  // Invalid UTF-8 rejected.
  assert cbor.decode(<<0x62, 0xff, 0xfe>>) == Error(cbor.InvalidUtf8Text)
  // Too-deep nesting rejected.
  let deep = <<0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x01>>
  assert cbor.decode(deep) == Error(cbor.MaxDepthExceeded)
  // Excessive collection length rejected without allocating.
  assert cbor.decode(<<0x98, 0x41>>) == Error(cbor.CollectionTooLarge)
  // Duplicate map keys and non-canonical overlong integers rejected.
  assert cbor.decode(<<0xa2, 0x01, 0x01, 0x01, 0x02>>)
    == Error(cbor.DuplicateMapKey)
  assert cbor.decode(<<0x18, 0x01>>) == Error(cbor.NonCanonicalEncoding)
  // Depth-9 empty array, major 6 tag, and reserved info 28 rejected.
  assert cbor.decode(<<0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x80>>)
    == Error(cbor.MaxDepthExceeded)
  assert cbor.decode(<<0xc0, 0x00>>) == Error(cbor.UnsupportedTag)
  assert cbor.decode(<<0x1c>>) == Error(cbor.MalformedHeader)
  // Map + bool + null.
  assert cbor.decode(<<0xa2, 0x61, "a":utf8, 0xf5, 0x61, "b":utf8, 0xf6>>)
    == Ok(
      cbor.CborMap([
        #(cbor.CborText("a"), cbor.CborBool(True)),
        #(cbor.CborText("b"), cbor.CborNull),
      ]),
    )
}

fn cbor_uint(major: Int, n: Int) -> BitArray {
  let prefix = major * 32
  case n {
    _ if n < 24 -> <<{ prefix + n }:8>>
    _ if n < 256 -> <<{ prefix + 24 }:8, n:8>>
    _ -> <<{ prefix + 25 }:8, n:16-big>>
  }
}

fn cbor_bytes(b: BitArray) -> BitArray {
  let len = bit_array.byte_size(b)
  <<cbor_uint(2, len):bits, b:bits>>
}

fn cbor_text(s: String) -> BitArray {
  let b = <<s:utf8>>
  let len = bit_array.byte_size(b)
  <<cbor_uint(3, len):bits, b:bits>>
}

fn cbor_int(n: Int) -> BitArray {
  case n >= 0 {
    True -> cbor_uint(0, n)
    False -> cbor_uint(1, -1 - n)
  }
}

fn build_es256_cose_key(x: BitArray, y: BitArray) -> BitArray {
  // {1: 2, 3: -7, -1: 1, -2: x, -3: y}
  <<
    0xa5,
    cbor_int(1):bits,
    cbor_int(2):bits,
    cbor_int(3):bits,
    cbor_int(-7):bits,
    cbor_int(-1):bits,
    cbor_int(1):bits,
    cbor_int(-2):bits,
    cbor_bytes(x):bits,
    cbor_int(-3):bits,
    cbor_bytes(y):bits,
  >>
}

fn build_attestation_object(
  fmt: String,
  auth_data: BitArray,
  empty_stmt: Bool,
) -> BitArray {
  let stmt = case empty_stmt {
    True -> <<0xa0>>
    False -> <<0xa1, cbor_text("sig"):bits, cbor_bytes(<<1, 2>>):bits>>
  }
  <<
    0xa3,
    cbor_text("fmt"):bits,
    cbor_text(fmt):bits,
    cbor_text("authData"):bits,
    cbor_bytes(auth_data):bits,
    cbor_text("attStmt"):bits,
    stmt:bits,
  >>
}

pub fn webauthn_registration_and_assertion_validation_test() {
  // RP ID derivation rejects IP literals and non-HTTPS.
  assert webauthn.derive_rp_id("https://localhost:8443") == Ok("localhost")
  assert webauthn.derive_rp_id("https://ID.EXAMPLE.COM") == Ok("id.example.com")
  assert webauthn.derive_rp_id("https://127.0.0.1:8443")
    == Error(webauthn.IpHostNotSupportedForWebAuthn)
  assert webauthn.derive_rp_id("https://[::1]:8443")
    == Error(webauthn.IpHostNotSupportedForWebAuthn)
  assert webauthn.derive_rp_id("http://localhost:8080")
    == Error(webauthn.InvalidIssuerOrigin)

  let rp_id = "localhost"
  let origin = "https://localhost:8443"
  let rp_id_hash = test_sha256(<<rp_id:utf8>>)
  let challenge = "challenge-b64url-0123456789"
  let assert Ok(ch_hash) =
    mikoshi_kernel.token_hash_from_bytes(test_sha256(<<challenge:utf8>>))
  let now = ts(1_700_000_000)
  let cred_raw = <<1, 2, 3, 4, 5, 6, 7, 8>>
  let cred_b64 = bit_array.base64_url_encode(cred_raw, False)
  let aaguid = <<0:128>>
  let x = <<11:256>>
  let y = <<22:256>>
  let cose_key = build_es256_cose_key(x, y)
  // flags: UP (0x01) | UV (0x04) | AT (0x40) = 0x45
  let reg_auth_data = <<
    rp_id_hash:bits,
    0x45:8,
    0:32-big,
    aaguid:bits,
    8:16-big,
    cred_raw:bits,
    cose_key:bits,
  >>
  let att_obj = build_attestation_object("none", reg_auth_data, True)
  let reg_cd =
    webauthn.ClientDataInput(
      raw_bytes: <<"{\"type\":\"webauthn.create\"}":utf8>>,
      ceremony_type: "webauthn.create",
      challenge_b64url: challenge,
      origin: origin,
      cross_origin: Some(False),
    )

  // Valid ES256 registration succeeds.
  let assert Ok(reg) =
    webauthn.validate_registration(
      client_data: reg_cd,
      attestation_object: att_obj,
      expected_raw_id_b64url: cred_b64,
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      base64url_encode: fn(b) { bit_array.base64_url_encode(b, False) },
      hash_equal: test_hash_equal,
    )
  assert reg.credential_id_b64url == cred_b64
  assert reg.cose_alg == -7
  assert reg.cose_key_bytes == cose_key
  assert mikoshi_contracts.verified_identity_provider(reg.verified_identity)
    == "passkey"
  assert mikoshi_contracts.verified_identity_amr(reg.verified_identity)
    == [
      "pop",
      "hwk",
      "user",
    ]
  assert mikoshi_contracts.inspect_asserted_email(
      mikoshi_contracts.verified_identity_email(reg.verified_identity),
    )
    == mikoshi_contracts.NoEmailView

  // `fmt: "none"` with non-empty attStmt rejected.
  let bad_att = build_attestation_object("none", reg_auth_data, False)
  assert webauthn.validate_registration(
      client_data: reg_cd,
      attestation_object: bad_att,
      expected_raw_id_b64url: cred_b64,
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      base64url_encode: fn(b) { bit_array.base64_url_encode(b, False) },
      hash_equal: test_hash_equal,
    )
    == Error(webauthn.InvalidAttestationObject)

  // Missing UV rejected when required.
  let no_uv_auth_data = <<
    rp_id_hash:bits,
    0x41:8,
    0:32-big,
    aaguid:bits,
    8:16-big,
    cred_raw:bits,
    cose_key:bits,
  >>
  assert webauthn.validate_registration(
      client_data: reg_cd,
      attestation_object: build_attestation_object(
        "none",
        no_uv_auth_data,
        True,
      ),
      expected_raw_id_b64url: cred_b64,
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      base64url_encode: fn(b) { bit_array.base64_url_encode(b, False) },
      hash_equal: test_hash_equal,
    )
    == Error(webauthn.UserNotVerified)

  // Cross-origin rejected.
  assert webauthn.validate_registration(
      client_data: webauthn.ClientDataInput(..reg_cd, cross_origin: Some(True)),
      attestation_object: att_obj,
      expected_raw_id_b64url: cred_b64,
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      base64url_encode: fn(b) { bit_array.base64_url_encode(b, False) },
      hash_equal: test_hash_equal,
    )
    == Error(webauthn.CrossOriginNotAllowed)

  // Credential ID mismatch rejected.
  assert webauthn.validate_registration(
      client_data: reg_cd,
      attestation_object: att_obj,
      expected_raw_id_b64url: "wrong-id",
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      base64url_encode: fn(b) { bit_array.base64_url_encode(b, False) },
      hash_equal: test_hash_equal,
    )
    == Error(webauthn.CredentialIdMismatch)

  // Invalid backup flags (BS=1, BE=0) rejected.
  let bad_bs_auth = <<
    rp_id_hash:bits,
    0x55:8,
    0:32-big,
    aaguid:bits,
    8:16-big,
    cred_raw:bits,
    cose_key:bits,
  >>
  assert webauthn.validate_registration(
      client_data: reg_cd,
      attestation_object: build_attestation_object("none", bad_bs_auth, True),
      expected_raw_id_b64url: cred_b64,
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      base64url_encode: fn(b) { bit_array.base64_url_encode(b, False) },
      hash_equal: test_hash_equal,
    )
    == Error(webauthn.InvalidBackupFlags)

  // Assertion: valid with sign_count 0 -> 0 and 1 -> 2; clone suspected on 5 -> 5 or 5 -> 4.
  let get_cd =
    webauthn.ClientDataInput(
      raw_bytes: <<"{\"type\":\"webauthn.get\"}":utf8>>,
      ceremony_type: "webauthn.get",
      challenge_b64url: challenge,
      origin: origin,
      cross_origin: None,
    )
  let assert_auth_0 = <<rp_id_hash:bits, 0x05:8, 0:32-big>>
  let assert Ok(a0) =
    webauthn.validate_assertion(
      credential_id_b64url: cred_b64,
      client_data: get_cd,
      authenticator_data: assert_auth_0,
      signature_bytes: <<"sig":utf8>>,
      stored_sign_count: 0,
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      hash_equal: test_hash_equal,
      verify_signature: fn(_m, s) { s == <<"sig":utf8>> },
    )
  assert a0.next_sign_count == 0

  let assert_auth_2 = <<rp_id_hash:bits, 0x05:8, 2:32-big>>
  let assert Ok(a2) =
    webauthn.validate_assertion(
      credential_id_b64url: cred_b64,
      client_data: get_cd,
      authenticator_data: assert_auth_2,
      signature_bytes: <<"sig":utf8>>,
      stored_sign_count: 1,
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      hash_equal: test_hash_equal,
      verify_signature: fn(_m, _s) { True },
    )
  assert a2.next_sign_count == 2

  assert webauthn.validate_assertion(
      credential_id_b64url: cred_b64,
      client_data: get_cd,
      authenticator_data: assert_auth_2,
      signature_bytes: <<"sig":utf8>>,
      stored_sign_count: 5,
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      hash_equal: test_hash_equal,
      verify_signature: fn(_m, _s) { True },
    )
    == Error(webauthn.ClonedCredentialSuspected(stored: 5, presented: 2))

  // AT flag set during assertion rejected.
  let assert_with_at = <<rp_id_hash:bits, 0x45:8, 3:32-big>>
  assert webauthn.validate_assertion(
      credential_id_b64url: cred_b64,
      client_data: get_cd,
      authenticator_data: assert_with_at,
      signature_bytes: <<"sig":utf8>>,
      stored_sign_count: 0,
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      hash_equal: test_hash_equal,
      verify_signature: fn(_m, _s) { True },
    )
    == Error(webauthn.UnexpectedAttestedDataInAssertion)

  // Invalid signature rejected.
  assert webauthn.validate_assertion(
      credential_id_b64url: cred_b64,
      client_data: get_cd,
      authenticator_data: assert_auth_2,
      signature_bytes: <<"bad":utf8>>,
      stored_sign_count: 0,
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      hash_equal: test_hash_equal,
      verify_signature: fn(_m, _s) { False },
    )
    == Error(webauthn.InvalidAssertionSignature)

  // Hardware-bound assertion emits hwk + acr_passkey_uv; synced passkey (BE=1, BS=1, UV=1, UP=1 = 0x1d) omits hwk.
  assert mikoshi_contracts.verified_identity_acr(reg.verified_identity)
    == Some(webauthn.acr_passkey_uv)
  assert mikoshi_contracts.verified_identity_amr(a0.verified_identity)
    == ["pop", "hwk", "user"]
  assert mikoshi_contracts.verified_identity_acr(a0.verified_identity)
    == Some(webauthn.acr_passkey_uv)
  let synced_assert_auth = <<rp_id_hash:bits, 0x1d:8, 3:32-big>>
  let assert Ok(a_synced) =
    webauthn.validate_assertion(
      credential_id_b64url: cred_b64,
      client_data: get_cd,
      authenticator_data: synced_assert_auth,
      signature_bytes: <<"sig":utf8>>,
      stored_sign_count: 2,
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      hash_equal: test_hash_equal,
      verify_signature: fn(_m, _s) { True },
    )
  assert mikoshi_contracts.verified_identity_amr(a_synced.verified_identity)
    == ["pop", "user"]
  assert mikoshi_contracts.verified_identity_acr(a_synced.verified_identity)
    == Some(webauthn.acr_passkey_uv)

  // Hardened derive_rp_id rejects alternate IPv4 notations, trailing dot, and non-canonical ports.
  assert webauthn.derive_rp_id("https://127.1")
    == Error(webauthn.IpHostNotSupportedForWebAuthn)
  assert webauthn.derive_rp_id("https://0x7f.0.0.1")
    == Error(webauthn.IpHostNotSupportedForWebAuthn)
  assert webauthn.derive_rp_id("https://2130706433")
    == Error(webauthn.IpHostNotSupportedForWebAuthn)
  assert webauthn.derive_rp_id("https://localhost.")
    == Error(webauthn.InvalidIssuerOrigin)
  assert webauthn.derive_rp_id("https://id.example.com:0443")
    == Error(webauthn.InvalidIssuerOrigin)
  assert webauthn.derive_rp_id("https://id.example.com:+443")
    == Error(webauthn.InvalidIssuerOrigin)
  assert webauthn.derive_rp_id("https://-bad.example.com")
    == Error(webauthn.InvalidIssuerOrigin)
  assert webauthn.derive_rp_id("https://localhost:8443") == Ok("localhost")
  assert webauthn.derive_rp_id("https://ID.Example.COM:8443")
    == Ok("id.example.com")

  // RS256 2041-bit modulus (256 bytes starting with 0x01) and even modulus rejected.
  let exp_bytes = <<0x01, 0x00, 0x01>>
  let mod_2041 = <<0x01, 0:size(2032), 0x01>>
  let mod_even = <<0x80, 0:size(2032), 0x00>>
  let encode_rs = fn(m: BitArray) {
    <<
      0xa4,
      0x01,
      0x03,
      0x03,
      0x39,
      0x01,
      0x00,
      0x20,
      cbor_bytes(m):bits,
      0x21,
      cbor_bytes(exp_bytes):bits,
    >>
  }
  let build_rs_att = fn(cose: BitArray) {
    let ad = <<
      rp_id_hash:bits,
      0x45:8,
      0:32-big,
      aaguid:bits,
      8:16-big,
      cred_raw:bits,
      cose:bits,
    >>
    build_attestation_object("none", ad, True)
  }
  assert webauthn.validate_registration(
      client_data: reg_cd,
      attestation_object: build_rs_att(encode_rs(mod_2041)),
      expected_raw_id_b64url: cred_b64,
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      base64url_encode: fn(b) { bit_array.base64_url_encode(b, False) },
      hash_equal: test_hash_equal,
    )
    == Error(webauthn.InvalidCoseKey)
  assert webauthn.validate_registration(
      client_data: reg_cd,
      attestation_object: build_rs_att(encode_rs(mod_even)),
      expected_raw_id_b64url: cred_b64,
      expected_origin: origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: ch_hash,
      require_user_verification: True,
      now: now,
      sha256: test_sha256,
      base64url_encode: fn(b) { bit_array.base64_url_encode(b, False) },
      hash_equal: test_hash_equal,
    )
    == Error(webauthn.InvalidCoseKey)
}
