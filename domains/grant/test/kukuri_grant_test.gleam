import gleam/dict
import gleam/list
import gleam/option.{None, Some}
import gleeunit
import kukuri_grant/claims
import kukuri_grant/consent
import kukuri_grant/grant
import kukuri_grant/refresh
import kukuri_grant/scope.{ScopeGrant}
import mikoshi_contracts
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

fn sub(raw: String) -> mikoshi_kernel.Subject {
  let assert Ok(v) = mikoshi_kernel.new_subject(raw)
  v
}

fn cid(raw: String) -> mikoshi_kernel.ClientId {
  let assert Ok(v) = mikoshi_kernel.new_client_id(raw)
  v
}

fn gid(raw: String) -> mikoshi_kernel.GrantId {
  let assert Ok(v) = mikoshi_kernel.new_grant_id(raw)
  v
}

fn rtid(raw: String) -> mikoshi_kernel.RefreshTokenId {
  let assert Ok(v) = mikoshi_kernel.new_refresh_token_id(raw)
  v
}

fn uri(raw: String) -> mikoshi_kernel.ResourceUri {
  let assert Ok(v) = mikoshi_kernel.new_resource_uri(raw)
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

pub fn consent_normalizes_identity_scopes_and_skips_subsets_test() {
  let issuer = uri("https://id.example.com")
  let api_a = uri("https://api-a.example.com")
  let api_b = uri("https://api-b.example.com")

  // Empty scope lists are rejected.
  assert consent.new(sub("u1"), cid("c1"), issuer, [], [api_a], ts(1000))
    == Error(consent.EmptyScope)

  let assert Ok(c) =
    consent.new(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      scopes: [
        scope("openid"),
        scope("profile"),
        scope("items:read"),
        scope("offline_access"),
      ],
      resources: [api_a],
      granted_at: ts(1000),
    )

  // Subset requests skip consent even when requested resources differ for identity scopes.
  assert consent.should_skip_consent(c, [scope("openid"), scope("items:read")], [
      api_a,
    ])
    == Ok(True)
  assert consent.should_skip_consent(c, [scope("openid"), scope("profile")], [
      api_b,
    ])
    == Ok(True)
  assert consent.should_skip_consent(c, [scope("openid")], []) == Ok(True)
  assert consent.should_skip_consent(c, [], []) == Error(consent.EmptyScope)

  // Unapproved scope or external resource requires consent.
  assert consent.should_skip_consent(c, [scope("items:write")], [api_a])
    == Ok(False)
  assert consent.should_skip_consent(c, [scope("items:read")], [api_b])
    == Ok(False)

  // Recording additional approval expands the stored subset.
  let assert Ok(c2) =
    consent.record_approval(c, [scope("items:write")], [api_a, api_b], ts(1100))
  assert consent.should_skip_consent(c2, [scope("items:write")], [api_b])
    == Ok(True)
  assert consent.consent_updated_at(c2) == ts(1100)

  // Cannot rewind approval timestamp or pass empty scope.
  assert consent.record_approval(c2, [scope("openid")], [], ts(1050))
    == Error(consent.InvalidConsentTimestamp)

  // Hydration works purely via public kukuri_grant/scope.ScopeGrant.
  let assert Ok(hydrated) =
    consent.from_stored(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      permissions: [
        ScopeGrant(scope("openid"), issuer),
        ScopeGrant(scope("items:read"), api_a),
      ],
      granted_at: ts(1000),
      updated_at: ts(1050),
    )
  assert consent.should_skip_consent(hydrated, [scope("items:read")], [api_a])
    == Ok(True)

  // R-11 & hydration: external resources require an API scope; empty permissions rejected.
  assert consent.new(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("offline_access")],
      resources: [api_a],
      granted_at: ts(1000),
    )
    == Error(consent.ResourceRequiresApiScope)
  assert consent.record_approval(c2, [scope("openid")], [api_a], ts(1200))
    == Error(consent.ResourceRequiresApiScope)
  assert consent.from_stored(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      permissions: [],
      granted_at: ts(1000),
      updated_at: ts(1050),
    )
    == Error(consent.EmptyScope)
}

pub fn grant_single_audience_resolution_test() {
  let issuer = uri("https://id.example.com")
  let api_a = uri("https://api-a.example.com")
  let api_b = uri("https://api-b.example.com")

  // Empty scope list rejected.
  assert grant.new(
      gid("g-empty"),
      sub("u1"),
      cid("c1"),
      issuer,
      [],
      [],
      ts(1000),
    )
    == Error(grant.EmptyScope)

  // 0 external APIs -> falls back to issuer (self) resource when omitted.
  let assert Ok(self_only) =
    grant.new(
      id: gid("g-self"),
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("profile")],
      resources: [],
      created_at: ts(1000),
    )
  assert grant.resolve_audience(self_only, None) == Ok(issuer)
  assert grant.resolve_audience(self_only, Some(issuer)) == Ok(issuer)
  assert grant.resolve_audience(self_only, Some(api_a))
    == Error(grant.ResourceNotGranted(api_a))

  // R-11: External resources require at least one API scope; self-resource is allowed.
  assert grant.new(
      id: gid("g-no-api"),
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("profile"), scope("offline_access")],
      resources: [api_a],
      created_at: ts(1000),
    )
    == Error(grant.ResourceRequiresApiScope)
  let assert Ok(_) =
    grant.new(
      id: gid("g-self-explicit"),
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      scopes: [scope("openid")],
      resources: [issuer],
      created_at: ts(1000),
    )

  // 1 external API -> auto-selected when omitted.
  let assert Ok(single_api) =
    grant.new(
      id: gid("g-one"),
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("items:read")],
      resources: [api_a],
      created_at: ts(1000),
    )
  assert grant.resolve_audience(single_api, None) == Ok(api_a)
  assert grant.resolve_audience(single_api, Some(api_a)) == Ok(api_a)
  assert grant.resolve_audience(single_api, Some(issuer)) == Ok(issuer)
  assert grant.allows_scope_resource(single_api, [scope("items:read")], [api_a])
    == Ok(True)
  assert grant.allows_scope_resource(single_api, [scope("items:write")], [api_a])
    == Ok(False)
  assert grant.allows_scope_resource(single_api, [scope("openid")], [api_a])
    == Ok(False)
  assert grant.allows_scope_for_audience(single_api, [scope("openid")], api_a)
    == Ok(False)
  assert grant.allows_scope_resource(single_api, [scope("openid")], [api_b])
    == Ok(False)
  assert grant.allows_scope_resource(single_api, [scope("items:read")], [
      api_a,
      api_b,
    ])
    == Ok(False)
  assert grant.allows_scope_resource(self_only, [scope("openid")], [api_a])
    == Ok(False)
  assert grant.from_stored(
      id: gid("g-empty-stored"),
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      permissions: [],
      created_at: ts(1000),
      status: grant.GrantActive,
    )
    == Error(grant.EmptyScope)
  assert grant.allows_scope_resource(single_api, [], [])
    == Error(grant.EmptyScope)
  assert grant.granted_scopes(single_api)
    == [scope("items:read"), scope("openid")]
  assert grant.granted_resources(single_api) == [api_a]
  assert grant.granted_resources(self_only) == []
  assert grant.normalize_scopes([scope("b"), scope("a"), scope("b")])
    == Ok([scope("a"), scope("b")])
  assert grant.normalize_scopes([]) == Error(grant.EmptyScope)

  // Non-Cartesian hydrated grant enforces scope × audience pairing.
  let assert Ok(non_cartesian) =
    grant.from_stored(
      id: gid("g-nc"),
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      permissions: [
        ScopeGrant(scope("items:read"), api_a),
        ScopeGrant(scope("billing:read"), api_b),
      ],
      created_at: ts(1000),
      status: grant.GrantActive,
    )
  assert grant.allows_scope_for_audience(
      non_cartesian,
      [scope("items:read")],
      api_a,
    )
    == Ok(True)
  assert grant.allows_scope_for_audience(
      non_cartesian,
      [scope("items:read")],
      api_b,
    )
    == Ok(False)
  assert grant.granted_scopes_for_resources(non_cartesian, [api_a])
    == [scope("items:read")]
  assert grant.granted_scopes_for_resources(non_cartesian, [api_b])
    == [scope("billing:read")]
  assert grant.granted_scopes_for_resources(single_api, [issuer])
    == [scope("openid")]

  // 2+ external APIs -> AmbiguousAudience when omitted.
  let assert Ok(multi_api) =
    grant.new(
      id: gid("g-multi"),
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("items:read")],
      resources: [api_a, api_b],
      created_at: ts(1000),
    )
  assert grant.granted_scopes(multi_api)
    == [scope("items:read"), scope("openid")]
  assert grant.resolve_audience(multi_api, None)
    == Error(grant.AmbiguousAudience([api_a, api_b]))
  assert grant.resolve_audience(multi_api, Some(api_b)) == Ok(api_b)

  // Revoked grant clamps clock-skewed revoked_at to created_at and preserves normal timestamps.
  let assert Ok(revoked_skew) =
    grant.revoke(single_api, ts(999), grant.ReplayDetected)
  assert grant.grant_status(revoked_skew)
    == grant.GrantRevoked(revoked_at: ts(1000), reason: grant.ReplayDetected)

  let assert Ok(revoked) =
    grant.revoke(single_api, ts(1050), grant.ReplayDetected)
  assert grant.grant_status(revoked)
    == grant.GrantRevoked(revoked_at: ts(1050), reason: grant.ReplayDetected)
  assert !grant.is_active(revoked)
  assert grant.resolve_audience(revoked, None)
    == Error(grant.GrantIsRevoked(gid("g-one")))
  assert grant.revoke(revoked, ts(1060), grant.AdminRevoked)
    == Error(grant.GrantAlreadyRevoked(gid("g-one")))
}

pub fn refresh_token_grace_period_and_replay_detection_test() {
  let api_a = uri("https://api-a.example.com")
  let api_b = uri("https://api-b.example.com")
  let cache = <<"encrypted-successor-rt2":utf8>>

  let assert Ok(rt1) =
    refresh.new(
      id: rtid("rt-1"),
      grant_id: gid("g-1"),
      token_hash: hash(1),
      issued_at: ts(1000),
      idle_ttl_seconds: 600,
      absolute_expires_at: ts(1500),
    )

  // Idle expiry (1600) is clamped to absolute expiry (1500).
  assert refresh.effective_expires_at(rt1) == ts(1500)
  assert refresh.evaluate_presentation(
      record: rt1,
      now: ts(1499),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Ok(api_a) },
    )
    == Ok(refresh.RotateNew(resolved_aud: api_a))
  assert refresh.evaluate_presentation(
      record: rt1,
      now: ts(1500),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Error("must_not_be_called") },
    )
    == Ok(refresh.RejectedExpired)

  // Rotation invariants enforced (including rotated_at < idle_expires_at <= absolute_expires_at).
  assert refresh.mark_rotated(
      record: rt1,
      rotated_at: ts(999),
      successor_id: rtid("rt-2"),
      encrypted_successor_cache: cache,
      requested_scopes: [scope("openid")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
    == Error(refresh.InvalidRotationTimestamp)
  assert refresh.mark_rotated(
      record: rt1,
      rotated_at: ts(1500),
      successor_id: rtid("rt-2"),
      encrypted_successor_cache: cache,
      requested_scopes: [scope("openid")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
    == Error(refresh.InvalidRotationTimestamp)
  let assert Ok(rt_idle) =
    refresh.new(
      id: rtid("rt-idle"),
      grant_id: gid("g-1"),
      token_hash: hash(2),
      issued_at: ts(1000),
      idle_ttl_seconds: 200,
      absolute_expires_at: ts(1500),
    )
  assert refresh.mark_rotated(
      record: rt_idle,
      rotated_at: ts(1200),
      successor_id: rtid("rt-idle-2"),
      encrypted_successor_cache: cache,
      requested_scopes: [scope("openid")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
    == Error(refresh.InvalidRotationTimestamp)
  assert refresh.mark_rotated(
      record: rt1,
      rotated_at: ts(1100),
      successor_id: rtid("rt-1"),
      encrypted_successor_cache: cache,
      requested_scopes: [scope("openid")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
    == Error(refresh.InvalidSuccessorId)
  assert refresh.mark_rotated(
      record: rt1,
      rotated_at: ts(1100),
      successor_id: rtid("rt-2"),
      encrypted_successor_cache: <<>>,
      requested_scopes: [scope("openid")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
    == Error(refresh.EmptySuccessorCache)
  assert refresh.mark_rotated(
      record: rt1,
      rotated_at: ts(1100),
      successor_id: rtid("rt-2"),
      encrypted_successor_cache: cache,
      requested_scopes: [],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
    == Error(refresh.EmptyScope)

  let assert Ok(rt1_rotated) =
    refresh.mark_rotated(
      record: rt1,
      rotated_at: ts(1100),
      successor_id: rtid("rt-2"),
      encrypted_successor_cache: cache,
      requested_scopes: [scope("items:read"), scope("openid")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )

  // Cannot rotate twice.
  assert refresh.mark_rotated(
      record: rt1_rotated,
      rotated_at: ts(1101),
      successor_id: rtid("rt-3"),
      encrypted_successor_cache: <<"x":utf8>>,
      requested_scopes: [scope("openid")],
      requested_resources: [],
      resolved_aud: api_a,
    )
    == Error(refresh.InvalidRotationState)

  // Small negative clock skew (-1s and -5s) is treated as 0s elapsed -> cache hit.
  assert refresh.evaluate_presentation(
      record: rt1_rotated,
      now: ts(1099),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Ok(api_a) },
    )
    == Ok(refresh.ReplayWithinGrace(
      successor_id: rtid("rt-2"),
      encrypted_successor_cache: cache,
      resolved_aud: api_a,
    ))
  assert refresh.evaluate_presentation(
      record: rt1_rotated,
      now: ts(1095),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Ok(api_a) },
    )
    == Ok(refresh.ReplayWithinGrace(
      successor_id: rtid("rt-2"),
      encrypted_successor_cache: cache,
      resolved_aud: api_a,
    ))

  // Larger negative clock skew (-6s) returns GraceClockSkew without revoking grant.
  assert refresh.evaluate_presentation(
      record: rt1_rotated,
      now: ts(1094),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Error("must_not_be_called") },
    )
    == Ok(refresh.GraceClockSkew)

  // Within 10s (inclusive), unused successor, matching normalized params & aud -> cache hit.
  assert refresh.evaluate_presentation(
      record: rt1_rotated,
      now: ts(1110),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Ok(api_a) },
    )
    == Ok(refresh.ReplayWithinGrace(
      successor_id: rtid("rt-2"),
      encrypted_successor_cache: cache,
      resolved_aud: api_a,
    ))

  // Within grace but mismatched scope, resource, or aud -> rejected without returning cache.
  assert refresh.evaluate_presentation(
      record: rt1_rotated,
      now: ts(1105),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: [scope("openid"), scope("items:write")],
      requested_resources: [api_a],
      resolve_aud: fn() { Error("must_not_be_called") },
    )
    == Ok(refresh.GraceParameterMismatch(
      expected_scopes: [scope("items:read"), scope("openid")],
      expected_resources: [api_a],
      expected_aud: api_a,
    ))
  assert refresh.evaluate_presentation(
      record: rt1_rotated,
      now: ts(1105),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_b],
      resolve_aud: fn() { Error("must_not_be_called") },
    )
    == Ok(refresh.GraceParameterMismatch(
      expected_scopes: [scope("items:read"), scope("openid")],
      expected_resources: [api_a],
      expected_aud: api_a,
    ))
  assert refresh.evaluate_presentation(
      record: rt1_rotated,
      now: ts(1105),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Ok(api_b) },
    )
    == Ok(refresh.GraceParameterMismatch(
      expected_scopes: [scope("items:read"), scope("openid")],
      expected_resources: [api_a],
      expected_aud: api_a,
    ))

  // Even at +5s (inside 10s), if successor RT2 was already used -> compromised replay!
  // Also verifies resolve_aud is NOT invoked before replay detection.
  let assert Ok(refresh.CompromisedReplayDetected(grant_id: detected_gid, ..)) =
    refresh.evaluate_presentation(
      record: rt1_rotated,
      now: ts(1105),
      successor_status: refresh.SuccessorUsed,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Error("ambiguous_or_ungranted") },
    )
  assert detected_gid == gid("g-1")

  // At +11s (outside 10s grace) -> compromised replay even if successor unused
  // and even if resolve_aud would fail!
  let assert Ok(refresh.CompromisedReplayDetected(grant_id: detected_gid2, ..)) =
    refresh.evaluate_presentation(
      record: rt1_rotated,
      now: ts(1111),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Error("ambiguous_or_ungranted") },
    )
  assert detected_gid2 == gid("g-1")

  // SuccessorRevoked / SuccessorMissing fail closed inside 10s grace,
  // and still detect CompromisedReplayDetected outside 10s grace.
  assert refresh.evaluate_presentation(
      record: rt1_rotated,
      now: ts(1105),
      successor_status: refresh.SuccessorRevoked,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Error("must_not_be_called") },
    )
    == Ok(refresh.RejectedRevoked)
  let assert Ok(refresh.CompromisedReplayDetected(grant_id: detected_rev, ..)) =
    refresh.evaluate_presentation(
      record: rt1_rotated,
      now: ts(1111),
      successor_status: refresh.SuccessorRevoked,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Error("must_not_be_called") },
    )
  assert detected_rev == gid("g-1")

  assert refresh.evaluate_presentation(
      record: rt1_rotated,
      now: ts(1105),
      successor_status: refresh.SuccessorMissing,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Error("must_not_be_called") },
    )
    == Ok(refresh.RejectedSuccessorMissing)
  let assert Ok(refresh.CompromisedReplayDetected(grant_id: detected_miss, ..)) =
    refresh.evaluate_presentation(
      record: rt1_rotated,
      now: ts(1111),
      successor_status: refresh.SuccessorMissing,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Error("must_not_be_called") },
    )
  assert detected_miss == gid("g-1")

  // R-13: Even within 10s grace, replay at/after absolute_expires_at is rejected as expired.
  let assert Ok(rt_near_abs) =
    refresh.mark_rotated(
      record: rt1,
      rotated_at: ts(1498),
      successor_id: rtid("rt-near-abs"),
      encrypted_successor_cache: cache,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
  assert refresh.evaluate_presentation(
      record: rt_near_abs,
      now: ts(1500),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolve_aud: fn() { Error("must_not_be_called") },
    )
    == Ok(refresh.RejectedExpired)

  // Revoked token is always rejected.
  let rt1_revoked = refresh.mark_revoked(rt1)
  assert refresh.evaluate_presentation(
      record: rt1_revoked,
      now: ts(1101),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: [scope("openid")],
      requested_resources: [],
      resolve_aud: fn() { Error("must_not_be_called") },
    )
    == Ok(refresh.RejectedRevoked)
}

pub fn claims_builder_rejects_reserved_collisions_and_merges_custom_test() {
  let assert Ok(issuer) =
    mikoshi_kernel.new_issuer_uri("https://id.example.com")
  let standard =
    claims.StandardClaims(
      iss: issuer,
      sub: sub("user-1"),
      aud: claims.ResourceAudience(uri("https://api.example.com")),
      iat: ts(1000),
      exp: ts(1300),
      jti: "jti-123",
      client_id: cid("client-1"),
      scope: "openid items:read",
      sid: Some("oidc-sid-1"),
      nonce: None,
    )

  let assert Ok(bad_material) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("sub", mikoshi_contracts.StringClaim("attacker")),
        #("aud", mikoshi_contracts.StringClaim("https://evil.example.com")),
        #("nonce", mikoshi_contracts.StringClaim("evil-nonce")),
        #("role", mikoshi_contracts.StringClaim("member")),
      ]),
    )
  assert claims.build_token_claims(standard, bad_material)
    == Error(claims.ReservedClaimCollision(["aud", "nonce", "sub"]))

  let all_reserved = [
    "iss", "sub", "aud", "exp", "nbf", "iat", "jti", "azp", "scope", "client_id",
    "sid", "amr", "acr", "auth_time", "nonce", "at_hash", "c_hash",
  ]
  list.each(all_reserved, fn(name) {
    let assert Ok(mat) =
      mikoshi_contracts.new_claim_material(
        1,
        dict.from_list([#(name, mikoshi_contracts.StringClaim("collision"))]),
      )
    assert claims.build_token_claims(standard, mat)
      == Error(claims.ReservedClaimCollision([name]))
  })

  let assert Ok(good_material) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("email", mikoshi_contracts.StringClaim("alice@example.com")),
        #("email_verified", mikoshi_contracts.BoolClaim(True)),
      ]),
    )
  let assert Ok(built) = claims.build_token_claims(standard, good_material)
  assert dict.get(built, "iss")
    == Ok(mikoshi_contracts.StringClaim("https://id.example.com"))
  assert dict.get(built, "sub") == Ok(mikoshi_contracts.StringClaim("user-1"))
  assert dict.get(built, "aud")
    == Ok(mikoshi_contracts.StringClaim("https://api.example.com"))
  assert dict.get(built, "iat") == Ok(mikoshi_contracts.IntClaim(1000))
  assert dict.get(built, "exp") == Ok(mikoshi_contracts.IntClaim(1300))
  assert dict.get(built, "jti") == Ok(mikoshi_contracts.StringClaim("jti-123"))
  assert dict.get(built, "client_id")
    == Ok(mikoshi_contracts.StringClaim("client-1"))
  assert dict.get(built, "scope")
    == Ok(mikoshi_contracts.StringClaim("openid items:read"))
  assert dict.get(built, "sid")
    == Ok(mikoshi_contracts.StringClaim("oidc-sid-1"))
  assert dict.get(built, "nonce") == Error(Nil)
  assert dict.get(built, "email")
    == Ok(mikoshi_contracts.StringClaim("alice@example.com"))
  assert dict.get(built, "email_verified")
    == Ok(mikoshi_contracts.BoolClaim(True))

  let id_standard =
    claims.StandardClaims(
      ..standard,
      aud: claims.ClientAudience(cid("client-1")),
      nonce: Some("nonce-123"),
    )
  let assert Ok(id_built) =
    claims.build_token_claims(id_standard, good_material)
  assert dict.get(id_built, "aud")
    == Ok(mikoshi_contracts.StringClaim("client-1"))
  assert dict.get(id_built, "nonce")
    == Ok(mikoshi_contracts.StringClaim("nonce-123"))
}
