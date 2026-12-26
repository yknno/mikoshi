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

fn unseal_revocation(
  pending: grant.PendingGrantRevocation,
) -> #(grant.Grant, grant.GrantRevocationReason) {
  let assert Ok(#(revoked, reason)) =
    grant.fulfill_revocation(
      pending,
      persist_grant: fn(_) { Ok(Nil) },
      revoke_refresh_tokens: fn(gid, r) {
        assert gid == grant.pending_revocation_grant_id(pending)
        assert r == grant.pending_revocation_reason(pending)
        Ok(r)
      },
    )
  #(revoked, reason)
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

fn sid(raw: String) -> mikoshi_kernel.SessionId {
  let assert Ok(v) = mikoshi_kernel.new_session_id(raw)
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
  assert consent.new(sub("u1"), cid("c1"), issuer, [], [api_a], ts(1000), None)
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
      expires_at: None,
    )

  // Subset requests skip consent even when requested resources differ for identity scopes.
  assert consent.should_skip_consent(
      c,
      [scope("openid"), scope("items:read")],
      [api_a],
      ts(1050),
    )
    == Ok(True)
  assert consent.should_skip_consent(
      c,
      [scope("openid"), scope("profile")],
      [api_b],
      ts(1050),
    )
    == Ok(True)
  assert consent.should_skip_consent(c, [scope("openid")], [], ts(1050))
    == Ok(True)
  assert consent.should_skip_consent(c, [], [], ts(1050))
    == Error(consent.EmptyScope)

  // Unapproved scope or external resource requires consent.
  assert consent.should_skip_consent(
      c,
      [scope("items:write")],
      [api_a],
      ts(1050),
    )
    == Ok(False)
  assert consent.should_skip_consent(
      c,
      [scope("items:read")],
      [api_b],
      ts(1050),
    )
    == Ok(False)

  // Recording additional approval expands the stored subset.
  let assert Ok(c2) =
    consent.record_approval(
      c,
      [scope("items:write")],
      [api_a, api_b],
      ts(1100),
      None,
    )
  assert consent.should_skip_consent(
      c2,
      [scope("items:write")],
      [api_b],
      ts(1150),
    )
    == Ok(True)
  assert consent.consent_updated_at(c2) == ts(1100)

  // Cannot rewind approval timestamp or pass empty scope.
  assert consent.record_approval(c2, [scope("openid")], [], ts(1050), None)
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
      expires_at: None,
    )
  assert consent.should_skip_consent(
      hydrated,
      [scope("items:read")],
      [api_a],
      ts(1060),
    )
    == Ok(True)

  // R-11 & hydration: external resources require an API scope; empty permissions rejected.
  assert consent.new(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("offline_access")],
      resources: [api_a],
      granted_at: ts(1000),
      expires_at: None,
    )
    == Error(consent.ResourceRequiresApiScope)
  assert consent.record_approval(c2, [scope("openid")], [api_a], ts(1200), None)
    == Error(consent.ResourceRequiresApiScope)
  assert consent.from_stored(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      permissions: [],
      granted_at: ts(1000),
      updated_at: ts(1050),
      expires_at: None,
    )
    == Error(consent.EmptyScope)
  assert consent.new(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      scopes: [scope("offline_access")],
      resources: [],
      granted_at: ts(1000),
      expires_at: None,
    )
    == Error(consent.OfflineAccessRequiresPrimaryScope)
  assert consent.record_approval(
      c2,
      [scope("offline_access")],
      [],
      ts(1200),
      None,
    )
    == Error(consent.OfflineAccessRequiresPrimaryScope)
  assert consent.from_stored(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      permissions: [ScopeGrant(scope("openid"), api_a)],
      granted_at: ts(1000),
      updated_at: ts(1050),
      expires_at: None,
    )
    == Error(consent.InvalidScopeResourceBinding)
}

pub fn consent_expiry_and_missing_permissions_r22_test() {
  let issuer = uri("https://id.example.com")
  let api_a = uri("https://api-a.example.com")
  let api_b = uri("https://api-b.example.com")

  // Expiry must be strictly after reference timestamp.
  assert consent.new(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      scopes: [scope("openid")],
      resources: [],
      granted_at: ts(1000),
      expires_at: Some(ts(1000)),
    )
    == Error(consent.InvalidConsentTimestamp)
  assert consent.from_stored(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      permissions: [ScopeGrant(scope("openid"), issuer)],
      granted_at: ts(1000),
      updated_at: ts(1200),
      expires_at: Some(ts(999)),
    )
    == Error(consent.InvalidConsentTimestamp)
  assert consent.from_stored(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      permissions: [ScopeGrant(scope("openid"), issuer)],
      granted_at: ts(1000),
      updated_at: ts(1200),
      expires_at: Some(ts(1100)),
    )
    == Error(consent.InvalidConsentTimestamp)
  assert consent.from_stored(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      permissions: [ScopeGrant(scope("openid"), issuer)],
      granted_at: ts(1000),
      updated_at: ts(1200),
      expires_at: Some(ts(1200)),
    )
    == Error(consent.InvalidConsentTimestamp)
  let assert Ok(_) =
    consent.from_stored(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      permissions: [ScopeGrant(scope("openid"), issuer)],
      granted_at: ts(1000),
      updated_at: ts(1200),
      expires_at: Some(ts(1201)),
    )

  let assert Ok(c) =
    consent.new(
      subject: sub("u1"),
      client_id: cid("c1"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("items:read")],
      resources: [api_a],
      granted_at: ts(1000),
      expires_at: Some(ts(1600)),
    )
  assert consent.consent_expires_at(c) == Some(ts(1600))
  assert consent.is_active_at(c, ts(1599)) == True
  assert consent.is_active_at(c, ts(1600)) == False
  assert consent.should_skip_consent(c, [scope("openid")], [], ts(1599))
    == Ok(True)
  assert consent.should_skip_consent(c, [scope("openid")], [], ts(1600))
    == Ok(False)

  // Missing permissions: invalid requests propagate ConsentError.
  assert consent.missing_permissions(None, issuer, [], [], ts(1200))
    == Error(consent.EmptyScope)
  assert consent.missing_permissions(
      None,
      issuer,
      [scope("offline_access")],
      [],
      ts(1200),
    )
    == Error(consent.OfflineAccessRequiresPrimaryScope)
  assert consent.missing_permissions(
      None,
      issuer,
      [scope("openid")],
      [api_a],
      ts(1200),
    )
    == Error(consent.ResourceRequiresApiScope)

  // Missing permissions: absent, partial, complete, and expired consents.
  assert consent.missing_permissions(
      None,
      issuer,
      [scope("openid"), scope("items:read")],
      [api_a],
      ts(1200),
    )
    == Ok([
      ScopeGrant(scope("items:read"), api_a),
      ScopeGrant(scope("openid"), issuer),
    ])
  assert consent.missing_permissions(
      Some(c),
      issuer,
      [scope("openid"), scope("items:read"), scope("items:write")],
      [api_a],
      ts(1200),
    )
    == Ok([ScopeGrant(scope("items:write"), api_a)])
  assert consent.missing_permissions(
      Some(c),
      issuer,
      [scope("openid"), scope("items:read")],
      [api_a],
      ts(1200),
    )
    == Ok([])
  assert consent.missing_permissions(
      Some(c),
      issuer,
      [scope("openid"), scope("items:read")],
      [api_a],
      ts(1600),
    )
    == Ok([
      ScopeGrant(scope("items:read"), api_a),
      ScopeGrant(scope("openid"), issuer),
    ])

  // Re-approving an expired consent replaces stale permissions instead of reviving them.
  assert consent.record_approval(
      c,
      [scope("openid")],
      [],
      ts(1700),
      Some(ts(1700)),
    )
    == Error(consent.InvalidConsentTimestamp)
  let assert Ok(renewed) =
    consent.record_approval(
      c,
      [scope("openid"), scope("items:write")],
      [api_b],
      ts(1700),
      Some(ts(2300)),
    )
  assert consent.consent_expires_at(renewed) == Some(ts(2300))
  assert consent.should_skip_consent(
      renewed,
      [scope("items:write")],
      [api_b],
      ts(1800),
    )
    == Ok(True)
  assert consent.should_skip_consent(
      renewed,
      [scope("items:read")],
      [api_a],
      ts(1800),
    )
    == Ok(False)

  // Re-approving an expired consent with expires_at: None clears expiry while preserving granted_at.
  let assert Ok(renewed_forever) =
    consent.record_approval(c, [scope("openid")], [], ts(1700), None)
  assert consent.consent_expires_at(renewed_forever) == None
  assert consent.consent_granted_at(renewed_forever) == ts(1000)
  assert consent.consent_updated_at(renewed_forever) == ts(1700)
  assert consent.is_active_at(renewed_forever, ts(999_999)) == True
}

fn default_auth_ctx() -> grant.GrantAuthContext {
  let assert Ok(ctx) =
    grant.new_auth_context(
      sid: "sid-default",
      auth_time: ts(995),
      amr: ["pwd"],
      acr: Some("urn:mikoshi:aal1"),
    )
  ctx
}

pub fn grant_single_audience_resolution_test() {
  let issuer = uri("https://id.example.com")
  let api_a = uri("https://api-a.example.com")
  let api_b = uri("https://api-b.example.com")
  let auth_ctx = default_auth_ctx()

  // Auth context validates sid/amr/acr.
  assert grant.new_auth_context(
      sid: " ",
      auth_time: ts(995),
      amr: ["pwd"],
      acr: None,
    )
    == Error(grant.EmptyGrantSid)
  assert grant.new_auth_context(
      sid: "sid-1",
      auth_time: ts(995),
      amr: [""],
      acr: None,
    )
    == Error(grant.EmptyGrantAmr)
  assert grant.new_auth_context(
      sid: "sid-1",
      auth_time: ts(995),
      amr: ["pwd"],
      acr: Some("  "),
    )
    == Error(grant.EmptyGrantAcr)

  // Empty and offline_access-only scope lists rejected.
  assert grant.new(
      gid("g-empty"),
      sub("u1"),
      cid("c1"),
      sid("sess-1"),
      issuer,
      [],
      [],
      auth_ctx,
      ts(1000),
    )
    == Error(grant.EmptyScope)
  assert grant.new(
      gid("g-offline-only"),
      sub("u1"),
      cid("c1"),
      sid("sess-1"),
      issuer,
      [scope("offline_access")],
      [],
      auth_ctx,
      ts(1000),
    )
    == Error(grant.OfflineAccessRequiresPrimaryScope)

  // 0 external APIs -> falls back to issuer (self) resource when omitted.
  let assert Ok(self_only) =
    grant.new(
      id: gid("g-self"),
      subject: sub("u1"),
      client_id: cid("c1"),
      session_id: sid("sess-1"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("profile")],
      resources: [],
      auth_context: auth_ctx,
      created_at: ts(1000),
    )
  assert grant.grant_session_id(self_only) == sid("sess-1")
  assert grant.grant_sid(self_only) == "sid-default"
  assert grant.grant_auth_time(self_only) == ts(995)
  assert grant.grant_amr(self_only) == ["pwd"]
  assert grant.grant_acr(self_only) == Some("urn:mikoshi:aal1")
  assert grant.resolve_audience(self_only, None) == Ok(issuer)
  assert grant.resolve_audience(self_only, Some(issuer)) == Ok(issuer)
  assert grant.resolve_audience(self_only, Some(api_a))
    == Error(grant.ResourceNotGranted(api_a))

  // R-11: External resources require at least one API scope; self-resource is allowed.
  assert grant.new(
      id: gid("g-no-api"),
      subject: sub("u1"),
      client_id: cid("c1"),
      session_id: sid("sess-1"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("profile"), scope("offline_access")],
      resources: [api_a],
      auth_context: auth_ctx,
      created_at: ts(1000),
    )
    == Error(grant.ResourceRequiresApiScope)
  let assert Ok(_) =
    grant.new(
      id: gid("g-self-explicit"),
      subject: sub("u1"),
      client_id: cid("c1"),
      session_id: sid("sess-1"),
      issuer_resource: issuer,
      scopes: [scope("openid")],
      resources: [issuer],
      auth_context: auth_ctx,
      created_at: ts(1000),
    )

  // 1 external API -> auto-selected when omitted.
  let assert Ok(single_api) =
    grant.new(
      id: gid("g-one"),
      subject: sub("u1"),
      client_id: cid("c1"),
      session_id: sid("sess-1"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("items:read")],
      resources: [api_a],
      auth_context: auth_ctx,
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
      session_id: sid("sess-1"),
      issuer_resource: issuer,
      permissions: [],
      auth_context: auth_ctx,
      created_at: ts(1000),
      status: grant.GrantActive,
    )
    == Error(grant.EmptyScope)
  assert grant.from_stored(
      id: gid("g-offline-stored"),
      subject: sub("u1"),
      client_id: cid("c1"),
      session_id: sid("sess-1"),
      issuer_resource: issuer,
      permissions: [ScopeGrant(scope("offline_access"), issuer)],
      auth_context: auth_ctx,
      created_at: ts(1000),
      status: grant.GrantActive,
    )
    == Error(grant.OfflineAccessRequiresPrimaryScope)
  assert grant.from_stored(
      id: gid("g-bad-binding-stored"),
      subject: sub("u1"),
      client_id: cid("c1"),
      session_id: sid("sess-1"),
      issuer_resource: issuer,
      permissions: [ScopeGrant(scope("openid"), api_a)],
      auth_context: auth_ctx,
      created_at: ts(1000),
      status: grant.GrantActive,
    )
    == Error(grant.InvalidScopeResourceBinding)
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
      session_id: sid("sess-1"),
      issuer_resource: issuer,
      permissions: [
        ScopeGrant(scope("items:read"), api_a),
        ScopeGrant(scope("billing:read"), api_b),
      ],
      auth_context: auth_ctx,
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
      session_id: sid("sess-1"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("items:read")],
      resources: [api_a, api_b],
      auth_context: auth_ctx,
      created_at: ts(1000),
    )
  assert grant.granted_scopes(multi_api)
    == [scope("items:read"), scope("openid")]
  assert grant.resolve_audience(multi_api, None)
    == Error(grant.AmbiguousAudience([api_a, api_b]))
  assert grant.resolve_audience(multi_api, Some(api_b)) == Ok(api_b)

  // Revoked grant clamps clock-skewed revoked_at to created_at and preserves normal timestamps.
  let assert Ok(revoked_skew_pending) =
    grant.revoke(single_api, ts(999), grant.ReplayDetected)
  let #(revoked_skew, _) = unseal_revocation(revoked_skew_pending)
  assert grant.grant_status(revoked_skew)
    == grant.GrantRevoked(revoked_at: ts(1000), reason: grant.ReplayDetected)

  let assert Ok(revoked_pending) =
    grant.revoke(single_api, ts(1050), grant.ReplayDetected)
  let #(revoked, _) = unseal_revocation(revoked_pending)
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
  let cache = <<1:256>>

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
      rotation_salt: cache,
      requested_scopes: [scope("openid")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
    == Error(refresh.InvalidRotationTimestamp)
  assert refresh.mark_rotated(
      record: rt1,
      rotated_at: ts(1500),
      successor_id: rtid("rt-2"),
      rotation_salt: cache,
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
      rotation_salt: cache,
      requested_scopes: [scope("openid")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
    == Error(refresh.InvalidRotationTimestamp)
  assert refresh.mark_rotated(
      record: rt1,
      rotated_at: ts(1100),
      successor_id: rtid("rt-1"),
      rotation_salt: cache,
      requested_scopes: [scope("openid")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
    == Error(refresh.InvalidSuccessorId)
  assert refresh.mark_rotated(
      record: rt1,
      rotated_at: ts(1100),
      successor_id: rtid("rt-2"),
      rotation_salt: <<>>,
      requested_scopes: [scope("openid")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
    == Error(refresh.InvalidRotationSalt)
  assert refresh.mark_rotated(
      record: rt1,
      rotated_at: ts(1100),
      successor_id: rtid("rt-2"),
      rotation_salt: <<1:128>>,
      requested_scopes: [scope("openid")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
    == Error(refresh.InvalidRotationSalt)
  assert refresh.mark_rotated(
      record: rt1,
      rotated_at: ts(1100),
      successor_id: rtid("rt-2"),
      rotation_salt: cache,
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
      rotation_salt: cache,
      requested_scopes: [scope("items:read"), scope("openid")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )

  // Cannot rotate twice.
  assert refresh.mark_rotated(
      record: rt1_rotated,
      rotated_at: ts(1101),
      successor_id: rtid("rt-3"),
      rotation_salt: <<"x":utf8>>,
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
      rotation_salt: cache,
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
      rotation_salt: cache,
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
      rotation_salt: cache,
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
      rotation_salt: cache,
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

  // Revoked token is always rejected and preserves revocation metadata.
  let rt1_revoked =
    refresh.mark_revoked(rt1, ts(1101), refresh.RevokedByReplayDetection)
  assert refresh.evaluate_presentation(
      record: rt1_revoked,
      now: ts(1101),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: [scope("openid")],
      requested_resources: [],
      resolve_aud: fn() { Error("must_not_be_called") },
    )
    == Ok(refresh.RejectedRevoked)
  assert refresh.refresh_token_state(rt1_revoked)
    == refresh.Revoked(
      revoked_at: ts(1101),
      reason: refresh.RevokedByReplayDetection,
      prior_rotated_at: None,
      prior_successor_id: None,
    )
}

pub fn claims_profiles_and_validation_test() {
  let assert Ok(issuer) =
    mikoshi_kernel.new_issuer_uri("https://id.example.com")
  let api = uri("https://api.example.com")
  let auth_ctx = default_auth_ctx()

  assert claims.jwt_typ_header(claims.AccessTokenJwt) == "at+jwt"
  assert claims.jwt_typ_header(claims.IdTokenJwt) == "JWT"

  // All 25 protocol-reserved claims are rejected.
  let all_reserved = [
    "iss", "sub", "aud", "exp", "nbf", "iat", "jti", "azp", "scope", "client_id",
    "sid", "amr", "acr", "auth_time", "nonce", "at_hash", "c_hash", "s_hash",
    "cnf", "act", "may_act", "events", "sub_jwk", "_claim_names",
    "_claim_sources",
  ]
  list.each(all_reserved, fn(name) {
    let assert Ok(mat) =
      mikoshi_contracts.new_claim_material(
        1,
        dict.from_list([#(name, mikoshi_contracts.StringClaim("collision"))]),
      )
    assert claims.validate_login_reserved_claims(mat)
      == Error(claims.ReservedClaimCollision([name]))
    assert claims.validate_oidc_claim_material(mat)
      == Error(claims.ReservedClaimCollision([name]))
  })

  // Multiple reserved collisions return sorted keys.
  let assert Ok(bad_material) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("sub", mikoshi_contracts.StringClaim("attacker")),
        #("cnf", mikoshi_contracts.StringClaim("evil-cnf")),
        #("nonce", mikoshi_contracts.StringClaim("evil-nonce")),
        #("role", mikoshi_contracts.StringClaim("admin")),
      ]),
    )
  assert claims.validate_login_reserved_claims(bad_material)
    == Error(claims.ReservedClaimCollision(["cnf", "nonce", "sub"]))
  assert claims.validate_oidc_claim_material(bad_material)
    == Error(claims.ReservedClaimCollision(["cnf", "nonce", "sub"]))

  // Non-reserved custom claims pass validate_login_reserved_claims (allowing DI policies)
  // but fail the default OIDC §5.4 allowlist.
  let assert Ok(unmapped_material) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("email", mikoshi_contracts.StringClaim("alice@example.com")),
        #("is_admin", mikoshi_contracts.BoolClaim(True)),
        #("department", mikoshi_contracts.StringClaim("eng")),
      ]),
    )
  assert claims.validate_login_reserved_claims(unmapped_material) == Ok(Nil)
  assert claims.validate_oidc_claim_material(unmapped_material)
    == Error(claims.UnsupportedUserClaims(["department", "is_admin"]))

  // H-1: OIDC §5.1 / §5.1.1 value type checks (no nested object smuggling, no "false" strings, no NullClaim).
  let type_cases = [
    #(
      "email_verified",
      mikoshi_contracts.StringClaim("false"),
      claims.InvalidUserClaimValue("email_verified", "boolean"),
    ),
    #(
      "phone_number_verified",
      mikoshi_contracts.IntClaim(1),
      claims.InvalidUserClaimValue("phone_number_verified", "boolean"),
    ),
    #(
      "updated_at",
      mikoshi_contracts.StringClaim("2026-01-01"),
      claims.InvalidUserClaimValue("updated_at", "non-negative integer"),
    ),
    #(
      "updated_at",
      mikoshi_contracts.IntClaim(-1),
      claims.InvalidUserClaimValue("updated_at", "non-negative integer"),
    ),
    #(
      "name",
      mikoshi_contracts.ObjectClaim(
        dict.from_list([#("ssn", mikoshi_contracts.StringClaim("123"))]),
      ),
      claims.InvalidUserClaimValue("name", "string"),
    ),
    #(
      "email",
      mikoshi_contracts.NullClaim,
      claims.InvalidUserClaimValue("email", "string"),
    ),
  ]
  list.each(type_cases, fn(tc) {
    let #(key, bad_val, expected_err) = tc
    let assert Ok(mat) =
      mikoshi_contracts.new_claim_material(1, dict.from_list([#(key, bad_val)]))
    assert claims.validate_oidc_claim_material(mat) == Error(expected_err)
  })

  // Address claim validation enforces OIDC §5.1.1 object shape, all 6 keys, and string values.
  let assert Ok(bad_addr_type) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("address", mikoshi_contracts.StringClaim("123 Main St")),
      ]),
    )
  assert claims.validate_oidc_claim_material(bad_addr_type)
    == Error(claims.InvalidAddressClaim("address claim must be an object"))

  let assert Ok(bad_addr_field) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #(
          "address",
          mikoshi_contracts.ObjectClaim(
            dict.from_list([
              #("country", mikoshi_contracts.StringClaim("JP")),
              #("secret_code", mikoshi_contracts.StringClaim("x")),
            ]),
          ),
        ),
      ]),
    )
  assert claims.validate_oidc_claim_material(bad_addr_field)
    == Error(claims.InvalidAddressClaim(
      "unsupported address field: secret_code",
    ))

  let assert Ok(bad_addr_val) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #(
          "address",
          mikoshi_contracts.ObjectClaim(
            dict.from_list([
              #(
                "formatted",
                mikoshi_contracts.ObjectClaim(
                  dict.from_list([#("raw", mikoshi_contracts.StringClaim("x"))]),
                ),
              ),
            ]),
          ),
        ),
      ]),
    )
  assert claims.validate_oidc_claim_material(bad_addr_val)
    == Error(claims.InvalidAddressClaim(
      "address field must be string: formatted",
    ))

  // Human text with Unicode/spaces/newlines is preserved untrimmed.
  let valid_address =
    mikoshi_contracts.ObjectClaim(
      dict.from_list([
        #("formatted", mikoshi_contracts.StringClaim("東京都千代田区\n1-1-1")),
        #("street_address", mikoshi_contracts.StringClaim("1-1-1")),
        #("locality", mikoshi_contracts.StringClaim("千代田区")),
        #("region", mikoshi_contracts.StringClaim("東京都")),
        #("postal_code", mikoshi_contracts.StringClaim("100-0001")),
        #("country", mikoshi_contracts.StringClaim("JP")),
      ]),
    )

  // H-3b: Table-test all 19 OIDC §5.4 claims in isolated scope checks.
  let oidc_claims_table = [
    #("name", "profile", mikoshi_contracts.StringClaim(" Alice Tanaka ")),
    #("family_name", "profile", mikoshi_contracts.StringClaim("Tanaka")),
    #("given_name", "profile", mikoshi_contracts.StringClaim("Alice")),
    #("middle_name", "profile", mikoshi_contracts.StringClaim("M")),
    #("nickname", "profile", mikoshi_contracts.StringClaim("Ali")),
    #("preferred_username", "profile", mikoshi_contracts.StringClaim("alice")),
    #(
      "profile",
      "profile",
      mikoshi_contracts.StringClaim("https://example.com/alice"),
    ),
    #(
      "picture",
      "profile",
      mikoshi_contracts.StringClaim("https://example.com/alice.png"),
    ),
    #(
      "website",
      "profile",
      mikoshi_contracts.StringClaim("https://alice.example.com"),
    ),
    #("gender", "profile", mikoshi_contracts.StringClaim("female")),
    #("birthdate", "profile", mikoshi_contracts.StringClaim("2000-01-01")),
    #("zoneinfo", "profile", mikoshi_contracts.StringClaim("Asia/Tokyo")),
    #("locale", "profile", mikoshi_contracts.StringClaim("ja-JP")),
    #("updated_at", "profile", mikoshi_contracts.IntClaim(1_700_000_000)),
    #("email", "email", mikoshi_contracts.StringClaim("alice@example.com")),
    #("email_verified", "email", mikoshi_contracts.BoolClaim(True)),
    #("address", "address", valid_address),
    #(
      "phone_number",
      "phone",
      mikoshi_contracts.StringClaim("+81-90-0000-0000"),
    ),
    #("phone_number_verified", "phone", mikoshi_contracts.BoolClaim(False)),
  ]
  let assert Ok(full_material) =
    mikoshi_contracts.new_claim_material(
      1,
      oidc_claims_table
        |> list.map(fn(entry) { #(entry.0, entry.2) })
        |> dict.from_list,
    )
  assert claims.validate_oidc_claim_material(full_material) == Ok(Nil)

  let issuer_res = mikoshi_kernel.issuer_uri_to_resource_uri(issuer)
  let all_oidc_scopes = ["profile", "email", "address", "phone"]
  list.each(all_oidc_scopes, fn(granted_scope_name) {
    let assert Ok(g) =
      grant.new(
        id: gid("g-scope-" <> granted_scope_name),
        subject: sub("user-1"),
        client_id: cid("client-1"),
        session_id: sid("sess-1"),
        issuer_resource: issuer_res,
        scopes: [scope("openid"), scope(granted_scope_name)],
        resources: [],
        auth_context: auth_ctx,
        created_at: ts(1000),
      )
    let assert Ok(projected) =
      claims.project_oidc_id_token_claims(g, full_material)
    list.each(oidc_claims_table, fn(entry) {
      let #(claim_key, req_scope, expected_val) = entry
      case req_scope == granted_scope_name {
        True -> {
          assert dict.get(projected, claim_key) == Ok(expected_val)
        }
        False -> {
          assert dict.get(projected, claim_key) == Error(Nil)
        }
      }
    })
  })

  // AccessTokenClaims emits only RFC 9068 standard claims (no user PII, sid, nonce).
  let access_claims =
    claims.AccessTokenClaims(
      iss: issuer,
      sub: sub("user-1"),
      aud: api,
      iat: ts(1000),
      exp: ts(1300),
      jti: "jti-at-1",
      client_id: cid("client-1"),
      scopes: [scope("items:write"), scope("items:read"), scope("items:read")],
    )
  let assert Ok(at_map) = claims.build_access_token_claims(access_claims)
  assert dict.size(at_map) == 8
  assert dict.get(at_map, "iss")
    == Ok(mikoshi_contracts.StringClaim("https://id.example.com"))
  assert dict.get(at_map, "sub") == Ok(mikoshi_contracts.StringClaim("user-1"))
  assert dict.get(at_map, "aud")
    == Ok(mikoshi_contracts.StringClaim("https://api.example.com"))
  assert dict.get(at_map, "iat") == Ok(mikoshi_contracts.IntClaim(1000))
  assert dict.get(at_map, "exp") == Ok(mikoshi_contracts.IntClaim(1300))
  assert dict.get(at_map, "jti")
    == Ok(mikoshi_contracts.StringClaim("jti-at-1"))
  assert dict.get(at_map, "client_id")
    == Ok(mikoshi_contracts.StringClaim("client-1"))
  assert dict.get(at_map, "scope")
    == Ok(mikoshi_contracts.StringClaim("items:read items:write"))
  assert dict.get(at_map, "sid") == Error(Nil)
  assert dict.get(at_map, "nonce") == Error(Nil)
  assert dict.get(at_map, "email") == Error(Nil)

  assert claims.build_access_token_claims(
      claims.AccessTokenClaims(..access_claims, scopes: []),
    )
    == Error(claims.EmptyAccessTokenScope)
  assert claims.build_access_token_claims(
      claims.AccessTokenClaims(..access_claims, jti: "  "),
    )
    == Error(claims.EmptyJti)
  assert claims.build_access_token_claims(
      claims.AccessTokenClaims(..access_claims, exp: ts(1000)),
    )
    == Error(claims.InvalidTokenTimestamps)

  // IdTokenClaims derives auth context from Grant and enforces H-3a guards.
  let assert Ok(g_id) =
    grant.new(
      id: gid("g-id"),
      subject: sub("user-1"),
      client_id: cid("client-1"),
      session_id: sid("sess-1"),
      issuer_resource: issuer_res,
      scopes: [scope("openid"), scope("email")],
      resources: [],
      auth_context: auth_ctx,
      created_at: ts(1000),
    )
  let id_claims =
    claims.id_token_claims_from_grant(
      grant: g_id,
      iss: issuer,
      iat: ts(1000),
      exp: ts(1300),
      jti: "jti-id-1",
      nonce: Some("nonce-123"),
    )
  let assert Ok(email_claims) =
    claims.project_oidc_id_token_claims(g_id, full_material)
  assert claims.build_id_token_claims(id_claims, [scope("email")], email_claims)
    == Error(claims.MissingOpenidScope)
  assert claims.build_id_token_claims(
      claims.IdTokenClaims(..id_claims, jti: ""),
      [scope("openid")],
      dict.new(),
    )
    == Error(claims.EmptyJti)
  assert claims.build_id_token_claims(
      claims.IdTokenClaims(..id_claims, exp: ts(1000)),
      [scope("openid")],
      dict.new(),
    )
    == Error(claims.InvalidTokenTimestamps)
  assert claims.build_id_token_claims(
      claims.IdTokenClaims(..id_claims, sid: Some("")),
      [scope("openid")],
      dict.new(),
    )
    == Error(claims.InvalidIdTokenClaim("sid"))
  assert claims.build_id_token_claims(
      claims.IdTokenClaims(..id_claims, acr: Some("  ")),
      [scope("openid")],
      dict.new(),
    )
    == Error(claims.InvalidIdTokenClaim("acr"))
  assert claims.build_id_token_claims(
      claims.IdTokenClaims(..id_claims, amr: ["pwd", ""]),
      [scope("openid")],
      dict.new(),
    )
    == Error(claims.InvalidIdTokenClaim("amr"))
  assert claims.build_id_token_claims(
      claims.IdTokenClaims(..id_claims, nonce: Some("   ")),
      [scope("openid")],
      dict.new(),
    )
    == Error(claims.InvalidIdTokenClaim("nonce"))
  assert claims.build_id_token_claims(
      id_claims,
      [scope("openid")],
      dict.from_list([#("cnf", mikoshi_contracts.StringClaim("evil"))]),
    )
    == Error(claims.ReservedClaimCollision(["cnf"]))
  assert claims.build_id_token_claims(
      id_claims,
      [scope("openid")],
      dict.from_list([#("tenant_id", mikoshi_contracts.NullClaim)]),
    )
    == Error(claims.InvalidUserClaimValue("tenant_id", "non-null claim value"))

  let assert Ok(id_email_only) =
    claims.build_id_token_claims(
      id_claims,
      grant.granted_scopes(g_id),
      email_claims,
    )
  assert dict.get(id_email_only, "aud")
    == Ok(mikoshi_contracts.StringClaim("client-1"))
  assert dict.get(id_email_only, "auth_time")
    == Ok(mikoshi_contracts.IntClaim(995))
  assert dict.get(id_email_only, "amr")
    == Ok(mikoshi_contracts.ListClaim([mikoshi_contracts.StringClaim("pwd")]))
  assert dict.get(id_email_only, "acr")
    == Ok(mikoshi_contracts.StringClaim("urn:mikoshi:aal1"))
  assert dict.get(id_email_only, "sid")
    == Ok(mikoshi_contracts.StringClaim("sid-default"))
  assert dict.get(id_email_only, "nonce")
    == Ok(mikoshi_contracts.StringClaim("nonce-123"))
  assert dict.get(id_email_only, "scope") == Error(Nil)
  assert dict.get(id_email_only, "client_id") == Error(Nil)
  assert dict.get(id_email_only, "email")
    == Ok(mikoshi_contracts.StringClaim("alice@example.com"))
  assert dict.get(id_email_only, "email_verified")
    == Ok(mikoshi_contracts.BoolClaim(True))
  assert dict.get(id_email_only, "name") == Error(Nil)
}

pub fn scopes_for_audience_isolates_issuer_and_api_scopes_test() {
  let issuer = uri("https://id.example.com")
  let api_a = uri("https://api-a.example.com")
  let api_b = uri("https://api-b.example.com")
  let auth_ctx = default_auth_ctx()
  let assert Ok(g) =
    grant.from_stored(
      id: gid("g-aud-iso"),
      subject: sub("user-1"),
      client_id: cid("client-1"),
      session_id: sid("sess-1"),
      issuer_resource: issuer,
      permissions: [
        ScopeGrant(scope("openid"), issuer),
        ScopeGrant(scope("offline_access"), issuer),
        ScopeGrant(scope("items:read"), api_a),
        ScopeGrant(scope("billing:read"), api_b),
      ],
      auth_context: auth_ctx,
      created_at: ts(1000),
      status: grant.GrantActive,
    )

  let all = grant.granted_scopes(g)
  assert grant.scopes_for_audience(g, all, api_a) == [scope("items:read")]
  assert grant.scopes_for_audience(g, all, api_b) == [scope("billing:read")]
  assert grant.scopes_for_audience(g, all, issuer) == [scope("openid")]
  // Deduplicates, sorts, and excludes offline_access.
  assert grant.scopes_for_audience(
      g,
      [scope("openid"), scope("offline_access"), scope("openid")],
      issuer,
    )
    == [scope("openid")]

  // H-2b: Pure OAuth grant [items:read, offline_access] on [api_a] cannot resolve issuer as an audience.
  let assert Ok(oauth_only) =
    grant.new(
      id: gid("g-oauth-only"),
      subject: sub("user-1"),
      client_id: cid("client-1"),
      session_id: sid("sess-1"),
      issuer_resource: issuer,
      scopes: [scope("items:read"), scope("offline_access")],
      resources: [api_a],
      auth_context: auth_ctx,
      created_at: ts(1000),
    )
  assert grant.resolve_audience(oauth_only, Some(issuer))
    == Error(grant.ResourceNotGranted(issuer))
  assert grant.resolve_audience(oauth_only, Some(api_a)) == Ok(api_a)
}

pub fn review_hardening_bit_size_and_auth_time_test() {
  let issuer = uri("https://id.example.com")
  let api_a = uri("https://api-a.example.com")

  // Non-byte-aligned 249-bit salt is rejected in mark_rotated and from_stored.
  let assert Ok(rt1) =
    refresh.new(
      id: rtid("rt-249"),
      grant_id: gid("g-249"),
      token_hash: hash(11),
      issued_at: ts(1000),
      idle_ttl_seconds: 500,
      absolute_expires_at: ts(2000),
    )
  assert refresh.mark_rotated(
      record: rt1,
      rotated_at: ts(1100),
      successor_id: rtid("rt-250"),
      rotation_salt: <<0:249>>,
      requested_scopes: [scope("openid")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
    == Error(refresh.InvalidRotationSalt)
  assert refresh.from_stored(
      id: rtid("rt-249"),
      grant_id: gid("g-249"),
      token_hash: hash(11),
      issued_at: ts(1000),
      idle_expires_at: ts(1500),
      absolute_expires_at: ts(2000),
      state: refresh.Rotated(
        rotated_at: ts(1100),
        successor_id: rtid("rt-250"),
        rotation_salt: Some(<<0:249>>),
        requested_scopes: [scope("openid")],
        requested_resources: [api_a],
        resolved_aud: api_a,
      ),
    )
    == Error(refresh.InvalidRotationSalt)

  // Grant rejects epoch 0 auth_time and auth_time > created_at.
  assert grant.new_auth_context(
      sid: "sid-zero",
      auth_time: ts(0),
      amr: ["pwd"],
      acr: None,
    )
    == Error(grant.InvalidGrantTimestamps)
  let assert Ok(future_ctx) =
    grant.new_auth_context(
      sid: "sid-fut",
      auth_time: ts(1005),
      amr: ["pwd"],
      acr: None,
    )
  assert grant.new(
      id: gid("g-fut"),
      subject: sub("user-1"),
      client_id: cid("client-1"),
      session_id: sid("sess-1"),
      issuer_resource: issuer,
      scopes: [scope("openid")],
      resources: [],
      auth_context: future_ctx,
      created_at: ts(1000),
    )
    == Error(grant.InvalidGrantTimestamps)
  assert grant.from_stored(
      id: gid("g-fut"),
      subject: sub("user-1"),
      client_id: cid("client-1"),
      session_id: sid("sess-1"),
      issuer_resource: issuer,
      permissions: [ScopeGrant(scope("openid"), issuer)],
      auth_context: future_ctx,
      created_at: ts(1000),
      status: grant.GrantActive,
    )
    == Error(grant.InvalidGrantTimestamps)

  // ID token claim builder rejects auth_time == 0 and auth_time > iat.
  let assert Ok(iss) = mikoshi_kernel.new_issuer_uri("https://id.example.com")
  let bad_zero_id =
    claims.IdTokenClaims(
      iss: iss,
      sub: sub("user-1"),
      aud: cid("client-1"),
      iat: ts(1000),
      exp: ts(1300),
      jti: "jti-1",
      auth_time: ts(0),
      amr: [],
      acr: None,
      sid: None,
      nonce: None,
    )
  assert claims.build_id_token_claims(
      bad_zero_id,
      [scope("openid")],
      dict.new(),
    )
    == Error(claims.InvalidTokenTimestamps)
  let bad_future_id = claims.IdTokenClaims(..bad_zero_id, auth_time: ts(1001))
  assert claims.build_id_token_claims(
      bad_future_id,
      [scope("openid")],
      dict.new(),
    )
    == Error(claims.InvalidTokenTimestamps)
}

pub fn stage5_hydration_and_revocation_history_test() {
  let issuer = uri("https://id.example.com")
  let api_a = uri("https://api-a.example.com")
  let auth_ctx = default_auth_ctx()

  // Consent round-trip hydration.
  let assert Ok(c) =
    consent.new(
      subject: sub("user-h"),
      client_id: cid("client-h"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("items:read")],
      resources: [api_a],
      granted_at: ts(1000),
      expires_at: Some(ts(2000)),
    )
  let assert Ok(c_hydrated) =
    consent.from_stored(
      subject: consent.consent_subject(c),
      client_id: consent.consent_client_id(c),
      issuer_resource: consent.consent_issuer_resource(c),
      permissions: consent.consent_permissions(c),
      granted_at: consent.consent_granted_at(c),
      updated_at: consent.consent_updated_at(c),
      expires_at: consent.consent_expires_at(c),
    )
  assert c_hydrated == c

  // Grant round-trip hydration (Active & Revoked, preserving session_id).
  let assert Ok(g) =
    grant.new(
      id: gid("g-h"),
      subject: sub("user-h"),
      client_id: cid("client-h"),
      session_id: sid("sess-h"),
      issuer_resource: issuer,
      scopes: [scope("openid"), scope("items:read"), scope("offline_access")],
      resources: [api_a],
      auth_context: auth_ctx,
      created_at: ts(1000),
    )
  let assert Ok(g_hydrated) =
    grant.from_stored(
      id: grant.grant_id(g),
      subject: grant.grant_subject(g),
      client_id: grant.grant_client_id(g),
      session_id: grant.grant_session_id(g),
      issuer_resource: grant.grant_issuer_resource(g),
      permissions: grant.grant_permissions(g),
      auth_context: grant.grant_auth_context(g),
      created_at: grant.grant_created_at(g),
      status: grant.grant_status(g),
    )
  assert g_hydrated == g

  let assert Ok(g_revoked_pending) =
    grant.revoke(g, ts(1050), grant.SessionTerminated)
  let #(g_revoked, _) = unseal_revocation(g_revoked_pending)
  let assert Ok(g_revoked_hydrated) =
    grant.from_stored(
      id: grant.grant_id(g_revoked),
      subject: grant.grant_subject(g_revoked),
      client_id: grant.grant_client_id(g_revoked),
      session_id: grant.grant_session_id(g_revoked),
      issuer_resource: grant.grant_issuer_resource(g_revoked),
      permissions: grant.grant_permissions(g_revoked),
      auth_context: grant.grant_auth_context(g_revoked),
      created_at: grant.grant_created_at(g_revoked),
      status: grant.grant_status(g_revoked),
    )
  assert g_revoked_hydrated == g_revoked

  // RefreshTokenRecord round-trip hydration across Unused, Rotated, and Revoked (from Unused & Rotated).
  let salt = <<7:256>>
  let assert Ok(rt_unused) =
    refresh.new(
      id: rtid("rt-h-1"),
      grant_id: gid("g-h"),
      token_hash: hash(21),
      issued_at: ts(1000),
      idle_ttl_seconds: 600,
      absolute_expires_at: ts(2000),
    )
  let assert Ok(rt_rotated) =
    refresh.mark_rotated(
      record: rt_unused,
      rotated_at: ts(1100),
      successor_id: rtid("rt-h-2"),
      rotation_salt: salt,
      requested_scopes: [scope("openid"), scope("items:read")],
      requested_resources: [api_a],
      resolved_aud: api_a,
    )
  let rt_revoked_from_rotated =
    refresh.mark_revoked(
      rt_rotated,
      ts(1050),
      refresh.RevokedBySessionTermination,
    )
  assert refresh.refresh_token_state(rt_revoked_from_rotated)
    == refresh.Revoked(
      revoked_at: ts(1100),
      reason: refresh.RevokedBySessionTermination,
      prior_rotated_at: Some(ts(1100)),
      prior_successor_id: Some(rtid("rt-h-2")),
    )
  // Double mark_revoked preserves the first revocation record unchanged.
  assert refresh.mark_revoked(
      rt_revoked_from_rotated,
      ts(1500),
      refresh.RevokedByAdmin,
    )
    == rt_revoked_from_rotated

  list.each([rt_unused, rt_rotated, rt_revoked_from_rotated], fn(rec) {
    let assert Ok(hydrated) =
      refresh.from_stored(
        id: refresh.refresh_token_id(rec),
        grant_id: refresh.refresh_token_grant_id(rec),
        token_hash: refresh.refresh_token_hash(rec),
        issued_at: refresh.refresh_token_issued_at(rec),
        idle_expires_at: refresh.refresh_token_idle_expires_at(rec),
        absolute_expires_at: refresh.refresh_token_absolute_expires_at(rec),
        state: refresh.refresh_token_state(rec),
      )
    assert hydrated == rec
  })

  // Invalid Revoked metadata rejected on hydration.
  assert refresh.from_stored(
      id: rtid("rt-bad-rev"),
      grant_id: gid("g-h"),
      token_hash: hash(22),
      issued_at: ts(1000),
      idle_expires_at: ts(1600),
      absolute_expires_at: ts(2000),
      state: refresh.Revoked(
        revoked_at: ts(1100),
        reason: refresh.RevokedByAdmin,
        prior_rotated_at: Some(ts(1050)),
        prior_successor_id: None,
      ),
    )
    == Error(refresh.InvalidRotationState)
  assert refresh.from_stored(
      id: rtid("rt-bad-rev"),
      grant_id: gid("g-h"),
      token_hash: hash(22),
      issued_at: ts(1000),
      idle_expires_at: ts(1600),
      absolute_expires_at: ts(2000),
      state: refresh.Revoked(
        revoked_at: ts(999),
        reason: refresh.RevokedByAdmin,
        prior_rotated_at: None,
        prior_successor_id: None,
      ),
    )
    == Error(refresh.InvalidRotationTimestamp)
  assert refresh.from_stored(
      id: rtid("rt-bad-rev"),
      grant_id: gid("g-h"),
      token_hash: hash(22),
      issued_at: ts(1000),
      idle_expires_at: ts(1600),
      absolute_expires_at: ts(2000),
      state: refresh.Revoked(
        revoked_at: ts(1100),
        reason: refresh.RevokedByAdmin,
        prior_rotated_at: Some(ts(1050)),
        prior_successor_id: Some(rtid("rt-bad-rev")),
      ),
    )
    == Error(refresh.InvalidSuccessorId)
  assert refresh.from_stored(
      id: rtid("rt-bad-rev"),
      grant_id: gid("g-h"),
      token_hash: hash(22),
      issued_at: ts(1000),
      idle_expires_at: ts(1600),
      absolute_expires_at: ts(2000),
      state: refresh.Revoked(
        revoked_at: ts(1700),
        reason: refresh.RevokedByAdmin,
        prior_rotated_at: Some(ts(1600)),
        prior_successor_id: Some(rtid("rt-succ")),
      ),
    )
    == Error(refresh.InvalidRotationTimestamp)
}

pub fn stage6b_refresh_grace_window_and_salt_scrub_test() {
  let assert Ok(rt1) =
    refresh.new(
      id: rtid("rt-s6b-1"),
      grant_id: gid("g-s6b"),
      token_hash: hash(41),
      issued_at: ts(1000),
      idle_ttl_seconds: 600,
      absolute_expires_at: ts(2000),
    )
  let salt = <<1:256>>
  let api = uri("https://api.example.com")
  let scopes = [scope("openid"), scope("offline_access")]
  let assert Ok(rotated) =
    refresh.mark_rotated(
      rt1,
      ts(1010),
      rtid("rt-s6b-2"),
      salt,
      scopes,
      [api],
      api,
    )
  // grace_seconds = 0 disables grace retries immediately.
  assert refresh.evaluate_presentation_with_grace(
      record: rotated,
      now: ts(1010),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: scopes,
      requested_resources: [api],
      grace_seconds: 0,
      resolve_aud: fn() { Ok(api) },
    )
    == Ok(refresh.CompromisedReplayDetected(
      grant_id: gid("g-s6b"),
      reason: "refresh token replayed outside 0s grace period",
    ))

  // grace_seconds = 30 accepts +25s and flags replay at +31s.
  assert refresh.evaluate_presentation_with_grace(
      record: rotated,
      now: ts(1035),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: scopes,
      requested_resources: [api],
      grace_seconds: 30,
      resolve_aud: fn() { Ok(api) },
    )
    == Ok(refresh.ReplayWithinGrace(
      successor_id: rtid("rt-s6b-2"),
      rotation_salt: salt,
      resolved_aud: api,
    ))
  assert refresh.evaluate_presentation_with_grace(
      record: rotated,
      now: ts(1041),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: scopes,
      requested_resources: [api],
      grace_seconds: 30,
      resolve_aud: fn() { Ok(api) },
    )
    == Ok(refresh.CompromisedReplayDetected(
      grant_id: gid("g-s6b"),
      reason: "refresh token replayed outside 30s grace period",
    ))

  // grace_seconds > 60 is clamped to max_grace_period_seconds (60s).
  assert refresh.evaluate_presentation_with_grace(
      record: rotated,
      now: ts(1070),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: scopes,
      requested_resources: [api],
      grace_seconds: 999,
      resolve_aud: fn() { Ok(api) },
    )
    == Ok(refresh.ReplayWithinGrace(
      successor_id: rtid("rt-s6b-2"),
      rotation_salt: salt,
      resolved_aud: api,
    ))
  assert refresh.evaluate_presentation_with_grace(
      record: rotated,
      now: ts(1071),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: scopes,
      requested_resources: [api],
      grace_seconds: 999,
      resolve_aud: fn() { Ok(api) },
    )
    == Ok(refresh.CompromisedReplayDetected(
      grant_id: gid("g-s6b"),
      reason: "refresh token replayed outside 60s grace period",
    ))

  // Negative grace_seconds is clamped to 0.
  assert refresh.evaluate_presentation_with_grace(
      record: rotated,
      now: ts(1010),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: scopes,
      requested_resources: [api],
      grace_seconds: -5,
      resolve_aud: fn() { Ok(api) },
    )
    == Ok(refresh.CompromisedReplayDetected(
      grant_id: gid("g-s6b"),
      reason: "refresh token replayed outside 0s grace period",
    ))

  // Scrubbing rotation_salt clears it to None, hydrates cleanly, and fails closed on replay.
  let scrubbed = refresh.clear_rotation_salt(rotated)
  assert refresh.refresh_token_state(scrubbed)
    == refresh.Rotated(
      rotated_at: ts(1010),
      successor_id: rtid("rt-s6b-2"),
      rotation_salt: None,
      requested_scopes: [scope("offline_access"), scope("openid")],
      requested_resources: [api],
      resolved_aud: api,
    )
  let assert Ok(rehydrated) =
    refresh.from_stored(
      id: rtid("rt-s6b-1"),
      grant_id: gid("g-s6b"),
      token_hash: hash(41),
      issued_at: ts(1000),
      idle_expires_at: ts(1600),
      absolute_expires_at: ts(2000),
      state: refresh.refresh_token_state(scrubbed),
    )
  assert refresh.evaluate_presentation_with_grace(
      record: rehydrated,
      now: ts(1012),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: scopes,
      requested_resources: [api],
      grace_seconds: 30,
      resolve_aud: fn() { Ok(api) },
    )
    == Ok(refresh.CompromisedReplayDetected(
      grant_id: gid("g-s6b"),
      reason: "refresh token rotation salt already scrubbed",
    ))

  // With grace_seconds = 0, negative clock skew (-3s and -10s) must still detect replay
  // rather than returning GraceClockSkew.
  assert refresh.evaluate_presentation_with_grace(
      record: rotated,
      now: ts(1007),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: scopes,
      requested_resources: [api],
      grace_seconds: 0,
      resolve_aud: fn() { Ok(api) },
    )
    == Ok(refresh.CompromisedReplayDetected(
      grant_id: gid("g-s6b"),
      reason: "refresh token replayed outside 0s grace period",
    ))
  assert refresh.evaluate_presentation_with_grace(
      record: rotated,
      now: ts(1000),
      successor_status: refresh.SuccessorUnused,
      requested_scopes: scopes,
      requested_resources: [api],
      grace_seconds: 0,
      resolve_aud: fn() { Ok(api) },
    )
    == Ok(refresh.CompromisedReplayDetected(
      grant_id: gid("g-s6b"),
      reason: "refresh token replayed outside 0s grace period",
    ))

  // With grace_seconds = 30 and -10s skew, SuccessorRevoked / SuccessorMissing must not
  // be masked as GraceClockSkew.
  assert refresh.evaluate_presentation_with_grace(
      record: rotated,
      now: ts(1000),
      successor_status: refresh.SuccessorRevoked,
      requested_scopes: scopes,
      requested_resources: [api],
      grace_seconds: 30,
      resolve_aud: fn() { Ok(api) },
    )
    == Ok(refresh.RejectedRevoked)
  assert refresh.evaluate_presentation_with_grace(
      record: rotated,
      now: ts(1000),
      successor_status: refresh.SuccessorMissing,
      requested_scopes: scopes,
      requested_resources: [api],
      grace_seconds: 30,
      resolve_aud: fn() { Ok(api) },
    )
    == Ok(refresh.RejectedSuccessorMissing)
}

pub fn stage6b_logout_token_claims_test() {
  let assert Ok(issuer) =
    mikoshi_kernel.new_issuer_uri("https://id.example.com")
  assert claims.jwt_typ_header(claims.LogoutTokenJwt) == "logout+jwt"

  let expected_events =
    mikoshi_contracts.ObjectClaim(
      dict.from_list([
        #(
          claims.backchannel_logout_event_uri,
          mikoshi_contracts.ObjectClaim(dict.new()),
        ),
      ]),
    )

  // Both sub and sid present, no nonce.
  let assert Ok(both) =
    claims.build_logout_token_claims(claims.LogoutTokenClaims(
      iss: issuer,
      sub: Some(sub("user-bcl")),
      aud: cid("conf-app"),
      iat: ts(1000),
      exp: ts(1120),
      jti: "jti-logout-1",
      sid: Some("sid-public-1"),
    ))
  assert dict.get(both, "sub") == Ok(mikoshi_contracts.StringClaim("user-bcl"))
  assert dict.get(both, "sid")
    == Ok(mikoshi_contracts.StringClaim("sid-public-1"))
  assert dict.get(both, "events") == Ok(expected_events)
  assert dict.get(both, "nonce") == Error(Nil)

  // sub-only and sid-only are both valid.
  let assert Ok(sub_only) =
    claims.build_logout_token_claims(claims.LogoutTokenClaims(
      iss: issuer,
      sub: Some(sub("user-bcl")),
      aud: cid("conf-app"),
      iat: ts(1000),
      exp: ts(1120),
      jti: "jti-logout-2",
      sid: None,
    ))
  assert dict.get(sub_only, "sid") == Error(Nil)
  assert dict.get(sub_only, "sub")
    == Ok(mikoshi_contracts.StringClaim("user-bcl"))

  let assert Ok(sid_only) =
    claims.build_logout_token_claims(claims.LogoutTokenClaims(
      iss: issuer,
      sub: None,
      aud: cid("conf-app"),
      iat: ts(1000),
      exp: ts(1120),
      jti: "jti-logout-3",
      sid: Some("sid-public-3"),
    ))
  assert dict.get(sid_only, "sub") == Error(Nil)
  assert dict.get(sid_only, "sid")
    == Ok(mikoshi_contracts.StringClaim("sid-public-3"))

  // Missing both sub and sid is rejected.
  assert claims.build_logout_token_claims(claims.LogoutTokenClaims(
      iss: issuer,
      sub: None,
      aud: cid("conf-app"),
      iat: ts(1000),
      exp: ts(1120),
      jti: "jti-logout-4",
      sid: None,
    ))
    == Error(claims.MissingLogoutSubjectAndSid)

  // Empty/whitespace jti, invalid timestamps, and padded sid are rejected.
  assert claims.build_logout_token_claims(claims.LogoutTokenClaims(
      iss: issuer,
      sub: Some(sub("user-bcl")),
      aud: cid("conf-app"),
      iat: ts(1000),
      exp: ts(1120),
      jti: "  ",
      sid: None,
    ))
    == Error(claims.EmptyJti)
  assert claims.build_logout_token_claims(claims.LogoutTokenClaims(
      iss: issuer,
      sub: Some(sub("user-bcl")),
      aud: cid("conf-app"),
      iat: ts(1000),
      exp: ts(1000),
      jti: "jti-logout-5",
      sid: None,
    ))
    == Error(claims.InvalidTokenTimestamps)
  assert claims.build_logout_token_claims(claims.LogoutTokenClaims(
      iss: issuer,
      sub: None,
      aud: cid("conf-app"),
      iat: ts(1000),
      exp: ts(1120),
      jti: "jti-logout-6",
      sid: Some(" sid-pad "),
    ))
    == Error(claims.InvalidIdTokenClaim("sid"))
}

pub fn fulfill_revocations_enforces_two_pass_grant_then_refresh_order_test() {
  let issuer = uri("https://id.example.com")
  let assert Ok(auth_ctx) =
    grant.new_auth_context(
      sid: "sid-ord",
      auth_time: ts(990),
      amr: ["pwd"],
      acr: None,
    )
  let assert Ok(g1) =
    grant.new(
      id: gid("g-ord-1"),
      subject: sub("u-ord"),
      client_id: cid("c-ord"),
      session_id: sid("s-ord"),
      issuer_resource: issuer,
      scopes: [scope("openid")],
      resources: [],
      auth_context: auth_ctx,
      created_at: ts(1000),
    )
  let assert Ok(g2) =
    grant.new(
      id: gid("g-ord-2"),
      subject: sub("u-ord"),
      client_id: cid("c-ord"),
      session_id: sid("s-ord"),
      issuer_resource: issuer,
      scopes: [scope("openid")],
      resources: [],
      auth_context: auth_ctx,
      created_at: ts(1000),
    )
  let assert Ok(p1) = grant.revoke(g1, ts(1050), grant.AdminRevoked)
  let assert Ok(p2) = grant.revoke(g2, ts(1050), grant.AdminRevoked)

  // Pass 1 failure on the second grant short-circuits Pass 2 completely.
  assert grant.fulfill_revocations(
      [p1, p2],
      persist_grant: fn(g) {
        case grant.grant_id(g) == gid("g-ord-2") {
          True -> Error("persist_g2_failed")
          False -> Ok(Nil)
        }
      },
      revoke_refresh_tokens: fn(_) { Error("cascade_should_not_run") },
    )
    == Error("persist_g2_failed")

  // When Pass 1 succeeds for both grants, Pass 2 receives both IDs in order.
  let assert Ok(#(revoked_grants, cascaded_ids)) =
    grant.fulfill_revocations(
      [p1, p2],
      persist_grant: fn(_) { Ok(Nil) },
      revoke_refresh_tokens: fn(ids) { Ok(ids) },
    )
  assert list.map(revoked_grants, grant.grant_id)
    == [gid("g-ord-1"), gid("g-ord-2")]
  assert cascaded_ids == [gid("g-ord-1"), gid("g-ord-2")]
}
