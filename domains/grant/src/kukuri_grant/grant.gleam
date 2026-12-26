import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import kukuri_grant/internal/scope_math
import kukuri_grant/scope.{type ScopeGrant, ScopeGrant}
import mikoshi_kernel.{
  type ClientId, type GrantId, type ResourceUri, type Scope, type SessionId,
  type Subject, type Timestamp,
}

pub type GrantRevocationReason {
  UserRevoked
  ReplayDetected
  CodeReuseDetected
  AdminRevoked
  SessionTerminated
}

pub type GrantStatus {
  GrantActive
  GrantRevoked(revoked_at: Timestamp, reason: GrantRevocationReason)
}

pub type GrantError {
  EmptyScope
  OfflineAccessRequiresPrimaryScope
  InvalidScopeResourceBinding
  ResourceRequiresApiScope
  EmptyGrantSid
  EmptyGrantAmr
  EmptyGrantAcr
  GrantAlreadyRevoked(GrantId)
  GrantIsRevoked(GrantId)
  ResourceNotGranted(ResourceUri)
  AmbiguousAudience(List(ResourceUri))
  InvalidGrantTimestamps
}

/// Authentication context captured when a `Grant` is issued.
pub opaque type GrantAuthContext {
  GrantAuthContext(
    sid: String,
    auth_time: Timestamp,
    amr: List(String),
    acr: Option(String),
  )
}

pub opaque type Grant {
  Grant(
    id: GrantId,
    subject: Subject,
    client_id: ClientId,
    session_id: SessionId,
    issuer_resource: ResourceUri,
    permissions: List(ScopeGrant),
    auth_context: GrantAuthContext,
    created_at: Timestamp,
    status: GrantStatus,
  )
}

pub fn new_auth_context(
  sid sid: String,
  auth_time auth_time: Timestamp,
  amr amr: List(String),
  acr acr: Option(String),
) -> Result(GrantAuthContext, GrantError) {
  use _ <- result.try(case mikoshi_kernel.timestamp_to_unix_seconds(auth_time) {
    0 -> Error(InvalidGrantTimestamps)
    _ -> Ok(Nil)
  })
  use _ <- result.try(case sid != "" && string.trim(sid) == sid {
    True -> Ok(Nil)
    False -> Error(EmptyGrantSid)
  })
  use _ <- result.try(
    list.try_each(amr, fn(entry) {
      case entry != "" && string.trim(entry) == entry {
        True -> Ok(Nil)
        False -> Error(EmptyGrantAmr)
      }
    }),
  )
  use _ <- result.try(case acr {
    None -> Ok(Nil)
    Some(value) ->
      case value != "" && string.trim(value) == value {
        True -> Ok(Nil)
        False -> Error(EmptyGrantAcr)
      }
  })
  Ok(GrantAuthContext(sid: sid, auth_time: auth_time, amr: amr, acr: acr))
}

pub fn auth_context_sid(ctx: GrantAuthContext) -> String {
  ctx.sid
}

pub fn auth_context_auth_time(ctx: GrantAuthContext) -> Timestamp {
  ctx.auth_time
}

pub fn auth_context_amr(ctx: GrantAuthContext) -> List(String) {
  ctx.amr
}

pub fn auth_context_acr(ctx: GrantAuthContext) -> Option(String) {
  ctx.acr
}

pub fn new(
  id id: GrantId,
  subject subject: Subject,
  client_id client_id: ClientId,
  session_id session_id: SessionId,
  issuer_resource issuer_resource: ResourceUri,
  scopes scopes: List(Scope),
  resources resources: List(ResourceUri),
  auth_context auth_context: GrantAuthContext,
  created_at created_at: Timestamp,
) -> Result(Grant, GrantError) {
  use clean_scopes <- result.try(normalize_scopes(scopes))
  use _ <- result.try(case scope_math.has_non_offline_scope(clean_scopes) {
    True -> Ok(Nil)
    False -> Error(OfflineAccessRequiresPrimaryScope)
  })
  let has_external_resource =
    list.any(resources, fn(r) { r != issuer_resource })
  use _ <- result.try(
    case has_external_resource && !scope_math.has_api_scope(clean_scopes) {
      True -> Error(ResourceRequiresApiScope)
      False -> Ok(Nil)
    },
  )
  use _ <- result.try(
    case mikoshi_kernel.timestamp_is_after(auth_context.auth_time, created_at) {
      True -> Error(InvalidGrantTimestamps)
      False -> Ok(Nil)
    },
  )
  let permissions =
    scope_math.expand_permissions(issuer_resource, clean_scopes, resources)
  Ok(Grant(
    id: id,
    subject: subject,
    client_id: client_id,
    session_id: session_id,
    issuer_resource: issuer_resource,
    permissions: permissions,
    auth_context: auth_context,
    created_at: created_at,
    status: GrantActive,
  ))
}

pub fn from_stored(
  id id: GrantId,
  subject subject: Subject,
  client_id client_id: ClientId,
  session_id session_id: SessionId,
  issuer_resource issuer_resource: ResourceUri,
  permissions permissions: List(ScopeGrant),
  auth_context auth_context: GrantAuthContext,
  created_at created_at: Timestamp,
  status status: GrantStatus,
) -> Result(Grant, GrantError) {
  use _ <- result.try(
    scope_math.validate_stored_permissions(issuer_resource, permissions)
    |> result.map_error(fn(err) {
      case err {
        scope_math.EmptyStoredPermissions -> EmptyScope
        scope_math.OfflineOnlyStoredPermissions ->
          OfflineAccessRequiresPrimaryScope
        scope_math.InvalidStoredScopeResourceBinding ->
          InvalidScopeResourceBinding
      }
    }),
  )
  use _ <- result.try(
    case mikoshi_kernel.timestamp_is_after(auth_context.auth_time, created_at) {
      True -> Error(InvalidGrantTimestamps)
      False -> Ok(Nil)
    },
  )
  use _ <- result.try(case status {
    GrantActive -> Ok(Nil)
    GrantRevoked(revoked_at:, ..) ->
      case mikoshi_kernel.timestamp_is_before(revoked_at, created_at) {
        True -> Error(InvalidGrantTimestamps)
        False -> Ok(Nil)
      }
  })
  Ok(Grant(
    id: id,
    subject: subject,
    client_id: client_id,
    session_id: session_id,
    issuer_resource: issuer_resource,
    permissions: scope_math.sort_and_dedupe(permissions),
    auth_context: auth_context,
    created_at: created_at,
    status: status,
  ))
}

/// Sealed post-state of `revoke`: callers cannot persist or inspect the revoked
/// `Grant` without cascading revocation to its refresh tokens via
/// `fulfill_revocation` / `fulfill_revocations`.
pub opaque type PendingGrantRevocation {
  PendingGrantRevocation(grant: Grant, reason: GrantRevocationReason)
}

pub fn pending_revocation_grant_id(pending: PendingGrantRevocation) -> GrantId {
  pending.grant.id
}

pub fn pending_revocation_reason(
  pending: PendingGrantRevocation,
) -> GrantRevocationReason {
  pending.reason
}

pub fn revoke(
  grant: Grant,
  revoked_at: Timestamp,
  reason: GrantRevocationReason,
) -> Result(PendingGrantRevocation, GrantError) {
  case grant.status {
    GrantRevoked(..) -> Error(GrantAlreadyRevoked(grant.id))
    GrantActive -> {
      let effective_revoked_at =
        mikoshi_kernel.timestamp_max(revoked_at, grant.created_at)
      let revoked =
        Grant(
          ..grant,
          status: GrantRevoked(revoked_at: effective_revoked_at, reason: reason),
        )
      Ok(PendingGrantRevocation(grant: revoked, reason: reason))
    }
  }
}

pub fn fulfill_revocation(
  pending: PendingGrantRevocation,
  persist_grant persist_grant: fn(Grant) -> Result(Nil, e),
  revoke_refresh_tokens revoke_refresh_tokens: fn(
    GrantId,
    GrantRevocationReason,
  ) -> Result(r, e),
) -> Result(#(Grant, r), e) {
  let PendingGrantRevocation(grant:, reason:) = pending
  use _ <- result.try(persist_grant(grant))
  use out <- result.try(revoke_refresh_tokens(grant.id, reason))
  Ok(#(grant, out))
}

/// Discharges a batch of `PendingGrantRevocation`s in two monotonic DAG passes:
/// Pass 1 persists all revoked `Grant` rows (Rank 5); Pass 2 runs
/// `revoke_refresh_tokens` across all revoked grant IDs (Rank 6).
pub fn fulfill_revocations(
  pendings: List(PendingGrantRevocation),
  persist_grant persist_grant: fn(Grant) -> Result(Nil, e),
  revoke_refresh_tokens revoke_refresh_tokens: fn(List(GrantId)) -> Result(r, e),
) -> Result(#(List(Grant), r), e) {
  use grants_rev <- result.try(
    list.try_fold(pendings, [], fn(acc, pending) {
      let PendingGrantRevocation(grant:, reason: _) = pending
      use _ <- result.try(persist_grant(grant))
      Ok([grant, ..acc])
    }),
  )
  let grants = list.reverse(grants_rev)
  let grant_ids = list.map(grants, grant_id)
  use out <- result.try(revoke_refresh_tokens(grant_ids))
  Ok(#(grants, out))
}

pub fn is_active(grant: Grant) -> Bool {
  case grant.status {
    GrantActive -> True
    GrantRevoked(..) -> False
  }
}

/// Resolves a single `aud` claim for token issuance:
/// - rejects revoked grants
/// - when `requested_resource` is `Some(r)`, verifies `r` has at least one non-`offline_access` scope granted
/// - when `None`: auto-selects the sole external API resource if exactly 1 exists,
///   falls back to `issuer_resource` if 0 external APIs exist, and returns
///   `AmbiguousAudience` if 2 or more external APIs are granted.
pub fn resolve_audience(
  grant: Grant,
  requested_resource: Option(ResourceUri),
) -> Result(ResourceUri, GrantError) {
  use _ <- result.try(case grant.status {
    GrantActive -> Ok(Nil)
    GrantRevoked(..) -> Error(GrantIsRevoked(grant.id))
  })

  case requested_resource {
    Some(resource) -> {
      let has_resource =
        list.any(grant.permissions, fn(p) {
          p.resource == resource
          && !mikoshi_kernel.is_offline_access_scope(p.scope)
        })
      case has_resource {
        True -> Ok(resource)
        False -> Error(ResourceNotGranted(resource))
      }
    }
    None ->
      case
        scope_math.external_resources(grant.permissions, grant.issuer_resource)
      {
        [] -> Ok(grant.issuer_resource)
        [only] -> Ok(only)
        multiple -> Error(AmbiguousAudience(multiple))
      }
  }
}

/// Checks whether the requested `(scopes, resources)` are covered by this active grant.
pub fn allows_scope_resource(
  grant: Grant,
  requested_scopes: List(Scope),
  requested_resources: List(ResourceUri),
) -> Result(Bool, GrantError) {
  use _ <- result.try(case grant.status {
    GrantActive -> Ok(Nil)
    GrantRevoked(..) -> Error(GrantIsRevoked(grant.id))
  })
  use clean_scopes <- result.try(normalize_scopes(requested_scopes))
  let clean_resources = scope_math.normalize_resources(requested_resources)
  let has_external_resource =
    list.any(clean_resources, fn(r) { r != grant.issuer_resource })
  let all_resources_granted =
    list.all(clean_resources, fn(r) {
      list.any(grant.permissions, fn(p) {
        p.resource == r && !mikoshi_kernel.is_offline_access_scope(p.scope)
      })
    })
  case
    scope_math.has_non_offline_scope(clean_scopes)
    && all_resources_granted
    && { !has_external_resource || mikoshi_kernel.has_api_scope(clean_scopes) }
  {
    False -> Ok(False)
    True -> {
      let required =
        scope_math.expand_permissions(
          grant.issuer_resource,
          clean_scopes,
          clean_resources,
        )
      Ok(scope_math.is_subset(required, grant.permissions))
    }
  }
}

/// Checks whether non-identity API scopes requested with `requested_scopes` are
/// granted specifically for `audience` (or `issuer_resource` for identity/offline scopes).
pub fn allows_scope_for_audience(
  grant: Grant,
  requested_scopes: List(Scope),
  audience: ResourceUri,
) -> Result(Bool, GrantError) {
  allows_scope_resource(grant, requested_scopes, [audience])
}

/// Returns the normalized, sorted list of all scopes granted on this grant.
pub fn granted_scopes(grant: Grant) -> List(Scope) {
  grant.permissions
  |> list.map(fn(p) { p.scope })
  |> list.unique
  |> list.sort(mikoshi_kernel.scope_compare)
}

/// Returns the normalized, sorted scopes granted for `resources`
/// (plus `issuer_resource`-bound identity/offline scopes).
/// Supports non-Cartesian grants and explicit self-resource (`issuer_resource`) audience refresh.
pub fn granted_scopes_for_resources(
  grant: Grant,
  resources: List(ResourceUri),
) -> List(Scope) {
  let clean_resources = scope_math.normalize_resources(resources)
  granted_scopes(grant)
  |> list.filter(fn(scope) {
    let required =
      scope_math.expand_permissions(
        grant.issuer_resource,
        [scope],
        clean_resources,
      )
    scope_math.is_subset(required, grant.permissions)
  })
}

/// Returns only the normalized, sorted non-`offline_access` scopes bound directly to `audience`.
/// `offline_access` is a token-endpoint directive, never an Access Token permission.
pub fn scopes_for_audience(
  grant: Grant,
  candidate_scopes: List(Scope),
  audience: ResourceUri,
) -> List(Scope) {
  candidate_scopes
  |> list.unique
  |> list.sort(mikoshi_kernel.scope_compare)
  |> list.filter(fn(s) {
    !mikoshi_kernel.is_offline_access_scope(s)
    && list.contains(
      grant.permissions,
      ScopeGrant(scope: s, resource: audience),
    )
  })
}

/// Returns the normalized external API resources granted on this grant
/// (empty list when the grant only covers `issuer_resource`).
pub fn granted_resources(grant: Grant) -> List(ResourceUri) {
  scope_math.external_resources(grant.permissions, grant.issuer_resource)
}

/// Normalizes and validates a non-empty list of scopes.
pub fn normalize_scopes(
  scopes: List(Scope),
) -> Result(List(Scope), GrantError) {
  scope_math.normalize_scopes(scopes)
  |> result.replace_error(EmptyScope)
}

pub fn grant_id(grant: Grant) -> GrantId {
  grant.id
}

pub fn grant_subject(grant: Grant) -> Subject {
  grant.subject
}

pub fn grant_client_id(grant: Grant) -> ClientId {
  grant.client_id
}

pub fn grant_session_id(grant: Grant) -> SessionId {
  grant.session_id
}

pub fn grant_issuer_resource(grant: Grant) -> ResourceUri {
  grant.issuer_resource
}

pub fn grant_permissions(grant: Grant) -> List(ScopeGrant) {
  grant.permissions
}

pub fn grant_auth_context(grant: Grant) -> GrantAuthContext {
  grant.auth_context
}

pub fn grant_sid(grant: Grant) -> String {
  grant.auth_context.sid
}

pub fn grant_auth_time(grant: Grant) -> Timestamp {
  grant.auth_context.auth_time
}

pub fn grant_amr(grant: Grant) -> List(String) {
  grant.auth_context.amr
}

pub fn grant_acr(grant: Grant) -> Option(String) {
  grant.auth_context.acr
}

pub fn grant_created_at(grant: Grant) -> Timestamp {
  grant.created_at
}

pub fn grant_status(grant: Grant) -> GrantStatus {
  grant.status
}
