import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import kukuri_grant/internal/scope_math
import kukuri_grant/scope.{type ScopeGrant, ScopeGrant}
import mikoshi_kernel.{
  type ClientId, type GrantId, type ResourceUri, type Scope, type Subject,
  type Timestamp,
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
  ResourceRequiresApiScope
  GrantAlreadyRevoked(GrantId)
  GrantIsRevoked(GrantId)
  ResourceNotGranted(ResourceUri)
  AmbiguousAudience(List(ResourceUri))
  InvalidGrantTimestamps
}

pub opaque type Grant {
  Grant(
    id: GrantId,
    subject: Subject,
    client_id: ClientId,
    issuer_resource: ResourceUri,
    permissions: List(ScopeGrant),
    created_at: Timestamp,
    status: GrantStatus,
  )
}

pub fn new(
  id id: GrantId,
  subject subject: Subject,
  client_id client_id: ClientId,
  issuer_resource issuer_resource: ResourceUri,
  scopes scopes: List(Scope),
  resources resources: List(ResourceUri),
  created_at created_at: Timestamp,
) -> Result(Grant, GrantError) {
  use clean_scopes <- result.try(normalize_scopes(scopes))
  let has_external_resource =
    list.any(resources, fn(r) { r != issuer_resource })
  use _ <- result.try(
    case has_external_resource && !scope_math.has_api_scope(clean_scopes) {
      True -> Error(ResourceRequiresApiScope)
      False -> Ok(Nil)
    },
  )
  let permissions =
    scope_math.expand_permissions(issuer_resource, clean_scopes, resources)
  Ok(Grant(
    id: id,
    subject: subject,
    client_id: client_id,
    issuer_resource: issuer_resource,
    permissions: permissions,
    created_at: created_at,
    status: GrantActive,
  ))
}

pub fn from_stored(
  id id: GrantId,
  subject subject: Subject,
  client_id client_id: ClientId,
  issuer_resource issuer_resource: ResourceUri,
  permissions permissions: List(ScopeGrant),
  created_at created_at: Timestamp,
  status status: GrantStatus,
) -> Result(Grant, GrantError) {
  use _ <- result.try(case permissions {
    [] -> Error(EmptyScope)
    _ -> Ok(Nil)
  })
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
    issuer_resource: issuer_resource,
    permissions: scope_math.sort_and_dedupe(permissions),
    created_at: created_at,
    status: status,
  ))
}

pub fn revoke(
  grant: Grant,
  revoked_at: Timestamp,
  reason: GrantRevocationReason,
) -> Result(Grant, GrantError) {
  case grant.status {
    GrantRevoked(..) -> Error(GrantAlreadyRevoked(grant.id))
    GrantActive -> {
      let effective_revoked_at =
        mikoshi_kernel.timestamp_max(revoked_at, grant.created_at)
      Ok(
        Grant(
          ..grant,
          status: GrantRevoked(revoked_at: effective_revoked_at, reason: reason),
        ),
      )
    }
  }
}

pub fn is_active(grant: Grant) -> Bool {
  case grant.status {
    GrantActive -> True
    GrantRevoked(..) -> False
  }
}

/// Resolves a single `aud` claim for token issuance:
/// - rejects revoked grants
/// - when `requested_resource` is `Some(r)`, verifies `r` is granted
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
        list.any(grant.permissions, fn(p) { p.resource == resource })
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
      list.any(grant.permissions, fn(p) { p.resource == r })
    })
  case
    all_resources_granted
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

/// Returns only the normalized, sorted scopes bound directly to `audience`.
/// Excludes `issuer_resource`-bound scopes when `audience` is an external API,
/// and excludes external-API scopes when `audience` is `issuer_resource`.
pub fn scopes_for_audience(
  grant: Grant,
  candidate_scopes: List(Scope),
  audience: ResourceUri,
) -> List(Scope) {
  candidate_scopes
  |> list.unique
  |> list.sort(mikoshi_kernel.scope_compare)
  |> list.filter(fn(s) {
    list.contains(grant.permissions, ScopeGrant(scope: s, resource: audience))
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

pub fn grant_issuer_resource(grant: Grant) -> ResourceUri {
  grant.issuer_resource
}

pub fn grant_permissions(grant: Grant) -> List(ScopeGrant) {
  grant.permissions
}

pub fn grant_created_at(grant: Grant) -> Timestamp {
  grant.created_at
}

pub fn grant_status(grant: Grant) -> GrantStatus {
  grant.status
}
