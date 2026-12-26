import gleam/list
import gleam/order
import gleam/set
import kukuri_grant/scope.{type ScopeGrant, ScopeGrant}
import mikoshi_kernel.{type ResourceUri, type Scope}

/// Standard OIDC identity scopes that are always bound to the issuer (self) resource.
pub fn is_identity_scope(scope: Scope) -> Bool {
  mikoshi_kernel.is_identity_scope(scope)
}

pub fn is_offline_access(scope: Scope) -> Bool {
  mikoshi_kernel.is_offline_access_scope(scope)
}

pub fn has_api_scope(scopes: List(Scope)) -> Bool {
  mikoshi_kernel.has_api_scope(scopes)
}

pub fn has_non_offline_scope(scopes: List(Scope)) -> Bool {
  list.any(scopes, fn(s) { !is_offline_access(s) })
}

pub type StoredPermissionError {
  EmptyStoredPermissions
  OfflineOnlyStoredPermissions
  InvalidStoredScopeResourceBinding
}

pub fn validate_stored_permissions(
  issuer_resource: ResourceUri,
  permissions: List(ScopeGrant),
) -> Result(Nil, StoredPermissionError) {
  case permissions {
    [] -> Error(EmptyStoredPermissions)
    _ ->
      case list.any(permissions, fn(p) { !is_offline_access(p.scope) }) {
        False -> Error(OfflineOnlyStoredPermissions)
        True ->
          case
            list.any(permissions, fn(p) {
              { is_identity_scope(p.scope) || is_offline_access(p.scope) }
              && p.resource != issuer_resource
            })
          {
            True -> Error(InvalidStoredScopeResourceBinding)
            False -> Ok(Nil)
          }
      }
  }
}

/// Validates and normalizes a non-empty list of RFC 6749 scopes.
pub fn normalize_scopes(scopes: List(Scope)) -> Result(List(Scope), Nil) {
  case scopes {
    [] -> Error(Nil)
    _ -> Ok(scopes |> list.unique |> list.sort(mikoshi_kernel.scope_compare))
  }
}

pub fn normalize_resources(resources: List(ResourceUri)) -> List(ResourceUri) {
  resources
  |> list.unique
  |> list.sort(mikoshi_kernel.resource_uri_compare)
}

/// Expands `(scopes, resources)` into normalized, sorted, deduplicated `ScopeGrant` pairs.
/// Identity scopes and `offline_access` always bind to `issuer_resource`.
/// API scopes bind to each requested resource, or `issuer_resource` when `resources` is empty.
pub fn expand_permissions(
  issuer_resource: ResourceUri,
  scopes: List(Scope),
  resources: List(ResourceUri),
) -> List(ScopeGrant) {
  let clean_resources = normalize_resources(resources)
  let pairs =
    list.flat_map(scopes, fn(scope) {
      case is_identity_scope(scope) || is_offline_access(scope) {
        True -> [ScopeGrant(scope: scope, resource: issuer_resource)]
        False ->
          case clean_resources {
            [] -> [ScopeGrant(scope: scope, resource: issuer_resource)]
            rs -> list.map(rs, fn(r) { ScopeGrant(scope: scope, resource: r) })
          }
      }
    })
  sort_and_dedupe(pairs)
}

pub fn sort_and_dedupe(grants: List(ScopeGrant)) -> List(ScopeGrant) {
  grants
  |> list.unique
  |> list.sort(compare_scope_grant)
}

pub fn union(a: List(ScopeGrant), b: List(ScopeGrant)) -> List(ScopeGrant) {
  list.append(a, b) |> sort_and_dedupe
}

pub fn is_subset(
  required: List(ScopeGrant),
  granted: List(ScopeGrant),
) -> Bool {
  let granted_set = set.from_list(granted)
  list.all(required, fn(item) { set.contains(granted_set, item) })
}

pub fn difference(
  required: List(ScopeGrant),
  granted: List(ScopeGrant),
) -> List(ScopeGrant) {
  let granted_set = set.from_list(granted)
  required
  |> list.filter(fn(item) { !set.contains(granted_set, item) })
  |> sort_and_dedupe
}

pub fn external_resources(
  grants: List(ScopeGrant),
  issuer_resource: ResourceUri,
) -> List(ResourceUri) {
  grants
  |> list.map(fn(g) { g.resource })
  |> list.filter(fn(r) { r != issuer_resource })
  |> normalize_resources
}

fn compare_scope_grant(a: ScopeGrant, b: ScopeGrant) {
  case mikoshi_kernel.resource_uri_compare(a.resource, b.resource) {
    order.Eq -> mikoshi_kernel.scope_compare(a.scope, b.scope)
    other -> other
  }
}
