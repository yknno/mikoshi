import gleam/list
import gleam/order
import gleam/string
import kukuri_grant/scope.{type ScopeGrant, ScopeGrant}
import mikoshi_kernel.{type ResourceUri}

/// Standard OIDC identity scopes that are always bound to the issuer (self) resource.
pub fn is_identity_scope(scope: String) -> Bool {
  case scope {
    "openid" | "profile" | "email" | "address" | "phone" -> True
    _ -> False
  }
}

pub fn normalize_scope(scope: String) -> Result(String, Nil) {
  case scope != "" && string.trim(scope) == scope {
    True -> Ok(scope)
    False -> Error(Nil)
  }
}

/// Validates and normalizes a non-empty list of scope strings.
pub fn normalize_scopes(scopes: List(String)) -> Result(List(String), Nil) {
  case scopes {
    [] -> Error(Nil)
    _ ->
      case list.try_map(scopes, normalize_scope) {
        Error(_) -> Error(Nil)
        Ok(clean) -> Ok(clean |> list.unique |> list.sort(string.compare))
      }
  }
}

pub fn normalize_resources(resources: List(ResourceUri)) -> List(ResourceUri) {
  resources
  |> list.unique
  |> list.sort(fn(a, b) {
    string.compare(
      mikoshi_kernel.resource_uri_to_string(a),
      mikoshi_kernel.resource_uri_to_string(b),
    )
  })
}

/// Expands `(scopes, resources)` into normalized, sorted, deduplicated `ScopeGrant` pairs.
/// Identity scopes and `offline_access` always bind to `issuer_resource`.
/// API scopes bind to each requested resource, or `issuer_resource` when `resources` is empty.
pub fn expand_permissions(
  issuer_resource: ResourceUri,
  scopes: List(String),
  resources: List(ResourceUri),
) -> List(ScopeGrant) {
  let clean_resources = normalize_resources(resources)
  let pairs =
    list.flat_map(scopes, fn(scope) {
      case is_identity_scope(scope) || scope == "offline_access" {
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
  list.all(required, fn(item) { list.contains(granted, item) })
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
  case
    string.compare(
      mikoshi_kernel.resource_uri_to_string(a.resource),
      mikoshi_kernel.resource_uri_to_string(b.resource),
    )
  {
    order.Eq -> string.compare(a.scope, b.scope)
    other -> other
  }
}
