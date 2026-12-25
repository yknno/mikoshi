import mikoshi_kernel.{type ResourceUri, type Scope}

/// Public normalized `(scope, resource)` permission pair safe for persistence layers
/// to construct and inspect without importing `kukuri_grant/internal/*`.
pub type ScopeGrant {
  ScopeGrant(scope: Scope, resource: ResourceUri)
}
