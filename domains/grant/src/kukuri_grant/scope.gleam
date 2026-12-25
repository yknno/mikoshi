import mikoshi_kernel.{type ResourceUri}

/// Public normalized `(scope, resource)` permission pair safe for persistence layers
/// to construct and inspect without importing `kukuri_grant/internal/*`.
pub type ScopeGrant {
  ScopeGrant(scope: String, resource: ResourceUri)
}
