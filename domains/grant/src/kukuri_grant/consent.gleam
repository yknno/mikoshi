import gleam/list
import gleam/result
import kukuri_grant/internal/scope_math
import kukuri_grant/scope.{type ScopeGrant}
import mikoshi_kernel.{
  type ClientId, type ResourceUri, type Scope, type Subject, type Timestamp,
}

pub type ConsentError {
  EmptyScope
  OfflineAccessRequiresPrimaryScope
  InvalidScopeResourceBinding
  ResourceRequiresApiScope
  InvalidConsentTimestamp
}

/// Persisted user consent scoped to normalized `(scope, resource)` pairs.
pub opaque type Consent {
  Consent(
    subject: Subject,
    client_id: ClientId,
    issuer_resource: ResourceUri,
    permissions: List(ScopeGrant),
    granted_at: Timestamp,
    updated_at: Timestamp,
  )
}

pub fn new(
  subject subject: Subject,
  client_id client_id: ClientId,
  issuer_resource issuer_resource: ResourceUri,
  scopes scopes: List(Scope),
  resources resources: List(ResourceUri),
  granted_at granted_at: Timestamp,
) -> Result(Consent, ConsentError) {
  use clean_scopes <- result.try(
    scope_math.normalize_scopes(scopes) |> result.replace_error(EmptyScope),
  )
  use _ <- result.try(case scope_math.has_non_offline_scope(clean_scopes) {
    True -> Ok(Nil)
    False -> Error(OfflineAccessRequiresPrimaryScope)
  })
  let has_external_resource =
    list.any(resources, fn(r) { r != issuer_resource })
  use _ <- result.try(
    case has_external_resource && !mikoshi_kernel.has_api_scope(clean_scopes) {
      True -> Error(ResourceRequiresApiScope)
      False -> Ok(Nil)
    },
  )
  let permissions =
    scope_math.expand_permissions(issuer_resource, clean_scopes, resources)
  Ok(Consent(
    subject: subject,
    client_id: client_id,
    issuer_resource: issuer_resource,
    permissions: permissions,
    granted_at: granted_at,
    updated_at: granted_at,
  ))
}

pub fn from_stored(
  subject subject: Subject,
  client_id client_id: ClientId,
  issuer_resource issuer_resource: ResourceUri,
  permissions permissions: List(ScopeGrant),
  granted_at granted_at: Timestamp,
  updated_at updated_at: Timestamp,
) -> Result(Consent, ConsentError) {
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
  case mikoshi_kernel.timestamp_is_before(updated_at, granted_at) {
    True -> Error(InvalidConsentTimestamp)
    False ->
      Ok(Consent(
        subject: subject,
        client_id: client_id,
        issuer_resource: issuer_resource,
        permissions: scope_math.sort_and_dedupe(permissions),
        granted_at: granted_at,
        updated_at: updated_at,
      ))
  }
}

/// Merges newly approved `(scope, resource)` pairs into an existing consent.
pub fn record_approval(
  consent: Consent,
  scopes: List(Scope),
  resources: List(ResourceUri),
  approved_at: Timestamp,
) -> Result(Consent, ConsentError) {
  use _ <- result.try(
    case mikoshi_kernel.timestamp_is_before(approved_at, consent.updated_at) {
      True -> Error(InvalidConsentTimestamp)
      False -> Ok(Nil)
    },
  )
  use clean_scopes <- result.try(
    scope_math.normalize_scopes(scopes) |> result.replace_error(EmptyScope),
  )
  use _ <- result.try(case scope_math.has_non_offline_scope(clean_scopes) {
    True -> Ok(Nil)
    False -> Error(OfflineAccessRequiresPrimaryScope)
  })
  let has_external_resource =
    list.any(resources, fn(r) { r != consent.issuer_resource })
  use _ <- result.try(
    case has_external_resource && !mikoshi_kernel.has_api_scope(clean_scopes) {
      True -> Error(ResourceRequiresApiScope)
      False -> Ok(Nil)
    },
  )
  let added =
    scope_math.expand_permissions(
      consent.issuer_resource,
      clean_scopes,
      resources,
    )
  Ok(
    Consent(
      ..consent,
      permissions: scope_math.union(consent.permissions, added),
      updated_at: approved_at,
    ),
  )
}

/// Returns `True` when the normalized requested `(scope, resource)` set is
/// completely covered by this consent, allowing the consent prompt to be skipped.
pub fn should_skip_consent(
  consent: Consent,
  requested_scopes: List(Scope),
  requested_resources: List(ResourceUri),
) -> Result(Bool, ConsentError) {
  use clean_scopes <- result.try(
    scope_math.normalize_scopes(requested_scopes)
    |> result.replace_error(EmptyScope),
  )
  let required =
    scope_math.expand_permissions(
      consent.issuer_resource,
      clean_scopes,
      requested_resources,
    )
  Ok(scope_math.is_subset(required, consent.permissions))
}

pub fn consent_subject(consent: Consent) -> Subject {
  consent.subject
}

pub fn consent_client_id(consent: Consent) -> ClientId {
  consent.client_id
}

pub fn consent_issuer_resource(consent: Consent) -> ResourceUri {
  consent.issuer_resource
}

pub fn consent_permissions(consent: Consent) -> List(ScopeGrant) {
  consent.permissions
}

pub fn consent_granted_at(consent: Consent) -> Timestamp {
  consent.granted_at
}

pub fn consent_updated_at(consent: Consent) -> Timestamp {
  consent.updated_at
}
