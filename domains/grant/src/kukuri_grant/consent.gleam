import gleam/list
import gleam/option.{type Option, None, Some}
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
    expires_at: Option(Timestamp),
  )
}

pub fn new(
  subject subject: Subject,
  client_id client_id: ClientId,
  issuer_resource issuer_resource: ResourceUri,
  scopes scopes: List(Scope),
  resources resources: List(ResourceUri),
  granted_at granted_at: Timestamp,
  expires_at expires_at: Option(Timestamp),
) -> Result(Consent, ConsentError) {
  use _ <- result.try(ensure_expiry_after(expires_at, granted_at))
  use clean_scopes <- result.try(validate_consent_request(
    issuer_resource,
    scopes,
    resources,
  ))
  let permissions =
    scope_math.expand_permissions(issuer_resource, clean_scopes, resources)
  Ok(Consent(
    subject: subject,
    client_id: client_id,
    issuer_resource: issuer_resource,
    permissions: permissions,
    granted_at: granted_at,
    updated_at: granted_at,
    expires_at: expires_at,
  ))
}

pub fn from_stored(
  subject subject: Subject,
  client_id client_id: ClientId,
  issuer_resource issuer_resource: ResourceUri,
  permissions permissions: List(ScopeGrant),
  granted_at granted_at: Timestamp,
  updated_at updated_at: Timestamp,
  expires_at expires_at: Option(Timestamp),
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
  use _ <- result.try(
    case mikoshi_kernel.timestamp_is_before(updated_at, granted_at) {
      True -> Error(InvalidConsentTimestamp)
      False -> Ok(Nil)
    },
  )
  use _ <- result.try(ensure_expiry_after(expires_at, updated_at))
  Ok(Consent(
    subject: subject,
    client_id: client_id,
    issuer_resource: issuer_resource,
    permissions: scope_math.sort_and_dedupe(permissions),
    granted_at: granted_at,
    updated_at: updated_at,
    expires_at: expires_at,
  ))
}

/// Merges newly approved `(scope, resource)` pairs into an active consent.
/// If the existing consent has already expired at `approved_at`, its stale
/// permissions are replaced instead of merged.
pub fn record_approval(
  consent: Consent,
  scopes: List(Scope),
  resources: List(ResourceUri),
  approved_at: Timestamp,
  expires_at: Option(Timestamp),
) -> Result(Consent, ConsentError) {
  use _ <- result.try(
    case mikoshi_kernel.timestamp_is_before(approved_at, consent.updated_at) {
      True -> Error(InvalidConsentTimestamp)
      False -> Ok(Nil)
    },
  )
  use _ <- result.try(ensure_expiry_after(expires_at, approved_at))
  use clean_scopes <- result.try(validate_consent_request(
    consent.issuer_resource,
    scopes,
    resources,
  ))
  let added =
    scope_math.expand_permissions(
      consent.issuer_resource,
      clean_scopes,
      resources,
    )
  let next_permissions = case is_active_at(consent, approved_at) {
    True -> scope_math.union(consent.permissions, added)
    False -> added
  }
  Ok(
    Consent(
      ..consent,
      permissions: next_permissions,
      updated_at: approved_at,
      expires_at: expires_at,
    ),
  )
}

/// Returns `True` when this consent has not expired at `now`.
pub fn is_active_at(consent: Consent, now: Timestamp) -> Bool {
  case consent.expires_at {
    None -> True
    Some(exp) -> mikoshi_kernel.timestamp_is_before(now, exp)
  }
}

/// Returns `True` when this consent is still active at `now` and completely
/// covers the normalized requested `(scope, resource)` set.
pub fn should_skip_consent(
  consent: Consent,
  requested_scopes: List(Scope),
  requested_resources: List(ResourceUri),
  now: Timestamp,
) -> Result(Bool, ConsentError) {
  use clean_scopes <- result.try(
    scope_math.normalize_scopes(requested_scopes)
    |> result.replace_error(EmptyScope),
  )
  case is_active_at(consent, now) {
    False -> Ok(False)
    True -> {
      let required =
        scope_math.expand_permissions(
          consent.issuer_resource,
          clean_scopes,
          requested_resources,
        )
      Ok(scope_math.is_subset(required, consent.permissions))
    }
  }
}

/// Computes requested `(scope, resource)` pairs that are not covered by an
/// active consent at `now`. Expired or absent consents return all required pairs.
pub fn missing_permissions(
  existing: Option(Consent),
  issuer_resource: ResourceUri,
  requested_scopes: List(Scope),
  requested_resources: List(ResourceUri),
  now: Timestamp,
) -> Result(List(ScopeGrant), ConsentError) {
  use clean_scopes <- result.try(validate_consent_request(
    issuer_resource,
    requested_scopes,
    requested_resources,
  ))
  let required =
    scope_math.expand_permissions(
      issuer_resource,
      clean_scopes,
      requested_resources,
    )
  case existing {
    Some(c) ->
      case is_active_at(c, now) {
        True -> Ok(scope_math.difference(required, c.permissions))
        False -> Ok(required)
      }
    None -> Ok(required)
  }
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

pub fn consent_expires_at(consent: Consent) -> Option(Timestamp) {
  consent.expires_at
}

fn validate_consent_request(
  issuer_resource: ResourceUri,
  scopes: List(Scope),
  resources: List(ResourceUri),
) -> Result(List(Scope), ConsentError) {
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
  Ok(clean_scopes)
}

fn ensure_expiry_after(
  expires_at: Option(Timestamp),
  reference: Timestamp,
) -> Result(Nil, ConsentError) {
  case expires_at {
    None -> Ok(Nil)
    Some(exp) ->
      case mikoshi_kernel.timestamp_is_at_or_before(exp, reference) {
        True -> Error(InvalidConsentTimestamp)
        False -> Ok(Nil)
      }
  }
}
