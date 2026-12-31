import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import mikoshi_kernel.{type AuthFlowId, type Subject, type Timestamp}
import mikoshi_kernel/credential.{type OnboardingTicket}

/// Validation errors returned when constructing cross-service contract types.
pub type ContractError {
  InvalidSchemaVersion(Int)
  EmptyClaimKey
  EmptyAmrValue
  EmptyAcrValue
}

/// Pure, inspectable JSON-equivalent claim value ADT used across pure domains.
pub type ClaimValue {
  StringClaim(String)
  IntClaim(Int)
  FloatClaim(Float)
  BoolClaim(Bool)
  ListClaim(List(ClaimValue))
  ObjectClaim(Dict(String, ClaimValue))
  NullClaim
}

pub opaque type ClaimMaterial {
  ClaimMaterial(schema_version: Int, claims: Dict(String, ClaimValue))
}

pub opaque type ExternalLoginResult {
  ExternalLoginResult(
    auth_flow_id: AuthFlowId,
    subject: Subject,
    authenticated_at: Timestamp,
    amr: List(String),
    acr: Option(String),
    claim_material: ClaimMaterial,
  )
}

pub type AccountStatus {
  AccountActive
  AccountSuspended
  AccountDeleted
}

pub type AccountStatusNotification {
  AccountStatusNotification(
    subject: Subject,
    status: AccountStatus,
    occurred_at: Timestamp,
  )
}

pub fn new_claim_material(
  schema_version: Int,
  claims: Dict(String, ClaimValue),
) -> Result(ClaimMaterial, ContractError) {
  use _ <- result.try(case schema_version >= 1 {
    True -> Ok(Nil)
    False -> Error(InvalidSchemaVersion(schema_version))
  })
  use _ <- result.try(validate_claim_dict(claims))
  Ok(ClaimMaterial(schema_version: schema_version, claims: claims))
}

pub fn claim_material_from_stored(
  schema_version: Int,
  claims: Dict(String, ClaimValue),
) -> Result(ClaimMaterial, ContractError) {
  new_claim_material(schema_version, claims)
}

pub fn claim_material_schema_version(material: ClaimMaterial) -> Int {
  material.schema_version
}

pub fn claim_material_claims(
  material: ClaimMaterial,
) -> Dict(String, ClaimValue) {
  material.claims
}

pub fn new_external_login_result(
  auth_flow_id auth_flow_id: AuthFlowId,
  subject subject: Subject,
  authenticated_at authenticated_at: Timestamp,
  amr amr: List(String),
  acr acr: Option(String),
  claim_material claim_material: ClaimMaterial,
) -> Result(ExternalLoginResult, ContractError) {
  use _ <- result.try(validate_amr(amr))
  use _ <- result.try(validate_acr(acr))
  Ok(ExternalLoginResult(
    auth_flow_id: auth_flow_id,
    subject: subject,
    authenticated_at: authenticated_at,
    amr: amr,
    acr: acr,
    claim_material: claim_material,
  ))
}

pub fn external_login_auth_flow_id(result: ExternalLoginResult) -> AuthFlowId {
  result.auth_flow_id
}

pub fn external_login_subject(result: ExternalLoginResult) -> Subject {
  result.subject
}

pub fn external_login_authenticated_at(
  result: ExternalLoginResult,
) -> Timestamp {
  result.authenticated_at
}

pub fn with_external_login_authenticated_at(
  result: ExternalLoginResult,
  authenticated_at: Timestamp,
) -> ExternalLoginResult {
  ExternalLoginResult(..result, authenticated_at: authenticated_at)
}

pub fn external_login_amr(result: ExternalLoginResult) -> List(String) {
  result.amr
}

pub fn external_login_acr(result: ExternalLoginResult) -> Option(String) {
  result.acr
}

pub fn external_login_claim_material(
  result: ExternalLoginResult,
) -> ClaimMaterial {
  result.claim_material
}

fn validate_claim_dict(
  claims: Dict(String, ClaimValue),
) -> Result(Nil, ContractError) {
  dict.to_list(claims)
  |> list.try_each(fn(entry) {
    let #(key, value) = entry
    case key != "" && string.trim(key) == key {
      False -> Error(EmptyClaimKey)
      True -> validate_claim_value(value)
    }
  })
}

fn validate_claim_value(value: ClaimValue) -> Result(Nil, ContractError) {
  case value {
    ObjectClaim(nested) -> validate_claim_dict(nested)
    ListClaim(items) -> list.try_each(items, validate_claim_value)
    StringClaim(_) | IntClaim(_) | FloatClaim(_) | BoolClaim(_) | NullClaim ->
      Ok(Nil)
  }
}

fn validate_amr(amr: List(String)) -> Result(Nil, ContractError) {
  list.try_each(amr, fn(entry) {
    case entry != "" && string.trim(entry) == entry {
      True -> Ok(Nil)
      False -> Error(EmptyAmrValue)
    }
  })
}

fn validate_acr(acr: Option(String)) -> Result(Nil, ContractError) {
  case acr {
    None -> Ok(Nil)
    Some(value) ->
      case value != "" && string.trim(value) == value {
        True -> Ok(Nil)
        False -> Error(EmptyAcrValue)
      }
  }
}

// ---------------------------------------------------------------------------
// Phase 2 v3 boundary contracts (`yata` <-> `mitama` <-> `mikoshi`)
// ---------------------------------------------------------------------------

const max_email_bytes = 254

const max_unverified_email_bytes = 320

const max_email_local_bytes = 64

const max_email_domain_bytes = 253

const max_provider_bytes = 64

const max_provider_sub_bytes = 255

const max_profile_text_bytes = 256

const max_picture_url_bytes = 2048

/// Validation errors specific to Phase 2 external-identity and email contracts.
/// Kept separate from `ContractError` so existing `ContractError` matches stay intact.
pub type IdentityContractError {
  InvalidEmailFormat
  InvalidProviderName
  InvalidProviderSubject
  InvalidIdentityAmrValue
  InvalidIdentityAcrValue
}

/// Read-only view of an opaque `AssertedEmail`.
/// `VerifiedEmailView` carries a normalized key guaranteed to have passed
/// `normalize_email`; `UnverifiedEmailView` intentionally has no match key.
pub type AssertedEmailView {
  NoEmailView
  UnverifiedEmailView(raw: String)
  VerifiedEmailView(raw: String, normalized: String)
}

/// Opaque email assertion proving whether `yata` verified mailbox possession.
pub opaque type AssertedEmail {
  NoEmail
  UnverifiedEmail(raw: String)
  VerifiedEmail(raw: String, normalized: String)
}

/// Opaque verified external identity constructed by `yata` after verifying an
/// external IdP assertion (Google OIDC today; Passkey/SAML/others later).
pub opaque type VerifiedExternalIdentity {
  VerifiedExternalIdentity(
    provider: String,
    provider_sub: String,
    email: AssertedEmail,
    display_name: Option(String),
    given_name: Option(String),
    family_name: Option(String),
    picture_url: Option(String),
    locale: Option(String),
    authenticated_at: Timestamp,
    amr: List(String),
    acr: Option(String),
  )
}

pub type AllowedAuthMethod {
  ExternalOidc(provider: String)
}

pub type CeremonyNotice {
  ManagedAccountBindingNotice(org_name: String)
  OrganizationJoinNotice(org_name: String)
}

/// Authentication ceremony requirements handed from `mitama` to `yata`
/// without exposing internal organization, membership, or engagement structures.
pub type AuthCeremonySpec {
  AuthCeremonySpec(
    ticket: OnboardingTicket,
    allowed_methods: List(AllowedAuthMethod),
    expected_email_hint: Option(String),
    notice: CeremonyNotice,
    expires_at: Timestamp,
  )
}

pub type LoginResolution {
  LoginAllowed(subject: Subject, claim_material: ClaimMaterial)
  LoginRejected(audit_reason: String)
}

pub type SubjectClaimsError {
  SubjectInactive
  ClaimsTemporarilyUnavailable(String)
  MalformedSubjectClaims(String)
}

pub fn no_asserted_email() -> AssertedEmail {
  NoEmail
}

pub fn unverified_email(
  raw: String,
) -> Result(AssertedEmail, IdentityContractError) {
  let trimmed = string.trim(raw)
  let bytes = <<trimmed:utf8>>
  let size = bit_array.byte_size(bytes)
  case
    size >= 1
    && size <= max_unverified_email_bytes
    && has_no_control_bytes(bytes)
  {
    True -> Ok(UnverifiedEmail(raw: trimmed))
    False -> Error(InvalidEmailFormat)
  }
}

pub fn verified_email(
  raw: String,
) -> Result(AssertedEmail, IdentityContractError) {
  let trimmed = string.trim(raw)
  use normalized <- result.try(normalize_email(trimmed))
  Ok(VerifiedEmail(raw: trimmed, normalized: normalized))
}

pub fn inspect_asserted_email(email: AssertedEmail) -> AssertedEmailView {
  case email {
    NoEmail -> NoEmailView
    UnverifiedEmail(raw:) -> UnverifiedEmailView(raw: raw)
    VerifiedEmail(raw:, normalized:) ->
      VerifiedEmailView(raw: raw, normalized: normalized)
  }
}

/// Normalizes an email address by trimming outer whitespace, rejecting control
/// characters / internal whitespace / missing or duplicate `@` / invalid empty
/// or dotted domain boundaries, and ASCII-lowercasing without Gmail dot/plus folding.
pub fn normalize_email(raw: String) -> Result(String, IdentityContractError) {
  let trimmed = string.trim(raw)
  let bytes = <<trimmed:utf8>>
  let size = bit_array.byte_size(bytes)
  use _ <- result.try(
    case
      size >= 3
      && size <= max_email_bytes
      && has_no_control_or_whitespace(bytes)
    {
      True -> Ok(Nil)
      False -> Error(InvalidEmailFormat)
    },
  )
  case string.split(trimmed, "@") {
    [local, domain] -> {
      let local_size = bit_array.byte_size(<<local:utf8>>)
      let domain_size = bit_array.byte_size(<<domain:utf8>>)
      let valid_local = local_size >= 1 && local_size <= max_email_local_bytes
      let valid_domain =
        domain_size >= 1
        && domain_size <= max_email_domain_bytes
        && !string.starts_with(domain, ".")
        && !string.ends_with(domain, ".")
        && !string.contains(domain, "..")
      case valid_local && valid_domain {
        True -> Ok(ascii_lowercase(trimmed))
        False -> Error(InvalidEmailFormat)
      }
    }
    _ -> Error(InvalidEmailFormat)
  }
}

pub fn new_verified_external_identity(
  provider provider: String,
  provider_sub provider_sub: String,
  email email: AssertedEmail,
  display_name display_name: Option(String),
  given_name given_name: Option(String),
  family_name family_name: Option(String),
  picture_url picture_url: Option(String),
  locale locale: Option(String),
  authenticated_at authenticated_at: Timestamp,
  amr amr: List(String),
  acr acr: Option(String),
) -> Result(VerifiedExternalIdentity, IdentityContractError) {
  let norm_provider = ascii_lowercase(string.trim(provider))
  use _ <- result.try(case is_valid_provider(norm_provider) {
    True -> Ok(Nil)
    False -> Error(InvalidProviderName)
  })
  let trimmed_sub = string.trim(provider_sub)
  let sub_bytes = <<trimmed_sub:utf8>>
  let sub_size = bit_array.byte_size(sub_bytes)
  use _ <- result.try(
    case
      provider_sub == trimmed_sub
      && sub_size >= 1
      && sub_size <= max_provider_sub_bytes
      && has_no_control_bytes(sub_bytes)
    {
      True -> Ok(Nil)
      False -> Error(InvalidProviderSubject)
    },
  )
  use _ <- result.try(
    list.try_each(amr, fn(entry) {
      case entry != "" && string.trim(entry) == entry {
        True -> Ok(Nil)
        False -> Error(InvalidIdentityAmrValue)
      }
    }),
  )
  use _ <- result.try(case acr {
    None -> Ok(Nil)
    Some(value) ->
      case value != "" && string.trim(value) == value {
        True -> Ok(Nil)
        False -> Error(InvalidIdentityAcrValue)
      }
  })
  Ok(VerifiedExternalIdentity(
    provider: norm_provider,
    provider_sub: trimmed_sub,
    email: email,
    display_name: sanitize_profile_text(display_name),
    given_name: sanitize_profile_text(given_name),
    family_name: sanitize_profile_text(family_name),
    picture_url: sanitize_picture_url(picture_url),
    locale: sanitize_profile_text(locale),
    authenticated_at: authenticated_at,
    amr: amr,
    acr: acr,
  ))
}

pub fn verified_identity_provider(id: VerifiedExternalIdentity) -> String {
  id.provider
}

pub fn verified_identity_sub(id: VerifiedExternalIdentity) -> String {
  id.provider_sub
}

pub fn verified_identity_email(id: VerifiedExternalIdentity) -> AssertedEmail {
  id.email
}

pub fn verified_identity_display_name(
  id: VerifiedExternalIdentity,
) -> Option(String) {
  id.display_name
}

pub fn verified_identity_given_name(
  id: VerifiedExternalIdentity,
) -> Option(String) {
  id.given_name
}

pub fn verified_identity_family_name(
  id: VerifiedExternalIdentity,
) -> Option(String) {
  id.family_name
}

pub fn verified_identity_picture_url(
  id: VerifiedExternalIdentity,
) -> Option(String) {
  id.picture_url
}

pub fn verified_identity_locale(
  id: VerifiedExternalIdentity,
) -> Option(String) {
  id.locale
}

pub fn verified_identity_authenticated_at(
  id: VerifiedExternalIdentity,
) -> Timestamp {
  id.authenticated_at
}

pub fn verified_identity_amr(id: VerifiedExternalIdentity) -> List(String) {
  id.amr
}

pub fn verified_identity_acr(id: VerifiedExternalIdentity) -> Option(String) {
  id.acr
}

fn sanitize_profile_text(opt: Option(String)) -> Option(String) {
  case opt {
    None -> None
    Some(raw) -> {
      let trimmed = string.trim(raw)
      let bytes = <<trimmed:utf8>>
      let size = bit_array.byte_size(bytes)
      case
        size >= 1
        && size <= max_profile_text_bytes
        && has_no_control_bytes(bytes)
      {
        True -> Some(trimmed)
        False -> None
      }
    }
  }
}

fn sanitize_picture_url(opt: Option(String)) -> Option(String) {
  case opt {
    None -> None
    Some(raw) -> {
      let trimmed = string.trim(raw)
      let bytes = <<trimmed:utf8>>
      let size = bit_array.byte_size(bytes)
      case
        size >= 9
        && size <= max_picture_url_bytes
        && string.starts_with(trimmed, "https://")
        && has_no_control_or_whitespace(bytes)
      {
        True -> Some(trimmed)
        False -> None
      }
    }
  }
}

fn is_valid_provider(raw: String) -> Bool {
  let bytes = <<raw:utf8>>
  let size = bit_array.byte_size(bytes)
  size >= 1 && size <= max_provider_bytes && all_provider_bytes(bytes)
}

fn all_provider_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>>
      if { b >= 0x61 && b <= 0x7A }
      || { b >= 0x30 && b <= 0x39 }
      || b == 0x2D
      || b == 0x5F
    -> all_provider_bytes(rest)
    _ -> False
  }
}

fn has_no_control_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> if b >= 0x20 && b != 0x7F -> has_no_control_bytes(rest)
    _ -> False
  }
}

fn has_no_control_or_whitespace(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> if b > 0x20 && b != 0x7F ->
      has_no_control_or_whitespace(rest)
    _ -> False
  }
}

fn ascii_lowercase(raw: String) -> String {
  ascii_lowercase_bytes(<<raw:utf8>>, <<>>)
}

fn ascii_lowercase_bytes(bytes: BitArray, acc: BitArray) -> String {
  case bytes {
    <<>> ->
      case bit_array.to_string(acc) {
        Ok(s) -> s
        Error(Nil) -> ""
      }
    <<b, rest:bits>> if b >= 0x41 && b <= 0x5A -> {
      let lower = b + 32
      ascii_lowercase_bytes(rest, <<acc:bits, lower>>)
    }
    <<b, rest:bits>> -> ascii_lowercase_bytes(rest, <<acc:bits, b>>)
    _ -> ""
  }
}
