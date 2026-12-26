import gleam/dict.{type Dict}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import mikoshi_kernel.{type AuthFlowId, type Subject, type Timestamp}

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
