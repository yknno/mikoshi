import gleam/dict.{type Dict}
import kukuri_grant/claims.{type ClaimError}
import kukuri_grant/grant.{type Grant}
import mikoshi_contracts.{type ClaimMaterial, type ClaimValue}

pub type IdTokenClaimsPort {
  IdTokenClaimsPort(
    validate_login_claims: fn(ClaimMaterial) -> Result(Nil, ClaimError),
    resolve_claims: fn(Grant, ClaimMaterial) ->
      Result(Dict(String, ClaimValue), ClaimError),
  )
}

pub fn default_oidc_id_token_claims() -> IdTokenClaimsPort {
  IdTokenClaimsPort(
    validate_login_claims: claims.validate_oidc_claim_material,
    resolve_claims: claims.project_oidc_id_token_claims,
  )
}
