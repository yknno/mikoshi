import gleam/dict.{type Dict}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import kukuri_grant/claims.{type ClaimError}
import kukuri_grant/grant.{type Grant}
import mikoshi_contracts.{type ClaimMaterial, type ClaimValue}
import mikoshi_kernel.{type Subject}

pub type IdTokenClaimsPort {
  IdTokenClaimsPort(
    validate_login_claims: fn(ClaimMaterial) -> Result(Nil, ClaimError),
    resolve_claims: fn(Grant, Option(ClaimMaterial)) ->
      Result(Dict(String, ClaimValue), ClaimError),
  )
}

pub fn default_oidc_id_token_claims() -> IdTokenClaimsPort {
  IdTokenClaimsPort(
    validate_login_claims: claims.validate_oidc_claim_material,
    resolve_claims: fn(g, material_opt) {
      case material_opt {
        Some(material) -> claims.project_oidc_id_token_claims(g, material)
        None -> Ok(dict.new())
      }
    },
  )
}

/// Builds an `IdTokenClaimsPort` that projects fresh login `ClaimMaterial`
/// directly and invokes `load_user_claims(subject)` on SSO (`None`) without
/// storing PII on `Session`. Skips invoking `load_user_claims` when no
/// standard user-claim scope (`profile`, `email`, `address`, `phone`) is
/// granted. Note: when invoked, the returned `ClaimMaterial` is validated in
/// full by `claims.validate_oidc_claim_material` before scope filtering.
pub fn oidc_id_token_claims_with_user_loader(
  load_user_claims: fn(Subject) -> Result(ClaimMaterial, ClaimError),
) -> IdTokenClaimsPort {
  IdTokenClaimsPort(
    validate_login_claims: claims.validate_oidc_claim_material,
    resolve_claims: fn(g, material_opt) {
      case material_opt {
        Some(material) -> claims.project_oidc_id_token_claims(g, material)
        None ->
          case has_user_claim_scope(g) {
            False -> Ok(dict.new())
            True -> {
              use loaded <- result.try(load_user_claims(grant.grant_subject(g)))
              claims.project_oidc_id_token_claims(g, loaded)
            }
          }
      }
    },
  )
}

fn has_user_claim_scope(g: Grant) -> Bool {
  list.any(grant.granted_scopes(g), fn(s) {
    case mikoshi_kernel.scope_to_string(s) {
      "profile" | "email" | "address" | "phone" -> True
      _ -> False
    }
  })
}
