import gleam/dict.{type Dict}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import kukuri_grant/claims.{type ClaimError}
import kukuri_grant/grant.{type Grant}
import mikoshi_contracts.{type ClaimMaterial, type ClaimValue}
import mikoshi_kernel.{type Subject}

/// Domain error returned by `IdTokenClaimsPort` when resolving live user claims:
/// - `SubjectInactive`: subject was withdrawn, deleted, or suspended ->
///   mapped to `400 invalid_grant` on token exchange / refresh and `401` on SSO.
/// - `TemporarilyUnavailable(String)`: transient user-store outage ->
///   mapped to `503 temporarily_unavailable`.
/// - `InvalidClaims(ClaimError)`: claim schema or collision error ->
///   mapped to `500 server_error`.
pub type IdTokenClaimsError {
  SubjectInactive
  TemporarilyUnavailable(String)
  InvalidClaims(ClaimError)
}

pub type IdTokenClaimsPort {
  IdTokenClaimsPort(
    validate_login_claims: fn(ClaimMaterial) -> Result(Nil, ClaimError),
    resolve_claims: fn(Grant, Option(ClaimMaterial)) ->
      Result(Dict(String, ClaimValue), IdTokenClaimsError),
  )
}

pub fn default_oidc_id_token_claims() -> IdTokenClaimsPort {
  IdTokenClaimsPort(
    validate_login_claims: claims.validate_oidc_claim_material,
    resolve_claims: fn(g, material_opt) {
      case material_opt {
        Some(material) ->
          claims.project_oidc_id_token_claims(g, material)
          |> result.map_error(InvalidClaims)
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
        Some(material) ->
          claims.project_oidc_id_token_claims(g, material)
          |> result.map_error(InvalidClaims)
        None ->
          case has_user_claim_scope(g) {
            False -> Ok(dict.new())
            True -> {
              use loaded <- result.try(
                load_user_claims(grant.grant_subject(g))
                |> result.map_error(InvalidClaims),
              )
              claims.project_oidc_id_token_claims(g, loaded)
              |> result.map_error(InvalidClaims)
            }
          }
      }
    },
  )
}

/// Builds an `IdTokenClaimsPort` that always invokes `load_user_claims(subject)`
/// when `material_opt` is `None` (SSO or refresh token), even if only `"openid"`
/// is granted, allowing immediate `SubjectInactive` (`400 invalid_grant`) or
/// `TemporarilyUnavailable` (`503`) enforcement.
pub fn oidc_id_token_claims_with_active_user_loader(
  load_user_claims: fn(Subject) -> Result(ClaimMaterial, IdTokenClaimsError),
) -> IdTokenClaimsPort {
  IdTokenClaimsPort(
    validate_login_claims: claims.validate_oidc_claim_material,
    resolve_claims: fn(g, material_opt) {
      case material_opt {
        Some(material) ->
          claims.project_oidc_id_token_claims(g, material)
          |> result.map_error(InvalidClaims)
        None -> {
          use loaded <- result.try(load_user_claims(grant.grant_subject(g)))
          claims.project_oidc_id_token_claims(g, loaded)
          |> result.map_error(InvalidClaims)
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
