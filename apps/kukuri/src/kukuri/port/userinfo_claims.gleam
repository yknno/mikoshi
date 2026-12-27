import gleam/dict.{type Dict}
import gleam/list
import gleam/result
import kukuri_grant/claims.{type ClaimError}
import mikoshi_contracts.{type ClaimMaterial, type ClaimValue}
import mikoshi_kernel.{type ClientId, type Scope, type Subject}

/// Verified Access Token context passed to `UserInfoClaimsPort`.
pub type UserInfoContext {
  UserInfoContext(subject: Subject, client_id: ClientId, scopes: List(Scope))
}

/// DI port resolving non-reserved OIDC UserInfo response claims after the
/// Bearer `at+jwt` Access Token has been verified and `"openid"` scope checked.
/// `userinfo_service` validates that no returned key collides with reserved
/// claim names and authoritatively sets `"sub"` from the verified token.
pub type UserInfoClaimsPort {
  UserInfoClaimsPort(
    resolve_claims: fn(UserInfoContext) ->
      Result(Dict(String, ClaimValue), ClaimError),
  )
}

/// Default `UserInfoClaimsPort` emitting only the authoritative `"sub"` claim
/// with zero external I/O.
pub fn default_oidc_userinfo_claims() -> UserInfoClaimsPort {
  UserInfoClaimsPort(resolve_claims: fn(_ctx) { Ok(dict.new()) })
}

/// Validates `material` against the default OIDC Core 1.0 §5.4 / §5.1 / §5.1.1
/// rules and keeps only user claims whose required scope is present in `scopes`.
pub fn project_oidc_userinfo_claims(
  scopes: List(Scope),
  material: ClaimMaterial,
) -> Result(Dict(String, ClaimValue), ClaimError) {
  use _ <- result.try(claims.validate_oidc_claim_material(material))
  Ok(
    mikoshi_contracts.claim_material_claims(material)
    |> dict.filter(fn(key, _value) {
      case claims.required_scope_for_user_claim(key) {
        Ok(req_scope_name) ->
          list.any(scopes, fn(s) {
            mikoshi_kernel.scope_to_string(s) == req_scope_name
          })
        Error(Nil) -> False
      }
    }),
  )
}

/// Builds a `UserInfoClaimsPort` that invokes `load_user_claims(subject)` and
/// projects OIDC standard claims filtered by `ctx.scopes`. Skips invoking
/// `load_user_claims` when no user-claim scope (`profile`, `email`, `address`,
/// `phone`) is present in the verified token.
pub fn oidc_userinfo_claims_with_user_loader(
  load_user_claims: fn(Subject) -> Result(ClaimMaterial, ClaimError),
) -> UserInfoClaimsPort {
  UserInfoClaimsPort(resolve_claims: fn(ctx) {
    case has_user_claim_scope(ctx.scopes) {
      False -> Ok(dict.new())
      True -> {
        use loaded <- result.try(load_user_claims(ctx.subject))
        project_oidc_userinfo_claims(ctx.scopes, loaded)
      }
    }
  })
}

fn has_user_claim_scope(scopes: List(Scope)) -> Bool {
  list.any(scopes, fn(s) {
    case mikoshi_kernel.scope_to_string(s) {
      "profile" | "email" | "address" | "phone" -> True
      _ -> False
    }
  })
}
