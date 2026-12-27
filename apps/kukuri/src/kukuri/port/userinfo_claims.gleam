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

/// Domain error returned by `UserInfoClaimsPort` when resolving live user claims:
/// - `SubjectInactive`: subject was withdrawn, deleted, or suspended after the
///   stateless `at+jwt` was issued -> mapped to RFC 6750 `401 invalid_token`.
/// - `TemporarilyUnavailable(String)`: transient user-store timeout or outage ->
///   mapped to `503 temporarily_unavailable` (`Retryable`, no `WWW-Authenticate`).
/// - `InvalidClaims(ClaimError)`: claim schema or collision error ->
///   mapped to `500 server_error` (`InternalError`, no `WWW-Authenticate`).
pub type UserInfoClaimsError {
  SubjectInactive
  TemporarilyUnavailable(String)
  InvalidClaims(ClaimError)
}

/// DI port resolving non-reserved OIDC UserInfo response claims after the
/// Bearer `at+jwt` Access Token has been verified and `"openid"` scope checked.
/// `userinfo_service` validates that no returned key collides with reserved
/// claim names, rejects empty/control keys and `NullClaim` values, and
/// authoritatively sets `"sub"` from the verified token.
pub type UserInfoClaimsPort {
  UserInfoClaimsPort(
    resolve_claims: fn(UserInfoContext) ->
      Result(Dict(String, ClaimValue), UserInfoClaimsError),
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
///
/// Note: when invoked, the returned `ClaimMaterial` is validated in full by
/// `claims.validate_oidc_claim_material` before scope filtering (so unrequested
/// non-standard claims cause `InvalidClaims(UnsupportedUserClaims(_))` -> 500).
/// Use `oidc_userinfo_claims_with_active_user_loader` when immediate
/// post-withdrawal `401` enforcement is also required on `openid`-only tokens.
pub fn oidc_userinfo_claims_with_user_loader(
  load_user_claims: fn(Subject) -> Result(ClaimMaterial, UserInfoClaimsError),
) -> UserInfoClaimsPort {
  UserInfoClaimsPort(resolve_claims: fn(ctx) {
    case has_user_claim_scope(ctx.scopes) {
      False -> Ok(dict.new())
      True -> {
        use loaded <- result.try(load_user_claims(ctx.subject))
        project_oidc_userinfo_claims(ctx.scopes, loaded)
        |> result.map_error(InvalidClaims)
      }
    }
  })
}

/// Builds a `UserInfoClaimsPort` that always invokes `load_user_claims(subject)`
/// even when `ctx.scopes` contains only `"openid"`, allowing immediate
/// `SubjectInactive` (`401`) or `TemporarilyUnavailable` (`503`) enforcement
/// during the stateless Access Token TTL window.
///
/// Note: the returned `ClaimMaterial` is validated in full by
/// `claims.validate_oidc_claim_material` before scope filtering.
pub fn oidc_userinfo_claims_with_active_user_loader(
  load_user_claims: fn(Subject) -> Result(ClaimMaterial, UserInfoClaimsError),
) -> UserInfoClaimsPort {
  UserInfoClaimsPort(resolve_claims: fn(ctx) {
    use loaded <- result.try(load_user_claims(ctx.subject))
    project_oidc_userinfo_claims(ctx.scopes, loaded)
    |> result.map_error(InvalidClaims)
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
