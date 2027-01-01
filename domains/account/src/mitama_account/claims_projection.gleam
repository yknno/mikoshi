import gleam/dict.{type Dict}
import gleam/list
import gleam/option.{type Option, None, Some}
import mikoshi_contracts.{
  type ClaimMaterial, type ClaimValue, BoolClaim, IntClaim, StringClaim,
}
import mikoshi_kernel
import mitama_account/account.{type Account, type ExternalIdentity}

/// Projects an `Account` and optional preferred active `ExternalIdentity`
/// into OIDC Core 1.0 §5.1/§5.4-compliant `ClaimMaterial`.
///
/// Invariants:
/// - Never emits `NullClaim`.
/// - Never emits non-standard/provider-specific claims such as `hd`.
/// - Emits `email` and `email_verified: true` ONLY when the identity carries
///   `VerifiedEmail` (never for `UnverifiedEmail` or `NoEmail`).
pub fn project_oidc_claims(
  account account: Account,
  identities identities: List(ExternalIdentity),
  preferred_identity preferred_identity: Option(ExternalIdentity),
) -> Result(ClaimMaterial, mikoshi_contracts.ContractError) {
  let claims =
    dict.new()
    |> insert_optional_string("name", account.profile.display_name)
    |> insert_optional_string("given_name", account.profile.given_name)
    |> insert_optional_string("family_name", account.profile.family_name)
    |> insert_optional_string("picture", account.profile.picture_url)
    |> insert_optional_string("locale", account.profile.locale)
    |> dict.insert(
      "updated_at",
      IntClaim(mikoshi_kernel.timestamp_to_unix_seconds(
        account.profile.updated_at,
      )),
    )
    |> insert_verified_email(select_verified_email_identity(
      identities,
      preferred_identity,
    ))
  mikoshi_contracts.new_claim_material(1, claims)
}

fn select_verified_email_identity(
  identities: List(ExternalIdentity),
  preferred_identity: Option(ExternalIdentity),
) -> Option(String) {
  case verified_email_of(preferred_identity) {
    Some(email) -> Some(email)
    None ->
      identities
      |> list.filter_map(fn(id) {
        case account.is_identity_active(id) {
          False -> Error(Nil)
          True ->
            case mikoshi_contracts.inspect_asserted_email(id.email) {
              mikoshi_contracts.VerifiedEmailView(raw:, ..) ->
                Ok(#(id.last_login_at, raw))
              mikoshi_contracts.NoEmailView
              | mikoshi_contracts.UnverifiedEmailView(_) -> Error(Nil)
            }
        }
      })
      |> list.fold(None, fn(best, candidate) {
        case best {
          None -> Some(candidate)
          Some(#(best_at, _)) ->
            case mikoshi_kernel.timestamp_is_after(candidate.0, best_at) {
              True -> Some(candidate)
              False -> best
            }
        }
      })
      |> option.map(fn(pair) { pair.1 })
  }
}

fn verified_email_of(id_opt: Option(ExternalIdentity)) -> Option(String) {
  case id_opt {
    None -> None
    Some(id) ->
      case account.is_identity_active(id) {
        False -> None
        True ->
          case mikoshi_contracts.inspect_asserted_email(id.email) {
            mikoshi_contracts.VerifiedEmailView(raw:, ..) -> Some(raw)
            mikoshi_contracts.NoEmailView
            | mikoshi_contracts.UnverifiedEmailView(_) -> None
          }
      }
  }
}

fn insert_verified_email(
  claims: Dict(String, ClaimValue),
  email_opt: Option(String),
) -> Dict(String, ClaimValue) {
  case email_opt {
    None -> claims
    Some(raw) ->
      claims
      |> dict.insert("email", StringClaim(raw))
      |> dict.insert("email_verified", BoolClaim(True))
  }
}

fn insert_optional_string(
  claims: Dict(String, ClaimValue),
  key: String,
  val_opt: Option(String),
) -> Dict(String, ClaimValue) {
  case val_opt {
    Some(val) if val != "" -> dict.insert(claims, key, StringClaim(val))
    _ -> claims
  }
}
