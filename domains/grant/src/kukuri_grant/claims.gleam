import gleam/dict.{type Dict}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import kukuri_grant/grant.{type Grant}
import mikoshi_contracts.{type ClaimMaterial, type ClaimValue}
import mikoshi_kernel.{
  type ClientId, type IssuerUri, type ResourceUri, type Scope, type Subject,
  type Timestamp,
}

/// JWT `typ` header distinguishing RFC 9068 Access Tokens, OIDC ID Tokens,
/// and OIDC Back-Channel Logout Tokens.
pub type JwtTyp {
  AccessTokenJwt
  IdTokenJwt
  LogoutTokenJwt
}

pub const backchannel_logout_event_uri =
  "http://schemas.openid.net/event/backchannel-logout"

pub fn jwt_typ_header(typ: JwtTyp) -> String {
  case typ {
    AccessTokenJwt -> "at+jwt"
    IdTokenJwt -> "JWT"
    LogoutTokenJwt -> "logout+jwt"
  }
}

pub type ClaimError {
  ReservedClaimCollision(List(String))
  UnsupportedUserClaims(List(String))
  InvalidUserClaimValue(key: String, expected: String)
  InvalidAddressClaim(String)
  InvalidIdTokenClaim(String)
  MissingOpenidScope
  MissingLogoutSubjectAndSid
  EmptyAccessTokenScope
  EmptyJti
  InvalidTokenTimestamps
}

/// Authoritative RFC 9068 Access Token claims (no user PII, `sid`, or `nonce`).
pub type AccessTokenClaims {
  AccessTokenClaims(
    iss: IssuerUri,
    sub: Subject,
    aud: ResourceUri,
    iat: Timestamp,
    exp: Timestamp,
    jti: String,
    client_id: ClientId,
    scopes: List(Scope),
  )
}

/// Authoritative OIDC Core 1.0 ID Token claims (no `scope` or `client_id`).
pub type IdTokenClaims {
  IdTokenClaims(
    iss: IssuerUri,
    sub: Subject,
    aud: ClientId,
    iat: Timestamp,
    exp: Timestamp,
    jti: String,
    auth_time: Timestamp,
    amr: List(String),
    acr: Option(String),
    sid: Option(String),
    nonce: Option(String),
  )
}

/// Authoritative OIDC Back-Channel Logout 1.0 §2.4 Logout Token claims (`typ: "logout+jwt"`).
pub type LogoutTokenClaims {
  LogoutTokenClaims(
    iss: IssuerUri,
    sub: Option(Subject),
    aud: ClientId,
    iat: Timestamp,
    exp: Timestamp,
    jti: String,
    sid: Option(String),
  )
}

/// Checks whether a claim key is protocol-reserved and cannot be supplied by
/// `ClaimMaterial` or custom ID Token claim projectors.
pub fn is_reserved_claim(key: String) -> Bool {
  case key {
    "iss"
    | "sub"
    | "aud"
    | "exp"
    | "nbf"
    | "iat"
    | "jti"
    | "azp"
    | "scope"
    | "client_id"
    | "sid"
    | "amr"
    | "acr"
    | "auth_time"
    | "nonce"
    | "at_hash"
    | "c_hash"
    | "s_hash"
    | "cnf"
    | "act"
    | "may_act"
    | "events"
    | "sub_jwk"
    | "_claim_names"
    | "_claim_sources" -> True
    _ -> False
  }
}

/// Validates that no key in `custom` collides with a protocol-reserved claim name.
pub fn validate_no_reserved_claims(
  custom: Dict(String, ClaimValue),
) -> Result(Nil, ClaimError) {
  let collisions =
    dict.keys(custom)
    |> list.filter(is_reserved_claim)
    |> list.sort(string.compare)
  case collisions {
    [] -> Ok(Nil)
    _ -> Error(ReservedClaimCollision(collisions))
  }
}

/// Protocol-level guard checking only reserved claim collisions in external login `ClaimMaterial`.
/// Allows non-reserved custom claims so apps can inject their own ID Token claim policy via DI.
pub fn validate_login_reserved_claims(
  material: ClaimMaterial,
) -> Result(Nil, ClaimError) {
  validate_no_reserved_claims(mikoshi_contracts.claim_material_claims(material))
}

/// Maps OIDC Core 1.0 §5.4 standard user claim names to their required scope name.
pub fn required_scope_for_user_claim(key: String) -> Result(String, Nil) {
  case key {
    "name"
    | "family_name"
    | "given_name"
    | "middle_name"
    | "nickname"
    | "preferred_username"
    | "profile"
    | "picture"
    | "website"
    | "gender"
    | "birthdate"
    | "zoneinfo"
    | "locale"
    | "updated_at" -> Ok("profile")
    "email" | "email_verified" -> Ok("email")
    "address" -> Ok("address")
    "phone_number" | "phone_number_verified" -> Ok("phone")
    _ -> Error(Nil)
  }
}

/// Default OIDC Core 1.0 §5.4 / §5.1 / §5.1.1 validator for login `ClaimMaterial`.
/// Checks reserved claim collisions, the 19-claim allowlist, and JSON value types
/// without trimming human text such as `name` or multiline `address.formatted`.
pub fn validate_oidc_claim_material(
  material: ClaimMaterial,
) -> Result(Nil, ClaimError) {
  use _ <- result.try(validate_login_reserved_claims(material))
  let custom = mikoshi_contracts.claim_material_claims(material)
  let keys = dict.keys(custom) |> list.sort(string.compare)
  let unsupported =
    keys
    |> list.filter(fn(k) { result.is_error(required_scope_for_user_claim(k)) })
  case unsupported {
    [_, ..] -> Error(UnsupportedUserClaims(unsupported))
    [] ->
      list.try_each(keys, fn(key) {
        case dict.get(custom, key) {
          Ok(value) -> validate_oidc_claim_value(key, value)
          Error(Nil) -> Ok(Nil)
        }
      })
  }
}

/// Default OIDC Core 1.0 §5.4 projector for `IdTokenClaimsPort`:
/// validates `material` and keeps only user claims whose required scope is granted on `grant`.
pub fn project_oidc_id_token_claims(
  grant: Grant,
  material: ClaimMaterial,
) -> Result(Dict(String, ClaimValue), ClaimError) {
  use _ <- result.try(validate_oidc_claim_material(material))
  let granted_scopes = grant.granted_scopes(grant)
  Ok(
    mikoshi_contracts.claim_material_claims(material)
    |> dict.filter(fn(key, _value) {
      case required_scope_for_user_claim(key) {
        Ok(req_scope_name) ->
          list.any(granted_scopes, fn(s) {
            mikoshi_kernel.scope_to_string(s) == req_scope_name
          })
        Error(Nil) -> False
      }
    }),
  )
}

/// Derives authoritative `IdTokenClaims` authentication context from `grant`.
pub fn id_token_claims_from_grant(
  grant grant: Grant,
  iss iss: IssuerUri,
  iat iat: Timestamp,
  exp exp: Timestamp,
  jti jti: String,
  nonce nonce: Option(String),
) -> IdTokenClaims {
  IdTokenClaims(
    iss: iss,
    sub: grant.grant_subject(grant),
    aud: grant.grant_client_id(grant),
    iat: iat,
    exp: exp,
    jti: jti,
    auth_time: grant.grant_auth_time(grant),
    amr: grant.grant_amr(grant),
    acr: grant.grant_acr(grant),
    sid: Some(grant.grant_sid(grant)),
    nonce: nonce,
  )
}

/// Builds an RFC 9068 Access Token claim map containing only authoritative standard claims.
pub fn build_access_token_claims(
  claims: AccessTokenClaims,
) -> Result(Dict(String, ClaimValue), ClaimError) {
  use _ <- result.try(validate_jti(claims.jti))
  use _ <- result.try(validate_timestamps(claims.iat, claims.exp))
  let normalized_scopes =
    claims.scopes
    |> list.unique
    |> list.sort(mikoshi_kernel.scope_compare)
  case normalized_scopes {
    [] -> Error(EmptyAccessTokenScope)
    _ -> {
      let scope_str =
        normalized_scopes
        |> list.map(mikoshi_kernel.scope_to_string)
        |> string.join(" ")
      Ok(
        dict.from_list([
          #(
            "iss",
            mikoshi_contracts.StringClaim(mikoshi_kernel.issuer_uri_to_string(
              claims.iss,
            )),
          ),
          #(
            "sub",
            mikoshi_contracts.StringClaim(mikoshi_kernel.subject_to_string(
              claims.sub,
            )),
          ),
          #(
            "aud",
            mikoshi_contracts.StringClaim(mikoshi_kernel.resource_uri_to_string(
              claims.aud,
            )),
          ),
          #(
            "iat",
            mikoshi_contracts.IntClaim(mikoshi_kernel.timestamp_to_unix_seconds(
              claims.iat,
            )),
          ),
          #(
            "exp",
            mikoshi_contracts.IntClaim(mikoshi_kernel.timestamp_to_unix_seconds(
              claims.exp,
            )),
          ),
          #("jti", mikoshi_contracts.StringClaim(claims.jti)),
          #(
            "client_id",
            mikoshi_contracts.StringClaim(mikoshi_kernel.client_id_to_string(
              claims.client_id,
            )),
          ),
          #("scope", mikoshi_contracts.StringClaim(scope_str)),
        ]),
      )
    }
  }
}

/// Builds an OIDC Core 1.0 ID Token claim map after enforcing protocol invariants
/// (no reserved claim collisions, no top-level nulls, valid `jti`/timestamps/auth strings)
/// over already-projected `custom_claims`.
pub fn build_id_token_claims(
  claims: IdTokenClaims,
  granted_scopes: List(Scope),
  custom_claims: Dict(String, ClaimValue),
) -> Result(Dict(String, ClaimValue), ClaimError) {
  use _ <- result.try(validate_no_reserved_claims(custom_claims))
  use _ <- result.try(reject_null_claims(custom_claims))
  use _ <- result.try(
    case list.any(granted_scopes, mikoshi_kernel.is_openid_scope) {
      True -> Ok(Nil)
      False -> Error(MissingOpenidScope)
    },
  )
  use _ <- result.try(validate_jti(claims.jti))
  use _ <- result.try(validate_timestamps(claims.iat, claims.exp))
  use _ <- result.try(
    case
      mikoshi_kernel.timestamp_to_unix_seconds(claims.auth_time) == 0
      || mikoshi_kernel.timestamp_is_after(claims.auth_time, claims.iat)
    {
      True -> Error(InvalidTokenTimestamps)
      False -> Ok(Nil)
    },
  )
  use _ <- result.try(validate_id_token_strings(claims))

  let base =
    dict.from_list([
      #(
        "iss",
        mikoshi_contracts.StringClaim(mikoshi_kernel.issuer_uri_to_string(
          claims.iss,
        )),
      ),
      #(
        "sub",
        mikoshi_contracts.StringClaim(mikoshi_kernel.subject_to_string(
          claims.sub,
        )),
      ),
      #(
        "aud",
        mikoshi_contracts.StringClaim(mikoshi_kernel.client_id_to_string(
          claims.aud,
        )),
      ),
      #(
        "iat",
        mikoshi_contracts.IntClaim(mikoshi_kernel.timestamp_to_unix_seconds(
          claims.iat,
        )),
      ),
      #(
        "exp",
        mikoshi_contracts.IntClaim(mikoshi_kernel.timestamp_to_unix_seconds(
          claims.exp,
        )),
      ),
      #("jti", mikoshi_contracts.StringClaim(claims.jti)),
      #(
        "auth_time",
        mikoshi_contracts.IntClaim(mikoshi_kernel.timestamp_to_unix_seconds(
          claims.auth_time,
        )),
      ),
    ])
  let with_amr = case claims.amr {
    [] -> base
    amr ->
      dict.insert(
        base,
        "amr",
        mikoshi_contracts.ListClaim(list.map(amr, mikoshi_contracts.StringClaim)),
      )
  }
  let with_acr = insert_optional_string(with_amr, "acr", claims.acr)
  let with_sid = insert_optional_string(with_acr, "sid", claims.sid)
  let authoritative = insert_optional_string(with_sid, "nonce", claims.nonce)
  Ok(dict.merge(custom_claims, authoritative))
}

/// Builds an OIDC Back-Channel Logout 1.0 §2.4 Logout Token claim map (`typ: "logout+jwt"`).
/// Requires at least one of `sub` or `sid`, sets the mandatory `events` member, and
/// never includes `nonce`.
pub fn build_logout_token_claims(
  claims: LogoutTokenClaims,
) -> Result(Dict(String, ClaimValue), ClaimError) {
  use _ <- result.try(validate_jti(claims.jti))
  use _ <- result.try(validate_timestamps(claims.iat, claims.exp))
  use _ <- result.try(validate_trimmed_optional("sid", claims.sid))
  use _ <- result.try(case claims.sub, claims.sid {
    None, None -> Error(MissingLogoutSubjectAndSid)
    _, _ -> Ok(Nil)
  })
  let events_claim =
    mikoshi_contracts.ObjectClaim(
      dict.from_list([
        #(
          backchannel_logout_event_uri,
          mikoshi_contracts.ObjectClaim(dict.new()),
        ),
      ]),
    )
  let base =
    dict.from_list([
      #(
        "iss",
        mikoshi_contracts.StringClaim(mikoshi_kernel.issuer_uri_to_string(
          claims.iss,
        )),
      ),
      #(
        "aud",
        mikoshi_contracts.StringClaim(mikoshi_kernel.client_id_to_string(
          claims.aud,
        )),
      ),
      #(
        "iat",
        mikoshi_contracts.IntClaim(mikoshi_kernel.timestamp_to_unix_seconds(
          claims.iat,
        )),
      ),
      #(
        "exp",
        mikoshi_contracts.IntClaim(mikoshi_kernel.timestamp_to_unix_seconds(
          claims.exp,
        )),
      ),
      #("jti", mikoshi_contracts.StringClaim(claims.jti)),
      #("events", events_claim),
    ])
  let with_sub =
    insert_optional_string(
      base,
      "sub",
      option.map(claims.sub, mikoshi_kernel.subject_to_string),
    )
  Ok(insert_optional_string(with_sub, "sid", claims.sid))
}

fn validate_oidc_claim_value(
  key: String,
  value: ClaimValue,
) -> Result(Nil, ClaimError) {
  case key {
    "email_verified" | "phone_number_verified" ->
      case value {
        mikoshi_contracts.BoolClaim(_) -> Ok(Nil)
        _ -> Error(InvalidUserClaimValue(key: key, expected: "boolean"))
      }
    "updated_at" ->
      case value {
        mikoshi_contracts.IntClaim(n) if n >= 0 -> Ok(Nil)
        _ ->
          Error(InvalidUserClaimValue(
            key: key,
            expected: "non-negative integer",
          ))
      }
    "address" -> validate_address_value(value)
    _ ->
      case value {
        mikoshi_contracts.StringClaim(_) -> Ok(Nil)
        _ -> Error(InvalidUserClaimValue(key: key, expected: "string"))
      }
  }
}

fn validate_address_value(value: ClaimValue) -> Result(Nil, ClaimError) {
  case value {
    mikoshi_contracts.ObjectClaim(fields) -> {
      let keys = dict.keys(fields) |> list.sort(string.compare)
      let invalid_keys =
        list.filter(keys, fn(k) { !is_allowed_address_field(k) })
      case invalid_keys {
        [first, ..] ->
          Error(InvalidAddressClaim("unsupported address field: " <> first))
        [] ->
          list.try_each(keys, fn(k) {
            case dict.get(fields, k) {
              Ok(mikoshi_contracts.StringClaim(_)) -> Ok(Nil)
              Ok(_) ->
                Error(InvalidAddressClaim("address field must be string: " <> k))
              Error(Nil) -> Ok(Nil)
            }
          })
      }
    }
    _ -> Error(InvalidAddressClaim("address claim must be an object"))
  }
}

fn reject_null_claims(
  custom: Dict(String, ClaimValue),
) -> Result(Nil, ClaimError) {
  dict.keys(custom)
  |> list.sort(string.compare)
  |> list.try_each(fn(key) {
    case dict.get(custom, key) {
      Ok(mikoshi_contracts.NullClaim) ->
        Error(InvalidUserClaimValue(key: key, expected: "non-null claim value"))
      _ -> Ok(Nil)
    }
  })
}

fn is_allowed_address_field(field: String) -> Bool {
  case field {
    "formatted"
    | "street_address"
    | "locality"
    | "region"
    | "postal_code"
    | "country" -> True
    _ -> False
  }
}

fn validate_jti(jti: String) -> Result(Nil, ClaimError) {
  case jti != "" && string.trim(jti) == jti {
    True -> Ok(Nil)
    False -> Error(EmptyJti)
  }
}

fn validate_timestamps(
  iat: Timestamp,
  exp: Timestamp,
) -> Result(Nil, ClaimError) {
  case mikoshi_kernel.timestamp_is_before(iat, exp) {
    True -> Ok(Nil)
    False -> Error(InvalidTokenTimestamps)
  }
}

fn validate_id_token_strings(claims: IdTokenClaims) -> Result(Nil, ClaimError) {
  use _ <- result.try(
    list.try_each(claims.amr, fn(entry) {
      case entry != "" && string.trim(entry) == entry {
        True -> Ok(Nil)
        False -> Error(InvalidIdTokenClaim("amr"))
      }
    }),
  )
  use _ <- result.try(validate_trimmed_optional("acr", claims.acr))
  use _ <- result.try(validate_trimmed_optional("sid", claims.sid))
  case claims.nonce {
    None -> Ok(Nil)
    Some(n) ->
      case string.trim(n) != "" {
        True -> Ok(Nil)
        False -> Error(InvalidIdTokenClaim("nonce"))
      }
  }
}

fn validate_trimmed_optional(
  field: String,
  value: Option(String),
) -> Result(Nil, ClaimError) {
  case value {
    None -> Ok(Nil)
    Some(s) ->
      case s != "" && string.trim(s) == s {
        True -> Ok(Nil)
        False -> Error(InvalidIdTokenClaim(field))
      }
  }
}

fn insert_optional_string(
  target: Dict(String, ClaimValue),
  key: String,
  value: Option(String),
) -> Dict(String, ClaimValue) {
  case value {
    None -> target
    Some(s) -> dict.insert(target, key, mikoshi_contracts.StringClaim(s))
  }
}
