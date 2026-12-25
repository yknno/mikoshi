import gleam/dict.{type Dict}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import mikoshi_contracts.{type ClaimMaterial, type ClaimValue}
import mikoshi_kernel.{
  type ClientId, type IssuerUri, type ResourceUri, type Scope, type Subject,
  type Timestamp,
}

/// JWT `typ` header distinguishing RFC 9068 Access Tokens from OIDC ID Tokens.
pub type JwtTyp {
  AccessTokenJwt
  IdTokenJwt
}

pub fn jwt_typ_header(typ: JwtTyp) -> String {
  case typ {
    AccessTokenJwt -> "at+jwt"
    IdTokenJwt -> "JWT"
  }
}

pub type ClaimError {
  ReservedClaimCollision(List(String))
  UnsupportedUserClaims(List(String))
  InvalidAddressClaim(String)
  MissingOpenidScope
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

/// Checks whether a claim key is reserved and cannot be supplied by `ClaimMaterial`.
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
    | "cnf"
    | "act"
    | "may_act"
    | "events" -> True
    _ -> False
  }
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

/// Validates external login `ClaimMaterial` against reserved claims, the OIDC §5.4
/// scope-to-claim allowlist, and the OIDC §5.1.1 `address` object shape.
pub fn validate_login_claim_material(
  material: ClaimMaterial,
) -> Result(Nil, ClaimError) {
  let custom = mikoshi_contracts.claim_material_claims(material)
  let keys = dict.keys(custom)
  let collisions =
    keys
    |> list.filter(is_reserved_claim)
    |> list.sort(string.compare)

  case collisions {
    [_, ..] -> Error(ReservedClaimCollision(collisions))
    [] -> {
      let unsupported =
        keys
        |> list.filter(fn(k) {
          result.is_error(required_scope_for_user_claim(k))
        })
        |> list.sort(string.compare)
      case unsupported {
        [_, ..] -> Error(UnsupportedUserClaims(unsupported))
        [] -> validate_address_claim(custom)
      }
    }
  }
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

/// Builds an OIDC Core 1.0 ID Token claim map after re-validating `material`
/// and filtering user claims strictly by `granted_scopes`.
pub fn build_id_token_claims(
  claims: IdTokenClaims,
  granted_scopes: List(Scope),
  material: ClaimMaterial,
) -> Result(Dict(String, ClaimValue), ClaimError) {
  use _ <- result.try(validate_login_claim_material(material))
  use _ <- result.try(
    case list.any(granted_scopes, mikoshi_kernel.is_openid_scope) {
      True -> Ok(Nil)
      False -> Error(MissingOpenidScope)
    },
  )
  use _ <- result.try(validate_jti(claims.jti))
  use _ <- result.try(validate_timestamps(claims.iat, claims.exp))

  let filtered_user_claims =
    mikoshi_contracts.claim_material_claims(material)
    |> dict.filter(fn(key, _value) {
      case required_scope_for_user_claim(key) {
        Ok(req_scope_name) ->
          list.any(granted_scopes, fn(s) {
            mikoshi_kernel.scope_to_string(s) == req_scope_name
          })
        Error(Nil) -> False
      }
    })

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
  Ok(dict.merge(filtered_user_claims, authoritative))
}

fn validate_address_claim(
  custom: Dict(String, ClaimValue),
) -> Result(Nil, ClaimError) {
  case dict.get(custom, "address") {
    Error(Nil) -> Ok(Nil)
    Ok(mikoshi_contracts.ObjectClaim(fields)) -> {
      let invalid_keys =
        dict.keys(fields)
        |> list.filter(fn(k) { !is_allowed_address_field(k) })
        |> list.sort(string.compare)
      case invalid_keys {
        [] -> Ok(Nil)
        [first, ..] ->
          Error(InvalidAddressClaim("unsupported address field: " <> first))
      }
    }
    Ok(_) -> Error(InvalidAddressClaim("address claim must be an object"))
  }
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
