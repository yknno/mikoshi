import gleam/dict.{type Dict}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import mikoshi_contracts.{type ClaimMaterial, type ClaimValue}
import mikoshi_kernel.{
  type ClientId, type ResourceUri, type Subject, type Timestamp,
}

pub type ClaimError {
  ReservedClaimCollision(List(String))
}

/// Authoritative OAuth/OIDC claims controlled exclusively by `kukuri`.
pub type StandardClaims {
  StandardClaims(
    iss: ResourceUri,
    sub: Subject,
    aud: ResourceUri,
    iat: Timestamp,
    exp: Timestamp,
    jti: String,
    client_id: ClientId,
    scope: String,
    sid: Option(String),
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
    | "c_hash" -> True
    _ -> False
  }
}

/// Builds a token claim map by rejecting any reserved claim collision in `material`
/// before overlaying authoritative `standard` claims.
pub fn build_token_claims(
  standard: StandardClaims,
  material: ClaimMaterial,
) -> Result(Dict(String, ClaimValue), ClaimError) {
  let custom = mikoshi_contracts.claim_material_claims(material)
  let collisions =
    dict.keys(custom)
    |> list.filter(is_reserved_claim)
    |> list.sort(string.compare)

  case collisions {
    [_, ..] -> Error(ReservedClaimCollision(collisions))
    [] -> {
      let base =
        dict.from_list([
          #(
            "iss",
            mikoshi_contracts.StringClaim(mikoshi_kernel.resource_uri_to_string(
              standard.iss,
            )),
          ),
          #(
            "sub",
            mikoshi_contracts.StringClaim(mikoshi_kernel.subject_to_string(
              standard.sub,
            )),
          ),
          #(
            "aud",
            mikoshi_contracts.StringClaim(mikoshi_kernel.resource_uri_to_string(
              standard.aud,
            )),
          ),
          #(
            "iat",
            mikoshi_contracts.IntClaim(mikoshi_kernel.timestamp_to_unix_seconds(
              standard.iat,
            )),
          ),
          #(
            "exp",
            mikoshi_contracts.IntClaim(mikoshi_kernel.timestamp_to_unix_seconds(
              standard.exp,
            )),
          ),
          #("jti", mikoshi_contracts.StringClaim(standard.jti)),
          #(
            "client_id",
            mikoshi_contracts.StringClaim(mikoshi_kernel.client_id_to_string(
              standard.client_id,
            )),
          ),
          #("scope", mikoshi_contracts.StringClaim(standard.scope)),
        ])
      let with_sid = case standard.sid {
        None -> base
        Some(sid) ->
          dict.insert(base, "sid", mikoshi_contracts.StringClaim(sid))
      }
      Ok(dict.merge(custom, with_sid))
    }
  }
}
