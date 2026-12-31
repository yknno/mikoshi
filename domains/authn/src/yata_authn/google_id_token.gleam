import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import mikoshi_contracts.{type VerifiedExternalIdentity}
import mikoshi_kernel.{type Timestamp, type TokenHash}
import yata_authn

pub const max_clock_skew_seconds = 60

pub const max_token_age_seconds = 600

pub const max_kid_bytes = 256

pub const max_sub_bytes = 255

const google_issuer_https = "https://accounts.google.com"

const google_issuer_bare = "accounts.google.com"

/// Parsed JWS protected-header fields fed into pure header validation.
pub type JwsHeaderInput {
  JwsHeaderInput(
    alg: String,
    typ: Option(String),
    kid: Option(String),
    has_crit: Bool,
  )
}

/// Parsed Google OIDC ID Token payload claims fed into pure validation.
/// Signature verification and strict RFC 8259 duplicate-key JSON parsing
/// happen in `apps/yata` before invoking `validate_id_token_claims`.
pub type GoogleIdTokenClaimsInput {
  GoogleIdTokenClaimsInput(
    iss: String,
    aud: List(String),
    azp: Option(String),
    sub: String,
    nonce: Option(String),
    iat: Int,
    exp: Int,
    auth_time: Option(Int),
    email: Option(String),
    email_verified: Option(Bool),
    name: Option(String),
    given_name: Option(String),
    family_name: Option(String),
    picture: Option(String),
    locale: Option(String),
  )
}

pub type GoogleIdTokenError {
  UnsupportedAlgorithm(String)
  UnsupportedHeaderTyp(String)
  CriticalHeaderNotSupported
  MissingKid
  InvalidKid
  InvalidIssuer
  MissingAudience
  AudienceMismatch
  MissingAuthorizedParty
  AuthorizedPartyMismatch
  MissingNonce
  NonceMismatch
  InvalidTimestamps
  TokenExpired
  TokenTooOld
  TokenIssuedInFuture
  InvalidAuthTime
  InvalidSubject
  InvalidEmailClaim(mikoshi_contracts.IdentityContractError)
  IdentityRejected(mikoshi_contracts.IdentityContractError)
  InvalidCryptoOutput
}

/// Validates a Google ID Token JWS protected header and returns the `kid`.
pub fn validate_jws_header(
  header: JwsHeaderInput,
) -> Result(String, GoogleIdTokenError) {
  use _ <- result.try(case header.has_crit {
    True -> Error(CriticalHeaderNotSupported)
    False -> Ok(Nil)
  })
  use _ <- result.try(case header.alg == "RS256" {
    True -> Ok(Nil)
    False -> Error(UnsupportedAlgorithm(header.alg))
  })
  use _ <- result.try(case header.typ {
    None -> Ok(Nil)
    Some(t) ->
      case string.lowercase(t) == "jwt" {
        True -> Ok(Nil)
        False -> Error(UnsupportedHeaderTyp(t))
      }
  })
  case header.kid {
    None -> Error(MissingKid)
    Some(raw_kid) ->
      case is_clean_bounded_utf8(raw_kid, max_kid_bytes) {
        True -> Ok(raw_kid)
        False -> Error(InvalidKid)
      }
  }
}

/// Validates Google OIDC ID Token claims (Spec v3 §4.2) and constructs an
/// opaque `VerifiedExternalIdentity` with `AssertedEmail` enforced from
/// `email_verified`.
pub fn validate_id_token_claims(
  claims claims: GoogleIdTokenClaimsInput,
  expected_client_id expected_client_id: String,
  expected_nonce expected_nonce: String,
  now now: Timestamp,
  sha256 sha256: fn(BitArray) -> BitArray,
  hash_equal hash_equal: fn(TokenHash, TokenHash) -> Bool,
) -> Result(VerifiedExternalIdentity, GoogleIdTokenError) {
  use _ <- result.try(
    case claims.iss == google_issuer_https || claims.iss == google_issuer_bare {
      True -> Ok(Nil)
      False -> Error(InvalidIssuer)
    },
  )
  use _ <- result.try(validate_audience_and_azp(
    claims.aud,
    claims.azp,
    expected_client_id,
  ))
  use _ <- result.try(validate_nonce(
    claims.nonce,
    expected_nonce,
    sha256,
    hash_equal,
  ))
  let now_sec = mikoshi_kernel.timestamp_to_unix_seconds(now)
  use _ <- result.try(case claims.iat > 0 && claims.exp > claims.iat {
    True -> Ok(Nil)
    False -> Error(InvalidTimestamps)
  })
  use _ <- result.try(case claims.iat <= now_sec + max_clock_skew_seconds {
    True -> Ok(Nil)
    False -> Error(TokenIssuedInFuture)
  })
  use _ <- result.try(case now_sec <= claims.exp + max_clock_skew_seconds {
    True -> Ok(Nil)
    False -> Error(TokenExpired)
  })
  use _ <- result.try(case now_sec - claims.iat <= max_token_age_seconds {
    True -> Ok(Nil)
    False -> Error(TokenTooOld)
  })
  use _ <- result.try(case is_clean_bounded_utf8(claims.sub, max_sub_bytes) {
    True -> Ok(Nil)
    False -> Error(InvalidSubject)
  })
  use raw_auth_sec <- result.try(case claims.auth_time {
    None -> Ok(claims.iat)
    Some(at) ->
      case at > 0 && at <= now_sec + max_clock_skew_seconds {
        True -> Ok(at)
        False -> Error(InvalidAuthTime)
      }
  })
  let clamped_auth_sec = int.min(raw_auth_sec, now_sec)
  use authenticated_at <- result.try(
    mikoshi_kernel.timestamp_from_unix_seconds(clamped_auth_sec)
    |> result.replace_error(InvalidAuthTime),
  )
  use asserted_email <- result.try(build_asserted_email(
    claims.email,
    claims.email_verified,
  ))
  mikoshi_contracts.new_verified_external_identity(
    provider: yata_authn.google_provider,
    provider_sub: claims.sub,
    email: asserted_email,
    display_name: claims.name,
    given_name: claims.given_name,
    family_name: claims.family_name,
    picture_url: claims.picture,
    locale: claims.locale,
    authenticated_at: authenticated_at,
    amr: ["ext_oidc"],
    acr: None,
  )
  |> result.map_error(IdentityRejected)
}

fn validate_audience_and_azp(
  aud: List(String),
  azp: Option(String),
  expected_client_id: String,
) -> Result(Nil, GoogleIdTokenError) {
  case aud {
    [] -> Error(MissingAudience)
    [_single] ->
      case list.contains(aud, expected_client_id) {
        False -> Error(AudienceMismatch)
        True ->
          case azp {
            None -> Ok(Nil)
            Some(actual_azp) ->
              case actual_azp == expected_client_id {
                True -> Ok(Nil)
                False -> Error(AuthorizedPartyMismatch)
              }
          }
      }
    _multiple ->
      case list.contains(aud, expected_client_id) {
        False -> Error(AudienceMismatch)
        True ->
          case azp {
            None -> Error(MissingAuthorizedParty)
            Some(actual_azp) ->
              case actual_azp == expected_client_id {
                True -> Ok(Nil)
                False -> Error(AuthorizedPartyMismatch)
              }
          }
      }
  }
}

fn validate_nonce(
  nonce: Option(String),
  expected_nonce: String,
  sha256: fn(BitArray) -> BitArray,
  hash_equal: fn(TokenHash, TokenHash) -> Bool,
) -> Result(Nil, GoogleIdTokenError) {
  case nonce {
    None | Some("") -> Error(MissingNonce)
    Some(actual) -> {
      use actual_hash <- result.try(
        mikoshi_kernel.token_hash_from_bytes(
          sha256(<<"yata:google-nonce:v1:", actual:utf8>>),
        )
        |> result.replace_error(InvalidCryptoOutput),
      )
      use expected_hash <- result.try(
        mikoshi_kernel.token_hash_from_bytes(
          sha256(<<"yata:google-nonce:v1:", expected_nonce:utf8>>),
        )
        |> result.replace_error(InvalidCryptoOutput),
      )
      case hash_equal(actual_hash, expected_hash) {
        True -> Ok(Nil)
        False -> Error(NonceMismatch)
      }
    }
  }
}

fn build_asserted_email(
  email: Option(String),
  email_verified: Option(Bool),
) -> Result(mikoshi_contracts.AssertedEmail, GoogleIdTokenError) {
  case email, email_verified {
    None, _ | Some(""), _ -> Ok(mikoshi_contracts.no_asserted_email())
    Some(raw), Some(True) ->
      mikoshi_contracts.verified_email(raw)
      |> result.map_error(InvalidEmailClaim)
    Some(raw), Some(False) | Some(raw), None ->
      case mikoshi_contracts.unverified_email(raw) {
        Ok(val) -> Ok(val)
        Error(_) -> Ok(mikoshi_contracts.no_asserted_email())
      }
  }
}

fn is_clean_bounded_utf8(raw: String, max_bytes: Int) -> Bool {
  let bytes = <<raw:utf8>>
  let size = bit_array.byte_size(bytes)
  raw != ""
  && string.trim(raw) == raw
  && size >= 1
  && size <= max_bytes
  && no_ascii_control_bytes(bytes)
}

fn no_ascii_control_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> if b >= 0x20 && b != 0x7F -> no_ascii_control_bytes(rest)
    _ -> False
  }
}
