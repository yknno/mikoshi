import gleam/bit_array
import gleam/crypto
import gleam/dynamic/decode
import gleam/http.{Get, Post}
import gleam/http/request
import gleam/httpc
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import gleam/uri
import gose
import gose/jose/jwk
import gose/jose/jws
import mikoshi_contracts.{type VerifiedExternalIdentity}
import mikoshi_kernel.{type Timestamp}
import yata/port.{type GoogleProviderEndpoints}
import yata_authn/google_id_token
import yata_authn/jwks_cache

pub const max_response_bytes = 65_536

pub type GoogleClientError {
  HttpRequestFailed(String)
  HttpStatusError(Int)
  ResponseTooLarge
  MalformedJson(String)
  InvalidTokenResponse(String)
  InvalidIdTokenHeader(google_id_token.GoogleIdTokenError)
  UnknownSigningKey(String)
  InvalidIdTokenSignature
  InvalidIdTokenClaims(google_id_token.GoogleIdTokenError)
}

pub type FetchedJwks {
  FetchedJwks(keys: List(jwks_cache.CachedJwk), max_age_seconds: Int)
}

/// Fetches Google's JWKS document using `gleam_httpc` (5s default timeout,
/// TLS verification enabled, redirects disabled, 64 KiB body cap, zero new FFI).
pub fn fetch_jwks(
  endpoints: GoogleProviderEndpoints,
) -> Result(FetchedJwks, GoogleClientError) {
  use req <- result.try(
    request.to(endpoints.jwks_url)
    |> result.replace_error(HttpRequestFailed("invalid_jwks_url")),
  )
  let req =
    req
    |> request.set_method(Get)
    |> request.set_header("accept", "application/json")
    |> request.set_body(<<>>)
  let cfg =
    httpc.configure()
    |> httpc.timeout(endpoints.timeout_ms)
    |> httpc.follow_redirects(False)
    |> httpc.verify_tls(endpoints.verify_tls)
  use resp <- result.try(
    httpc.dispatch_bits(cfg, req)
    |> result.replace_error(HttpRequestFailed("jwks_http_error")),
  )
  use _ <- result.try(case resp.status == 200 {
    True -> Ok(Nil)
    False -> Error(HttpStatusError(resp.status))
  })
  use _ <- result.try(
    case bit_array.byte_size(resp.body) <= max_response_bytes {
      True -> Ok(Nil)
      False -> Error(ResponseTooLarge)
    },
  )
  let cc = list.key_find(resp.headers, "cache-control") |> option.from_result
  let max_age = jwks_cache.parse_cache_control_max_age(cc)
  use keys <- result.try(parse_jwks_body(resp.body))
  Ok(FetchedJwks(keys: keys, max_age_seconds: max_age))
}

pub fn parse_jwks_body(
  body: BitArray,
) -> Result(List(jwks_cache.CachedJwk), GoogleClientError) {
  let entry_decoder = {
    use kty <- decode.field("kty", decode.string)
    use kid <- decode.optional_field(
      "kid",
      None,
      decode.optional(decode.string),
    )
    use n <- decode.optional_field("n", None, decode.optional(decode.string))
    use e <- decode.optional_field("e", None, decode.optional(decode.string))
    decode.success(#(kty, kid, n, e))
  }
  let doc_decoder = {
    use entries <- decode.field("keys", decode.list(entry_decoder))
    decode.success(entries)
  }
  use entries <- result.try(
    json.parse_bits(from: body, using: doc_decoder)
    |> result.replace_error(MalformedJson("invalid_jwks_json")),
  )
  let keys =
    list.filter_map(entries, fn(entry) {
      case entry {
        #("RSA", Some(kid), Some(n), Some(e))
          if kid != "" && n != "" && e != ""
        -> Ok(jwks_cache.CachedJwk(kid: kid, n: n, e: e))
        _ -> Error(Nil)
      }
    })
  Ok(keys)
}

/// Exchanges an authorization code for a raw `id_token` string.
/// NEVER retries on failure (Spec v3 §4.2).
pub fn exchange_code_for_id_token(
  endpoints endpoints: GoogleProviderEndpoints,
  client_id client_id: String,
  client_secret client_secret: String,
  redirect_uri redirect_uri: String,
  code code: String,
  code_verifier code_verifier: String,
) -> Result(String, GoogleClientError) {
  use req <- result.try(
    request.to(endpoints.token_url)
    |> result.replace_error(HttpRequestFailed("invalid_token_url")),
  )
  let form_body =
    uri.query_to_string([
      #("grant_type", "authorization_code"),
      #("code", code),
      #("client_id", client_id),
      #("client_secret", client_secret),
      #("redirect_uri", redirect_uri),
      #("code_verifier", code_verifier),
    ])
  let req =
    req
    |> request.set_method(Post)
    |> request.set_header("content-type", "application/x-www-form-urlencoded")
    |> request.set_header("accept", "application/json")
    |> request.set_body(<<form_body:utf8>>)
  let cfg =
    httpc.configure()
    |> httpc.timeout(endpoints.timeout_ms)
    |> httpc.follow_redirects(False)
    |> httpc.verify_tls(endpoints.verify_tls)
  use resp <- result.try(
    httpc.dispatch_bits(cfg, req)
    |> result.replace_error(HttpRequestFailed("token_http_error")),
  )
  use _ <- result.try(case resp.status == 200 {
    True -> Ok(Nil)
    False -> Error(HttpStatusError(resp.status))
  })
  use _ <- result.try(
    case bit_array.byte_size(resp.body) <= max_response_bytes {
      True -> Ok(Nil)
      False -> Error(ResponseTooLarge)
    },
  )
  let decoder = {
    use id_tok <- decode.field("id_token", decode.string)
    decode.success(id_tok)
  }
  use id_token <- result.try(
    json.parse_bits(from: resp.body, using: decoder)
    |> result.replace_error(InvalidTokenResponse("missing_or_invalid_id_token")),
  )
  case id_token != "" {
    True -> Ok(id_token)
    False -> Error(InvalidTokenResponse("empty_id_token"))
  }
}

/// Parses and validates the JWS protected header, returning the validated `kid`.
pub fn parse_and_validate_id_token_header(
  id_token: String,
) -> Result(String, GoogleClientError) {
  use header_b64 <- result.try(case string.split(id_token, ".") {
    [h, p, s] if h != "" && p != "" && s != "" -> Ok(h)
    _ -> Error(MalformedJson("invalid_jws_compact_format"))
  })
  use header_bytes <- result.try(
    bit_array.base64_url_decode(header_b64)
    |> result.replace_error(MalformedJson("invalid_jws_header_base64")),
  )
  let header_decoder = {
    use alg <- decode.field("alg", decode.string)
    use typ <- decode.optional_field(
      "typ",
      None,
      decode.optional(decode.string),
    )
    use kid <- decode.optional_field(
      "kid",
      None,
      decode.optional(decode.string),
    )
    use crit_present <- decode.optional_field(
      "crit",
      False,
      decode.map(decode.dynamic, fn(_) { True }),
    )
    decode.success(google_id_token.JwsHeaderInput(
      alg: alg,
      typ: typ,
      kid: kid,
      has_crit: crit_present,
    ))
  }
  use header <- result.try(
    json.parse_bits(from: header_bytes, using: header_decoder)
    |> result.replace_error(MalformedJson("invalid_jws_header_json")),
  )
  google_id_token.validate_jws_header(header)
  |> result.map_error(InvalidIdTokenHeader)
}

/// Verifies an RS256 Google ID Token signature against a cached RSA JWK and
/// validates all OIDC claims into an opaque `VerifiedExternalIdentity`.
pub fn verify_id_token_with_jwk(
  id_token id_token: String,
  jwk jwk_entry: jwks_cache.CachedJwk,
  expected_client_id expected_client_id: String,
  expected_nonce expected_nonce: String,
  now now: Timestamp,
) -> Result(VerifiedExternalIdentity, GoogleClientError) {
  use _ <- result.try(case verify_rs256_signature(id_token, jwk_entry) {
    True -> Ok(Nil)
    False -> Error(InvalidIdTokenSignature)
  })
  use payload_b64 <- result.try(case string.split(id_token, ".") {
    [_, p, _] -> Ok(p)
    _ -> Error(MalformedJson("invalid_jws_compact_format"))
  })
  use payload_bytes <- result.try(
    bit_array.base64_url_decode(payload_b64)
    |> result.replace_error(MalformedJson("invalid_jws_payload_base64")),
  )
  use claims <- result.try(parse_google_claims(payload_bytes))
  google_id_token.validate_id_token_claims(
    claims: claims,
    expected_client_id: expected_client_id,
    expected_nonce: expected_nonce,
    now: now,
    sha256: fn(bytes) { crypto.hash(crypto.Sha256, bytes) },
    hash_equal: fn(a, b) {
      crypto.secure_compare(
        mikoshi_kernel.token_hash_to_bytes(a),
        mikoshi_kernel.token_hash_to_bytes(b),
      )
    },
  )
  |> result.map_error(InvalidIdTokenClaims)
}

fn verify_rs256_signature(token: String, entry: jwks_cache.CachedJwk) -> Bool {
  let pub_json =
    json.object([
      #("kty", json.string("RSA")),
      #("kid", json.string(entry.kid)),
      #("n", json.string(entry.n)),
      #("e", json.string(entry.e)),
    ])
    |> json.to_string
  let alg = gose.DigitalSignature(gose.RsaPkcs1(gose.RsaPkcs1Sha256))
  let verified = {
    use pub_key <- result.try(
      jwk.from_json(pub_json) |> result.replace_error(Nil),
    )
    use verifier <- result.try(
      jws.verifier(alg, keys: [pub_key]) |> result.replace_error(Nil),
    )
    use parsed <- result.try(
      jws.parse_compact(token) |> result.replace_error(Nil),
    )
    use _ <- result.try(case jws.has_unencoded_payload(parsed) {
      True -> Error(Nil)
      False -> Ok(Nil)
    })
    jws.verify(verifier, parsed) |> result.replace_error(Nil)
  }
  verified == Ok(Nil)
}

fn parse_google_claims(
  payload_bytes: BitArray,
) -> Result(google_id_token.GoogleIdTokenClaimsInput, GoogleClientError) {
  let aud_decoder =
    decode.one_of(decode.string |> decode.map(fn(s) { [s] }), or: [
      decode.list(decode.string),
    ])
  let decoder = {
    use iss <- decode.field("iss", decode.string)
    use aud <- decode.optional_field("aud", [], aud_decoder)
    use azp <- decode.optional_field(
      "azp",
      None,
      decode.optional(decode.string),
    )
    use sub <- decode.field("sub", decode.string)
    use nonce <- decode.optional_field(
      "nonce",
      None,
      decode.optional(decode.string),
    )
    use iat <- decode.field("iat", decode.int)
    use exp <- decode.field("exp", decode.int)
    use auth_time <- decode.optional_field(
      "auth_time",
      None,
      decode.optional(decode.int),
    )
    use email <- decode.optional_field(
      "email",
      None,
      decode.optional(decode.string),
    )
    use email_verified <- decode.optional_field(
      "email_verified",
      None,
      decode.optional(decode.bool),
    )
    use name <- decode.optional_field(
      "name",
      None,
      decode.optional(decode.string),
    )
    use given_name <- decode.optional_field(
      "given_name",
      None,
      decode.optional(decode.string),
    )
    use family_name <- decode.optional_field(
      "family_name",
      None,
      decode.optional(decode.string),
    )
    use picture <- decode.optional_field(
      "picture",
      None,
      decode.optional(decode.string),
    )
    use locale <- decode.optional_field(
      "locale",
      None,
      decode.optional(decode.string),
    )
    decode.success(google_id_token.GoogleIdTokenClaimsInput(
      iss:,
      aud:,
      azp:,
      sub:,
      nonce:,
      iat:,
      exp:,
      auth_time:,
      email:,
      email_verified:,
      name:,
      given_name:,
      family_name:,
      picture:,
      locale:,
    ))
  }
  json.parse_bits(from: payload_bytes, using: decoder)
  |> result.replace_error(MalformedJson("invalid_id_token_claims_json"))
}
