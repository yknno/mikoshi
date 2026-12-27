import gleam/bit_array
import gleam/dict
import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/result
import gleam/string
import kukuri/port/userinfo_claims.{UserInfoContext}
import kukuri/usecase/types.{
  type Deps, type UsecaseError, type UserInfoResponse, UserInfoResponse,
}
import kukuri_grant/claims
import kukuri_grant/grant
import kukuri_keyring
import mikoshi_contracts
import mikoshi_kernel.{type ClientId, type KeyId, type Scope, type Subject}

const max_access_token_bytes = 8192

const max_identifier_bytes = 256

/// Verifies an RFC 9068 `at+jwt` Bearer Access Token targeting the issuer
/// (`aud == issuer`), checks `"openid"` scope presence, and projects OIDC
/// UserInfo claims through `deps.userinfo_claims` with zero DB writes and
/// zero cryptographic verification inside transactions.
pub fn get_userinfo(
  deps: Deps,
  raw_access_token: String,
) -> Result(UserInfoResponse, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  // Phase 0: Pre-transaction structural and JWS header validation.
  use #(header_kid, payload_bytes) <- result.try(parse_and_validate_jws_header(
    raw_access_token,
  ))
  // Phase 1: Consistent read-only snapshot of Keyring (8) only.
  use #(now, pub_key) <- result.try(
    types.with_read_tx(deps, fn(repos) {
      let now = deps.clock.now()
      use ring <- result.try(types.require_present(
        repos.get_keyring(),
        "keyring",
      ))
      case kukuri_keyring.get_key(ring, header_kid) {
        Error(_) -> Error(types.UserInfo(types.InvalidAccessToken))
        Ok(record) ->
          case record.status {
            kukuri_keyring.ActiveSigning(..) -> Ok(#(now, record.public_key))
            kukuri_keyring.Retired(retain_until:, ..) ->
              case mikoshi_kernel.timestamp_is_before(now, retain_until) {
                True -> Ok(#(now, record.public_key))
                False -> Error(types.UserInfo(types.InvalidAccessToken))
              }
            kukuri_keyring.PublishOnly(..)
            | kukuri_keyring.RevokedCompromised(..) ->
              Error(types.UserInfo(types.InvalidAccessToken))
          }
      }
    }),
  )
  // Phase 2: Out-of-transaction RS256 verification and RFC 9068 §4 claim checks.
  use _ <- result.try(
    case
      deps.crypto.verify_rs256_jws(
        raw_access_token,
        claims.AccessTokenJwt,
        pub_key.n,
        pub_key.e,
      )
    {
      True -> Ok(Nil)
      False -> Error(types.UserInfo(types.InvalidAccessToken))
    },
  )
  use #(subject, client_id, scopes) <- result.try(validate_access_token_claims(
    deps.config.issuer,
    now,
    payload_bytes,
  ))
  // Phase 3: Require `openid` scope (RFC 6750 403 insufficient_scope).
  use _ <- result.try(
    case
      list.any(scopes, fn(s) { mikoshi_kernel.scope_to_string(s) == "openid" })
    {
      True -> Ok(Nil)
      False -> Error(types.UserInfo(types.InsufficientUserInfoScope))
    },
  )
  // Phase 4: Resolve non-reserved UserInfo claims and bind authoritative `sub`.
  use resolved <- result.try(
    deps.userinfo_claims.resolve_claims(UserInfoContext(
      subject: subject,
      client_id: client_id,
      scopes: scopes,
    ))
    |> result.map_error(types.Claim),
  )
  use _ <- result.try(
    claims.validate_no_reserved_claims(resolved)
    |> result.map_error(types.Claim),
  )
  let final_claims =
    dict.insert(
      resolved,
      "sub",
      mikoshi_contracts.StringClaim(mikoshi_kernel.subject_to_string(subject)),
    )
  Ok(UserInfoResponse(subject: subject, claims: final_claims))
}

fn parse_and_validate_jws_header(
  raw_access_token: String,
) -> Result(#(KeyId, BitArray), UsecaseError) {
  let token_bytes = <<raw_access_token:utf8>>
  let token_size = bit_array.byte_size(token_bytes)
  use _ <- result.try(
    case
      token_size > 0
      && token_size <= max_access_token_bytes
      && is_non_ws_vchar_bytes(token_bytes)
    {
      True -> Ok(Nil)
      False -> Error(types.UserInfo(types.InvalidAccessToken))
    },
  )
  use #(header_b64, payload_b64, sig_b64) <- result.try(
    case string.split(raw_access_token, ".") {
      [h, p, s] if h != "" && p != "" && s != "" -> Ok(#(h, p, s))
      _ -> Error(types.UserInfo(types.InvalidAccessToken))
    },
  )
  use header_bytes <- result.try(decode_canonical_b64url(header_b64))
  use payload_bytes <- result.try(decode_canonical_b64url(payload_b64))
  use _sig_bytes <- result.try(decode_canonical_b64url(sig_b64))
  use header_dict <- result.try(
    json.parse_bits(header_bytes, decode.dict(decode.string, decode.dynamic))
    |> result.replace_error(types.UserInfo(types.InvalidAccessToken)),
  )
  use _ <- result.try(
    case dict.has_key(header_dict, "crit") || dict.has_key(header_dict, "b64") {
      True -> Error(types.UserInfo(types.InvalidAccessToken))
      False -> Ok(Nil)
    },
  )
  let header_decoder = {
    use alg <- decode.field("alg", decode.string)
    use typ <- decode.field("typ", decode.string)
    use raw_kid <- decode.field("kid", decode.string)
    decode.success(#(alg, typ, raw_kid))
  }
  use #(alg, typ, raw_kid) <- result.try(
    json.parse_bits(header_bytes, header_decoder)
    |> result.replace_error(types.UserInfo(types.InvalidAccessToken)),
  )
  use _ <- result.try(
    case alg == "RS256" && typ == claims.jwt_typ_header(claims.AccessTokenJwt) {
      True -> Ok(Nil)
      False -> Error(types.UserInfo(types.InvalidAccessToken))
    },
  )
  use _ <- result.try(
    case is_valid_vschar_bounded(raw_kid, max_identifier_bytes) {
      True -> Ok(Nil)
      False -> Error(types.UserInfo(types.InvalidAccessToken))
    },
  )
  use header_kid <- result.try(
    mikoshi_kernel.new_key_id(raw_kid)
    |> result.replace_error(types.UserInfo(types.InvalidAccessToken)),
  )
  Ok(#(header_kid, payload_bytes))
}

fn validate_access_token_claims(
  issuer: mikoshi_kernel.IssuerUri,
  now: mikoshi_kernel.Timestamp,
  payload_bytes: BitArray,
) -> Result(#(Subject, ClientId, List(Scope)), UsecaseError) {
  let invalid = Error(types.UserInfo(types.InvalidAccessToken))
  use payload_dict <- result.try(
    json.parse_bits(payload_bytes, decode.dict(decode.string, decode.dynamic))
    |> result.replace_error(types.UserInfo(types.InvalidAccessToken)),
  )
  use _ <- result.try(case dict.has_key(payload_dict, "cnf") {
    True -> invalid
    False -> Ok(Nil)
  })
  let now_sec = mikoshi_kernel.timestamp_to_unix_seconds(now)
  use _ <- result.try(case dict.has_key(payload_dict, "nbf") {
    False -> Ok(Nil)
    True ->
      case json.parse_bits(payload_bytes, decode.at(["nbf"], decode.int)) {
        Ok(nbf_val) if now_sec >= nbf_val -> Ok(Nil)
        _ -> invalid
      }
  })
  let claims_decoder = {
    use iss <- decode.field("iss", decode.string)
    use aud <- decode.field("aud", decode.string)
    use iat <- decode.field("iat", decode.int)
    use exp <- decode.field("exp", decode.int)
    use jti <- decode.field("jti", decode.string)
    use sub <- decode.field("sub", decode.string)
    use client_id <- decode.field("client_id", decode.string)
    use scope_str <- decode.field("scope", decode.string)
    decode.success(#(iss, aud, iat, exp, jti, sub, client_id, scope_str))
  }
  use #(iss, aud, iat, exp, raw_jti, raw_sub, raw_cid, raw_scope) <- result.try(
    json.parse_bits(payload_bytes, claims_decoder)
    |> result.replace_error(types.UserInfo(types.InvalidAccessToken)),
  )
  let issuer_str = mikoshi_kernel.issuer_uri_to_string(issuer)
  use _ <- result.try(
    case
      iss == issuer_str
      && aud == issuer_str
      && iat > 0
      && exp > iat
      && iat <= now_sec
      && now_sec < exp
      && raw_jti != ""
      && string.trim(raw_jti) == raw_jti
      && is_valid_vschar_bounded(raw_cid, max_identifier_bytes)
    {
      True -> Ok(Nil)
      False -> invalid
    },
  )
  use subject <- result.try(
    mikoshi_kernel.new_subject(raw_sub)
    |> result.replace_error(types.UserInfo(types.InvalidAccessToken)),
  )
  use client_id <- result.try(
    mikoshi_kernel.new_client_id(raw_cid)
    |> result.replace_error(types.UserInfo(types.InvalidAccessToken)),
  )
  use scopes <- result.try(case raw_scope {
    "" -> Error(types.UserInfo(types.InvalidAccessToken))
    _ -> {
      use parsed <- result.try(
        raw_scope
        |> string.split(" ")
        |> list.try_map(mikoshi_kernel.new_scope)
        |> result.replace_error(types.UserInfo(types.InvalidAccessToken)),
      )
      grant.normalize_scopes(parsed)
      |> result.replace_error(types.UserInfo(types.InvalidAccessToken))
    }
  })
  Ok(#(subject, client_id, scopes))
}

fn decode_canonical_b64url(segment: String) -> Result(BitArray, UsecaseError) {
  case string.contains(segment, "=") {
    True -> Error(types.UserInfo(types.InvalidAccessToken))
    False ->
      case bit_array.base64_url_decode(segment) {
        Ok(decoded) ->
          case
            bit_array.byte_size(decoded) > 0
            && bit_array.base64_url_encode(decoded, False) == segment
          {
            True -> Ok(decoded)
            False -> Error(types.UserInfo(types.InvalidAccessToken))
          }
        Error(_) -> Error(types.UserInfo(types.InvalidAccessToken))
      }
  }
}

fn is_non_ws_vchar_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<byte, rest:bits>> if byte >= 0x21 && byte <= 0x7E ->
      is_non_ws_vchar_bytes(rest)
    _ -> False
  }
}

fn is_valid_vschar_bounded(value: String, max_bytes: Int) -> Bool {
  let bytes = <<value:utf8>>
  let size = bit_array.byte_size(bytes)
  size > 0 && size <= max_bytes && is_vschar_bytes(bytes)
}

fn is_vschar_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<byte, rest:bits>> if byte >= 0x20 && byte <= 0x7E -> is_vschar_bytes(rest)
    _ -> False
  }
}
