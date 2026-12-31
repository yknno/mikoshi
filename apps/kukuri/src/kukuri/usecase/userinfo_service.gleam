import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/dynamic.{type Dynamic}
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
import mikoshi_contracts.{type ClaimValue}
import mikoshi_kernel.{
  type ClientId, type KeyId, type ResourceUri, type Scope, type Subject,
}

const max_access_token_bytes = 8192

const max_identifier_bytes = 256

const min_rsa_signature_bytes = 256

const max_rsa_signature_bytes = 2048

/// Bounded NTP clock-skew leeway matching `kukuri_flow` and `kukuri_grant/refresh`.
pub const max_clock_skew_seconds = 5

/// Verified RFC 9068 `at+jwt` claims returned by `verify_access_token`.
pub type VerifiedAccessToken {
  VerifiedAccessToken(
    subject: Subject,
    client_id: ClientId,
    aud: ResourceUri,
    scopes: List(Scope),
  )
}

/// Verifies an RFC 9068 `at+jwt` Bearer Access Token targeting
/// `expected_audience` with zero DB writes and zero cryptographic verification
/// inside transactions.
pub fn verify_access_token(
  deps: Deps,
  expected_audience: ResourceUri,
  raw_access_token: String,
) -> Result(VerifiedAccessToken, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  // Phase 0: Pre-transaction structural, signature-length, and JWS header validation.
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
    expected_audience,
    now,
    payload_bytes,
  ))
  Ok(VerifiedAccessToken(
    subject: subject,
    client_id: client_id,
    aud: expected_audience,
    scopes: scopes,
  ))
}

/// Verifies an RFC 9068 `at+jwt` Bearer Access Token targeting the issuer
/// (`aud == issuer`), checks `"openid"` scope presence, and projects OIDC
/// UserInfo claims through `deps.userinfo_claims` with zero DB writes and
/// zero cryptographic verification inside transactions.
pub fn get_userinfo(
  deps: Deps,
  raw_access_token: String,
) -> Result(UserInfoResponse, UsecaseError) {
  use verified <- result.try(verify_access_token(
    deps,
    mikoshi_kernel.issuer_uri_to_resource_uri(deps.config.issuer),
    raw_access_token,
  ))
  // Phase 3: Require `openid` scope (RFC 6750 403 insufficient_scope).
  use _ <- result.try(
    case
      list.any(verified.scopes, fn(s) {
        mikoshi_kernel.scope_to_string(s) == "openid"
      })
    {
      True -> Ok(Nil)
      False -> Error(types.UserInfo(types.InsufficientUserInfoScope))
    },
  )
  // Phase 4: Resolve non-reserved UserInfo claims and bind authoritative `sub`.
  use resolved <- result.try(
    deps.userinfo_claims.resolve_claims(UserInfoContext(
      subject: verified.subject,
      client_id: verified.client_id,
      scopes: verified.scopes,
    ))
    |> result.map_error(map_claims_port_error),
  )
  use _ <- result.try(
    claims.validate_no_reserved_claims(resolved)
    |> result.map_error(types.Claim),
  )
  use _ <- result.try(validate_resolved_custom_claims(resolved))
  let final_claims =
    dict.insert(
      resolved,
      "sub",
      mikoshi_contracts.StringClaim(mikoshi_kernel.subject_to_string(
        verified.subject,
      )),
    )
  Ok(UserInfoResponse(subject: verified.subject, claims: final_claims))
}

fn map_claims_port_error(
  err: userinfo_claims.UserInfoClaimsError,
) -> UsecaseError {
  case err {
    userinfo_claims.SubjectInactive ->
      types.UserInfo(types.InactiveUserInfoSubject)
    userinfo_claims.TemporarilyUnavailable(reason) ->
      types.UserInfo(types.UserInfoSourceUnavailable(reason))
    userinfo_claims.InvalidClaims(claim_err) -> types.Claim(claim_err)
  }
}

fn validate_resolved_custom_claims(
  resolved: Dict(String, ClaimValue),
) -> Result(Nil, UsecaseError) {
  dict.keys(resolved)
  |> list.sort(string.compare)
  |> list.try_each(fn(key) {
    case
      key != ""
      && string.trim(key) == key
      && is_valid_non_control_utf8_bounded(key, max_identifier_bytes)
    {
      False ->
        Error(
          types.Claim(claims.InvalidUserClaimValue(
            key: key,
            expected: "non-empty non-control claim key",
          )),
        )
      True ->
        case dict.get(resolved, key) {
          Ok(value) ->
            case contains_null_claim(value) {
              True ->
                Error(
                  types.Claim(claims.InvalidUserClaimValue(
                    key: key,
                    expected: "non-null claim value",
                  )),
                )
              False -> Ok(Nil)
            }
          Error(Nil) -> Ok(Nil)
        }
    }
  })
}

fn contains_null_claim(value: ClaimValue) -> Bool {
  case value {
    mikoshi_contracts.NullClaim -> True
    mikoshi_contracts.ListClaim(items) -> list.any(items, contains_null_claim)
    mikoshi_contracts.ObjectClaim(obj) ->
      dict.values(obj) |> list.any(contains_null_claim)
    mikoshi_contracts.StringClaim(_)
    | mikoshi_contracts.IntClaim(_)
    | mikoshi_contracts.FloatClaim(_)
    | mikoshi_contracts.BoolClaim(_) -> False
  }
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
  use sig_bytes <- result.try(decode_canonical_b64url(sig_b64))
  let sig_size = bit_array.byte_size(sig_bytes)
  use _ <- result.try(
    case
      sig_size >= min_rsa_signature_bytes && sig_size <= max_rsa_signature_bytes
    {
      True -> Ok(Nil)
      False -> Error(types.UserInfo(types.InvalidAccessToken))
    },
  )
  use header_dyn <- result.try(parse_strict_json_object(header_bytes))
  use header_dict <- result.try(
    decode.run(header_dyn, decode.dict(decode.string, decode.dynamic))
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
    decode.run(header_dyn, header_decoder)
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
  expected_audience: ResourceUri,
  now: mikoshi_kernel.Timestamp,
  payload_bytes: BitArray,
) -> Result(#(Subject, ClientId, List(Scope)), UsecaseError) {
  let invalid = Error(types.UserInfo(types.InvalidAccessToken))
  use payload_dyn <- result.try(parse_strict_json_object(payload_bytes))
  use payload_dict <- result.try(
    decode.run(payload_dyn, decode.dict(decode.string, decode.dynamic))
    |> result.replace_error(types.UserInfo(types.InvalidAccessToken)),
  )
  use _ <- result.try(case dict.has_key(payload_dict, "cnf") {
    True -> invalid
    False -> Ok(Nil)
  })
  let now_sec = mikoshi_kernel.timestamp_to_unix_seconds(now)
  let max_future_sec = now_sec + max_clock_skew_seconds
  use _ <- result.try(case dict.has_key(payload_dict, "nbf") {
    False -> Ok(Nil)
    True ->
      case decode.run(payload_dyn, decode.at(["nbf"], decode.int)) {
        Ok(nbf_val) if nbf_val <= max_future_sec -> Ok(Nil)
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
    decode.run(payload_dyn, claims_decoder)
    |> result.replace_error(types.UserInfo(types.InvalidAccessToken)),
  )
  let issuer_str = mikoshi_kernel.issuer_uri_to_string(issuer)
  let expected_aud_str =
    mikoshi_kernel.resource_uri_to_string(expected_audience)
  use _ <- result.try(
    case
      iss == issuer_str
      && aud == expected_aud_str
      && iat > 0
      && exp > iat
      && iat <= max_future_sec
      && now_sec < exp
      && is_valid_vschar_bounded(raw_jti, max_identifier_bytes)
      && string.trim(raw_jti) == raw_jti
      && is_valid_vschar_bounded(raw_cid, max_identifier_bytes)
      && is_valid_non_control_utf8_bounded(raw_sub, max_identifier_bytes)
      && string.trim(raw_sub) == raw_sub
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

fn parse_strict_json_object(bytes: BitArray) -> Result(Dynamic, UsecaseError) {
  use parsed <- result.try(
    json.parse_bits(bytes, decode.dynamic)
    |> result.replace_error(types.UserInfo(types.InvalidAccessToken)),
  )
  case has_duplicate_json_object_keys(bytes) {
    True -> Error(types.UserInfo(types.InvalidAccessToken))
    False -> Ok(parsed)
  }
}

type JsonContainer {
  JsonObject(expecting_key: Bool, seen: List(String))
  JsonArray
}

/// Scans an already-validated RFC 8259 JSON byte array and returns `True` if
/// any JSON object (top-level or nested) declares duplicate keys, normalizing
/// escape sequences (such as `\u0073ub` vs `sub`) via `gleam_json` (RFC 8725 §3.12).
fn has_duplicate_json_object_keys(bytes: BitArray) -> Bool {
  scan_json_dup_keys(bytes, bytes, 0, [])
}

fn scan_json_dup_keys(
  full: BitArray,
  rest: BitArray,
  offset: Int,
  stack: List(JsonContainer),
) -> Bool {
  case rest {
    <<>> -> False
    <<byte, tail:bits>> ->
      case byte {
        0x20 | 0x09 | 0x0A | 0x0D ->
          scan_json_dup_keys(full, tail, offset + 1, stack)
        0x7B ->
          scan_json_dup_keys(full, tail, offset + 1, [
            JsonObject(expecting_key: True, seen: []),
            ..stack
          ])
        0x7D | 0x5D ->
          case stack {
            [_, ..outer] -> scan_json_dup_keys(full, tail, offset + 1, outer)
            [] -> True
          }
        0x5B -> scan_json_dup_keys(full, tail, offset + 1, [JsonArray, ..stack])
        0x3A ->
          case stack {
            [JsonObject(_, seen), ..outer] ->
              scan_json_dup_keys(full, tail, offset + 1, [
                JsonObject(expecting_key: False, seen: seen),
                ..outer
              ])
            _ -> scan_json_dup_keys(full, tail, offset + 1, stack)
          }
        0x2C ->
          case stack {
            [JsonObject(_, seen), ..outer] ->
              scan_json_dup_keys(full, tail, offset + 1, [
                JsonObject(expecting_key: True, seen: seen),
                ..outer
              ])
            _ -> scan_json_dup_keys(full, tail, offset + 1, stack)
          }
        0x22 ->
          case find_json_string_end(tail, offset + 1) {
            Error(Nil) -> True
            Ok(#(after_quote, next_offset)) ->
              case stack {
                [JsonObject(expecting_key: True, seen: seen), ..outer] -> {
                  let len = next_offset - offset
                  case bit_array.slice(full, offset, len) {
                    Error(Nil) -> True
                    Ok(quoted_slice) ->
                      case json.parse_bits(quoted_slice, decode.string) {
                        Error(_) -> True
                        Ok(decoded_key) ->
                          case list.contains(seen, decoded_key) {
                            True -> True
                            False ->
                              scan_json_dup_keys(
                                full,
                                after_quote,
                                next_offset,
                                [
                                  JsonObject(expecting_key: False, seen: [
                                    decoded_key,
                                    ..seen
                                  ]),
                                  ..outer
                                ],
                              )
                          }
                      }
                  }
                }
                _ -> scan_json_dup_keys(full, after_quote, next_offset, stack)
              }
          }
        _ -> {
          let #(after_atom, next_offset) = skip_json_atom(tail, offset + 1)
          scan_json_dup_keys(full, after_atom, next_offset, stack)
        }
      }
    _ -> True
  }
}

fn find_json_string_end(
  rest: BitArray,
  offset: Int,
) -> Result(#(BitArray, Int), Nil) {
  case rest {
    <<0x5C, _, tail:bits>> -> find_json_string_end(tail, offset + 2)
    <<0x22, tail:bits>> -> Ok(#(tail, offset + 1))
    <<_, tail:bits>> -> find_json_string_end(tail, offset + 1)
    _ -> Error(Nil)
  }
}

fn skip_json_atom(rest: BitArray, offset: Int) -> #(BitArray, Int) {
  case rest {
    <<byte, tail:bits>> ->
      case byte {
        0x20
        | 0x09
        | 0x0A
        | 0x0D
        | 0x7B
        | 0x7D
        | 0x5B
        | 0x5D
        | 0x3A
        | 0x2C
        | 0x22 -> #(rest, offset)
        _ -> skip_json_atom(tail, offset + 1)
      }
    _ -> #(rest, offset)
  }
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

fn is_valid_non_control_utf8_bounded(value: String, max_bytes: Int) -> Bool {
  let bytes = <<value:utf8>>
  let size = bit_array.byte_size(bytes)
  size > 0 && size <= max_bytes && has_no_control_bytes(bytes)
}

fn has_no_control_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<0xC2, b, _:bits>> if b >= 0x80 && b <= 0x9F -> False
    <<byte, rest:bits>> if byte >= 0x20 && byte != 0x7F ->
      has_no_control_bytes(rest)
    _ -> False
  }
}
