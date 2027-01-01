//// Pure Gleam W3C WebAuthn Level 2/3 registration & assertion validator.
//// Zero Erlang FFI: hashing, base64url encoding, constant-time comparison,
//// and ES256/RS256 signature verification are injected by callers.

import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import mikoshi_contracts.{type VerifiedExternalIdentity}
import mikoshi_kernel.{type Timestamp, type TokenHash}
import yata_authn/cbor

pub const passkey_provider = "passkey"

pub const cose_alg_es256 = -7

pub const cose_alg_rs256 = -257

pub const acr_passkey_uv = "urn:mikoshi:acr:passkey:uv"

pub const acr_passkey = "urn:mikoshi:acr:passkey"

/// Max raw credential ID byte length so unpadded base64url (`<= 240` bytes)
/// always fits `mitama`'s `provider_sub <= 255` byte constraint.
pub const max_credential_id_raw_bytes = 180

pub const max_client_data_bytes = 8192

const flag_user_present = 0x01

const flag_user_verified = 0x04

const flag_backup_eligible = 0x08

const flag_backup_state = 0x10

const flag_attested_credential_data = 0x40

const flag_extension_data = 0x80

pub type PasskeyPublicKey {
  Es256PublicKey(x: BitArray, y: BitArray)
  Rs256PublicKey(n: BitArray, e: BitArray)
}

pub type ClientDataInput {
  ClientDataInput(
    raw_bytes: BitArray,
    ceremony_type: String,
    challenge_b64url: String,
    origin: String,
    cross_origin: Option(Bool),
  )
}

pub type VerifiedRegistration {
  VerifiedRegistration(
    credential_id_b64url: String,
    cose_alg: Int,
    public_key: PasskeyPublicKey,
    cose_key_bytes: BitArray,
    sign_count: Int,
    aaguid: BitArray,
    verified_identity: VerifiedExternalIdentity,
  )
}

pub type VerifiedAssertion {
  VerifiedAssertion(
    next_sign_count: Int,
    verified_identity: VerifiedExternalIdentity,
  )
}

pub type WebAuthnError {
  InvalidIssuerOrigin
  IpHostNotSupportedForWebAuthn
  ClientDataTooLarge
  InvalidCeremonyType
  ChallengeMismatch
  OriginMismatch
  CrossOriginNotAllowed
  InvalidAttestationCbor(cbor.CborError)
  InvalidAttestationObject
  UnsupportedAttestationFormat(String)
  InvalidAuthenticatorData
  RpIdHashMismatch
  UserNotPresent
  UserNotVerified
  InvalidBackupFlags
  MissingAttestedCredentialData
  UnexpectedAttestedDataInAssertion
  InvalidCredentialIdLength
  CredentialIdMismatch
  InvalidCoseKey
  UnsupportedCoseAlgorithm
  InvalidExtensionData
  InvalidAssertionSignature
  ClonedCredentialSuspected(stored: Int, presented: Int)
  InvalidCryptoOutput
  IdentityRejected(mikoshi_contracts.IdentityContractError)
}

/// Derives a WebAuthn RP ID from an HTTPS `issuer_origin`.
/// Rejects IPv4/IPv6 literals because browsers disallow IP addresses as RP IDs.
pub fn derive_rp_id(issuer_origin: String) -> Result(String, WebAuthnError) {
  case string.starts_with(issuer_origin, "https://") {
    False -> Error(InvalidIssuerOrigin)
    True -> {
      let rest = string.drop_start(issuer_origin, 8)
      case
        rest == ""
        || string.contains(rest, "/")
        || string.contains(rest, "?")
        || string.contains(rest, "#")
        || string.contains(rest, "@")
      {
        True -> Error(InvalidIssuerOrigin)
        False ->
          case string.starts_with(rest, "[") {
            True -> Error(IpHostNotSupportedForWebAuthn)
            False -> {
              use host_raw <- result.try(case string.split(rest, ":") {
                [h] -> Ok(h)
                [h, port_str] ->
                  case is_canonical_port(port_str) {
                    True -> Ok(h)
                    False -> Error(InvalidIssuerOrigin)
                  }
                _ -> Error(InvalidIssuerOrigin)
              })
              let host = ascii_lowercase(host_raw)
              use _ <- result.try(case is_valid_dns_hostname(host) {
                True -> Ok(Nil)
                False -> Error(InvalidIssuerOrigin)
              })
              case is_ip_like_hostname(host) {
                True -> Error(IpHostNotSupportedForWebAuthn)
                False -> Ok(host)
              }
            }
          }
      }
    }
  }
}

/// Validates a WebAuthn registration ceremony (`navigator.credentials.create`).
pub fn validate_registration(
  client_data client_data: ClientDataInput,
  attestation_object attestation_object: BitArray,
  expected_raw_id_b64url expected_raw_id_b64url: String,
  expected_origin expected_origin: String,
  expected_rp_id expected_rp_id: String,
  expected_challenge_hash expected_challenge_hash: TokenHash,
  require_user_verification require_user_verification: Bool,
  now now: Timestamp,
  sha256 sha256: fn(BitArray) -> BitArray,
  base64url_encode base64url_encode: fn(BitArray) -> String,
  hash_equal hash_equal: fn(TokenHash, TokenHash) -> Bool,
) -> Result(VerifiedRegistration, WebAuthnError) {
  use _ <- result.try(validate_client_data(
    client_data,
    "webauthn.create",
    expected_origin,
    expected_challenge_hash,
    sha256,
    hash_equal,
  ))
  use att_val <- result.try(
    cbor.decode(attestation_object)
    |> result.map_error(InvalidAttestationCbor),
  )
  use att_entries <- result.try(case att_val {
    cbor.CborMap(entries) -> Ok(entries)
    _ -> Error(InvalidAttestationObject)
  })
  use _ <- result.try(
    ensure_no_dup_text_keys(att_entries, ["fmt", "authData", "attStmt"], []),
  )
  use fmt <- result.try(lookup_text_key_text(att_entries, "fmt"))
  use auth_data <- result.try(lookup_text_key_bytes(att_entries, "authData"))
  use att_stmt <- result.try(lookup_text_key_map(att_entries, "attStmt"))
  use _ <- result.try(validate_attestation_format(fmt, att_stmt))

  use #(rp_id_hash, flags, sign_count, rest) <- result.try(parse_auth_data_head(
    auth_data,
  ))
  use _ <- result.try(verify_rp_id_hash(
    rp_id_hash,
    expected_rp_id,
    sha256,
    hash_equal,
  ))
  use #(uv, be, at, ed) <- result.try(validate_flags(
    flags,
    require_user_verification,
  ))
  use _ <- result.try(case at {
    True -> Ok(Nil)
    False -> Error(MissingAttestedCredentialData)
  })

  use #(aaguid, cred_id_raw, cose_and_ext) <- result.try(
    parse_attested_credential_data(rest),
  )
  let cred_id_b64url = base64url_encode(cred_id_raw)
  use _ <- result.try(case cred_id_b64url == expected_raw_id_b64url {
    True -> Ok(Nil)
    False -> Error(CredentialIdMismatch)
  })
  use #(cose_val, ext_tail) <- result.try(
    cbor.decode_prefix(cose_and_ext)
    |> result.map_error(fn(_) { InvalidCoseKey }),
  )
  let cose_len =
    bit_array.byte_size(cose_and_ext) - bit_array.byte_size(ext_tail)
  use cose_key_bytes <- result.try(
    bit_array.slice(cose_and_ext, 0, cose_len)
    |> result.replace_error(InvalidCoseKey),
  )
  use #(cose_alg, public_key) <- result.try(validate_cose_public_key(cose_val))
  use _ <- result.try(validate_extension_tail(ed, ext_tail))

  let amr = build_amr(uv, be)
  let acr = build_acr(uv)
  use verified_identity <- result.try(
    mikoshi_contracts.new_verified_external_identity(
      provider: passkey_provider,
      provider_sub: cred_id_b64url,
      email: mikoshi_contracts.no_asserted_email(),
      display_name: None,
      given_name: None,
      family_name: None,
      picture_url: None,
      locale: None,
      authenticated_at: now,
      amr: amr,
      acr: acr,
    )
    |> result.map_error(IdentityRejected),
  )
  Ok(VerifiedRegistration(
    credential_id_b64url: cred_id_b64url,
    cose_alg: cose_alg,
    public_key: public_key,
    cose_key_bytes: cose_key_bytes,
    sign_count: sign_count,
    aaguid: aaguid,
    verified_identity: verified_identity,
  ))
}

/// Validates a WebAuthn authentication assertion (`navigator.credentials.get`).
pub fn validate_assertion(
  credential_id_b64url credential_id_b64url: String,
  client_data client_data: ClientDataInput,
  authenticator_data authenticator_data: BitArray,
  signature_bytes signature_bytes: BitArray,
  stored_sign_count stored_sign_count: Int,
  expected_origin expected_origin: String,
  expected_rp_id expected_rp_id: String,
  expected_challenge_hash expected_challenge_hash: TokenHash,
  require_user_verification require_user_verification: Bool,
  now now: Timestamp,
  sha256 sha256: fn(BitArray) -> BitArray,
  hash_equal hash_equal: fn(TokenHash, TokenHash) -> Bool,
  verify_signature verify_signature: fn(BitArray, BitArray) -> Bool,
) -> Result(VerifiedAssertion, WebAuthnError) {
  use _ <- result.try(validate_client_data(
    client_data,
    "webauthn.get",
    expected_origin,
    expected_challenge_hash,
    sha256,
    hash_equal,
  ))
  let client_data_hash = sha256(client_data.raw_bytes)
  use _ <- result.try(case bit_array.byte_size(client_data_hash) == 32 {
    True -> Ok(Nil)
    False -> Error(InvalidCryptoOutput)
  })
  use #(rp_id_hash, flags, auth_sign_count, ext_tail) <- result.try(
    parse_auth_data_head(authenticator_data),
  )
  use _ <- result.try(verify_rp_id_hash(
    rp_id_hash,
    expected_rp_id,
    sha256,
    hash_equal,
  ))
  use #(uv, be, at, ed) <- result.try(validate_flags(
    flags,
    require_user_verification,
  ))
  use _ <- result.try(case at {
    False -> Ok(Nil)
    True -> Error(UnexpectedAttestedDataInAssertion)
  })
  use _ <- result.try(validate_extension_tail(ed, ext_tail))

  let signed_payload = <<authenticator_data:bits, client_data_hash:bits>>
  use _ <- result.try(case verify_signature(signed_payload, signature_bytes) {
    True -> Ok(Nil)
    False -> Error(InvalidAssertionSignature)
  })
  use next_sign_count <- result.try(case stored_sign_count, auth_sign_count {
    0, 0 -> Ok(0)
    stored, presented if presented > stored -> Ok(presented)
    stored, presented ->
      Error(ClonedCredentialSuspected(stored: stored, presented: presented))
  })
  let amr = build_amr(uv, be)
  let acr = build_acr(uv)
  use verified_identity <- result.try(
    mikoshi_contracts.new_verified_external_identity(
      provider: passkey_provider,
      provider_sub: credential_id_b64url,
      email: mikoshi_contracts.no_asserted_email(),
      display_name: None,
      given_name: None,
      family_name: None,
      picture_url: None,
      locale: None,
      authenticated_at: now,
      amr: amr,
      acr: acr,
    )
    |> result.map_error(IdentityRejected),
  )
  Ok(VerifiedAssertion(
    next_sign_count: next_sign_count,
    verified_identity: verified_identity,
  ))
}

fn validate_client_data(
  client_data: ClientDataInput,
  expected_type: String,
  expected_origin: String,
  expected_challenge_hash: TokenHash,
  sha256: fn(BitArray) -> BitArray,
  hash_equal: fn(TokenHash, TokenHash) -> Bool,
) -> Result(Nil, WebAuthnError) {
  use _ <- result.try(
    case bit_array.byte_size(client_data.raw_bytes) <= max_client_data_bytes {
      True -> Ok(Nil)
      False -> Error(ClientDataTooLarge)
    },
  )
  use _ <- result.try(case client_data.ceremony_type == expected_type {
    True -> Ok(Nil)
    False -> Error(InvalidCeremonyType)
  })
  use presented_hash <- result.try(
    mikoshi_kernel.token_hash_from_bytes(
      sha256(<<client_data.challenge_b64url:utf8>>),
    )
    |> result.replace_error(InvalidCryptoOutput),
  )
  use _ <- result.try(case hash_equal(presented_hash, expected_challenge_hash) {
    True -> Ok(Nil)
    False -> Error(ChallengeMismatch)
  })
  use _ <- result.try(case client_data.origin == expected_origin {
    True -> Ok(Nil)
    False -> Error(OriginMismatch)
  })
  case client_data.cross_origin {
    Some(True) -> Error(CrossOriginNotAllowed)
    None | Some(False) -> Ok(Nil)
  }
}

fn parse_auth_data_head(
  data: BitArray,
) -> Result(#(BitArray, Int, Int, BitArray), WebAuthnError) {
  case data {
    <<
      rp_id_hash:bytes-size(32),
      flags:unsigned-size(8),
      sign_count:unsigned-big-size(32),
      rest:bits,
    >> -> Ok(#(rp_id_hash, flags, sign_count, rest))
    _ -> Error(InvalidAuthenticatorData)
  }
}

fn verify_rp_id_hash(
  rp_id_hash: BitArray,
  expected_rp_id: String,
  sha256: fn(BitArray) -> BitArray,
  hash_equal: fn(TokenHash, TokenHash) -> Bool,
) -> Result(Nil, WebAuthnError) {
  use presented <- result.try(
    mikoshi_kernel.token_hash_from_bytes(rp_id_hash)
    |> result.replace_error(InvalidAuthenticatorData),
  )
  use expected <- result.try(
    mikoshi_kernel.token_hash_from_bytes(sha256(<<expected_rp_id:utf8>>))
    |> result.replace_error(InvalidCryptoOutput),
  )
  case hash_equal(presented, expected) {
    True -> Ok(Nil)
    False -> Error(RpIdHashMismatch)
  }
}

fn validate_flags(
  flags: Int,
  require_user_verification: Bool,
) -> Result(#(Bool, Bool, Bool, Bool), WebAuthnError) {
  let up = int.bitwise_and(flags, flag_user_present) != 0
  let uv = int.bitwise_and(flags, flag_user_verified) != 0
  let be = int.bitwise_and(flags, flag_backup_eligible) != 0
  let bs = int.bitwise_and(flags, flag_backup_state) != 0
  let at = int.bitwise_and(flags, flag_attested_credential_data) != 0
  let ed = int.bitwise_and(flags, flag_extension_data) != 0
  use _ <- result.try(case up {
    True -> Ok(Nil)
    False -> Error(UserNotPresent)
  })
  use _ <- result.try(case !require_user_verification || uv {
    True -> Ok(Nil)
    False -> Error(UserNotVerified)
  })
  use _ <- result.try(case !be && bs {
    True -> Error(InvalidBackupFlags)
    False -> Ok(Nil)
  })
  Ok(#(uv, be, at, ed))
}

fn parse_attested_credential_data(
  rest: BitArray,
) -> Result(#(BitArray, BitArray, BitArray), WebAuthnError) {
  case rest {
    <<aaguid:bytes-size(16), cred_len:unsigned-big-size(16), after_len:bits>> ->
      case cred_len >= 1 && cred_len <= max_credential_id_raw_bytes {
        False -> Error(InvalidCredentialIdLength)
        True -> {
          let available = bit_array.byte_size(after_len)
          case cred_len > available {
            True -> Error(InvalidAuthenticatorData)
            False ->
              case
                bit_array.slice(after_len, 0, cred_len),
                bit_array.slice(after_len, cred_len, available - cred_len)
              {
                Ok(cred_id), Ok(cose_and_ext) ->
                  Ok(#(aaguid, cred_id, cose_and_ext))
                _, _ -> Error(InvalidAuthenticatorData)
              }
          }
        }
      }
    _ -> Error(InvalidAuthenticatorData)
  }
}

fn validate_attestation_format(
  fmt: String,
  att_stmt: List(#(cbor.CborValue, cbor.CborValue)),
) -> Result(Nil, WebAuthnError) {
  case fmt {
    "none" ->
      case att_stmt {
        [] -> Ok(Nil)
        _ -> Error(InvalidAttestationObject)
      }
    "packed"
    | "fido-u2f"
    | "apple"
    | "android-key"
    | "android-safetynet"
    | "tpm" -> Ok(Nil)
    other -> Error(UnsupportedAttestationFormat(other))
  }
}

fn validate_cose_public_key(
  val: cbor.CborValue,
) -> Result(#(Int, PasskeyPublicKey), WebAuthnError) {
  use entries <- result.try(case val {
    cbor.CborMap(es) -> Ok(es)
    _ -> Error(InvalidCoseKey)
  })
  use _ <- result.try(ensure_only_unique_int_keys(entries, []))
  use kty <- result.try(lookup_int_key_int(entries, 1))
  use alg <- result.try(lookup_int_key_int(entries, 3))
  case kty, alg {
    2, a if a == cose_alg_es256 -> {
      use _ <- result.try(case has_int_key(entries, -4) {
        True -> Error(InvalidCoseKey)
        False -> Ok(Nil)
      })
      use crv <- result.try(lookup_int_key_int(entries, -1))
      use x <- result.try(lookup_int_key_bytes(entries, -2))
      use y <- result.try(lookup_int_key_bytes(entries, -3))
      case
        crv == 1 && bit_array.byte_size(x) == 32 && bit_array.byte_size(y) == 32
      {
        True -> Ok(#(cose_alg_es256, Es256PublicKey(x: x, y: y)))
        False -> Error(InvalidCoseKey)
      }
    }
    3, a if a == cose_alg_rs256 -> {
      let has_private =
        list.any([-3, -4, -5, -6, -7, -8, -9, -10, -11, -12], fn(k) {
          has_int_key(entries, k)
        })
      use _ <- result.try(case has_private {
        True -> Error(InvalidCoseKey)
        False -> Ok(Nil)
      })
      use n <- result.try(lookup_int_key_bytes(entries, -1))
      use e <- result.try(lookup_int_key_bytes(entries, -2))
      let e_len = bit_array.byte_size(e)
      let n_ok = is_valid_rsa_modulus(n)
      let e_ok =
        e_len >= 1
        && e_len <= 8
        && first_byte_nonzero(e)
        && is_valid_rsa_exponent(e)
      case n_ok && e_ok {
        True -> Ok(#(cose_alg_rs256, Rs256PublicKey(n: n, e: e)))
        False -> Error(InvalidCoseKey)
      }
    }
    _, _ -> Error(UnsupportedCoseAlgorithm)
  }
}

fn validate_extension_tail(
  ed: Bool,
  tail: BitArray,
) -> Result(Nil, WebAuthnError) {
  case ed {
    False ->
      case bit_array.byte_size(tail) == 0 {
        True -> Ok(Nil)
        False -> Error(InvalidExtensionData)
      }
    True ->
      case cbor.decode(tail) {
        Ok(cbor.CborMap(_)) -> Ok(Nil)
        _ -> Error(InvalidExtensionData)
      }
  }
}

fn build_amr(uv: Bool, backup_eligible: Bool) -> List(String) {
  case backup_eligible, uv {
    False, True -> ["pop", "hwk", "user"]
    False, False -> ["pop", "hwk"]
    True, True -> ["pop", "user"]
    True, False -> ["pop"]
  }
}

fn build_acr(uv: Bool) -> Option(String) {
  case uv {
    True -> Some(acr_passkey_uv)
    False -> Some(acr_passkey)
  }
}

fn ensure_no_dup_text_keys(
  entries: List(#(cbor.CborValue, cbor.CborValue)),
  tracked: List(String),
  seen: List(String),
) -> Result(Nil, WebAuthnError) {
  case entries {
    [] -> Ok(Nil)
    [#(cbor.CborText(k), _), ..rest] ->
      case list.contains(tracked, k) {
        False -> ensure_no_dup_text_keys(rest, tracked, seen)
        True ->
          case list.contains(seen, k) {
            True -> Error(InvalidAttestationObject)
            False -> ensure_no_dup_text_keys(rest, tracked, [k, ..seen])
          }
      }
    [_, ..rest] -> ensure_no_dup_text_keys(rest, tracked, seen)
  }
}

fn lookup_text_key_text(
  entries: List(#(cbor.CborValue, cbor.CborValue)),
  key: String,
) -> Result(String, WebAuthnError) {
  case entries {
    [] -> Error(InvalidAttestationObject)
    [#(cbor.CborText(k), cbor.CborText(v)), ..] if k == key -> Ok(v)
    [#(cbor.CborText(k), _), ..] if k == key -> Error(InvalidAttestationObject)
    [_, ..rest] -> lookup_text_key_text(rest, key)
  }
}

fn lookup_text_key_bytes(
  entries: List(#(cbor.CborValue, cbor.CborValue)),
  key: String,
) -> Result(BitArray, WebAuthnError) {
  case entries {
    [] -> Error(InvalidAttestationObject)
    [#(cbor.CborText(k), cbor.CborBytes(v)), ..] if k == key -> Ok(v)
    [#(cbor.CborText(k), _), ..] if k == key -> Error(InvalidAttestationObject)
    [_, ..rest] -> lookup_text_key_bytes(rest, key)
  }
}

fn lookup_text_key_map(
  entries: List(#(cbor.CborValue, cbor.CborValue)),
  key: String,
) -> Result(List(#(cbor.CborValue, cbor.CborValue)), WebAuthnError) {
  case entries {
    [] -> Error(InvalidAttestationObject)
    [#(cbor.CborText(k), cbor.CborMap(v)), ..] if k == key -> Ok(v)
    [#(cbor.CborText(k), _), ..] if k == key -> Error(InvalidAttestationObject)
    [_, ..rest] -> lookup_text_key_map(rest, key)
  }
}

fn ensure_only_unique_int_keys(
  entries: List(#(cbor.CborValue, cbor.CborValue)),
  seen: List(Int),
) -> Result(Nil, WebAuthnError) {
  case entries {
    [] -> Ok(Nil)
    [#(cbor.CborInt(k), _), ..rest] ->
      case list.contains(seen, k) {
        True -> Error(InvalidCoseKey)
        False -> ensure_only_unique_int_keys(rest, [k, ..seen])
      }
    _ -> Error(InvalidCoseKey)
  }
}

fn has_int_key(
  entries: List(#(cbor.CborValue, cbor.CborValue)),
  key: Int,
) -> Bool {
  list.any(entries, fn(entry) {
    case entry.0 {
      cbor.CborInt(k) -> k == key
      _ -> False
    }
  })
}

fn lookup_int_key_int(
  entries: List(#(cbor.CborValue, cbor.CborValue)),
  key: Int,
) -> Result(Int, WebAuthnError) {
  case entries {
    [] -> Error(InvalidCoseKey)
    [#(cbor.CborInt(k), cbor.CborInt(v)), ..] if k == key -> Ok(v)
    [#(cbor.CborInt(k), _), ..] if k == key -> Error(InvalidCoseKey)
    [_, ..rest] -> lookup_int_key_int(rest, key)
  }
}

fn lookup_int_key_bytes(
  entries: List(#(cbor.CborValue, cbor.CborValue)),
  key: Int,
) -> Result(BitArray, WebAuthnError) {
  case entries {
    [] -> Error(InvalidCoseKey)
    [#(cbor.CborInt(k), cbor.CborBytes(v)), ..] if k == key -> Ok(v)
    [#(cbor.CborInt(k), _), ..] if k == key -> Error(InvalidCoseKey)
    [_, ..rest] -> lookup_int_key_bytes(rest, key)
  }
}

fn is_valid_rsa_modulus(bytes: BitArray) -> Bool {
  let len = bit_array.byte_size(bytes)
  case len >= 256 && len <= 512, bytes {
    True, <<first:unsigned-size(8), _:bits>> -> {
      let top_ok = case len == 256 {
        True -> first >= 0x80
        False -> first != 0
      }
      case bit_array.slice(bytes, len - 1, 1) {
        Ok(<<last:unsigned-size(8)>>) -> top_ok && int.bitwise_and(last, 1) == 1
        _ -> False
      }
    }
    _, _ -> False
  }
}

fn first_byte_nonzero(bytes: BitArray) -> Bool {
  case bytes {
    <<b:unsigned-size(8), _:bits>> -> b != 0
    _ -> False
  }
}

fn is_valid_rsa_exponent(bytes: BitArray) -> Bool {
  let value = bytes_to_uint(bytes, 0)
  value >= 3 && int.bitwise_and(value, 1) == 1
}

fn bytes_to_uint(bytes: BitArray, acc: Int) -> Int {
  case bytes {
    <<b:unsigned-size(8), rest:bits>> -> bytes_to_uint(rest, acc * 256 + b)
    _ -> acc
  }
}

fn is_canonical_port(raw: String) -> Bool {
  let bytes = <<raw:utf8>>
  let size = bit_array.byte_size(bytes)
  case size >= 1 && size <= 5, bytes {
    True, <<first:unsigned-size(8), _:bits>> if first >= 0x31 && first <= 0x39 ->
      all_ascii_digits(bytes)
      && case int.parse(raw) {
        Ok(p) -> p >= 1 && p <= 65_535
        Error(Nil) -> False
      }
    _, _ -> False
  }
}

fn is_valid_dns_hostname(host: String) -> Bool {
  let size = bit_array.byte_size(<<host:utf8>>)
  case
    size >= 1
    && size <= 253
    && !string.starts_with(host, ".")
    && !string.ends_with(host, ".")
  {
    False -> False
    True -> list.all(string.split(host, "."), is_valid_dns_label)
  }
}

fn is_valid_dns_label(label: String) -> Bool {
  let bytes = <<label:utf8>>
  let size = bit_array.byte_size(bytes)
  size >= 1
  && size <= 63
  && !string.starts_with(label, "-")
  && !string.ends_with(label, "-")
  && all_dns_label_chars(bytes)
}

fn all_dns_label_chars(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b:unsigned-size(8), rest:bits>>
      if { b >= 0x61 && b <= 0x7A } || { b >= 0x30 && b <= 0x39 } || b == 0x2D
    -> all_dns_label_chars(rest)
    _ -> False
  }
}

fn is_ip_like_hostname(host: String) -> Bool {
  let last_label =
    string.split(host, ".")
    |> list.last
    |> result.unwrap("")
  let last_bytes = <<last_label:utf8>>
  let is_decimal = last_label != "" && all_ascii_digits(last_bytes)
  let is_hex = case string.starts_with(last_label, "0x") {
    False -> False
    True -> {
      let suffix = string.drop_start(last_label, 2)
      suffix != "" && all_ascii_hex(<<suffix:utf8>>)
    }
  }
  is_decimal || is_hex
}

fn all_ascii_hex(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b:unsigned-size(8), rest:bits>>
      if { b >= 0x30 && b <= 0x39 } || { b >= 0x61 && b <= 0x66 }
    -> all_ascii_hex(rest)
    _ -> False
  }
}

fn all_ascii_digits(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b:unsigned-size(8), rest:bits>> if b >= 0x30 && b <= 0x39 ->
      all_ascii_digits(rest)
    _ -> False
  }
}

fn ascii_lowercase(raw: String) -> String {
  ascii_lowercase_bytes(<<raw:utf8>>, <<>>)
}

fn ascii_lowercase_bytes(bytes: BitArray, acc: BitArray) -> String {
  case bytes {
    <<>> -> bit_array.to_string(acc) |> result.unwrap("")
    <<b:unsigned-size(8), rest:bits>> if b >= 0x41 && b <= 0x5A ->
      ascii_lowercase_bytes(rest, <<acc:bits, { b + 32 }:8>>)
    <<b:unsigned-size(8), rest:bits>> ->
      ascii_lowercase_bytes(rest, <<acc:bits, b:8>>)
    _ -> ""
  }
}
