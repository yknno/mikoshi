import gleam/bit_array
import gleam/crypto
import gleam/dict.{type Dict}
import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import gose
import gose/jose/jwe
import gose/jose/jwk
import gose/jose/jws
import kukuri/internal/claim_json
import kukuri/port/crypto.{type Crypto, type RsaKeyPair, Crypto, RsaKeyPair} as _
import kukuri/port/key_protector.{
  type KeyProtectorPort, type KeyUnwrapperPort, KeyProtectorPort,
  KeyUnwrapperPort,
}
import kukuri_flow.{type PkceChallenge}
import kukuri_grant/claims.{type JwtTyp}
import kukuri_keyring.{type PublicKeyJwk, RsaPublicKey}
import mikoshi_contracts.{type ClaimValue}
import mikoshi_kernel.{type ClientId, type KeyId, type TokenHash}

const rsa_modulus_bits = 2048

const max_context_bytes = 0xffffffff

pub const max_previous_peppers = 4

/// Builds a `Crypto` port with a current 256-bit pepper plus up to 4 previous
/// 256-bit peppers for zero-downtime `HMAC-SHA256` client secret rotation.
pub fn crypto_with_pepper_ring(
  current_pepper: BitArray,
  previous_peppers: List(BitArray),
) -> Result(Crypto, String) {
  use _ <- result.try(validate_256bit_key(
    current_pepper,
    "invalid client secret pepper length (expected 256 bits)",
  ))
  use _ <- result.try(
    case list.length(previous_peppers) <= max_previous_peppers {
      True -> Ok(Nil)
      False -> Error("too many previous client secret peppers (max 4)")
    },
  )
  use _ <- result.try(
    list.try_each(previous_peppers, fn(pepper) {
      validate_256bit_key(
        pepper,
        "invalid client secret pepper length (expected 256 bits)",
      )
    }),
  )
  use _ <- result.try(reject_duplicate_keys(
    [current_pepper, ..previous_peppers],
    "duplicate client secret pepper in ring",
  ))
  Ok(Crypto(
    sha256_hash: sha256_hash,
    client_secret_hash: fn(client_id, secret_bytes) {
      client_secret_hmac_hash(current_pepper, client_id, secret_bytes)
    },
    client_secret_previous_hashes: fn(client_id, secret_bytes) {
      list.map(previous_peppers, fn(pepper) {
        client_secret_hmac_hash(pepper, client_id, secret_bytes)
      })
    },
    hash_equal: constant_time_hash_equal,
    random_token: random_token,
    random_bytes: random_bytes,
    refresh_token_hash: refresh_token_lookup_hash,
    derive_refresh_successor: derive_successor_refresh_token,
    pkce_s256_verify: pkce_s256_verify,
    generate_rsa_keypair: generate_rsa_keypair,
    sign_rs256_jws: sign_rs256_jws,
    verify_rs256_jws: verify_rs256_jws,
  ))
}

fn validate_256bit_key(key: BitArray, err_msg: String) -> Result(Nil, String) {
  case bit_array.bit_size(key) == 256 {
    True -> Ok(Nil)
    False -> Error(err_msg)
  }
}

fn reject_duplicate_keys(
  keys: List(BitArray),
  err_msg: String,
) -> Result(Nil, String) {
  case keys {
    [] -> Ok(Nil)
    [head, ..rest] -> {
      let dup =
        list.fold(rest, False, fn(acc, candidate) {
          let eq = secure_equal_bytes(head, candidate)
          acc || eq
        })
      case dup {
        True -> Error(err_msg)
        False -> reject_duplicate_keys(rest, err_msg)
      }
    }
  }
}

/// Builds a `Crypto` port with a caller-supplied 256-bit pepper for
/// `ClientId`-bound, domain-separated `HMAC-SHA256` client secret hashing.
pub fn crypto_with_pepper(
  client_secret_pepper: BitArray,
) -> Result(Crypto, String) {
  crypto_with_pepper_ring(client_secret_pepper, [])
}

/// Builds a `Crypto` port using a fresh ephemeral 256-bit random pepper.
/// Production deployments must call `crypto_with_pepper` or
/// `crypto_with_pepper_ring` with persistent secrets managed outside the DB.
pub fn default_crypto() -> Crypto {
  let assert Ok(c) = crypto_with_pepper(random_bytes(32))
  c
}

fn client_secret_hmac_hash(
  pepper: BitArray,
  client_id: ClientId,
  secret_bytes: BitArray,
) -> TokenHash {
  let cid_str = mikoshi_kernel.client_id_to_string(client_id)
  let cid_bytes = <<cid_str:utf8>>
  let cid_len = bit_array.byte_size(cid_bytes)
  let secret_bit_len = bit_array.bit_size(secret_bytes)
  let rem = secret_bit_len % 8
  let msg = case rem {
    0 -> <<
      "kukuri:client-secret:v1:":utf8,
      cid_len:32-big,
      cid_bytes:bits,
      secret_bytes:bits,
    >>
    _ -> {
      let pad = 8 - rem
      <<
        "kukuri:client-secret:unaligned:v1:":utf8,
        cid_len:32-big,
        cid_bytes:bits,
        secret_bit_len:64-big,
        secret_bytes:bits,
        0:size(pad),
      >>
    }
  }
  let mac = crypto.hmac(msg, crypto.Sha256, pepper)
  let assert Ok(hash) = mikoshi_kernel.token_hash_from_bytes(mac)
  hash
}

fn rs256_alg() -> gose.SigningAlg {
  gose.DigitalSignature(gose.RsaPkcs1(gose.RsaPkcs1Sha256))
}

pub fn sha256_bytes(data: BitArray) -> BitArray {
  crypto.hash(crypto.Sha256, data)
}

pub fn secure_equal_bytes(a: BitArray, b: BitArray) -> Bool {
  bit_array.byte_size(a) == bit_array.byte_size(b)
  && crypto.secure_compare(a, b)
}

pub fn random_bytes(length: Int) -> BitArray {
  crypto.strong_random_bytes(length)
}

pub fn sha256_hash(data: BitArray) -> TokenHash {
  let assert Ok(hash) = mikoshi_kernel.token_hash_from_bytes(sha256_bytes(data))
  hash
}

pub fn constant_time_hash_equal(a: TokenHash, b: TokenHash) -> Bool {
  secure_equal_bytes(
    mikoshi_kernel.token_hash_to_bytes(a),
    mikoshi_kernel.token_hash_to_bytes(b),
  )
}

pub fn random_token() -> String {
  base64url_encode(random_bytes(32))
}

pub fn base64url_encode(bytes: BitArray) -> String {
  bit_array.base64_url_encode(bytes, False)
}

pub fn base64url_decode(encoded: String) -> Result(BitArray, Nil) {
  bit_array.base64_url_decode(encoded)
}

pub fn pkce_s256_verify(verifier: String, challenge: PkceChallenge) -> Bool {
  let expected = kukuri_flow.pkce_challenge_to_string(challenge)
  case kukuri_flow.is_valid_pkce_verifier(verifier) {
    False -> {
      let dummy =
        base64url_encode(
          sha256_bytes(<<
            "kukuri:dummy-pkce-verifier:v1:0123456789abcdef0123456789abcdef":utf8,
          >>),
        )
      let _ = secure_equal_bytes(<<dummy:utf8>>, <<expected:utf8>>)
      False
    }
    True -> {
      let computed = base64url_encode(sha256_bytes(<<verifier:utf8>>))
      secure_equal_bytes(<<computed:utf8>>, <<expected:utf8>>)
    }
  }
}

/// Computes the domain-separated SHA-256 lookup hash for a refresh token.
/// Persisted in storage without exposing the key derivation input.
pub fn refresh_token_lookup_hash(raw_token: String) -> TokenHash {
  sha256_hash(<<"kukuri:rt-lookup:v1:":utf8, raw_token:utf8>>)
}

/// Deterministically derives the successor refresh token from the presented
/// raw refresh token, byte-aligned binding context, and a 256-bit random `rotation_salt`.
/// Uses a domain-separated SHA-256 key so the stored lookup hash cannot derive successors.
pub fn derive_successor_refresh_token(
  raw_current_token: String,
  context: BitArray,
  rotation_salt: BitArray,
) -> Result(String, String) {
  let ctx_len = bit_array.byte_size(context)
  let ctx_aligned = bit_array.bit_size(context) % 8 == 0
  case
    raw_current_token != "",
    bit_array.bit_size(rotation_salt) == 256,
    ctx_aligned && ctx_len <= max_context_bytes
  {
    False, _, _ -> Error("empty refresh token for derivation")
    _, False, _ -> Error("invalid rotation salt length (expected 256 bits)")
    _, _, False -> Error("invalid derivation context alignment or length")
    True, True, True -> {
      let derive_key =
        sha256_bytes(<<"kukuri:rt-derive:v1:":utf8, raw_current_token:utf8>>)
      let msg = <<
        "kukuri:rt-successor:v1:":utf8,
        ctx_len:32-big,
        context:bits,
        rotation_salt:bits,
      >>
      let mac = crypto.hmac(msg, crypto.Sha256, derive_key)
      Ok(base64url_encode(mac))
    }
  }
}

/// Generates a 2048-bit RSA keypair and exports PKCS#8 DER private key plus validated JWK `(n, e)`.
pub fn generate_rsa_keypair() -> Result(RsaKeyPair, String) {
  use priv_key <- result.try(
    gose.generate_rsa(rsa_modulus_bits) |> result.map_error(gose.error_message),
  )
  use der <- result.try(
    gose.to_der(priv_key) |> result.map_error(gose.error_message),
  )
  use #(n, e) <- result.try(extract_rsa_ne(priv_key))
  use _ <- result.try(
    kukuri_keyring.validate_public_key(RsaPublicKey(n: n, e: e))
    |> result.replace_error("generated RSA public key failed validation"),
  )
  Ok(RsaKeyPair(private_key_der: der, public_key_n: n, public_key_e: e))
}

/// Signs a compact RS256 JWS after verifying the DER private key satisfies RFC 7518
/// key-size/exponent constraints and matches `expected_public_key` from the keyring.
pub fn sign_rs256_jws(
  kid: KeyId,
  expected_public_key: PublicKeyJwk,
  typ: JwtTyp,
  private_key_der: BitArray,
  claims_map: Dict(String, ClaimValue),
) -> Result(String, String) {
  use raw_key <- result.try(
    gose.from_der(private_key_der) |> result.map_error(gose.error_message),
  )
  use #(n, e) <- result.try(extract_rsa_ne(raw_key))
  let actual_pub = RsaPublicKey(n: n, e: e)
  use _ <- result.try(
    kukuri_keyring.validate_public_key(actual_pub)
    |> result.replace_error("signing RSA key failed RFC 7518 validation"),
  )
  use _ <- result.try(case actual_pub == expected_public_key {
    True -> Ok(Nil)
    False -> Error("private key does not match keyring public key")
  })
  let kid_str = mikoshi_kernel.key_id_to_string(kid)
  let key = gose.with_kid(raw_key, kid_str)
  let payload = claims_to_json_string(claims_map)
  use signed <- result.try(
    jws.new(rs256_alg())
    |> jws.with_kid(kid_str)
    |> jws.with_typ(claims.jwt_typ_header(typ))
    |> jws.sign(key: key, payload: <<payload:utf8>>)
    |> result.map_error(gose.error_message),
  )
  jws.serialize_compact(signed) |> result.map_error(gose.error_message)
}

/// Verifies a compact RS256 JWS against an RFC 7518-validated RSA public JWK `(n, e)`,
/// strictly pinning `alg == "RS256"`, exact `typ`, and base64url-encoded payloads
/// (rejecting RFC 7797 `b64: false`).
pub fn verify_rs256_jws(
  token: String,
  expected_typ: JwtTyp,
  public_key_n: String,
  public_key_e: String,
) -> Bool {
  let expected = claims.jwt_typ_header(expected_typ)
  let pub_json =
    json.object([
      #("kty", json.string("RSA")),
      #("n", json.string(public_key_n)),
      #("e", json.string(public_key_e)),
    ])
    |> json.to_string
  let verified = {
    use _ <- result.try(
      kukuri_keyring.validate_public_key(RsaPublicKey(
        n: public_key_n,
        e: public_key_e,
      ))
      |> result.replace_error(Nil),
    )
    use pub_key <- result.try(
      jwk.from_json(pub_json) |> result.replace_error(Nil),
    )
    use verifier <- result.try(
      jws.verifier(rs256_alg(), keys: [pub_key]) |> result.replace_error(Nil),
    )
    use parsed <- result.try(
      jws.parse_compact(token) |> result.replace_error(Nil),
    )
    use _ <- result.try(case jws.has_unencoded_payload(parsed) {
      True -> Error(Nil)
      False -> Ok(Nil)
    })
    use typ <- result.try(jws.typ(parsed))
    case typ == expected {
      True -> jws.verify(verifier, parsed) |> result.replace_error(Nil)
      False -> Error(Nil)
    }
  }
  verified == Ok(Nil)
}

fn extract_rsa_ne(key: gose.Key(String)) -> Result(#(String, String), String) {
  use pub_key <- result.try(
    gose.public_key(key) |> result.map_error(gose.error_message),
  )
  let pub_json = jwk.to_json(pub_key) |> json.to_string
  let ne_decoder = {
    use n <- decode.field("n", decode.string)
    use e <- decode.field("e", decode.string)
    decode.success(#(n, e))
  }
  json.parse(from: pub_json, using: ne_decoder)
  |> result.replace_error("failed to decode RSA public JWK parameters")
}

/// Extracts the `typ` header field from a compact JWS string.
pub fn extract_jws_typ(jws_token: String) -> Result(String, Nil) {
  case string.split(jws_token, ".") {
    [header_b64, _, _] -> decode_header_field(header_b64, "typ")
    _ -> Error(Nil)
  }
}

/// Extracts the `kid` header field from a compact JWS string.
pub fn extract_jws_kid(jws_token: String) -> Result(String, Nil) {
  case string.split(jws_token, ".") {
    [header_b64, _, _] -> decode_header_field(header_b64, "kid")
    _ -> Error(Nil)
  }
}

fn decode_header_field(
  header_b64: String,
  field: String,
) -> Result(String, Nil) {
  use header_bytes <- result.try(base64url_decode(header_b64))
  let decoder = decode.at([field], decode.string)
  json.parse_bits(from: header_bytes, using: decoder)
  |> result.replace_error(Nil)
}

pub fn claims_to_json_string(claims_map: Dict(String, ClaimValue)) -> String {
  claim_json.claims_to_json(claims_map)
  |> json.to_string
}

pub fn claim_value_to_json(value: ClaimValue) -> json.Json {
  claim_json.claim_value_to_json(value)
}

pub const max_previous_keks = 4

/// Pure-Gleam JWE (`dir` + `A256GCM`) envelope key protector binding wrapped
/// PKCS#8 DER signing private keys to `KeyId` and `cty: "pkcs8-der"`.
/// Always wraps with `current_kek_bytes`, and unwraps using `current_kek_bytes`
/// followed by up to 4 `previous_kek_bytes` for zero-downtime KEK rotation.
pub fn jwe_aes256_gcm_key_protector_ring(
  current_kek_bytes: BitArray,
  previous_kek_bytes: List(BitArray),
) -> Result(KeyProtectorPort, String) {
  use #(current_kek, previous_keks) <- result.try(parse_and_validate_keks(
    current_kek_bytes,
    previous_kek_bytes,
  ))
  use decryptor <- result.try(
    jwe.key_decryptor(gose.Direct, gose.AesGcm(gose.Aes256), keys: [
      current_kek,
      ..previous_keks
    ])
    |> result.map_error(gose.error_message),
  )
  Ok(build_key_protector(current_kek, decryptor))
}

/// Validates a KEK ring once and returns `#(current_protector, fallback_unwrapper)`.
/// `current_protector` wraps and unwraps exclusively with `current_kek_bytes`.
/// `fallback_unwrapper` (present when `previous_kek_bytes` is non-empty)
/// unwraps exclusively with `previous_kek_bytes` and has no wrap capability.
pub fn jwe_aes256_gcm_rewrap_protectors(
  current_kek_bytes: BitArray,
  previous_kek_bytes: List(BitArray),
) -> Result(#(KeyProtectorPort, option.Option(KeyUnwrapperPort)), String) {
  use #(current_kek, previous_keks) <- result.try(parse_and_validate_keks(
    current_kek_bytes,
    previous_kek_bytes,
  ))
  use current_decryptor <- result.try(
    jwe.key_decryptor(gose.Direct, gose.AesGcm(gose.Aes256), keys: [current_kek])
    |> result.map_error(gose.error_message),
  )
  let current_protector = build_key_protector(current_kek, current_decryptor)
  case previous_keks {
    [] -> Ok(#(current_protector, None))
    [_, ..] -> {
      use fallback_decryptor <- result.try(
        jwe.key_decryptor(
          gose.Direct,
          gose.AesGcm(gose.Aes256),
          keys: previous_keks,
        )
        |> result.map_error(gose.error_message),
      )
      Ok(#(current_protector, Some(build_key_unwrapper(fallback_decryptor))))
    }
  }
}

fn parse_and_validate_keks(
  current_kek_bytes: BitArray,
  previous_kek_bytes: List(BitArray),
) -> Result(#(gose.Key(String), List(gose.Key(String))), String) {
  use _ <- result.try(validate_256bit_key(
    current_kek_bytes,
    "invalid KEK length (expected 256 bits)",
  ))
  use _ <- result.try(
    case list.length(previous_kek_bytes) <= max_previous_keks {
      True -> Ok(Nil)
      False -> Error("too many previous key encryption keys (max 4)")
    },
  )
  use _ <- result.try(
    list.try_each(previous_kek_bytes, fn(raw) {
      validate_256bit_key(raw, "invalid KEK length (expected 256 bits)")
    }),
  )
  use _ <- result.try(reject_duplicate_keys(
    [current_kek_bytes, ..previous_kek_bytes],
    "duplicate key encryption key in ring",
  ))
  use current_kek <- result.try(
    gose.from_octet_bits(current_kek_bytes)
    |> result.map_error(gose.error_message),
  )
  use previous_keks <- result.try(
    list.try_map(previous_kek_bytes, fn(raw) {
      gose.from_octet_bits(raw) |> result.map_error(gose.error_message)
    }),
  )
  Ok(#(current_kek, previous_keks))
}

fn build_key_protector(
  current_kek: gose.Key(String),
  decryptor: jwe.Decryptor,
) -> KeyProtectorPort {
  KeyProtectorPort(
    wrap_private_key: fn(key_id, private_key_der) {
      use _ <- result.try(case bit_array.byte_size(private_key_der) > 0 {
        True -> Ok(Nil)
        False -> Error("empty private key material")
      })
      let kid_str = mikoshi_kernel.key_id_to_string(key_id)
      use encrypted <- result.try(
        jwe.new_direct(gose.AesGcm(gose.Aes256))
        |> jwe.with_kid(kid_str)
        |> jwe.with_cty("pkcs8-der")
        |> jwe.encrypt(key: current_kek, plaintext: private_key_der)
        |> result.map_error(gose.error_message),
      )
      use compact <- result.try(
        jwe.serialize_compact(encrypted)
        |> result.map_error(gose.error_message),
      )
      Ok(<<compact:utf8>>)
    },
    unwrap_private_key: fn(expected_key_id, wrapped_bytes) {
      unwrap_with_decryptor(decryptor, expected_key_id, wrapped_bytes)
    },
  )
}

fn build_key_unwrapper(decryptor: jwe.Decryptor) -> KeyUnwrapperPort {
  KeyUnwrapperPort(unwrap_private_key: fn(expected_key_id, wrapped_bytes) {
    unwrap_with_decryptor(decryptor, expected_key_id, wrapped_bytes)
  })
}

fn unwrap_with_decryptor(
  decryptor: jwe.Decryptor,
  expected_key_id: KeyId,
  wrapped_bytes: BitArray,
) -> Result(BitArray, String) {
  use compact <- result.try(
    bit_array.to_string(wrapped_bytes)
    |> result.replace_error("wrapped private key is not valid UTF-8"),
  )
  use parsed <- result.try(
    jwe.parse_compact(compact) |> result.map_error(gose.error_message),
  )
  use _ <- result.try(
    case
      !jwe.has_shared_unprotected_header(parsed)
      && !jwe.has_unprotected_header(parsed)
    {
      True -> Ok(Nil)
      False -> Error("unexpected unprotected header in wrapped private key")
    },
  )
  let expected_kid = mikoshi_kernel.key_id_to_string(expected_key_id)
  use _ <- result.try(case jwe.kid(parsed) == Ok(expected_kid) {
    True -> Ok(Nil)
    False -> Error("wrapped private key kid mismatch")
  })
  use _ <- result.try(case jwe.cty(parsed) == Ok("pkcs8-der") {
    True -> Ok(Nil)
    False -> Error("wrapped private key cty mismatch")
  })
  jwe.decrypt(decryptor, parsed) |> result.map_error(gose.error_message)
}

/// Pure-Gleam JWE (`dir` + `A256GCM`) envelope key protector binding wrapped
/// PKCS#8 DER signing private keys to `KeyId` and `cty: "pkcs8-der"`.
pub fn jwe_aes256_gcm_key_protector(
  kek_bytes: BitArray,
) -> Result(KeyProtectorPort, String) {
  jwe_aes256_gcm_key_protector_ring(kek_bytes, [])
}
