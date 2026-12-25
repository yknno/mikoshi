import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/dynamic/decode
import gleam/json
import gleam/result
import gleam/string
import kukuri_flow.{type PkceChallenge}
import kukuri_grant/claims.{type JwtTyp}
import mikoshi_contracts.{type ClaimValue}
import mikoshi_kernel.{type KeyId, type TokenHash}

pub type Es256KeyPair {
  Es256KeyPair(
    private_key: BitArray,
    public_key_x: BitArray,
    public_key_y: BitArray,
  )
}

@external(erlang, "kukuri_crypto_ffi", "sha256")
pub fn sha256_bytes(data: BitArray) -> BitArray

@external(erlang, "kukuri_crypto_ffi", "secure_equal")
pub fn secure_equal_bytes(a: BitArray, b: BitArray) -> Bool

@external(erlang, "kukuri_crypto_ffi", "random_bytes")
pub fn random_bytes(length: Int) -> BitArray

@external(erlang, "kukuri_crypto_ffi", "aead_encrypt")
fn ffi_aead_encrypt(
  key: BitArray,
  iv: BitArray,
  plaintext: BitArray,
  aad: BitArray,
) -> Result(#(BitArray, BitArray), String)

@external(erlang, "kukuri_crypto_ffi", "aead_decrypt")
fn ffi_aead_decrypt(
  key: BitArray,
  iv: BitArray,
  ciphertext: BitArray,
  tag: BitArray,
  aad: BitArray,
) -> Result(BitArray, String)

@external(erlang, "kukuri_crypto_ffi", "generate_es256_keypair")
fn ffi_generate_es256_keypair() -> #(BitArray, BitArray, BitArray)

@external(erlang, "kukuri_crypto_ffi", "sign_es256")
pub fn sign_es256_raw(private_key: BitArray, message: BitArray) -> BitArray

@external(erlang, "kukuri_crypto_ffi", "verify_es256")
pub fn verify_es256_raw(
  public_key_x: BitArray,
  public_key_y: BitArray,
  message: BitArray,
  raw_sig64: BitArray,
) -> Bool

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
  let computed = base64url_encode(sha256_bytes(<<verifier:utf8>>))
  let expected = kukuri_flow.pkce_challenge_to_string(challenge)
  secure_equal_bytes(<<computed:utf8>>, <<expected:utf8>>)
}

/// Encrypts `plaintext` with AES-256-GCM and binds it to `aad`.
/// Output wire layout: `<<iv:12-bytes, tag:16-bytes, ciphertext/bits>>`.
pub fn aead_encrypt_with_aad(
  key: BitArray,
  plaintext: BitArray,
  aad: BitArray,
) -> Result(BitArray, String) {
  let iv = random_bytes(12)
  use #(ciphertext, tag) <- result.try(ffi_aead_encrypt(key, iv, plaintext, aad))
  Ok(<<iv:bits, tag:bits, ciphertext:bits>>)
}

/// Decrypts an AES-256-GCM blob created by `aead_encrypt_with_aad`.
pub fn aead_decrypt_with_aad(
  key: BitArray,
  sealed: BitArray,
  aad: BitArray,
) -> Result(BitArray, String) {
  case sealed {
    <<iv:bytes-size(12), tag:bytes-size(16), ciphertext:bytes>> ->
      ffi_aead_decrypt(key, iv, ciphertext, tag, aad)
    _ -> Error("malformed aead envelope")
  }
}

pub fn generate_es256_keypair() -> Es256KeyPair {
  let #(priv, x, y) = ffi_generate_es256_keypair()
  Es256KeyPair(private_key: priv, public_key_x: x, public_key_y: y)
}

/// Signs a compact ES256 JWS (`base64url(header).base64url(payload).base64url(sig64)`).
pub fn sign_es256_jws(
  kid: KeyId,
  typ: JwtTyp,
  private_key: BitArray,
  claims_map: Dict(String, ClaimValue),
) -> String {
  let header =
    json.object([
      #("alg", json.string("ES256")),
      #("typ", json.string(claims.jwt_typ_header(typ))),
      #("kid", json.string(mikoshi_kernel.key_id_to_string(kid))),
    ])
    |> json.to_string
  let payload = claims_to_json_string(claims_map)
  let signing_input =
    base64url_encode(<<header:utf8>>)
    <> "."
    <> base64url_encode(<<payload:utf8>>)
  let raw_sig = sign_es256_raw(private_key, <<signing_input:utf8>>)
  signing_input <> "." <> base64url_encode(raw_sig)
}

/// Verifies a compact ES256 JWS header (`alg == "ES256"` and `typ` in `["JWT", "at+jwt"]`)
/// and raw 64B signature against the given P-256 public coordinates.
pub fn verify_es256_jws(
  jws: String,
  public_key_x: BitArray,
  public_key_y: BitArray,
) -> Bool {
  verify_es256_jws_with_typ_check(
    jws,
    fn(typ) { typ == "JWT" || typ == "at+jwt" },
    public_key_x,
    public_key_y,
  )
}

/// Verifies a compact ES256 JWS header (`alg == "ES256"` and exact `typ` match)
/// and raw 64B signature against the given P-256 public coordinates.
pub fn verify_es256_jws_typed(
  jws: String,
  expected_typ: JwtTyp,
  public_key_x: BitArray,
  public_key_y: BitArray,
) -> Bool {
  let expected = claims.jwt_typ_header(expected_typ)
  verify_es256_jws_with_typ_check(
    jws,
    fn(typ) { typ == expected },
    public_key_x,
    public_key_y,
  )
}

fn verify_es256_jws_with_typ_check(
  jws: String,
  typ_ok: fn(String) -> Bool,
  public_key_x: BitArray,
  public_key_y: BitArray,
) -> Bool {
  case string.split(jws, ".") {
    [header_b64, payload_b64, sig_b64] -> {
      let header_ok = case
        decode_header_field(header_b64, "alg"),
        decode_header_field(header_b64, "typ")
      {
        Ok("ES256"), Ok(typ) -> typ_ok(typ)
        _, _ -> False
      }
      case header_ok, base64url_decode(sig_b64) {
        True, Ok(sig) -> {
          let signing_input = header_b64 <> "." <> payload_b64
          verify_es256_raw(
            public_key_x,
            public_key_y,
            <<signing_input:utf8>>,
            sig,
          )
        }
        _, _ -> False
      }
    }
    _ -> False
  }
}

/// Extracts the `typ` header field from a compact JWS string.
pub fn extract_jws_typ(jws: String) -> Result(String, Nil) {
  case string.split(jws, ".") {
    [header_b64, _, _] -> decode_header_field(header_b64, "typ")
    _ -> Error(Nil)
  }
}

/// Extracts the `kid` header field from a compact JWS string.
pub fn extract_jws_kid(jws: String) -> Result(String, Nil) {
  case string.split(jws, ".") {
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

pub fn claims_to_json_string(claims: Dict(String, ClaimValue)) -> String {
  json.dict(claims, fn(k) { k }, claim_value_to_json)
  |> json.to_string
}

pub fn claim_value_to_json(value: ClaimValue) -> json.Json {
  case value {
    mikoshi_contracts.StringClaim(s) -> json.string(s)
    mikoshi_contracts.IntClaim(i) -> json.int(i)
    mikoshi_contracts.FloatClaim(f) -> json.float(f)
    mikoshi_contracts.BoolClaim(b) -> json.bool(b)
    mikoshi_contracts.ListClaim(items) -> json.array(items, claim_value_to_json)
    mikoshi_contracts.ObjectClaim(obj) ->
      json.dict(obj, fn(k) { k }, claim_value_to_json)
    mikoshi_contracts.NullClaim -> json.null()
  }
}
