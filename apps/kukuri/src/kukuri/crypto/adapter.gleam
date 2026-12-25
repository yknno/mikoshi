import gleam/bit_array
import gleam/crypto
import gleam/dict.{type Dict}
import gleam/dynamic/decode
import gleam/json
import gleam/result
import gleam/string
import gose
import gose/jose/jwk
import gose/jose/jws
import kukuri_flow.{type PkceChallenge}
import kukuri_grant/claims.{type JwtTyp}
import mikoshi_contracts.{type ClaimValue}
import mikoshi_kernel.{type KeyId, type TokenHash}

const rsa_modulus_bits = 2048

pub type RsaKeyPair {
  RsaKeyPair(
    private_key_der: BitArray,
    public_key_n: String,
    public_key_e: String,
  )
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
  let computed = base64url_encode(sha256_bytes(<<verifier:utf8>>))
  let expected = kukuri_flow.pkce_challenge_to_string(challenge)
  secure_equal_bytes(<<computed:utf8>>, <<expected:utf8>>)
}

/// Computes the domain-separated SHA-256 lookup hash for a refresh token.
/// Persisted in storage without exposing the key derivation input.
pub fn refresh_token_lookup_hash(raw_token: String) -> TokenHash {
  sha256_hash(<<"kukuri:rt-lookup:v1:":utf8, raw_token:utf8>>)
}

/// Deterministically derives the successor refresh token from the presented
/// raw refresh token, binding context, and a 32-byte random `rotation_salt`.
/// Uses a domain-separated SHA-256 key so the stored lookup hash cannot derive successors.
pub fn derive_successor_refresh_token(
  raw_current_token: String,
  context: BitArray,
  rotation_salt: BitArray,
) -> Result(String, String) {
  case raw_current_token != "", bit_array.byte_size(rotation_salt) == 32 {
    False, _ -> Error("empty refresh token for derivation")
    _, False -> Error("invalid rotation salt length (expected 32 bytes)")
    True, True -> {
      let derive_key =
        sha256_bytes(<<"kukuri:rt-derive:v1:":utf8, raw_current_token:utf8>>)
      let ctx_len = bit_array.byte_size(context)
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

/// Generates a 2048-bit RSA keypair and exports PKCS#8 DER private key plus JWK `(n, e)`.
pub fn generate_rsa_keypair() -> Result(RsaKeyPair, String) {
  use priv_key <- result.try(
    gose.generate_rsa(rsa_modulus_bits) |> result.map_error(gose.error_message),
  )
  use der <- result.try(
    gose.to_der(priv_key) |> result.map_error(gose.error_message),
  )
  use pub_key <- result.try(
    gose.public_key(priv_key) |> result.map_error(gose.error_message),
  )
  let pub_json = jwk.to_json(pub_key) |> json.to_string
  let ne_decoder = {
    use n <- decode.field("n", decode.string)
    use e <- decode.field("e", decode.string)
    decode.success(#(n, e))
  }
  use #(n, e) <- result.try(
    json.parse(from: pub_json, using: ne_decoder)
    |> result.replace_error("failed to decode RSA public JWK parameters"),
  )
  Ok(RsaKeyPair(private_key_der: der, public_key_n: n, public_key_e: e))
}

/// Signs a compact RS256 JWS (`base64url(header).base64url(payload).base64url(sig)`).
pub fn sign_rs256_jws(
  kid: KeyId,
  typ: JwtTyp,
  private_key_der: BitArray,
  claims_map: Dict(String, ClaimValue),
) -> Result(String, String) {
  use raw_key <- result.try(
    gose.from_der(private_key_der) |> result.map_error(gose.error_message),
  )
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

/// Verifies a compact RS256 JWS header (`alg == "RS256"` and `typ` in `["JWT", "at+jwt"]`)
/// and signature against the given RSA public JWK `(n, e)`.
pub fn verify_rs256_jws(
  token: String,
  public_key_n: String,
  public_key_e: String,
) -> Bool {
  verify_rs256_jws_with_typ_check(
    token,
    fn(typ) { typ == "JWT" || typ == "at+jwt" },
    public_key_n,
    public_key_e,
  )
}

/// Verifies a compact RS256 JWS header (`alg == "RS256"` and exact `typ` match)
/// and signature against the given RSA public JWK `(n, e)`.
pub fn verify_rs256_jws_typed(
  token: String,
  expected_typ: JwtTyp,
  public_key_n: String,
  public_key_e: String,
) -> Bool {
  let expected = claims.jwt_typ_header(expected_typ)
  verify_rs256_jws_with_typ_check(
    token,
    fn(typ) { typ == expected },
    public_key_n,
    public_key_e,
  )
}

fn verify_rs256_jws_with_typ_check(
  token: String,
  typ_ok: fn(String) -> Bool,
  public_key_n: String,
  public_key_e: String,
) -> Bool {
  let pub_json =
    json.object([
      #("kty", json.string("RSA")),
      #("n", json.string(public_key_n)),
      #("e", json.string(public_key_e)),
    ])
    |> json.to_string
  let verified = {
    use pub_key <- result.try(
      jwk.from_json(pub_json) |> result.replace_error(Nil),
    )
    use verifier <- result.try(
      jws.verifier(rs256_alg(), keys: [pub_key]) |> result.replace_error(Nil),
    )
    use parsed <- result.try(
      jws.parse_compact(token) |> result.replace_error(Nil),
    )
    use typ <- result.try(jws.typ(parsed))
    case typ_ok(typ) {
      True -> jws.verify(verifier, parsed) |> result.replace_error(Nil)
      False -> Error(Nil)
    }
  }
  verified == Ok(Nil)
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
  json.dict(claims_map, fn(k) { k }, claim_value_to_json)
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
