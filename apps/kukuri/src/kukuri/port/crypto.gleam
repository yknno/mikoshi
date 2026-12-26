import gleam/dict.{type Dict}
import kukuri_flow.{type HashEqual, type PkceChallenge}
import kukuri_grant/claims.{type JwtTyp}
import kukuri_keyring.{type PublicKeyJwk}
import mikoshi_contracts.{type ClaimValue}
import mikoshi_kernel.{type ClientId, type KeyId, type TokenHash}

pub type RsaKeyPair {
  RsaKeyPair(
    private_key_der: BitArray,
    public_key_n: String,
    public_key_e: String,
  )
}

/// Cryptographic primitives port. Implementations live in `kukuri/crypto/adapter`.
/// `verify_rs256_jws` requires an explicit `JwtTyp` to prevent `JWT` / `at+jwt` confusion.
pub type Crypto {
  Crypto(
    sha256_hash: fn(BitArray) -> TokenHash,
    client_secret_hash: fn(ClientId, BitArray) -> TokenHash,
    client_secret_previous_hashes: fn(ClientId, BitArray) -> List(TokenHash),
    hash_equal: HashEqual,
    random_token: fn() -> String,
    random_bytes: fn(Int) -> BitArray,
    refresh_token_hash: fn(String) -> TokenHash,
    derive_refresh_successor: fn(String, BitArray, BitArray) ->
      Result(String, String),
    pkce_s256_verify: fn(String, PkceChallenge) -> Bool,
    generate_rsa_keypair: fn() -> Result(RsaKeyPair, String),
    sign_rs256_jws: fn(
      KeyId,
      PublicKeyJwk,
      JwtTyp,
      BitArray,
      Dict(String, ClaimValue),
    ) -> Result(String, String),
    verify_rs256_jws: fn(String, JwtTyp, String, String) -> Bool,
  )
}
