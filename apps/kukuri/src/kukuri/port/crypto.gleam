import gleam/dict.{type Dict}
import kukuri/crypto/adapter.{type RsaKeyPair}
import kukuri_flow.{type HashEqual, type PkceChallenge}
import kukuri_grant/claims.{type JwtTyp}
import mikoshi_contracts.{type ClaimValue}
import mikoshi_kernel.{type KeyId, type TokenHash}

pub type Crypto {
  Crypto(
    sha256_hash: fn(BitArray) -> TokenHash,
    hash_equal: HashEqual,
    random_token: fn() -> String,
    random_bytes: fn(Int) -> BitArray,
    refresh_token_hash: fn(String) -> TokenHash,
    derive_refresh_successor: fn(String, BitArray, BitArray) ->
      Result(String, String),
    pkce_s256_verify: fn(String, PkceChallenge) -> Bool,
    generate_rsa_keypair: fn() -> Result(RsaKeyPair, String),
    sign_rs256_jws: fn(KeyId, JwtTyp, BitArray, Dict(String, ClaimValue)) ->
      Result(String, String),
    verify_rs256_jws: fn(String, String, String) -> Bool,
  )
}

pub fn default_crypto() -> Crypto {
  Crypto(
    sha256_hash: adapter.sha256_hash,
    hash_equal: adapter.constant_time_hash_equal,
    random_token: adapter.random_token,
    random_bytes: adapter.random_bytes,
    refresh_token_hash: adapter.refresh_token_lookup_hash,
    derive_refresh_successor: adapter.derive_successor_refresh_token,
    pkce_s256_verify: adapter.pkce_s256_verify,
    generate_rsa_keypair: adapter.generate_rsa_keypair,
    sign_rs256_jws: adapter.sign_rs256_jws,
    verify_rs256_jws: adapter.verify_rs256_jws,
  )
}
