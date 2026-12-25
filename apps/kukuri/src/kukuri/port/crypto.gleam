import gleam/dict.{type Dict}
import kukuri/crypto/adapter.{type Es256KeyPair}
import kukuri_flow.{type HashEqual, type PkceChallenge}
import kukuri_grant/claims.{type JwtTyp}
import mikoshi_contracts.{type ClaimValue}
import mikoshi_kernel.{type KeyId, type TokenHash}

pub type Crypto {
  Crypto(
    sha256_hash: fn(BitArray) -> TokenHash,
    hash_equal: HashEqual,
    random_token: fn() -> String,
    aead_encrypt: fn(BitArray, BitArray) -> Result(BitArray, String),
    aead_decrypt: fn(BitArray, BitArray) -> Result(BitArray, String),
    pkce_s256_verify: fn(String, PkceChallenge) -> Bool,
    generate_es256_keypair: fn() -> Es256KeyPair,
    sign_es256_jws: fn(KeyId, JwtTyp, BitArray, Dict(String, ClaimValue)) ->
      String,
    verify_es256_jws: fn(String, BitArray, BitArray) -> Bool,
  )
}

pub fn default_crypto(aead_key: BitArray) -> Crypto {
  Crypto(
    sha256_hash: adapter.sha256_hash,
    hash_equal: adapter.constant_time_hash_equal,
    random_token: adapter.random_token,
    aead_encrypt: fn(plaintext, aad) {
      adapter.aead_encrypt_with_aad(aead_key, plaintext, aad)
    },
    aead_decrypt: fn(sealed, aad) {
      adapter.aead_decrypt_with_aad(aead_key, sealed, aad)
    },
    pkce_s256_verify: adapter.pkce_s256_verify,
    generate_es256_keypair: adapter.generate_es256_keypair,
    sign_es256_jws: adapter.sign_es256_jws,
    verify_es256_jws: adapter.verify_es256_jws,
  )
}
