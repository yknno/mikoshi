import mikoshi_kernel.{type KeyId}

/// Dependency-injected envelope / KMS boundary protecting signing private keys at rest.
/// Implementations bind ciphertext to `KeyId` so wrapped keys cannot be swapped across IDs.
pub type KeyProtectorPort {
  KeyProtectorPort(
    wrap_private_key: fn(KeyId, BitArray) -> Result(BitArray, String),
    unwrap_private_key: fn(KeyId, BitArray) -> Result(BitArray, String),
  )
}
