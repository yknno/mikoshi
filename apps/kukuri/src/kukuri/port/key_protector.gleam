import mikoshi_kernel.{type KeyId}

/// Dependency-injected envelope / KMS boundary protecting signing private keys at rest.
/// Implementations bind ciphertext to `KeyId` so wrapped keys cannot be swapped across IDs.
pub type KeyProtectorPort {
  KeyProtectorPort(
    wrap_private_key: fn(KeyId, BitArray) -> Result(BitArray, String),
    unwrap_private_key: fn(KeyId, BitArray) -> Result(BitArray, String),
  )
}

/// Unwrap-only boundary for decrypting legacy wrapped signing keys during
/// KEK re-encryption without exposing a wrap capability.
pub type KeyUnwrapperPort {
  KeyUnwrapperPort(
    unwrap_private_key: fn(KeyId, BitArray) -> Result(BitArray, String),
  )
}

/// Adapts a full `KeyProtectorPort` to an unwrap-only `KeyUnwrapperPort`.
pub fn as_unwrapper(protector: KeyProtectorPort) -> KeyUnwrapperPort {
  KeyUnwrapperPort(unwrap_private_key: protector.unwrap_private_key)
}
