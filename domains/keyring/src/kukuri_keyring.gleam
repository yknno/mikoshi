import gleam/bit_array
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/order
import gleam/result
import gleam/string
import mikoshi_kernel.{type KeyId, type Timestamp}

/// Public key material safe to publish via JWKS. Private keys never enter this package.
pub type PublicKeyJwk {
  RsaPublicKey(n: String, e: String)
}

/// Lifecycle state of a signing key in the keyring.
pub type KeyStatus {
  PublishOnly(published_at: Timestamp)
  ActiveSigning(published_at: Timestamp, activated_at: Timestamp)
  Retired(
    published_at: Timestamp,
    activated_at: Timestamp,
    retired_at: Timestamp,
    retain_until: Timestamp,
  )
  RevokedCompromised(
    published_at: Timestamp,
    activated_at: Option(Timestamp),
    retired_at: Option(Timestamp),
    retain_until: Option(Timestamp),
    revoked_at: Timestamp,
    reason: String,
  )
}

/// Coarse-grained key state label used in error reporting.
pub type KeyStateKind {
  PublishOnlyState
  ActiveSigningState
  RetiredState
  RevokedCompromisedState
}

pub type KeyRecord {
  KeyRecord(id: KeyId, public_key: PublicKeyJwk, status: KeyStatus)
}

pub type JwkEntry {
  JwkEntry(
    kid: KeyId,
    kty: String,
    use_: String,
    alg: String,
    n: String,
    e: String,
  )
}

pub type KeyringError {
  DuplicateKeyId(KeyId)
  KeyNotFound(KeyId)
  EmptyKeyMaterial
  EmptyRevocationReason
  NoActiveSigningKey
  LastActiveSigningKeyCannotBeRemoved(KeyId)
  InvalidRetainUntil(retired_at: Timestamp, retain_until: Timestamp)
  InvalidKeyPolicySeconds(Int)
  KeyWarmupNotElapsed(
    key_id: KeyId,
    published_at: Timestamp,
    earliest_activation_at: Timestamp,
    attempted_at: Timestamp,
  )
  InsufficientRetainWindow(
    retired_at: Timestamp,
    retain_until: Timestamp,
    min_retain_until: Timestamp,
  )
  InvalidKeyTimestamps(KeyId)
  InvalidKeyTransition(key_id: KeyId, from: KeyStateKind, to: KeyStateKind)
  InvalidRsaPublicKey(String)
}

/// Signing keyring guaranteeing at least one `ActiveSigning` key and unique key IDs.
pub opaque type Keyring {
  Keyring(keys: List(KeyRecord))
}

/// Initializes a keyring with a single initial `ActiveSigning` key.
pub fn new(
  id: KeyId,
  public_key: PublicKeyJwk,
  activated_at: Timestamp,
) -> Result(Keyring, KeyringError) {
  use _ <- result.try(validate_public_key(public_key))
  Ok(
    Keyring(keys: [
      KeyRecord(
        id: id,
        public_key: public_key,
        status: ActiveSigning(
          published_at: activated_at,
          activated_at: activated_at,
        ),
      ),
    ]),
  )
}

/// Hydrates a keyring from persisted records while verifying invariants.
pub fn from_stored(records: List(KeyRecord)) -> Result(Keyring, KeyringError) {
  use _ <- result.try(validate_unique_ids(records, []))
  use _ <- result.try(list.try_each(records, validate_record))
  let keyring = Keyring(keys: sort_records_by_id(records))
  case active_signing_keys(keyring) {
    [] -> Error(NoActiveSigningKey)
    _ -> Ok(keyring)
  }
}

pub fn to_records(keyring: Keyring) -> List(KeyRecord) {
  keyring.keys
}

/// Adds a new key in `PublishOnly` state so JWKS caches warm up before signing starts.
pub fn add_publish_only(
  keyring: Keyring,
  id: KeyId,
  public_key: PublicKeyJwk,
  published_at: Timestamp,
) -> Result(Keyring, KeyringError) {
  use _ <- result.try(validate_public_key(public_key))
  case find_key(keyring.keys, id) {
    Ok(_) -> Error(DuplicateKeyId(id))
    Error(_) -> {
      let record =
        KeyRecord(
          id: id,
          public_key: public_key,
          status: PublishOnly(published_at: published_at),
        )
      Ok(Keyring(keys: sort_records_by_id([record, ..keyring.keys])))
    }
  }
}

/// Promotes a `PublishOnly` key to `ActiveSigning` after enforcing at least
/// `min_publish_seconds` of JWKS warm-up time.
pub fn promote(
  keyring: Keyring,
  id: KeyId,
  activated_at: Timestamp,
  min_publish_seconds: Int,
) -> Result(Keyring, KeyringError) {
  use _ <- result.try(validate_positive_policy_seconds(min_publish_seconds))
  use record <- result.try(find_key(keyring.keys, id))
  case record.status {
    PublishOnly(published_at:) -> {
      use earliest_activation_at <- result.try(
        mikoshi_kernel.timestamp_add_seconds(published_at, min_publish_seconds)
        |> result.replace_error(InvalidKeyPolicySeconds(min_publish_seconds)),
      )
      case
        mikoshi_kernel.timestamp_is_before(activated_at, earliest_activation_at)
      {
        True ->
          Error(KeyWarmupNotElapsed(
            key_id: id,
            published_at: published_at,
            earliest_activation_at: earliest_activation_at,
            attempted_at: activated_at,
          ))
        False ->
          Ok(replace_key(
            keyring,
            KeyRecord(
              ..record,
              status: ActiveSigning(
                published_at: published_at,
                activated_at: activated_at,
              ),
            ),
          ))
      }
    }
    status ->
      Error(InvalidKeyTransition(
        key_id: id,
        from: state_kind(status),
        to: ActiveSigningState,
      ))
  }
}

/// Sealed post-state of `retire` / `revoke_compromised`: callers cannot persist
/// or inspect the updated `Keyring` without also scrubbing `scrub_key_id`'s
/// private key material via `fulfill_deactivation`.
pub opaque type PendingKeyDeactivation {
  PendingKeyDeactivation(keyring: Keyring, scrub_key_id: KeyId)
}

pub fn pending_deactivation_key_id(pending: PendingKeyDeactivation) -> KeyId {
  pending.scrub_key_id
}

/// Discharges a `PendingKeyDeactivation` in strict DAG order:
/// 1. `persist_keyring` (Rank 8 `Keyring`),
/// 2. `scrub_private_key` (Rank 9 `PrivateKey`).
pub fn fulfill_deactivation(
  pending: PendingKeyDeactivation,
  persist_keyring persist_keyring: fn(Keyring) -> Result(Nil, e),
  scrub_private_key scrub_private_key: fn(KeyId) -> Result(Nil, e),
) -> Result(Keyring, e) {
  let PendingKeyDeactivation(keyring:, scrub_key_id:) = pending
  use _ <- result.try(persist_keyring(keyring))
  use _ <- result.try(scrub_private_key(scrub_key_id))
  Ok(keyring)
}

/// Retires an `ActiveSigning` key after enforcing `min_retain_seconds` of JWKS
/// verification retention and verifying another active signing key remains.
/// Returns a sealed `PendingKeyDeactivation` requiring private key scrubbing.
pub fn retire(
  keyring: Keyring,
  id: KeyId,
  retired_at: Timestamp,
  retain_until: Timestamp,
  min_retain_seconds: Int,
) -> Result(PendingKeyDeactivation, KeyringError) {
  use _ <- result.try(validate_positive_policy_seconds(min_retain_seconds))
  use record <- result.try(find_key(keyring.keys, id))
  case record.status {
    ActiveSigning(published_at:, activated_at:) -> {
      let effective_retired_at =
        mikoshi_kernel.timestamp_max(retired_at, activated_at)
      use _ <- result.try(
        case
          mikoshi_kernel.timestamp_is_before(retain_until, effective_retired_at)
        {
          True ->
            Error(InvalidRetainUntil(
              retired_at: effective_retired_at,
              retain_until: retain_until,
            ))
          False -> Ok(Nil)
        },
      )
      use min_retain_until <- result.try(
        mikoshi_kernel.timestamp_add_seconds(
          effective_retired_at,
          min_retain_seconds,
        )
        |> result.replace_error(InvalidKeyPolicySeconds(min_retain_seconds)),
      )
      use _ <- result.try(
        case
          mikoshi_kernel.timestamp_is_before(retain_until, min_retain_until)
        {
          True ->
            Error(InsufficientRetainWindow(
              retired_at: effective_retired_at,
              retain_until: retain_until,
              min_retain_until: min_retain_until,
            ))
          False -> Ok(Nil)
        },
      )
      use _ <- result.try(ensure_not_last_active(keyring, id))
      let updated =
        replace_key(
          keyring,
          KeyRecord(
            ..record,
            status: Retired(
              published_at: published_at,
              activated_at: activated_at,
              retired_at: effective_retired_at,
              retain_until: retain_until,
            ),
          ),
        )
      Ok(PendingKeyDeactivation(keyring: updated, scrub_key_id: id))
    }
    status ->
      Error(InvalidKeyTransition(
        key_id: id,
        from: state_kind(status),
        to: RetiredState,
      ))
  }
}

/// Immediately revokes a compromised key while preserving prior lifecycle timestamps.
/// If it is the last `ActiveSigning` key, callers must promote a replacement before revoking.
/// Returns a sealed `PendingKeyDeactivation` requiring private key scrubbing.
pub fn revoke_compromised(
  keyring: Keyring,
  id: KeyId,
  revoked_at: Timestamp,
  reason: String,
) -> Result(PendingKeyDeactivation, KeyringError) {
  use _ <- result.try(validate_reason(reason))
  use record <- result.try(find_key(keyring.keys, id))
  case record.status {
    RevokedCompromised(..) ->
      Error(InvalidKeyTransition(
        key_id: id,
        from: RevokedCompromisedState,
        to: RevokedCompromisedState,
      ))
    ActiveSigning(published_at:, activated_at:) -> {
      use _ <- result.try(ensure_not_last_active(keyring, id))
      let effective_revoked_at =
        mikoshi_kernel.timestamp_max(revoked_at, activated_at)
      let updated =
        replace_key(
          keyring,
          KeyRecord(
            ..record,
            status: RevokedCompromised(
              published_at: published_at,
              activated_at: Some(activated_at),
              retired_at: None,
              retain_until: None,
              revoked_at: effective_revoked_at,
              reason: reason,
            ),
          ),
        )
      Ok(PendingKeyDeactivation(keyring: updated, scrub_key_id: id))
    }
    PublishOnly(published_at:) -> {
      let effective_revoked_at =
        mikoshi_kernel.timestamp_max(revoked_at, published_at)
      let updated =
        replace_key(
          keyring,
          KeyRecord(
            ..record,
            status: RevokedCompromised(
              published_at: published_at,
              activated_at: None,
              retired_at: None,
              retain_until: None,
              revoked_at: effective_revoked_at,
              reason: reason,
            ),
          ),
        )
      Ok(PendingKeyDeactivation(keyring: updated, scrub_key_id: id))
    }
    Retired(published_at:, activated_at:, retired_at:, retain_until:) -> {
      let effective_revoked_at =
        mikoshi_kernel.timestamp_max(revoked_at, retired_at)
      let updated =
        replace_key(
          keyring,
          KeyRecord(
            ..record,
            status: RevokedCompromised(
              published_at: published_at,
              activated_at: Some(activated_at),
              retired_at: Some(retired_at),
              retain_until: Some(retain_until),
              revoked_at: effective_revoked_at,
              reason: reason,
            ),
          ),
        )
      Ok(PendingKeyDeactivation(keyring: updated, scrub_key_id: id))
    }
  }
}

/// Selects the active signing key with the latest `activated_at`.
/// Ties break deterministically by descending `KeyId`.
pub fn signing_key(keyring: Keyring) -> Result(KeyRecord, KeyringError) {
  case active_signing_keys(keyring) {
    [] -> Error(NoActiveSigningKey)
    [first, ..rest] ->
      Ok(
        list.fold(rest, first, fn(best, candidate) {
          case is_preferred_signing_key(candidate, best) {
            True -> candidate
            False -> best
          }
        }),
      )
  }
}

/// Returns the public JWKS entries visible at `now`, ordered by `KeyId`.
pub fn public_jwks(keyring: Keyring, now: Timestamp) -> List(JwkEntry) {
  keyring.keys
  |> list.filter(fn(record) { is_published_at(record.status, now) })
  |> list.map(to_jwk_entry)
}

pub fn get_key(keyring: Keyring, id: KeyId) -> Result(KeyRecord, KeyringError) {
  find_key(keyring.keys, id)
}

fn active_signing_keys(keyring: Keyring) -> List(KeyRecord) {
  list.filter(keyring.keys, fn(record) {
    case record.status {
      ActiveSigning(..) -> True
      PublishOnly(..) | Retired(..) | RevokedCompromised(..) -> False
    }
  })
}

fn ensure_not_last_active(
  keyring: Keyring,
  id: KeyId,
) -> Result(Nil, KeyringError) {
  let remaining =
    active_signing_keys(keyring)
    |> list.filter(fn(record) { record.id != id })
  case remaining {
    [] -> Error(LastActiveSigningKeyCannotBeRemoved(id))
    _ -> Ok(Nil)
  }
}

fn is_published_at(status: KeyStatus, now: Timestamp) -> Bool {
  case status {
    PublishOnly(..) | ActiveSigning(..) -> True
    Retired(retain_until:, ..) ->
      mikoshi_kernel.timestamp_is_before(now, retain_until)
    RevokedCompromised(..) -> False
  }
}

fn is_preferred_signing_key(candidate: KeyRecord, current: KeyRecord) -> Bool {
  case candidate.status, current.status {
    ActiveSigning(activated_at: cand_at, ..),
      ActiveSigning(activated_at: curr_at, ..)
    ->
      case mikoshi_kernel.timestamp_compare(cand_at, curr_at) {
        order.Gt -> True
        order.Lt -> False
        order.Eq ->
          string.compare(
            mikoshi_kernel.key_id_to_string(candidate.id),
            mikoshi_kernel.key_id_to_string(current.id),
          )
          == order.Gt
      }
    _, _ -> False
  }
}

fn to_jwk_entry(record: KeyRecord) -> JwkEntry {
  let RsaPublicKey(n:, e:) = record.public_key
  JwkEntry(kid: record.id, kty: "RSA", use_: "sig", alg: "RS256", n: n, e: e)
}

fn state_kind(status: KeyStatus) -> KeyStateKind {
  case status {
    PublishOnly(..) -> PublishOnlyState
    ActiveSigning(..) -> ActiveSigningState
    Retired(..) -> RetiredState
    RevokedCompromised(..) -> RevokedCompromisedState
  }
}

fn find_key(
  records: List(KeyRecord),
  id: KeyId,
) -> Result(KeyRecord, KeyringError) {
  list.find(records, fn(record) { record.id == id })
  |> result.replace_error(KeyNotFound(id))
}

fn replace_key(keyring: Keyring, updated: KeyRecord) -> Keyring {
  let keys =
    list.map(keyring.keys, fn(record) {
      case record.id == updated.id {
        True -> updated
        False -> record
      }
    })
  Keyring(keys: sort_records_by_id(keys))
}

fn sort_records_by_id(records: List(KeyRecord)) -> List(KeyRecord) {
  list.sort(records, fn(a, b) {
    string.compare(
      mikoshi_kernel.key_id_to_string(a.id),
      mikoshi_kernel.key_id_to_string(b.id),
    )
  })
}

fn validate_unique_ids(
  records: List(KeyRecord),
  seen: List(KeyId),
) -> Result(Nil, KeyringError) {
  case records {
    [] -> Ok(Nil)
    [first, ..rest] ->
      case list.contains(seen, first.id) {
        True -> Error(DuplicateKeyId(first.id))
        False -> validate_unique_ids(rest, [first.id, ..seen])
      }
  }
}

fn validate_record(record: KeyRecord) -> Result(Nil, KeyringError) {
  use _ <- result.try(validate_public_key(record.public_key))
  case record.status {
    PublishOnly(..) -> Ok(Nil)
    ActiveSigning(published_at:, activated_at:) ->
      case mikoshi_kernel.timestamp_is_at_or_after(activated_at, published_at) {
        True -> Ok(Nil)
        False -> Error(InvalidKeyTimestamps(record.id))
      }
    Retired(published_at:, activated_at:, retired_at:, retain_until:) -> {
      use _ <- result.try(
        case
          mikoshi_kernel.timestamp_is_at_or_after(activated_at, published_at)
          && mikoshi_kernel.timestamp_is_at_or_after(retired_at, activated_at)
        {
          True -> Ok(Nil)
          False -> Error(InvalidKeyTimestamps(record.id))
        },
      )
      case mikoshi_kernel.timestamp_is_at_or_after(retain_until, retired_at) {
        True -> Ok(Nil)
        False -> Error(InvalidRetainUntil(retired_at:, retain_until:))
      }
    }
    RevokedCompromised(
      published_at:,
      activated_at:,
      retired_at:,
      retain_until:,
      revoked_at:,
      reason:,
    ) -> {
      use _ <- result.try(validate_reason(reason))
      case activated_at, retired_at, retain_until {
        None, None, None ->
          case
            mikoshi_kernel.timestamp_is_at_or_after(revoked_at, published_at)
          {
            True -> Ok(Nil)
            False -> Error(InvalidKeyTimestamps(record.id))
          }
        Some(act), None, None ->
          case
            mikoshi_kernel.timestamp_is_at_or_after(act, published_at)
            && mikoshi_kernel.timestamp_is_at_or_after(revoked_at, act)
          {
            True -> Ok(Nil)
            False -> Error(InvalidKeyTimestamps(record.id))
          }
        Some(act), Some(ret), Some(until) ->
          case
            mikoshi_kernel.timestamp_is_at_or_after(act, published_at)
            && mikoshi_kernel.timestamp_is_at_or_after(ret, act)
            && mikoshi_kernel.timestamp_is_at_or_after(until, ret)
            && mikoshi_kernel.timestamp_is_at_or_after(revoked_at, ret)
          {
            True -> Ok(Nil)
            False -> Error(InvalidKeyTimestamps(record.id))
          }
        _, _, _ -> Error(InvalidKeyTimestamps(record.id))
      }
    }
  }
}

pub fn validate_public_key(
  public_key: PublicKeyJwk,
) -> Result(Nil, KeyringError) {
  let RsaPublicKey(n:, e:) = public_key
  use _ <- result.try(
    case n != "" && string.trim(n) == n && e != "" && string.trim(e) == e {
      True -> Ok(Nil)
      False -> Error(EmptyKeyMaterial)
    },
  )
  use n_bytes <- result.try(decode_base64url_uint(n, "n"))
  use e_bytes <- result.try(decode_base64url_uint(e, "e"))
  let modulus_bits = uint_bit_length(n_bytes)
  use _ <- result.try(case modulus_bits >= 2048 && modulus_bits <= 16_384 {
    True -> Ok(Nil)
    False ->
      Error(InvalidRsaPublicKey(
        "rsa modulus must be between 2048 and 16384 bits",
      ))
  })
  let e_size = bit_array.byte_size(e_bytes)
  use _ <- result.try(
    case e_size >= 3 && e_size <= 32 && is_odd_big_endian(e_bytes) {
      True -> Ok(Nil)
      False -> Error(InvalidRsaPublicKey("rsa exponent must be odd >= 65537"))
    },
  )
  Ok(Nil)
}

fn decode_base64url_uint(
  raw: String,
  field: String,
) -> Result(BitArray, KeyringError) {
  case bit_array.base64_url_decode(raw) {
    Error(_) -> Error(InvalidRsaPublicKey("invalid base64url in " <> field))
    Ok(bytes) ->
      case
        bit_array.bit_size(bytes) % 8 == 0
        && bit_array.base64_url_encode(bytes, False) == raw
      {
        False ->
          Error(InvalidRsaPublicKey("non-canonical base64url in " <> field))
        True ->
          case bytes {
            <<0, _:bytes>> | <<>> ->
              Error(InvalidRsaPublicKey(
                "non-minimal unsigned integer in " <> field,
              ))
            _ -> Ok(bytes)
          }
      }
  }
}

fn uint_bit_length(bytes: BitArray) -> Int {
  case bytes {
    <<first:int, rest:bytes>> ->
      bit_array.byte_size(rest) * 8 + byte_bit_length(first)
    _ -> 0
  }
}

fn byte_bit_length(b: Int) -> Int {
  case b {
    0 -> 0
    _ -> 1 + byte_bit_length(b / 2)
  }
}

fn is_odd_big_endian(bytes: BitArray) -> Bool {
  let size = bit_array.byte_size(bytes)
  case size >= 1 {
    False -> False
    True -> {
      let skip_bits = { size - 1 } * 8
      case bytes {
        <<_:size(skip_bits), last:int>> -> last % 2 == 1
        _ -> False
      }
    }
  }
}

fn validate_reason(reason: String) -> Result(Nil, KeyringError) {
  case reason != "" && string.trim(reason) == reason {
    True -> Ok(Nil)
    False -> Error(EmptyRevocationReason)
  }
}

fn validate_positive_policy_seconds(seconds: Int) -> Result(Nil, KeyringError) {
  case seconds > 0 {
    True -> Ok(Nil)
    False -> Error(InvalidKeyPolicySeconds(seconds))
  }
}
