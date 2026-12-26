import gleam/bit_array
import gleam/int
import gleam/option.{type Option, None, Some}
import gleam/result
import kukuri_grant/internal/scope_math
import kukuri_grant/internal/ttl
import mikoshi_kernel.{
  type GrantId, type RefreshTokenId, type ResourceUri, type Scope,
  type Timestamp, type TokenHash,
}

/// Default window in seconds during which an unused successor refresh token can be
/// safely re-derived via deterministic HMAC derivation to handle lost network responses.
pub const grace_period_seconds = 10

pub const default_grace_period_seconds = 10

/// Upper bound on configurable refresh-token grace window (R-24).
pub const max_grace_period_seconds = 60

/// Maximum negative clock skew (seconds) treated as 0s elapsed during grace replay
/// so minor NTP drift between servers does not reject legitimate retries.
pub const max_negative_clock_skew_seconds = 5

pub type RefreshRevocationReason {
  RevokedByReplayDetection
  RevokedByGrantRevocation
  RevokedBySessionTermination
  RevokedByAdmin
  RevokedByUser
}

pub type RefreshTokenState {
  Unused
  Rotated(
    rotated_at: Timestamp,
    successor_id: RefreshTokenId,
    rotation_salt: Option(BitArray),
    requested_scopes: List(Scope),
    requested_resources: List(ResourceUri),
    resolved_aud: ResourceUri,
  )
  Revoked(
    revoked_at: Timestamp,
    reason: RefreshRevocationReason,
    prior_rotated_at: Option(Timestamp),
    prior_successor_id: Option(RefreshTokenId),
  )
}

pub type RefreshError {
  InvalidRefreshExpiry
  InvalidRotationState
  InvalidRotationTimestamp
  InvalidSuccessorId
  InvalidRotationSalt
  EmptyScope
}

/// Observed persistence state of a rotated refresh token's successor.
pub type SuccessorStatus {
  SuccessorUnused
  SuccessorUsed
  SuccessorRevoked
  SuccessorMissing
}

pub type PresentationOutcome {
  RotateNew(resolved_aud: ResourceUri)
  ReplayWithinGrace(
    successor_id: RefreshTokenId,
    rotation_salt: BitArray,
    resolved_aud: ResourceUri,
  )
  GraceParameterMismatch(
    expected_scopes: List(Scope),
    expected_resources: List(ResourceUri),
    expected_aud: ResourceUri,
  )
  GraceClockSkew
  CompromisedReplayDetected(grant_id: GrantId, reason: String)
  RejectedRevoked
  RejectedSuccessorMissing
  RejectedExpired
}

pub opaque type RefreshTokenRecord {
  RefreshTokenRecord(
    id: RefreshTokenId,
    grant_id: GrantId,
    token_hash: TokenHash,
    issued_at: Timestamp,
    idle_expires_at: Timestamp,
    absolute_expires_at: Timestamp,
    state: RefreshTokenState,
  )
}

pub fn new(
  id id: RefreshTokenId,
  grant_id grant_id: GrantId,
  token_hash token_hash: TokenHash,
  issued_at issued_at: Timestamp,
  idle_ttl_seconds idle_ttl_seconds: Int,
  absolute_expires_at absolute_expires_at: Timestamp,
) -> Result(RefreshTokenRecord, RefreshError) {
  use idle_expires_at <- result.try(
    ttl.clamp_expiry(issued_at, idle_ttl_seconds, absolute_expires_at)
    |> result.replace_error(InvalidRefreshExpiry),
  )
  from_stored(
    id: id,
    grant_id: grant_id,
    token_hash: token_hash,
    issued_at: issued_at,
    idle_expires_at: idle_expires_at,
    absolute_expires_at: absolute_expires_at,
    state: Unused,
  )
}

pub fn from_stored(
  id id: RefreshTokenId,
  grant_id grant_id: GrantId,
  token_hash token_hash: TokenHash,
  issued_at issued_at: Timestamp,
  idle_expires_at idle_expires_at: Timestamp,
  absolute_expires_at absolute_expires_at: Timestamp,
  state state: RefreshTokenState,
) -> Result(RefreshTokenRecord, RefreshError) {
  let valid_bounds =
    mikoshi_kernel.timestamp_is_after(idle_expires_at, issued_at)
    && mikoshi_kernel.timestamp_is_after(absolute_expires_at, issued_at)
    && mikoshi_kernel.timestamp_is_at_or_after(
      absolute_expires_at,
      idle_expires_at,
    )
  use _ <- result.try(case valid_bounds {
    True -> Ok(Nil)
    False -> Error(InvalidRefreshExpiry)
  })
  use normalized_state <- result.try(case state {
    Unused -> Ok(state)
    Revoked(revoked_at:, reason: _, prior_rotated_at:, prior_successor_id:) -> {
      use _ <- result.try(
        case mikoshi_kernel.timestamp_is_at_or_after(revoked_at, issued_at) {
          True -> Ok(Nil)
          False -> Error(InvalidRotationTimestamp)
        },
      )
      case prior_rotated_at, prior_successor_id {
        None, None -> Ok(state)
        Some(rot), Some(succ) -> {
          use _ <- result.try(
            case
              mikoshi_kernel.timestamp_is_at_or_after(rot, issued_at)
              && mikoshi_kernel.timestamp_is_before(rot, idle_expires_at)
              && mikoshi_kernel.timestamp_is_at_or_after(revoked_at, rot)
            {
              True -> Ok(Nil)
              False -> Error(InvalidRotationTimestamp)
            },
          )
          case succ != id {
            True -> Ok(state)
            False -> Error(InvalidSuccessorId)
          }
        }
        Some(_), None | None, Some(_) -> Error(InvalidRotationState)
      }
    }
    Rotated(
      rotated_at:,
      successor_id:,
      rotation_salt:,
      requested_scopes:,
      requested_resources:,
      resolved_aud:,
    ) -> {
      use _ <- result.try(validate_rotation_invariants(
        id,
        issued_at,
        rotated_at,
        idle_expires_at,
        successor_id,
        rotation_salt,
      ))
      use clean_scopes <- result.try(
        scope_math.normalize_scopes(requested_scopes)
        |> result.replace_error(EmptyScope),
      )
      Ok(Rotated(
        rotated_at: rotated_at,
        successor_id: successor_id,
        rotation_salt: rotation_salt,
        requested_scopes: clean_scopes,
        requested_resources: scope_math.normalize_resources(requested_resources),
        resolved_aud: resolved_aud,
      ))
    }
  })
  Ok(RefreshTokenRecord(
    id: id,
    grant_id: grant_id,
    token_hash: token_hash,
    issued_at: issued_at,
    idle_expires_at: idle_expires_at,
    absolute_expires_at: absolute_expires_at,
    state: normalized_state,
  ))
}

/// Evaluates a presented refresh token using the default 10-second grace window.
pub fn evaluate_presentation(
  record record: RefreshTokenRecord,
  now now: Timestamp,
  successor_status successor_status: SuccessorStatus,
  requested_scopes requested_scopes: List(Scope),
  requested_resources requested_resources: List(ResourceUri),
  resolve_aud resolve_aud: fn() -> Result(ResourceUri, e),
) -> Result(PresentationOutcome, e) {
  evaluate_presentation_with_grace(
    record: record,
    now: now,
    successor_status: successor_status,
    requested_scopes: requested_scopes,
    requested_resources: requested_resources,
    grace_seconds: default_grace_period_seconds,
    resolve_aud: resolve_aud,
  )
}

/// Evaluates a presented refresh token against its current lifecycle state,
/// clock `now`, its successor's observed persistence status, requested parameters,
/// and a configurable grace window clamped to `[0, max_grace_period_seconds]` (R-24).
///
/// Minor negative clock skew (within `max_negative_clock_skew_seconds`) is treated as
/// 0s elapsed so NTP drift does not break legitimate grace retries. Larger negative skew
/// returns `GraceClockSkew` without revoking the grant.
/// Outside-grace replay triggers `CompromisedReplayDetected` even if the successor is
/// `SuccessorRevoked` or `SuccessorMissing`. If `rotation_salt` was already scrubbed
/// (`None`), grace retries fail closed as `CompromisedReplayDetected`.
pub fn evaluate_presentation_with_grace(
  record record: RefreshTokenRecord,
  now now: Timestamp,
  successor_status successor_status: SuccessorStatus,
  requested_scopes requested_scopes: List(Scope),
  requested_resources requested_resources: List(ResourceUri),
  grace_seconds grace_seconds: Int,
  resolve_aud resolve_aud: fn() -> Result(ResourceUri, e),
) -> Result(PresentationOutcome, e) {
  let effective_grace =
    int.clamp(grace_seconds, min: 0, max: max_grace_period_seconds)
  case record.state {
    Revoked(..) -> Ok(RejectedRevoked)
    Unused ->
      case ttl.is_expired(effective_expires_at(record), now) {
        True -> Ok(RejectedExpired)
        False -> {
          use aud <- result.try(resolve_aud())
          Ok(RotateNew(resolved_aud: aud))
        }
      }
    Rotated(
      rotated_at:,
      successor_id:,
      rotation_salt:,
      requested_scopes: expected_scopes,
      requested_resources: expected_resources,
      resolved_aud: expected_aud,
    ) ->
      case successor_status {
        SuccessorUsed ->
          Ok(CompromisedReplayDetected(
            grant_id: record.grant_id,
            reason: "successor refresh token already used",
          ))
        SuccessorUnused | SuccessorRevoked | SuccessorMissing ->
          case effective_grace == 0 {
            True ->
              Ok(CompromisedReplayDetected(
                grant_id: record.grant_id,
                reason: "refresh token replayed outside 0s grace period",
              ))
            False -> {
              let elapsed =
                mikoshi_kernel.timestamp_diff_seconds(now, rotated_at)
              case elapsed <= effective_grace {
                False ->
                  Ok(CompromisedReplayDetected(
                    grant_id: record.grant_id,
                    reason: "refresh token replayed outside "
                      <> int.to_string(effective_grace)
                      <> "s grace period",
                  ))
                True ->
                  case successor_status {
                    SuccessorRevoked -> Ok(RejectedRevoked)
                    SuccessorMissing -> Ok(RejectedSuccessorMissing)
                    SuccessorUsed ->
                      Ok(CompromisedReplayDetected(
                        grant_id: record.grant_id,
                        reason: "successor refresh token already used",
                      ))
                    SuccessorUnused ->
                      case elapsed < -max_negative_clock_skew_seconds {
                        True -> Ok(GraceClockSkew)
                        False ->
                          case ttl.is_expired(record.absolute_expires_at, now) {
                            True -> Ok(RejectedExpired)
                            False ->
                              case rotation_salt {
                                None ->
                                  Ok(CompromisedReplayDetected(
                                    grant_id: record.grant_id,
                                    reason: "refresh token rotation salt already scrubbed",
                                  ))
                                Some(salt) -> {
                                  let clean_req_scopes =
                                    scope_math.normalize_scopes(
                                      requested_scopes,
                                    )
                                  let clean_req_resources =
                                    scope_math.normalize_resources(
                                      requested_resources,
                                    )
                                  case
                                    clean_req_scopes == Ok(expected_scopes)
                                    && clean_req_resources == expected_resources
                                  {
                                    False ->
                                      Ok(GraceParameterMismatch(
                                        expected_scopes: expected_scopes,
                                        expected_resources: expected_resources,
                                        expected_aud: expected_aud,
                                      ))
                                    True -> {
                                      use resolved_aud <- result.try(
                                        resolve_aud(),
                                      )
                                      case resolved_aud == expected_aud {
                                        True ->
                                          Ok(ReplayWithinGrace(
                                            successor_id: successor_id,
                                            rotation_salt: salt,
                                            resolved_aud: resolved_aud,
                                          ))
                                        False ->
                                          Ok(GraceParameterMismatch(
                                            expected_scopes: expected_scopes,
                                            expected_resources: expected_resources,
                                            expected_aud: expected_aud,
                                          ))
                                      }
                                    }
                                  }
                                }
                              }
                          }
                      }
                  }
              }
            }
          }
      }
  }
}

/// Marks an `Unused` refresh token as `Rotated` with its 32-byte `rotation_salt`
/// and bound parameters (`requested_scopes`, `requested_resources`, `resolved_aud`).
pub fn mark_rotated(
  record record: RefreshTokenRecord,
  rotated_at rotated_at: Timestamp,
  successor_id successor_id: RefreshTokenId,
  rotation_salt rotation_salt: BitArray,
  requested_scopes requested_scopes: List(Scope),
  requested_resources requested_resources: List(ResourceUri),
  resolved_aud resolved_aud: ResourceUri,
) -> Result(RefreshTokenRecord, RefreshError) {
  case record.state {
    Rotated(..) | Revoked(..) -> Error(InvalidRotationState)
    Unused -> {
      use _ <- result.try(validate_rotation_invariants(
        record.id,
        record.issued_at,
        rotated_at,
        record.idle_expires_at,
        successor_id,
        Some(rotation_salt),
      ))
      use clean_scopes <- result.try(
        scope_math.normalize_scopes(requested_scopes)
        |> result.replace_error(EmptyScope),
      )
      Ok(
        RefreshTokenRecord(
          ..record,
          state: Rotated(
            rotated_at: rotated_at,
            successor_id: successor_id,
            rotation_salt: Some(rotation_salt),
            requested_scopes: clean_scopes,
            requested_resources: scope_math.normalize_resources(
              requested_resources,
            ),
            resolved_aud: resolved_aud,
          ),
        ),
      )
    }
  }
}

/// Scrubs `rotation_salt` on a `Rotated` record for forward secrecy once its
/// successor has been used or its maximum grace window has elapsed.
pub fn clear_rotation_salt(record: RefreshTokenRecord) -> RefreshTokenRecord {
  case record.state {
    Rotated(rotation_salt: Some(_), ..) as st ->
      RefreshTokenRecord(..record, state: Rotated(..st, rotation_salt: None))
    Unused | Rotated(rotation_salt: None, ..) | Revoked(..) -> record
  }
}

/// Revokes a refresh token while preserving prior rotation metadata and dropping
/// `rotation_salt` (already-revoked tokens remain unchanged).
pub fn mark_revoked(
  record: RefreshTokenRecord,
  revoked_at: Timestamp,
  reason: RefreshRevocationReason,
) -> RefreshTokenRecord {
  case record.state {
    Revoked(..) -> record
    Unused -> {
      let effective_revoked_at =
        mikoshi_kernel.timestamp_max(revoked_at, record.issued_at)
      RefreshTokenRecord(
        ..record,
        state: Revoked(
          revoked_at: effective_revoked_at,
          reason: reason,
          prior_rotated_at: None,
          prior_successor_id: None,
        ),
      )
    }
    Rotated(rotated_at:, successor_id:, ..) -> {
      let effective_revoked_at =
        mikoshi_kernel.timestamp_max(revoked_at, rotated_at)
      RefreshTokenRecord(
        ..record,
        state: Revoked(
          revoked_at: effective_revoked_at,
          reason: reason,
          prior_rotated_at: Some(rotated_at),
          prior_successor_id: Some(successor_id),
        ),
      )
    }
  }
}

pub fn effective_expires_at(record: RefreshTokenRecord) -> Timestamp {
  mikoshi_kernel.timestamp_min(
    record.idle_expires_at,
    record.absolute_expires_at,
  )
}

pub fn refresh_token_id(record: RefreshTokenRecord) -> RefreshTokenId {
  record.id
}

pub fn refresh_token_grant_id(record: RefreshTokenRecord) -> GrantId {
  record.grant_id
}

pub fn refresh_token_hash(record: RefreshTokenRecord) -> TokenHash {
  record.token_hash
}

pub fn refresh_token_issued_at(record: RefreshTokenRecord) -> Timestamp {
  record.issued_at
}

pub fn refresh_token_idle_expires_at(record: RefreshTokenRecord) -> Timestamp {
  record.idle_expires_at
}

pub fn refresh_token_absolute_expires_at(
  record: RefreshTokenRecord,
) -> Timestamp {
  record.absolute_expires_at
}

pub fn refresh_token_state(record: RefreshTokenRecord) -> RefreshTokenState {
  record.state
}

fn validate_rotation_invariants(
  id: RefreshTokenId,
  issued_at: Timestamp,
  rotated_at: Timestamp,
  idle_expires_at: Timestamp,
  successor_id: RefreshTokenId,
  rotation_salt: Option(BitArray),
) -> Result(Nil, RefreshError) {
  use _ <- result.try(
    case
      mikoshi_kernel.timestamp_is_at_or_after(rotated_at, issued_at)
      && mikoshi_kernel.timestamp_is_before(rotated_at, idle_expires_at)
    {
      True -> Ok(Nil)
      False -> Error(InvalidRotationTimestamp)
    },
  )
  use _ <- result.try(case successor_id != id {
    True -> Ok(Nil)
    False -> Error(InvalidSuccessorId)
  })
  case rotation_salt {
    None -> Ok(Nil)
    Some(salt) ->
      case bit_array.bit_size(salt) == 256 {
        True -> Ok(Nil)
        False -> Error(InvalidRotationSalt)
      }
  }
}
