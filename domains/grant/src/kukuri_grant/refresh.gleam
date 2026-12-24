import gleam/result
import kukuri_grant/internal/scope_math
import kukuri_grant/internal/ttl
import mikoshi_kernel.{
  type GrantId, type RefreshTokenId, type ResourceUri, type Timestamp,
  type TokenHash,
}

/// Window in seconds during which an unused successor refresh token can be
/// safely replayed from the encrypted cache to handle lost network responses.
pub const grace_period_seconds = 10

pub type RefreshTokenState {
  Unused
  Rotated(
    rotated_at: Timestamp,
    successor_id: RefreshTokenId,
    encrypted_successor_cache: BitArray,
    requested_scopes: List(String),
    requested_resources: List(ResourceUri),
  )
  Revoked
}

pub type RefreshError {
  InvalidRefreshExpiry
  InvalidRotationState
  EmptyScope
}

pub type PresentationOutcome {
  RotateNew
  ReplayWithinGrace(
    successor_id: RefreshTokenId,
    encrypted_successor_cache: BitArray,
  )
  GraceParameterMismatch(
    expected_scopes: List(String),
    expected_resources: List(ResourceUri),
  )
  CompromisedReplayDetected(grant_id: GrantId, reason: String)
  RejectedRevoked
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
    Unused | Revoked -> Ok(state)
    Rotated(
      rotated_at:,
      successor_id:,
      encrypted_successor_cache:,
      requested_scopes:,
      requested_resources:,
    ) -> {
      use clean_scopes <- result.try(
        scope_math.normalize_scopes(requested_scopes)
        |> result.replace_error(EmptyScope),
      )
      Ok(Rotated(
        rotated_at: rotated_at,
        successor_id: successor_id,
        encrypted_successor_cache: encrypted_successor_cache,
        requested_scopes: clean_scopes,
        requested_resources: scope_math.normalize_resources(requested_resources),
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

/// Evaluates a presented refresh token against its current lifecycle state,
/// clock `now`, whether its successor has already been used, and the requested parameters.
pub fn evaluate_presentation(
  record record: RefreshTokenRecord,
  now now: Timestamp,
  successor_used successor_used: Bool,
  requested_scopes requested_scopes: List(String),
  requested_resources requested_resources: List(ResourceUri),
) -> PresentationOutcome {
  case record.state {
    Revoked -> RejectedRevoked
    Unused ->
      case ttl.is_expired(effective_expires_at(record), now) {
        True -> RejectedExpired
        False -> RotateNew
      }
    Rotated(
      rotated_at:,
      successor_id:,
      encrypted_successor_cache:,
      requested_scopes: expected_scopes,
      requested_resources: expected_resources,
    ) -> {
      let elapsed = mikoshi_kernel.timestamp_diff_seconds(now, rotated_at)
      case successor_used {
        True ->
          CompromisedReplayDetected(
            grant_id: record.grant_id,
            reason: "successor refresh token already used",
          )
        False ->
          case elapsed >= 0 && elapsed <= grace_period_seconds {
            False ->
              CompromisedReplayDetected(
                grant_id: record.grant_id,
                reason: "refresh token replayed outside 10s grace period",
              )
            True -> {
              let clean_req_scopes =
                scope_math.normalize_scopes(requested_scopes)
              let clean_req_resources =
                scope_math.normalize_resources(requested_resources)
              case
                clean_req_scopes == Ok(expected_scopes)
                && clean_req_resources == expected_resources
              {
                True ->
                  ReplayWithinGrace(
                    successor_id: successor_id,
                    encrypted_successor_cache: encrypted_successor_cache,
                  )
                False ->
                  GraceParameterMismatch(
                    expected_scopes: expected_scopes,
                    expected_resources: expected_resources,
                  )
              }
            }
          }
      }
    }
  }
}

/// Marks an `Unused` refresh token as `Rotated` with its single encrypted successor cache.
pub fn mark_rotated(
  record record: RefreshTokenRecord,
  rotated_at rotated_at: Timestamp,
  successor_id successor_id: RefreshTokenId,
  encrypted_successor_cache encrypted_successor_cache: BitArray,
  requested_scopes requested_scopes: List(String),
  requested_resources requested_resources: List(ResourceUri),
) -> Result(RefreshTokenRecord, RefreshError) {
  case record.state {
    Rotated(..) | Revoked -> Error(InvalidRotationState)
    Unused -> {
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
            encrypted_successor_cache: encrypted_successor_cache,
            requested_scopes: clean_scopes,
            requested_resources: scope_math.normalize_resources(
              requested_resources,
            ),
          ),
        ),
      )
    }
  }
}

pub fn mark_revoked(record: RefreshTokenRecord) -> RefreshTokenRecord {
  RefreshTokenRecord(..record, state: Revoked)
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
