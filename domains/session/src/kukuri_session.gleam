import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/order
import gleam/result
import gleam/string
import mikoshi_kernel.{
  type BackChannelLogoutUri, type ClientId, type SessionId, type Subject,
  type Timestamp, type TokenHash,
}

/// Separate OIDC `sid` claim value, never derived from or equal to the cookie hash.
pub opaque type OidcSid {
  OidcSid(String)
}

pub type TerminationReason {
  UserLogout
  SwitchedAccount
  AdminRevoked
  IdleExpired
  AbsoluteExpired
}

pub type SessionStatus {
  Active
  Terminated(terminated_at: Timestamp, reason: TerminationReason)
}

pub type BackChannelLogoutTarget {
  BackChannelLogoutTarget(client_id: ClientId, logout_uri: BackChannelLogoutUri)
}

pub type BackChannelLogoutJob {
  BackChannelLogoutJob(
    session_id: SessionId,
    oidc_sid: OidcSid,
    subject: Subject,
    client_id: ClientId,
    logout_uri: BackChannelLogoutUri,
    triggered_at: Timestamp,
    reason: TerminationReason,
  )
}

pub type SessionError {
  EmptyOidcSid
  OidcSidMatchesCookieHash
  EmptyAmrValue
  EmptyAcrValue
  InvalidAuthenticationTime
  InvalidTimeoutConfig(idle_seconds: Int, absolute_seconds: Int)
  LastSeenBeforeCreated
  TerminatedBeforeCreated
  SessionAlreadyTerminated(SessionId)
  SessionExpiredIdle
  SessionExpiredAbsolute
}

pub opaque type Session {
  Session(
    id: SessionId,
    oidc_sid: OidcSid,
    subject: Subject,
    cookie_hash: TokenHash,
    authenticated_at: Timestamp,
    amr: List(String),
    acr: Option(String),
    created_at: Timestamp,
    last_seen_at: Timestamp,
    idle_timeout_seconds: Int,
    absolute_timeout_seconds: Int,
    status: SessionStatus,
    bcl_targets: List(BackChannelLogoutTarget),
  )
}

pub fn new_oidc_sid(value: String) -> Result(OidcSid, SessionError) {
  case value != "" && string.trim(value) == value {
    True -> Ok(OidcSid(value))
    False -> Error(EmptyOidcSid)
  }
}

pub fn oidc_sid_to_string(oidc_sid: OidcSid) -> String {
  let OidcSid(value) = oidc_sid
  value
}

pub fn new(
  id id: SessionId,
  oidc_sid oidc_sid: OidcSid,
  subject subject: Subject,
  cookie_hash cookie_hash: TokenHash,
  authenticated_at authenticated_at: Timestamp,
  amr amr: List(String),
  acr acr: Option(String),
  created_at created_at: Timestamp,
  idle_timeout_seconds idle_timeout_seconds: Int,
  absolute_timeout_seconds absolute_timeout_seconds: Int,
) -> Result(Session, SessionError) {
  from_stored(
    id: id,
    oidc_sid: oidc_sid,
    subject: subject,
    cookie_hash: cookie_hash,
    authenticated_at: authenticated_at,
    amr: amr,
    acr: acr,
    created_at: created_at,
    last_seen_at: created_at,
    idle_timeout_seconds: idle_timeout_seconds,
    absolute_timeout_seconds: absolute_timeout_seconds,
    status: Active,
    bcl_targets: [],
  )
}

pub fn from_stored(
  id id: SessionId,
  oidc_sid oidc_sid: OidcSid,
  subject subject: Subject,
  cookie_hash cookie_hash: TokenHash,
  authenticated_at authenticated_at: Timestamp,
  amr amr: List(String),
  acr acr: Option(String),
  created_at created_at: Timestamp,
  last_seen_at last_seen_at: Timestamp,
  idle_timeout_seconds idle_timeout_seconds: Int,
  absolute_timeout_seconds absolute_timeout_seconds: Int,
  status status: SessionStatus,
  bcl_targets bcl_targets: List(BackChannelLogoutTarget),
) -> Result(Session, SessionError) {
  use _ <- result.try(validate_timeouts(
    idle_timeout_seconds,
    absolute_timeout_seconds,
  ))
  use _ <- result.try(
    case
      string.lowercase(oidc_sid_to_string(oidc_sid))
      == mikoshi_kernel.token_hash_to_hex(cookie_hash)
    {
      True -> Error(OidcSidMatchesCookieHash)
      False -> Ok(Nil)
    },
  )
  use _ <- result.try(
    case mikoshi_kernel.timestamp_is_before(last_seen_at, created_at) {
      True -> Error(LastSeenBeforeCreated)
      False -> Ok(Nil)
    },
  )
  use _ <- result.try(validate_authenticated_at(authenticated_at, last_seen_at))
  use _ <- result.try(validate_amr(amr))
  use _ <- result.try(validate_acr(acr))
  use _ <- result.try(case status {
    Active -> Ok(Nil)
    Terminated(terminated_at:, ..) ->
      case mikoshi_kernel.timestamp_is_before(terminated_at, created_at) {
        True -> Error(TerminatedBeforeCreated)
        False -> Ok(Nil)
      }
  })
  Ok(Session(
    id: id,
    oidc_sid: oidc_sid,
    subject: subject,
    cookie_hash: cookie_hash,
    authenticated_at: authenticated_at,
    amr: amr,
    acr: acr,
    created_at: created_at,
    last_seen_at: last_seen_at,
    idle_timeout_seconds: idle_timeout_seconds,
    absolute_timeout_seconds: absolute_timeout_seconds,
    status: status,
    bcl_targets: dedupe_targets(bcl_targets),
  ))
}

pub fn session_id(session: Session) -> SessionId {
  session.id
}

pub fn session_oidc_sid(session: Session) -> OidcSid {
  session.oidc_sid
}

pub fn session_subject(session: Session) -> Subject {
  session.subject
}

pub fn session_cookie_hash(session: Session) -> TokenHash {
  session.cookie_hash
}

pub fn session_authenticated_at(session: Session) -> Timestamp {
  session.authenticated_at
}

pub fn session_amr(session: Session) -> List(String) {
  session.amr
}

pub fn session_acr(session: Session) -> Option(String) {
  session.acr
}

pub fn session_created_at(session: Session) -> Timestamp {
  session.created_at
}

pub fn session_last_seen_at(session: Session) -> Timestamp {
  session.last_seen_at
}

pub fn session_idle_timeout_seconds(session: Session) -> Int {
  session.idle_timeout_seconds
}

pub fn session_absolute_timeout_seconds(session: Session) -> Int {
  session.absolute_timeout_seconds
}

pub fn session_status(session: Session) -> SessionStatus {
  session.status
}

pub fn session_bcl_targets(session: Session) -> List(BackChannelLogoutTarget) {
  session.bcl_targets
}

pub fn idle_expires_at(session: Session) -> Timestamp {
  let assert Ok(expires) =
    mikoshi_kernel.timestamp_add_seconds(
      session.last_seen_at,
      session.idle_timeout_seconds,
    )
  expires
}

pub fn absolute_expires_at(session: Session) -> Timestamp {
  let assert Ok(expires) =
    mikoshi_kernel.timestamp_add_seconds(
      session.created_at,
      session.absolute_timeout_seconds,
    )
  expires
}

pub fn effective_expires_at(session: Session) -> Timestamp {
  mikoshi_kernel.timestamp_min(
    idle_expires_at(session),
    absolute_expires_at(session),
  )
}

pub fn is_active_at(session: Session, now: Timestamp) -> Bool {
  case check_active(session, now) {
    Ok(_) -> True
    Error(_) -> False
  }
}

/// Extends the idle window without advancing past the absolute expiration.
pub fn touch(
  session: Session,
  now: Timestamp,
) -> Result(Session, SessionError) {
  use _ <- result.try(check_active(session, now))
  let next_last_seen = case
    mikoshi_kernel.timestamp_compare(now, session.last_seen_at)
  {
    order.Gt -> now
    order.Eq | order.Lt -> session.last_seen_at
  }
  Ok(Session(..session, last_seen_at: next_last_seen))
}

/// Registers (or updates) a client Back-Channel Logout target on an active session.
pub fn register_bcl_target(
  session: Session,
  target: BackChannelLogoutTarget,
  now: Timestamp,
) -> Result(Session, SessionError) {
  use _ <- result.try(check_active(session, now))
  Ok(
    Session(
      ..session,
      bcl_targets: dedupe_targets(list.append(session.bcl_targets, [target])),
    ),
  )
}

/// Sealed post-state of `terminate` / `expire_if_due`: callers cannot persist or
/// inspect the terminated `Session` or its `BackChannelLogoutJob`s without
/// discharging both the Rank-3 session write and Rank-7 BCL outbox enqueue via
/// `fulfill_termination` / `fulfill_terminations`.
pub opaque type PendingSessionTermination {
  PendingSessionTermination(
    session: Session,
    reason: TerminationReason,
    bcl_jobs: List(BackChannelLogoutJob),
  )
}

pub fn pending_termination_session_id(
  pending: PendingSessionTermination,
) -> SessionId {
  pending.session.id
}

pub fn pending_termination_reason(
  pending: PendingSessionTermination,
) -> TerminationReason {
  pending.reason
}

/// Discharges a single `PendingSessionTermination` across intermediate DAG ranks:
/// 1. `persist_session` (Rank 3 `Session`),
/// 2. `between_ranks` (Ranks 4..6 `Consent -> Grant -> RefreshToken`),
/// 3. `enqueue_bcl` (Rank 7 `BclOutbox`).
pub fn fulfill_termination(
  pending: PendingSessionTermination,
  persist_session persist_session: fn(Session) -> Result(Nil, e),
  between_ranks between_ranks: fn() -> Result(a, e),
  enqueue_bcl enqueue_bcl: fn(List(BackChannelLogoutJob)) -> Result(Nil, e),
) -> Result(#(Session, List(BackChannelLogoutJob), a), e) {
  let PendingSessionTermination(session:, reason: _, bcl_jobs:) = pending
  use _ <- result.try(persist_session(session))
  use middle <- result.try(between_ranks())
  use _ <- result.try(enqueue_bcl(bcl_jobs))
  Ok(#(session, bcl_jobs, middle))
}

/// Batch form of `fulfill_termination` (e.g. `withdraw_subject`):
/// persists all terminated sessions in order at Rank 3, runs `between_ranks`
/// at Ranks 4..6, then enqueues all collected `BackChannelLogoutJob`s in one
/// batch at Rank 7.
pub fn fulfill_terminations(
  pendings: List(PendingSessionTermination),
  persist_session persist_session: fn(Session) -> Result(Nil, e),
  between_ranks between_ranks: fn() -> Result(a, e),
  enqueue_bcl enqueue_bcl: fn(List(BackChannelLogoutJob)) -> Result(Nil, e),
) -> Result(#(List(Session), List(BackChannelLogoutJob), a), e) {
  use #(sessions_rev, jobs_rev) <- result.try(
    list.try_fold(pendings, #([], []), fn(acc, pending) {
      let #(s_acc, j_acc) = acc
      let PendingSessionTermination(session:, reason: _, bcl_jobs:) = pending
      use _ <- result.try(persist_session(session))
      Ok(#([session, ..s_acc], list.append(list.reverse(bcl_jobs), j_acc)))
    }),
  )
  let sessions = list.reverse(sessions_rev)
  let all_jobs = list.reverse(jobs_rev)
  use middle <- result.try(between_ranks())
  use _ <- result.try(enqueue_bcl(all_jobs))
  Ok(#(sessions, all_jobs, middle))
}

/// Explicitly terminates the session and emits `BackChannelLogoutJob` entries
/// for every registered BCL target, sealed inside `PendingSessionTermination`.
pub fn terminate(
  session: Session,
  now: Timestamp,
  reason: TerminationReason,
) -> Result(PendingSessionTermination, SessionError) {
  case session.status {
    Terminated(..) -> Error(SessionAlreadyTerminated(session.id))
    Active -> {
      let effective_terminated_at =
        mikoshi_kernel.timestamp_max(now, session.last_seen_at)
      let terminated =
        Session(
          ..session,
          status: Terminated(
            terminated_at: effective_terminated_at,
            reason: reason,
          ),
        )
      let jobs =
        list.map(session.bcl_targets, fn(target) {
          BackChannelLogoutJob(
            session_id: session.id,
            oidc_sid: session.oidc_sid,
            subject: session.subject,
            client_id: target.client_id,
            logout_uri: target.logout_uri,
            triggered_at: effective_terminated_at,
            reason: reason,
          )
        })
      Ok(PendingSessionTermination(
        session: terminated,
        reason: reason,
        bcl_jobs: jobs,
      ))
    }
  }
}

/// Returns the expiration reason if an `Active` session has reached its
/// absolute or idle deadline at `now`. Already-terminated sessions return `None`.
pub fn expiration_reason_at(
  session: Session,
  now: Timestamp,
) -> Option(TerminationReason) {
  case session.status {
    Terminated(..) -> None
    Active ->
      case
        mikoshi_kernel.timestamp_is_at_or_after(
          now,
          absolute_expires_at(session),
        )
      {
        True -> Some(AbsoluteExpired)
        False ->
          case
            mikoshi_kernel.timestamp_is_at_or_after(
              now,
              idle_expires_at(session),
            )
          {
            True -> Some(IdleExpired)
            False -> None
          }
      }
  }
}

/// Terminates an expired `Active` session with the appropriate expiration reason
/// and produces its sealed `PendingSessionTermination`; returns `None` otherwise.
pub fn expire_if_due(
  session: Session,
  now: Timestamp,
) -> Option(PendingSessionTermination) {
  case expiration_reason_at(session, now) {
    None -> None
    Some(reason) ->
      case terminate(session, now, reason) {
        Ok(pending) -> Some(pending)
        Error(_) -> None
      }
  }
}

/// Updates authentication context (`authenticated_at`, `amr`, `acr`) on an
/// active session upon fresh re-authentication and advances `last_seen_at`.
pub fn record_reauthentication(
  session session: Session,
  authenticated_at authenticated_at: Timestamp,
  amr amr: List(String),
  acr acr: Option(String),
  now now: Timestamp,
) -> Result(Session, SessionError) {
  use _ <- result.try(check_active(session, now))
  let next_last_seen = mikoshi_kernel.timestamp_max(now, session.last_seen_at)
  use _ <- result.try(validate_authenticated_at(
    authenticated_at,
    next_last_seen,
  ))
  use _ <- result.try(validate_amr(amr))
  use _ <- result.try(validate_acr(acr))
  case
    mikoshi_kernel.timestamp_is_before(
      authenticated_at,
      session.authenticated_at,
    )
  {
    True -> Ok(Session(..session, last_seen_at: next_last_seen))
    False ->
      Ok(
        Session(
          ..session,
          authenticated_at: authenticated_at,
          amr: amr,
          acr: acr,
          last_seen_at: next_last_seen,
        ),
      )
  }
}

fn validate_authenticated_at(
  authenticated_at: Timestamp,
  upper_bound: Timestamp,
) -> Result(Nil, SessionError) {
  case
    mikoshi_kernel.timestamp_to_unix_seconds(authenticated_at) != 0
    && !mikoshi_kernel.timestamp_is_after(authenticated_at, upper_bound)
  {
    True -> Ok(Nil)
    False -> Error(InvalidAuthenticationTime)
  }
}

fn validate_amr(amr: List(String)) -> Result(Nil, SessionError) {
  list.try_each(amr, fn(entry) {
    case entry != "" && string.trim(entry) == entry {
      True -> Ok(Nil)
      False -> Error(EmptyAmrValue)
    }
  })
}

fn validate_acr(acr: Option(String)) -> Result(Nil, SessionError) {
  case acr {
    None -> Ok(Nil)
    Some(value) ->
      case value != "" && string.trim(value) == value {
        True -> Ok(Nil)
        False -> Error(EmptyAcrValue)
      }
  }
}

fn check_active(session: Session, now: Timestamp) -> Result(Nil, SessionError) {
  case session.status {
    Terminated(..) -> Error(SessionAlreadyTerminated(session.id))
    Active ->
      case
        mikoshi_kernel.timestamp_is_at_or_after(
          now,
          absolute_expires_at(session),
        )
      {
        True -> Error(SessionExpiredAbsolute)
        False ->
          case
            mikoshi_kernel.timestamp_is_at_or_after(
              now,
              idle_expires_at(session),
            )
          {
            True -> Error(SessionExpiredIdle)
            False -> Ok(Nil)
          }
      }
  }
}

fn validate_timeouts(
  idle_seconds: Int,
  absolute_seconds: Int,
) -> Result(Nil, SessionError) {
  case
    idle_seconds > 0 && absolute_seconds > 0 && idle_seconds <= absolute_seconds
  {
    True -> Ok(Nil)
    False ->
      Error(InvalidTimeoutConfig(
        idle_seconds: idle_seconds,
        absolute_seconds: absolute_seconds,
      ))
  }
}

fn dedupe_targets(
  targets: List(BackChannelLogoutTarget),
) -> List(BackChannelLogoutTarget) {
  list.fold(targets, [], fn(acc, target) {
    let filtered =
      list.filter(acc, fn(existing: BackChannelLogoutTarget) {
        existing.client_id != target.client_id
      })
    [target, ..filtered]
  })
  |> list.reverse
}
