import gleam/list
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
  created_at created_at: Timestamp,
  idle_timeout_seconds idle_timeout_seconds: Int,
  absolute_timeout_seconds absolute_timeout_seconds: Int,
) -> Result(Session, SessionError) {
  from_stored(
    id: id,
    oidc_sid: oidc_sid,
    subject: subject,
    cookie_hash: cookie_hash,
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

pub fn session_created_at(session: Session) -> Timestamp {
  session.created_at
}

pub fn session_last_seen_at(session: Session) -> Timestamp {
  session.last_seen_at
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
) -> Result(Session, SessionError) {
  case session.status {
    Terminated(..) -> Error(SessionAlreadyTerminated(session.id))
    Active -> {
      let filtered =
        list.filter(session.bcl_targets, fn(existing) {
          existing.client_id != target.client_id
        })
      Ok(Session(..session, bcl_targets: [target, ..filtered]))
    }
  }
}

/// Explicitly terminates the session and emits `BackChannelLogoutJob` entries
/// for every registered BCL target.
pub fn terminate(
  session: Session,
  now: Timestamp,
  reason: TerminationReason,
) -> Result(#(Session, List(BackChannelLogoutJob)), SessionError) {
  case session.status {
    Terminated(..) -> Error(SessionAlreadyTerminated(session.id))
    Active -> {
      let terminated =
        Session(
          ..session,
          status: Terminated(terminated_at: now, reason: reason),
        )
      let jobs =
        list.map(session.bcl_targets, fn(target) {
          BackChannelLogoutJob(
            session_id: session.id,
            oidc_sid: session.oidc_sid,
            subject: session.subject,
            client_id: target.client_id,
            logout_uri: target.logout_uri,
            triggered_at: now,
            reason: reason,
          )
        })
      Ok(#(terminated, jobs))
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
}
