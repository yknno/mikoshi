import gleam/list
import gleam/string
import gleeunit
import kukuri_session
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

fn sid(raw: String) -> mikoshi_kernel.SessionId {
  let assert Ok(id) = mikoshi_kernel.new_session_id(raw)
  id
}

fn oidc_sid(raw: String) -> kukuri_session.OidcSid {
  let assert Ok(s) = kukuri_session.new_oidc_sid(raw)
  s
}

fn sub(raw: String) -> mikoshi_kernel.Subject {
  let assert Ok(s) = mikoshi_kernel.new_subject(raw)
  s
}

fn cid(raw: String) -> mikoshi_kernel.ClientId {
  let assert Ok(c) = mikoshi_kernel.new_client_id(raw)
  c
}

fn uri(raw: String) -> mikoshi_kernel.BackChannelLogoutUri {
  let assert Ok(u) = mikoshi_kernel.new_backchannel_logout_uri(raw)
  u
}

fn ts(seconds: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(seconds)
  t
}

fn hash(byte: Int) -> mikoshi_kernel.TokenHash {
  let assert Ok(h) =
    mikoshi_kernel.token_hash_from_bytes(<<
      byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte,
      byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte,
      byte, byte, byte, byte, byte, byte, byte, byte,
    >>)
  h
}

pub fn idle_and_absolute_expiration_and_touch_test() {
  let assert Ok(session) =
    kukuri_session.new(
      id: sid("sess-1"),
      oidc_sid: oidc_sid("oidc-sid-1"),
      subject: sub("user-1"),
      cookie_hash: hash(9),
      created_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 1000,
    )

  assert kukuri_session.idle_expires_at(session) == ts(1600)
  assert kukuri_session.absolute_expires_at(session) == ts(2000)
  assert kukuri_session.effective_expires_at(session) == ts(1600)
  assert kukuri_session.is_active_at(session, ts(1599))
  assert !kukuri_session.is_active_at(session, ts(1600))
  assert kukuri_session.touch(session, ts(1600))
    == Error(kukuri_session.SessionExpiredIdle)

  // Touching at t=1500 extends idle expiry, clamped by absolute expiry t=2000.
  let assert Ok(touched) = kukuri_session.touch(session, ts(1500))
  assert kukuri_session.session_last_seen_at(touched) == ts(1500)
  assert kukuri_session.idle_expires_at(touched) == ts(2100)
  assert kukuri_session.effective_expires_at(touched) == ts(2000)
  assert kukuri_session.is_active_at(touched, ts(1999))
  assert !kukuri_session.is_active_at(touched, ts(2000))
  assert kukuri_session.touch(touched, ts(2000))
    == Error(kukuri_session.SessionExpiredAbsolute)

  // Touching with an older timestamp does not rewind last_seen_at.
  let assert Ok(not_rewound) = kukuri_session.touch(touched, ts(1200))
  assert kukuri_session.session_last_seen_at(not_rewound) == ts(1500)
}

pub fn oidc_sid_must_be_separate_from_cookie_hash_and_timeouts_validated_test() {
  assert kukuri_session.new_oidc_sid("   ")
    == Error(kukuri_session.EmptyOidcSid)

  let cookie_hash = hash(10)
  let cookie_hex = mikoshi_kernel.token_hash_to_hex(cookie_hash)
  assert kukuri_session.new(
      id: sid("sess-1"),
      oidc_sid: oidc_sid(cookie_hex),
      subject: sub("user-1"),
      cookie_hash: cookie_hash,
      created_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 1000,
    )
    == Error(kukuri_session.OidcSidMatchesCookieHash)

  assert kukuri_session.new(
      id: sid("sess-1"),
      oidc_sid: oidc_sid("sid-ok"),
      subject: sub("user-1"),
      cookie_hash: cookie_hash,
      created_at: ts(1000),
      idle_timeout_seconds: 1200,
      absolute_timeout_seconds: 1000,
    )
    == Error(kukuri_session.InvalidTimeoutConfig(
      idle_seconds: 1200,
      absolute_seconds: 1000,
    ))

  assert kukuri_session.from_stored(
      id: sid("sess-1"),
      oidc_sid: oidc_sid("sid-ok"),
      subject: sub("user-1"),
      cookie_hash: cookie_hash,
      created_at: ts(1000),
      last_seen_at: ts(999),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 1000,
      status: kukuri_session.Active,
      bcl_targets: [],
    )
    == Error(kukuri_session.LastSeenBeforeCreated)
  assert kukuri_session.from_stored(
      id: sid("sess-1"),
      oidc_sid: oidc_sid(string.uppercase(cookie_hex)),
      subject: sub("user-1"),
      cookie_hash: cookie_hash,
      created_at: ts(1000),
      last_seen_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 1000,
      status: kukuri_session.Active,
      bcl_targets: [],
    )
    == Error(kukuri_session.OidcSidMatchesCookieHash)

  assert kukuri_session.from_stored(
      id: sid("sess-1"),
      oidc_sid: oidc_sid("sid-ok"),
      subject: sub("user-1"),
      cookie_hash: cookie_hash,
      created_at: ts(1000),
      last_seen_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 1000,
      status: kukuri_session.Terminated(
        terminated_at: ts(999),
        reason: kukuri_session.UserLogout,
      ),
      bcl_targets: [],
    )
    == Error(kukuri_session.TerminatedBeforeCreated)
}

pub fn terminate_emits_deduplicated_backchannel_logout_jobs_test() {
  let c1 = cid("client-1")
  let c2 = cid("client-2")
  let u1_old = uri("https://c1.example.com/old-bcl")
  let u1_new = uri("https://c1.example.com/bcl")
  let u2 = uri("https://c2.example.com/bcl")

  let assert Ok(session) =
    kukuri_session.new(
      id: sid("sess-42"),
      oidc_sid: oidc_sid("oidc-sid-42"),
      subject: sub("user-42"),
      cookie_hash: hash(42),
      created_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 3600,
    )

  let assert Ok(session) =
    kukuri_session.register_bcl_target(
      session,
      kukuri_session.BackChannelLogoutTarget(c1, u1_old),
    )
  let assert Ok(session) =
    kukuri_session.register_bcl_target(
      session,
      kukuri_session.BackChannelLogoutTarget(c2, u2),
    )
  let assert Ok(session) =
    kukuri_session.register_bcl_target(
      session,
      kukuri_session.BackChannelLogoutTarget(c1, u1_new),
    )

  assert list.length(kukuri_session.session_bcl_targets(session)) == 2

  let assert Ok(#(terminated, jobs)) =
    kukuri_session.terminate(session, ts(1100), kukuri_session.SwitchedAccount)

  assert kukuri_session.session_status(terminated)
    == kukuri_session.Terminated(
      terminated_at: ts(1100),
      reason: kukuri_session.SwitchedAccount,
    )
  assert !kukuri_session.is_active_at(terminated, ts(1100))
  assert list.length(jobs) == 2
  assert list.contains(
    jobs,
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("sess-42"),
      oidc_sid: oidc_sid("oidc-sid-42"),
      subject: sub("user-42"),
      client_id: c1,
      logout_uri: u1_new,
      triggered_at: ts(1100),
      reason: kukuri_session.SwitchedAccount,
    ),
  )
  assert list.contains(
    jobs,
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("sess-42"),
      oidc_sid: oidc_sid("oidc-sid-42"),
      subject: sub("user-42"),
      client_id: c2,
      logout_uri: u2,
      triggered_at: ts(1100),
      reason: kukuri_session.SwitchedAccount,
    ),
  )

  // Cannot double-terminate or register targets after termination.
  assert kukuri_session.terminate(
      terminated,
      ts(1101),
      kukuri_session.UserLogout,
    )
    == Error(kukuri_session.SessionAlreadyTerminated(sid("sess-42")))
  assert kukuri_session.register_bcl_target(
      terminated,
      kukuri_session.BackChannelLogoutTarget(c1, u1_new),
    )
    == Error(kukuri_session.SessionAlreadyTerminated(sid("sess-42")))
}
