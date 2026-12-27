import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleeunit
import kukuri_session
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

fn unseal_termination(
  pending: kukuri_session.PendingSessionTermination,
) -> #(
  kukuri_session.Session,
  kukuri_session.TerminationReason,
  List(kukuri_session.BackChannelLogoutJob),
) {
  let assert Ok(#(terminated, jobs, _)) =
    kukuri_session.fulfill_termination(
      pending,
      persist_session: fn(_) { Ok(Nil) },
      between_ranks: fn() { Ok(Nil) },
      enqueue_bcl: fn(_) { Ok(Nil) },
    )
  #(terminated, kukuri_session.pending_termination_reason(pending), jobs)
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
      authenticated_at: ts(950),
      amr: ["pwd", "hwk"],
      acr: Some("urn:mikoshi:aal2"),
      created_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 1000,
    )

  assert kukuri_session.session_authenticated_at(session) == ts(950)
  assert kukuri_session.session_amr(session) == ["pwd", "hwk"]
  assert kukuri_session.session_acr(session) == Some("urn:mikoshi:aal2")
  assert kukuri_session.session_idle_timeout_seconds(session) == 600
  assert kukuri_session.session_absolute_timeout_seconds(session) == 1000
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

  // R-20: expiration_reason_at and expire_if_due distinguish idle vs absolute vs terminated.
  assert kukuri_session.expiration_reason_at(session, ts(1599)) == None
  assert kukuri_session.expire_if_due(session, ts(1599)) == None
  assert kukuri_session.expiration_reason_at(session, ts(1600))
    == Some(kukuri_session.IdleExpired)
  let assert Some(idle_pending) =
    kukuri_session.expire_if_due(session, ts(1600))
  let assert #(idle_term, kukuri_session.IdleExpired, []) =
    unseal_termination(idle_pending)
  assert kukuri_session.expiration_reason_at(idle_term, ts(2500)) == None
  assert kukuri_session.expire_if_due(idle_term, ts(2500)) == None

  assert kukuri_session.expiration_reason_at(touched, ts(1999)) == None
  assert kukuri_session.expiration_reason_at(touched, ts(2000))
    == Some(kukuri_session.AbsoluteExpired)
  let assert Some(abs_pending) = kukuri_session.expire_if_due(touched, ts(2000))
  let assert #(abs_term, kukuri_session.AbsoluteExpired, []) =
    unseal_termination(abs_pending)
  assert kukuri_session.session_status(abs_term)
    == kukuri_session.Terminated(
      terminated_at: ts(2000),
      reason: kukuri_session.AbsoluteExpired,
    )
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
      authenticated_at: ts(1000),
      amr: ["pwd"],
      acr: None,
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
      authenticated_at: ts(1000),
      amr: ["pwd"],
      acr: None,
      created_at: ts(1000),
      idle_timeout_seconds: 1200,
      absolute_timeout_seconds: 1000,
    )
    == Error(kukuri_session.InvalidTimeoutConfig(
      idle_seconds: 1200,
      absolute_seconds: 1000,
    ))

  assert kukuri_session.new(
      id: sid("sess-1"),
      oidc_sid: oidc_sid("sid-ok"),
      subject: sub("user-1"),
      cookie_hash: cookie_hash,
      authenticated_at: ts(0),
      amr: ["pwd"],
      acr: None,
      created_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 1000,
    )
    == Error(kukuri_session.InvalidAuthenticationTime)

  assert kukuri_session.new(
      id: sid("sess-1"),
      oidc_sid: oidc_sid("sid-ok"),
      subject: sub("user-1"),
      cookie_hash: cookie_hash,
      authenticated_at: ts(1001),
      amr: ["pwd"],
      acr: None,
      created_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 1000,
    )
    == Error(kukuri_session.InvalidAuthenticationTime)

  assert kukuri_session.new(
      id: sid("sess-1"),
      oidc_sid: oidc_sid("sid-ok"),
      subject: sub("user-1"),
      cookie_hash: cookie_hash,
      authenticated_at: ts(1000),
      amr: [""],
      acr: None,
      created_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 1000,
    )
    == Error(kukuri_session.EmptyAmrValue)

  assert kukuri_session.new(
      id: sid("sess-1"),
      oidc_sid: oidc_sid("sid-ok"),
      subject: sub("user-1"),
      cookie_hash: cookie_hash,
      authenticated_at: ts(1000),
      amr: ["pwd"],
      acr: Some("   "),
      created_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 1000,
    )
    == Error(kukuri_session.EmptyAcrValue)

  assert kukuri_session.from_stored(
      id: sid("sess-1"),
      oidc_sid: oidc_sid("sid-ok"),
      subject: sub("user-1"),
      cookie_hash: cookie_hash,
      authenticated_at: ts(1000),
      amr: ["pwd"],
      acr: None,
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
      authenticated_at: ts(1000),
      amr: ["pwd"],
      acr: None,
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
      authenticated_at: ts(1000),
      amr: ["pwd"],
      acr: None,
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
  let c3 = cid("client-3")
  let u1_old = uri("https://c1.example.com/old-bcl")
  let u1_new = uri("https://c1.example.com/bcl")
  let u2 = uri("https://c2.example.com/bcl")
  let u3 = uri("https://c3.example.com/bcl")

  let assert Ok(session) =
    kukuri_session.new(
      id: sid("sess-42"),
      oidc_sid: oidc_sid("oidc-sid-42"),
      subject: sub("user-42"),
      cookie_hash: hash(42),
      authenticated_at: ts(900),
      amr: ["pwd", "mfa"],
      acr: Some("urn:mikoshi:aal2"),
      created_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 3600,
    )

  // Registering BCL target on an expired session is rejected (R-32).
  assert kukuri_session.register_bcl_target(
      session,
      kukuri_session.BackChannelLogoutTarget(c1, u1_old),
      ts(1600),
    )
    == Error(kukuri_session.SessionExpiredIdle)

  let assert Ok(session) =
    kukuri_session.register_bcl_target(
      session,
      kukuri_session.BackChannelLogoutTarget(c1, u1_old),
      ts(1010),
    )
  let assert Ok(session) =
    kukuri_session.register_bcl_target(
      session,
      kukuri_session.BackChannelLogoutTarget(c2, u2),
      ts(1020),
    )
  let assert Ok(session) =
    kukuri_session.register_bcl_target(
      session,
      kukuri_session.BackChannelLogoutTarget(c3, u3),
      ts(1030),
    )
  let assert Ok(session) =
    kukuri_session.register_bcl_target(
      session,
      kukuri_session.BackChannelLogoutTarget(c1, u1_new),
      ts(1040),
    )

  // R-39: Order is preserved (c2, c3, c1 updated last) and stays identical across round-trips.
  let expected_targets = [
    kukuri_session.BackChannelLogoutTarget(c2, u2),
    kukuri_session.BackChannelLogoutTarget(c3, u3),
    kukuri_session.BackChannelLogoutTarget(c1, u1_new),
  ]
  assert kukuri_session.session_bcl_targets(session) == expected_targets

  let assert Ok(hydrated) =
    kukuri_session.from_stored(
      id: kukuri_session.session_id(session),
      oidc_sid: kukuri_session.session_oidc_sid(session),
      subject: kukuri_session.session_subject(session),
      cookie_hash: kukuri_session.session_cookie_hash(session),
      authenticated_at: kukuri_session.session_authenticated_at(session),
      amr: kukuri_session.session_amr(session),
      acr: kukuri_session.session_acr(session),
      created_at: kukuri_session.session_created_at(session),
      last_seen_at: kukuri_session.session_last_seen_at(session),
      idle_timeout_seconds: kukuri_session.session_idle_timeout_seconds(session),
      absolute_timeout_seconds: kukuri_session.session_absolute_timeout_seconds(
        session,
      ),
      status: kukuri_session.session_status(session),
      bcl_targets: kukuri_session.session_bcl_targets(session),
    )
  assert hydrated == session
  assert kukuri_session.session_bcl_targets(hydrated) == expected_targets

  // R-32: Clock-skewed terminate (now < created_at) clamps terminated_at & triggered_at to created_at.
  let assert Ok(skew_pending) =
    kukuri_session.terminate(session, ts(995), kukuri_session.UserLogout)
  let assert #(skew_terminated, kukuri_session.UserLogout, skew_jobs) =
    unseal_termination(skew_pending)
  assert kukuri_session.session_status(skew_terminated)
    == kukuri_session.Terminated(
      terminated_at: ts(1000),
      reason: kukuri_session.UserLogout,
    )
  assert list.all(skew_jobs, fn(j) { j.triggered_at == ts(1000) })
  let assert Ok(skew_hydrated) =
    kukuri_session.from_stored(
      id: kukuri_session.session_id(skew_terminated),
      oidc_sid: kukuri_session.session_oidc_sid(skew_terminated),
      subject: kukuri_session.session_subject(skew_terminated),
      cookie_hash: kukuri_session.session_cookie_hash(skew_terminated),
      authenticated_at: kukuri_session.session_authenticated_at(skew_terminated),
      amr: kukuri_session.session_amr(skew_terminated),
      acr: kukuri_session.session_acr(skew_terminated),
      created_at: kukuri_session.session_created_at(skew_terminated),
      last_seen_at: kukuri_session.session_last_seen_at(skew_terminated),
      idle_timeout_seconds: kukuri_session.session_idle_timeout_seconds(
        skew_terminated,
      ),
      absolute_timeout_seconds: kukuri_session.session_absolute_timeout_seconds(
        skew_terminated,
      ),
      status: kukuri_session.session_status(skew_terminated),
      bcl_targets: kukuri_session.session_bcl_targets(skew_terminated),
    )
  assert skew_hydrated == skew_terminated

  let assert Ok(term_pending) =
    kukuri_session.terminate(session, ts(1100), kukuri_session.SwitchedAccount)
  let assert #(terminated, kukuri_session.SwitchedAccount, jobs) =
    unseal_termination(term_pending)

  assert kukuri_session.session_status(terminated)
    == kukuri_session.Terminated(
      terminated_at: ts(1100),
      reason: kukuri_session.SwitchedAccount,
    )
  assert !kukuri_session.is_active_at(terminated, ts(1100))
  assert list.length(jobs) == 3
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
      ts(1101),
    )
    == Error(kukuri_session.SessionAlreadyTerminated(sid("sess-42")))
}

pub fn record_reauthentication_test() {
  let assert Ok(session) =
    kukuri_session.new(
      id: sid("sess-reauth"),
      oidc_sid: oidc_sid("oidc-sid-reauth"),
      subject: sub("user-reauth"),
      cookie_hash: hash(77),
      authenticated_at: ts(950),
      amr: ["pwd"],
      acr: Some("urn:mikoshi:aal1"),
      created_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 3600,
    )

  // Re-authentication updates authenticated_at (> created_at), amr, acr, and last_seen_at.
  let assert Ok(reauth) =
    kukuri_session.record_reauthentication(
      session,
      authenticated_at: ts(1200),
      amr: ["pwd", "hwk"],
      acr: Some("urn:mikoshi:aal2"),
      now: ts(1250),
    )
  assert kukuri_session.session_authenticated_at(reauth) == ts(1200)
  assert kukuri_session.session_amr(reauth) == ["pwd", "hwk"]
  assert kukuri_session.session_acr(reauth) == Some("urn:mikoshi:aal2")
  assert kukuri_session.session_last_seen_at(reauth) == ts(1250)

  // from_stored accepts authenticated_at > created_at when <= last_seen_at.
  let assert Ok(hydrated) =
    kukuri_session.from_stored(
      id: kukuri_session.session_id(reauth),
      oidc_sid: kukuri_session.session_oidc_sid(reauth),
      subject: kukuri_session.session_subject(reauth),
      cookie_hash: kukuri_session.session_cookie_hash(reauth),
      authenticated_at: kukuri_session.session_authenticated_at(reauth),
      amr: kukuri_session.session_amr(reauth),
      acr: kukuri_session.session_acr(reauth),
      created_at: kukuri_session.session_created_at(reauth),
      last_seen_at: kukuri_session.session_last_seen_at(reauth),
      idle_timeout_seconds: kukuri_session.session_idle_timeout_seconds(reauth),
      absolute_timeout_seconds: kukuri_session.session_absolute_timeout_seconds(
        reauth,
      ),
      status: kukuri_session.session_status(reauth),
      bcl_targets: kukuri_session.session_bcl_targets(reauth),
    )
  assert hydrated == reauth

  // Rejects authenticated_at > last_seen_at in from_stored.
  assert kukuri_session.from_stored(
      id: sid("sess-reauth"),
      oidc_sid: oidc_sid("oidc-sid-reauth"),
      subject: sub("user-reauth"),
      cookie_hash: hash(77),
      authenticated_at: ts(1251),
      amr: ["pwd"],
      acr: None,
      created_at: ts(1000),
      last_seen_at: ts(1250),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 3600,
      status: kukuri_session.Active,
      bcl_targets: [],
    )
    == Error(kukuri_session.InvalidAuthenticationTime)

  // Rejects authenticated_at == 0, authenticated_at > next_last_seen, empty amr, blank acr.
  assert kukuri_session.record_reauthentication(
      session,
      authenticated_at: ts(0),
      amr: ["pwd"],
      acr: None,
      now: ts(1200),
    )
    == Error(kukuri_session.InvalidAuthenticationTime)
  assert kukuri_session.record_reauthentication(
      session,
      authenticated_at: ts(1201),
      amr: ["pwd"],
      acr: None,
      now: ts(1200),
    )
    == Error(kukuri_session.InvalidAuthenticationTime)
  assert kukuri_session.record_reauthentication(
      session,
      authenticated_at: ts(1200),
      amr: [""],
      acr: None,
      now: ts(1200),
    )
    == Error(kukuri_session.EmptyAmrValue)
  assert kukuri_session.record_reauthentication(
      session,
      authenticated_at: ts(1200),
      amr: ["pwd"],
      acr: Some("   "),
      now: ts(1200),
    )
    == Error(kukuri_session.EmptyAcrValue)

  // Rejects expired (idle and absolute) and terminated sessions.
  assert kukuri_session.record_reauthentication(
      session,
      authenticated_at: ts(1600),
      amr: ["pwd"],
      acr: None,
      now: ts(1600),
    )
    == Error(kukuri_session.SessionExpiredIdle)
  let assert Ok(kept_alive) =
    kukuri_session.from_stored(
      id: sid("sess-reauth"),
      oidc_sid: oidc_sid("oidc-sid-reauth"),
      subject: sub("user-reauth"),
      cookie_hash: hash(77),
      authenticated_at: ts(950),
      amr: ["pwd"],
      acr: Some("urn:mikoshi:aal1"),
      created_at: ts(1000),
      last_seen_at: ts(4500),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 3600,
      status: kukuri_session.Active,
      bcl_targets: [],
    )
  assert kukuri_session.record_reauthentication(
      kept_alive,
      authenticated_at: ts(4600),
      amr: ["pwd"],
      acr: None,
      now: ts(4600),
    )
    == Error(kukuri_session.SessionExpiredAbsolute)

  // Out-of-order older re-authentication advances last_seen_at without downgrading authenticated_at/amr/acr.
  let assert Ok(out_of_order) =
    kukuri_session.record_reauthentication(
      reauth,
      authenticated_at: ts(1190),
      amr: ["pwd"],
      acr: Some("urn:mikoshi:aal1"),
      now: ts(1300),
    )
  assert kukuri_session.session_authenticated_at(out_of_order) == ts(1200)
  assert kukuri_session.session_amr(out_of_order) == ["pwd", "hwk"]
  assert kukuri_session.session_acr(out_of_order) == Some("urn:mikoshi:aal2")
  assert kukuri_session.session_last_seen_at(out_of_order) == ts(1300)

  // Same-second step-up (authenticated_at == session.authenticated_at) updates amr/acr.
  let assert Ok(same_sec) =
    kukuri_session.record_reauthentication(
      out_of_order,
      authenticated_at: ts(1200),
      amr: ["pwd", "hwk", "user"],
      acr: Some("urn:mikoshi:aal3"),
      now: ts(1280),
    )
  assert kukuri_session.session_authenticated_at(same_sec) == ts(1200)
  assert kukuri_session.session_amr(same_sec) == ["pwd", "hwk", "user"]
  assert kukuri_session.session_acr(same_sec) == Some("urn:mikoshi:aal3")
  // Backward clock skew (now=1280 < last_seen_at=1300) preserves last_seen_at.
  assert kukuri_session.session_last_seen_at(same_sec) == ts(1300)

  let assert Ok(term_pending) =
    kukuri_session.terminate(session, ts(1100), kukuri_session.UserLogout)
  let #(terminated, _, _) = unseal_termination(term_pending)
  assert kukuri_session.record_reauthentication(
      terminated,
      authenticated_at: ts(1150),
      amr: ["pwd"],
      acr: None,
      now: ts(1150),
    )
    == Error(kukuri_session.SessionAlreadyTerminated(sid("sess-reauth")))
}

pub fn fulfill_terminations_enforces_three_step_order_and_aborts_on_failure_test() {
  let assert Ok(s1) =
    kukuri_session.new(
      id: sid("sess-ord-1"),
      oidc_sid: oidc_sid("oidc-ord-1"),
      subject: sub("user-ord"),
      cookie_hash: hash(81),
      authenticated_at: ts(950),
      amr: ["pwd"],
      acr: None,
      created_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 3600,
    )
  let assert Ok(s1) =
    kukuri_session.register_bcl_target(
      s1,
      kukuri_session.BackChannelLogoutTarget(
        cid("c-1"),
        uri("https://c1.example.com/bcl"),
      ),
      ts(1001),
    )
  let assert Ok(s2) =
    kukuri_session.new(
      id: sid("sess-ord-2"),
      oidc_sid: oidc_sid("oidc-ord-2"),
      subject: sub("user-ord"),
      cookie_hash: hash(82),
      authenticated_at: ts(950),
      amr: ["pwd"],
      acr: None,
      created_at: ts(1000),
      idle_timeout_seconds: 600,
      absolute_timeout_seconds: 3600,
    )
  let assert Ok(s2) =
    kukuri_session.register_bcl_target(
      s2,
      kukuri_session.BackChannelLogoutTarget(
        cid("c-2"),
        uri("https://c2.example.com/bcl"),
      ),
      ts(1001),
    )

  let assert Ok(p1) =
    kukuri_session.terminate(s1, ts(1100), kukuri_session.AdminRevoked)
  let assert Ok(p2) =
    kukuri_session.terminate(s2, ts(1100), kukuri_session.AdminRevoked)

  // Step 1 failure short-circuits Steps 2 and 3.
  assert kukuri_session.fulfill_termination(
      p1,
      persist_session: fn(_) { Error("persist") },
      between_ranks: fn() { Error("between") },
      enqueue_bcl: fn(_) { Error("bcl") },
    )
    == Error("persist")

  // Step 2 failure short-circuits Step 3.
  assert kukuri_session.fulfill_termination(
      p1,
      persist_session: fn(_) { Ok(Nil) },
      between_ranks: fn() { Error("between") },
      enqueue_bcl: fn(_) { Error("bcl") },
    )
    == Error("between")

  // Step 3 failure surfaces after Steps 1 and 2 succeed.
  assert kukuri_session.fulfill_termination(
      p1,
      persist_session: fn(_) { Ok(Nil) },
      between_ranks: fn() { Ok(Nil) },
      enqueue_bcl: fn(_) { Error("bcl") },
    )
    == Error("bcl")

  // Batch discharge preserves order of all sessions and BCL jobs.
  let assert Ok(#(sessions, all_jobs, middle)) =
    kukuri_session.fulfill_terminations(
      [p1, p2],
      persist_session: fn(_) { Ok(Nil) },
      between_ranks: fn() { Ok("ranks-4-to-6") },
      enqueue_bcl: fn(jobs) {
        assert list.map(jobs, fn(j) { j.client_id }) == [cid("c-1"), cid("c-2")]
        Ok(Nil)
      },
    )
  assert list.map(sessions, kukuri_session.session_id)
    == [sid("sess-ord-1"), sid("sess-ord-2")]
  assert list.map(all_jobs, fn(j) { j.session_id })
    == [sid("sess-ord-1"), sid("sess-ord-2")]
  assert middle == "ranks-4-to-6"
}
