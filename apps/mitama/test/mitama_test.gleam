import envoy
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/result
import gleam/string
import gleeunit
import mikoshi_contracts
import mikoshi_kernel
import mikoshi_kernel/credential
import mitama/metrics
import mitama/port
import mitama/postgres/repo
import mitama/postgres/schema
import mitama/postgres/tx
import mitama/service
import mitama_account
import mitama_account/access
import mitama_account/account
import mitama_account/invitation
import mitama_account/membership
import mitama_account/organization
import pog

pub fn main() -> Nil {
  gleeunit.main()
}

fn db_url() -> String {
  envoy.get("MITAMA_TEST_DATABASE_URL")
  |> result.lazy_or(fn() { envoy.get("KUKURI_TEST_DATABASE_URL") })
  |> result.lazy_or(fn() { envoy.get("DATABASE_URL") })
  |> result.unwrap("postgres://mikoshi:mikoshi@127.0.0.1:5432/mikoshi")
}

fn start_pg_pool(label: String, pool_size: Int) -> pog.Connection {
  let pool_name = process.new_name("mitama_test_" <> label)
  let assert Ok(cfg) = pog.url_config(pool_name, db_url())
  let cfg = pog.pool_size(cfg, pool_size) |> pog.rows_as_map(False)
  let ready = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let started = pog.start(cfg)
      process.send(ready, started)
      process.sleep_forever()
    })
  let assert Ok(Ok(started)) = process.receive(ready, within: 5000)
  let conn = started.data
  let assert Ok(Nil) = schema.migrate(conn)
  // Idempotent second migrate run.
  let assert Ok(Nil) = schema.migrate(conn)
  let assert Ok(Nil) = schema.truncate_all(conn)
  conn
}

fn ts(sec: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(sec)
  t
}

fn cid(raw: String) -> mikoshi_kernel.ClientId {
  let assert Ok(c) = mikoshi_kernel.new_client_id(raw)
  c
}

fn oid(raw: String) -> mitama_account.OrgId {
  let assert Ok(o) = mitama_account.new_org_id(raw)
  o
}

fn make_verified_id(
  provider_sub: String,
  email: String,
  at: mikoshi_kernel.Timestamp,
) -> mikoshi_contracts.VerifiedExternalIdentity {
  let assert Ok(em) = mikoshi_contracts.verified_email(email)
  let assert Ok(id) =
    mikoshi_contracts.new_verified_external_identity(
      provider: "google",
      provider_sub: provider_sub,
      email: em,
      display_name: Some("User " <> provider_sub),
      given_name: None,
      family_name: None,
      picture_url: None,
      locale: Some("ja"),
      authenticated_at: at,
      amr: ["ext_oidc"],
      acr: None,
    )
  id
}

type FakeClockMsg {
  SetTime(mikoshi_kernel.Timestamp)
  GetTime(process.Subject(mikoshi_kernel.Timestamp))
}

fn new_fake_clock(
  initial: mikoshi_kernel.Timestamp,
) -> #(process.Subject(FakeClockMsg), port.ClockPort) {
  let assert Ok(started) =
    actor.new(initial)
    |> actor.on_message(fn(cur, msg: FakeClockMsg) {
      case msg {
        SetTime(next) -> actor.continue(next)
        GetTime(reply) -> {
          process.send(reply, cur)
          actor.continue(cur)
        }
      }
    })
    |> actor.start
  let clock =
    port.ClockPort(now: fn() { process.call(started.data, 1000, GetTime) })
  #(started.data, clock)
}

fn make_deps(
  conn: pog.Connection,
  clock: port.ClockPort,
  revoked_log: Option(
    process.Subject(#(mikoshi_kernel.Subject, mikoshi_kernel.Timestamp)),
  ),
) -> service.MitamaDeps {
  let runner =
    tx.new_standalone_runner(conn, fn(_tx_conn, pending) {
      case revoked_log {
        Some(box) ->
          process.send(box, #(
            account.pending_deactivation_subject(pending),
            account.pending_deactivation_timestamp(pending),
          ))
        None -> Nil
      }
      Ok(account.acknowledge_subject_revocation(pending))
    })
  service.MitamaDeps(
    tx: runner,
    clock: clock,
    crypto: port.default_crypto(),
    metrics: None,
  )
}

pub fn schema_constraints_enforce_invariants_test() {
  let conn = start_pg_pool("constraints", 2)
  let t0 = ts(1_700_000_000)
  let deps = make_deps(conn, port.fixed_clock(t0), None)

  let assert Ok(org_a) =
    service.operator_create_organization(
      deps,
      Some(oid("org-a")),
      "Acme",
      service.InitialManagedOwner(Some("Owner A")),
      "owner-a@acme.test",
      3600,
    )
  let assert Ok(_org_x) =
    service.operator_create_organization(
      deps,
      Some(oid("org-x")),
      "Partner X",
      service.InitialManagedOwner(Some("Owner X")),
      "owner-x@partner.test",
      3600,
    )
  let assert Some(owner_a_sub) = org_a.initial_owner_subject

  // 1) Duplicate pending invitation on (org_id, normalized_email) rejected.
  let assert Error(pog.ConstraintViolated(
    constraint: "mitama_invitations_pending_email_uniq",
    ..,
  )) =
    pog.query(
      "INSERT INTO mitama_invitations (id, org_id, target_kind, target_subject, engagement_id, normalized_email, role, token_hash, expires_at, state, created_at) VALUES ('inv_dup', 'org-a', 'join_direct', NULL, NULL, 'owner-a@acme.test', 'member', $1, 1700003600, 'pending', 1700000000)",
    )
    |> pog.parameter(pog.bytea(<<0:256>>))
    |> pog.execute(conn)

  // 2) Duplicate active (provider, provider_sub) rejected.
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: s_a, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-sub-1", "owner-a@acme.test", t0),
      Some(org_a.initial_ticket),
    )
  assert s_a == owner_a_sub
  let assert Error(pog.ConstraintViolated(
    constraint: "mitama_identities_active_uniq",
    ..,
  )) =
    pog.query(
      "INSERT INTO mitama_external_identities (subject, provider, provider_sub, email, normalized_email, email_verified, linked_at, last_login_at) VALUES ($1, 'google', 'g-sub-1', 'x@acme.test', 'x@acme.test', TRUE, 1700000000, 1700000000)",
    )
    |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(owner_a_sub)))
    |> pog.execute(conn)

  // 3) Home membership in foreign org rejected by composite FK (subject, home_org_id).
  let assert Error(pog.ConstraintViolated(..)) =
    pog.query(
      "INSERT INTO mitama_memberships (org_id, subject, basis, engagement_id, role, created_at) VALUES ('org-x', $1, 'home', NULL, 'member', 1700000000)",
    )
    |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(owner_a_sub)))
    |> pog.execute(conn)

  // 4) UnderEngagement OrgOwner rejected by CHECK constraint.
  let assert Ok(_) =
    pog.query(
      "INSERT INTO mitama_engagements (id, host_org_id, partner_kind, partner_org_id, label, created_at) VALUES ('eng-x', 'org-a', 'org', 'org-x', 'X', 1700000000)",
    )
    |> pog.execute(conn)
  let assert Error(pog.ConstraintViolated(
    constraint: "mitama_memberships_basis_chk",
    ..,
  )) =
    pog.query(
      "INSERT INTO mitama_memberships (org_id, subject, basis, engagement_id, role, created_at) VALUES ('org-a', $1, 'under_engagement', 'eng-x', 'owner', 1700000000)",
    )
    |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(owner_a_sub)))
    |> pog.execute(conn)

  // 5) Foreign-org engagement membership rejected by composite FK (engagement_id, org_id).
  let assert Error(pog.ConstraintViolated(..)) =
    pog.query(
      "INSERT INTO mitama_memberships (org_id, subject, basis, engagement_id, role, created_at) VALUES ('org-x', $1, 'under_engagement', 'eng-x', 'member', 1700000000)",
    )
    |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(owner_a_sub)))
    |> pog.execute(conn)
}

pub fn employee_lifecycle_revocation_and_email_reuse_test() {
  let conn = start_pg_pool("lifecycle", 2)
  let revoked_box = process.new_subject()
  let t0 = ts(1_700_000_000)
  let #(set_clock, clock) = new_fake_clock(t0)
  let deps = make_deps(conn, clock, Some(revoked_box))

  let assert Ok(org_a) =
    service.operator_create_organization(
      deps,
      Some(oid("org-a")),
      "Acme",
      service.InitialManagedOwner(Some("Owner")),
      "owner@acme.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: owner_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-owner", "owner@acme.test", t0),
      Some(org_a.initial_ticket),
    )

  // Provision employee & bind via ticket.
  let assert Ok(emp) =
    service.provision_employee(
      deps,
      owner_sub,
      oid("org-a"),
      "emp@acme.test",
      Some("Emp One"),
      membership.OrgMember,
      3600,
    )
  // Before binding, claims loader returns SubjectInactive.
  assert service.load_active_subject_claims(deps, emp.account.subject)
    == Error(mikoshi_contracts.SubjectInactive)

  // Inspect ticket exposes zero org internals.
  let assert Ok(spec) = service.inspect_onboarding_ticket(deps, emp.ticket)
  assert spec.notice == mikoshi_contracts.ManagedAccountBindingNotice("Acme")

  // Uninvited login rejected (no JIT creation).
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-stranger", "stranger@acme.test", t0),
      None,
    )
    == Ok(mikoshi_contracts.LoginRejected("unregistered_identity"))

  // Wrong email on bind rejected.
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-emp", "wrong@acme.test", t0),
      Some(emp.ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("verified_email_mismatch"))

  // Correct verified email binds and enables claims loading.
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-emp", "emp@acme.test", t0),
      Some(emp.ticket),
    )
  assert emp_sub == emp.account.subject
  let assert Ok(_mat) = service.load_active_subject_claims(deps, emp_sub)

  // Duplicate active employee email rejected.
  assert service.provision_employee(
      deps,
      owner_sub,
      oid("org-a"),
      "emp@acme.test",
      Some("Dup"),
      membership.OrgMember,
      3600,
    )
    == Error(service.ConflictError("active_managed_email_already_exists"))

  // Suspend revokes subject with post-lock timestamp and makes claims inactive.
  let t1 = ts(1_700_000_200)
  process.send(set_clock, SetTime(t1))
  process.sleep(20)
  let assert Ok(_suspended) =
    service.suspend_managed_account(
      deps,
      owner_sub,
      oid("org-a"),
      emp_sub,
      "pto",
    )
  assert process.receive(revoked_box, within: 500) == Ok(#(emp_sub, t1))
  assert service.load_active_subject_claims(deps, emp_sub)
    == Error(mikoshi_contracts.SubjectInactive)
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-emp", "emp@acme.test", t1),
      None,
    )
    == Ok(mikoshi_contracts.LoginRejected("account_not_active"))

  // Resume restores usability.
  let assert Ok(_resumed) =
    service.resume_managed_account(deps, owner_sub, oid("org-a"), emp_sub)
  let assert Ok(_) = service.load_active_subject_claims(deps, emp_sub)

  // Unlink & reinvite revokes subject and binds a brand new provider_sub.
  let t2 = ts(1_700_000_300)
  process.send(set_clock, SetTime(t2))
  process.sleep(20)
  let assert Ok(rebind) =
    service.unlink_and_reinvite_managed_account(
      deps,
      owner_sub,
      oid("org-a"),
      emp_sub,
      "emp@acme.test",
      "google_recreate",
      3600,
    )
  assert process.receive(revoked_box, within: 500) == Ok(#(emp_sub, t2))
  assert service.load_active_subject_claims(deps, emp_sub)
    == Error(mikoshi_contracts.SubjectInactive)
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp_sub_2, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-emp-recreated", "emp@acme.test", t2),
      Some(rebind.ticket),
    )
  assert emp_sub_2 == emp_sub
  let assert Ok(_) = service.load_active_subject_claims(deps, emp_sub)

  // Reclaim terminates account & allows reusing same email for a NEW Subject.
  let t3 = ts(1_700_000_400)
  process.send(set_clock, SetTime(t3))
  process.sleep(20)
  let assert Ok(_reclaimed) =
    service.reclaim_managed_account(deps, owner_sub, oid("org-a"), emp_sub)
  assert process.receive(revoked_box, within: 500) == Ok(#(emp_sub, t3))
  let assert Ok(new_emp) =
    service.provision_employee(
      deps,
      owner_sub,
      oid("org-a"),
      "emp@acme.test",
      Some("Emp Two"),
      membership.OrgMember,
      3600,
    )
  assert new_emp.account.subject != emp_sub
}

pub fn engagement_check_access_and_reinvite_test() {
  let conn = start_pg_pool("engagement", 2)
  let t0 = ts(1_700_000_000)
  let #(set_clock, clock) = new_fake_clock(t0)
  let deps = make_deps(conn, clock, None)

  let assert Ok(org_a) =
    service.operator_create_organization(
      deps,
      Some(oid("org-a")),
      "Acme",
      service.InitialManagedOwner(None),
      "oa@acme.test",
      3600,
    )
  let assert Ok(org_x) =
    service.operator_create_organization(
      deps,
      Some(oid("org-x")),
      "Partner X",
      service.InitialManagedOwner(None),
      "ox@partner.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: oa_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-oa", "oa@acme.test", t0),
      Some(org_a.initial_ticket),
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: ox_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-ox", "ox@partner.test", t0),
      Some(org_x.initial_ticket),
    )
  let assert Ok(x_emp) =
    service.provision_employee(
      deps,
      ox_sub,
      oid("org-x"),
      "x1@partner.test",
      Some("X1"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: x1_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-x1", "x1@partner.test", t0),
      Some(x_emp.ticket),
    )

  // Allowlist client rp-a for org-a only.
  let assert Ok(Nil) =
    service.operator_allow_access_check_client(deps, cid("rp-a"), oid("org-a"))
  assert service.check_access_for_client(
      deps,
      cid("rp-a"),
      x1_sub,
      oid("org-x"),
    )
    == Error(service.ClientNotAuthorizedForOrg)

  // Create expiring engagement & invite PartnerOrg employee.
  let t_exp = ts(1_700_001_000)
  let assert Ok(eng1) =
    service.create_engagement(
      deps,
      oa_sub,
      oid("org-a"),
      organization.PartnerOrg(oid("org-x")),
      "Phase 1",
      Some(t_exp),
    )
  let assert Ok(inv1) =
    service.invite_collaborator(
      deps,
      oa_sub,
      oid("org-a"),
      invitation.InviteUnderEngagement(eng1.id),
      membership.OrgMember,
      "x1@partner.test",
      3600,
    )
  // Unbound personal user cannot accept PartnerOrg invitation.
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-random-x", "x1@partner.test", t0),
      Some(inv1.ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("managed_partner_account_required"))

  // Bound PartnerOrg employee accepts via Path B (authenticated portal).
  let assert Ok(_m1) =
    service.accept_invitation_authenticated(deps, x1_sub, inv1.ticket)
  assert service.check_access_for_client(
      deps,
      cid("rp-a"),
      x1_sub,
      oid("org-a"),
    )
    == Ok(access.AccessAllowed(membership.OrgMember))

  // Lazy expiry at ends_at denies immediately without cron.
  process.send(set_clock, SetTime(t_exp))
  process.sleep(20)
  assert service.check_access_for_client(
      deps,
      cid("rp-a"),
      x1_sub,
      oid("org-a"),
    )
    == Ok(access.AccessDenied(access.EngagementInactiveOrMissing))

  // Re-invite under new engagement closes old membership & activates new one.
  let assert Ok(eng2) =
    service.create_engagement(
      deps,
      oa_sub,
      oid("org-a"),
      organization.PartnerOrg(oid("org-x")),
      "Phase 2",
      None,
    )
  let assert Ok(inv2) =
    service.invite_collaborator(
      deps,
      oa_sub,
      oid("org-a"),
      invitation.InviteUnderEngagement(eng2.id),
      membership.OrgMember,
      "x1@partner.test",
      3600,
    )
  let assert Ok(_m2) =
    service.accept_invitation_authenticated(deps, x1_sub, inv2.ticket)
  assert service.check_access_for_client(
      deps,
      cid("rp-a"),
      x1_sub,
      oid("org-a"),
    )
    == Ok(access.AccessAllowed(membership.OrgMember))

  // Foreign Org A owner cannot suspend Partner Org X employee.
  assert service.suspend_managed_account(
      deps,
      oa_sub,
      oid("org-a"),
      x1_sub,
      "unauthorized",
    )
    == Error(service.Forbidden("account_not_managed_by_org"))

  // Ending engagement immediately denies org-a access.
  let assert Ok(_ended) =
    service.end_engagement(deps, oa_sub, oid("org-a"), eng2.id)
  assert service.check_access_for_client(
      deps,
      cid("rp-a"),
      x1_sub,
      oid("org-a"),
    )
    == Ok(access.AccessDenied(access.EngagementInactiveOrMissing))
}

pub fn concurrent_suspension_vs_login_and_last_owner_pg_test() {
  let conn = start_pg_pool("concurrency", 6)
  let t0 = ts(1_700_000_000)
  let #(set_clock, clock) = new_fake_clock(t0)
  let revoked_box = process.new_subject()
  let deps = make_deps(conn, clock, Some(revoked_box))

  let assert Ok(org_a) =
    service.operator_create_organization(
      deps,
      Some(oid("org-a")),
      "Acme",
      service.InitialManagedOwner(None),
      "o1@acme.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: o1_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-o1", "o1@acme.test", t0),
      Some(org_a.initial_ticket),
    )
  let assert Ok(o2) =
    service.provision_employee(
      deps,
      o1_sub,
      oid("org-a"),
      "o2@acme.test",
      Some("O2"),
      membership.OrgOwner,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: o2_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-o2", "o2@acme.test", t0),
      Some(o2.ticket),
    )
  let assert Ok(emp) =
    service.provision_employee(
      deps,
      o1_sub,
      oid("org-a"),
      "emp@acme.test",
      Some("Emp"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-emp", "emp@acme.test", t0),
      Some(emp.ticket),
    )

  // --- Concurrency 1: Suspension holds M3 lock first; login waits and sees suspended account ---
  let holder_ready = process.new_subject()
  let holder_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let holder_release = process.new_subject()
      let res =
        pog.transaction(conn, fn(tx_conn) {
          let assert Ok(Some(_)) =
            repo.get_account(tx_conn, port.classify_pg_error, emp_sub, True)
          let assert Ok(_) =
            pog.query(
              "UPDATE mitama_accounts SET status = 'suspended', suspended_at = 1700000050, suspension_reason = 'lock_test', suspended_by = 'org', org_suspended_at = 1700000050, org_suspension_reason = 'lock_test' WHERE subject = $1",
            )
            |> pog.parameter(
              pog.text(mikoshi_kernel.subject_to_string(emp_sub)),
            )
            |> pog.execute(tx_conn)
          process.send(holder_ready, holder_release)
          let _ = process.receive(holder_release, within: 3000)
          Ok(Nil)
        })
      process.send(holder_done, res)
    })
  let assert Ok(holder_release) = process.receive(holder_ready, within: 2000)

  let login_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let res =
        service.resolve_external_login(
          deps,
          make_verified_id("g-emp", "emp@acme.test", ts(1_700_000_060)),
          None,
        )
      process.send(login_done, res)
    })
  process.sleep(80)
  // Login must still be blocked waiting on M3 row lock.
  assert process.receive(login_done, within: 50) == Error(Nil)
  process.send(holder_release, True)
  assert result.is_ok(process.receive(holder_done, within: 2000))
  assert process.receive(login_done, within: 2000)
    == Ok(Ok(mikoshi_contracts.LoginRejected("account_not_active")))

  // Resume employee for reverse order test.
  let assert Ok(_) =
    service.resume_managed_account(deps, o1_sub, oid("org-a"), emp_sub)

  // --- Concurrency 2: Login holds M3 lock first; suspension waits and samples post-lock `now` ---
  let holder2_ready = process.new_subject()
  let holder2_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let holder2_release = process.new_subject()
      let res =
        pog.transaction(conn, fn(tx_conn) {
          let assert Ok(Some(_)) =
            repo.get_account_for_no_key_update(
              tx_conn,
              port.classify_pg_error,
              emp_sub,
            )
          process.send(holder2_ready, holder2_release)
          let _ = process.receive(holder2_release, within: 3000)
          Ok(Nil)
        })
      process.send(holder2_done, res)
    })
  let assert Ok(holder2_release) = process.receive(holder2_ready, within: 2000)

  let susp_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let res =
        service.suspend_managed_account(
          deps,
          o1_sub,
          oid("org-a"),
          emp_sub,
          "after_lock",
        )
      process.send(susp_done, res)
    })
  process.sleep(80)
  assert process.receive(susp_done, within: 50) == Error(Nil)
  // Advance clock while suspension is blocked on M3 lock!
  let post_lock_ts = ts(1_700_000_777)
  process.send(set_clock, SetTime(post_lock_ts))
  process.sleep(20)
  process.send(holder2_release, True)
  assert result.is_ok(process.receive(holder2_done, within: 2000))
  assert result.is_ok(process.receive(susp_done, within: 2000))
  // Post-lock `now` must be recorded on the revocation receipt.
  assert process.receive(revoked_box, within: 500)
    == Ok(#(emp_sub, post_lock_ts))

  // --- Concurrency 3: Two OrgOwners concurrently suspend each other -> exactly one succeeds ---
  let r1_box = process.new_subject()
  let r2_box = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let r =
        service.suspend_managed_account(
          deps,
          o1_sub,
          oid("org-a"),
          o2_sub,
          "m1",
        )
      process.send(r1_box, r)
    })
  let _ =
    process.spawn_unlinked(fn() {
      let r =
        service.suspend_managed_account(
          deps,
          o2_sub,
          oid("org-a"),
          o1_sub,
          "m2",
        )
      process.send(r2_box, r)
    })
  let assert Ok(r1) = process.receive(r1_box, within: 3000)
  let assert Ok(r2) = process.receive(r2_box, within: 3000)
  let ok_count = list.count([r1, r2], result.is_ok)
  let err_count = list.count([r1, r2], result.is_error)
  assert ok_count == 1
  assert err_count == 1

  // --- Concurrency 4: Concurrent acceptance of the same Invitation -> exactly one succeeds ---
  let surv_owner = case result.is_ok(r1) {
    True -> o1_sub
    False -> o2_sub
  }
  let assert Ok(inv) =
    service.invite_collaborator(
      deps,
      surv_owner,
      oid("org-a"),
      invitation.InviteDirect,
      membership.OrgMember,
      "race@gmail.com",
      3600,
    )
  let c1_box = process.new_subject()
  let c2_box = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      process.send(
        c1_box,
        service.resolve_external_login(
          deps,
          make_verified_id("g-race-1", "race@gmail.com", post_lock_ts),
          Some(inv.ticket),
        ),
      )
    })
  let _ =
    process.spawn_unlinked(fn() {
      process.send(
        c2_box,
        service.resolve_external_login(
          deps,
          make_verified_id("g-race-2", "race@gmail.com", post_lock_ts),
          Some(inv.ticket),
        ),
      )
    })
  let assert Ok(Ok(res1)) = process.receive(c1_box, within: 3000)
  let assert Ok(Ok(res2)) = process.receive(c2_box, within: 3000)
  let allowed_count =
    list.count([res1, res2], fn(r) {
      case r {
        mikoshi_contracts.LoginAllowed(..) -> True
        mikoshi_contracts.LoginRejected(..) -> False
      }
    })
  assert allowed_count == 1
}

pub fn missing_invitation_ticket_commits_audit_and_returns_rejected_test() {
  let conn = start_pg_pool("missing_inv_audit", 2)
  let t0 = ts(1_700_000_000)
  let deps = make_deps(conn, port.fixed_clock(t0), None)
  let assert Ok(tid) =
    mikoshi_kernel.new_onboarding_ticket_id("inv_does_not_exist")
  let assert Ok(missing_ticket) =
    credential.new_onboarding_ticket(tid, "0123456789abcdef0123456789abcdef")

  let res =
    service.resolve_external_login(
      deps,
      make_verified_id("g-missing-inv", "nobody@example.com", t0),
      Some(missing_ticket),
    )
  assert res
    == Ok(mikoshi_contracts.LoginRejected(audit_reason: "invitation_not_found"))

  let assert Ok(pog.Returned(rows: [count], ..)) =
    pog.query(
      "SELECT COUNT(*)::bigint FROM mitama_audit_events WHERE action = 'login.rejected' AND detail_json->>'reason' = 'invitation_not_found'",
    )
    |> pog.returning(decode.at([0], decode.int))
    |> pog.execute(conn)
  assert count == 1
}

pub fn expired_invites_operator_suspend_org_view_and_partner_dissolve_test() {
  let conn = start_pg_pool("fixes_pg", 4)
  let t0 = ts(1_700_000_000)
  let #(set_clock, clock) = new_fake_clock(t0)
  let deps = make_deps(conn, clock, None)

  // --- 1. Expired initial owner invite -> recovery reuses unbound owner account ---
  let assert Ok(org_a) =
    service.operator_create_organization(
      deps,
      Some(oid("org-fix-a")),
      "Fix Acme",
      service.InitialManagedOwner(Some("Initial Owner")),
      "owner@fix.test",
      60,
    )
  let assert Some(initial_owner_sub) = org_a.initial_owner_subject

  // Advance past expiry; initial invite fails.
  let t1 = ts(1_700_000_120)
  process.send(set_clock, SetTime(t1))
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-owner", "owner@fix.test", t1),
      Some(org_a.initial_ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("invitation_unavailable"))

  // Operator recovery re-invite for the same email reuses the unbound initial owner.
  let assert Ok(recovery) =
    service.operator_issue_owner_recovery_invitation(
      deps,
      oid("org-fix-a"),
      service.InitialManagedOwner(Some("Recovered")),
      "owner@fix.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: bound_owner_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-owner", "owner@fix.test", t1),
      Some(recovery.ticket),
    )
  assert bound_owner_sub == initial_owner_sub

  // --- 2. Expired employee & collaborator invites + reissue + maintenance sweep ---
  let assert Ok(emp) =
    service.provision_employee(
      deps,
      bound_owner_sub,
      oid("org-fix-a"),
      "emp@fix.test",
      Some("Pending Emp"),
      membership.OrgMember,
      60,
    )
  let assert Ok(collab_exp) =
    service.invite_collaborator(
      deps,
      bound_owner_sub,
      oid("org-fix-a"),
      invitation.InviteDirect,
      membership.OrgMember,
      "collab@gmail.com",
      60,
    )

  // Before expiry, management view shows both pending invitations and unbound employee.
  let assert Ok(view_before) =
    service.get_organization_management_view(
      deps,
      bound_owner_sub,
      oid("org-fix-a"),
    )
  assert list.length(view_before.pending_invitations) == 2
  assert list.any(view_before.employee_summaries, fn(e) {
    e.account.subject == emp.account.subject
    && !e.is_bound
    && e.pending_invitation_email == Some("emp@fix.test")
  })

  // Advance past expiry: management view excludes expired invites (M1).
  let t2 = ts(1_700_000_240)
  process.send(set_clock, SetTime(t2))
  let assert Ok(view_after_exp) =
    service.get_organization_management_view(
      deps,
      bound_owner_sub,
      oid("org-fix-a"),
    )
  assert view_after_exp.pending_invitations == []

  // Maintenance sweep marks elapsed pending invites 'expired'.
  let assert Ok(expired_count) =
    repo.expire_all_elapsed_pending_invitations(
      conn,
      port.classify_pg_error,
      t2,
    )
  assert expired_count == 2
  let assert Ok(Some(reloaded_collab)) =
    repo.get_invitation(
      conn,
      port.classify_pg_error,
      collab_exp.invitation.id,
      False,
    )
  assert reloaded_collab.state == invitation.InvitationExpiredState(t2)

  // Reissuing bind invite for unbound employee succeeds without withdraw_subject.
  let assert Ok(reissued) =
    service.reissue_managed_bind_invitation(
      deps,
      bound_owner_sub,
      oid("org-fix-a"),
      emp.account.subject,
      "emp@fix.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-emp", "emp@fix.test", t2),
      Some(reissued.ticket),
    )
  assert emp_sub == emp.account.subject

  // Re-inviting same collaborator email succeeds.
  let assert Ok(collab_new) =
    service.invite_collaborator(
      deps,
      bound_owner_sub,
      oid("org-fix-a"),
      invitation.InviteDirect,
      membership.OrgMember,
      "collab@gmail.com",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: collab_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-collab", "collab@gmail.com", t2),
      Some(collab_new.ticket),
    )

  // --- 3. Operator emergency suspend vs org resume & self-withdraw block (C1) ---
  let assert Ok(_) =
    service.operator_emergency_suspend_account(deps, emp_sub, "compromised")
  assert service.resume_managed_account(
      deps,
      bound_owner_sub,
      oid("org-fix-a"),
      emp_sub,
    )
    == Error(service.DomainAccountError(account.CannotResumeOperatorSuspension))
  let assert Ok(_) = service.operator_resume_account(deps, emp_sub, "cleared")
  assert result.is_ok(service.load_active_subject_claims(deps, emp_sub))

  let assert Ok(_) =
    service.operator_emergency_suspend_account(deps, collab_sub, "abuse")
  assert service.withdraw_self(deps, collab_sub)
    == Error(service.Unauthenticated)
  let assert Ok(_) =
    service.operator_resume_account(deps, collab_sub, "cleared")
  assert result.is_ok(service.withdraw_self(deps, collab_sub))

  // --- 4. Dissolving partner org closes host org's PartnerOrg engagement & pending invites (M2) ---
  let assert Ok(org_x) =
    service.operator_create_organization(
      deps,
      Some(oid("org-fix-x")),
      "Fix Partner",
      service.InitialManagedOwner(None),
      "ox@partner.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: ox_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-ox", "ox@partner.test", t2),
      Some(org_x.initial_ticket),
    )
  let assert Ok(eng) =
    service.create_engagement(
      deps,
      bound_owner_sub,
      oid("org-fix-a"),
      organization.PartnerOrg(oid("org-fix-x")),
      "Contract X",
      None,
    )
  let assert Ok(partner_inv) =
    service.invite_collaborator(
      deps,
      bound_owner_sub,
      oid("org-fix-a"),
      invitation.InviteUnderEngagement(eng.id),
      membership.OrgMember,
      "ox@partner.test",
      3600,
    )
  let assert Ok(_) =
    service.dissolve_organization(deps, ox_sub, oid("org-fix-x"))
  let assert Ok(Some(reloaded_eng)) =
    repo.get_engagement(conn, port.classify_pg_error, eng.id, False)
  assert option.is_some(reloaded_eng.ended_at)
  let assert Ok(Some(reloaded_pinv)) =
    repo.get_invitation(
      conn,
      port.classify_pg_error,
      partner_inv.invitation.id,
      False,
    )
  assert reloaded_pinv.state == invitation.InvitationRevoked(t2)

  // Reclaim employee then dissolve org-fix-a cleanly (no orphan initial owner!).
  let assert Ok(_) =
    service.reclaim_managed_account(
      deps,
      bound_owner_sub,
      oid("org-fix-a"),
      emp_sub,
    )
  assert result.is_ok(service.dissolve_organization(
    deps,
    bound_owner_sub,
    oid("org-fix-a"),
  ))
}

pub fn recovery_reuse_operator_override_pending_dup_and_expired_eng_test() {
  let conn = start_pg_pool("fixes_round2_pg", 4)
  let t0 = ts(1_700_000_000)
  let #(set_clock, clock) = new_fake_clock(t0)
  let deps = make_deps(conn, clock, None)

  // --- 1. Never reuse an initial owner account for a DIFFERENT email ---
  let assert Ok(org1) =
    service.operator_create_organization(
      deps,
      Some(oid("org-r2-1")),
      "Round2 Corp",
      service.InitialManagedOwner(Some("Init Owner")),
      "init-owner@r2.test",
      60,
    )
  let assert Some(init_owner_sub) = org1.initial_owner_subject
  let t1 = ts(1_700_000_120)
  process.send(set_clock, SetTime(t1))

  // Recovery for a DIFFERENT email must NOT reuse init_owner_sub.
  let assert Ok(diff_rec) =
    service.operator_issue_owner_recovery_invitation(
      deps,
      oid("org-r2-1"),
      service.InitialManagedOwner(Some("Different Owner")),
      "different-owner@r2.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: diff_owner_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-diff-owner", "different-owner@r2.test", t1),
      Some(diff_rec.ticket),
    )
  assert diff_owner_sub != init_owner_sub

  // Bind a second owner, unlink/rebind that owner (creating unlinked identity history),
  // and verify operator recovery for both a new email AND the old email never reuses it.
  let assert Ok(owner2_prov) =
    service.provision_employee(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      "owner2@r2.test",
      Some("Owner 2"),
      membership.OrgOwner,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: owner2_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-owner2", "owner2@r2.test", t1),
      Some(owner2_prov.ticket),
    )
  let assert Ok(_) =
    service.unlink_and_reinvite_managed_account(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      owner2_sub,
      "owner2-new@r2.test",
      "rotate_google",
      3600,
    )
  // Recovery for a completely different email must NOT reuse owner2_sub.
  let assert Ok(other_rec) =
    service.operator_issue_owner_recovery_invitation(
      deps,
      oid("org-r2-1"),
      service.InitialManagedOwner(Some("Other Recovery")),
      "outsider@r2.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: outsider_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-outsider", "outsider@r2.test", t1),
      Some(other_rec.ticket),
    )
  assert outsider_sub != owner2_sub
  assert outsider_sub != init_owner_sub

  // Recovery even for owner2's old email must NOT reuse owner2_sub (had identity history).
  let assert Ok(same_old_rec) =
    service.operator_issue_owner_recovery_invitation(
      deps,
      oid("org-r2-1"),
      service.InitialManagedOwner(Some("Old Email Recovery")),
      "owner2@r2.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: old_rec_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-old-rec", "owner2@r2.test", t1),
      Some(same_old_rec.ticket),
    )
  assert old_rec_sub != owner2_sub

  // --- 2. Org suspend -> Operator emergency suspend upgrade blocks owner bypasses ---
  let assert Ok(emp) =
    service.provision_employee(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      "emp@r2.test",
      Some("Emp"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-emp-r2", "emp@r2.test", t1),
      Some(emp.ticket),
    )
  let assert Ok(_) =
    service.suspend_managed_account(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      emp_sub,
      "temp_leave",
    )
  // Operator upgrades org suspension -> operator suspension.
  let assert Ok(op_susp) =
    service.operator_emergency_suspend_account(deps, emp_sub, "security_hold")
  assert op_susp.lifecycle
    == account.AccountSuspended(account.BothSuspended(
      org: account.SuspensionDetail(suspended_at: t1, reason: "temp_leave"),
      operator: account.SuspensionDetail(
        suspended_at: t1,
        reason: "security_hold",
      ),
    ))
  // Org owner cannot resume, unlink/rebind, reissue bind invite, or promote role.
  assert service.resume_managed_account(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      emp_sub,
    )
    == Error(service.DomainAccountError(account.CannotResumeOperatorSuspension))
  assert service.unlink_and_reinvite_managed_account(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      emp_sub,
      "emp-new@r2.test",
      "bypass",
      3600,
    )
    == Error(service.DomainAccountError(account.AccountSuspendedByOperator))
  assert service.reissue_managed_bind_invitation(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      emp_sub,
      "emp-new@r2.test",
      3600,
    )
    == Error(service.DomainAccountError(account.AccountSuspendedByOperator))
  assert service.change_member_role(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      emp_sub,
      membership.OrgOwner,
    )
    == Error(service.DomainAccountError(account.AccountSuspendedByOperator))
  // Org owner CAN reclaim the operator-suspended account (e.g. for org dissolution),
  // but operator_hold, org email hold, and global identity quarantine remain intact.
  let assert Ok(reclaimed_emp) =
    service.reclaim_managed_account(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      emp_sub,
    )
  assert account.is_account_terminated(reclaimed_emp)
  assert account.has_operator_suspension(reclaimed_emp)
  assert service.provision_employee(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      "emp@r2.test",
      Some("Emp Dup"),
      membership.OrgMember,
      3600,
    )
    == Error(service.ConflictError("email_held_by_operator_suspension"))
  let assert Ok(emp_rehire) =
    service.provision_employee(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      "emp-rehire@r2.test",
      Some("Emp Rehire"),
      membership.OrgMember,
      3600,
    )
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-emp-r2", "emp-rehire@r2.test", t1),
      Some(emp_rehire.ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("identity_blocked_by_operator"))

  // --- 3. Live pending invitation email collision returns ConflictError (not StorageError) ---
  let assert Ok(_) =
    service.invite_collaborator(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      invitation.InviteDirect,
      membership.OrgMember,
      "pending-dup@r2.test",
      3600,
    )
  assert service.provision_employee(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      "pending-dup@r2.test",
      Some("Dup Emp"),
      membership.OrgMember,
      3600,
    )
    == Error(service.ConflictError("pending_invitation_already_exists"))
  assert service.invite_collaborator(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      invitation.InviteDirect,
      membership.OrgMember,
      "pending-dup@r2.test",
      3600,
    )
    == Error(service.ConflictError("pending_invitation_already_exists"))

  // --- 4. Expired engagement (ends_at <= now, ended_at == None) reports is_active = False ---
  let assert Ok(exp_eng) =
    service.create_engagement(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
      organization.PartnerIndividual,
      "Short Contract",
      Some(ts(1_700_000_200)),
    )
  let t2 = ts(1_700_000_250)
  process.send(set_clock, SetTime(t2))
  let assert Ok(view) =
    service.get_organization_management_view(
      deps,
      diff_owner_sub,
      oid("org-r2-1"),
    )
  let assert Ok(es) =
    list.find(view.engagement_summaries, fn(s) { s.engagement.id == exp_eng.id })
  assert es.engagement.ended_at == None
  assert es.is_active == False
}

pub fn operator_suspension_hardening_test() {
  let conn = start_pg_pool("op_susp_hardening_pg", 4)
  let t0 = ts(1_700_000_000)
  let #(set_clock, clock) = new_fake_clock(t0)
  let deps = make_deps(conn, clock, None)
  let assert Ok(client_a) = mikoshi_kernel.new_client_id("client-hard-a")

  let assert Ok(org_a) =
    service.operator_create_organization(
      deps,
      Some(oid("org-hard-a")),
      "Hard Org A",
      service.InitialManagedOwner(Some("Owner A")),
      "owner-a@hard.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: owner_a_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-hard-owner-a", "owner-a@hard.test", t0),
      Some(org_a.initial_ticket),
    )
  let assert Ok(org_b) =
    service.operator_create_organization(
      deps,
      Some(oid("org-hard-b")),
      "Hard Org B",
      service.InitialManagedOwner(Some("Owner B")),
      "owner-b@hard.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: owner_b_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-hard-owner-b", "owner-b@hard.test", t0),
      Some(org_b.initial_ticket),
    )
  let assert Ok(Nil) =
    service.operator_allow_access_check_client(
      deps,
      client_a,
      oid("org-hard-a"),
    )

  let t1 = ts(1_700_000_010)
  process.send(set_clock, SetTime(t1))

  // --- Case 1: Unlink (rebind) -> Operator Suspend -> Re-provision & Collaborator Invite Blocked ---
  let assert Ok(emp1) =
    service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "emp1@hard.test",
      Some("Emp 1"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp1_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-emp1", "emp1@hard.test", t1),
      Some(emp1.ticket),
    )
  let assert Ok(rebind1) =
    service.unlink_and_reinvite_managed_account(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      emp1_sub,
      "emp1-temp@hard.test",
      "rebind_before_op_suspend",
      3600,
    )
  let assert Ok(_) =
    service.operator_emergency_suspend_account(deps, emp1_sub, "incident_1")

  // Pending bind invitation was auto-revoked on operator suspend.
  let assert Ok(Some(reloaded_rebind_inv)) =
    repo.get_invitation(
      conn,
      port.classify_pg_error,
      rebind1.invitation.id,
      False,
    )
  assert reloaded_rebind_inv.state == invitation.InvitationRevoked(t1)

  // Calling revoke_invitation on an operator-suspended bind target is rejected (403).
  assert service.revoke_invitation(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      rebind1.invitation.id,
    )
    == Error(service.DomainAccountError(account.AccountSuspendedByOperator))

  // Re-provisioning or inviting the same email is blocked (409).
  assert service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "emp1@hard.test",
      Some("Emp 1 New"),
      membership.OrgMember,
      3600,
    )
    == Error(service.ConflictError("email_held_by_operator_suspension"))
  assert service.invite_collaborator(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      invitation.InviteDirect,
      membership.OrgMember,
      "emp1@hard.test",
      3600,
    )
    == Error(service.ConflictError("email_held_by_operator_suspension"))
  // The latest bind_managed rebind email is also held within owning org A only.
  assert service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "emp1-temp@hard.test",
      Some("Emp 1 Temp Dup"),
      membership.OrgMember,
      3600,
    )
    == Error(service.ConflictError("email_held_by_operator_suspension"))
  let assert Ok(org_b_temp_inv) =
    service.invite_collaborator(
      deps,
      owner_b_sub,
      oid("org-hard-b"),
      invitation.InviteDirect,
      membership.OrgMember,
      "emp1-temp@hard.test",
      3600,
    )
  // An unrelated Google identity is NOT blocked in org B by org A's email hold.
  assert result.is_ok(service.resolve_external_login(
    deps,
    make_verified_id("g-unrelated-temp", "emp1-temp@hard.test", t1),
    Some(org_b_temp_inv.ticket),
  ))

  // Quarantined identity (g-emp1) cannot bind a newly provisioned sub_2 OR join org_B.
  let assert Ok(emp1_alt) =
    service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "emp1-alt@hard.test",
      Some("Emp 1 Alt"),
      membership.OrgMember,
      3600,
    )
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-emp1", "emp1-alt@hard.test", t1),
      Some(emp1_alt.ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("identity_blocked_by_operator"))
  let assert Ok(org_b_inv) =
    service.invite_collaborator(
      deps,
      owner_b_sub,
      oid("org-hard-b"),
      invitation.InviteDirect,
      membership.OrgMember,
      "emp1-orgb@hard.test",
      3600,
    )
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-emp1", "emp1-orgb@hard.test", t1),
      Some(org_b_inv.ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("identity_blocked_by_operator"))

  // Operator resume clears quarantine while old rebind ticket remains revoked.
  let assert Ok(_) =
    service.operator_resume_account(deps, emp1_sub, "cleared_1")
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-emp1", "emp1-temp@hard.test", t1),
      Some(rebind1.ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("invitation_unavailable"))
  // Fresh invite now succeeds.
  assert result.is_ok(service.resolve_external_login(
    deps,
    make_verified_id("g-emp1", "emp1-alt@hard.test", t1),
    Some(emp1_alt.ticket),
  ))

  // --- Case 2: Unlink -> Re-bind to sub_2 BEFORE Operator Suspends sub_1 ---
  let assert Ok(emp2) =
    service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "emp2@hard.test",
      Some("Emp 2"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp2_sub1, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-emp2", "emp2@hard.test", t1),
      Some(emp2.ticket),
    )
  let assert Ok(_) =
    service.unlink_and_reinvite_managed_account(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      emp2_sub1,
      "emp2-old@hard.test",
      "rotate",
      3600,
    )
  let assert Ok(emp2_new) =
    service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "emp2-new@hard.test",
      Some("Emp 2 Rebound"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp2_sub2, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-emp2", "emp2-new@hard.test", t1),
      Some(emp2_new.ticket),
    )
  // Attach a second active identity to emp2_sub2 (1 Subject : N ExternalIdentity).
  let assert Ok(second_em) =
    mikoshi_contracts.verified_email("emp2-second@hard.test")
  let assert Ok(Nil) =
    repo.insert_external_identity(
      conn,
      port.classify_pg_error,
      account.ExternalIdentity(
        subject: emp2_sub2,
        provider: "secondary_oidc",
        provider_sub: "sec-emp2",
        email: second_em,
        linked_at: t1,
        last_login_at: t1,
        unlinked_at: None,
        unlink_reason: None,
      ),
    )
  let assert Ok(emp2_second_verified) =
    mikoshi_contracts.new_verified_external_identity(
      provider: "secondary_oidc",
      provider_sub: "sec-emp2",
      email: second_em,
      display_name: Some("Emp 2 Second"),
      given_name: None,
      family_name: None,
      picture_url: None,
      locale: Some("ja"),
      authenticated_at: t1,
      amr: ["ext_oidc"],
      acr: None,
    )
  // Now operator suspends the OLD sub_1; sub_2 must be immediately unusable & locked
  // across ALL active identities (fail-closed).
  let assert Ok(_) =
    service.operator_emergency_suspend_account(deps, emp2_sub1, "incident_2")
  assert service.resolve_external_login(deps, emp2_second_verified, None)
    == Ok(mikoshi_contracts.LoginRejected("identity_blocked_by_operator"))
  assert service.load_active_subject_claims(deps, emp2_sub2)
    == Error(mikoshi_contracts.SubjectInactive)
  assert service.check_access_for_client(
      deps,
      client_a,
      emp2_sub2,
      oid("org-hard-a"),
    )
    == Ok(access.AccessDenied(access.AccountNotUsable))
  assert service.get_actor_summary(deps, emp2_sub2)
    == Error(service.Unauthenticated)
  assert service.unlink_and_reinvite_managed_account(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      emp2_sub2,
      "emp2-escape@hard.test",
      "escape",
      3600,
    )
    == Error(service.DomainAccountError(account.AccountSuspendedByOperator))
  // Effective status in org management view reflects operator quarantine on sub_2.
  let assert Ok(org_view) =
    service.get_organization_management_view(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
    )
  let assert Ok(emp2_summary) =
    list.find(org_view.employee_summaries, fn(s) {
      s.account.subject == emp2_sub2
    })
  assert emp2_summary.effective_status == "suspended_operator"
  // Resuming sub_1 clears the quarantine and restores sub_2 (including second identity login).
  let assert Ok(_) =
    service.operator_resume_account(deps, emp2_sub1, "cleared_2")
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: sec_login_sub, ..)) =
    service.resolve_external_login(deps, emp2_second_verified, None)
  assert sec_login_sub == emp2_sub2
  assert result.is_ok(service.load_active_subject_claims(deps, emp2_sub2))
  assert service.check_access_for_client(
      deps,
      client_a,
      emp2_sub2,
      oid("org-hard-a"),
    )
    == Ok(access.AccessAllowed(membership.OrgMember))

  // --- Case 3: Org-scoped email hold never blocks unrelated orgs (Finding 1) ---
  // Org B has bound employee bob_b and unbound employee pending_b.
  let assert Ok(bob_b) =
    service.provision_employee(
      deps,
      owner_b_sub,
      oid("org-hard-b"),
      "bob-b@hard.test",
      Some("Bob B"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: bob_b_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-bob-b", "bob-b@hard.test", t1),
      Some(bob_b.ticket),
    )
  let assert Ok(pending_b) =
    service.provision_employee(
      deps,
      owner_b_sub,
      oid("org-hard-b"),
      "never@hard.test",
      Some("Pending B"),
      membership.OrgMember,
      3600,
    )
  // Org A creates managed accounts using the same emails, then operator suspends them.
  let assert Ok(fake_bob_a) =
    service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "bob-b@hard.test",
      Some("Fake Bob A"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(_) =
    service.operator_emergency_suspend_account(
      deps,
      fake_bob_a.account.subject,
      "incident_3_bob",
    )
  let assert Ok(never_emp) =
    service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "never@hard.test",
      Some("Never Bound"),
      membership.OrgMember,
      3600,
    )
  let never_sub = never_emp.account.subject
  let assert Ok(_) =
    service.operator_emergency_suspend_account(deps, never_sub, "incident_3")
  // Within owning Org A, both emails are held against re-provision & collaborator invites.
  assert service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "bob-b@hard.test",
      Some("Bob A Dup"),
      membership.OrgMember,
      3600,
    )
    == Error(service.ConflictError("email_held_by_operator_suspension"))
  assert service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "never@hard.test",
      Some("Never Again"),
      membership.OrgMember,
      3600,
    )
    == Error(service.ConflictError("email_held_by_operator_suspension"))
  assert service.invite_collaborator(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      invitation.InviteDirect,
      membership.OrgMember,
      "never@hard.test",
      3600,
    )
    == Error(service.ConflictError("email_held_by_operator_suspension"))
  // Org B's bound employee bob_b can STILL log in normally without interference!
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: bob_b_login_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-bob-b", "bob-b@hard.test", t1),
      None,
    )
  assert bob_b_login_sub == bob_b_sub
  // Org B's unbound employee pending_b can STILL bind with never@hard.test!
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: pending_b_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-never", "never@hard.test", t1),
      Some(pending_b.ticket),
    )
  assert pending_b_sub == pending_b.account.subject
  // Resuming Org A's suspended accounts releases Org A's email holds.
  let assert Ok(_) =
    service.operator_resume_account(
      deps,
      fake_bob_a.account.subject,
      "cleared_3_bob",
    )
  let assert Ok(_) =
    service.operator_resume_account(deps, never_sub, "cleared_3")
  assert result.is_ok(service.invite_collaborator(
    deps,
    owner_a_sub,
    oid("org-hard-a"),
    invitation.InviteDirect,
    membership.OrgMember,
    "never@hard.test",
    3600,
  ))

  // Corrected historical typo invite email must NOT be held even within the owning org.
  let assert Ok(typo_emp) =
    service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "typo-innocent@hard.test",
      Some("Typo Emp"),
      membership.OrgMember,
      3600,
    )
  let t_reissue = ts(1_700_000_011)
  process.send(set_clock, SetTime(t_reissue))
  let assert Ok(_) =
    service.reissue_managed_bind_invitation(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      typo_emp.account.subject,
      "never-latest@hard.test",
      3600,
    )
  let assert Ok(_) =
    service.operator_emergency_suspend_account(
      deps,
      typo_emp.account.subject,
      "incident_3b",
    )
  // Latest email IS held within Org A.
  assert service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "never-latest@hard.test",
      Some("Latest Dup"),
      membership.OrgMember,
      3600,
    )
    == Error(service.ConflictError("email_held_by_operator_suspension"))
  // Superseded typo email is NOT held even within Org A.
  assert result.is_ok(service.provision_employee(
    deps,
    owner_a_sub,
    oid("org-hard-a"),
    "typo-innocent@hard.test",
    Some("Real Typo Owner"),
    membership.OrgMember,
    3600,
  ))
  let assert Ok(_) =
    service.operator_resume_account(
      deps,
      typo_emp.account.subject,
      "cleared_3b",
    )
  process.send(set_clock, SetTime(t1))

  // --- Case 4: Pre-emptive reclaim and withdraw_self followed by operator suspend ---
  let assert Ok(rec_emp) =
    service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "reclaim-me@hard.test",
      Some("Reclaim Me"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: rec_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-reclaim-me", "reclaim-me@hard.test", t1),
      Some(rec_emp.ticket),
    )
  let assert Ok(_) =
    service.reclaim_managed_account(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      rec_sub,
    )
  let assert Ok(rec_held) =
    service.operator_emergency_suspend_account(deps, rec_sub, "post_reclaim")
  assert account.has_operator_suspension(rec_held)
  // Owning org must NOT be able to re-provision the same email while operator_hold is active (Audit #4).
  assert service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "reclaim-me@hard.test",
      Some("Reclaim Dup"),
      membership.OrgMember,
      3600,
    )
    == Error(service.ConflictError("email_held_by_operator_suspension"))
  let assert Ok(org_b_rec_inv) =
    service.invite_collaborator(
      deps,
      owner_b_sub,
      oid("org-hard-b"),
      invitation.InviteDirect,
      membership.OrgMember,
      "reclaim-me@hard.test",
      3600,
    )
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-reclaim-me", "reclaim-me@hard.test", t1),
      Some(org_b_rec_inv.ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("identity_blocked_by_operator"))
  let assert Ok(rec_cleared) =
    service.operator_resume_account(deps, rec_sub, "clear_post_reclaim")
  assert !account.has_operator_suspension(rec_cleared)
  assert account.is_account_terminated(rec_cleared)
  // Once operator hold is lifted on the reclaimed account, owning org can re-provision the email.
  assert result.is_ok(service.provision_employee(
    deps,
    owner_a_sub,
    oid("org-hard-a"),
    "reclaim-me@hard.test",
    Some("Reclaim Rehire"),
    membership.OrgMember,
    3600,
  ))

  let assert Ok(self_inv) =
    service.invite_collaborator(
      deps,
      owner_b_sub,
      oid("org-hard-b"),
      invitation.InviteDirect,
      membership.OrgMember,
      "self-bye@hard.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: self_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-self-bye", "self-bye@hard.test", t1),
      Some(self_inv.ticket),
    )
  let assert Ok(_) = service.withdraw_self(deps, self_sub)
  let assert Ok(self_held) =
    service.operator_emergency_suspend_account(deps, self_sub, "post_withdraw")
  assert account.has_operator_suspension(self_held)
  let assert Ok(org_b_self_inv2) =
    service.invite_collaborator(
      deps,
      owner_b_sub,
      oid("org-hard-b"),
      invitation.InviteDirect,
      membership.OrgMember,
      "self-bye@hard.test",
      3600,
    )
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-self-bye", "self-bye@hard.test", t1),
      Some(org_b_self_inv2.ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("identity_blocked_by_operator"))
  let assert Ok(self_cleared) =
    service.operator_resume_account(deps, self_sub, "clear_post_withdraw")
  assert !account.has_operator_suspension(self_cleared)
  assert account.is_account_terminated(self_cleared)

  // --- Case 5: Orthogonal OrgSuspended + OperatorSuspended ---
  let assert Ok(orth_emp) =
    service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      "orth@hard.test",
      Some("Orth"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: orth_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-orth", "orth@hard.test", t1),
      Some(orth_emp.ticket),
    )
  let assert Ok(_) =
    service.suspend_managed_account(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      orth_sub,
      "org_leave",
    )
  // Operator cannot resume an org-only suspension.
  assert service.operator_resume_account(deps, orth_sub, "mistake")
    == Error(service.DomainAccountError(account.AccountNotSuspendedByOperator))
  let assert Ok(_) =
    service.operator_emergency_suspend_account(deps, orth_sub, "op_hold")
  // Operator resume leaves OrgSuspended intact.
  let assert Ok(after_op_resume) =
    service.operator_resume_account(deps, orth_sub, "op_done")
  assert after_op_resume.lifecycle
    == account.AccountSuspended(
      account.OrgSuspended(account.SuspensionDetail(
        suspended_at: t1,
        reason: "org_leave",
      )),
    )
  assert service.load_active_subject_claims(deps, orth_sub)
    == Error(mikoshi_contracts.SubjectInactive)
  // Org resume finally restores access.
  let assert Ok(after_org_resume) =
    service.resume_managed_account(
      deps,
      owner_a_sub,
      oid("org-hard-a"),
      orth_sub,
    )
  assert after_org_resume.lifecycle == account.AccountActive
  assert result.is_ok(service.load_active_subject_claims(deps, orth_sub))

  // --- Case 6: Reclaiming operator-suspended employees unblocks org dissolution ---
  let assert Ok(org_diss) =
    service.operator_create_organization(
      deps,
      Some(oid("org-hard-diss")),
      "Hard Dissolve Org",
      service.InitialManagedOwner(Some("Diss Owner")),
      "owner@diss.hard.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: diss_owner_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-diss-owner", "owner@diss.hard.test", t1),
      Some(org_diss.initial_ticket),
    )
  let assert Ok(diss_bound) =
    service.provision_employee(
      deps,
      diss_owner_sub,
      oid("org-hard-diss"),
      "bound@diss.hard.test",
      Some("Bound Diss"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: diss_bound_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-diss-bound", "bound@diss.hard.test", t1),
      Some(diss_bound.ticket),
    )
  let assert Ok(diss_unbound) =
    service.provision_employee(
      deps,
      diss_owner_sub,
      oid("org-hard-diss"),
      "unbound@diss.hard.test",
      Some("Unbound Diss"),
      membership.OrgMember,
      3600,
    )
  let diss_unbound_sub = diss_unbound.account.subject
  let assert Ok(_) =
    service.operator_emergency_suspend_account(
      deps,
      diss_bound_sub,
      "diss_bound_hold",
    )
  let assert Ok(_) =
    service.operator_emergency_suspend_account(
      deps,
      diss_unbound_sub,
      "diss_unbound_hold",
    )
  // Dissolution must fail while non-terminated managed employees remain.
  assert service.dissolve_organization(
      deps,
      diss_owner_sub,
      oid("org-hard-diss"),
    )
    == Error(
      service.DomainMembershipError(
        membership.OrganizationHasActiveManagedAccounts(oid("org-hard-diss")),
      ),
    )
  // Reclaim both operator-suspended employees.
  let assert Ok(rec_bound) =
    service.reclaim_managed_account(
      deps,
      diss_owner_sub,
      oid("org-hard-diss"),
      diss_bound_sub,
    )
  assert account.is_account_terminated(rec_bound)
  assert account.has_operator_suspension(rec_bound)
  let assert Ok(rec_unbound) =
    service.reclaim_managed_account(
      deps,
      diss_owner_sub,
      oid("org-hard-diss"),
      diss_unbound_sub,
    )
  assert account.is_account_terminated(rec_unbound)
  assert account.has_operator_suspension(rec_unbound)
  // Management view reports "terminated" for both reclaimed accounts.
  let assert Ok(diss_view) =
    service.get_organization_management_view(
      deps,
      diss_owner_sub,
      oid("org-hard-diss"),
    )
  let assert Ok(bs) =
    list.find(diss_view.employee_summaries, fn(s) {
      s.account.subject == diss_bound_sub
    })
  let assert Ok(us) =
    list.find(diss_view.employee_summaries, fn(s) {
      s.account.subject == diss_unbound_sub
    })
  assert bs.effective_status == "terminated"
  assert us.effective_status == "terminated"
  // Organization dissolution now succeeds.
  assert result.is_ok(service.dissolve_organization(
    deps,
    diss_owner_sub,
    oid("org-hard-diss"),
  ))
  // Even after org dissolution, quarantined identity g-diss-bound stays blocked globally until operator resumes it.
  let assert Ok(org_b_diss_inv) =
    service.invite_collaborator(
      deps,
      owner_b_sub,
      oid("org-hard-b"),
      invitation.InviteDirect,
      membership.OrgMember,
      "diss-bound-try@hard.test",
      3600,
    )
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-diss-bound", "diss-bound-try@hard.test", t1),
      Some(org_b_diss_inv.ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("identity_blocked_by_operator"))
  let assert Ok(_) =
    service.operator_resume_account(deps, diss_bound_sub, "cleared_after_diss")
  assert result.is_ok(service.resolve_external_login(
    deps,
    make_verified_id("g-diss-bound", "diss-bound-try@hard.test", t1),
    Some(org_b_diss_inv.ticket),
  ))
}

pub fn v3_migration_backfills_unlinked_operator_suspended_identities_test() {
  let conn = start_pg_pool("v3_backfill_pg", 4)
  let t0 = ts(1_700_000_000)
  let #(_set_clock, clock) = new_fake_clock(t0)
  let deps = make_deps(conn, clock, None)

  let assert Ok(org) =
    service.operator_create_organization(
      deps,
      Some(oid("org-v3-bf")),
      "V3 Backfill Org",
      service.InitialManagedOwner(Some("Owner BF")),
      "owner@v3bf.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: owner_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-v3-owner", "owner@v3bf.test", t0),
      Some(org.initial_ticket),
    )
  let assert Ok(emp) =
    service.provision_employee(
      deps,
      owner_sub,
      oid("org-v3-bf"),
      "legacy@v2.test",
      Some("Legacy Emp"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-v2-legacy", "legacy@v2.test", t0),
      Some(emp.ticket),
    )
  let assert Ok(rebind) =
    service.unlink_and_reinvite_managed_account(
      deps,
      owner_sub,
      oid("org-v3-bf"),
      emp_sub,
      "legacy-rebind@v2.test",
      "unlink_in_v2",
      3600,
    )
  let assert Ok(_) =
    service.operator_emergency_suspend_account(deps, emp_sub, "v2_op_suspend")

  // Simulate pre-v3 database state (no mitama_operator_identity_blocks,
  // unrevoked bind_managed invitation, operator_suspended_* not yet backfilled).
  let assert Ok(_) =
    pog.query("DROP TABLE mitama_operator_identity_blocks") |> pog.execute(conn)
  let assert Ok(_) =
    pog.query(
      "ALTER TABLE mitama_accounts DROP CONSTRAINT IF EXISTS mitama_accounts_status_chk",
    )
    |> pog.execute(conn)
  let assert Ok(_) =
    pog.query(
      "UPDATE mitama_accounts SET operator_suspended_at = NULL, operator_suspension_reason = NULL WHERE subject = $1",
    )
    |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(emp_sub)))
    |> pog.execute(conn)
  let assert Ok(_) =
    pog.query(
      "UPDATE mitama_invitations SET state = 'pending', resolved_at = NULL WHERE id = $1",
    )
    |> pog.parameter(
      pog.text(mitama_account.invitation_id_to_string(rebind.invitation.id)),
    )
    |> pog.execute(conn)
  let assert Ok(_) =
    pog.query("DELETE FROM mitama_schema_migrations WHERE version = 3")
    |> pog.execute(conn)

  // Re-run Migration v3.
  let assert Ok(Nil) = schema.migrate(conn)

  // 1) Historical unlinked identity g-v2-legacy MUST be quarantined even under a different email.
  let assert Ok(emp_new) =
    service.provision_employee(
      deps,
      owner_sub,
      oid("org-v3-bf"),
      "legacy-different@v2.test",
      Some("Legacy Reissued"),
      membership.OrgMember,
      3600,
    )
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-v2-legacy", "legacy-different@v2.test", t0),
      Some(emp_new.ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("identity_blocked_by_operator"))

  // 2) Lingering pending bind_managed invitation MUST be revoked by Migration v3.
  let assert Ok(Some(reloaded_inv)) =
    repo.get_invitation(
      conn,
      port.classify_pg_error,
      rebind.invitation.id,
      False,
    )
  assert reloaded_inv.state == invitation.InvitationRevoked(t0)
}

fn drain_revoked_subjects(
  box: process.Subject(#(mikoshi_kernel.Subject, mikoshi_kernel.Timestamp)),
  acc: List(mikoshi_kernel.Subject),
) -> List(mikoshi_kernel.Subject) {
  case process.receive(box, within: 0) {
    Ok(#(s, _)) -> drain_revoked_subjects(box, [s, ..acc])
    Error(Nil) -> acc
  }
}

pub fn organization_lifecycle_suspend_resume_and_operator_dissolve_test() {
  let conn = start_pg_pool("org_lifecycle", 4)
  let t0 = ts(1_700_010_000)
  let t1 = ts(1_700_010_100)
  let t2 = ts(1_700_010_200)
  let t3 = ts(1_700_010_300)
  let t4 = ts(1_700_010_400)
  let #(clk_actor, clock) = new_fake_clock(t0)
  let revoked_box = process.new_subject()
  let deps = make_deps(conn, clock, Some(revoked_box))

  // Create Org X (target), Org A (host partner), Org B (isolated org), Org Solo (LastOwner test).
  let assert Ok(org_x) =
    service.operator_create_organization(
      deps,
      Some(oid("org-lc-x")),
      "Org X",
      service.InitialManagedOwner(Some("Owner X")),
      "owner-x@lcx.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: owner_x_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-lc-owner-x", "owner-x@lcx.test", t0),
      Some(org_x.initial_ticket),
    )

  let assert Ok(org_a) =
    service.operator_create_organization(
      deps,
      Some(oid("org-lc-a")),
      "Org A",
      service.InitialManagedOwner(Some("Owner A")),
      "owner-a@lca.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: owner_a_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-lc-owner-a", "owner-a@lca.test", t0),
      Some(org_a.initial_ticket),
    )

  let assert Ok(org_b) =
    service.operator_create_organization(
      deps,
      Some(oid("org-lc-b")),
      "Org B",
      service.InitialDirectOwner,
      "alice-self@personal.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: alice_self_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-lc-alice", "alice-self@personal.test", t0),
      Some(org_b.initial_ticket),
    )

  let assert Ok(org_solo) =
    service.operator_create_organization(
      deps,
      Some(oid("org-lc-solo")),
      "Org Solo",
      service.InitialDirectOwner,
      "alice-self@personal.test",
      3600,
    )
  let assert Ok(_) =
    service.accept_invitation_authenticated(
      deps,
      alice_self_sub,
      org_solo.initial_ticket,
    )

  // Add a second Direct owner to Org B so LastOwner check hits suspended Org Solo.
  let assert Ok(carol_b_inv) =
    service.invite_collaborator(
      deps,
      alice_self_sub,
      oid("org-lc-b"),
      invitation.InviteDirect,
      membership.OrgOwner,
      "carol-b@personal.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: _carol_b_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-lc-carol", "carol-b@personal.test", t0),
      Some(carol_b_inv.ticket),
    )

  // Invite alice_self as SelfOwned Direct co-owner of Org X.
  let assert Ok(alice_x_inv) =
    service.invite_collaborator(
      deps,
      owner_x_sub,
      oid("org-lc-x"),
      invitation.InviteDirect,
      membership.OrgOwner,
      "alice-self@personal.test",
      3600,
    )
  let assert Ok(_) =
    service.accept_invitation_authenticated(
      deps,
      alice_self_sub,
      alice_x_inv.ticket,
    )

  // Provision managed employees in Org X: active, org-suspended, operator-suspended, unbound.
  let assert Ok(emp_active_prov) =
    service.provision_employee(
      deps,
      owner_x_sub,
      oid("org-lc-x"),
      "active@lcx.test",
      Some("Emp Active"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp_active_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-lc-emp-active", "active@lcx.test", t0),
      Some(emp_active_prov.ticket),
    )

  let assert Ok(emp_org_susp_prov) =
    service.provision_employee(
      deps,
      owner_x_sub,
      oid("org-lc-x"),
      "orgsusp@lcx.test",
      Some("Emp OrgSusp"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp_org_susp_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-lc-emp-orgsusp", "orgsusp@lcx.test", t0),
      Some(emp_org_susp_prov.ticket),
    )

  let assert Ok(emp_op_susp_prov) =
    service.provision_employee(
      deps,
      owner_x_sub,
      oid("org-lc-x"),
      "opsusp@lcx.test",
      Some("Emp OpSusp"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp_op_susp_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-lc-emp-opsusp", "opsusp@lcx.test", t0),
      Some(emp_op_susp_prov.ticket),
    )

  let assert Ok(emp_unbound_prov) =
    service.provision_employee(
      deps,
      owner_x_sub,
      oid("org-lc-x"),
      "unbound@lcx.test",
      Some("Emp Unbound"),
      membership.OrgMember,
      3600,
    )
  let emp_unbound_sub = emp_unbound_prov.account.subject

  // Host Org A creates PartnerOrg(org-lc-x) engagement; emp_active joins, and a pending invite remains.
  let assert Ok(eng_ax) =
    service.create_engagement(
      deps,
      owner_a_sub,
      oid("org-lc-a"),
      organization.PartnerOrg(oid("org-lc-x")),
      "Partner A-X",
      None,
    )
  let assert Ok(eng_inv_active) =
    service.invite_collaborator(
      deps,
      owner_a_sub,
      oid("org-lc-a"),
      invitation.InviteUnderEngagement(eng_ax.id),
      membership.OrgMember,
      "active@lcx.test",
      3600,
    )
  let assert Ok(_) =
    service.accept_invitation_authenticated(
      deps,
      emp_active_sub,
      eng_inv_active.ticket,
    )
  let assert Ok(eng_inv_pending) =
    service.invite_collaborator(
      deps,
      owner_a_sub,
      oid("org-lc-a"),
      invitation.InviteUnderEngagement(eng_ax.id),
      membership.OrgMember,
      "pending-partner@lcx.test",
      3600,
    )

  // Allow access checks on Org X, Org A, and Org B.
  let assert Ok(Nil) =
    service.operator_allow_access_check_client(
      deps,
      cid("cc-lc"),
      oid("org-lc-x"),
    )
  let assert Ok(Nil) =
    service.operator_allow_access_check_client(
      deps,
      cid("cc-lc"),
      oid("org-lc-a"),
    )
  let assert Ok(Nil) =
    service.operator_allow_access_check_client(
      deps,
      cid("cc-lc"),
      oid("org-lc-b"),
    )

  // Apply individual suspensions on emp_org_susp and emp_op_susp before org suspend.
  let assert Ok(_) =
    service.suspend_managed_account(
      deps,
      owner_x_sub,
      oid("org-lc-x"),
      emp_org_susp_sub,
      "individual_org_leave",
    )
  let assert Ok(_) =
    service.operator_emergency_suspend_account(
      deps,
      emp_op_susp_sub,
      "individual_op_hold",
    )
  let _ = drain_revoked_subjects(revoked_box, [])

  // --- Phase 1: Operator suspends Org X and Org Solo ---
  actor.send(clk_actor, SetTime(t1))
  let assert Ok(susp_outcome) =
    service.operator_suspend_organization(
      deps,
      oid("org-lc-x"),
      "compliance_hold",
    )
  assert susp_outcome.revoked_managed_subjects_count == 5
  assert susp_outcome.organization.lifecycle
    == organization.OrganizationSuspended(
      suspended_at: t1,
      reason: "compliance_hold",
    )
  let revoked_on_susp = drain_revoked_subjects(revoked_box, [])
  assert list.length(revoked_on_susp) == 5
  assert list.contains(revoked_on_susp, owner_x_sub)
  assert list.contains(revoked_on_susp, emp_active_sub)
  assert list.contains(revoked_on_susp, emp_org_susp_sub)
  assert list.contains(revoked_on_susp, emp_op_susp_sub)
  assert list.contains(revoked_on_susp, emp_unbound_sub)
  assert !list.contains(revoked_on_susp, alice_self_sub)

  let assert Ok(_) =
    service.operator_suspend_organization(deps, oid("org-lc-solo"), "solo_hold")

  // emp_active fails login, claims, actor summary, and check_access on both Org X and Org A.
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-lc-emp-active", "active@lcx.test", t1),
      None,
    )
    == Ok(mikoshi_contracts.LoginRejected("owning_organization_not_active"))
  assert service.load_active_subject_claims(deps, emp_active_sub)
    == Error(mikoshi_contracts.SubjectInactive)
  assert service.get_actor_summary(deps, emp_active_sub)
    == Error(service.Unauthenticated)
  assert service.check_access_for_client(
      deps,
      cid("cc-lc"),
      emp_active_sub,
      oid("org-lc-x"),
    )
    == Ok(access.AccessDenied(access.OrganizationSuspended))
  assert service.check_access_for_client(
      deps,
      cid("cc-lc"),
      emp_active_sub,
      oid("org-lc-a"),
    )
    == Ok(access.AccessDenied(access.AccountNotUsable))

  // Unbound employee's bind_managed ticket fails inspection and login.
  assert service.inspect_onboarding_ticket(deps, emp_unbound_prov.ticket)
    == Error(service.TicketUnavailable("invitation_unavailable"))
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-lc-unbound", "unbound@lcx.test", t1),
      Some(emp_unbound_prov.ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("organization_not_active"))

  // Pending partner engagement invite fails inspection, login, and new issuance.
  assert service.inspect_onboarding_ticket(deps, eng_inv_pending.ticket)
    == Error(service.TicketUnavailable("partner_organization_not_active"))
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-lc-pending-partner", "pending-partner@lcx.test", t1),
      Some(eng_inv_pending.ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("engagement_not_active"))
  assert service.invite_collaborator(
      deps,
      owner_a_sub,
      oid("org-lc-a"),
      invitation.InviteUnderEngagement(eng_ax.id),
      membership.OrgMember,
      "new-partner@lcx.test",
      3600,
    )
    == Error(service.ConflictError("partner_organization_not_active"))

  // alice_self (SelfOwned) remains usable on Org B, blocked on Org X, and protected by LastOwner on Org Solo.
  assert result.is_ok(service.load_active_subject_claims(deps, alice_self_sub))
  assert service.check_access_for_client(
      deps,
      cid("cc-lc"),
      alice_self_sub,
      oid("org-lc-b"),
    )
    == Ok(access.AccessAllowed(membership.OrgOwner))
  assert service.check_access_for_client(
      deps,
      cid("cc-lc"),
      alice_self_sub,
      oid("org-lc-x"),
    )
    == Ok(access.AccessDenied(access.OrganizationSuspended))
  let assert Ok(alice_summary) = service.get_actor_summary(deps, alice_self_sub)
  let assert Ok(alice_x_mem) =
    list.find(alice_summary.memberships, fn(m) { m.org_id == oid("org-lc-x") })
  assert alice_x_mem.org_suspended == True
  assert alice_x_mem.org_dissolved == False
  assert alice_x_mem.org_status == "suspended"

  // High #1 regression: owner_x (OwnedByOrg(org-lc-x)) must NOT count as usable while org-lc-x is suspended.
  let assert Ok(x_owner_snaps) =
    repo.load_owner_snapshots(conn, port.classify_pg_error, oid("org-lc-x"))
  assert membership.count_usable_owners(x_owner_snaps) == 1

  // Medium #5 regression: Host Org A's engagement with suspended Org X reports partner_suspended=true, is_expired=false.
  let assert Ok(a_view) =
    service.get_organization_management_view(deps, owner_a_sub, oid("org-lc-a"))
  let assert Ok(eng_ax_sum) =
    list.find(a_view.engagement_summaries, fn(es) {
      es.engagement.id == eng_ax.id
    })
  assert eng_ax_sum.is_active == False
  assert eng_ax_sum.is_expired == False
  assert eng_ax_sum.partner_suspended == True

  // Mutations on suspended Org X fail with OrganizationIsSuspended.
  assert service.provision_employee(
      deps,
      alice_self_sub,
      oid("org-lc-x"),
      "blocked@lcx.test",
      Some("Blocked"),
      membership.OrgMember,
      3600,
    )
    == Error(service.DomainOrgError(organization.OrganizationIsSuspended))
  assert service.dissolve_organization(deps, alice_self_sub, oid("org-lc-x"))
    == Error(service.DomainOrgError(organization.OrganizationIsSuspended))
  assert service.withdraw_self(deps, alice_self_sub)
    == Error(service.LastOwnerProtected(oid("org-lc-solo")))

  // Resume on active Org B fails with OrganizationNotSuspended.
  assert service.operator_resume_organization(deps, oid("org-lc-b"), "mistake")
    == Error(service.DomainOrgError(organization.OrganizationNotSuspended))

  // --- Phase 2: Operator resumes Org X ---
  actor.send(clk_actor, SetTime(t2))
  let assert Ok(resumed_x) =
    service.operator_resume_organization(deps, oid("org-lc-x"), "hold_cleared")
  assert resumed_x.lifecycle == organization.OrganizationActive

  // emp_active can log in again and access both Org X and Host Org A (eng_ax stayed unended).
  assert result.is_ok(service.resolve_external_login(
    deps,
    make_verified_id("g-lc-emp-active", "active@lcx.test", t2),
    None,
  ))
  assert service.check_access_for_client(
      deps,
      cid("cc-lc"),
      emp_active_sub,
      oid("org-lc-x"),
    )
    == Ok(access.AccessAllowed(membership.OrgMember))
  assert service.check_access_for_client(
      deps,
      cid("cc-lc"),
      emp_active_sub,
      oid("org-lc-a"),
    )
    == Ok(access.AccessAllowed(membership.OrgMember))

  // Individual suspensions remain intact after org resume.
  let assert Ok(Some(reloaded_org_susp)) =
    repo.get_account(conn, port.classify_pg_error, emp_org_susp_sub, False)
  assert reloaded_org_susp.lifecycle
    == account.AccountSuspended(
      account.OrgSuspended(account.SuspensionDetail(
        suspended_at: t0,
        reason: "individual_org_leave",
      )),
    )
  let assert Ok(Some(reloaded_op_susp)) =
    repo.get_account(conn, port.classify_pg_error, emp_op_susp_sub, False)
  assert account.has_operator_suspension(reloaded_op_susp)
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-lc-emp-opsusp", "opsusp@lcx.test", t2),
      None,
    )
    == Ok(mikoshi_contracts.LoginRejected("identity_blocked_by_operator"))

  // --- Phase 3: Re-suspend and operator-dissolve Org X ---
  actor.send(clk_actor, SetTime(t3))
  let assert Ok(_) =
    service.operator_suspend_organization(deps, oid("org-lc-x"), "re_suspend")
  actor.send(clk_actor, SetTime(t4))
  let assert Ok(diss_outcome) =
    service.operator_dissolve_organization(
      deps,
      oid("org-lc-x"),
      "forced_closure",
    )
  assert diss_outcome.organization.lifecycle
    == organization.OrganizationDissolved(
      dissolved_at: t4,
      kind: organization.DissolvedByOperator(reason: "forced_closure"),
    )
  assert diss_outcome.reclaimed_managed_accounts_count == 5
  assert diss_outcome.ended_partner_engagements_count == 1

  // All managed accounts are reclaimed; emp_op_susp preserves operator_hold.
  let assert Ok(Some(term_active)) =
    repo.get_account(conn, port.classify_pg_error, emp_active_sub, False)
  assert term_active.lifecycle
    == account.AccountTerminated(
      terminated_at: t4,
      kind: account.ReclaimedByOrg,
      operator_hold: None,
    )
  let assert Ok(Some(term_op)) =
    repo.get_account(conn, port.classify_pg_error, emp_op_susp_sub, False)
  assert account.is_account_terminated(term_op)
  assert account.has_operator_suspension(term_op)

  // Engagement eng_ax is permanently ended and all Org X memberships are ended.
  let assert Ok(Some(reloaded_eng_ax)) =
    repo.get_engagement(conn, port.classify_pg_error, eng_ax.id, False)
  assert reloaded_eng_ax.ended_at == Some(t4)
  let assert Ok(remaining_mems_x) =
    repo.list_active_memberships_by_org(
      conn,
      port.classify_pg_error,
      oid("org-lc-x"),
      False,
    )
  assert remaining_mems_x == []

  // emp_op_susp's Google identity remains globally blocked, while emp_active's can join Org B as a new SelfOwned subject.
  let assert Ok(inv_b_opsusp) =
    service.invite_collaborator(
      deps,
      alice_self_sub,
      oid("org-lc-b"),
      invitation.InviteDirect,
      membership.OrgMember,
      "opsusp-retry@personal.test",
      3600,
    )
  assert service.resolve_external_login(
      deps,
      make_verified_id("g-lc-emp-opsusp", "opsusp-retry@personal.test", t4),
      Some(inv_b_opsusp.ticket),
    )
    == Ok(mikoshi_contracts.LoginRejected("identity_blocked_by_operator"))

  let assert Ok(inv_b_active) =
    service.invite_collaborator(
      deps,
      alice_self_sub,
      oid("org-lc-b"),
      invitation.InviteDirect,
      membership.OrgMember,
      "active-new@personal.test",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: new_self_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-lc-emp-active", "active-new@personal.test", t4),
      Some(inv_b_active.ticket),
    )
  assert new_self_sub != emp_active_sub

  // alice_self remains usable and owns Org B.
  assert result.is_ok(service.load_active_subject_claims(deps, alice_self_sub))
  assert service.check_access_for_client(
      deps,
      cid("cc-lc"),
      alice_self_sub,
      oid("org-lc-b"),
    )
    == Ok(access.AccessAllowed(membership.OrgOwner))
}

pub fn migration_v5_indexes_and_metrics_counters_test() {
  let conn = start_pg_pool("v5_metrics", 2)
  let t0 = ts(1_700_050_000)

  let assert Ok(st) = schema.migration_status(conn)
  assert st.current_version == 5
  assert st.target_version == 5
  assert st.pending_versions == []
  assert list.contains(st.applied_versions, 5)

  let assert Ok(idx_res) =
    pog.query(
      "SELECT indexname FROM pg_indexes WHERE tablename = 'mitama_audit_events' ORDER BY indexname",
    )
    |> pog.returning({
      use name <- decode.field(0, decode.string)
      decode.success(name)
    })
    |> pog.execute(conn)
  assert list.contains(idx_res.rows, "mitama_audit_events_org_id_idx")
  assert list.contains(idx_res.rows, "mitama_audit_events_target_sub_idx")
  assert list.contains(idx_res.rows, "mitama_audit_events_action_id_idx")

  let assert Ok(m_handle) = metrics.start_unsupervised()
  let base_deps = make_deps(conn, port.fixed_clock(t0), None)
  let deps = service.MitamaDeps(..base_deps, metrics: Some(m_handle))

  let assert Ok(org) =
    service.operator_create_organization(
      deps,
      Some(oid("org-m1")),
      "Metrics Corp",
      service.InitialManagedOwner(Some("Owner M1")),
      "owner@m1.example",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: owner_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-m1-owner", "owner@m1.example", t0),
      Some(org.initial_ticket),
    )
  // Uninvited login rejected.
  let assert Ok(mikoshi_contracts.LoginRejected(_)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-m1-stranger", "stranger@unknown.example", t0),
      None,
    )

  // Domain error (LastOwnerProtected) must NOT increment deactivation error counter.
  assert service.suspend_managed_account(
      deps,
      owner_sub,
      oid("org-m1"),
      owner_sub,
      "self_lockout",
    )
    == Error(service.LastOwnerProtected(oid("org-m1")))

  let assert Ok(emp) =
    service.provision_employee(
      deps,
      owner_sub,
      oid("org-m1"),
      "emp@m1.example",
      Some("Emp M1"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-m1-emp", "emp@m1.example", t0),
      Some(emp.ticket),
    )
  let assert Ok(_) =
    service.suspend_managed_account(
      deps,
      owner_sub,
      oid("org-m1"),
      emp_sub,
      "leave",
    )

  // check_access: unauthorized client, allowed, denied.
  assert service.check_access_for_client(
      deps,
      cid("cc-m1"),
      owner_sub,
      oid("org-m1"),
    )
    == Error(service.ClientNotAuthorizedForOrg)
  let assert Ok(Nil) =
    service.operator_allow_access_check_client(
      deps,
      cid("cc-m1"),
      oid("org-m1"),
    )
  assert service.check_access_for_client(
      deps,
      cid("cc-m1"),
      owner_sub,
      oid("org-m1"),
    )
    == Ok(access.AccessAllowed(membership.OrgOwner))
  assert service.check_access_for_client(
      deps,
      cid("cc-m1"),
      emp_sub,
      oid("org-m1"),
    )
    == Ok(access.AccessDenied(access.AccountNotUsable))

  let prom = metrics.render_prometheus(m_handle)
  assert string.contains(
    prom,
    "mitama_login_resolutions_total{outcome=\"allowed\"} 2",
  )
  assert string.contains(
    prom,
    "mitama_login_resolutions_total{outcome=\"rejected\"} 1",
  )
  assert string.contains(
    prom,
    "mitama_deactivations_total{kind=\"account_suspend\",outcome=\"ok\"} 1",
  )
  assert string.contains(
    prom,
    "mitama_deactivations_total{kind=\"account_suspend\",outcome=\"error\"} 0",
  )
  assert string.contains(
    prom,
    "mitama_access_checks_total{outcome=\"allowed\"} 1",
  )
  assert string.contains(
    prom,
    "mitama_access_checks_total{outcome=\"denied\"} 1",
  )
  assert string.contains(
    prom,
    "mitama_access_checks_total{outcome=\"unauthorized_client\"} 1",
  )
  assert string.contains(
    prom,
    "mitama_access_checks_total{outcome=\"error\"} 0",
  )
  // High-cardinality identifiers must never appear in metrics output.
  assert !string.contains(prom, "org-m1")
  assert !string.contains(prom, "owner@m1.example")
  assert !string.contains(prom, mikoshi_kernel.subject_to_string(owner_sub))
}

pub fn operator_read_apis_filter_paginate_and_inspect_test() {
  let conn = start_pg_pool("op_reads", 2)
  let t0 = ts(1_700_060_000)
  let t1 = ts(1_700_060_100)
  let t2 = ts(1_700_060_200)
  let #(clk_actor, clock) = new_fake_clock(t0)
  let deps = make_deps(conn, clock, None)

  let assert Ok(org_a) =
    service.operator_create_organization(
      deps,
      Some(oid("org-r-a")),
      "Read Corp A",
      service.InitialManagedOwner(Some("Owner A")),
      "owner@ra.example",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: owner_a_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-ra-owner", "owner@ra.example", t0),
      Some(org_a.initial_ticket),
    )
  let assert Ok(_org_b) =
    service.operator_create_organization(
      deps,
      Some(oid("org-r-b")),
      "Read Corp B",
      service.InitialManagedOwner(Some("Owner B")),
      "owner@rb.example",
      3600,
    )
  let assert Ok(_org_c) =
    service.operator_create_organization(
      deps,
      Some(oid("org-r-c")),
      "Read Corp C",
      service.InitialManagedOwner(Some("Owner C")),
      "owner@rc.example",
      3600,
    )

  // Allow check_access client on org-r-a, create engagement + pending invite.
  let assert Ok(Nil) =
    service.operator_allow_access_check_client(
      deps,
      cid("cc-reader"),
      oid("org-r-a"),
    )
  let assert Ok(emp) =
    service.provision_employee(
      deps,
      owner_a_sub,
      oid("org-r-a"),
      "emp@ra.example",
      Some("Emp A"),
      membership.OrgMember,
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp_sub, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-ra-emp", "emp@ra.example", t0),
      Some(emp.ticket),
    )
  // Unlink & rebind so emp_sub has both a historical unlinked identity and a new active identity.
  actor.send(clk_actor, SetTime(t1))
  let assert Ok(rebind) =
    service.unlink_and_reinvite_managed_account(
      deps,
      owner_a_sub,
      oid("org-r-a"),
      emp_sub,
      "emp-new@ra.example",
      "google_recreate",
      3600,
    )
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: emp_sub2, ..)) =
    service.resolve_external_login(
      deps,
      make_verified_id("g-ra-emp-new", "emp-new@ra.example", t1),
      Some(rebind.ticket),
    )
  assert emp_sub2 == emp_sub

  let assert Ok(_eng) =
    service.create_engagement(
      deps,
      owner_a_sub,
      oid("org-r-a"),
      organization.PartnerIndividual,
      "Audit Contractor",
      None,
    )
  let assert Ok(_inv) =
    service.invite_collaborator(
      deps,
      owner_a_sub,
      oid("org-r-a"),
      invitation.InviteDirect,
      membership.OrgMember,
      "pending@personal.example",
      3600,
    )

  // Emergency-suspend emp_sub, suspend org-r-b, dissolve org-r-c.
  actor.send(clk_actor, SetTime(t2))
  let assert Ok(_) =
    service.operator_emergency_suspend_account(deps, emp_sub, "compromise")
  let assert Ok(_) =
    service.operator_suspend_organization(deps, oid("org-r-b"), "billing")
  let assert Ok(_) =
    service.operator_dissolve_organization(deps, oid("org-r-c"), "shutdown")

  // operator_list_organizations: invalid status, pagination, status filters.
  assert service.operator_list_organizations(deps, Some("bogus"), None, 10)
    == Error(service.InvalidInput("invalid_status_filter"))
  assert service.operator_list_organizations(deps, None, None, 0)
    == Error(service.InvalidInput("invalid_limit"))
  let assert Ok(p1) = service.operator_list_organizations(deps, None, None, 2)
  assert list.map(p1.organizations, fn(o) { o.id })
    == [
      oid("org-r-a"),
      oid("org-r-b"),
    ]
  assert p1.next_after == Some(oid("org-r-b"))
  let assert Ok(p2) =
    service.operator_list_organizations(deps, None, p1.next_after, 2)
  assert list.map(p2.organizations, fn(o) { o.id }) == [oid("org-r-c")]
  assert p2.next_after == None

  let assert Ok(active_only) =
    service.operator_list_organizations(deps, Some("active"), None, 10)
  assert list.map(active_only.organizations, fn(o) { o.id }) == [oid("org-r-a")]
  let assert Ok(susp_only) =
    service.operator_list_organizations(deps, Some("suspended"), None, 10)
  assert list.map(susp_only.organizations, fn(o) { o.id }) == [oid("org-r-b")]
  let assert Ok(diss_only) =
    service.operator_list_organizations(deps, Some("dissolved"), None, 10)
  assert list.map(diss_only.organizations, fn(o) { o.id }) == [oid("org-r-c")]

  // operator_get_organization: missing -> 404, existing -> full detail.
  assert service.operator_get_organization(deps, oid("org-does-not-exist"))
    == Error(service.EntityNotFound("organization_not_found"))
  let assert Ok(org_a_det) =
    service.operator_get_organization(deps, oid("org-r-a"))
  assert org_a_det.access_check_clients == ["cc-reader"]
  assert list.length(org_a_det.summary.employee_summaries) == 2
  assert list.length(org_a_det.summary.engagement_summaries) == 1
  assert list.length(org_a_det.summary.pending_invitations) == 1

  // operator_get_account: missing -> 404, emp_sub -> active + unlinked blocked identities.
  let assert Ok(missing_sub) = mikoshi_kernel.new_subject("sub-does-not-exist")
  assert service.operator_get_account(deps, missing_sub)
    == Error(service.EntityNotFound("account_not_found"))
  let assert Ok(acc_det) = service.operator_get_account(deps, emp_sub)
  assert acc_det.has_operator_suspension == True
  assert acc_det.effective_status == "suspended_operator"
  assert list.length(acc_det.identities) == 2
  assert list.all(acc_det.identities, fn(iv) { iv.is_operator_blocked })
  assert list.any(acc_det.identities, fn(iv) {
    option.is_some(iv.identity.unlinked_at)
  })
  assert list.any(acc_det.identities, fn(iv) {
    option.is_none(iv.identity.unlinked_at)
  })

  // Dissolve org-r-a and confirm terminated account retains operator_hold.
  let assert Ok(_) =
    service.operator_dissolve_organization(deps, oid("org-r-a"), "closure")
  let assert Ok(acc_after_diss) = service.operator_get_account(deps, emp_sub)
  assert acc_after_diss.effective_status == "terminated"
  assert acc_after_diss.has_operator_suspension == True

  // operator_list_audit_events: filters + descending keyset pagination.
  let assert Ok(ev_p1) =
    service.operator_list_audit_events(
      deps,
      Some(oid("org-r-a")),
      None,
      None,
      None,
      3,
    )
  assert list.length(ev_p1.events) == 3
  assert option.is_some(ev_p1.next_before_id)
  let assert Ok(ev_p2) =
    service.operator_list_audit_events(
      deps,
      Some(oid("org-r-a")),
      None,
      None,
      ev_p1.next_before_id,
      3,
    )
  assert ev_p2.events != []
  let ids_p1 = list.map(ev_p1.events, fn(e) { e.id })
  let ids_p2 = list.map(ev_p2.events, fn(e) { e.id })
  let assert Ok(min_p1) = list.last(ids_p1)
  let assert Ok(max_p2) = list.first(ids_p2)
  assert max_p2 < min_p1

  let assert Ok(ev_sub) =
    service.operator_list_audit_events(
      deps,
      None,
      Some(emp_sub),
      None,
      None,
      50,
    )
  assert list.all(ev_sub.events, fn(e) { e.target_subject == Some(emp_sub) })
  let assert Ok(ev_act) =
    service.operator_list_audit_events(
      deps,
      Some(oid("org-r-b")),
      None,
      Some("organization.operator_suspended"),
      None,
      10,
    )
  assert list.length(ev_act.events) == 1
  assert ev_act.next_before_id == None
  assert service.operator_list_audit_events(
      deps,
      None,
      None,
      None,
      Some(9_223_372_036_854_775_808),
      10,
    )
    == Error(service.InvalidInput("invalid_before_id"))
}

fn make_secondary_id(
  provider_sub: String,
  authenticated_at: mikoshi_kernel.Timestamp,
) -> mikoshi_contracts.VerifiedExternalIdentity {
  let assert Ok(id) =
    mikoshi_contracts.new_verified_external_identity(
      provider: "secondary_idp",
      provider_sub: provider_sub,
      email: mikoshi_contracts.no_asserted_email(),
      display_name: None,
      given_name: None,
      family_name: None,
      picture_url: None,
      locale: None,
      authenticated_at: authenticated_at,
      amr: ["fed"],
      acr: None,
    )
  id
}

pub fn multi_identity_link_unlink_claims_and_deactivation_test() {
  let conn = start_pg_pool("multi_identity", 2)
  let t1 = ts(1_760_000_000)
  let t2 = ts(1_760_000_100)
  let t3 = ts(1_760_000_200)
  let #(clk_actor, clock) = new_fake_clock(t1)
  let revoked_box = process.new_subject()
  let deps = make_deps(conn, clock, Some(revoked_box))

  // Create org with managed owner.
  let assert Ok(created) =
    service.operator_create_organization(
      deps,
      Some(oid("org-mi")),
      "Multi Identity Corp",
      service.InitialManagedOwner(Some("Owner MI")),
      "owner@mi.example",
      3600,
    )
  let assert Some(owner_sub) = created.initial_owner_subject
  let owner_google = make_verified_id("g-mi-owner", "owner@mi.example", t1)
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: s_o, ..)) =
    service.resolve_external_login(
      deps,
      owner_google,
      Some(created.initial_ticket),
    )
  assert s_o == owner_sub

  // Unlinking the sole corporate Google identity fails with ManagedAccountCannotUnlinkEmailIdentity.
  let assert Ok(summary0) = service.get_actor_summary(deps, owner_sub)
  assert list.length(summary0.identity_summaries) == 1
  let assert [google_row] = summary0.identity_summaries
  assert service.unlink_own_external_identity(deps, owner_sub, google_row.id)
    == Error(service.DomainAccountError(
      account.ManagedAccountCannotUnlinkEmailIdentity,
    ))
  assert drain_revoked_subjects(revoked_box, []) == []

  // Link email-less secondary identity onto managed owner.
  let sec_owner = make_secondary_id("sec-owner-1", t2)
  actor.send(clk_actor, SetTime(t2))
  let assert Ok(sec_row) =
    service.link_external_identity_authenticated(deps, owner_sub, sec_owner)
  assert sec_row.identity.provider == "secondary_idp"
  assert sec_row.identity.provider_sub == "sec-owner-1"

  // Duplicate link of same secondary identity is rejected.
  assert service.link_external_identity_authenticated(
      deps,
      owner_sub,
      sec_owner,
    )
    == Error(service.ConflictError("identity_already_linked"))

  // Secondary identity login succeeds and preserves sibling Google VerifiedEmail in ClaimMaterial.
  let assert Ok(mikoshi_contracts.LoginAllowed(
    subject: s_sec,
    claim_material: sec_claims,
  )) = service.resolve_external_login(deps, sec_owner, None)
  assert s_sec == owner_sub
  let sec_dict = mikoshi_contracts.claim_material_claims(sec_claims)
  assert dict.get(sec_dict, "email")
    == Ok(mikoshi_contracts.StringClaim("owner@mi.example"))
  assert dict.get(sec_dict, "email_verified")
    == Ok(mikoshi_contracts.BoolClaim(True))

  let assert Ok(loaded_claims) =
    service.load_active_subject_claims(deps, owner_sub)
  let loaded_dict = mikoshi_contracts.claim_material_claims(loaded_claims)
  assert dict.get(loaded_dict, "email")
    == Ok(mikoshi_contracts.StringClaim("owner@mi.example"))

  // Managed owner still cannot unlink their corporate Google email identity.
  assert service.unlink_own_external_identity(deps, owner_sub, google_row.id)
    == Error(service.DomainAccountError(
      account.ManagedAccountCannotUnlinkEmailIdentity,
    ))
  assert drain_revoked_subjects(revoked_box, []) == []

  // Self-service unlink of secondary identity succeeds and revokes sessions/grants at t2.
  let assert Ok(unlinked_sec) =
    service.unlink_own_external_identity(deps, owner_sub, sec_row.id)
  assert process.receive(revoked_box, within: 0) == Ok(#(owner_sub, t2))
  assert process.receive(revoked_box, within: 0) == Error(Nil)
  assert unlinked_sec.provider == "secondary_idp"
  assert unlinked_sec.provider_sub == "sec-owner-1"
  let assert Ok(mikoshi_contracts.LoginRejected(_)) =
    service.resolve_external_login(deps, sec_owner, None)
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: s_g2, ..)) =
    service.resolve_external_login(deps, owner_google, None)
  assert s_g2 == owner_sub

  // Self-owned external collaborator: link secondary identity, cannot unlink sole verified-email Google identity.
  let assert Ok(inv) =
    service.invite_collaborator(
      deps,
      owner_sub,
      oid("org-mi"),
      invitation.InviteDirect,
      membership.OrgMember,
      "collab@personal.example",
      3600,
    )
  let collab_google =
    make_verified_id("g-mi-collab", "collab@personal.example", t2)
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: collab_sub, ..)) =
    service.resolve_external_login(deps, collab_google, Some(inv.ticket))
  let assert Ok(collab_sum0) = service.get_actor_summary(deps, collab_sub)
  let assert [collab_g_row] = collab_sum0.identity_summaries
  assert service.unlink_own_external_identity(deps, collab_sub, collab_g_row.id)
    == Error(service.DomainAccountError(account.CannotUnlinkLastIdentity))
  assert drain_revoked_subjects(revoked_box, []) == []

  let collab_sec = make_secondary_id("sec-collab-1", t2)
  let assert Ok(collab_sec_row) =
    service.link_external_identity_authenticated(deps, collab_sub, collab_sec)
  // Even with secondary identity linked, SelfOwned cannot unlink sole verified-email Google identity.
  assert service.unlink_own_external_identity(deps, collab_sub, collab_g_row.id)
    == Error(service.DomainAccountError(
      account.CannotUnlinkLastVerifiedEmailIdentity,
    ))
  assert drain_revoked_subjects(revoked_box, []) == []
  // Linking a second verified-email Google identity allows unlinking the first verified-email identity.
  let collab_google2 =
    make_verified_id("g-mi-collab-2", "collab2@personal.example", t2)
  let assert Ok(collab_g2_row) =
    service.link_external_identity_authenticated(
      deps,
      collab_sub,
      collab_google2,
    )
  let assert Ok(_) =
    service.unlink_own_external_identity(deps, collab_sub, collab_g_row.id)
  assert process.receive(revoked_box, within: 0) == Ok(#(collab_sub, t2))
  assert process.receive(revoked_box, within: 0) == Error(Nil)
  let assert Ok(_) =
    service.unlink_own_external_identity(deps, collab_sub, collab_sec_row.id)
  assert process.receive(revoked_box, within: 0) == Ok(#(collab_sub, t2))
  assert process.receive(revoked_box, within: 0) == Error(Nil)
  assert service.unlink_own_external_identity(
      deps,
      collab_sub,
      collab_g2_row.id,
    )
    == Error(service.DomainAccountError(account.CannotUnlinkLastIdentity))
  assert drain_revoked_subjects(revoked_box, []) == []

  // Re-link secondary identity on owner, verify operator emergency suspend blocks BOTH Google and secondary.
  actor.send(clk_actor, SetTime(t3))
  let sec_owner2 = make_secondary_id("sec-owner-2", t3)
  let assert Ok(_) =
    service.link_external_identity_authenticated(deps, owner_sub, sec_owner2)
  let assert Ok(_) =
    service.operator_emergency_suspend_account(deps, owner_sub, "incident")
  let assert Ok(mikoshi_contracts.LoginRejected(_)) =
    service.resolve_external_login(deps, owner_google, None)
  let assert Ok(mikoshi_contracts.LoginRejected(_)) =
    service.resolve_external_login(deps, sec_owner2, None)

  // Provision employee, bind Google + secondary, then unlink_and_reinvite unlinks BOTH.
  let assert Ok(_) = service.operator_resume_account(deps, owner_sub, "cleared")
  let assert Ok(emp) =
    service.provision_employee(
      deps,
      owner_sub,
      oid("org-mi"),
      "emp@mi.example",
      Some("Emp MI"),
      membership.OrgMember,
      3600,
    )
  let emp_sub = emp.account.subject
  let emp_google = make_verified_id("g-mi-emp", "emp@mi.example", t3)
  let assert Ok(mikoshi_contracts.LoginAllowed(subject: s_e, ..)) =
    service.resolve_external_login(deps, emp_google, Some(emp.ticket))
  assert s_e == emp_sub
  let emp_sec = make_secondary_id("sec-emp-1", t3)
  let assert Ok(_) =
    service.link_external_identity_authenticated(deps, emp_sub, emp_sec)
  let assert Ok(_) =
    service.unlink_and_reinvite_managed_account(
      deps,
      owner_sub,
      oid("org-mi"),
      emp_sub,
      "emp2@mi.example",
      "device_lost",
      3600,
    )
  assert service.get_actor_summary(deps, emp_sub)
    == Error(service.Unauthenticated)
  let assert Ok(emp_op_after) = service.operator_get_account(deps, emp_sub)
  assert list.all(emp_op_after.identities, fn(iv) {
    option.is_some(iv.identity.unlinked_at)
  })
  assert list.length(emp_op_after.identities) == 2
  let assert Ok(mikoshi_contracts.LoginRejected(_)) =
    service.resolve_external_login(deps, emp_google, None)
  let assert Ok(mikoshi_contracts.LoginRejected(_)) =
    service.resolve_external_login(deps, emp_sec, None)

  // Reclaim also unlinks all identities including secondary on a fresh employee.
  let assert Ok(emp2) =
    service.provision_employee(
      deps,
      owner_sub,
      oid("org-mi"),
      "emp3@mi.example",
      Some("Emp 3"),
      membership.OrgMember,
      3600,
    )
  let emp2_sub = emp2.account.subject
  let emp2_google = make_verified_id("g-mi-emp2", "emp3@mi.example", t3)
  let assert Ok(_) =
    service.resolve_external_login(deps, emp2_google, Some(emp2.ticket))
  let emp2_sec = make_secondary_id("sec-emp-2", t3)
  let assert Ok(_) =
    service.link_external_identity_authenticated(deps, emp2_sub, emp2_sec)
  let assert Ok(_) =
    service.reclaim_managed_account(deps, owner_sub, oid("org-mi"), emp2_sub)
  let assert Ok(mikoshi_contracts.LoginRejected(_)) =
    service.resolve_external_login(deps, emp2_google, None)
  let assert Ok(mikoshi_contracts.LoginRejected(_)) =
    service.resolve_external_login(deps, emp2_sec, None)
}
