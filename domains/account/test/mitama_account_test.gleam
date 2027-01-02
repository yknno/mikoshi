import gleam/dict
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleeunit
import mikoshi_contracts
import mikoshi_kernel
import mikoshi_kernel/credential
import mitama_account
import mitama_account/access
import mitama_account/account
import mitama_account/claims_projection
import mitama_account/invitation
import mitama_account/login_resolution
import mitama_account/membership
import mitama_account/organization

pub fn main() -> Nil {
  gleeunit.main()
}

fn ts(sec: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(sec)
  t
}

fn oid(raw: String) -> mitama_account.OrgId {
  let assert Ok(id) = mitama_account.new_org_id(raw)
  id
}

fn eid(raw: String) -> mitama_account.EngagementId {
  let assert Ok(id) = mitama_account.new_engagement_id(raw)
  id
}

fn iid(raw: String) -> mitama_account.InvitationId {
  let assert Ok(id) = mitama_account.new_invitation_id(raw)
  id
}

fn sub(raw: String) -> mikoshi_kernel.Subject {
  let assert Ok(s) = mikoshi_kernel.new_subject(raw)
  s
}

fn hash(fill: Int) -> mikoshi_kernel.TokenHash {
  let assert Ok(h) =
    mikoshi_kernel.token_hash_from_bytes(<<
      fill, fill, fill, fill, fill, fill, fill, fill, fill, fill, fill, fill,
      fill, fill, fill, fill, fill, fill, fill, fill, fill, fill, fill, fill,
      fill, fill, fill, fill, fill, fill, fill, fill,
    >>)
  h
}

fn make_verified_identity(
  provider_sub: String,
  email: mikoshi_contracts.AssertedEmail,
  at: mikoshi_kernel.Timestamp,
) -> mikoshi_contracts.VerifiedExternalIdentity {
  let assert Ok(id) =
    mikoshi_contracts.new_verified_external_identity(
      provider: "google",
      provider_sub: provider_sub,
      email: email,
      display_name: Some("Alice Example"),
      given_name: Some("Alice"),
      family_name: Some("Example"),
      picture_url: Some("https://example.com/alice.png"),
      locale: Some("ja"),
      authenticated_at: at,
      amr: ["ext_oidc"],
      acr: None,
    )
  id
}

pub fn usability_and_deactivation_receipt_test() {
  let org_id = oid("org-a")
  let t0 = ts(1_700_000_000)
  let acc =
    account.create_managed_account(sub("u-emp-1"), org_id, Some("Emp 1"), t0)

  // Unlinked active employee is NOT usable.
  assert !account.is_usable_account(acc, [])

  let assert Ok(email) = mikoshi_contracts.verified_email("emp1@acme.test")
  let ext =
    account.link_external_identity(
      acc.subject,
      make_verified_identity("g-sub-1", email, t0),
      t0,
    )
  assert account.is_usable_account(acc, [ext])

  // Suspend produces opaque pending deactivation requiring receipt.
  let assert Ok(pending_suspend) =
    account.suspend_account(
      acc,
      "leave_of_absence",
      account.SuspendedByOrg,
      ts(1_700_000_100),
    )
  let receipt = account.acknowledge_subject_revocation(pending_suspend)
  let assert Ok(finalized_suspend) =
    account.finalize_deactivation(pending_suspend, receipt)
  assert !finalized_suspend.should_end_all_memberships
  assert !account.is_usable_account(finalized_suspend.account, [ext])

  // Wrong receipt (wrong subject) is rejected.
  let assert Ok(other_pending) =
    account.suspend_account(
      account.create_managed_account(sub("u-other"), org_id, None, t0),
      "test",
      account.SuspendedByOrg,
      ts(1_700_000_100),
    )
  let other_receipt = account.acknowledge_subject_revocation(other_pending)
  assert account.finalize_deactivation(pending_suspend, other_receipt)
    == Error(account.InvalidDeactivationReceipt)

  // Wrong receipt (same subject & timestamp, different action) is rejected.
  let assert Ok(unlink_same_ts) =
    account.unlink_managed_account_identities(
      acc,
      org_id,
      [ext],
      "test",
      ts(1_700_000_100),
    )
  let unlink_receipt = account.acknowledge_subject_revocation(unlink_same_ts)
  assert account.finalize_deactivation(pending_suspend, unlink_receipt)
    == Error(account.InvalidDeactivationReceipt)

  // Identity belonging to another subject does not make an unlinked account usable.
  let other_ext =
    account.link_external_identity(
      sub("u-other"),
      make_verified_identity("g-sub-other", email, t0),
      t0,
    )
  assert !account.is_usable_account(acc, [other_ext])

  // merge_profile_from_identity only advances updated_at when a field changes.
  let same_profile =
    account.merge_profile_from_identity(
      account.profile_from_identity(
        make_verified_identity("g-sub-1", email, t0),
        t0,
      ),
      make_verified_identity("g-sub-1", email, ts(1_700_000_500)),
      ts(1_700_000_500),
    )
  assert same_profile.updated_at == t0

  // Resume restores usability when active identity remains.
  let assert Ok(resumed) =
    account.resume_managed_account(finalized_suspend.account, org_id)
  assert account.is_usable_account(resumed, [ext])

  // Unlink removes active identity and marks account unusable.
  let assert Ok(pending_unlink) =
    account.unlink_managed_account_identities(
      resumed,
      org_id,
      [ext],
      "google_recreate",
      ts(1_700_000_200),
    )
  let assert Ok(finalized_unlink) =
    account.finalize_deactivation(
      pending_unlink,
      account.acknowledge_subject_revocation(pending_unlink),
    )
  assert !account.is_usable_account(
    finalized_unlink.account,
    finalized_unlink.unlinked_identities,
  )

  // Foreign org cannot reclaim or resume.
  assert account.resume_managed_account(finalized_suspend.account, oid("org-b"))
    == Error(account.AccountNotManagedByOrg)
  assert account.reclaim_managed_account(resumed, oid("org-b"), [ext], t0)
    == Error(account.AccountNotManagedByOrg)

  // Reclaim terminates account, unlinks identities, and closes all memberships.
  let assert Ok(pending_reclaim) =
    account.reclaim_managed_account(resumed, org_id, [ext], ts(1_700_000_300))
  let assert Ok(finalized_reclaim) =
    account.finalize_deactivation(
      pending_reclaim,
      account.acknowledge_subject_revocation(pending_reclaim),
    )
  assert finalized_reclaim.should_end_all_memberships
  assert account.is_account_terminated(finalized_reclaim.account)
  assert account.resume_managed_account(finalized_reclaim.account, org_id)
    == Error(account.AccountAlreadyTerminated)
}

pub fn last_owner_and_org_owner_eligibility_test() {
  let t0 = ts(1_700_000_000)
  let assert Ok(org_a) =
    organization.create_organization(oid("org-a"), "Acme", t0)
  let assert Ok(org_x) =
    organization.create_organization(oid("org-x"), "Partner X", t0)
  let assert Ok(eng) =
    organization.create_engagement(
      eid("eng-1"),
      org_a,
      organization.PartnerOrg(org_x.id),
      "Audit contract",
      Some(ts(1_700_010_000)),
      t0,
    )

  let assert Ok(em1) = mikoshi_contracts.verified_email("o1@acme.test")
  let assert Ok(em2) = mikoshi_contracts.verified_email("o2@acme.test")
  let assert Ok(emx) = mikoshi_contracts.verified_email("x1@partner.test")
  let o1 = account.create_managed_account(sub("o1"), org_a.id, None, t0)
  let o1_id =
    account.link_external_identity(
      o1.subject,
      make_verified_identity("s1", em1, t0),
      t0,
    )
  let o2 = account.create_managed_account(sub("o2"), org_a.id, None, t0)
  let o2_id =
    account.link_external_identity(
      o2.subject,
      make_verified_identity("s2", em2, t0),
      t0,
    )
  let x1 = account.create_managed_account(sub("x1"), org_x.id, None, t0)
  let _x1_id =
    account.link_external_identity(
      x1.subject,
      make_verified_identity("sx", emx, t0),
      t0,
    )

  // Invariant 3: cannot hold HomeMembership in non-owning org.
  assert membership.create_home_membership(org_a, x1, membership.OrgMember, t0)
    == Error(membership.InvalidHomeMembershipOwnership)

  // Invariant 5: cannot make UnderEngagement collaborator an OrgOwner.
  assert membership.create_engagement_membership(
      org_a,
      eng,
      x1,
      membership.OrgOwner,
      t0,
    )
    == Error(membership.IneligibleOrgOwner)

  let assert Ok(m_o1) =
    membership.create_home_membership(org_a, o1, membership.OrgOwner, t0)
  let assert Ok(m_o2) =
    membership.create_home_membership(org_a, o2, membership.OrgOwner, t0)

  // Cannot leave or revoke HomeMembership.
  assert membership.leave_organization(
      org_a,
      m_o1,
      [
        membership.OwnerSnapshot(m_o1, o1, [o1_id]),
        membership.OwnerSnapshot(m_o2, o2, [o2_id]),
      ],
      ts(1_700_000_010),
    )
    == Error(membership.CannotLeaveHomeMembership)

  // Single usable owner cannot be demoted (LastOwner protection).
  let single = [membership.OwnerSnapshot(m_o1, o1, [o1_id])]
  assert membership.change_role(org_a, m_o1, o1, membership.OrgMember, single)
    == Error(membership.LastOwnerProtection(org_a.id))

  // Two usable owners: demoting one succeeds.
  let two = [
    membership.OwnerSnapshot(m_o1, o1, [o1_id]),
    membership.OwnerSnapshot(m_o2, o2, [o2_id]),
  ]
  let assert Ok(demoted) =
    membership.change_role(org_a, m_o1, o1, membership.OrgMember, two)
  assert demoted.role == membership.OrgMember

  // Dissolution rejects demoted (non-OrgOwner) caller and foreign memberships.
  assert membership.dissolve_organization(
      org: org_a,
      acting_owner_membership: demoted,
      acting_owner_account: o1,
      acting_owner_identities: [o1_id],
      other_managed_accounts_non_terminated: 0,
      active_memberships: [m_o1],
      active_engagements: [eng],
      now: ts(1_700_000_500),
    )
    == Error(membership.IneligibleOrgOwner)

  let assert Ok(foreign_mem) =
    membership.create_home_membership(org_x, x1, membership.OrgOwner, t0)
  assert membership.dissolve_organization(
      org: org_a,
      acting_owner_membership: m_o1,
      acting_owner_account: o1,
      acting_owner_identities: [o1_id],
      other_managed_accounts_non_terminated: 0,
      active_memberships: [foreign_mem],
      active_engagements: [eng],
      now: ts(1_700_000_500),
    )
    == Error(membership.EngagementOrgMismatch)

  // Dissolution blocked while another managed account remains non-terminated.
  assert membership.dissolve_organization(
      org: org_a,
      acting_owner_membership: m_o1,
      acting_owner_account: o1,
      acting_owner_identities: [o1_id],
      other_managed_accounts_non_terminated: 1,
      active_memberships: [m_o1, m_o2],
      active_engagements: [eng],
      now: ts(1_700_000_500),
    )
    == Error(membership.OrganizationHasActiveManagedAccounts(org_a.id))

  // Dissolution succeeds once other managed accounts are reclaimed.
  let assert Ok(outcome) =
    membership.dissolve_organization(
      org: org_a,
      acting_owner_membership: m_o1,
      acting_owner_account: o1,
      acting_owner_identities: [o1_id],
      other_managed_accounts_non_terminated: 0,
      active_memberships: [m_o1],
      active_engagements: [eng],
      now: ts(1_700_000_500),
    )
  assert !organization.is_organization_active(outcome.organization)
  assert option.is_some(outcome.final_owner_deactivation)
  assert list.length(outcome.ended_memberships) == 1
  assert list.length(outcome.ended_engagements) == 1
}

pub fn check_access_lazy_expiry_test() {
  let t0 = ts(1_700_000_000)
  let t_end = ts(1_700_001_000)
  let assert Ok(org_a) =
    organization.create_organization(oid("org-a"), "Acme", t0)
  let assert Ok(org_x) =
    organization.create_organization(oid("org-x"), "Partner X", t0)
  let assert Ok(eng) =
    organization.create_engagement(
      eid("eng-1"),
      org_a,
      organization.PartnerOrg(org_x.id),
      "Consulting",
      Some(t_end),
      t0,
    )
  let assert Ok(em) = mikoshi_contracts.verified_email("x@partner.test")
  let x1 = account.create_managed_account(sub("x1"), org_x.id, None, t0)
  let x1_id =
    account.link_external_identity(
      x1.subject,
      make_verified_identity("sx", em, t0),
      t0,
    )
  let assert Ok(mem) =
    membership.create_engagement_membership(
      org_a,
      eng,
      x1,
      membership.OrgMember,
      t0,
    )

  assert access.check_access(x1, [x1_id], org_a, Some(mem), Some(eng), t0)
    == access.AccessAllowed(membership.OrgMember)
  assert access.check_access(x1, [x1_id], org_a, Some(mem), Some(eng), t_end)
    == access.AccessDenied(access.EngagementInactiveOrMissing)
  assert access.check_access(x1, [], org_a, Some(mem), Some(eng), t0)
    == access.AccessDenied(access.AccountNotUsable)
  let assert Ok(ended_eng) = organization.end_engagement(eng, ts(1_700_000_100))
  assert access.check_access(
      x1,
      [x1_id],
      org_a,
      Some(mem),
      Some(ended_eng),
      ts(1_700_000_200),
    )
    == access.AccessDenied(access.EngagementInactiveOrMissing)
}

pub fn login_resolution_and_asserted_email_enforcement_test() {
  let t0 = ts(1_700_000_000)
  let assert Ok(org_a) =
    organization.create_organization(oid("org-a"), "Acme", t0)
  let assert Ok(org_x) =
    organization.create_organization(oid("org-x"), "Partner X", t0)
  let assert Ok(eng_org) =
    organization.create_engagement(
      eid("eng-org"),
      org_a,
      organization.PartnerOrg(org_x.id),
      "Org contract",
      None,
      t0,
    )
  let assert Ok(eng_ind) =
    organization.create_engagement(
      eid("eng-ind"),
      org_a,
      organization.PartnerIndividual,
      "Auditor",
      None,
      t0,
    )

  let assert Ok(v_emp) = mikoshi_contracts.verified_email("EMP@Acme.Test")
  let assert Ok(uv_emp) = mikoshi_contracts.unverified_email("emp@acme.test")
  let emp = account.create_managed_account(sub("emp-1"), org_a.id, None, t0)
  let assert Ok(bind_inv) =
    invitation.create_bind_managed_invitation(
      id: iid("inv-emp"),
      org: org_a,
      target_account: emp,
      email: "emp@acme.test",
      token_hash: hash(1),
      expires_at: ts(1_700_003_600),
      invited_by: None,
      created_at: t0,
    )

  // Uninvited unbound identity is rejected (no implicit JIT account creation).
  assert login_resolution.resolve_login(
      make_verified_identity("sub-new", v_emp, t0),
      login_resolution.UninvitedLogin(bound: None),
      t0,
    )
    == login_resolution.RejectLogin("unregistered_identity")

  // UnverifiedEmail is rejected on BindManagedAccount.
  assert login_resolution.resolve_login(
      make_verified_identity("sub-emp", uv_emp, t0),
      login_resolution.BindManagedLogin(
        invitation: bind_inv,
        org: org_a,
        target_account: emp,
        bound: None,
      ),
      t0,
    )
    == login_resolution.RejectLogin("email_not_verified")

  // VerifiedEmail binds managed account and accepts invitation.
  let assert login_resolution.AllowBindManagedAccount(
    account: _,
    linked_identity: emp_ext,
    accepted_invitation: acc_inv,
  ) =
    login_resolution.resolve_login(
      make_verified_identity("sub-emp", v_emp, t0),
      login_resolution.BindManagedLogin(
        invitation: bind_inv,
        org: org_a,
        target_account: emp,
        bound: None,
      ),
      ts(1_700_000_010),
    )
  assert emp_ext.provider_sub == "sub-emp"
  assert acc_inv.state
    == invitation.InvitationAccepted(emp.subject, ts(1_700_000_010))

  // Identity already bound to another account cannot hijack BindManagedAccount.
  let other_self =
    account.create_self_owned_account(
      sub("self-1"),
      make_verified_identity("sub-emp", v_emp, t0),
      t0,
    )
  assert login_resolution.resolve_login(
      make_verified_identity("sub-emp", v_emp, t0),
      login_resolution.BindManagedLogin(
        invitation: bind_inv,
        org: org_a,
        target_account: emp,
        bound: Some(#(other_self, emp_ext)),
      ),
      ts(1_700_000_010),
    )
    == login_resolution.RejectLogin("identity_already_bound_to_other_account")

  // PartnerOrg engagement rejects unbound identity (partner must bind managed account first).
  let assert Ok(org_join_inv) =
    invitation.create_join_organization_invitation(
      id: iid("inv-partner"),
      org: org_a,
      basis: invitation.InviteUnderEngagement(eng_org.id),
      engagement_opt: Some(eng_org),
      role: membership.OrgMember,
      email: "x@partner.test",
      token_hash: hash(2),
      expires_at: ts(1_700_003_600),
      invited_by: None,
      created_at: t0,
    )
  let assert Ok(v_partner) = mikoshi_contracts.verified_email("x@partner.test")
  assert login_resolution.resolve_login(
      make_verified_identity("sub-x", v_partner, t0),
      login_resolution.JoinOrgLogin(
        invitation: org_join_inv,
        org: org_a,
        engagement_opt: Some(eng_org),
        bound: None,
        existing_membership_opt: None,
        current_owners: [],
        new_subject: sub("unused"),
      ),
      ts(1_700_000_010),
    )
    == login_resolution.RejectLogin("managed_partner_account_required")

  // PartnerIndividual engagement creates new SelfOwned account atomically.
  let assert Ok(ind_join_inv) =
    invitation.create_join_organization_invitation(
      id: iid("inv-auditor"),
      org: org_a,
      basis: invitation.InviteUnderEngagement(eng_ind.id),
      engagement_opt: Some(eng_ind),
      role: membership.OrgMember,
      email: "auditor@gmail.com",
      token_hash: hash(3),
      expires_at: ts(1_700_003_600),
      invited_by: None,
      created_at: t0,
    )
  let assert Ok(v_aud) = mikoshi_contracts.verified_email("auditor@gmail.com")
  let assert login_resolution.AllowJoinWithNewSelfAccount(
    new_account: aud_acc,
    linked_identity: aud_ext,
    new_membership: aud_mem,
    accepted_invitation: _,
  ) =
    login_resolution.resolve_login(
      make_verified_identity("sub-aud", v_aud, t0),
      login_resolution.JoinOrgLogin(
        invitation: ind_join_inv,
        org: org_a,
        engagement_opt: Some(eng_ind),
        bound: None,
        existing_membership_opt: None,
        current_owners: [],
        new_subject: sub("aud-1"),
      ),
      ts(1_700_000_010),
    )
  assert aud_acc.ownership == account.SelfOwned
  assert aud_mem.basis == membership.UnderEngagement(eng_ind.id)

  // LastOwner protection prevents JoinOrgLogin from replacing the sole OrgOwner with OrgMember.
  let assert Ok(direct_owner_mem) =
    membership.create_direct_membership(org_a, aud_acc, membership.OrgOwner, t0)
  let assert Ok(demote_inv) =
    invitation.create_join_organization_invitation(
      id: iid("inv-demote"),
      org: org_a,
      basis: invitation.InviteDirect,
      engagement_opt: None,
      role: membership.OrgMember,
      email: "auditor@gmail.com",
      token_hash: hash(4),
      expires_at: ts(1_700_003_600),
      invited_by: None,
      created_at: t0,
    )
  assert login_resolution.resolve_login(
      make_verified_identity("sub-aud", v_aud, t0),
      login_resolution.JoinOrgLogin(
        invitation: demote_inv,
        org: org_a,
        engagement_opt: None,
        bound: Some(#(aud_acc, aud_ext)),
        existing_membership_opt: Some(direct_owner_mem),
        current_owners: [
          membership.OwnerSnapshot(direct_owner_mem, aud_acc, [aud_ext]),
        ],
        new_subject: sub("unused-2"),
      ),
      ts(1_700_000_010),
    )
    == login_resolution.RejectLogin("last_owner_protection")

  // AuthCeremonySpec projection uses OnboardingTicket and exposes zero org internals.
  let assert Ok(tid) = mikoshi_kernel.new_onboarding_ticket_id("inv-auditor")
  let assert Ok(ticket) = credential.new_onboarding_ticket(tid, "ticket-secret")
  let assert Ok(spec) =
    invitation.to_auth_ceremony_spec(
      inv: ind_join_inv,
      org: org_a,
      engagement_opt: Some(eng_ind),
      ticket: ticket,
      now: ts(1_700_000_010),
    )
  assert spec.notice == mikoshi_contracts.OrganizationJoinNotice("Acme")
  assert spec.allowed_methods == [mikoshi_contracts.ExternalOidc("google")]
}

pub fn claims_projection_emits_only_standard_non_null_oidc_claims_test() {
  let t0 = ts(1_700_000_000)
  let assert Ok(uv) = mikoshi_contracts.unverified_email("unv@example.com")
  let assert Ok(ve) = mikoshi_contracts.verified_email("alice@example.com")
  let acc_uv =
    account.create_self_owned_account(
      sub("u-uv"),
      make_verified_identity("sub-uv", uv, t0),
      t0,
    )
  let id_uv =
    account.link_external_identity(
      acc_uv.subject,
      make_verified_identity("sub-uv", uv, t0),
      t0,
    )
  let assert Ok(mat_uv) =
    claims_projection.project_oidc_claims(acc_uv, [id_uv], Some(id_uv))
  let claims_uv = mikoshi_contracts.claim_material_claims(mat_uv)
  assert !dict.has_key(claims_uv, "email")
  assert !dict.has_key(claims_uv, "email_verified")
  assert !dict.has_key(claims_uv, "hd")
  assert dict.get(claims_uv, "name")
    == Ok(mikoshi_contracts.StringClaim("Alice Example"))

  let acc_ve =
    account.create_self_owned_account(
      sub("u-ve"),
      make_verified_identity("sub-ve", ve, t0),
      t0,
    )
  let id_ve =
    account.link_external_identity(
      acc_ve.subject,
      make_verified_identity("sub-ve", ve, t0),
      t0,
    )
  let assert Ok(mat_ve) =
    claims_projection.project_oidc_claims(acc_ve, [id_ve], Some(id_ve))
  let claims_ve = mikoshi_contracts.claim_material_claims(mat_ve)
  assert dict.get(claims_ve, "email")
    == Ok(mikoshi_contracts.StringClaim("alice@example.com"))
  assert dict.get(claims_ve, "email_verified")
    == Ok(mikoshi_contracts.BoolClaim(True))
  assert list.all(dict.keys(claims_ve), is_standard_oidc_claim)
  assert list.all(dict.values(claims_ve), fn(v) {
    v != mikoshi_contracts.NullClaim
  })

  // When no explicit preferred identity is supplied, prefer the highest last_login_at.
  let assert Ok(ve_new) =
    mikoshi_contracts.verified_email("alice.new@example.com")
  let id_old =
    account.link_external_identity(
      acc_ve.subject,
      make_verified_identity("sub-old", ve, t0),
      t0,
    )
  let id_new =
    account.link_external_identity(
      acc_ve.subject,
      make_verified_identity("sub-new", ve_new, ts(1_700_000_200)),
      ts(1_700_000_200),
    )
  let assert Ok(mat_latest) =
    claims_projection.project_oidc_claims(acc_ve, [id_old, id_new], None)
  assert dict.get(mikoshi_contracts.claim_material_claims(mat_latest), "email")
    == Ok(mikoshi_contracts.StringClaim("alice.new@example.com"))
}

fn is_standard_oidc_claim(key: String) -> Bool {
  case key {
    "name"
    | "given_name"
    | "family_name"
    | "middle_name"
    | "nickname"
    | "preferred_username"
    | "profile"
    | "picture"
    | "website"
    | "gender"
    | "birthdate"
    | "zoneinfo"
    | "locale"
    | "updated_at"
    | "email"
    | "email_verified"
    | "address"
    | "phone_number"
    | "phone_number_verified" -> True
    _ -> False
  }
}

/// Deterministic pseudo-random state-machine test asserting core domain
/// invariants over 120 transitions (unique active `(provider, provider_sub)`,
/// immutable ownership, `Home` ownership alignment, `OrgOwner` eligibility,
/// and `LastOwner` preservation).
pub fn randomized_invariant_sequence_test() {
  let t0 = ts(1_700_000_000)
  let assert Ok(org) =
    organization.create_organization(oid("org-inv"), "Invariant Corp", t0)
  let owner1 = account.create_managed_account(sub("s-0"), org.id, None, t0)
  let assert Ok(em0) = mikoshi_contracts.verified_email("s0@inv.test")
  let id0 =
    account.link_external_identity(
      owner1.subject,
      make_verified_identity("ext-0", em0, t0),
      t0,
    )
  let assert Ok(m0) =
    membership.create_home_membership(org, owner1, membership.OrgOwner, t0)

  let final =
    run_steps(
      step: 1,
      max_steps: 120,
      seed: 42,
      org: org,
      accounts: [owner1],
      identities: [id0],
      memberships: [m0],
    )
  assert_all_invariants(final.0, final.1, final.2, final.3)
}

fn run_steps(
  step step: Int,
  max_steps max_steps: Int,
  seed seed: Int,
  org org: organization.Organization,
  accounts accounts: List(account.Account),
  identities identities: List(account.ExternalIdentity),
  memberships memberships: List(membership.Membership),
) -> #(
  organization.Organization,
  List(account.Account),
  List(account.ExternalIdentity),
  List(membership.Membership),
) {
  assert_all_invariants(org, accounts, identities, memberships)
  case step > max_steps {
    True -> #(org, accounts, identities, memberships)
    False -> {
      let now = ts(1_700_000_000 + step)
      let next_seed = int.bitwise_and(seed * 1_103_515_245 + 12_345, 0x7FFFFFFF)
      let op = next_seed % 5
      let #(next_accs, next_ids, next_mems) = case op {
        0 -> {
          // Add managed employee with HomeMembership and active identity.
          let sid = "s-" <> int.to_string(step)
          let acc = account.create_managed_account(sub(sid), org.id, None, now)
          let assert Ok(em) =
            mikoshi_contracts.verified_email(sid <> "@inv.test")
          let id =
            account.link_external_identity(
              acc.subject,
              make_verified_identity("ext-" <> int.to_string(step), em, now),
              now,
            )
          let role = case next_seed % 2 == 0 {
            True -> membership.OrgOwner
            False -> membership.OrgMember
          }
          let assert Ok(mem) =
            membership.create_home_membership(org, acc, role, now)
          #([acc, ..accounts], [id, ..identities], [mem, ..memberships])
        }
        1 -> {
          // Try demoting a selected owner; LastOwner must hold.
          let owners = owner_snapshots(accounts, identities, memberships)
          let target_idx = next_seed % int.max(1, list.length(memberships))
          let next_mems =
            list.index_map(memberships, fn(m, i) {
              case i == target_idx {
                False -> m
                True ->
                  case list.find(accounts, fn(a) { a.subject == m.subject }) {
                    Error(Nil) -> m
                    Ok(a) ->
                      case
                        membership.change_role(
                          org,
                          m,
                          a,
                          membership.OrgMember,
                          owners,
                        )
                      {
                        Ok(updated) -> updated
                        Error(_) -> m
                      }
                  }
              }
            })
          #(accounts, identities, next_mems)
        }
        2 -> {
          // Try suspending an active account while respecting LastOwner.
          let owners = owner_snapshots(accounts, identities, memberships)
          let target_idx = next_seed % int.max(1, list.length(accounts))
          let next_accs =
            list.index_map(accounts, fn(a, i) {
              case i == target_idx {
                False -> a
                True ->
                  case
                    membership.ensure_org_retains_usable_owner(
                      org,
                      owners,
                      a.subject,
                    )
                  {
                    Error(_) -> a
                    Ok(Nil) ->
                      case
                        account.suspend_account(
                          a,
                          "seq",
                          account.SuspendedByOrg,
                          now,
                        )
                      {
                        Error(_) -> a
                        Ok(p) ->
                          case
                            account.finalize_deactivation(
                              p,
                              account.acknowledge_subject_revocation(p),
                            )
                          {
                            Ok(fin) -> fin.account
                            Error(_) -> a
                          }
                      }
                  }
              }
            })
          #(next_accs, identities, memberships)
        }
        3 -> {
          // Resume any suspended account.
          let target_idx = next_seed % int.max(1, list.length(accounts))
          let next_accs =
            list.index_map(accounts, fn(a, i) {
              case i == target_idx {
                False -> a
                True ->
                  case account.resume_managed_account(a, org.id) {
                    Ok(resumed) -> resumed
                    Error(_) -> a
                  }
              }
            })
          #(next_accs, identities, memberships)
        }
        _ -> {
          // Try reclaiming a non-last-owner account.
          let owners = owner_snapshots(accounts, identities, memberships)
          let target_idx = next_seed % int.max(1, list.length(accounts))
          case list.drop(accounts, target_idx) |> list.first {
            Error(Nil) -> #(accounts, identities, memberships)
            Ok(target) ->
              case
                membership.ensure_org_retains_usable_owner(
                  org,
                  owners,
                  target.subject,
                )
              {
                Error(_) -> #(accounts, identities, memberships)
                Ok(Nil) -> {
                  let target_ids =
                    list.filter(identities, fn(id) {
                      id.subject == target.subject
                    })
                  case
                    account.reclaim_managed_account(
                      target,
                      org.id,
                      target_ids,
                      now,
                    )
                  {
                    Error(_) -> #(accounts, identities, memberships)
                    Ok(p) -> {
                      let assert Ok(fin) =
                        account.finalize_deactivation(
                          p,
                          account.acknowledge_subject_revocation(p),
                        )
                      let next_accs =
                        list.map(accounts, fn(a) {
                          case a.subject == target.subject {
                            True -> fin.account
                            False -> a
                          }
                        })
                      let next_ids =
                        list.map(identities, fn(id) {
                          case
                            list.find(fin.unlinked_identities, fn(u) {
                              u.provider == id.provider
                              && u.provider_sub == id.provider_sub
                            })
                          {
                            Ok(u) -> u
                            Error(Nil) -> id
                          }
                        })
                      let next_mems =
                        list.map(memberships, fn(m) {
                          case
                            m.subject == target.subject
                            && membership.is_membership_active(m)
                          {
                            True ->
                              membership.Membership(..m, ended_at: Some(now))
                            False -> m
                          }
                        })
                      #(next_accs, next_ids, next_mems)
                    }
                  }
                }
              }
          }
        }
      }
      run_steps(
        step + 1,
        max_steps,
        next_seed,
        org,
        next_accs,
        next_ids,
        next_mems,
      )
    }
  }
}

fn owner_snapshots(
  accounts: List(account.Account),
  identities: List(account.ExternalIdentity),
  memberships: List(membership.Membership),
) -> List(membership.OwnerSnapshot) {
  memberships
  |> list.filter(fn(m) {
    membership.is_membership_active(m) && m.role == membership.OrgOwner
  })
  |> list.filter_map(fn(m) {
    case list.find(accounts, fn(a) { a.subject == m.subject }) {
      Error(Nil) -> Error(Nil)
      Ok(a) ->
        Ok(membership.OwnerSnapshot(
          membership: m,
          account: a,
          identities: list.filter(identities, fn(id) { id.subject == a.subject }),
        ))
    }
  })
}

fn assert_all_invariants(
  org: organization.Organization,
  accounts: List(account.Account),
  identities: List(account.ExternalIdentity),
  memberships: List(membership.Membership),
) -> Nil {
  // Invariant 1: active (provider, provider_sub) is unique.
  let active_keys =
    identities
    |> list.filter(account.is_identity_active)
    |> list.map(fn(id) { #(id.provider, id.provider_sub) })
  assert list.length(active_keys) == list.length(list.unique(active_keys))

  // Invariant 3 & 5: HomeMembership matches ownership; OrgOwner is eligible.
  list.each(memberships, fn(m) {
    let assert Ok(acc) = list.find(accounts, fn(a) { a.subject == m.subject })
    case m.basis {
      membership.HomeMembership -> {
        assert acc.ownership == account.OwnedByOrg(org.id)
      }
      membership.DirectMembership -> {
        assert acc.ownership == account.SelfOwned
      }
      membership.UnderEngagement(_) -> {
        assert m.role == membership.OrgMember
      }
    }
    case m.role {
      membership.OrgOwner -> {
        assert membership.can_hold_owner_role(m, acc)
      }
      membership.OrgMember -> Nil
    }
  })

  // Invariant 4: active (org_id, subject) membership is unique.
  let active_mems =
    memberships
    |> list.filter(membership.is_membership_active)
    |> list.map(fn(m) { #(m.org_id, m.subject) })
  assert list.length(active_mems) == list.length(list.unique(active_mems))

  // Invariant 6: active org always retains >= 1 usable OrgOwner.
  let owners = owner_snapshots(accounts, identities, memberships)
  assert membership.count_usable_owners(owners) >= 1
}

pub fn operator_suspension_and_expire_invitation_test() {
  let org_id = oid("org-op")
  let t0 = ts(1_700_000_000)
  let t1 = ts(1_700_000_100)
  let t2 = ts(1_700_000_200)
  let managed =
    account.create_managed_account(sub("u-op-emp"), org_id, Some("Emp"), t0)
  let assert Ok(email) = mikoshi_contracts.verified_email("op-emp@acme.test")
  let ext =
    account.link_external_identity(
      managed.subject,
      make_verified_identity("g-op-emp", email, t0),
      t0,
    )

  // Org owner cannot resume an operator emergency suspension.
  let assert Ok(op_pend) =
    account.suspend_account(
      managed,
      "compromised",
      account.SuspendedByOperator,
      t1,
    )
  let assert Ok(op_fin) =
    account.finalize_deactivation(
      op_pend,
      account.acknowledge_subject_revocation(op_pend),
    )
  assert account.resume_managed_account(op_fin.account, org_id)
    == Error(account.CannotResumeOperatorSuspension)
  assert !account.is_usable_account(op_fin.account, [ext])

  // Platform operator can resume an operator emergency suspension.
  let assert Ok(op_resumed) = account.operator_resume_account(op_fin.account)
  assert account.is_usable_account(op_resumed, [ext])

  // Self-owned account suspended by operator cannot self-withdraw.
  let self_acc =
    account.create_self_owned_account(
      sub("u-op-self"),
      make_verified_identity("g-op-self", email, t0),
      t0,
    )
  let assert Ok(self_pend) =
    account.suspend_account(self_acc, "abuse", account.SuspendedByOperator, t1)
  let assert Ok(self_fin) =
    account.finalize_deactivation(
      self_pend,
      account.acknowledge_subject_revocation(self_pend),
    )
  assert account.withdraw_self_account(self_fin.account, [ext], t2)
    == Error(account.AccountIsSuspended)

  // Expire invitation transitions Pending -> ExpiredState.
  let assert Ok(org) = organization.create_organization(org_id, "Acme", t0)
  let assert Ok(inv) =
    invitation.create_bind_managed_invitation(
      id: iid("inv-exp"),
      org: org,
      target_account: managed,
      email: "op-emp@acme.test",
      token_hash: hash(9),
      expires_at: t1,
      invited_by: None,
      created_at: t0,
    )
  let assert Ok(expired) = invitation.expire_invitation(inv, t2)
  assert expired.state == invitation.InvitationExpiredState(t2)
  assert invitation.expire_invitation(expired, t2)
    == Error(invitation.InvitationNotPending)

  // Operator emergency suspension can upgrade an org suspension and block org bypasses.
  let assert Ok(org_pend) =
    account.suspend_account(managed, "leave", account.SuspendedByOrg, t1)
  let assert Ok(org_fin) =
    account.finalize_deactivation(
      org_pend,
      account.acknowledge_subject_revocation(org_pend),
    )
  // Org can still reclaim/unlink an org-suspended account.
  assert result.is_ok(account.reclaim_managed_account(
    org_fin.account,
    org_id,
    [ext],
    t2,
  ))
  assert result.is_ok(account.unlink_managed_account_identities(
    org_fin.account,
    org_id,
    [ext],
    "rebind",
    t2,
  ))
  // Operator upgrades org suspension -> operator suspension.
  let assert Ok(upgraded_pend) =
    account.suspend_account(
      org_fin.account,
      "escalated",
      account.SuspendedByOperator,
      t2,
    )
  let assert Ok(upgraded_fin) =
    account.finalize_deactivation(
      upgraded_pend,
      account.acknowledge_subject_revocation(upgraded_pend),
    )
  assert upgraded_fin.account.lifecycle
    == account.AccountSuspended(account.BothSuspended(
      org: account.SuspensionDetail(suspended_at: t1, reason: "leave"),
      operator: account.SuspensionDetail(suspended_at: t2, reason: "escalated"),
    ))
  assert account.has_operator_suspension(upgraded_fin.account)
  assert account.has_org_suspension(upgraded_fin.account)
  assert account.resume_managed_account(upgraded_fin.account, org_id)
    == Error(account.CannotResumeOperatorSuspension)
  assert account.suspend_account(
      upgraded_fin.account,
      "org_retry",
      account.SuspendedByOrg,
      t2,
    )
    == Error(account.AccountSuspendedByOperator)
  let assert Ok(reclaim_op_pend) =
    account.reclaim_managed_account(upgraded_fin.account, org_id, [ext], t2)
  let assert Ok(reclaim_op_fin) =
    account.finalize_deactivation(
      reclaim_op_pend,
      account.acknowledge_subject_revocation(reclaim_op_pend),
    )
  assert reclaim_op_fin.account.lifecycle
    == account.AccountTerminated(
      terminated_at: t2,
      kind: account.ReclaimedByOrg,
      operator_hold: Some(account.SuspensionDetail(
        suspended_at: t2,
        reason: "escalated",
      )),
    )
  assert account.has_operator_suspension(reclaim_op_fin.account)
  assert !account.has_org_suspension(reclaim_op_fin.account)
  assert account.is_account_terminated(reclaim_op_fin.account)
  let assert Ok(reclaim_op_cleared) =
    account.operator_resume_account(reclaim_op_fin.account)
  assert reclaim_op_cleared.lifecycle
    == account.AccountTerminated(
      terminated_at: t2,
      kind: account.ReclaimedByOrg,
      operator_hold: None,
    )
  assert !account.has_operator_suspension(reclaim_op_cleared)
  assert account.is_account_terminated(reclaim_op_cleared)
  assert account.unlink_managed_account_identities(
      upgraded_fin.account,
      org_id,
      [ext],
      "bypass",
      t2,
    )
    == Error(account.AccountSuspendedByOperator)

  // Operator resume on BothSuspended preserves OrgSuspended; only org owner lifts OrgSuspended.
  let assert Ok(still_org_suspended) =
    account.operator_resume_account(upgraded_fin.account)
  assert still_org_suspended.lifecycle
    == account.AccountSuspended(
      account.OrgSuspended(account.SuspensionDetail(
        suspended_at: t1,
        reason: "leave",
      )),
    )
  assert !account.has_operator_suspension(still_org_suspended)
  assert account.has_org_suspension(still_org_suspended)
  assert !account.is_usable_account(still_org_suspended, [ext])
  assert account.operator_resume_account(still_org_suspended)
    == Error(account.AccountNotSuspendedByOperator)
  let assert Ok(fully_active) =
    account.resume_managed_account(still_org_suspended, org_id)
  assert fully_active.lifecycle == account.AccountActive
  assert account.is_usable_account(fully_active, [ext])

  // Operator emergency hold can be placed on an already-terminated account and lifted without resurrecting it.
  let assert Ok(rec_pend) =
    account.reclaim_managed_account(managed, org_id, [ext], t1)
  let assert Ok(rec_fin) =
    account.finalize_deactivation(
      rec_pend,
      account.acknowledge_subject_revocation(rec_pend),
    )
  assert !account.has_operator_suspension(rec_fin.account)
  assert account.operator_resume_account(rec_fin.account)
    == Error(account.AccountAlreadyTerminated)
  let assert Ok(hold_pend) =
    account.suspend_account(
      rec_fin.account,
      "post_term_investigation",
      account.SuspendedByOperator,
      t2,
    )
  let assert Ok(hold_fin) =
    account.finalize_deactivation(
      hold_pend,
      account.acknowledge_subject_revocation(hold_pend),
    )
  assert account.has_operator_suspension(hold_fin.account)
  assert hold_fin.account.lifecycle
    == account.AccountTerminated(
      terminated_at: t1,
      kind: account.ReclaimedByOrg,
      operator_hold: Some(account.SuspensionDetail(
        suspended_at: t2,
        reason: "post_term_investigation",
      )),
    )
  let assert Ok(hold_cleared) =
    account.operator_resume_account(hold_fin.account)
  assert !account.has_operator_suspension(hold_cleared)
  assert hold_cleared.lifecycle
    == account.AccountTerminated(
      terminated_at: t1,
      kind: account.ReclaimedByOrg,
      operator_hold: None,
    )
  assert !account.is_usable_account(hold_cleared, [ext])
}

pub fn organization_lifecycle_state_machine_test() {
  let t0 = ts(1_700_000_000)
  let t1 = ts(1_700_000_100)
  let t2 = ts(1_700_000_200)
  let assert Ok(org) =
    organization.create_organization(oid("org-lc"), "LC Corp", t0)
  assert org.lifecycle == organization.OrganizationActive
  assert organization.is_organization_active(org)
  assert !organization.is_organization_suspended(org)
  assert !organization.is_organization_dissolved(org)
  assert organization.resume_organization(org)
    == Error(organization.OrganizationNotSuspended)
  assert organization.suspend_organization(org, "   ", t1)
    == Error(organization.InvalidOrganizationReason)

  let assert Ok(susp_org) =
    organization.suspend_organization(org, "billing_hold", t1)
  assert !organization.is_organization_active(susp_org)
  assert organization.is_organization_suspended(susp_org)
  assert !organization.is_organization_dissolved(susp_org)
  assert susp_org.lifecycle
    == organization.OrganizationSuspended(
      suspended_at: t1,
      reason: "billing_hold",
    )

  // Owner cannot dissolve a suspended organization.
  assert organization.mark_organization_dissolved(susp_org, t2)
    == Error(organization.OrganizationIsSuspended)

  // Mutations on suspended org are rejected with OrganizationSuspended / OrganizationIsSuspended.
  let assert Ok(em) = mikoshi_contracts.verified_email("owner@lc.test")
  let ver_id = make_verified_identity("g-self-lc", em, t0)
  let self_acc = account.create_self_owned_account(sub("u-self-lc"), ver_id, t0)
  let self_id = account.link_external_identity(self_acc.subject, ver_id, t0)
  let assert Ok(dir_mem) =
    membership.create_direct_membership(org, self_acc, membership.OrgOwner, t0)
  assert access.check_access(
      account: self_acc,
      identities: [self_id],
      org: susp_org,
      membership_opt: Some(dir_mem),
      engagement_opt: None,
      now: t1,
    )
    == access.AccessDenied(access.OrganizationSuspended)
  assert organization.create_engagement(
      eid("eng-lc"),
      susp_org,
      organization.PartnerIndividual,
      "Bad",
      None,
      t1,
    )
    == Error(organization.OrganizationIsSuspended)
  assert membership.create_direct_membership(
      susp_org,
      self_acc,
      membership.OrgMember,
      t1,
    )
    == Error(membership.OrganizationIsSuspended)
  assert membership.ensure_org_retains_usable_owner(
      susp_org,
      [
        membership.OwnerSnapshot(
          membership: dir_mem,
          account: self_acc,
          identities: [self_id],
        ),
      ],
      self_acc.subject,
    )
    == Error(membership.LastOwnerProtection(susp_org.id))
  assert invitation.create_join_organization_invitation(
      id: iid("inv-lc"),
      org: susp_org,
      basis: invitation.InviteDirect,
      engagement_opt: None,
      role: membership.OrgMember,
      email: "x@lc.test",
      token_hash: hash(1),
      expires_at: ts(1_700_005_000),
      invited_by: None,
      created_at: t1,
    )
    == Error(invitation.OrganizationSuspended)

  // Resume returns org to active.
  let assert Ok(resumed) = organization.resume_organization(susp_org)
  assert resumed.lifecycle == organization.OrganizationActive

  // Operator forced dissolution works from both active and suspended.
  let assert Ok(op_diss_active) =
    organization.operator_dissolve_organization(resumed, "closure", t2)
  assert op_diss_active.lifecycle
    == organization.OrganizationDissolved(
      dissolved_at: t2,
      kind: organization.DissolvedByOperator(reason: "closure"),
    )
  assert organization.is_organization_dissolved(op_diss_active)
  assert organization.suspend_organization(op_diss_active, "late", t2)
    == Error(organization.OrganizationAlreadyDissolved)
  assert organization.resume_organization(op_diss_active)
    == Error(organization.OrganizationAlreadyDissolved)

  let assert Ok(op_diss_susp) =
    organization.operator_dissolve_organization(susp_org, "tos_violation", t2)
  assert op_diss_susp.lifecycle
    == organization.OrganizationDissolved(
      dissolved_at: t2,
      kind: organization.DissolvedByOperator(reason: "tos_violation"),
    )
}

pub fn multi_identity_link_and_unlink_guards_test() {
  let t0 = ts(1_700_000_000)
  let t1 = ts(1_700_000_100)
  let assert Ok(em1) = mikoshi_contracts.verified_email("alice@example.com")
  let assert Ok(em2) = mikoshi_contracts.verified_email("alice2@example.com")
  let google_v1 = make_verified_identity("g-sub-1", em1, t0)
  let assert Ok(google_v2) =
    mikoshi_contracts.new_verified_external_identity(
      provider: "google",
      provider_sub: "g-sub-2",
      email: em2,
      display_name: Some("Alice"),
      given_name: None,
      family_name: None,
      picture_url: None,
      locale: None,
      authenticated_at: t1,
      amr: ["fed"],
      acr: None,
    )
  let assert Ok(secondary_v1) =
    mikoshi_contracts.new_verified_external_identity(
      provider: "secondary_idp",
      provider_sub: "sec-sub-1",
      email: mikoshi_contracts.no_asserted_email(),
      display_name: None,
      given_name: None,
      family_name: None,
      picture_url: None,
      locale: None,
      authenticated_at: t1,
      amr: ["fed"],
      acr: None,
    )

  let self_acc =
    account.create_self_owned_account(sub("u-mi-self"), google_v1, t0)
  let g1 = account.link_external_identity(self_acc.subject, google_v1, t0)

  // Linking without any usable identity fails.
  assert account.validate_link_additional_identity(
      self_acc,
      [],
      secondary_v1,
      t1,
    )
    == Error(account.AccountHasNoUsableIdentity)

  // Linking duplicate active (provider, provider_sub) fails.
  assert account.validate_link_additional_identity(
      self_acc,
      [g1],
      google_v1,
      t1,
    )
    == Error(account.IdentityAlreadyLinked)

  // Linking an email-less secondary identity succeeds.
  let assert Ok(sec1) =
    account.validate_link_additional_identity(self_acc, [g1], secondary_v1, t1)
  assert sec1.provider == "secondary_idp"
  assert sec1.provider_sub == "sec-sub-1"

  // SelfOwned cannot unlink sole identity.
  assert account.can_unlink_self_identity(self_acc, g1, [])
    == Error(account.CannotUnlinkLastIdentity)
  assert account.unlink_self_identity(self_acc, g1, [], t1)
    == Error(account.CannotUnlinkLastIdentity)

  // SelfOwned cannot unlink sole verified-email identity when only email-less identity remains.
  assert account.can_unlink_self_identity(self_acc, g1, [sec1])
    == Error(account.CannotUnlinkLastVerifiedEmailIdentity)
  assert account.unlink_self_identity(self_acc, g1, [sec1], t1)
    == Error(account.CannotUnlinkLastVerifiedEmailIdentity)

  // SelfOwned CAN unlink secondary identity when google remains; requires revocation receipt.
  assert account.can_unlink_self_identity(self_acc, sec1, [g1]) == Ok(Nil)
  let assert Ok(sec_pending) =
    account.unlink_self_identity(self_acc, sec1, [g1], t1)
  assert account.pending_deactivation_action(sec_pending)
    == account.UnlinkSelfIdentity
  let assert Ok(sec_final) =
    account.finalize_deactivation(
      sec_pending,
      account.acknowledge_subject_revocation(sec_pending),
    )
  assert !sec_final.should_end_all_memberships
  let assert [sec_unlinked] = sec_final.unlinked_identities
  assert sec_unlinked.unlinked_at == Some(t1)
  assert sec_unlinked.unlink_reason == Some("unlinked_by_self")

  // SelfOwned CAN unlink google_1 when google_2 (verified email) remains.
  let t2 = ts(1_700_000_200)
  let assert Ok(g2) =
    account.validate_link_additional_identity(self_acc, [g1], google_v2, t1)
  let assert Ok(g1_pending) =
    account.unlink_self_identity(self_acc, g1, [g2, sec1], t2)
  // Receipt from a different pending timestamp must be rejected.
  assert account.finalize_deactivation(
      g1_pending,
      account.acknowledge_subject_revocation(sec_pending),
    )
    == Error(account.InvalidDeactivationReceipt)
  let assert Ok(g1_final) =
    account.finalize_deactivation(
      g1_pending,
      account.acknowledge_subject_revocation(g1_pending),
    )
  assert !g1_final.should_end_all_memberships
  let assert [g1_unlinked] = g1_final.unlinked_identities
  assert g1_unlinked.unlinked_at == Some(t2)

  // Managed employee cannot unlink email identity even if another verified email exists.
  let managed =
    account.create_managed_account(sub("u-mi-emp"), oid("org-mi"), None, t0)
  let mg1 = account.link_external_identity(managed.subject, google_v1, t0)
  let mg2 = account.link_external_identity(managed.subject, google_v2, t1)
  let msec = account.link_external_identity(managed.subject, secondary_v1, t1)
  assert account.can_unlink_self_identity(managed, mg1, [mg2, msec])
    == Error(account.ManagedAccountCannotUnlinkEmailIdentity)
  assert account.unlink_self_identity(managed, mg1, [mg2, msec], t1)
    == Error(account.ManagedAccountCannotUnlinkEmailIdentity)
  // Managed employee CAN unlink their email-less secondary identity while corporate Google identity remains.
  let assert Ok(msec_pending) =
    account.unlink_self_identity(managed, msec, [mg1], t1)
  let assert Ok(msec_final) =
    account.finalize_deactivation(
      msec_pending,
      account.acknowledge_subject_revocation(msec_pending),
    )
  let assert [msec_unlinked] = msec_final.unlinked_identities
  assert msec_unlinked.unlinked_at == Some(t1)

  // Already-unlinked identity cannot be unlinked again.
  assert account.unlink_self_identity(managed, msec_unlinked, [mg1], t1)
    == Error(account.IdentityAlreadyUnlinked)

  // Suspended account cannot link or unlink.
  let assert Ok(susp_pend) =
    account.suspend_account(self_acc, "hold", account.SuspendedByOperator, t1)
  let assert Ok(susp_fin) =
    account.finalize_deactivation(
      susp_pend,
      account.acknowledge_subject_revocation(susp_pend),
    )
  assert account.validate_link_additional_identity(
      susp_fin.account,
      [g1],
      secondary_v1,
      t1,
    )
    == Error(account.AccountIsSuspended)
  assert account.unlink_self_identity(susp_fin.account, sec1, [g1], t1)
    == Error(account.AccountIsSuspended)
  // Mismatched receipt from suspension cannot finalize an unlink pending.
  assert account.finalize_deactivation(
      sec_pending,
      account.acknowledge_subject_revocation(susp_pend),
    )
    == Error(account.InvalidDeactivationReceipt)
}
