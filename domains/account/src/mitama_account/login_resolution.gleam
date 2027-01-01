import gleam/option.{type Option, None, Some}
import gleam/result
import mikoshi_contracts.{type VerifiedExternalIdentity}
import mikoshi_kernel.{type Subject, type Timestamp}
import mitama_account/account.{
  type Account, type ExternalIdentity, AccountActive, OwnedByOrg, SelfOwned,
}
import mitama_account/invitation.{
  type Invitation, BindManagedAccount, InviteDirect, InviteUnderEngagement,
  JoinOrganization,
}
import mitama_account/membership.{
  type Membership, DirectMembership, Membership, UnderEngagement,
}
import mitama_account/organization.{
  type Engagement, type Organization, PartnerIndividual, PartnerOrg,
}

/// Complete decision produced by `resolve_login` without performing any I/O.
pub type ResolutionAction {
  AllowExistingAccount(account: Account, updated_identity: ExternalIdentity)
  AllowBindManagedAccount(
    account: Account,
    linked_identity: ExternalIdentity,
    accepted_invitation: Invitation,
  )
  AllowJoinWithExistingAccount(
    account: Account,
    updated_identity: ExternalIdentity,
    ended_previous_membership: Option(Membership),
    new_membership: Membership,
    accepted_invitation: Invitation,
  )
  AllowJoinWithNewSelfAccount(
    new_account: Account,
    linked_identity: ExternalIdentity,
    new_membership: Membership,
    accepted_invitation: Invitation,
  )
  RejectLogin(audit_reason: String)
}

/// Context provided to the pure `resolve_login` decision matrix (Spec v3 §5.1).
pub type ResolutionInput {
  UninvitedLogin(bound: Option(#(Account, ExternalIdentity)))
  BindManagedLogin(
    invitation: Invitation,
    org: Organization,
    target_account: Account,
    bound: Option(#(Account, ExternalIdentity)),
  )
  JoinOrgLogin(
    invitation: Invitation,
    org: Organization,
    engagement_opt: Option(Engagement),
    bound: Option(#(Account, ExternalIdentity)),
    existing_membership_opt: Option(Membership),
    current_owners: List(membership.OwnerSnapshot),
    new_subject: Subject,
  )
}

pub fn resolve_login(
  identity: VerifiedExternalIdentity,
  input: ResolutionInput,
  now: Timestamp,
) -> ResolutionAction {
  case input {
    UninvitedLogin(bound:) -> resolve_uninvited(identity, bound, now)
    BindManagedLogin(invitation:, org:, target_account:, bound:) ->
      resolve_bind_managed(
        identity,
        invitation,
        org,
        target_account,
        bound,
        now,
      )
    JoinOrgLogin(
      invitation:,
      org:,
      engagement_opt:,
      bound:,
      existing_membership_opt:,
      current_owners:,
      new_subject:,
    ) ->
      resolve_join_org(
        identity,
        invitation,
        org,
        engagement_opt,
        bound,
        existing_membership_opt,
        current_owners,
        new_subject,
        now,
      )
  }
}

fn resolve_uninvited(
  identity: VerifiedExternalIdentity,
  bound: Option(#(Account, ExternalIdentity)),
  now: Timestamp,
) -> ResolutionAction {
  case bound {
    None -> RejectLogin("unregistered_identity")
    Some(#(existing_account, existing_identity)) ->
      case existing_account.lifecycle {
        AccountActive -> {
          let updated_account =
            account.Account(
              ..existing_account,
              profile: account.merge_profile_from_identity(
                existing_account.profile,
                identity,
                now,
              ),
            )
          let updated_identity =
            account.refresh_identity_on_login(existing_identity, identity, now)
          AllowExistingAccount(
            account: updated_account,
            updated_identity: updated_identity,
          )
        }
        account.AccountSuspended(..) | account.AccountTerminated(..) ->
          RejectLogin("account_not_active")
      }
  }
}

fn resolve_bind_managed(
  identity: VerifiedExternalIdentity,
  inv: Invitation,
  org: Organization,
  target_account: Account,
  bound: Option(#(Account, ExternalIdentity)),
  now: Timestamp,
) -> ResolutionAction {
  use target_subject <- require_or_reject(case inv.target {
    BindManagedAccount(target_subject:) -> Ok(target_subject)
    JoinOrganization(..) -> Error("invitation_target_mismatch")
  })
  use _ <- require_or_reject(
    case organization.is_organization_active(org) && org.id == inv.org_id {
      True -> Ok(Nil)
      False -> Error("organization_not_active")
    },
  )
  use _ <- require_or_reject(require_matching_verified_email(identity, inv))
  use accepted_inv <- require_or_reject(
    invitation.accept_invitation(inv, target_subject, now)
    |> result.replace_error("invitation_unavailable"),
  )
  use _ <- require_or_reject(
    case
      target_account.subject == target_subject
      && account.is_owned_by_org(target_account, org.id)
      && account.is_account_active(target_account)
    {
      True -> Ok(Nil)
      False -> Error("target_account_not_bindable")
    },
  )
  let updated_account =
    account.Account(
      ..target_account,
      profile: account.merge_profile_from_identity(
        target_account.profile,
        identity,
        now,
      ),
    )
  case bound {
    Some(#(existing_acc, existing_id)) ->
      case existing_acc.subject == target_subject {
        True ->
          AllowBindManagedAccount(
            account: updated_account,
            linked_identity: account.refresh_identity_on_login(
              existing_id,
              identity,
              now,
            ),
            accepted_invitation: accepted_inv,
          )
        False -> RejectLogin("identity_already_bound_to_other_account")
      }
    None ->
      AllowBindManagedAccount(
        account: updated_account,
        linked_identity: account.link_external_identity(
          target_subject,
          identity,
          now,
        ),
        accepted_invitation: accepted_inv,
      )
  }
}

fn resolve_join_org(
  identity: VerifiedExternalIdentity,
  inv: Invitation,
  org: Organization,
  engagement_opt: Option(Engagement),
  bound: Option(#(Account, ExternalIdentity)),
  existing_membership_opt: Option(Membership),
  current_owners: List(membership.OwnerSnapshot),
  new_subject: Subject,
  now: Timestamp,
) -> ResolutionAction {
  use #(basis, role) <- require_or_reject(case inv.target {
    JoinOrganization(basis:, role:) -> Ok(#(basis, role))
    BindManagedAccount(..) -> Error("invitation_target_mismatch")
  })
  use _ <- require_or_reject(
    case organization.is_organization_active(org) && org.id == inv.org_id {
      True -> Ok(Nil)
      False -> Error("organization_not_active")
    },
  )
  use _ <- require_or_reject(require_matching_verified_email(identity, inv))
  use membership_basis <- require_or_reject(case basis {
    InviteDirect -> Ok(DirectMembership)
    InviteUnderEngagement(eng_id) ->
      case role {
        membership.OrgOwner -> Error("ineligible_org_owner")
        membership.OrgMember ->
          case engagement_opt {
            Some(eng) if eng.id == eng_id && eng.host_org_id == org.id ->
              case organization.is_engagement_active(eng, now) {
                True -> Ok(UnderEngagement(eng_id))
                False -> Error("engagement_not_active")
              }
            _ -> Error("engagement_mismatch")
          }
      }
  })
  case bound {
    Some(#(existing_account, existing_identity)) -> {
      use _ <- require_or_reject(case existing_account.lifecycle {
        AccountActive -> Ok(Nil)
        account.AccountSuspended(..) | account.AccountTerminated(..) ->
          Error("account_not_active")
      })
      use _ <- require_or_reject(check_join_ownership(
        basis,
        engagement_opt,
        existing_account.ownership,
      ))
      let active_prev = case existing_membership_opt {
        Some(prev) ->
          case
            prev.org_id == org.id
            && prev.subject == existing_account.subject
            && membership.is_membership_active(prev)
          {
            True -> Some(prev)
            False -> None
          }
        None -> None
      }
      use _ <- require_or_reject(case active_prev, role {
        Some(prev), membership.OrgMember if prev.role == membership.OrgOwner ->
          membership.ensure_org_retains_usable_owner(
            org,
            current_owners,
            existing_account.subject,
          )
          |> result.replace_error("last_owner_protection")
        _, _ -> Ok(Nil)
      })
      use accepted_inv <- require_or_reject(
        invitation.accept_invitation(inv, existing_account.subject, now)
        |> result.replace_error("invitation_unavailable"),
      )
      let ended_prev = case active_prev {
        Some(prev) -> Some(Membership(..prev, ended_at: Some(now)))
        None -> None
      }
      let new_mem =
        Membership(
          org_id: org.id,
          subject: existing_account.subject,
          basis: membership_basis,
          role: role,
          created_at: now,
          ended_at: None,
        )
      let updated_account =
        account.Account(
          ..existing_account,
          profile: account.merge_profile_from_identity(
            existing_account.profile,
            identity,
            now,
          ),
        )
      let updated_identity =
        account.refresh_identity_on_login(existing_identity, identity, now)
      AllowJoinWithExistingAccount(
        account: updated_account,
        updated_identity: updated_identity,
        ended_previous_membership: ended_prev,
        new_membership: new_mem,
        accepted_invitation: accepted_inv,
      )
    }
    None -> {
      use _ <- require_or_reject(case basis, engagement_opt {
        InviteDirect, _ -> Ok(Nil)
        InviteUnderEngagement(_), Some(eng) ->
          case eng.partner {
            PartnerIndividual -> Ok(Nil)
            PartnerOrg(_) -> Error("managed_partner_account_required")
          }
        InviteUnderEngagement(_), None -> Error("engagement_mismatch")
      })
      use accepted_inv <- require_or_reject(
        invitation.accept_invitation(inv, new_subject, now)
        |> result.replace_error("invitation_unavailable"),
      )
      let new_account =
        account.create_self_owned_account(new_subject, identity, now)
      let linked_identity =
        account.link_external_identity(new_subject, identity, now)
      let new_mem =
        Membership(
          org_id: org.id,
          subject: new_subject,
          basis: membership_basis,
          role: role,
          created_at: now,
          ended_at: None,
        )
      AllowJoinWithNewSelfAccount(
        new_account: new_account,
        linked_identity: linked_identity,
        new_membership: new_mem,
        accepted_invitation: accepted_inv,
      )
    }
  }
}

fn check_join_ownership(
  basis: invitation.InviteMembershipBasis,
  engagement_opt: Option(Engagement),
  ownership: account.AccountOwnership,
) -> Result(Nil, String) {
  case basis, engagement_opt, ownership {
    InviteDirect, _, SelfOwned -> Ok(Nil)
    InviteDirect, _, OwnedByOrg(_) -> Error("self_owned_account_required")
    InviteUnderEngagement(_), Some(eng), ownership ->
      case eng.partner, ownership {
        PartnerOrg(partner_org_id), OwnedByOrg(owner_org_id)
          if partner_org_id == owner_org_id
        -> Ok(Nil)
        PartnerIndividual, SelfOwned -> Ok(Nil)
        PartnerOrg(_), _ -> Error("managed_partner_account_required")
        PartnerIndividual, _ -> Error("self_owned_account_required")
      }
    InviteUnderEngagement(_), None, _ -> Error("engagement_mismatch")
  }
}

fn require_matching_verified_email(
  identity: VerifiedExternalIdentity,
  inv: Invitation,
) -> Result(Nil, String) {
  case
    mikoshi_contracts.inspect_asserted_email(
      mikoshi_contracts.verified_identity_email(identity),
    )
  {
    mikoshi_contracts.VerifiedEmailView(normalized:, ..) ->
      case normalized == inv.normalized_email {
        True -> Ok(Nil)
        False -> Error("verified_email_mismatch")
      }
    mikoshi_contracts.NoEmailView -> Error("email_missing")
    mikoshi_contracts.UnverifiedEmailView(_) -> Error("email_not_verified")
  }
}

fn require_or_reject(
  res: Result(a, String),
  next: fn(a) -> ResolutionAction,
) -> ResolutionAction {
  case res {
    Ok(val) -> next(val)
    Error(reason) -> RejectLogin(audit_reason: reason)
  }
}
