import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import mikoshi_kernel.{type Subject, type Timestamp}
import mitama_account.{type EngagementId, type OrgId}
import mitama_account/account.{
  type Account, type ExternalIdentity, type PendingAccountDeactivation,
  OwnedByOrg, SelfOwned,
}
import mitama_account/organization.{type Engagement, type Organization}

pub type OrgRole {
  OrgOwner
  OrgMember
}

pub type MembershipBasis {
  /// Inseparable membership held by `OwnedByOrg(org)` in its owning organization.
  HomeMembership
  /// Direct membership held by a `SelfOwned` account without an engagement.
  DirectMembership
  /// External collaborator membership backed by an organization `Engagement`.
  UnderEngagement(engagement_id: EngagementId)
}

pub type Membership {
  Membership(
    org_id: OrgId,
    subject: Subject,
    basis: MembershipBasis,
    role: OrgRole,
    created_at: Timestamp,
    ended_at: Option(Timestamp),
  )
}

pub type OwnerSnapshot {
  OwnerSnapshot(
    membership: Membership,
    account: Account,
    identities: List(ExternalIdentity),
  )
}

pub type MembershipError {
  InvalidHomeMembershipOwnership
  InvalidDirectMembershipOwnership
  EngagementOrgMismatch
  EngagementNotActive
  EngagementPartnerOwnershipMismatch
  IneligibleOrgOwner
  CannotLeaveHomeMembership
  CannotRevokeHomeMembership
  MembershipAlreadyEnded
  LastOwnerProtection(OrgId)
  OrganizationHasActiveManagedAccounts(OrgId)
  OrganizationIsSuspended
  OrganizationAlreadyDissolved
  DissolveAccountError(account.AccountError)
}

pub type DissolveOutcome {
  DissolveOutcome(
    organization: Organization,
    ended_memberships: List(Membership),
    ended_engagements: List(Engagement),
    final_owner_deactivation: Option(PendingAccountDeactivation),
  )
}

pub fn is_membership_active(membership: Membership) -> Bool {
  case membership.ended_at {
    None -> True
    Some(_) -> False
  }
}

pub fn create_home_membership(
  org: Organization,
  account: Account,
  role: OrgRole,
  created_at: Timestamp,
) -> Result(Membership, MembershipError) {
  use _ <- result.try(case org.lifecycle {
    organization.OrganizationActive -> Ok(Nil)
    organization.OrganizationSuspended(..) -> Error(OrganizationIsSuspended)
    organization.OrganizationDissolved(..) ->
      Error(OrganizationAlreadyDissolved)
  })
  case account.ownership {
    OwnedByOrg(owner_org_id) if owner_org_id == org.id ->
      Ok(Membership(
        org_id: org.id,
        subject: account.subject,
        basis: HomeMembership,
        role: role,
        created_at: created_at,
        ended_at: None,
      ))
    _ -> Error(InvalidHomeMembershipOwnership)
  }
}

pub fn create_direct_membership(
  org: Organization,
  account: Account,
  role: OrgRole,
  created_at: Timestamp,
) -> Result(Membership, MembershipError) {
  use _ <- result.try(case org.lifecycle {
    organization.OrganizationActive -> Ok(Nil)
    organization.OrganizationSuspended(..) -> Error(OrganizationIsSuspended)
    organization.OrganizationDissolved(..) ->
      Error(OrganizationAlreadyDissolved)
  })
  case account.ownership {
    SelfOwned ->
      Ok(Membership(
        org_id: org.id,
        subject: account.subject,
        basis: DirectMembership,
        role: role,
        created_at: created_at,
        ended_at: None,
      ))
    OwnedByOrg(_) -> Error(InvalidDirectMembershipOwnership)
  }
}

/// Validates Invariant 5 (`OrgOwner` cannot come from `UnderEngagement`) and
/// partner ownership alignment before creating an engagement membership.
pub fn create_engagement_membership(
  org: Organization,
  engagement: Engagement,
  account: Account,
  role: OrgRole,
  now: Timestamp,
) -> Result(Membership, MembershipError) {
  use _ <- result.try(case org.lifecycle {
    organization.OrganizationActive -> Ok(Nil)
    organization.OrganizationSuspended(..) -> Error(OrganizationIsSuspended)
    organization.OrganizationDissolved(..) ->
      Error(OrganizationAlreadyDissolved)
  })
  use _ <- result.try(case engagement.host_org_id == org.id {
    True -> Ok(Nil)
    False -> Error(EngagementOrgMismatch)
  })
  use _ <- result.try(case organization.is_engagement_active(engagement, now) {
    True -> Ok(Nil)
    False -> Error(EngagementNotActive)
  })
  use _ <- result.try(case role {
    OrgMember -> Ok(Nil)
    OrgOwner -> Error(IneligibleOrgOwner)
  })
  use _ <- result.try(case engagement.partner, account.ownership {
    organization.PartnerOrg(partner_org_id), OwnedByOrg(owner_org_id)
      if partner_org_id == owner_org_id
    -> Ok(Nil)
    organization.PartnerIndividual, SelfOwned -> Ok(Nil)
    _, _ -> Error(EngagementPartnerOwnershipMismatch)
  })
  Ok(Membership(
    org_id: org.id,
    subject: account.subject,
    basis: UnderEngagement(engagement.id),
    role: OrgMember,
    created_at: now,
    ended_at: None,
  ))
}

pub fn can_hold_owner_role(membership: Membership, account: Account) -> Bool {
  case membership.basis, account.ownership {
    HomeMembership, OwnedByOrg(owner_org_id) ->
      owner_org_id == membership.org_id
    DirectMembership, SelfOwned -> True
    _, _ -> False
  }
}

pub fn count_usable_owners(owners: List(OwnerSnapshot)) -> Int {
  owners
  |> list.filter(fn(snap) {
    is_membership_active(snap.membership)
    && snap.membership.role == OrgOwner
    && account.is_usable_account(snap.account, snap.identities)
  })
  |> list.length
}

/// Guards Invariant 6 (`LastOwner`): rejects any mutation that would drop a
/// non-dissolved organization's usable `OrgOwner` count from `>= 1` to `0`.
/// Initial bootstrap organizations with 0 usable owners remain unaffected.
pub fn ensure_org_retains_usable_owner(
  org: Organization,
  current_owners: List(OwnerSnapshot),
  removing_subject: Subject,
) -> Result(Nil, MembershipError) {
  case organization.is_organization_dissolved(org) {
    True -> Ok(Nil)
    False -> {
      let before = count_usable_owners(current_owners)
      case before == 0 {
        True -> Ok(Nil)
        False -> {
          let after =
            current_owners
            |> list.filter(fn(snap) { snap.account.subject != removing_subject })
            |> count_usable_owners
          case after >= 1 {
            True -> Ok(Nil)
            False -> Error(LastOwnerProtection(org.id))
          }
        }
      }
    }
  }
}

pub fn change_role(
  org: Organization,
  membership: Membership,
  account: Account,
  new_role: OrgRole,
  current_owners: List(OwnerSnapshot),
) -> Result(Membership, MembershipError) {
  use _ <- result.try(case is_membership_active(membership) {
    True -> Ok(Nil)
    False -> Error(MembershipAlreadyEnded)
  })
  case new_role {
    OrgOwner ->
      case can_hold_owner_role(membership, account) {
        True -> Ok(Membership(..membership, role: OrgOwner))
        False -> Error(IneligibleOrgOwner)
      }
    OrgMember -> {
      use _ <- result.try(case membership.role {
        OrgOwner ->
          ensure_org_retains_usable_owner(org, current_owners, account.subject)
        OrgMember -> Ok(Nil)
      })
      Ok(Membership(..membership, role: OrgMember))
    }
  }
}

pub fn revoke_membership(
  org: Organization,
  membership: Membership,
  current_owners: List(OwnerSnapshot),
  now: Timestamp,
) -> Result(Membership, MembershipError) {
  use _ <- result.try(case is_membership_active(membership) {
    True -> Ok(Nil)
    False -> Error(MembershipAlreadyEnded)
  })
  use _ <- result.try(case membership.basis {
    HomeMembership -> Error(CannotRevokeHomeMembership)
    DirectMembership | UnderEngagement(_) -> Ok(Nil)
  })
  use _ <- result.try(case membership.role {
    OrgOwner ->
      ensure_org_retains_usable_owner(org, current_owners, membership.subject)
    OrgMember -> Ok(Nil)
  })
  Ok(Membership(..membership, ended_at: Some(now)))
}

pub fn leave_organization(
  org: Organization,
  membership: Membership,
  current_owners: List(OwnerSnapshot),
  now: Timestamp,
) -> Result(Membership, MembershipError) {
  use _ <- result.try(case is_membership_active(membership) {
    True -> Ok(Nil)
    False -> Error(MembershipAlreadyEnded)
  })
  use _ <- result.try(case membership.basis {
    HomeMembership -> Error(CannotLeaveHomeMembership)
    DirectMembership | UnderEngagement(_) -> Ok(Nil)
  })
  use _ <- result.try(case membership.role {
    OrgOwner ->
      ensure_org_retains_usable_owner(org, current_owners, membership.subject)
    OrgMember -> Ok(Nil)
  })
  Ok(Membership(..membership, ended_at: Some(now)))
}

/// Dissolves an organization once no other non-terminated `OwnedByOrg(org_id)`
/// accounts remain besides the acting owner (if managed).
/// Enforces that `acting_owner_membership` is an active, usable `OrgOwner`
/// belonging to `org`, and rejects any membership or engagement from another org.
pub fn dissolve_organization(
  org org: Organization,
  acting_owner_membership acting_owner_membership: Membership,
  acting_owner_account acting_owner_account: Account,
  acting_owner_identities acting_owner_identities: List(ExternalIdentity),
  other_managed_accounts_non_terminated other_managed_accounts_non_terminated: Int,
  active_memberships active_memberships: List(Membership),
  active_engagements active_engagements: List(Engagement),
  now now: Timestamp,
) -> Result(DissolveOutcome, MembershipError) {
  use _ <- result.try(
    case
      acting_owner_membership.org_id == org.id
      && acting_owner_membership.subject == acting_owner_account.subject
      && is_membership_active(acting_owner_membership)
      && acting_owner_membership.role == OrgOwner
      && can_hold_owner_role(acting_owner_membership, acting_owner_account)
      && account.is_usable_account(
        acting_owner_account,
        acting_owner_identities,
      )
    {
      True -> Ok(Nil)
      False -> Error(IneligibleOrgOwner)
    },
  )
  use _ <- result.try(
    case
      list.all(active_memberships, fn(m) { m.org_id == org.id })
      && list.all(active_engagements, fn(e) { e.host_org_id == org.id })
    {
      True -> Ok(Nil)
      False -> Error(EngagementOrgMismatch)
    },
  )
  use dissolved_org <- result.try(
    organization.mark_organization_dissolved(org, now)
    |> result.map_error(fn(err) {
      case err {
        organization.OrganizationIsSuspended -> OrganizationIsSuspended
        _ -> OrganizationAlreadyDissolved
      }
    }),
  )
  use _ <- result.try(case other_managed_accounts_non_terminated == 0 {
    True -> Ok(Nil)
    False -> Error(OrganizationHasActiveManagedAccounts(org.id))
  })
  let ended_memberships =
    active_memberships
    |> list.filter(is_membership_active)
    |> list.map(fn(m) { Membership(..m, ended_at: Some(now)) })
  let ended_engagements =
    active_engagements
    |> list.filter(fn(e) { e.ended_at == None })
    |> list.map(fn(e) { organization.Engagement(..e, ended_at: Some(now)) })
  use final_deactivation <- result.try(
    case account.is_owned_by_org(acting_owner_account, org.id) {
      False -> Ok(None)
      True ->
        account.reclaim_managed_account(
          acting_owner_account,
          org.id,
          acting_owner_identities,
          now,
        )
        |> result.map(Some)
        |> result.map_error(DissolveAccountError)
    },
  )
  Ok(DissolveOutcome(
    organization: dissolved_org,
    ended_memberships: ended_memberships,
    ended_engagements: ended_engagements,
    final_owner_deactivation: final_deactivation,
  ))
}
