import gleam/option.{type Option, None, Some}
import mikoshi_kernel.{type Timestamp}
import mitama_account/account.{type Account, type ExternalIdentity}
import mitama_account/membership.{
  type Membership, type OrgRole, DirectMembership, HomeMembership,
  UnderEngagement,
}
import mitama_account/organization.{type Engagement, type Organization}

pub type AccessDenialReason {
  AccountNotUsable
  OrganizationSuspended
  OrganizationDissolved
  MembershipInactiveOrMissing
  EngagementInactiveOrMissing
}

pub type AccessDecision {
  AccessAllowed(role: OrgRole)
  AccessDenied(reason: AccessDenialReason)
}

/// Evaluates `check_access(subject, org_id, now)` per Spec v3 §2.3:
/// 1. `account` satisfies `is_usable_account` (active + >= 1 active identity)
/// 2. `org` is active (not suspended or dissolved)
/// 3. `membership` exists, matches `(org.id, account.subject)`, and is active
/// 4. If `UnderEngagement(eng_id)`, matching `engagement` is active at `now`
pub fn check_access(
  account account: Account,
  identities identities: List(ExternalIdentity),
  org org: Organization,
  membership_opt membership_opt: Option(Membership),
  engagement_opt engagement_opt: Option(Engagement),
  now now: Timestamp,
) -> AccessDecision {
  case account.is_usable_account(account, identities) {
    False -> AccessDenied(AccountNotUsable)
    True ->
      case org.lifecycle {
        organization.OrganizationDissolved(..) ->
          AccessDenied(OrganizationDissolved)
        organization.OrganizationSuspended(..) ->
          AccessDenied(OrganizationSuspended)
        organization.OrganizationActive ->
          case membership_opt {
            None -> AccessDenied(MembershipInactiveOrMissing)
            Some(membership) ->
              case
                membership.org_id == org.id
                && membership.subject == account.subject
                && membership.is_membership_active(membership)
              {
                False -> AccessDenied(MembershipInactiveOrMissing)
                True ->
                  case membership.basis {
                    HomeMembership | DirectMembership ->
                      AccessAllowed(role: membership.role)
                    UnderEngagement(eng_id) ->
                      case engagement_opt {
                        Some(eng)
                          if eng.id == eng_id && eng.host_org_id == org.id
                        ->
                          case organization.is_engagement_active(eng, now) {
                            True -> AccessAllowed(role: membership.role)
                            False -> AccessDenied(EngagementInactiveOrMissing)
                          }
                        _ -> AccessDenied(EngagementInactiveOrMissing)
                      }
                  }
              }
          }
      }
  }
}
