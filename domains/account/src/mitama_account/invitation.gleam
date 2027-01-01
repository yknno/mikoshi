import gleam/option.{type Option, Some}
import gleam/result
import mikoshi_contracts.{
  type AuthCeremonySpec, AuthCeremonySpec, ExternalOidc,
  ManagedAccountBindingNotice, OrganizationJoinNotice,
}
import mikoshi_kernel.{type Subject, type Timestamp, type TokenHash}
import mikoshi_kernel/credential.{type OnboardingTicket}
import mitama_account.{type EngagementId, type InvitationId, type OrgId}
import mitama_account/account.{type Account}
import mitama_account/membership.{type OrgRole, OrgMember, OrgOwner}
import mitama_account/organization.{type Engagement, type Organization}

pub type InviteMembershipBasis {
  InviteDirect
  InviteUnderEngagement(engagement_id: EngagementId)
}

/// Unified invitation target covering employee first-time binding, re-binding,
/// direct participation, and engagement-backed external collaboration.
pub type InvitationTarget {
  BindManagedAccount(target_subject: Subject)
  JoinOrganization(basis: InviteMembershipBasis, role: OrgRole)
}

pub type InvitationState {
  InvitationPending
  InvitationAccepted(accepted_by: Subject, resolved_at: Timestamp)
  InvitationRevoked(resolved_at: Timestamp)
  InvitationExpiredState(resolved_at: Timestamp)
}

pub type Invitation {
  Invitation(
    id: InvitationId,
    org_id: OrgId,
    target: InvitationTarget,
    normalized_email: String,
    token_hash: TokenHash,
    expires_at: Timestamp,
    state: InvitationState,
    invited_by: Option(Subject),
    created_at: Timestamp,
  )
}

pub type InvitationError {
  InvalidInvitationEmail(mikoshi_contracts.IdentityContractError)
  InvalidInvitationExpiry
  OrganizationSuspended
  OrganizationDissolved
  ManagedTargetOwnershipMismatch
  ManagedTargetTerminated
  EngagementOrgMismatch
  EngagementNotActive
  IneligibleEngagementOwnerRole
  InvitationNotPending
  InvitationExpired
}

pub fn create_bind_managed_invitation(
  id id: InvitationId,
  org org: Organization,
  target_account target_account: Account,
  email email: String,
  token_hash token_hash: TokenHash,
  expires_at expires_at: Timestamp,
  invited_by invited_by: Option(Subject),
  created_at created_at: Timestamp,
) -> Result(Invitation, InvitationError) {
  use _ <- result.try(case org.lifecycle {
    organization.OrganizationActive -> Ok(Nil)
    organization.OrganizationSuspended(..) -> Error(OrganizationSuspended)
    organization.OrganizationDissolved(..) -> Error(OrganizationDissolved)
  })
  use _ <- result.try(case account.is_owned_by_org(target_account, org.id) {
    True -> Ok(Nil)
    False -> Error(ManagedTargetOwnershipMismatch)
  })
  use _ <- result.try(case account.is_account_terminated(target_account) {
    False -> Ok(Nil)
    True -> Error(ManagedTargetTerminated)
  })
  use norm_email <- result.try(
    mikoshi_contracts.normalize_email(email)
    |> result.map_error(InvalidInvitationEmail),
  )
  use _ <- result.try(
    case mikoshi_kernel.timestamp_is_after(expires_at, created_at) {
      True -> Ok(Nil)
      False -> Error(InvalidInvitationExpiry)
    },
  )
  Ok(Invitation(
    id: id,
    org_id: org.id,
    target: BindManagedAccount(target_subject: target_account.subject),
    normalized_email: norm_email,
    token_hash: token_hash,
    expires_at: expires_at,
    state: InvitationPending,
    invited_by: invited_by,
    created_at: created_at,
  ))
}

pub fn create_join_organization_invitation(
  id id: InvitationId,
  org org: Organization,
  basis basis: InviteMembershipBasis,
  engagement_opt engagement_opt: Option(Engagement),
  role role: OrgRole,
  email email: String,
  token_hash token_hash: TokenHash,
  expires_at expires_at: Timestamp,
  invited_by invited_by: Option(Subject),
  created_at created_at: Timestamp,
) -> Result(Invitation, InvitationError) {
  use _ <- result.try(case org.lifecycle {
    organization.OrganizationActive -> Ok(Nil)
    organization.OrganizationSuspended(..) -> Error(OrganizationSuspended)
    organization.OrganizationDissolved(..) -> Error(OrganizationDissolved)
  })
  use _ <- result.try(case basis {
    InviteDirect -> Ok(Nil)
    InviteUnderEngagement(eng_id) -> {
      use _ <- result.try(case role {
        OrgMember -> Ok(Nil)
        OrgOwner -> Error(IneligibleEngagementOwnerRole)
      })
      case engagement_opt {
        Some(eng) if eng.id == eng_id && eng.host_org_id == org.id ->
          case organization.is_engagement_active(eng, created_at) {
            True -> Ok(Nil)
            False -> Error(EngagementNotActive)
          }
        _ -> Error(EngagementOrgMismatch)
      }
    }
  })
  use norm_email <- result.try(
    mikoshi_contracts.normalize_email(email)
    |> result.map_error(InvalidInvitationEmail),
  )
  use _ <- result.try(
    case mikoshi_kernel.timestamp_is_after(expires_at, created_at) {
      True -> Ok(Nil)
      False -> Error(InvalidInvitationExpiry)
    },
  )
  Ok(Invitation(
    id: id,
    org_id: org.id,
    target: JoinOrganization(basis: basis, role: role),
    normalized_email: norm_email,
    token_hash: token_hash,
    expires_at: expires_at,
    state: InvitationPending,
    invited_by: invited_by,
    created_at: created_at,
  ))
}

pub fn is_invitation_pending_and_unexpired(
  inv: Invitation,
  now: Timestamp,
) -> Bool {
  case inv.state {
    InvitationPending -> mikoshi_kernel.timestamp_is_before(now, inv.expires_at)
    InvitationAccepted(..)
    | InvitationRevoked(..)
    | InvitationExpiredState(..) -> False
  }
}

pub fn accept_invitation(
  inv: Invitation,
  accepted_by: Subject,
  now: Timestamp,
) -> Result(Invitation, InvitationError) {
  case inv.state {
    InvitationAccepted(..)
    | InvitationRevoked(..)
    | InvitationExpiredState(..) -> Error(InvitationNotPending)
    InvitationPending ->
      case mikoshi_kernel.timestamp_is_before(now, inv.expires_at) {
        False -> Error(InvitationExpired)
        True ->
          Ok(
            Invitation(
              ..inv,
              state: InvitationAccepted(
                accepted_by: accepted_by,
                resolved_at: now,
              ),
            ),
          )
      }
  }
}

pub fn revoke_invitation(
  inv: Invitation,
  now: Timestamp,
) -> Result(Invitation, InvitationError) {
  case inv.state {
    InvitationPending ->
      Ok(Invitation(..inv, state: InvitationRevoked(resolved_at: now)))
    InvitationAccepted(..)
    | InvitationRevoked(..)
    | InvitationExpiredState(..) -> Error(InvitationNotPending)
  }
}

pub fn expire_invitation(
  inv: Invitation,
  now: Timestamp,
) -> Result(Invitation, InvitationError) {
  case inv.state {
    InvitationAccepted(..)
    | InvitationRevoked(..)
    | InvitationExpiredState(..) -> Error(InvitationNotPending)
    InvitationPending ->
      case mikoshi_kernel.timestamp_is_before(now, inv.expires_at) {
        True -> Error(InvalidInvitationExpiry)
        False ->
          Ok(Invitation(..inv, state: InvitationExpiredState(resolved_at: now)))
      }
  }
}

/// Projects a valid pending `Invitation` into the opaque `AuthCeremonySpec`
/// handed from `mitama` to `yata` without exposing internal org/contract models.
pub fn to_auth_ceremony_spec(
  inv inv: Invitation,
  org org: Organization,
  engagement_opt engagement_opt: Option(Engagement),
  ticket ticket: OnboardingTicket,
  now now: Timestamp,
) -> Result(AuthCeremonySpec, InvitationError) {
  use _ <- result.try(case org.lifecycle {
    organization.OrganizationActive -> Ok(Nil)
    organization.OrganizationSuspended(..) -> Error(OrganizationSuspended)
    organization.OrganizationDissolved(..) -> Error(OrganizationDissolved)
  })
  use _ <- result.try(case inv.state {
    InvitationPending -> Ok(Nil)
    InvitationAccepted(..)
    | InvitationRevoked(..)
    | InvitationExpiredState(..) -> Error(InvitationNotPending)
  })
  use _ <- result.try(
    case mikoshi_kernel.timestamp_is_before(now, inv.expires_at) {
      True -> Ok(Nil)
      False -> Error(InvitationExpired)
    },
  )
  use notice <- result.try(case inv.target {
    BindManagedAccount(..) ->
      Ok(ManagedAccountBindingNotice(org_name: org.name))
    JoinOrganization(basis: InviteDirect, ..) ->
      Ok(OrganizationJoinNotice(org_name: org.name))
    JoinOrganization(basis: InviteUnderEngagement(eng_id), ..) ->
      case engagement_opt {
        Some(eng) if eng.id == eng_id && eng.host_org_id == org.id ->
          case organization.is_engagement_active(eng, now) {
            True -> Ok(OrganizationJoinNotice(org_name: org.name))
            False -> Error(EngagementNotActive)
          }
        _ -> Error(EngagementOrgMismatch)
      }
  })
  Ok(AuthCeremonySpec(
    ticket: ticket,
    allowed_methods: [ExternalOidc("google")],
    expected_email_hint: Some(inv.normalized_email),
    notice: notice,
    expires_at: inv.expires_at,
  ))
}
