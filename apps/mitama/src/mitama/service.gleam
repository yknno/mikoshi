import gleam/bit_array
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import mikoshi_contracts.{
  type AuthCeremonySpec, type ClaimMaterial, type LoginResolution,
  type SubjectClaimsError, type VerifiedExternalIdentity,
  ClaimsTemporarilyUnavailable, LoginAllowed, LoginRejected,
  MalformedSubjectClaims, SubjectInactive,
}
import mikoshi_kernel.{type ClientId, type Subject, type Timestamp}
import mikoshi_kernel/credential.{type OnboardingTicket}
import mitama/metrics
import mitama/port.{
  type ClockPort, type CryptoPort, type ScopedAbort, type StoreError,
  type TxRunner, AbortDomain, AbortStorage, Conflict, NotFound, Retryable,
  StorageFailure, TxAborted, TxStorageError,
}
import mitama/postgres/repo
import mitama_account.{type EngagementId, type InvitationId, type OrgId}
import mitama_account/access
import mitama_account/account.{
  type Account, type ExternalIdentity, OwnedByOrg, SelfOwned,
}
import mitama_account/claims_projection
import mitama_account/invitation.{
  type Invitation, type InviteMembershipBasis, BindManagedAccount, InviteDirect,
  InviteUnderEngagement, JoinOrganization,
}
import mitama_account/login_resolution
import mitama_account/membership.{
  type Membership, type OrgRole, DirectMembership, HomeMembership, OrgMember,
  OrgOwner, UnderEngagement,
}
import mitama_account/organization.{
  type Engagement, type EngagementPartner, type Organization, PartnerIndividual,
  PartnerOrg,
}
import pog

pub const default_invite_ttl_seconds = 604_800

pub type MitamaDeps {
  MitamaDeps(
    tx: TxRunner,
    clock: ClockPort,
    crypto: CryptoPort,
    metrics: Option(metrics.MetricsHandle),
  )
}

pub type InitialOwnerKind {
  InitialManagedOwner(display_name: Option(String))
  InitialDirectOwner
}

pub type MitamaError {
  Unauthenticated
  Forbidden(String)
  EntityNotFound(String)
  InvalidInput(String)
  InvalidInvitation(String)
  LastOwnerProtected(OrgId)
  ConflictError(String)
  DomainAccountError(account.AccountError)
  DomainOrgError(organization.OrganizationError)
  DomainMembershipError(membership.MembershipError)
  DomainInvitationError(invitation.InvitationError)
  StorageError(StoreError)
}

pub type InspectTicketError {
  TicketNotFound
  TicketInvalidSecret
  TicketUnavailable(String)
  TicketStorageError(StoreError)
}

pub type CheckAccessError {
  ClientNotAuthorizedForOrg
  CheckAccessStorageError(StoreError)
}

pub type ProvisionedAccount {
  ProvisionedAccount(
    account: Account,
    membership: Membership,
    invitation: Invitation,
    ticket: OnboardingTicket,
  )
}

pub type CreatedOrganization {
  CreatedOrganization(
    organization: Organization,
    initial_owner_subject: Option(Subject),
    initial_invitation: Invitation,
    initial_ticket: OnboardingTicket,
  )
}

pub type IssuedInvitation {
  IssuedInvitation(invitation: Invitation, ticket: OnboardingTicket)
}

pub type UnlinkReinviteOutcome {
  UnlinkReinviteOutcome(
    account: Account,
    invitation: Invitation,
    ticket: OnboardingTicket,
    unlinked_identities: List(ExternalIdentity),
  )
}

pub type SuspendedOrganizationOutcome {
  SuspendedOrganizationOutcome(
    organization: Organization,
    revoked_managed_subjects_count: Int,
  )
}

pub type OperatorDissolvedOrganizationOutcome {
  OperatorDissolvedOrganizationOutcome(
    organization: Organization,
    reclaimed_managed_accounts_count: Int,
    ended_host_engagements_count: Int,
    ended_partner_engagements_count: Int,
    unlinked_identities: List(ExternalIdentity),
  )
}

pub type ActorMembershipSummary {
  ActorMembershipSummary(
    org_id: OrgId,
    org_name: String,
    org_dissolved: Bool,
    org_suspended: Bool,
    org_status: String,
    basis: membership.MembershipBasis,
    role: OrgRole,
    engagement_active: Option(Bool),
  )
}

pub type ManagedEmployeeSummary {
  ManagedEmployeeSummary(
    account: Account,
    role: OrgRole,
    is_bound: Bool,
    effective_status: String,
    active_email: Option(String),
    pending_invitation_id: Option(InvitationId),
    pending_invitation_email: Option(String),
    pending_invitation_expires_at: Option(Timestamp),
  )
}

pub type OrgMemberSummary {
  OrgMemberSummary(
    membership: Membership,
    display_name: Option(String),
    active_email: Option(String),
    owner_org_id: Option(OrgId),
    is_bound: Bool,
    account_status: String,
  )
}

pub type ManagedEngagementSummary {
  ManagedEngagementSummary(
    engagement: Engagement,
    is_active: Bool,
    is_expired: Bool,
    partner_suspended: Bool,
  )
}

pub type ManagedOrgSummary {
  ManagedOrgSummary(
    organization: Organization,
    managed_accounts: List(Account),
    memberships: List(Membership),
    engagements: List(Engagement),
    engagement_summaries: List(ManagedEngagementSummary),
    pending_invitations: List(Invitation),
    employee_summaries: List(ManagedEmployeeSummary),
    member_summaries: List(OrgMemberSummary),
  )
}

pub type ActorIdentitySummary {
  ActorIdentitySummary(id: Int, identity: ExternalIdentity)
}

pub type ActorSummary {
  ActorSummary(
    account: Account,
    identities: List(ExternalIdentity),
    identity_summaries: List(ActorIdentitySummary),
    memberships: List(ActorMembershipSummary),
    managed_orgs: List(ManagedOrgSummary),
  )
}

// ---------------------------------------------------------------------------
// Operator API (Internal listener)
// ---------------------------------------------------------------------------

pub fn operator_create_organization(
  deps: MitamaDeps,
  org_id_opt: Option(OrgId),
  name: String,
  initial_owner_kind: InitialOwnerKind,
  owner_email: String,
  invite_ttl_seconds: Int,
) -> Result(CreatedOrganization, MitamaError) {
  use _ <- result.try(validate_ttl(invite_ttl_seconds))
  let now = deps.clock.now()
  use expires_at <- result.try(add_ttl(now, invite_ttl_seconds))
  let org_id = case org_id_opt {
    Some(id) -> Ok(id)
    None ->
      mitama_account.new_org_id(deps.crypto.random_id("org"))
      |> result.replace_error(InvalidInput("generated_org_id_invalid"))
  }
  use org_id <- result.try(org_id)
  use org <- result.try(
    organization.create_organization(org_id, name, now)
    |> result.map_error(DomainOrgError),
  )
  run_mitama_tx(deps, fn(ctx) {
    use _ <- result.try(
      repo.insert_organization(ctx.conn, ctx.classify_error, org)
      |> result.map_error(AbortStorage),
    )
    case initial_owner_kind {
      InitialManagedOwner(display_name:) -> {
        use owner_sub <- result.try(
          gen_subject(deps) |> result.map_error(AbortDomain),
        )
        let acc =
          account.create_managed_account(owner_sub, org.id, display_name, now)
        use mem <- result.try(
          membership.create_home_membership(org, acc, OrgOwner, now)
          |> result.map_error(fn(e) { AbortDomain(DomainMembershipError(e)) }),
        )
        use #(inv, ticket) <- result.try(
          build_bind_invitation(
            deps,
            org,
            acc,
            owner_email,
            expires_at,
            None,
            now,
          )
          |> result.map_error(AbortDomain),
        )
        use _ <- result.try(
          repo.insert_account(ctx.conn, ctx.classify_error, acc)
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(
          repo.insert_membership(ctx.conn, ctx.classify_error, mem)
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(
          repo.insert_invitation(ctx.conn, ctx.classify_error, inv)
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(
          repo.insert_audit_event(
            ctx.conn,
            ctx.classify_error,
            occurred_at: now,
            actor: repo.OperatorActor("internal"),
            action: "organization.created",
            org_id: Some(org.id),
            target_subject: Some(owner_sub),
            detail: json.object([
              #("initial_owner_kind", json.string("managed")),
            ]),
          )
          |> result.map_error(AbortStorage),
        )
        Ok(CreatedOrganization(
          organization: org,
          initial_owner_subject: Some(owner_sub),
          initial_invitation: inv,
          initial_ticket: ticket,
        ))
      }
      InitialDirectOwner -> {
        use #(inv, ticket) <- result.try(
          build_join_invitation(
            deps,
            org,
            InviteDirect,
            None,
            OrgOwner,
            owner_email,
            expires_at,
            None,
            now,
          )
          |> result.map_error(AbortDomain),
        )
        use _ <- result.try(
          repo.insert_invitation(ctx.conn, ctx.classify_error, inv)
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(
          repo.insert_audit_event(
            ctx.conn,
            ctx.classify_error,
            occurred_at: now,
            actor: repo.OperatorActor("internal"),
            action: "organization.created",
            org_id: Some(org.id),
            target_subject: None,
            detail: json.object([
              #("initial_owner_kind", json.string("direct")),
            ]),
          )
          |> result.map_error(AbortStorage),
        )
        Ok(CreatedOrganization(
          organization: org,
          initial_owner_subject: None,
          initial_invitation: inv,
          initial_ticket: ticket,
        ))
      }
    }
  })
}

/// Emergency operator suspension bypassing `LastOwner` protection (Spec v3 §2.2/§2.4).
/// Also quarantines every historical or active `(provider, provider_sub)` linked
/// to `target_subject` (and bind-invitation emails when never bound), revokes
/// pending `bind_managed` invitations, and withdraws any other subject currently
/// holding a quarantined identity in the same PostgreSQL transaction.
/// Allowed on `AccountTerminated` accounts to place a post-termination hold.
pub fn operator_emergency_suspend_account(
  deps: MitamaDeps,
  target_subject: Subject,
  reason: String,
) -> Result(Account, MitamaError) {
  let clean_reason = string.trim(reason)
  use _ <- result.try(case clean_reason != "" {
    True ->
      case bit_array.byte_size(<<clean_reason:utf8>>) <= 512 {
        True -> Ok(Nil)
        False -> Error(InvalidInput("invalid_reason"))
      }
    False -> Error(InvalidInput("reason_required"))
  })
  run_deactivation_tx(deps, metrics.MetricAccountSuspend, fn(ctx) {
    // Pre-read all historical/active identity keys and any other subjects holding them
    // so M1 -> M3 -> M4 locks are acquired in strict deterministic order.
    use keys_pre <- result.try(
      repo.list_all_identity_keys_for_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
      )
      |> result.map_error(AbortStorage),
    )
    use other_subs_pre <- result.try(
      repo.list_active_subjects_for_identity_keys(
        ctx.conn,
        ctx.classify_error,
        target_subject,
        keys_pre,
      )
      |> result.map_error(AbortStorage),
    )
    use #(_orgs, acc_opt, locked_accs, _owner_orgs) <- result.try(
      repo.lock_orgs_and_accounts_for_owner_check_returning_all(
        ctx.conn,
        ctx.classify_error,
        [],
        target_subject,
        other_subs_pre,
      )
      |> result.map_error(AbortStorage),
    )
    use acc <- result.try(case acc_opt {
      None -> Error(AbortDomain(EntityNotFound("account_not_found")))
      Some(a) -> Ok(a)
    })
    let was_terminated = account.is_account_terminated(acc)
    // Re-read identity keys after M3 lock; email holds are strictly org-scoped
    // via `has_operator_held_email_for_org`, so only external identities are quarantined globally.
    use keys <- result.try(
      repo.list_all_identity_keys_for_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
      )
      |> result.map_error(AbortStorage),
    )
    use held_emails <- result.try(
      repo.list_all_held_emails_for_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
      )
      |> result.map_error(AbortStorage),
    )
    // M4 advisory locks serialize concurrent login/binding and provisioning.
    use _ <- result.try(
      repo.lock_external_identity_keys_sorted(
        ctx.conn,
        ctx.classify_error,
        keys,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.lock_email_keys_sorted(ctx.conn, ctx.classify_error, held_emails)
      |> result.map_error(AbortStorage),
    )
    use other_subs <- result.try(
      repo.list_active_subjects_for_identity_keys(
        ctx.conn,
        ctx.classify_error,
        target_subject,
        keys,
      )
      |> result.map_error(AbortStorage),
    )
    let locked_other_strs =
      list.map(other_subs_pre, mikoshi_kernel.subject_to_string)
    let missing_other =
      list.any(other_subs, fn(sub) {
        !list.contains(locked_other_strs, mikoshi_kernel.subject_to_string(sub))
      })
    use _ <- result.try(case missing_other {
      True -> Error(AbortStorage(Retryable("active_identity_holder_changed")))
      False -> Ok(Nil)
    })
    // Sample `now` strictly AFTER acquiring M3 and M4 locks (Spec v3 §3.2).
    let now = deps.clock.now()
    use pending <- result.try(
      account.suspend_account(
        acc,
        clean_reason,
        account.SuspendedByOperator,
        now,
      )
      |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
    )
    // M6: revoke any pending bind_managed invitations for target_subject.
    use _ <- result.try(
      repo.revoke_pending_bind_invitations_for_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    // M7: persist operator identity blocks (global, verified provider_sub only).
    use _ <- result.try(
      repo.upsert_operator_identity_blocks(
        ctx.conn,
        ctx.classify_error,
        target_subject,
        keys,
        now,
        clean_reason,
      )
      |> result.map_error(AbortStorage),
    )
    // Kukuri revocations inside the exact same PG transaction and timestamp.
    use receipt <- result.try(
      ctx.revoke_subject(pending) |> result.map_error(AbortStorage),
    )
    use finalized <- result.try(
      account.finalize_deactivation(pending, receipt)
      |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
    )
    use _ <- result.try(
      list.try_each(other_subs, fn(other_sub) {
        use other_acc <- result.try(
          case list.find(locked_accs, fn(a) { a.subject == other_sub }) {
            Ok(a) -> Ok(a)
            Error(Nil) ->
              Error(AbortStorage(Retryable("active_identity_holder_changed")))
          },
        )
        let other_pending = account.quarantine_linked_account(other_acc, now)
        use other_receipt <- result.try(
          ctx.revoke_subject(other_pending) |> result.map_error(AbortStorage),
        )
        account.finalize_deactivation(other_pending, other_receipt)
        |> result.map(fn(_) { Nil })
        |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) })
      }),
    )
    use _ <- result.try(
      repo.update_account(ctx.conn, ctx.classify_error, finalized.account)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.OperatorActor("internal"),
        action: "account.emergency_suspended",
        org_id: ownership_org_opt(finalized.account),
        target_subject: Some(target_subject),
        detail: json.object([
          #("reason", json.string(clean_reason)),
          #("last_owner_bypassed", json.bool(True)),
          #("suspended_by", json.string("operator")),
          #("was_terminated", json.bool(was_terminated)),
          #("quarantined_identities_count", json.int(list.length(keys))),
          #("revoked_linked_subjects_count", json.int(list.length(other_subs))),
        ]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(finalized.account)
  })
}

/// Platform-operator resume endpoint lifting only the operator's suspension
/// or post-termination hold and clearing M7 blocks owned by `target_subject`.
/// Pre-existing organization suspensions are preserved.
pub fn operator_resume_account(
  deps: MitamaDeps,
  target_subject: Subject,
  reason: String,
) -> Result(Account, MitamaError) {
  let clean_reason = string.trim(reason)
  use _ <- result.try(case clean_reason != "" {
    True ->
      case bit_array.byte_size(<<clean_reason:utf8>>) <= 512 {
        True -> Ok(Nil)
        False -> Error(InvalidInput("invalid_reason"))
      }
    False -> Error(InvalidInput("reason_required"))
  })
  run_mitama_tx(deps, fn(ctx) {
    use acc_opt <- result.try(
      repo.get_account(ctx.conn, ctx.classify_error, target_subject, True)
      |> result.map_error(AbortStorage),
    )
    use acc <- result.try(case acc_opt {
      None -> Error(AbortDomain(EntityNotFound("account_not_found")))
      Some(a) -> Ok(a)
    })
    use resumed <- result.try(
      account.operator_resume_account(acc)
      |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
    )
    use keys <- result.try(
      repo.list_all_identity_keys_for_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
      )
      |> result.map_error(AbortStorage),
    )
    use held_emails <- result.try(
      repo.list_all_held_emails_for_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.lock_external_identity_keys_sorted(
        ctx.conn,
        ctx.classify_error,
        keys,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.lock_email_keys_sorted(ctx.conn, ctx.classify_error, held_emails)
      |> result.map_error(AbortStorage),
    )
    let now = deps.clock.now()
    use _ <- result.try(
      repo.delete_operator_blocks_for_source_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.update_account(ctx.conn, ctx.classify_error, resumed)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.OperatorActor("internal"),
        action: "account.operator_resumed",
        org_id: ownership_org_opt(resumed),
        target_subject: Some(target_subject),
        detail: json.object([
          #("reason", json.string(clean_reason)),
          #(
            "resulting_status",
            json.string(account_status_string(resumed.lifecycle)),
          ),
        ]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(resumed)
  })
}

pub fn operator_issue_owner_recovery_invitation(
  deps: MitamaDeps,
  org_id: OrgId,
  owner_kind: InitialOwnerKind,
  owner_email: String,
  invite_ttl_seconds: Int,
) -> Result(IssuedInvitation, MitamaError) {
  use _ <- result.try(validate_ttl(invite_ttl_seconds))
  use norm_email <- result.try(
    mikoshi_contracts.normalize_email(owner_email)
    |> result.replace_error(InvalidInput("invalid_email")),
  )
  run_mitama_tx(deps, fn(ctx) {
    use org <- result.try(require_active_org_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
    ))
    let now = deps.clock.now()
    use expires_at <- result.try(
      add_ttl(now, invite_ttl_seconds) |> result.map_error(AbortDomain),
    )
    case owner_kind {
      InitialManagedOwner(display_name:) -> {
        // Lock M3 before any M4c email advisory locks or M6 invitation updates to preserve strict M1 -> M2 -> M3 -> M4 -> M5 -> M6 order.
        use reusable_opt <- result.try(
          repo.find_reusable_unbound_owner_account(
            ctx.conn,
            ctx.classify_error,
            org_id,
            norm_email,
          )
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(ensure_email_not_operator_held(
          ctx.conn,
          ctx.classify_error,
          org_id,
          norm_email,
          None,
        ))
        use dup_email <- result.try(
          repo.has_active_managed_identity_with_email(
            ctx.conn,
            ctx.classify_error,
            org_id,
            norm_email,
          )
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(case dup_email {
          True ->
            Error(
              AbortDomain(ConflictError("active_managed_email_already_exists")),
            )
          False -> Ok(Nil)
        })
        use #(acc, reused) <- result.try(case reusable_opt {
          Some(existing) -> Ok(#(existing, True))
          None -> {
            use sub <- result.try(
              gen_subject(deps) |> result.map_error(AbortDomain),
            )
            let new_acc =
              account.create_managed_account(sub, org.id, display_name, now)
            use mem <- result.try(
              membership.create_home_membership(org, new_acc, OrgOwner, now)
              |> result.map_error(fn(e) {
                AbortDomain(DomainMembershipError(e))
              }),
            )
            use _ <- result.try(
              repo.insert_account(ctx.conn, ctx.classify_error, new_acc)
              |> result.map_error(AbortStorage),
            )
            use _ <- result.try(
              repo.insert_membership(ctx.conn, ctx.classify_error, mem)
              |> result.map_error(AbortStorage),
            )
            Ok(#(new_acc, False))
          }
        })
        use _ <- result.try(
          repo.expire_elapsed_pending_invitations_for_org(
            ctx.conn,
            ctx.classify_error,
            org_id,
            now,
          )
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(
          repo.revoke_pending_invitations_for_org_and_email(
            ctx.conn,
            ctx.classify_error,
            org_id,
            norm_email,
            now,
          )
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(case reused {
          True ->
            repo.revoke_pending_bind_invitations_for_subject(
              ctx.conn,
              ctx.classify_error,
              acc.subject,
              now,
            )
            |> result.map_error(AbortStorage)
          False -> Ok(Nil)
        })
        use #(inv, ticket) <- result.try(
          build_bind_invitation(
            deps,
            org,
            acc,
            owner_email,
            expires_at,
            None,
            now,
          )
          |> result.map_error(AbortDomain),
        )
        use _ <- result.try(
          repo.insert_invitation(ctx.conn, ctx.classify_error, inv)
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(
          repo.insert_audit_event(
            ctx.conn,
            ctx.classify_error,
            occurred_at: now,
            actor: repo.OperatorActor("internal"),
            action: "organization.owner_recovery_invited",
            org_id: Some(org.id),
            target_subject: Some(acc.subject),
            detail: json.object([
              #("kind", json.string("managed")),
              #("reused_unbound_owner", json.bool(reused)),
            ]),
          )
          |> result.map_error(AbortStorage),
        )
        Ok(IssuedInvitation(invitation: inv, ticket: ticket))
      }
      InitialDirectOwner -> {
        use _ <- result.try(ensure_email_not_operator_held(
          ctx.conn,
          ctx.classify_error,
          org_id,
          norm_email,
          None,
        ))
        use _ <- result.try(
          repo.expire_elapsed_pending_invitations_for_org(
            ctx.conn,
            ctx.classify_error,
            org_id,
            now,
          )
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(
          repo.revoke_pending_invitations_for_org_and_email(
            ctx.conn,
            ctx.classify_error,
            org_id,
            norm_email,
            now,
          )
          |> result.map_error(AbortStorage),
        )
        use #(inv, ticket) <- result.try(
          build_join_invitation(
            deps,
            org,
            InviteDirect,
            None,
            OrgOwner,
            owner_email,
            expires_at,
            None,
            now,
          )
          |> result.map_error(AbortDomain),
        )
        use _ <- result.try(
          repo.insert_invitation(ctx.conn, ctx.classify_error, inv)
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(
          repo.insert_audit_event(
            ctx.conn,
            ctx.classify_error,
            occurred_at: now,
            actor: repo.OperatorActor("internal"),
            action: "organization.owner_recovery_invited",
            org_id: Some(org.id),
            target_subject: None,
            detail: json.object([#("kind", json.string("direct"))]),
          )
          |> result.map_error(AbortStorage),
        )
        Ok(IssuedInvitation(invitation: inv, ticket: ticket))
      }
    }
  })
}

pub fn operator_suspend_organization(
  deps: MitamaDeps,
  org_id: OrgId,
  reason: String,
) -> Result(SuspendedOrganizationOutcome, MitamaError) {
  run_deactivation_tx(deps, metrics.MetricOrgSuspend, fn(ctx) {
    // Lock order: M1 Organization -> M2 Engagements -> M3 Managed Accounts.
    use org_opt <- result.try(
      repo.get_organization(ctx.conn, ctx.classify_error, org_id, True)
      |> result.map_error(AbortStorage),
    )
    use org <- result.try(case org_opt {
      None -> Error(AbortDomain(EntityNotFound("organization_not_found")))
      Some(o) -> Ok(o)
    })
    use _engs <- result.try(
      repo.lock_all_active_engagements_involving_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
      )
      |> result.map_error(AbortStorage),
    )
    use managed_accs <- result.try(
      repo.lock_non_terminated_managed_accounts_by_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
      )
      |> result.map_error(AbortStorage),
    )
    // Sample `now` strictly AFTER acquiring M1, M2, and M3 locks so concurrent
    // logins either complete before `now` (revoked by PR 36) or see `suspended`.
    let now = deps.clock.now()
    use suspended_org <- result.try(
      organization.suspend_organization(org, reason, now)
      |> result.map_error(fn(e) { AbortDomain(DomainOrgError(e)) }),
    )
    use _ <- result.try(
      repo.update_organization(ctx.conn, ctx.classify_error, suspended_org)
      |> result.map_error(AbortStorage),
    )
    // Revoke kukuri sessions/grants/RTs/flows for all non-terminated managed
    // accounts WITHOUT mutating their individual lifecycle (preserves
    // OrgSuspended / OperatorSuspended orthogonality on resume).
    use _ <- result.try(
      list.try_each(managed_accs, fn(acc) {
        let pending = account.quarantine_linked_account(acc, now)
        use receipt <- result.try(
          ctx.revoke_subject(pending) |> result.map_error(AbortStorage),
        )
        account.finalize_deactivation(pending, receipt)
        |> result.map(fn(_) { Nil })
        |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) })
      }),
    )
    let clean_reason = case suspended_org.lifecycle {
      organization.OrganizationSuspended(reason: r, ..) -> r
      _ -> string.trim(reason)
    }
    let revoked_count = list.length(managed_accs)
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.OperatorActor("internal"),
        action: "organization.operator_suspended",
        org_id: Some(org_id),
        target_subject: None,
        detail: json.object([
          #("reason", json.string(clean_reason)),
          #("revoked_managed_subjects_count", json.int(revoked_count)),
        ]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(SuspendedOrganizationOutcome(
      organization: suspended_org,
      revoked_managed_subjects_count: revoked_count,
    ))
  })
}

pub fn operator_resume_organization(
  deps: MitamaDeps,
  org_id: OrgId,
  reason: String,
) -> Result(Organization, MitamaError) {
  use clean_reason <- result.try(
    organization.validate_reason(reason)
    |> result.map_error(DomainOrgError),
  )
  run_mitama_tx(deps, fn(ctx) {
    use org_opt <- result.try(
      repo.get_organization(ctx.conn, ctx.classify_error, org_id, True)
      |> result.map_error(AbortStorage),
    )
    use org <- result.try(case org_opt {
      None -> Error(AbortDomain(EntityNotFound("organization_not_found")))
      Some(o) -> Ok(o)
    })
    use resumed_org <- result.try(
      organization.resume_organization(org)
      |> result.map_error(fn(e) { AbortDomain(DomainOrgError(e)) }),
    )
    let now = deps.clock.now()
    use _ <- result.try(
      repo.update_organization(ctx.conn, ctx.classify_error, resumed_org)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.OperatorActor("internal"),
        action: "organization.operator_resumed",
        org_id: Some(org_id),
        target_subject: None,
        detail: json.object([#("reason", json.string(clean_reason))]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(resumed_org)
  })
}

pub fn operator_dissolve_organization(
  deps: MitamaDeps,
  org_id: OrgId,
  reason: String,
) -> Result(OperatorDissolvedOrganizationOutcome, MitamaError) {
  run_deactivation_tx(deps, metrics.MetricOrgDissolve, fn(ctx) {
    // Lock order: M1 Organization -> M2 Engagements -> M3 Managed Accounts -> M4a Identities.
    use org_opt <- result.try(
      repo.get_organization(ctx.conn, ctx.classify_error, org_id, True)
      |> result.map_error(AbortStorage),
    )
    use org <- result.try(case org_opt {
      None -> Error(AbortDomain(EntityNotFound("organization_not_found")))
      Some(o) -> Ok(o)
    })
    use all_engs <- result.try(
      repo.lock_all_active_engagements_involving_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
      )
      |> result.map_error(AbortStorage),
    )
    let host_engs = list.filter(all_engs, fn(e) { e.host_org_id == org_id })
    use managed_accs <- result.try(
      repo.lock_non_terminated_managed_accounts_by_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
      )
      |> result.map_error(AbortStorage),
    )
    let managed_subjects = list.map(managed_accs, fn(a) { a.subject })
    use locked_ids <- result.try(
      repo.lock_active_identities_by_subjects(
        ctx.conn,
        ctx.classify_error,
        managed_subjects,
      )
      |> result.map_error(AbortStorage),
    )
    // Sample `now` strictly AFTER acquiring M1, M2, M3, and M4a locks.
    let now = deps.clock.now()
    use dissolved_org <- result.try(
      organization.operator_dissolve_organization(org, reason, now)
      |> result.map_error(fn(e) { AbortDomain(DomainOrgError(e)) }),
    )
    use _ <- result.try(
      repo.update_organization(ctx.conn, ctx.classify_error, dissolved_org)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      list.try_each(host_engs, fn(eng) {
        use ended <- result.try(
          organization.end_engagement(eng, now)
          |> result.map_error(fn(e) { AbortDomain(DomainOrgError(e)) }),
        )
        repo.update_engagement_ended(ctx.conn, ctx.classify_error, ended)
        |> result.map_error(AbortStorage)
      }),
    )
    use ended_partner_eng_ids <- result.try(
      repo.end_partner_engagements_for_dissolved_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    // M5: atomically lock & end all org memberships and cross-org memberships
    // for reclaimed subjects in deterministic `id ASC` order BEFORE M6/Kukuri.
    use _ <- result.try(
      repo.end_memberships_for_org_and_subjects(
        ctx.conn,
        ctx.classify_error,
        org_id,
        managed_subjects,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    // M6: revoke pending invitations for org and ended partner engagements.
    use _ <- result.try(
      repo.revoke_pending_invitations_for_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.revoke_pending_invitations_for_engagements(
        ctx.conn,
        ctx.classify_error,
        ended_partner_eng_ids,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    // Kukuri + already-locked M3/M4a: reclaim every non-terminated managed
    // account, preserving any operator_hold and unlinking identities with
    // "reclaimed_by_operator_org_dissolve".
    use _ <- result.try(
      list.try_each(managed_accs, fn(acc) {
        let acc_ids =
          list.filter_map(locked_ids, fn(si) {
            case si.identity.subject == acc.subject {
              True -> Ok(si.identity)
              False -> Error(Nil)
            }
          })
        use pending <- result.try(
          account.reclaim_managed_account(acc, org_id, acc_ids, now)
          |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
        )
        use receipt <- result.try(
          ctx.revoke_subject(pending) |> result.map_error(AbortStorage),
        )
        use finalized <- result.try(
          account.finalize_deactivation(pending, receipt)
          |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
        )
        use _ <- result.try(
          repo.update_account(ctx.conn, ctx.classify_error, finalized.account)
          |> result.map_error(AbortStorage),
        )
        repo.unlink_identities_for_subject(
          ctx.conn,
          ctx.classify_error,
          acc.subject,
          now,
          "reclaimed_by_operator_org_dissolve",
        )
        |> result.map_error(AbortStorage)
      }),
    )
    let clean_reason = case dissolved_org.lifecycle {
      organization.OrganizationDissolved(
        kind: organization.DissolvedByOperator(reason: r),
        ..,
      ) -> r
      _ -> string.trim(reason)
    }
    let reclaimed_count = list.length(managed_accs)
    let ended_host_count = list.length(host_engs)
    let ended_partner_count = list.length(ended_partner_eng_ids)
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.OperatorActor("internal"),
        action: "organization.operator_dissolved",
        org_id: Some(org_id),
        target_subject: None,
        detail: json.object([
          #("reason", json.string(clean_reason)),
          #("reclaimed_managed_accounts_count", json.int(reclaimed_count)),
          #("ended_host_engagements_count", json.int(ended_host_count)),
          #("ended_partner_engagements_count", json.int(ended_partner_count)),
        ]),
      )
      |> result.map_error(AbortStorage),
    )
    let unlinked_ids =
      list.filter_map(locked_ids, fn(si) {
        case
          list.any(managed_accs, fn(a) { a.subject == si.identity.subject })
        {
          True -> Ok(si.identity)
          False -> Error(Nil)
        }
      })
    Ok(OperatorDissolvedOrganizationOutcome(
      organization: dissolved_org,
      reclaimed_managed_accounts_count: reclaimed_count,
      ended_host_engagements_count: ended_host_count,
      ended_partner_engagements_count: ended_partner_count,
      unlinked_identities: unlinked_ids,
    ))
  })
}

pub fn operator_allow_access_check_client(
  deps: MitamaDeps,
  client_id: ClientId,
  org_id: OrgId,
) -> Result(Nil, MitamaError) {
  run_mitama_tx(deps, fn(ctx) {
    use org_opt <- result.try(
      repo.get_organization(ctx.conn, ctx.classify_error, org_id, True)
      |> result.map_error(AbortStorage),
    )
    use _org <- result.try(case org_opt {
      None -> Error(AbortDomain(EntityNotFound("organization_not_found")))
      Some(org) ->
        case organization.is_organization_dissolved(org) {
          True -> Error(AbortDomain(ConflictError("organization_dissolved")))
          False -> Ok(org)
        }
    })
    let now = deps.clock.now()
    use _ <- result.try(
      repo.allow_access_check_client(
        ctx.conn,
        ctx.classify_error,
        client_id,
        org_id,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    repo.insert_audit_event(
      ctx.conn,
      ctx.classify_error,
      occurred_at: now,
      actor: repo.OperatorActor("internal"),
      action: "access_check_client.allowed",
      org_id: Some(org_id),
      target_subject: None,
      detail: json.object([
        #(
          "client_id",
          json.string(mikoshi_kernel.client_id_to_string(client_id)),
        ),
      ]),
    )
    |> result.map_error(AbortStorage)
  })
}

pub fn operator_revoke_access_check_client(
  deps: MitamaDeps,
  client_id: ClientId,
  org_id: OrgId,
) -> Result(Nil, MitamaError) {
  run_mitama_tx(deps, fn(ctx) {
    let now = deps.clock.now()
    use _ <- result.try(
      repo.revoke_access_check_client(
        ctx.conn,
        ctx.classify_error,
        client_id,
        org_id,
      )
      |> result.map_error(AbortStorage),
    )
    repo.insert_audit_event(
      ctx.conn,
      ctx.classify_error,
      occurred_at: now,
      actor: repo.OperatorActor("internal"),
      action: "access_check_client.revoked",
      org_id: Some(org_id),
      target_subject: None,
      detail: json.object([
        #(
          "client_id",
          json.string(mikoshi_kernel.client_id_to_string(client_id)),
        ),
      ]),
    )
    |> result.map_error(AbortStorage)
  })
}

pub type OperatorOrganizationPage {
  OperatorOrganizationPage(
    organizations: List(Organization),
    next_after: Option(OrgId),
  )
}

pub type OperatorOrgDetail {
  OperatorOrgDetail(
    summary: ManagedOrgSummary,
    access_check_clients: List(String),
  )
}

pub type OperatorAccountMembershipView {
  OperatorAccountMembershipView(
    membership: Membership,
    org_name: String,
    org_status: String,
  )
}

pub type OperatorAccountDetail {
  OperatorAccountDetail(
    account: Account,
    effective_status: String,
    has_operator_suspension: Bool,
    identities: List(repo.OperatorIdentityView),
    active_memberships: List(OperatorAccountMembershipView),
  )
}

pub type OperatorAuditEventPage {
  OperatorAuditEventPage(
    events: List(repo.AuditEventRecord),
    next_before_id: Option(Int),
  )
}

pub fn operator_list_organizations(
  deps: MitamaDeps,
  status_filter: Option(String),
  after_id: Option(OrgId),
  limit: Int,
) -> Result(OperatorOrganizationPage, MitamaError) {
  use _ <- result.try(validate_page_limit(limit))
  use _ <- result.try(case status_filter {
    None | Some("active") | Some("suspended") | Some("dissolved") -> Ok(Nil)
    Some(_) -> Error(InvalidInput("invalid_status_filter"))
  })
  run_mitama_read_tx(deps, fn(ctx) {
    use rows <- result.try(
      repo.list_organizations_paginated(
        ctx.conn,
        ctx.classify_error,
        status_filter,
        after_id,
        limit + 1,
      )
      |> result.map_error(AbortStorage),
    )
    let page = list.take(rows, limit)
    let next_after = case list.length(rows) > limit {
      True ->
        list.last(page)
        |> result.map(fn(o) { Some(o.id) })
        |> result.unwrap(None)
      False -> None
    }
    Ok(OperatorOrganizationPage(organizations: page, next_after: next_after))
  })
}

pub fn operator_get_organization(
  deps: MitamaDeps,
  org_id: OrgId,
) -> Result(OperatorOrgDetail, MitamaError) {
  let now = deps.clock.now()
  run_mitama_read_tx(deps, fn(ctx) {
    use summary <- result.try(
      load_managed_org_summary(ctx.conn, ctx.classify_error, org_id, now)
      |> result.map_error(fn(ab) {
        case ab {
          AbortDomain(EntityNotFound("org_not_found")) ->
            AbortDomain(EntityNotFound("organization_not_found"))
          other -> other
        }
      }),
    )
    use clients <- result.try(
      repo.list_access_check_clients_by_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
      )
      |> result.map_error(AbortStorage),
    )
    Ok(OperatorOrgDetail(summary: summary, access_check_clients: clients))
  })
}

pub fn operator_get_account(
  deps: MitamaDeps,
  subject: Subject,
) -> Result(OperatorAccountDetail, MitamaError) {
  run_mitama_read_tx(deps, fn(ctx) {
    use acc_opt <- result.try(
      repo.get_account(ctx.conn, ctx.classify_error, subject, False)
      |> result.map_error(AbortStorage),
    )
    use acc <- result.try(case acc_opt {
      None -> Error(AbortDomain(EntityNotFound("account_not_found")))
      Some(a) -> Ok(a)
    })
    use identities <- result.try(
      repo.list_all_identities_with_block_status_by_subject(
        ctx.conn,
        ctx.classify_error,
        subject,
      )
      |> result.map_error(AbortStorage),
    )
    use mems <- result.try(
      repo.list_active_memberships_by_subject(
        ctx.conn,
        ctx.classify_error,
        subject,
        False,
      )
      |> result.map_error(AbortStorage),
    )
    use mem_views <- result.try(
      list.try_map(mems, fn(sm) {
        use org_opt <- result.try(
          repo.get_organization(
            ctx.conn,
            ctx.classify_error,
            sm.membership.org_id,
            False,
          )
          |> result.map_error(AbortStorage),
        )
        let #(org_name, org_status) = case org_opt {
          Some(o) -> #(o.name, org_status_string(o))
          None -> #("", "dissolved")
        }
        Ok(OperatorAccountMembershipView(
          membership: sm.membership,
          org_name: org_name,
          org_status: org_status,
        ))
      }),
    )
    let has_active_blocked_id =
      list.any(identities, fn(iv) {
        iv.is_operator_blocked && account.is_identity_active(iv.identity)
      })
    let has_op_susp =
      account.has_operator_suspension(acc) || has_active_blocked_id
    let effective_status = case acc.lifecycle {
      account.AccountTerminated(..) -> "terminated"
      account.AccountSuspended(account.BothSuspended(..)) -> "suspended_both"
      account.AccountSuspended(account.OperatorSuspended(..)) ->
        "suspended_operator"
      account.AccountSuspended(account.OrgSuspended(..)) ->
        case has_active_blocked_id {
          True -> "suspended_both"
          False -> "suspended_org"
        }
      account.AccountActive ->
        case has_active_blocked_id {
          True -> "suspended_operator"
          False -> "active"
        }
    }
    Ok(OperatorAccountDetail(
      account: acc,
      effective_status: effective_status,
      has_operator_suspension: has_op_susp,
      identities: identities,
      active_memberships: mem_views,
    ))
  })
}

pub type AuditEventRecord =
  repo.AuditEventRecord

const max_pg_bigint = 9_223_372_036_854_775_807

pub fn operator_list_audit_events(
  deps: MitamaDeps,
  org_id_opt: Option(OrgId),
  target_subject_opt: Option(Subject),
  action_opt: Option(String),
  before_id_opt: Option(Int),
  limit: Int,
) -> Result(OperatorAuditEventPage, MitamaError) {
  use _ <- result.try(validate_page_limit(limit))
  use _ <- result.try(case before_id_opt {
    Some(id) if id <= 0 || id > max_pg_bigint ->
      Error(InvalidInput("invalid_before_id"))
    _ -> Ok(Nil)
  })
  use clean_action <- result.try(case action_opt {
    None -> Ok(None)
    Some(raw) ->
      case string.trim(raw) {
        "" -> Error(InvalidInput("invalid_action"))
        trimmed -> Ok(Some(trimmed))
      }
  })
  run_mitama_read_tx(deps, fn(ctx) {
    use rows <- result.try(
      repo.list_audit_events(
        ctx.conn,
        ctx.classify_error,
        org_id_opt,
        target_subject_opt,
        clean_action,
        before_id_opt,
        limit + 1,
      )
      |> result.map_error(AbortStorage),
    )
    let page = list.take(rows, limit)
    let next_before_id = case list.length(rows) > limit {
      True ->
        list.last(page)
        |> result.map(fn(e) { Some(e.id) })
        |> result.unwrap(None)
      False -> None
    }
    Ok(OperatorAuditEventPage(events: page, next_before_id: next_before_id))
  })
}

fn validate_page_limit(limit: Int) -> Result(Nil, MitamaError) {
  case limit >= 1 && limit <= 200 {
    True -> Ok(Nil)
    False -> Error(InvalidInput("invalid_limit"))
  }
}

// ---------------------------------------------------------------------------
// Authenticated Actor & OrgOwner APIs
// ---------------------------------------------------------------------------

pub fn get_actor_summary(
  deps: MitamaDeps,
  actor_subject: Subject,
) -> Result(ActorSummary, MitamaError) {
  let now = deps.clock.now()
  run_mitama_read_tx(deps, fn(ctx) {
    use #(acc, ids) <- result.try(require_usable_actor(
      ctx.conn,
      ctx.classify_error,
      actor_subject,
    ))
    use mems <- result.try(
      repo.list_active_memberships_by_subject(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
        False,
      )
      |> result.map_error(AbortStorage),
    )
    use mem_summaries <- result.try(
      list.try_map(mems, fn(sm) {
        let m = sm.membership
        use org_opt <- result.try(
          repo.get_organization(ctx.conn, ctx.classify_error, m.org_id, False)
          |> result.map_error(AbortStorage),
        )
        let #(org_name, org_dissolved, org_suspended, org_status) = case
          org_opt
        {
          Some(o) -> #(
            o.name,
            organization.is_organization_dissolved(o),
            organization.is_organization_suspended(o),
            org_status_string(o),
          )
          None -> #("", True, False, "dissolved")
        }
        use eng_active <- result.try(case m.basis {
          UnderEngagement(eid) ->
            repo.get_engagement(ctx.conn, ctx.classify_error, eid, False)
            |> result.map_error(AbortStorage)
            |> result.try(fn(eo) {
              case eo {
                None -> Ok(Some(False))
                Some(e) ->
                  is_engagement_usable(ctx.conn, ctx.classify_error, e, now)
                  |> result.map(Some)
              }
            })
          HomeMembership | DirectMembership -> Ok(None)
        })
        Ok(ActorMembershipSummary(
          org_id: m.org_id,
          org_name: org_name,
          org_dissolved: org_dissolved,
          org_suspended: org_suspended,
          org_status: org_status,
          basis: m.basis,
          role: m.role,
          engagement_active: eng_active,
        ))
      }),
    )
    let owned_org_ids =
      list.filter_map(mems, fn(sm) {
        case sm.membership.role {
          OrgOwner -> Ok(sm.membership.org_id)
          OrgMember -> Error(Nil)
        }
      })
    use managed_orgs <- result.try(
      list.try_map(owned_org_ids, fn(oid) {
        load_managed_org_summary(ctx.conn, ctx.classify_error, oid, now)
      }),
    )
    use usable_stored <- result.try(
      repo.list_usable_identities_by_subject(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
        False,
      )
      |> result.map_error(AbortStorage),
    )
    let id_summaries =
      list.map(usable_stored, fn(si) {
        ActorIdentitySummary(id: si.id, identity: si.identity)
      })
    Ok(ActorSummary(
      account: acc,
      identities: ids,
      identity_summaries: id_summaries,
      memberships: mem_summaries,
      managed_orgs: managed_orgs,
    ))
  })
}

/// Links an additional verified external identity (e.g. a WebAuthn Passkey) onto
/// an authenticated, usable account following the strict `M1 -> M3 -> M4` lock DAG.
pub fn link_external_identity_authenticated(
  deps: MitamaDeps,
  actor_subject: Subject,
  identity: VerifiedExternalIdentity,
) -> Result(ActorIdentitySummary, MitamaError) {
  let provider = mikoshi_contracts.verified_identity_provider(identity)
  let provider_sub = mikoshi_contracts.verified_identity_sub(identity)
  run_mitama_tx(deps, fn(ctx) {
    // Peek ownership so M1 Organization lock precedes M3 Account lock.
    use peek_opt <- result.try(
      repo.get_account(ctx.conn, ctx.classify_error, actor_subject, False)
      |> result.map_error(AbortStorage),
    )
    use peek <- result.try(case peek_opt {
      None -> Error(AbortDomain(Unauthenticated))
      Some(a) -> Ok(a)
    })
    use _ <- result.try(case peek.ownership {
      OwnedByOrg(oid) ->
        repo.get_organization(ctx.conn, ctx.classify_error, oid, True)
        |> result.map_error(AbortStorage)
        |> result.try(fn(o_opt) {
          case o_opt {
            Some(o) ->
              case organization.is_organization_active(o) {
                True -> Ok(Nil)
                False -> Error(AbortDomain(Unauthenticated))
              }
            None -> Error(AbortDomain(Unauthenticated))
          }
        })
      SelfOwned -> Ok(Nil)
    })
    use #(acc, _) <- result.try(require_usable_actor_locked(
      ctx.conn,
      ctx.classify_error,
      actor_subject,
    ))
    use _ <- result.try(
      repo.lock_external_identity_keys_sorted(ctx.conn, ctx.classify_error, [
        #(provider, provider_sub),
      ])
      |> result.map_error(AbortStorage),
    )
    use blocked <- result.try(
      repo.is_external_identity_blocked_by_operator(
        ctx.conn,
        ctx.classify_error,
        provider,
        provider_sub,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case blocked {
      True -> Error(AbortDomain(Forbidden("identity_blocked_by_operator")))
      False -> Ok(Nil)
    })
    use existing <- result.try(
      repo.find_active_identity_by_provider_sub(
        ctx.conn,
        ctx.classify_error,
        provider,
        provider_sub,
        True,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case existing {
      Some(_) -> Error(AbortDomain(ConflictError("identity_already_linked")))
      None -> Ok(Nil)
    })
    use usable_stored <- result.try(
      repo.list_usable_identities_by_subject(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
        False,
      )
      |> result.map_error(AbortStorage),
    )
    let now = deps.clock.now()
    use new_ext <- result.try(
      account.validate_link_additional_identity(
        acc,
        list.map(usable_stored, fn(s) { s.identity }),
        identity,
        now,
      )
      |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
    )
    let next_profile =
      account.merge_profile_from_identity(acc.profile, identity, now)
    use _ <- result.try(case next_profile != acc.profile {
      True ->
        repo.update_account(
          ctx.conn,
          ctx.classify_error,
          account.Account(..acc, profile: next_profile),
        )
        |> result.map_error(AbortStorage)
      False -> Ok(Nil)
    })
    use _ <- result.try(
      repo.insert_external_identity(ctx.conn, ctx.classify_error, new_ext)
      |> result.map_error(fn(se) {
        case se {
          Conflict(_) -> AbortDomain(ConflictError("identity_already_linked"))
          other -> AbortStorage(other)
        }
      }),
    )
    use inserted_opt <- result.try(
      repo.find_active_identity_by_provider_sub(
        ctx.conn,
        ctx.classify_error,
        provider,
        provider_sub,
        False,
      )
      |> result.map_error(AbortStorage),
    )
    use inserted <- result.try(case inserted_opt {
      Some(si) -> Ok(si)
      None -> Error(AbortStorage(StorageFailure("inserted_identity_missing")))
    })
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "identity.linked",
        org_id: ownership_org_opt(acc),
        target_subject: Some(actor_subject),
        detail: json.object([#("provider", json.string(provider))]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(ActorIdentitySummary(id: inserted.id, identity: inserted.identity))
  })
}

/// Self-service unlinking of one external identity owned by `actor_subject`,
/// preserving at least one active verified-email identity and preventing
/// managed employees from detaching corporate email identities.
pub fn unlink_own_external_identity(
  deps: MitamaDeps,
  actor_subject: Subject,
  identity_row_id: Int,
) -> Result(ExternalIdentity, MitamaError) {
  use _ <- result.try(
    case identity_row_id > 0 && identity_row_id <= max_pg_bigint {
      True -> Ok(Nil)
      False -> Error(InvalidInput("invalid_identity_id"))
    },
  )
  run_mitama_tx(deps, fn(ctx) {
    use peek_opt <- result.try(
      repo.get_account(ctx.conn, ctx.classify_error, actor_subject, False)
      |> result.map_error(AbortStorage),
    )
    use peek <- result.try(case peek_opt {
      None -> Error(AbortDomain(Unauthenticated))
      Some(a) -> Ok(a)
    })
    use _ <- result.try(case peek.ownership {
      OwnedByOrg(oid) ->
        repo.get_organization(ctx.conn, ctx.classify_error, oid, True)
        |> result.map_error(AbortStorage)
        |> result.try(fn(o_opt) {
          case o_opt {
            Some(o) ->
              case organization.is_organization_active(o) {
                True -> Ok(Nil)
                False -> Error(AbortDomain(Unauthenticated))
              }
            None -> Error(AbortDomain(Unauthenticated))
          }
        })
      SelfOwned -> Ok(Nil)
    })
    use acc_opt <- result.try(
      repo.get_account_for_no_key_update(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
      )
      |> result.map_error(AbortStorage),
    )
    use acc <- result.try(case acc_opt {
      None -> Error(AbortDomain(Unauthenticated))
      Some(a) -> Ok(a)
    })
    use stored_ids <- result.try(
      repo.list_active_identities_by_subject(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
        True,
      )
      |> result.map_error(AbortStorage),
    )
    use has_blocked <- result.try(
      repo.has_operator_blocked_active_identity(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case has_blocked {
      True -> Error(AbortDomain(Unauthenticated))
      False -> Ok(Nil)
    })
    use _ <- result.try(
      case
        account.is_usable_account(
          acc,
          list.map(stored_ids, fn(si) { si.identity }),
        )
      {
        True -> Ok(Nil)
        False -> Error(AbortDomain(Unauthenticated))
      },
    )
    use target_stored <- result.try(
      case list.find(stored_ids, fn(si) { si.id == identity_row_id }) {
        Error(Nil) -> Error(AbortDomain(EntityNotFound("identity_not_found")))
        Ok(si) -> Ok(si)
      },
    )
    use _ <- result.try(
      repo.lock_external_identity_keys_sorted(ctx.conn, ctx.classify_error, [
        #(target_stored.identity.provider, target_stored.identity.provider_sub),
      ])
      |> result.map_error(AbortStorage),
    )
    use usable_stored <- result.try(
      repo.list_usable_identities_by_subject(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
        False,
      )
      |> result.map_error(AbortStorage),
    )
    let remaining_usable =
      usable_stored
      |> list.filter(fn(si) { si.id != target_stored.id })
      |> list.map(fn(si) { si.identity })
    let now = deps.clock.now()
    use unlinked <- result.try(
      account.unlink_self_identity(
        acc,
        target_stored.identity,
        remaining_usable,
        now,
      )
      |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
    )
    use _ <- result.try(
      repo.update_identity(
        ctx.conn,
        ctx.classify_error,
        target_stored.id,
        unlinked,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "identity.unlinked_by_self",
        org_id: ownership_org_opt(acc),
        target_subject: Some(actor_subject),
        detail: json.object([
          #("identity_id", json.int(target_stored.id)),
          #("provider", json.string(unlinked.provider)),
        ]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(unlinked)
  })
}

fn is_engagement_usable(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  eng: Engagement,
  now: Timestamp,
) -> Result(Bool, ScopedAbort(MitamaError)) {
  case organization.is_engagement_active(eng, now), eng.partner {
    False, _ -> Ok(False)
    True, PartnerIndividual -> Ok(True)
    True, PartnerOrg(pid) ->
      repo.get_organization(conn, classify, pid, False)
      |> result.map_error(AbortStorage)
      |> result.map(fn(po) {
        option.map(po, organization.is_organization_active)
        |> option.unwrap(False)
      })
  }
}

/// Returns the organization management view for an authenticated `OrgOwner`
/// including managed employees (bound/unbound/suspended + pending bind invite),
/// active memberships (with account email/ownership), engagements, and live
/// pending invitations.
pub fn get_organization_management_view(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
) -> Result(ManagedOrgSummary, MitamaError) {
  let now = deps.clock.now()
  run_mitama_read_tx(deps, fn(ctx) {
    use _ <- result.try(require_usable_org_owner(
      ctx.conn,
      ctx.classify_error,
      org_id,
      actor_subject,
    ))
    load_managed_org_summary(ctx.conn, ctx.classify_error, org_id, now)
  })
}

fn load_managed_org_summary(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  oid: OrgId,
  now: Timestamp,
) -> Result(ManagedOrgSummary, ScopedAbort(MitamaError)) {
  use org_opt <- result.try(
    repo.get_organization(conn, classify, oid, False)
    |> result.map_error(AbortStorage),
  )
  case org_opt {
    None -> Error(AbortDomain(EntityNotFound("org_not_found")))
    Some(org) -> {
      use managed_accs <- result.try(
        repo.list_managed_accounts_by_org(conn, classify, oid)
        |> result.map_error(AbortStorage),
      )
      use org_mems <- result.try(
        repo.list_active_memberships_by_org(conn, classify, oid, False)
        |> result.map_error(AbortStorage),
      )
      use engs <- result.try(
        repo.list_engagements_by_org(conn, classify, oid)
        |> result.map_error(AbortStorage),
      )
      use eng_summaries <- result.try(
        list.try_map(engs, fn(eg) {
          let time_active = organization.is_engagement_active(eg, now)
          let is_expired = !time_active && option.is_none(eg.ended_at)
          use partner_active <- result.try(case time_active {
            True -> is_engagement_partner_org_active(conn, classify, eg)
            False -> Ok(True)
          })
          let partner_suspended = time_active && !partner_active
          Ok(ManagedEngagementSummary(
            engagement: eg,
            is_active: time_active && partner_active,
            is_expired: is_expired,
            partner_suspended: partner_suspended,
          ))
        }),
      )
      use invs <- result.try(
        repo.list_pending_invitations_by_org(conn, classify, oid, now)
        |> result.map_error(AbortStorage),
      )
      let memberships = list.map(org_mems, fn(sm) { sm.membership })
      let all_subjects =
        list.append(
          list.map(managed_accs, fn(a) { a.subject }),
          list.map(memberships, fn(m) { m.subject }),
        )
      use all_accs <- result.try(
        repo.list_accounts_by_subjects(conn, classify, all_subjects)
        |> result.map_error(AbortStorage),
      )
      use all_ids <- result.try(
        repo.list_active_identities_by_subjects(conn, classify, all_subjects)
        |> result.map_error(AbortStorage),
      )
      use blocked_subs <- result.try(
        repo.list_subjects_with_operator_blocked_active_identity(
          conn,
          classify,
          all_subjects,
        )
        |> result.map_error(AbortStorage),
      )
      let employee_summaries =
        list.map(managed_accs, fn(acc) {
          let active_ids =
            list.filter(all_ids, fn(si) { si.identity.subject == acc.subject })
          let active_email = primary_identity_email(active_ids)
          let role = case
            list.find(memberships, fn(m) { m.subject == acc.subject })
          {
            Ok(m) -> m.role
            Error(Nil) -> OrgMember
          }
          let bind_inv =
            list.find(invs, fn(inv) {
              case inv.target {
                BindManagedAccount(tsub) -> tsub == acc.subject
                JoinOrganization(..) -> False
              }
            })
          let #(pinv_id, pinv_email, pinv_exp) = case bind_inv {
            Ok(inv) -> #(
              Some(inv.id),
              Some(inv.normalized_email),
              Some(inv.expires_at),
            )
            Error(Nil) -> #(None, None, None)
          }
          ManagedEmployeeSummary(
            account: acc,
            role: role,
            is_bound: !list.is_empty(active_ids),
            effective_status: effective_account_status(acc, blocked_subs),
            active_email: active_email,
            pending_invitation_id: pinv_id,
            pending_invitation_email: pinv_email,
            pending_invitation_expires_at: pinv_exp,
          )
        })
      let member_summaries =
        list.map(memberships, fn(m) {
          let acc_opt = list.find(all_accs, fn(a) { a.subject == m.subject })
          let active_ids =
            list.filter(all_ids, fn(si) { si.identity.subject == m.subject })
          let #(display_name, owner_org_id, account_status) = case acc_opt {
            Ok(a) -> #(
              a.profile.display_name,
              ownership_org_opt(a),
              effective_account_status(a, blocked_subs),
            )
            Error(Nil) -> #(None, None, "unknown")
          }
          OrgMemberSummary(
            membership: m,
            display_name: display_name,
            active_email: primary_identity_email(active_ids),
            owner_org_id: owner_org_id,
            is_bound: !list.is_empty(active_ids),
            account_status: account_status,
          )
        })
      Ok(ManagedOrgSummary(
        organization: org,
        managed_accounts: managed_accs,
        memberships: memberships,
        engagements: engs,
        engagement_summaries: eng_summaries,
        pending_invitations: invs,
        employee_summaries: employee_summaries,
        member_summaries: member_summaries,
      ))
    }
  }
}

fn primary_identity_email(ids: List(repo.StoredIdentity)) -> Option(String) {
  case ids {
    [] -> None
    [first, ..] ->
      case mikoshi_contracts.inspect_asserted_email(first.identity.email) {
        mikoshi_contracts.VerifiedEmailView(raw:, ..) -> Some(raw)
        mikoshi_contracts.UnverifiedEmailView(raw) -> Some(raw)
        mikoshi_contracts.NoEmailView -> None
      }
  }
}

fn effective_account_status(
  acc: Account,
  blocked_subs: List(Subject),
) -> String {
  case account.is_account_terminated(acc) {
    True -> "terminated"
    False ->
      case
        account.has_operator_suspension(acc)
        || list.contains(blocked_subs, acc.subject)
      {
        True -> "suspended_operator"
        False -> account_status_string(acc.lifecycle)
      }
  }
}

fn account_status_string(lc: account.AccountLifecycle) -> String {
  case lc {
    account.AccountActive -> "active"
    account.AccountSuspended(account.OperatorSuspended(..))
    | account.AccountSuspended(account.BothSuspended(..)) ->
      "suspended_operator"
    account.AccountSuspended(account.OrgSuspended(..)) -> "suspended_org"
    account.AccountTerminated(..) -> "terminated"
  }
}

pub fn provision_employee(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
  email: String,
  display_name: Option(String),
  role: OrgRole,
  invite_ttl_seconds: Int,
) -> Result(ProvisionedAccount, MitamaError) {
  use _ <- result.try(validate_ttl(invite_ttl_seconds))
  use norm_email <- result.try(
    mikoshi_contracts.normalize_email(email)
    |> result.replace_error(InvalidInput("invalid_email")),
  )
  run_mitama_tx(deps, fn(ctx) {
    use org <- result.try(require_active_org_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
    ))
    use _ <- result.try(require_usable_org_owner_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
      actor_subject,
    ))
    use _ <- result.try(ensure_email_not_operator_held(
      ctx.conn,
      ctx.classify_error,
      org_id,
      norm_email,
      None,
    ))
    use dup_email <- result.try(
      repo.has_active_managed_identity_with_email(
        ctx.conn,
        ctx.classify_error,
        org_id,
        norm_email,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case dup_email {
      True ->
        Error(AbortDomain(ConflictError("active_managed_email_already_exists")))
      False -> Ok(Nil)
    })
    let now = deps.clock.now()
    use expires_at <- result.try(
      add_ttl(now, invite_ttl_seconds) |> result.map_error(AbortDomain),
    )
    use _ <- result.try(
      repo.expire_elapsed_pending_invitations_for_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use dup_pending <- result.try(
      repo.has_live_pending_invitation_for_org_and_email(
        ctx.conn,
        ctx.classify_error,
        org_id,
        norm_email,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case dup_pending {
      True ->
        Error(AbortDomain(ConflictError("pending_invitation_already_exists")))
      False -> Ok(Nil)
    })
    use emp_sub <- result.try(
      gen_subject(deps) |> result.map_error(AbortDomain),
    )
    let acc = account.create_managed_account(emp_sub, org.id, display_name, now)
    use mem <- result.try(
      membership.create_home_membership(org, acc, role, now)
      |> result.map_error(fn(e) { AbortDomain(DomainMembershipError(e)) }),
    )
    use #(inv, ticket) <- result.try(
      build_bind_invitation(
        deps,
        org,
        acc,
        email,
        expires_at,
        Some(actor_subject),
        now,
      )
      |> result.map_error(AbortDomain),
    )
    use _ <- result.try(
      repo.insert_account(ctx.conn, ctx.classify_error, acc)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_membership(ctx.conn, ctx.classify_error, mem)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_invitation(ctx.conn, ctx.classify_error, inv)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "employee.provisioned",
        org_id: Some(org.id),
        target_subject: Some(emp_sub),
        detail: json.object([#("role", json.string(role_string(role)))]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(ProvisionedAccount(
      account: acc,
      membership: mem,
      invitation: inv,
      ticket: ticket,
    ))
  })
}

/// Reissues a bind invitation for an unbound, non-terminated managed employee
/// without calling `withdraw_subject` (for lost or expired initial invites).
pub fn reissue_managed_bind_invitation(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
  target_subject: Subject,
  email: String,
  invite_ttl_seconds: Int,
) -> Result(IssuedInvitation, MitamaError) {
  use _ <- result.try(validate_ttl(invite_ttl_seconds))
  use norm_email <- result.try(
    mikoshi_contracts.normalize_email(email)
    |> result.replace_error(InvalidInput("invalid_email")),
  )
  run_mitama_tx(deps, fn(ctx) {
    use org <- result.try(require_active_org_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
    ))
    use locked_accs <- result.try(
      repo.lock_accounts_sorted(ctx.conn, ctx.classify_error, [
        actor_subject,
        target_subject,
      ])
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(require_usable_org_owner_after_m3_lock(
      ctx.conn,
      ctx.classify_error,
      org_id,
      actor_subject,
      locked_accs,
    ))
    use target <- result.try(
      case list.find(locked_accs, fn(a) { a.subject == target_subject }) {
        Error(Nil) -> Error(AbortDomain(EntityNotFound("account_not_found")))
        Ok(a) -> Ok(a)
      },
    )
    use _ <- result.try(case account.is_owned_by_org(target, org_id) {
      True -> Ok(Nil)
      False -> Error(AbortDomain(Forbidden("account_not_managed_by_org")))
    })
    use _ <- result.try(case target.lifecycle {
      account.AccountTerminated(..) ->
        Error(AbortDomain(DomainAccountError(account.AccountAlreadyTerminated)))
      _ -> ensure_not_operator_held(ctx.conn, ctx.classify_error, target)
    })
    use stored_ids <- result.try(
      repo.list_active_identities_by_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
        True,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case list.is_empty(stored_ids) {
      True -> Ok(Nil)
      False ->
        Error(
          AbortDomain(ConflictError("account_already_bound_use_unlink_reinvite")),
        )
    })
    use _ <- result.try(ensure_email_not_operator_held(
      ctx.conn,
      ctx.classify_error,
      org_id,
      norm_email,
      Some(target_subject),
    ))
    use dup_email <- result.try(
      repo.has_other_active_managed_identity_with_email(
        ctx.conn,
        ctx.classify_error,
        org_id,
        norm_email,
        target_subject,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case dup_email {
      True ->
        Error(AbortDomain(ConflictError("active_managed_email_already_exists")))
      False -> Ok(Nil)
    })
    let now = deps.clock.now()
    use expires_at <- result.try(
      add_ttl(now, invite_ttl_seconds) |> result.map_error(AbortDomain),
    )
    use _ <- result.try(
      repo.expire_elapsed_pending_invitations_for_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use dup_pending <- result.try(
      repo.has_other_live_pending_invitation_for_org_and_email(
        ctx.conn,
        ctx.classify_error,
        org_id,
        norm_email,
        target_subject,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case dup_pending {
      True ->
        Error(AbortDomain(ConflictError("pending_invitation_already_exists")))
      False -> Ok(Nil)
    })
    use _ <- result.try(
      repo.revoke_pending_bind_invitations_for_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use #(inv, ticket) <- result.try(
      build_bind_invitation(
        deps,
        org,
        target,
        email,
        expires_at,
        Some(actor_subject),
        now,
      )
      |> result.map_error(AbortDomain),
    )
    use _ <- result.try(
      repo.insert_invitation(ctx.conn, ctx.classify_error, inv)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "employee.bind_invitation_reissued",
        org_id: Some(org_id),
        target_subject: Some(target_subject),
        detail: json.object([
          #(
            "invitation_id",
            json.string(mitama_account.invitation_id_to_string(inv.id)),
          ),
        ]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(IssuedInvitation(invitation: inv, ticket: ticket))
  })
}

pub fn suspend_managed_account(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
  target_subject: Subject,
  reason: String,
) -> Result(Account, MitamaError) {
  run_deactivation_tx(deps, metrics.MetricAccountSuspend, fn(ctx) {
    use #(locked_orgs, target_opt, owner_orgs) <- result.try(
      repo.lock_orgs_and_accounts_for_owner_check(
        ctx.conn,
        ctx.classify_error,
        [org_id],
        target_subject,
        [actor_subject],
      )
      |> result.map_error(AbortStorage),
    )
    use _org <- result.try(require_active_locked_org(locked_orgs, org_id))
    use _ <- result.try(require_usable_org_owner_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
      actor_subject,
    ))
    use target <- result.try(case target_opt {
      None -> Error(AbortDomain(EntityNotFound("account_not_found")))
      Some(a) -> Ok(a)
    })
    use _ <- result.try(case account.is_owned_by_org(target, org_id) {
      True -> Ok(Nil)
      False -> Error(AbortDomain(Forbidden("account_not_managed_by_org")))
    })
    use _ <- result.try(ensure_not_operator_held(
      ctx.conn,
      ctx.classify_error,
      target,
    ))
    use _ <- result.try(check_last_owner_across_orgs(
      ctx.conn,
      ctx.classify_error,
      locked_orgs,
      owner_orgs,
      target_subject,
    ))
    // Sample `now` strictly AFTER acquiring M3 Account FOR UPDATE lock.
    let now = deps.clock.now()
    use pending <- result.try(
      account.suspend_account(target, reason, account.SuspendedByOrg, now)
      |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
    )
    use receipt <- result.try(
      ctx.revoke_subject(pending) |> result.map_error(AbortStorage),
    )
    use finalized <- result.try(
      account.finalize_deactivation(pending, receipt)
      |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
    )
    use _ <- result.try(
      repo.update_account(ctx.conn, ctx.classify_error, finalized.account)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "employee.suspended",
        org_id: Some(org_id),
        target_subject: Some(target_subject),
        detail: json.object([#("reason", json.string(string.trim(reason)))]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(finalized.account)
  })
}

pub fn resume_managed_account(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
  target_subject: Subject,
) -> Result(Account, MitamaError) {
  run_mitama_tx(deps, fn(ctx) {
    use _org <- result.try(require_active_org_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
    ))
    use locked_accs <- result.try(
      repo.lock_accounts_sorted(ctx.conn, ctx.classify_error, [
        actor_subject,
        target_subject,
      ])
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(require_usable_org_owner_after_m3_lock(
      ctx.conn,
      ctx.classify_error,
      org_id,
      actor_subject,
      locked_accs,
    ))
    use target <- result.try(
      case list.find(locked_accs, fn(a) { a.subject == target_subject }) {
        Error(Nil) -> Error(AbortDomain(EntityNotFound("account_not_found")))
        Ok(a) -> Ok(a)
      },
    )
    use has_blocked <- result.try(
      repo.has_operator_blocked_active_identity(
        ctx.conn,
        ctx.classify_error,
        target.subject,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      case account.has_operator_suspension(target) || has_blocked {
        True ->
          Error(
            AbortDomain(DomainAccountError(
              account.CannotResumeOperatorSuspension,
            )),
          )
        False -> Ok(Nil)
      },
    )
    use resumed <- result.try(
      account.resume_managed_account(target, org_id)
      |> result.map_error(fn(e) {
        case e {
          account.AccountNotManagedByOrg ->
            AbortDomain(Forbidden("account_not_managed_by_org"))
          other -> AbortDomain(DomainAccountError(other))
        }
      }),
    )
    let now = deps.clock.now()
    use _ <- result.try(
      repo.update_account(ctx.conn, ctx.classify_error, resumed)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "employee.resumed",
        org_id: Some(org_id),
        target_subject: Some(target_subject),
        detail: json.object([]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(resumed)
  })
}

pub fn reclaim_managed_account(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
  target_subject: Subject,
) -> Result(Account, MitamaError) {
  reclaim_managed_account_with_unlinked(
    deps,
    actor_subject,
    org_id,
    target_subject,
  )
  |> result.map(fn(pair) { pair.0 })
}

pub fn reclaim_managed_account_with_unlinked(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
  target_subject: Subject,
) -> Result(#(Account, List(ExternalIdentity)), MitamaError) {
  run_deactivation_tx(deps, metrics.MetricAccountReclaim, fn(ctx) {
    use #(locked_orgs, target_opt, owner_orgs) <- result.try(
      repo.lock_orgs_and_accounts_for_owner_check(
        ctx.conn,
        ctx.classify_error,
        [org_id],
        target_subject,
        [actor_subject],
      )
      |> result.map_error(AbortStorage),
    )
    use _org <- result.try(require_active_locked_org(locked_orgs, org_id))
    use _ <- result.try(require_usable_org_owner_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
      actor_subject,
    ))
    use target <- result.try(case target_opt {
      None -> Error(AbortDomain(EntityNotFound("account_not_found")))
      Some(a) -> Ok(a)
    })
    use _ <- result.try(case account.is_owned_by_org(target, org_id) {
      True -> Ok(Nil)
      False -> Error(AbortDomain(Forbidden("account_not_managed_by_org")))
    })
    use _ <- result.try(check_last_owner_across_orgs(
      ctx.conn,
      ctx.classify_error,
      locked_orgs,
      owner_orgs,
      target_subject,
    ))
    use stored_ids <- result.try(
      repo.list_active_identities_by_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
        True,
      )
      |> result.map_error(AbortStorage),
    )
    let now = deps.clock.now()
    use pending <- result.try(
      account.reclaim_managed_account(
        target,
        org_id,
        list.map(stored_ids, fn(si) { si.identity }),
        now,
      )
      |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
    )
    use receipt <- result.try(
      ctx.revoke_subject(pending) |> result.map_error(AbortStorage),
    )
    use finalized <- result.try(
      account.finalize_deactivation(pending, receipt)
      |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
    )
    use _ <- result.try(
      repo.update_account(ctx.conn, ctx.classify_error, finalized.account)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.unlink_identities_for_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
        now,
        "reclaimed_by_org",
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.end_all_memberships_for_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.revoke_pending_bind_invitations_for_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "employee.reclaimed",
        org_id: Some(org_id),
        target_subject: Some(target_subject),
        detail: json.object([
          #(
            "preserved_operator_hold",
            json.bool(account.has_operator_suspension(finalized.account)),
          ),
        ]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(#(finalized.account, list.map(stored_ids, fn(si) { si.identity })))
  })
}

pub fn unlink_and_reinvite_managed_account(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
  target_subject: Subject,
  new_email: String,
  reason: String,
  invite_ttl_seconds: Int,
) -> Result(UnlinkReinviteOutcome, MitamaError) {
  use _ <- result.try(validate_ttl(invite_ttl_seconds))
  use norm_email <- result.try(
    mikoshi_contracts.normalize_email(new_email)
    |> result.replace_error(InvalidInput("invalid_email")),
  )
  run_deactivation_tx(deps, metrics.MetricIdentityUnlink, fn(ctx) {
    use #(locked_orgs, target_opt, owner_orgs) <- result.try(
      repo.lock_orgs_and_accounts_for_owner_check(
        ctx.conn,
        ctx.classify_error,
        [org_id],
        target_subject,
        [actor_subject],
      )
      |> result.map_error(AbortStorage),
    )
    use org <- result.try(require_active_locked_org(locked_orgs, org_id))
    use _ <- result.try(require_usable_org_owner_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
      actor_subject,
    ))
    use target <- result.try(case target_opt {
      None -> Error(AbortDomain(EntityNotFound("account_not_found")))
      Some(a) -> Ok(a)
    })
    use _ <- result.try(case account.is_owned_by_org(target, org_id) {
      True -> Ok(Nil)
      False -> Error(AbortDomain(Forbidden("account_not_managed_by_org")))
    })
    use _ <- result.try(ensure_not_operator_held(
      ctx.conn,
      ctx.classify_error,
      target,
    ))
    use _ <- result.try(check_last_owner_across_orgs(
      ctx.conn,
      ctx.classify_error,
      locked_orgs,
      owner_orgs,
      target_subject,
    ))
    use stored_ids <- result.try(
      repo.list_active_identities_by_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
        True,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(ensure_email_not_operator_held(
      ctx.conn,
      ctx.classify_error,
      org_id,
      norm_email,
      Some(target_subject),
    ))
    use dup_email <- result.try(
      repo.has_other_active_managed_identity_with_email(
        ctx.conn,
        ctx.classify_error,
        org_id,
        norm_email,
        target_subject,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case dup_email {
      True ->
        Error(AbortDomain(ConflictError("active_managed_email_already_exists")))
      False -> Ok(Nil)
    })
    let now = deps.clock.now()
    use expires_at <- result.try(
      add_ttl(now, invite_ttl_seconds) |> result.map_error(AbortDomain),
    )
    use _ <- result.try(
      repo.expire_elapsed_pending_invitations_for_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use dup_pending <- result.try(
      repo.has_other_live_pending_invitation_for_org_and_email(
        ctx.conn,
        ctx.classify_error,
        org_id,
        norm_email,
        target_subject,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case dup_pending {
      True ->
        Error(AbortDomain(ConflictError("pending_invitation_already_exists")))
      False -> Ok(Nil)
    })
    let clean_reason = case string.trim(reason) {
      "" -> "unlinked_by_org"
      r -> r
    }
    use pending <- result.try(
      account.unlink_managed_account_identities(
        target,
        org_id,
        list.map(stored_ids, fn(si) { si.identity }),
        clean_reason,
        now,
      )
      |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
    )
    use receipt <- result.try(
      ctx.revoke_subject(pending) |> result.map_error(AbortStorage),
    )
    use finalized <- result.try(
      account.finalize_deactivation(pending, receipt)
      |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
    )
    use _ <- result.try(
      repo.unlink_identities_for_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
        now,
        clean_reason,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.revoke_pending_bind_invitations_for_subject(
        ctx.conn,
        ctx.classify_error,
        target_subject,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use #(inv, ticket) <- result.try(
      build_bind_invitation(
        deps,
        org,
        finalized.account,
        new_email,
        expires_at,
        Some(actor_subject),
        now,
      )
      |> result.map_error(AbortDomain),
    )
    use _ <- result.try(
      repo.insert_invitation(ctx.conn, ctx.classify_error, inv)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "employee.unlinked_and_reinvited",
        org_id: Some(org_id),
        target_subject: Some(target_subject),
        detail: json.object([#("reason", json.string(clean_reason))]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(UnlinkReinviteOutcome(
      account: finalized.account,
      invitation: inv,
      ticket: ticket,
      unlinked_identities: list.map(stored_ids, fn(si) { si.identity }),
    ))
  })
}

pub fn create_engagement(
  deps: MitamaDeps,
  actor_subject: Subject,
  host_org_id: OrgId,
  partner: EngagementPartner,
  label: String,
  ends_at: Option(Timestamp),
) -> Result(Engagement, MitamaError) {
  run_mitama_tx(deps, fn(ctx) {
    let lock_orgs = case partner {
      PartnerOrg(pid) -> [host_org_id, pid]
      PartnerIndividual -> [host_org_id]
    }
    use locked_orgs <- result.try(
      repo.lock_organizations_sorted(ctx.conn, ctx.classify_error, lock_orgs)
      |> result.map_error(AbortStorage),
    )
    use host_org <- result.try(require_active_locked_org(
      locked_orgs,
      host_org_id,
    ))
    use _ <- result.try(case partner {
      PartnerOrg(pid) ->
        require_active_locked_org(locked_orgs, pid) |> result.map(fn(_) { Nil })
      PartnerIndividual -> Ok(Nil)
    })
    use _ <- result.try(require_usable_org_owner_locked(
      ctx.conn,
      ctx.classify_error,
      host_org_id,
      actor_subject,
    ))
    let now = deps.clock.now()
    use eng_id <- result.try(
      mitama_account.new_engagement_id(deps.crypto.random_id("eng"))
      |> result.replace_error(AbortDomain(InvalidInput("invalid_eng_id"))),
    )
    use eng <- result.try(
      organization.create_engagement(
        eng_id,
        host_org,
        partner,
        label,
        ends_at,
        now,
      )
      |> result.map_error(fn(e) { AbortDomain(DomainOrgError(e)) }),
    )
    use _ <- result.try(
      repo.insert_engagement(ctx.conn, ctx.classify_error, eng)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "engagement.created",
        org_id: Some(host_org_id),
        target_subject: None,
        detail: json.object([
          #(
            "engagement_id",
            json.string(mitama_account.engagement_id_to_string(eng.id)),
          ),
        ]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(eng)
  })
}

pub fn end_engagement(
  deps: MitamaDeps,
  actor_subject: Subject,
  host_org_id: OrgId,
  engagement_id: EngagementId,
) -> Result(Engagement, MitamaError) {
  run_mitama_tx(deps, fn(ctx) {
    use _org <- result.try(require_active_org_locked(
      ctx.conn,
      ctx.classify_error,
      host_org_id,
    ))
    use eng_opt <- result.try(
      repo.get_engagement(ctx.conn, ctx.classify_error, engagement_id, True)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(require_usable_org_owner_locked(
      ctx.conn,
      ctx.classify_error,
      host_org_id,
      actor_subject,
    ))
    use eng <- result.try(case eng_opt {
      Some(e) if e.host_org_id == host_org_id -> Ok(e)
      Some(_) -> Error(AbortDomain(Forbidden("engagement_org_mismatch")))
      None -> Error(AbortDomain(EntityNotFound("engagement_not_found")))
    })
    let now = deps.clock.now()
    use ended <- result.try(
      organization.end_engagement(eng, now)
      |> result.map_error(fn(e) { AbortDomain(DomainOrgError(e)) }),
    )
    use _ <- result.try(
      repo.update_engagement_ended(ctx.conn, ctx.classify_error, ended)
      |> result.map_error(AbortStorage),
    )
    // Close pending invitations under this engagement; NEVER call withdraw_subject!
    use _ <- result.try(
      repo.revoke_pending_invitations_for_engagement(
        ctx.conn,
        ctx.classify_error,
        engagement_id,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "engagement.ended",
        org_id: Some(host_org_id),
        target_subject: None,
        detail: json.object([
          #(
            "engagement_id",
            json.string(mitama_account.engagement_id_to_string(engagement_id)),
          ),
        ]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(ended)
  })
}

pub fn invite_collaborator(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
  basis: InviteMembershipBasis,
  role: OrgRole,
  email: String,
  invite_ttl_seconds: Int,
) -> Result(IssuedInvitation, MitamaError) {
  use _ <- result.try(validate_ttl(invite_ttl_seconds))
  use norm_email <- result.try(
    mikoshi_contracts.normalize_email(email)
    |> result.replace_error(InvalidInput("invalid_email")),
  )
  run_mitama_tx(deps, fn(ctx) {
    use org <- result.try(require_active_org_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
    ))
    use eng_opt <- result.try(case basis {
      InviteDirect -> Ok(None)
      InviteUnderEngagement(eid) ->
        repo.get_engagement(ctx.conn, ctx.classify_error, eid, True)
        |> result.map_error(AbortStorage)
    })
    use _ <- result.try(case eng_opt {
      None -> Ok(Nil)
      Some(eng) -> {
        use partner_active <- result.try(is_engagement_partner_org_active(
          ctx.conn,
          ctx.classify_error,
          eng,
        ))
        case partner_active {
          True -> Ok(Nil)
          False ->
            Error(AbortDomain(ConflictError("partner_organization_not_active")))
        }
      }
    })
    use _ <- result.try(require_usable_org_owner_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
      actor_subject,
    ))
    use _ <- result.try(ensure_email_not_operator_held(
      ctx.conn,
      ctx.classify_error,
      org_id,
      norm_email,
      None,
    ))
    let now = deps.clock.now()
    use expires_at <- result.try(
      add_ttl(now, invite_ttl_seconds) |> result.map_error(AbortDomain),
    )
    use _ <- result.try(
      repo.expire_elapsed_pending_invitations_for_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use dup_pending <- result.try(
      repo.has_live_pending_invitation_for_org_and_email(
        ctx.conn,
        ctx.classify_error,
        org_id,
        norm_email,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case dup_pending {
      True ->
        Error(AbortDomain(ConflictError("pending_invitation_already_exists")))
      False -> Ok(Nil)
    })
    use #(inv, ticket) <- result.try(
      build_join_invitation(
        deps,
        org,
        basis,
        eng_opt,
        role,
        email,
        expires_at,
        Some(actor_subject),
        now,
      )
      |> result.map_error(AbortDomain),
    )
    use _ <- result.try(
      repo.insert_invitation(ctx.conn, ctx.classify_error, inv)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "invitation.created",
        org_id: Some(org_id),
        target_subject: None,
        detail: json.object([
          #(
            "invitation_id",
            json.string(mitama_account.invitation_id_to_string(inv.id)),
          ),
          #("role", json.string(role_string(role))),
        ]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(IssuedInvitation(invitation: inv, ticket: ticket))
  })
}

pub fn revoke_invitation(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
  invitation_id: InvitationId,
) -> Result(Invitation, MitamaError) {
  run_mitama_tx(deps, fn(ctx) {
    // Pre-peek invitation to lock M1 -> M3 (actor + bind target) -> M6 in strict order.
    use inv_peek_opt <- result.try(
      repo.get_invitation(ctx.conn, ctx.classify_error, invitation_id, False)
      |> result.map_error(AbortStorage),
    )
    use inv_peek <- result.try(case inv_peek_opt {
      Some(i) if i.org_id == org_id -> Ok(i)
      Some(_) -> Error(AbortDomain(Forbidden("invitation_org_mismatch")))
      None -> Error(AbortDomain(EntityNotFound("invitation_not_found")))
    })
    use _org <- result.try(require_active_org_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
    ))
    let subjects_to_lock = case inv_peek.target {
      BindManagedAccount(tsub) -> [actor_subject, tsub]
      JoinOrganization(..) -> [actor_subject]
    }
    use locked_accs <- result.try(
      repo.lock_accounts_sorted(ctx.conn, ctx.classify_error, subjects_to_lock)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(require_usable_org_owner_after_m3_lock(
      ctx.conn,
      ctx.classify_error,
      org_id,
      actor_subject,
      locked_accs,
    ))
    use _ <- result.try(case inv_peek.target {
      BindManagedAccount(tsub) ->
        case list.find(locked_accs, fn(a) { a.subject == tsub }) {
          Error(Nil) -> Error(AbortDomain(EntityNotFound("account_not_found")))
          Ok(target_acc) ->
            ensure_not_operator_held(ctx.conn, ctx.classify_error, target_acc)
        }
      JoinOrganization(..) -> Ok(Nil)
    })
    use inv_opt <- result.try(
      repo.get_invitation(ctx.conn, ctx.classify_error, invitation_id, True)
      |> result.map_error(AbortStorage),
    )
    use inv <- result.try(case inv_opt {
      Some(i) if i.org_id == org_id -> Ok(i)
      Some(_) -> Error(AbortDomain(Forbidden("invitation_org_mismatch")))
      None -> Error(AbortDomain(EntityNotFound("invitation_not_found")))
    })
    let now = deps.clock.now()
    use revoked <- result.try(
      invitation.revoke_invitation(inv, now)
      |> result.map_error(fn(e) { AbortDomain(DomainInvitationError(e)) }),
    )
    use _ <- result.try(
      repo.update_invitation_state(ctx.conn, ctx.classify_error, revoked)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "invitation.revoked",
        org_id: Some(org_id),
        target_subject: None,
        detail: json.object([
          #(
            "invitation_id",
            json.string(mitama_account.invitation_id_to_string(invitation_id)),
          ),
        ]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(revoked)
  })
}

pub fn revoke_member(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
  target_subject: Subject,
) -> Result(Membership, MitamaError) {
  run_mitama_tx(deps, fn(ctx) {
    use org <- result.try(require_active_org_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
    ))
    use _ <- result.try(require_usable_org_owner_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
      actor_subject,
    ))
    use sm_opt <- result.try(
      repo.get_active_membership(
        ctx.conn,
        ctx.classify_error,
        org_id,
        target_subject,
        True,
      )
      |> result.map_error(AbortStorage),
    )
    use sm <- result.try(case sm_opt {
      None -> Error(AbortDomain(EntityNotFound("membership_not_found")))
      Some(s) -> Ok(s)
    })
    use owners <- result.try(
      repo.load_owner_snapshots(ctx.conn, ctx.classify_error, org_id)
      |> result.map_error(AbortStorage),
    )
    let now = deps.clock.now()
    use ended <- result.try(
      membership.revoke_membership(org, sm.membership, owners, now)
      |> result.map_error(fn(e) { AbortDomain(map_membership_error(e)) }),
    )
    use _ <- result.try(
      repo.end_membership(ctx.conn, ctx.classify_error, sm.id, now)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "membership.revoked",
        org_id: Some(org_id),
        target_subject: Some(target_subject),
        detail: json.object([]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(ended)
  })
}

pub fn change_member_role(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
  target_subject: Subject,
  new_role: OrgRole,
) -> Result(Membership, MitamaError) {
  run_mitama_tx(deps, fn(ctx) {
    use org <- result.try(require_active_org_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
    ))
    use locked_accs <- result.try(
      repo.lock_accounts_sorted(ctx.conn, ctx.classify_error, [
        actor_subject,
        target_subject,
      ])
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(require_usable_org_owner_after_m3_lock(
      ctx.conn,
      ctx.classify_error,
      org_id,
      actor_subject,
      locked_accs,
    ))
    use target <- result.try(
      case list.find(locked_accs, fn(a) { a.subject == target_subject }) {
        Error(Nil) -> Error(AbortDomain(EntityNotFound("account_not_found")))
        Ok(a) -> Ok(a)
      },
    )
    use _ <- result.try(ensure_not_operator_held(
      ctx.conn,
      ctx.classify_error,
      target,
    ))
    use sm_opt <- result.try(
      repo.get_active_membership(
        ctx.conn,
        ctx.classify_error,
        org_id,
        target_subject,
        True,
      )
      |> result.map_error(AbortStorage),
    )
    use sm <- result.try(case sm_opt {
      None -> Error(AbortDomain(EntityNotFound("membership_not_found")))
      Some(s) -> Ok(s)
    })
    use owners <- result.try(
      repo.load_owner_snapshots(ctx.conn, ctx.classify_error, org_id)
      |> result.map_error(AbortStorage),
    )
    use updated <- result.try(
      membership.change_role(org, sm.membership, target, new_role, owners)
      |> result.map_error(fn(e) { AbortDomain(map_membership_error(e)) }),
    )
    use _ <- result.try(
      repo.update_membership_role(ctx.conn, ctx.classify_error, sm.id, new_role)
      |> result.map_error(AbortStorage),
    )
    let now = deps.clock.now()
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "membership.role_changed",
        org_id: Some(org_id),
        target_subject: Some(target_subject),
        detail: json.object([#("role", json.string(role_string(new_role)))]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(updated)
  })
}

pub fn leave_organization(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
) -> Result(Membership, MitamaError) {
  run_mitama_tx(deps, fn(ctx) {
    use org <- result.try(require_active_org_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
    ))
    use _ <- result.try(require_usable_actor_locked(
      ctx.conn,
      ctx.classify_error,
      actor_subject,
    ))
    use sm_opt <- result.try(
      repo.get_active_membership(
        ctx.conn,
        ctx.classify_error,
        org_id,
        actor_subject,
        True,
      )
      |> result.map_error(AbortStorage),
    )
    use sm <- result.try(case sm_opt {
      None -> Error(AbortDomain(EntityNotFound("membership_not_found")))
      Some(s) -> Ok(s)
    })
    use owners <- result.try(
      repo.load_owner_snapshots(ctx.conn, ctx.classify_error, org_id)
      |> result.map_error(AbortStorage),
    )
    let now = deps.clock.now()
    use ended <- result.try(
      membership.leave_organization(org, sm.membership, owners, now)
      |> result.map_error(fn(e) { AbortDomain(map_membership_error(e)) }),
    )
    use _ <- result.try(
      repo.end_membership(ctx.conn, ctx.classify_error, sm.id, now)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "membership.left",
        org_id: Some(org_id),
        target_subject: Some(actor_subject),
        detail: json.object([]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(ended)
  })
}

pub fn withdraw_self(
  deps: MitamaDeps,
  actor_subject: Subject,
) -> Result(Account, MitamaError) {
  withdraw_self_with_unlinked(deps, actor_subject)
  |> result.map(fn(pair) { pair.0 })
}

pub fn withdraw_self_with_unlinked(
  deps: MitamaDeps,
  actor_subject: Subject,
) -> Result(#(Account, List(ExternalIdentity)), MitamaError) {
  run_deactivation_tx(deps, metrics.MetricSelfWithdraw, fn(ctx) {
    use #(locked_orgs, acc_opt, owner_orgs) <- result.try(
      repo.lock_orgs_and_account_for_owner_check(
        ctx.conn,
        ctx.classify_error,
        [],
        actor_subject,
      )
      |> result.map_error(AbortStorage),
    )
    use acc <- result.try(case acc_opt {
      None -> Error(AbortDomain(EntityNotFound("account_not_found")))
      Some(a) -> Ok(a)
    })
    use stored_ids <- result.try(
      repo.list_active_identities_by_subject(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
        True,
      )
      |> result.map_error(AbortStorage),
    )
    use has_blocked <- result.try(
      repo.has_operator_blocked_active_identity(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case has_blocked {
      True -> Error(AbortDomain(Unauthenticated))
      False -> Ok(Nil)
    })
    use owning_active <- result.try(is_account_owning_org_active(
      ctx.conn,
      ctx.classify_error,
      acc,
    ))
    use _ <- result.try(case owning_active {
      True -> Ok(Nil)
      False -> Error(AbortDomain(Unauthenticated))
    })
    let ids = list.map(stored_ids, fn(si) { si.identity })
    use _ <- result.try(case account.is_usable_account(acc, ids) {
      True -> Ok(Nil)
      False -> Error(AbortDomain(Unauthenticated))
    })
    use _ <- result.try(check_last_owner_across_orgs(
      ctx.conn,
      ctx.classify_error,
      locked_orgs,
      owner_orgs,
      actor_subject,
    ))
    let now = deps.clock.now()
    use pending <- result.try(
      account.withdraw_self_account(acc, ids, now)
      |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
    )
    use receipt <- result.try(
      ctx.revoke_subject(pending) |> result.map_error(AbortStorage),
    )
    use finalized <- result.try(
      account.finalize_deactivation(pending, receipt)
      |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
    )
    use _ <- result.try(
      repo.update_account(ctx.conn, ctx.classify_error, finalized.account)
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.unlink_identities_for_subject(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
        now,
        "withdrawn_by_self",
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.end_all_memberships_for_subject(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "account.withdrawn_by_self",
        org_id: None,
        target_subject: Some(actor_subject),
        detail: json.object([]),
      )
      |> result.map_error(AbortStorage),
    )
    Ok(#(finalized.account, ids))
  })
}

pub fn dissolve_organization(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
) -> Result(Organization, MitamaError) {
  dissolve_organization_with_unlinked(deps, actor_subject, org_id)
  |> result.map(fn(pair) { pair.0 })
}

pub fn dissolve_organization_with_unlinked(
  deps: MitamaDeps,
  actor_subject: Subject,
  org_id: OrgId,
) -> Result(#(Organization, List(ExternalIdentity)), MitamaError) {
  run_deactivation_tx(deps, metrics.MetricOrgDissolve, fn(ctx) {
    use org <- result.try(require_active_org_locked(
      ctx.conn,
      ctx.classify_error,
      org_id,
    ))
    // Lock all active engagements where this org is host OR partner in one
    // deterministic `id COLLATE "C"` query to avoid reciprocal deadlocks.
    use all_engs <- result.try(
      repo.lock_all_active_engagements_involving_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
      )
      |> result.map_error(AbortStorage),
    )
    let active_engs = list.filter(all_engs, fn(e) { e.host_org_id == org_id })
    use actor_opt <- result.try(
      repo.get_account(ctx.conn, ctx.classify_error, actor_subject, True)
      |> result.map_error(AbortStorage),
    )
    use actor_acc <- result.try(case actor_opt {
      None -> Error(AbortDomain(Unauthenticated))
      Some(a) -> Ok(a)
    })
    use actor_ids <- result.try(
      repo.list_active_identities_by_subject(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
        True,
      )
      |> result.map_error(AbortStorage),
    )
    use actor_has_blocked <- result.try(
      repo.has_operator_blocked_active_identity(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case actor_has_blocked {
      True -> Error(AbortDomain(Unauthenticated))
      False -> Ok(Nil)
    })
    use actor_owning_active <- result.try(is_account_owning_org_active(
      ctx.conn,
      ctx.classify_error,
      actor_acc,
    ))
    use _ <- result.try(case actor_owning_active {
      True -> Ok(Nil)
      False -> Error(AbortDomain(Unauthenticated))
    })
    use active_mems <- result.try(
      repo.list_active_memberships_by_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
        True,
      )
      |> result.map_error(AbortStorage),
    )
    use actor_mem <- result.try(
      case
        list.find(active_mems, fn(sm) { sm.membership.subject == actor_subject })
      {
        Ok(sm) -> Ok(sm.membership)
        Error(Nil) -> Error(AbortDomain(Forbidden("not_org_owner")))
      },
    )
    use other_managed <- result.try(
      repo.count_other_non_terminated_managed_accounts(
        ctx.conn,
        ctx.classify_error,
        org_id,
        actor_subject,
      )
      |> result.map_error(AbortStorage),
    )
    let now = deps.clock.now()
    use outcome <- result.try(
      membership.dissolve_organization(
        org: org,
        acting_owner_membership: actor_mem,
        acting_owner_account: actor_acc,
        acting_owner_identities: list.map(actor_ids, fn(si) { si.identity }),
        other_managed_accounts_non_terminated: other_managed,
        active_memberships: list.map(active_mems, fn(sm) { sm.membership }),
        active_engagements: active_engs,
        now: now,
      )
      |> result.map_error(fn(e) { AbortDomain(map_membership_error(e)) }),
    )
    use _ <- result.try(
      repo.mark_organization_dissolved(
        ctx.conn,
        ctx.classify_error,
        outcome.organization,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      list.try_each(outcome.ended_engagements, fn(eng) {
        repo.update_engagement_ended(ctx.conn, ctx.classify_error, eng)
      })
      |> result.map_error(AbortStorage),
    )
    use ended_partner_eng_ids <- result.try(
      repo.end_partner_engagements_for_dissolved_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.end_all_memberships_for_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.revoke_pending_invitations_for_org(
        ctx.conn,
        ctx.classify_error,
        org_id,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.revoke_pending_invitations_for_engagements(
        ctx.conn,
        ctx.classify_error,
        ended_partner_eng_ids,
        now,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case outcome.final_owner_deactivation {
      None -> Ok(Nil)
      Some(pending) -> {
        use receipt <- result.try(
          ctx.revoke_subject(pending) |> result.map_error(AbortStorage),
        )
        use finalized <- result.try(
          account.finalize_deactivation(pending, receipt)
          |> result.map_error(fn(e) { AbortDomain(DomainAccountError(e)) }),
        )
        use _ <- result.try(
          repo.update_account(ctx.conn, ctx.classify_error, finalized.account)
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(
          repo.unlink_identities_for_subject(
            ctx.conn,
            ctx.classify_error,
            actor_subject,
            now,
            "reclaimed_by_org",
          )
          |> result.map_error(AbortStorage),
        )
        repo.end_all_memberships_for_subject(
          ctx.conn,
          ctx.classify_error,
          actor_subject,
          now,
        )
        |> result.map_error(AbortStorage)
      }
    })
    use _ <- result.try(
      repo.insert_audit_event(
        ctx.conn,
        ctx.classify_error,
        occurred_at: now,
        actor: repo.SubjectActor(actor_subject),
        action: "organization.dissolved",
        org_id: Some(org_id),
        target_subject: None,
        detail: json.object([]),
      )
      |> result.map_error(AbortStorage),
    )
    let unlinked_ids = case outcome.final_owner_deactivation {
      None -> []
      Some(_) -> list.map(actor_ids, fn(si) { si.identity })
    }
    Ok(#(outcome.organization, unlinked_ids))
  })
}

/// Path B (Spec v3 §4.1): accepts a `JoinOrganization` invitation for an already
/// SSO-authenticated user on `/portal`, using the exact same `resolve_login` matrix.
pub fn accept_invitation_authenticated(
  deps: MitamaDeps,
  actor_subject: Subject,
  ticket: OnboardingTicket,
) -> Result(Membership, MitamaError) {
  let inv_id =
    mitama_account.invitation_id_from_ticket_id(credential.onboarding_ticket_id(
      ticket,
    ))
  let presented_hash =
    deps.crypto.hash_onboarding_secret(credential.onboarding_ticket_secret(
      ticket,
    ))
  run_mitama_tx(deps, fn(ctx) {
    // Pre-read invitation org_id/engagement_id so locks strictly follow M1 -> M2 -> M3 -> M4 -> M5 -> M6.
    use inv_peek_opt <- result.try(
      repo.get_invitation(ctx.conn, ctx.classify_error, inv_id, False)
      |> result.map_error(AbortStorage),
    )
    use inv_peek <- result.try(case inv_peek_opt {
      None -> Error(AbortDomain(InvalidInvitation("invitation_not_found")))
      Some(i) -> Ok(i)
    })
    use _ <- result.try(
      case deps.crypto.hash_equal(inv_peek.token_hash, presented_hash) {
        True -> Ok(Nil)
        False -> Error(AbortDomain(InvalidInvitation("invalid_ticket_secret")))
      },
    )
    use org <- result.try(require_active_org_locked(
      ctx.conn,
      ctx.classify_error,
      inv_peek.org_id,
    ))
    use eng_opt <- result.try(case inv_peek.target {
      JoinOrganization(basis: InviteUnderEngagement(eid), ..) ->
        repo.get_engagement(ctx.conn, ctx.classify_error, eid, True)
        |> result.map_error(AbortStorage)
      _ -> Ok(None)
    })
    use acc_opt <- result.try(
      repo.get_account(ctx.conn, ctx.classify_error, actor_subject, True)
      |> result.map_error(AbortStorage),
    )
    use acc <- result.try(case acc_opt {
      None -> Error(AbortDomain(Unauthenticated))
      Some(a) -> Ok(a)
    })
    use stored_ids <- result.try(
      repo.list_active_identities_by_subject(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
        True,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.lock_external_identity_keys_sorted(
        ctx.conn,
        ctx.classify_error,
        list.map(stored_ids, fn(si) {
          #(si.identity.provider, si.identity.provider_sub)
        }),
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(
      repo.lock_email_keys_sorted(ctx.conn, ctx.classify_error, [
        inv_peek.normalized_email,
      ])
      |> result.map_error(AbortStorage),
    )
    use id_blocked <- result.try(
      repo.has_operator_blocked_active_identity(
        ctx.conn,
        ctx.classify_error,
        actor_subject,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case id_blocked {
      True -> Error(AbortDomain(Unauthenticated))
      False -> Ok(Nil)
    })
    use email_held <- result.try(
      repo.has_operator_held_email_for_org(
        ctx.conn,
        ctx.classify_error,
        org.id,
        inv_peek.normalized_email,
        None,
      )
      |> result.map_error(AbortStorage),
    )
    use _ <- result.try(case email_held {
      True -> Error(AbortDomain(InvalidInvitation("invitation_unavailable")))
      False -> Ok(Nil)
    })
    use owning_active <- result.try(is_account_owning_org_active(
      ctx.conn,
      ctx.classify_error,
      acc,
    ))
    use _ <- result.try(case owning_active {
      True -> Ok(Nil)
      False -> Error(AbortDomain(Unauthenticated))
    })
    use _ <- result.try(
      case
        account.is_usable_account(
          acc,
          list.map(stored_ids, fn(si) { si.identity }),
        )
      {
        True -> Ok(Nil)
        False -> Error(AbortDomain(Unauthenticated))
      },
    )
    let now = deps.clock.now()
    use prev_mem_opt <- result.try(
      repo.get_active_membership(
        ctx.conn,
        ctx.classify_error,
        org.id,
        actor_subject,
        True,
      )
      |> result.map_error(AbortStorage),
    )
    use inv_opt <- result.try(
      repo.get_invitation(ctx.conn, ctx.classify_error, inv_id, True)
      |> result.map_error(AbortStorage),
    )
    use inv <- result.try(case inv_opt {
      None -> Error(AbortDomain(InvalidInvitation("invitation_not_found")))
      Some(i) -> Ok(i)
    })
    use _ <- result.try(case inv.state {
      invitation.InvitationPending ->
        case mikoshi_kernel.timestamp_is_after(inv.expires_at, now) {
          True -> Ok(Nil)
          False ->
            Error(AbortDomain(InvalidInvitation("invitation_unavailable")))
        }
      _ -> Error(AbortDomain(InvalidInvitation("invitation_unavailable")))
    })
    use _ <- result.try(case eng_opt {
      None -> Ok(Nil)
      Some(eng) -> {
        use partner_active <- result.try(is_engagement_partner_org_active(
          ctx.conn,
          ctx.classify_error,
          eng,
        ))
        case organization.is_engagement_active(eng, now) && partner_active {
          True -> Ok(Nil)
          False ->
            Error(AbortDomain(InvalidInvitation("engagement_not_active")))
        }
      }
    })
    use matched_si <- result.try(
      case
        list.find(stored_ids, fn(si) {
          case mikoshi_contracts.inspect_asserted_email(si.identity.email) {
            mikoshi_contracts.VerifiedEmailView(normalized:, ..) ->
              normalized == inv.normalized_email
            _ -> False
          }
        })
      {
        Ok(si) -> Ok(si)
        Error(Nil) ->
          Error(AbortDomain(InvalidInvitation("verified_email_mismatch")))
      },
    )
    use owners <- result.try(
      repo.load_owner_snapshots(ctx.conn, ctx.classify_error, org.id)
      |> result.map_error(AbortStorage),
    )
    use verified <- result.try(
      mikoshi_contracts.new_verified_external_identity(
        provider: matched_si.identity.provider,
        provider_sub: matched_si.identity.provider_sub,
        email: matched_si.identity.email,
        display_name: acc.profile.display_name,
        given_name: acc.profile.given_name,
        family_name: acc.profile.family_name,
        picture_url: acc.profile.picture_url,
        locale: acc.profile.locale,
        authenticated_at: now,
        amr: ["sso"],
        acr: None,
      )
      |> result.replace_error(
        AbortDomain(InvalidInvitation("identity_projection_failed")),
      ),
    )
    use unused_sub <- result.try(
      gen_subject(deps) |> result.map_error(AbortDomain),
    )
    let action =
      login_resolution.resolve_login(
        verified,
        login_resolution.JoinOrgLogin(
          invitation: inv,
          org: org,
          engagement_opt: eng_opt,
          bound: Some(#(acc, matched_si.identity)),
          existing_membership_opt: option.map(prev_mem_opt, fn(sm) {
            sm.membership
          }),
          current_owners: owners,
          new_subject: unused_sub,
        ),
        now,
      )
    case action {
      login_resolution.AllowJoinWithExistingAccount(
        ended_previous_membership:,
        new_membership:,
        accepted_invitation:,
        ..,
      ) -> {
        use _ <- result.try(case ended_previous_membership, prev_mem_opt {
          Some(_), Some(prev_sm) ->
            repo.end_membership(ctx.conn, ctx.classify_error, prev_sm.id, now)
            |> result.map_error(AbortStorage)
          _, _ -> Ok(Nil)
        })
        use _ <- result.try(
          repo.insert_membership(ctx.conn, ctx.classify_error, new_membership)
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(
          repo.update_invitation_state(
            ctx.conn,
            ctx.classify_error,
            accepted_invitation,
          )
          |> result.map_error(AbortStorage),
        )
        use _ <- result.try(
          repo.insert_audit_event(
            ctx.conn,
            ctx.classify_error,
            occurred_at: now,
            actor: repo.SubjectActor(actor_subject),
            action: "invitation.accepted_authenticated",
            org_id: Some(org.id),
            target_subject: Some(actor_subject),
            detail: json.object([
              #(
                "invitation_id",
                json.string(mitama_account.invitation_id_to_string(inv.id)),
              ),
            ]),
          )
          |> result.map_error(AbortStorage),
        )
        Ok(new_membership)
      }
      login_resolution.RejectLogin(audit_reason:) ->
        Error(AbortDomain(InvalidInvitation(audit_reason)))
      _ -> Error(AbortDomain(InvalidInvitation("unexpected_invitation_target")))
    }
  })
}

// ---------------------------------------------------------------------------
// Boundary Ports for `yata` and `kukuri`
// ---------------------------------------------------------------------------

pub fn inspect_onboarding_ticket(
  deps: MitamaDeps,
  ticket: OnboardingTicket,
) -> Result(AuthCeremonySpec, InspectTicketError) {
  let inv_id =
    mitama_account.invitation_id_from_ticket_id(credential.onboarding_ticket_id(
      ticket,
    ))
  let presented_hash =
    deps.crypto.hash_onboarding_secret(credential.onboarding_ticket_secret(
      ticket,
    ))
  let now = deps.clock.now()
  let res =
    port.with_read_tx(deps.tx, fn(ctx) {
      use inv_opt <- result.try(
        repo.get_invitation(ctx.conn, ctx.classify_error, inv_id, False)
        |> result.map_error(AbortStorage),
      )
      use inv <- result.try(case inv_opt {
        None -> Error(AbortDomain(TicketNotFound))
        Some(i) -> Ok(i)
      })
      use _ <- result.try(
        case deps.crypto.hash_equal(inv.token_hash, presented_hash) {
          True -> Ok(Nil)
          False -> Error(AbortDomain(TicketInvalidSecret))
        },
      )
      use org_opt <- result.try(
        repo.get_organization(ctx.conn, ctx.classify_error, inv.org_id, False)
        |> result.map_error(AbortStorage),
      )
      use org <- result.try(case org_opt {
        None -> Error(AbortDomain(TicketUnavailable("organization_missing")))
        Some(o) -> Ok(o)
      })
      use eng_opt <- result.try(case inv.target {
        JoinOrganization(basis: InviteUnderEngagement(eid), ..) ->
          repo.get_engagement(ctx.conn, ctx.classify_error, eid, False)
          |> result.map_error(AbortStorage)
        _ -> Ok(None)
      })
      use _ <- result.try(case eng_opt {
        None -> Ok(Nil)
        Some(eng) -> {
          use partner_active <- result.try(is_engagement_partner_org_active(
            ctx.conn,
            ctx.classify_error,
            eng,
          ))
          case partner_active {
            True -> Ok(Nil)
            False ->
              Error(
                AbortDomain(TicketUnavailable("partner_organization_not_active")),
              )
          }
        }
      })
      invitation.to_auth_ceremony_spec(
        inv: inv,
        org: org,
        engagement_opt: eng_opt,
        ticket: ticket,
        now: now,
      )
      |> result.map_error(fn(_) {
        AbortDomain(TicketUnavailable("invitation_unavailable"))
      })
    })
  case res {
    Ok(spec) -> Ok(spec)
    Error(TxAborted(e)) -> Error(e)
    Error(TxStorageError(se)) -> Error(TicketStorageError(se))
  }
}

/// Resolves a verified external identity (+ optional onboarding ticket) into
/// `LoginAllowed(subject, claim_material)` or `LoginRejected(audit_reason)`.
/// Unregistered emails and `provider_sub` values are NEVER recorded on reject.
pub fn resolve_external_login(
  deps: MitamaDeps,
  identity: VerifiedExternalIdentity,
  ticket_opt: Option(OnboardingTicket),
) -> Result(LoginResolution, StoreError) {
  let provider = mikoshi_contracts.verified_identity_provider(identity)
  let provider_sub = mikoshi_contracts.verified_identity_sub(identity)
  let res =
    port.with_write_tx(deps.tx, fn(ctx) {
      case ticket_opt {
        None ->
          resolve_uninvited_tx(deps, ctx, provider, provider_sub, identity)
        Some(ticket) ->
          resolve_with_ticket_tx(
            deps,
            ctx,
            provider,
            provider_sub,
            identity,
            ticket,
          )
      }
    })
  case res {
    Ok(outcome) -> {
      case deps.metrics, outcome {
        Some(h), LoginAllowed(..) -> metrics.inc_login_allowed(h)
        Some(h), LoginRejected(..) -> metrics.inc_login_rejected(h)
        None, _ -> Nil
      }
      Ok(outcome)
    }
    Error(TxAborted(se)) | Error(TxStorageError(se)) -> Error(se)
  }
}

fn load_and_lock_bound_identity(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  provider: String,
  provider_sub: String,
) -> Result(Option(#(Account, repo.StoredIdentity)), StoreError) {
  use peek_opt <- result.try(repo.find_active_identity_by_provider_sub(
    conn,
    classify,
    provider,
    provider_sub,
    False,
  ))
  case peek_opt {
    None -> Ok(None)
    Some(peek_id) -> {
      use acc_opt <- result.try(repo.get_account_for_no_key_update(
        conn,
        classify,
        peek_id.identity.subject,
      ))
      use re_opt <- result.try(repo.find_active_identity_by_provider_sub(
        conn,
        classify,
        provider,
        provider_sub,
        True,
      ))
      case acc_opt, re_opt {
        _, None -> Ok(None)
        Some(acc), Some(si) if si.identity.subject == acc.subject ->
          Ok(Some(#(acc, si)))
        _, Some(_) -> Error(Retryable("bound_subject_changed"))
      }
    }
  }
}

fn resolve_uninvited_tx(
  deps: MitamaDeps,
  ctx: port.WriteTxContext,
  provider: String,
  provider_sub: String,
  identity: VerifiedExternalIdentity,
) -> Result(LoginResolution, ScopedAbort(StoreError)) {
  use bound_opt <- result.try(
    load_and_lock_bound_identity(
      ctx.conn,
      ctx.classify_error,
      provider,
      provider_sub,
    )
    |> result.map_error(AbortStorage),
  )
  use _ <- result.try(
    repo.lock_external_identity_keys_sorted(ctx.conn, ctx.classify_error, [
      #(provider, provider_sub),
    ])
    |> result.map_error(AbortStorage),
  )
  use id_blocked <- result.try(
    repo.is_external_identity_blocked_by_operator(
      ctx.conn,
      ctx.classify_error,
      provider,
      provider_sub,
    )
    |> result.map_error(AbortStorage),
  )
  use subject_blocked <- result.try(case bound_opt {
    Some(#(acc, _)) ->
      repo.has_operator_blocked_active_identity(
        ctx.conn,
        ctx.classify_error,
        acc.subject,
      )
      |> result.map_error(AbortStorage)
    None -> Ok(False)
  })
  use bound_owning_org_active <- result.try(case bound_opt {
    Some(#(acc, _)) ->
      is_account_owning_org_active(ctx.conn, ctx.classify_error, acc)
    None -> Ok(True)
  })
  let blocked = id_blocked || subject_blocked
  let now = deps.clock.now()
  case blocked, bound_owning_org_active {
    True, _ -> {
      let target_sub = option.map(bound_opt, fn(p) { { p.0 }.subject })
      use _ <- result.try(record_login_rejection(
        ctx,
        now,
        None,
        target_sub,
        "identity_blocked_by_operator",
      ))
      Ok(LoginRejected(audit_reason: "identity_blocked_by_operator"))
    }
    False, False -> {
      let target_sub = option.map(bound_opt, fn(p) { { p.0 }.subject })
      use _ <- result.try(record_login_rejection(
        ctx,
        now,
        None,
        target_sub,
        "owning_organization_not_active",
      ))
      Ok(LoginRejected(audit_reason: "owning_organization_not_active"))
    }
    False, True -> {
      let bound =
        option.map(bound_opt, fn(pair) { #(pair.0, { pair.1 }.identity) })
      case
        login_resolution.resolve_login(
          identity,
          login_resolution.UninvitedLogin(bound: bound),
          now,
        )
      {
        login_resolution.AllowExistingAccount(account:, updated_identity:) -> {
          let assert Some(#(_, stored_id)) = bound_opt
          use _ <- result.try(
            repo.update_account(ctx.conn, ctx.classify_error, account)
            |> result.map_error(AbortStorage),
          )
          use _ <- result.try(
            repo.update_identity(
              ctx.conn,
              ctx.classify_error,
              stored_id.id,
              updated_identity,
            )
            |> result.map_error(AbortStorage),
          )
          use all_ids <- result.try(
            repo.list_usable_identities_by_subject(
              ctx.conn,
              ctx.classify_error,
              account.subject,
              False,
            )
            |> result.map_error(AbortStorage),
          )
          use mat <- result.try(
            claims_projection.project_oidc_claims(
              account,
              list.map(all_ids, fn(si) { si.identity }),
              Some(updated_identity),
            )
            |> result.replace_error(
              AbortStorage(StorageFailure("claim_projection_failed")),
            ),
          )
          Ok(LoginAllowed(subject: account.subject, claim_material: mat))
        }
        login_resolution.RejectLogin(audit_reason:) -> {
          let target_sub = option.map(bound_opt, fn(p) { { p.0 }.subject })
          use _ <- result.try(
            repo.insert_audit_event(
              ctx.conn,
              ctx.classify_error,
              occurred_at: now,
              actor: repo.SystemActor,
              action: "login.rejected",
              org_id: None,
              target_subject: target_sub,
              detail: json.object([#("reason", json.string(audit_reason))]),
            )
            |> result.map_error(AbortStorage),
          )
          Ok(LoginRejected(audit_reason: audit_reason))
        }
        _ -> Ok(LoginRejected(audit_reason: "unexpected_resolution"))
      }
    }
  }
}

fn resolve_with_ticket_tx(
  deps: MitamaDeps,
  ctx: port.WriteTxContext,
  provider: String,
  provider_sub: String,
  identity: VerifiedExternalIdentity,
  ticket: OnboardingTicket,
) -> Result(LoginResolution, ScopedAbort(StoreError)) {
  let inv_id =
    mitama_account.invitation_id_from_ticket_id(credential.onboarding_ticket_id(
      ticket,
    ))
  let presented_hash =
    deps.crypto.hash_onboarding_secret(credential.onboarding_ticket_secret(
      ticket,
    ))
  // Peek invitation to lock M1 Org -> M2 Engagement -> M3 Account -> M4 Identity -> M5 Membership -> M6 Invitation.
  use inv_peek_opt <- result.try(
    repo.get_invitation(ctx.conn, ctx.classify_error, inv_id, False)
    |> result.map_error(AbortStorage),
  )
  case inv_peek_opt {
    None -> {
      let now = deps.clock.now()
      use _ <- result.try(record_login_rejection(
        ctx,
        now,
        None,
        None,
        "invitation_not_found",
      ))
      Ok(LoginRejected(audit_reason: "invitation_not_found"))
    }
    Some(inv_peek) -> {
      let now_check = deps.clock.now()
      case deps.crypto.hash_equal(inv_peek.token_hash, presented_hash) {
        False -> {
          use _ <- result.try(record_login_rejection(
            ctx,
            now_check,
            Some(inv_peek.org_id),
            None,
            "invalid_ticket_secret",
          ))
          Ok(LoginRejected(audit_reason: "invalid_ticket_secret"))
        }
        True -> {
          // M1 Organization
          use org_opt <- result.try(
            repo.get_organization(
              ctx.conn,
              ctx.classify_error,
              inv_peek.org_id,
              True,
            )
            |> result.map_error(AbortStorage),
          )
          use org <- result.try(case org_opt {
            None ->
              Error(AbortStorage(StorageFailure("org_missing_for_invitation")))
            Some(o) -> Ok(o)
          })
          // M2 Engagement (when applicable)
          use eng_opt <- result.try(case inv_peek.target {
            JoinOrganization(basis: InviteUnderEngagement(eid), ..) ->
              repo.get_engagement(ctx.conn, ctx.classify_error, eid, True)
              |> result.map_error(AbortStorage)
            _ -> Ok(None)
          })
          // M3 Account(s) + M4 Identity (peek bound subject & target subject, lock in sorted COLLATE "C" order)
          use bound_peek <- result.try(
            repo.find_active_identity_by_provider_sub(
              ctx.conn,
              ctx.classify_error,
              provider,
              provider_sub,
              False,
            )
            |> result.map_error(AbortStorage),
          )
          let subjects_to_lock =
            []
            |> append_opt(
              option.map(bound_peek, fn(si) { si.identity.subject }),
            )
            |> append_opt(case inv_peek.target {
              BindManagedAccount(tsub) -> Some(tsub)
              JoinOrganization(..) -> None
            })
            |> sort_unique_subjects
          use _ <- result.try(
            list.try_each(subjects_to_lock, fn(sub) {
              repo.get_account_for_no_key_update(
                ctx.conn,
                ctx.classify_error,
                sub,
              )
              |> result.map(fn(_) { Nil })
            })
            |> result.map_error(AbortStorage),
          )
          // Re-read bound identity & account after M3 lock (prevents race with unlink/bind).
          use bound_stored_opt <- result.try(
            repo.find_active_identity_by_provider_sub(
              ctx.conn,
              ctx.classify_error,
              provider,
              provider_sub,
              True,
            )
            |> result.map_error(AbortStorage),
          )
          use bound_pair_opt <- result.try(case bound_stored_opt {
            None -> Ok(None)
            Some(si) -> {
              use acc_opt <- result.try(
                repo.get_account(
                  ctx.conn,
                  ctx.classify_error,
                  si.identity.subject,
                  False,
                )
                |> result.map_error(AbortStorage),
              )
              case acc_opt {
                None ->
                  Error(AbortStorage(StorageFailure("bound_account_missing")))
                Some(a) -> Ok(Some(#(a, si)))
              }
            }
          })
          // If bound identity switched to a subject we didn't lock, retry.
          use _ <- result.try(case bound_pair_opt {
            Some(#(acc, _)) -> {
              let s_str = mikoshi_kernel.subject_to_string(acc.subject)
              let locked_strs =
                list.map(subjects_to_lock, mikoshi_kernel.subject_to_string)
              case list.contains(locked_strs, s_str) {
                True -> Ok(Nil)
                False -> Error(AbortStorage(Retryable("bound_subject_changed")))
              }
            }
            None -> Ok(Nil)
          })
          // M4 advisory locks & M7 operator quarantine checks (strictly BEFORE M5/M6 locks!).
          let checked_emails =
            list.unique([
              inv_peek.normalized_email,
              ..verified_normalized_email_list(identity)
            ])
          use _ <- result.try(
            repo.lock_external_identity_keys_sorted(
              ctx.conn,
              ctx.classify_error,
              [#(provider, provider_sub)],
            )
            |> result.map_error(AbortStorage),
          )
          use _ <- result.try(
            repo.lock_email_keys_sorted(
              ctx.conn,
              ctx.classify_error,
              checked_emails,
            )
            |> result.map_error(AbortStorage),
          )
          use id_blocked <- result.try(
            repo.is_external_identity_blocked_by_operator(
              ctx.conn,
              ctx.classify_error,
              provider,
              provider_sub,
            )
            |> result.map_error(AbortStorage),
          )
          use org_email_held <- result.try(
            is_any_email_operator_held_for_org(
              ctx.conn,
              ctx.classify_error,
              org.id,
              checked_emails,
            )
            |> result.map_error(AbortStorage),
          )
          use bound_subject_blocked <- result.try(case bound_pair_opt {
            Some(#(acc, _)) ->
              repo.has_operator_blocked_active_identity(
                ctx.conn,
                ctx.classify_error,
                acc.subject,
              )
              |> result.map_error(AbortStorage)
            None -> Ok(False)
          })
          use target_subject_blocked <- result.try(case inv_peek.target {
            BindManagedAccount(tsub) ->
              repo.has_operator_blocked_active_identity(
                ctx.conn,
                ctx.classify_error,
                tsub,
              )
              |> result.map_error(AbortStorage)
            JoinOrganization(..) -> Ok(False)
          })
          use bound_owning_org_active <- result.try(case bound_pair_opt {
            Some(#(acc, _)) ->
              is_account_owning_org_active(ctx.conn, ctx.classify_error, acc)
            None -> Ok(True)
          })
          use eng_partner_org_active <- result.try(case eng_opt {
            Some(eng) ->
              is_engagement_partner_org_active(
                ctx.conn,
                ctx.classify_error,
                eng,
              )
            None -> Ok(True)
          })
          let identity_quarantined =
            id_blocked || bound_subject_blocked || target_subject_blocked
          let rejection_reason = case
            identity_quarantined,
            org_email_held,
            bound_owning_org_active,
            eng_partner_org_active
          {
            True, _, _, _ -> Some("identity_blocked_by_operator")
            False, True, _, _ -> Some("email_held_by_operator_suspension")
            False, False, False, _ -> Some("owning_organization_not_active")
            False, False, True, False -> Some("engagement_not_active")
            False, False, True, True -> None
          }
          case rejection_reason {
            Some(reason) -> {
              let now = deps.clock.now()
              use _ <- result.try(record_login_rejection(
                ctx,
                now,
                Some(org.id),
                option.map(bound_pair_opt, fn(p) { { p.0 }.subject }),
                reason,
              ))
              Ok(LoginRejected(audit_reason: reason))
            }
            None -> {
              // M5 Membership lock (strictly BEFORE M6 Invitation lock!)
              use prev_mem_opt <- result.try(
                case inv_peek.target, bound_pair_opt {
                  JoinOrganization(..), Some(#(acc, _)) ->
                    repo.get_active_membership(
                      ctx.conn,
                      ctx.classify_error,
                      org.id,
                      acc.subject,
                      True,
                    )
                    |> result.map_error(AbortStorage)
                  _, _ -> Ok(None)
                },
              )
              // M6 Invitation lock
              use inv_opt <- result.try(
                repo.get_invitation(ctx.conn, ctx.classify_error, inv_id, True)
                |> result.map_error(AbortStorage),
              )
              case inv_opt {
                None -> {
                  let now = deps.clock.now()
                  use _ <- result.try(record_login_rejection(
                    ctx,
                    now,
                    Some(org.id),
                    None,
                    "invitation_not_found",
                  ))
                  Ok(LoginRejected(audit_reason: "invitation_not_found"))
                }
                Some(inv) -> {
                  let bound_for_domain =
                    option.map(bound_pair_opt, fn(p) {
                      #(p.0, { p.1 }.identity)
                    })
                  let now = deps.clock.now()
                  use input <- result.try(case inv.target {
                    BindManagedAccount(target_subject:) -> {
                      use target_opt <- result.try(
                        repo.get_account(
                          ctx.conn,
                          ctx.classify_error,
                          target_subject,
                          False,
                        )
                        |> result.map_error(AbortStorage),
                      )
                      use target <- result.try(case target_opt {
                        None ->
                          Error(
                            AbortStorage(StorageFailure("bind_target_missing")),
                          )
                        Some(t) -> Ok(t)
                      })
                      Ok(login_resolution.BindManagedLogin(
                        invitation: inv,
                        org: org,
                        target_account: target,
                        bound: bound_for_domain,
                      ))
                    }
                    JoinOrganization(..) -> {
                      use owners <- result.try(
                        repo.load_owner_snapshots(
                          ctx.conn,
                          ctx.classify_error,
                          org.id,
                        )
                        |> result.map_error(AbortStorage),
                      )
                      use new_sub <- result.try(
                        gen_subject(deps)
                        |> result.replace_error(
                          AbortStorage(StorageFailure(
                            "subject_generation_failed",
                          )),
                        ),
                      )
                      Ok(login_resolution.JoinOrgLogin(
                        invitation: inv,
                        org: org,
                        engagement_opt: eng_opt,
                        bound: bound_for_domain,
                        existing_membership_opt: option.map(
                          prev_mem_opt,
                          fn(sm) { sm.membership },
                        ),
                        current_owners: owners,
                        new_subject: new_sub,
                      ))
                    }
                  })
                  let action =
                    login_resolution.resolve_login(identity, input, now)
                  persist_resolution_action(
                    ctx,
                    org.id,
                    inv.id,
                    bound_pair_opt,
                    action,
                    now,
                  )
                }
              }
            }
          }
        }
      }
    }
  }
}

fn persist_resolution_action(
  ctx: port.WriteTxContext,
  org_id: OrgId,
  inv_id: InvitationId,
  bound_pair_opt: Option(#(Account, repo.StoredIdentity)),
  action: login_resolution.ResolutionAction,
  now: Timestamp,
) -> Result(LoginResolution, ScopedAbort(StoreError)) {
  case action {
    login_resolution.AllowBindManagedAccount(
      account:,
      linked_identity:,
      accepted_invitation:,
    ) -> {
      use _ <- result.try(
        repo.update_account(ctx.conn, ctx.classify_error, account)
        |> result.map_error(AbortStorage),
      )
      use _ <- result.try(case bound_pair_opt {
        Some(#(_, si)) ->
          repo.update_identity(
            ctx.conn,
            ctx.classify_error,
            si.id,
            linked_identity,
          )
          |> result.map_error(AbortStorage)
        None ->
          repo.insert_external_identity(
            ctx.conn,
            ctx.classify_error,
            linked_identity,
          )
          |> result.map_error(AbortStorage)
      })
      use _ <- result.try(
        repo.update_invitation_state(
          ctx.conn,
          ctx.classify_error,
          accepted_invitation,
        )
        |> result.map_error(AbortStorage),
      )
      use _ <- result.try(
        repo.insert_audit_event(
          ctx.conn,
          ctx.classify_error,
          occurred_at: now,
          actor: repo.SubjectActor(account.subject),
          action: "employee.identity_bound",
          org_id: Some(org_id),
          target_subject: Some(account.subject),
          detail: json.object([
            #(
              "invitation_id",
              json.string(mitama_account.invitation_id_to_string(inv_id)),
            ),
          ]),
        )
        |> result.map_error(AbortStorage),
      )
      project_allowed(ctx, account, linked_identity)
    }
    login_resolution.AllowJoinWithExistingAccount(
      account:,
      updated_identity:,
      ended_previous_membership:,
      new_membership:,
      accepted_invitation:,
    ) -> {
      use _ <- result.try(
        repo.update_account(ctx.conn, ctx.classify_error, account)
        |> result.map_error(AbortStorage),
      )
      let assert Some(#(_, stored_id)) = bound_pair_opt
      use _ <- result.try(
        repo.update_identity(
          ctx.conn,
          ctx.classify_error,
          stored_id.id,
          updated_identity,
        )
        |> result.map_error(AbortStorage),
      )
      use _ <- result.try(case ended_previous_membership {
        None -> Ok(Nil)
        Some(_) -> {
          use prev_opt <- result.try(
            repo.get_active_membership(
              ctx.conn,
              ctx.classify_error,
              org_id,
              account.subject,
              True,
            )
            |> result.map_error(AbortStorage),
          )
          case prev_opt {
            None -> Ok(Nil)
            Some(prev_sm) ->
              repo.end_membership(ctx.conn, ctx.classify_error, prev_sm.id, now)
              |> result.map_error(AbortStorage)
          }
        }
      })
      use _ <- result.try(
        repo.insert_membership(ctx.conn, ctx.classify_error, new_membership)
        |> result.map_error(AbortStorage),
      )
      use _ <- result.try(
        repo.update_invitation_state(
          ctx.conn,
          ctx.classify_error,
          accepted_invitation,
        )
        |> result.map_error(AbortStorage),
      )
      use _ <- result.try(
        repo.insert_audit_event(
          ctx.conn,
          ctx.classify_error,
          occurred_at: now,
          actor: repo.SubjectActor(account.subject),
          action: "invitation.accepted",
          org_id: Some(org_id),
          target_subject: Some(account.subject),
          detail: json.object([
            #(
              "invitation_id",
              json.string(mitama_account.invitation_id_to_string(inv_id)),
            ),
          ]),
        )
        |> result.map_error(AbortStorage),
      )
      project_allowed(ctx, account, updated_identity)
    }
    login_resolution.AllowJoinWithNewSelfAccount(
      new_account:,
      linked_identity:,
      new_membership:,
      accepted_invitation:,
    ) -> {
      use _ <- result.try(
        repo.insert_account(ctx.conn, ctx.classify_error, new_account)
        |> result.map_error(AbortStorage),
      )
      use _ <- result.try(
        repo.insert_external_identity(
          ctx.conn,
          ctx.classify_error,
          linked_identity,
        )
        |> result.map_error(AbortStorage),
      )
      use _ <- result.try(
        repo.insert_membership(ctx.conn, ctx.classify_error, new_membership)
        |> result.map_error(AbortStorage),
      )
      use _ <- result.try(
        repo.update_invitation_state(
          ctx.conn,
          ctx.classify_error,
          accepted_invitation,
        )
        |> result.map_error(AbortStorage),
      )
      use _ <- result.try(
        repo.insert_audit_event(
          ctx.conn,
          ctx.classify_error,
          occurred_at: now,
          actor: repo.SubjectActor(new_account.subject),
          action: "account.self_created_via_invitation",
          org_id: Some(org_id),
          target_subject: Some(new_account.subject),
          detail: json.object([
            #(
              "invitation_id",
              json.string(mitama_account.invitation_id_to_string(inv_id)),
            ),
          ]),
        )
        |> result.map_error(AbortStorage),
      )
      project_allowed(ctx, new_account, linked_identity)
    }
    login_resolution.RejectLogin(audit_reason:) -> {
      use _ <- result.try(record_login_rejection(
        ctx,
        now,
        Some(org_id),
        option.map(bound_pair_opt, fn(p) { { p.0 }.subject }),
        audit_reason,
      ))
      Ok(LoginRejected(audit_reason: audit_reason))
    }
    login_resolution.AllowExistingAccount(account:, updated_identity:) ->
      project_allowed(ctx, account, updated_identity)
  }
}

fn project_allowed(
  ctx: port.WriteTxContext,
  acc: Account,
  preferred: ExternalIdentity,
) -> Result(LoginResolution, ScopedAbort(StoreError)) {
  use all_ids <- result.try(
    repo.list_usable_identities_by_subject(
      ctx.conn,
      ctx.classify_error,
      acc.subject,
      False,
    )
    |> result.map_error(AbortStorage),
  )
  use mat <- result.try(
    claims_projection.project_oidc_claims(
      acc,
      list.map(all_ids, fn(si) { si.identity }),
      Some(preferred),
    )
    |> result.replace_error(
      AbortStorage(StorageFailure("claim_projection_failed")),
    ),
  )
  Ok(LoginAllowed(subject: acc.subject, claim_material: mat))
}

fn record_login_rejection(
  ctx: port.WriteTxContext,
  now: Timestamp,
  org_id: Option(OrgId),
  target_subject: Option(Subject),
  audit_reason: String,
) -> Result(Nil, ScopedAbort(StoreError)) {
  repo.insert_audit_event(
    ctx.conn,
    ctx.classify_error,
    occurred_at: now,
    actor: repo.SystemActor,
    action: "login.rejected",
    org_id: org_id,
    target_subject: target_subject,
    detail: json.object([#("reason", json.string(audit_reason))]),
  )
  |> result.map_error(AbortStorage)
}

/// Active-subject claims loader wired to both `kukuri`'s `IdTokenClaimsPort` and
/// `UserInfoClaimsPort` (enforcing `is_usable_account`).
pub fn load_active_subject_claims(
  deps: MitamaDeps,
  subject: Subject,
) -> Result(ClaimMaterial, SubjectClaimsError) {
  let res =
    port.with_read_tx(deps.tx, fn(ctx) {
      use acc_opt <- result.try(
        repo.get_account(ctx.conn, ctx.classify_error, subject, False)
        |> result.map_error(AbortStorage),
      )
      use acc <- result.try(case acc_opt {
        None -> Error(AbortDomain(SubjectInactive))
        Some(a) -> Ok(a)
      })
      use has_blocked <- result.try(
        repo.has_operator_blocked_active_identity(
          ctx.conn,
          ctx.classify_error,
          subject,
        )
        |> result.map_error(AbortStorage),
      )
      use _ <- result.try(case has_blocked {
        True -> Error(AbortDomain(SubjectInactive))
        False -> Ok(Nil)
      })
      use owning_active <- result.try(is_account_owning_org_active(
        ctx.conn,
        ctx.classify_error,
        acc,
      ))
      use _ <- result.try(case owning_active {
        True -> Ok(Nil)
        False -> Error(AbortDomain(SubjectInactive))
      })
      use stored_ids <- result.try(
        repo.list_usable_identities_by_subject(
          ctx.conn,
          ctx.classify_error,
          subject,
          False,
        )
        |> result.map_error(AbortStorage),
      )
      let ids = list.map(stored_ids, fn(si) { si.identity })
      case account.is_usable_account(acc, ids) {
        False -> Error(AbortDomain(SubjectInactive))
        True ->
          claims_projection.project_oidc_claims(acc, ids, None)
          |> result.replace_error(
            AbortDomain(MalformedSubjectClaims("claim_projection_failed")),
          )
      }
    })
  case res {
    Ok(mat) -> Ok(mat)
    Error(TxAborted(e)) -> Error(e)
    Error(TxStorageError(se)) ->
      Error(ClaimsTemporarilyUnavailable(store_error_label(se)))
  }
}

/// Evaluates `check_access(subject, org_id, now)` gated by `mitama_access_check_clients`.
pub fn check_access_for_client(
  deps: MitamaDeps,
  client_id: ClientId,
  subject: Subject,
  org_id: OrgId,
) -> Result(access.AccessDecision, CheckAccessError) {
  let now = deps.clock.now()
  let res =
    port.with_read_tx(deps.tx, fn(ctx) {
      use allowed <- result.try(
        repo.is_access_check_client_allowed(
          ctx.conn,
          ctx.classify_error,
          client_id,
          org_id,
        )
        |> result.map_error(AbortStorage),
      )
      use _ <- result.try(case allowed {
        True -> Ok(Nil)
        False -> Error(AbortDomain(ClientNotAuthorizedForOrg))
      })
      use org_opt <- result.try(
        repo.get_organization(ctx.conn, ctx.classify_error, org_id, False)
        |> result.map_error(AbortStorage),
      )
      use acc_opt <- result.try(
        repo.get_account(ctx.conn, ctx.classify_error, subject, False)
        |> result.map_error(AbortStorage),
      )
      case org_opt, acc_opt {
        None, _ -> Ok(access.AccessDenied(access.OrganizationDissolved))
        _, None -> Ok(access.AccessDenied(access.AccountNotUsable))
        Some(org), Some(acc) -> {
          use has_blocked <- result.try(
            repo.has_operator_blocked_active_identity(
              ctx.conn,
              ctx.classify_error,
              subject,
            )
            |> result.map_error(AbortStorage),
          )
          use owning_active <- result.try(
            case organization.is_organization_active(org) {
              True ->
                is_account_owning_org_active(ctx.conn, ctx.classify_error, acc)
              False -> Ok(True)
            },
          )
          case has_blocked, owning_active {
            True, _ | False, False ->
              Ok(access.AccessDenied(access.AccountNotUsable))
            False, True -> {
              use stored_ids <- result.try(
                repo.list_usable_identities_by_subject(
                  ctx.conn,
                  ctx.classify_error,
                  subject,
                  False,
                )
                |> result.map_error(AbortStorage),
              )
              use mem_opt <- result.try(
                repo.get_active_membership(
                  ctx.conn,
                  ctx.classify_error,
                  org_id,
                  subject,
                  False,
                )
                |> result.map_error(AbortStorage),
              )
              use eng_opt <- result.try(case mem_opt {
                Some(sm) ->
                  case sm.membership.basis {
                    UnderEngagement(eid) ->
                      repo.get_engagement(
                        ctx.conn,
                        ctx.classify_error,
                        eid,
                        False,
                      )
                      |> result.map_error(AbortStorage)
                      |> result.try(fn(eo) {
                        case eo {
                          None -> Ok(None)
                          Some(eng) ->
                            case eng.partner {
                              PartnerIndividual -> Ok(Some(eng))
                              PartnerOrg(pid) ->
                                repo.get_organization(
                                  ctx.conn,
                                  ctx.classify_error,
                                  pid,
                                  False,
                                )
                                |> result.map_error(AbortStorage)
                                |> result.map(fn(po) {
                                  case
                                    option.map(
                                      po,
                                      organization.is_organization_active,
                                    )
                                  {
                                    Some(True) -> Some(eng)
                                    _ -> None
                                  }
                                })
                            }
                        }
                      })
                    HomeMembership | DirectMembership -> Ok(None)
                  }
                None -> Ok(None)
              })
              Ok(access.check_access(
                account: acc,
                identities: list.map(stored_ids, fn(si) { si.identity }),
                org: org,
                membership_opt: option.map(mem_opt, fn(sm) { sm.membership }),
                engagement_opt: eng_opt,
                now: now,
              ))
            }
          }
        }
      }
    })
  case res {
    Ok(dec) -> {
      case deps.metrics, dec {
        Some(h), access.AccessAllowed(_) -> metrics.inc_access_check_allowed(h)
        Some(h), access.AccessDenied(_) -> metrics.inc_access_check_denied(h)
        None, _ -> Nil
      }
      Ok(dec)
    }
    Error(TxAborted(ClientNotAuthorizedForOrg)) -> {
      case deps.metrics {
        Some(h) -> metrics.inc_access_check_unauthorized_client(h)
        None -> Nil
      }
      Error(ClientNotAuthorizedForOrg)
    }
    Error(TxAborted(e)) -> Error(e)
    Error(TxStorageError(se)) -> {
      case deps.metrics {
        Some(h) -> metrics.inc_access_check_error(h)
        None -> Nil
      }
      Error(CheckAccessStorageError(se))
    }
  }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn run_mitama_tx(
  deps: MitamaDeps,
  body: fn(port.WriteTxContext) -> Result(a, ScopedAbort(MitamaError)),
) -> Result(a, MitamaError) {
  case port.with_write_tx(deps.tx, body) {
    Ok(val) -> Ok(val)
    Error(TxAborted(e)) -> Error(e)
    Error(TxStorageError(se)) -> Error(StorageError(se))
  }
}

fn run_deactivation_tx(
  deps: MitamaDeps,
  kind: metrics.DeactivationMetricKind,
  body: fn(port.WriteTxContext) -> Result(a, ScopedAbort(MitamaError)),
) -> Result(a, MitamaError) {
  let res = run_mitama_tx(deps, body)
  case deps.metrics, res {
    Some(h), Ok(_) -> metrics.inc_deactivation_ok(h, kind)
    Some(h), Error(StorageError(_)) -> metrics.inc_deactivation_err(h, kind)
    _, _ -> Nil
  }
  res
}

fn run_mitama_read_tx(
  deps: MitamaDeps,
  body: fn(port.ReadTxContext) -> Result(a, ScopedAbort(MitamaError)),
) -> Result(a, MitamaError) {
  case port.with_read_tx(deps.tx, body) {
    Ok(val) -> Ok(val)
    Error(TxAborted(e)) -> Error(e)
    Error(TxStorageError(se)) -> Error(StorageError(se))
  }
}

fn org_status_string(org: Organization) -> String {
  case org.lifecycle {
    organization.OrganizationActive -> "active"
    organization.OrganizationSuspended(..) -> "suspended"
    organization.OrganizationDissolved(..) -> "dissolved"
  }
}

fn is_account_owning_org_active(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  acc: Account,
) -> Result(Bool, ScopedAbort(e)) {
  case acc.ownership {
    SelfOwned -> Ok(True)
    OwnedByOrg(owner_org_id) ->
      repo.get_organization(conn, classify, owner_org_id, False)
      |> result.map_error(AbortStorage)
      |> result.map(fn(org_opt) {
        option.map(org_opt, organization.is_organization_active)
        |> option.unwrap(False)
      })
  }
}

fn is_engagement_partner_org_active(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  eng: Engagement,
) -> Result(Bool, ScopedAbort(e)) {
  case eng.partner {
    PartnerIndividual -> Ok(True)
    PartnerOrg(pid) ->
      repo.get_organization(conn, classify, pid, False)
      |> result.map_error(AbortStorage)
      |> result.map(fn(org_opt) {
        option.map(org_opt, organization.is_organization_active)
        |> option.unwrap(False)
      })
  }
}

fn require_active_org_locked(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
) -> Result(Organization, ScopedAbort(MitamaError)) {
  use org_opt <- result.try(
    repo.get_organization(conn, classify, org_id, True)
    |> result.map_error(AbortStorage),
  )
  case org_opt {
    None -> Error(AbortDomain(EntityNotFound("organization_not_found")))
    Some(org) ->
      case org.lifecycle {
        organization.OrganizationActive -> Ok(org)
        organization.OrganizationSuspended(..) ->
          Error(
            AbortDomain(DomainOrgError(organization.OrganizationIsSuspended)),
          )
        organization.OrganizationDissolved(..) ->
          Error(AbortDomain(ConflictError("organization_dissolved")))
      }
  }
}

fn require_active_locked_org(
  locked_orgs: List(Organization),
  org_id: OrgId,
) -> Result(Organization, ScopedAbort(MitamaError)) {
  case list.find(locked_orgs, fn(o) { o.id == org_id }) {
    Error(Nil) -> Error(AbortDomain(EntityNotFound("organization_not_found")))
    Ok(org) ->
      case org.lifecycle {
        organization.OrganizationActive -> Ok(org)
        organization.OrganizationSuspended(..) ->
          Error(
            AbortDomain(DomainOrgError(organization.OrganizationIsSuspended)),
          )
        organization.OrganizationDissolved(..) ->
          Error(AbortDomain(ConflictError("organization_dissolved")))
      }
  }
}

fn require_usable_actor(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subject: Subject,
) -> Result(#(Account, List(ExternalIdentity)), ScopedAbort(MitamaError)) {
  use acc_opt <- result.try(
    repo.get_account(conn, classify, subject, False)
    |> result.map_error(AbortStorage),
  )
  use acc <- result.try(case acc_opt {
    None -> Error(AbortDomain(Unauthenticated))
    Some(a) -> Ok(a)
  })
  use has_blocked <- result.try(
    repo.has_operator_blocked_active_identity(conn, classify, subject)
    |> result.map_error(AbortStorage),
  )
  use _ <- result.try(case has_blocked {
    True -> Error(AbortDomain(Unauthenticated))
    False -> Ok(Nil)
  })
  use owning_active <- result.try(is_account_owning_org_active(
    conn,
    classify,
    acc,
  ))
  use _ <- result.try(case owning_active {
    True -> Ok(Nil)
    False -> Error(AbortDomain(Unauthenticated))
  })
  use stored_ids <- result.try(
    repo.list_usable_identities_by_subject(conn, classify, subject, False)
    |> result.map_error(AbortStorage),
  )
  let ids = list.map(stored_ids, fn(si) { si.identity })
  case account.is_usable_account(acc, ids) {
    True -> Ok(#(acc, ids))
    False -> Error(AbortDomain(Unauthenticated))
  }
}

fn require_usable_actor_locked(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subject: Subject,
) -> Result(#(Account, List(ExternalIdentity)), ScopedAbort(MitamaError)) {
  use acc_opt <- result.try(
    repo.get_account_for_no_key_update(conn, classify, subject)
    |> result.map_error(AbortStorage),
  )
  use acc <- result.try(case acc_opt {
    None -> Error(AbortDomain(Unauthenticated))
    Some(a) -> Ok(a)
  })
  use stored_ids <- result.try(
    repo.list_active_identities_by_subject(conn, classify, subject, True)
    |> result.map_error(AbortStorage),
  )
  use has_blocked <- result.try(
    repo.has_operator_blocked_active_identity(conn, classify, subject)
    |> result.map_error(AbortStorage),
  )
  use _ <- result.try(case has_blocked {
    True -> Error(AbortDomain(Unauthenticated))
    False -> Ok(Nil)
  })
  use owning_active <- result.try(is_account_owning_org_active(
    conn,
    classify,
    acc,
  ))
  use _ <- result.try(case owning_active {
    True -> Ok(Nil)
    False -> Error(AbortDomain(Unauthenticated))
  })
  let ids = list.map(stored_ids, fn(si) { si.identity })
  case account.is_usable_account(acc, ids) {
    True -> Ok(#(acc, ids))
    False -> Error(AbortDomain(Unauthenticated))
  }
}

fn require_usable_org_owner(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  actor_subject: Subject,
) -> Result(Nil, ScopedAbort(MitamaError)) {
  use _ <- result.try(require_usable_actor(conn, classify, actor_subject))
  use mem_opt <- result.try(
    repo.get_active_membership(conn, classify, org_id, actor_subject, False)
    |> result.map_error(AbortStorage),
  )
  case mem_opt {
    Some(sm) if sm.membership.role == OrgOwner -> Ok(Nil)
    _ -> Error(AbortDomain(Forbidden("org_owner_required")))
  }
}

fn require_usable_org_owner_locked(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  actor_subject: Subject,
) -> Result(Nil, ScopedAbort(MitamaError)) {
  use _ <- result.try(require_usable_actor_locked(conn, classify, actor_subject))
  use mem_opt <- result.try(
    repo.get_active_membership(conn, classify, org_id, actor_subject, False)
    |> result.map_error(AbortStorage),
  )
  case mem_opt {
    Some(sm) if sm.membership.role == OrgOwner -> Ok(Nil)
    _ -> Error(AbortDomain(Forbidden("org_owner_required")))
  }
}

fn require_usable_org_owner_after_m3_lock(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  actor_subject: Subject,
  locked_accs: List(Account),
) -> Result(Nil, ScopedAbort(MitamaError)) {
  use acc <- result.try(
    case list.find(locked_accs, fn(a) { a.subject == actor_subject }) {
      Ok(a) -> Ok(a)
      Error(Nil) -> Error(AbortDomain(Unauthenticated))
    },
  )
  use stored_ids <- result.try(
    repo.list_active_identities_by_subject(conn, classify, actor_subject, True)
    |> result.map_error(AbortStorage),
  )
  use has_blocked <- result.try(
    repo.has_operator_blocked_active_identity(conn, classify, actor_subject)
    |> result.map_error(AbortStorage),
  )
  use _ <- result.try(case has_blocked {
    True -> Error(AbortDomain(Unauthenticated))
    False -> Ok(Nil)
  })
  use owning_active <- result.try(is_account_owning_org_active(
    conn,
    classify,
    acc,
  ))
  use _ <- result.try(case owning_active {
    True -> Ok(Nil)
    False -> Error(AbortDomain(Unauthenticated))
  })
  let ids = list.map(stored_ids, fn(si) { si.identity })
  use _ <- result.try(case account.is_usable_account(acc, ids) {
    True -> Ok(Nil)
    False -> Error(AbortDomain(Unauthenticated))
  })
  use mem_opt <- result.try(
    repo.get_active_membership(conn, classify, org_id, actor_subject, False)
    |> result.map_error(AbortStorage),
  )
  case mem_opt {
    Some(sm) if sm.membership.role == OrgOwner -> Ok(Nil)
    _ -> Error(AbortDomain(Forbidden("org_owner_required")))
  }
}

fn ensure_not_operator_held(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  target: Account,
) -> Result(Nil, ScopedAbort(MitamaError)) {
  case account.has_operator_suspension(target) {
    True ->
      Error(AbortDomain(DomainAccountError(account.AccountSuspendedByOperator)))
    False -> {
      use blocked <- result.try(
        repo.has_operator_blocked_active_identity(
          conn,
          classify,
          target.subject,
        )
        |> result.map_error(AbortStorage),
      )
      case blocked {
        True ->
          Error(
            AbortDomain(DomainAccountError(account.AccountSuspendedByOperator)),
          )
        False -> Ok(Nil)
      }
    }
  }
}

fn ensure_email_not_operator_held(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  normalized_email: String,
  exclude_subject_opt: Option(Subject),
) -> Result(Nil, ScopedAbort(MitamaError)) {
  use _ <- result.try(
    repo.lock_email_keys_sorted(conn, classify, [normalized_email])
    |> result.map_error(AbortStorage),
  )
  use held <- result.try(
    repo.has_operator_held_email_for_org(
      conn,
      classify,
      org_id,
      normalized_email,
      exclude_subject_opt,
    )
    |> result.map_error(AbortStorage),
  )
  case held {
    True ->
      Error(AbortDomain(ConflictError("email_held_by_operator_suspension")))
    False -> Ok(Nil)
  }
}

fn is_any_email_operator_held_for_org(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  normalized_emails: List(String),
) -> Result(Bool, StoreError) {
  list.try_fold(normalized_emails, False, fn(acc, email) {
    case acc {
      True -> Ok(True)
      False ->
        repo.has_operator_held_email_for_org(
          conn,
          classify,
          org_id,
          email,
          None,
        )
    }
  })
}

fn verified_normalized_email_list(
  identity: VerifiedExternalIdentity,
) -> List(String) {
  case
    mikoshi_contracts.inspect_asserted_email(
      mikoshi_contracts.verified_identity_email(identity),
    )
  {
    mikoshi_contracts.VerifiedEmailView(normalized:, ..) -> [normalized]
    mikoshi_contracts.NoEmailView | mikoshi_contracts.UnverifiedEmailView(_) -> []
  }
}

fn check_last_owner_across_orgs(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  locked_orgs: List(Organization),
  owner_orgs: List(OrgId),
  target_subject: Subject,
) -> Result(Nil, ScopedAbort(MitamaError)) {
  list.try_each(owner_orgs, fn(oid) {
    case list.find(locked_orgs, fn(o) { o.id == oid }) {
      Error(Nil) -> Ok(Nil)
      Ok(org) -> {
        use owners <- result.try(
          repo.load_owner_snapshots(conn, classify, oid)
          |> result.map_error(AbortStorage),
        )
        membership.ensure_org_retains_usable_owner(org, owners, target_subject)
        |> result.map_error(fn(e) { AbortDomain(map_membership_error(e)) })
      }
    }
  })
}

fn build_bind_invitation(
  deps: MitamaDeps,
  org: Organization,
  target_account: Account,
  email: String,
  expires_at: Timestamp,
  invited_by: Option(Subject),
  now: Timestamp,
) -> Result(#(Invitation, OnboardingTicket), MitamaError) {
  let raw_inv_id = deps.crypto.random_id("inv")
  use inv_id <- result.try(
    mitama_account.new_invitation_id(raw_inv_id)
    |> result.replace_error(InvalidInput("invalid_inv_id")),
  )
  use ticket_id <- result.try(
    mikoshi_kernel.new_onboarding_ticket_id(raw_inv_id)
    |> result.replace_error(InvalidInput("invalid_ticket_id")),
  )
  let secret = deps.crypto.random_secret()
  use ticket <- result.try(
    credential.new_onboarding_ticket(ticket_id, secret)
    |> result.replace_error(InvalidInput("invalid_ticket")),
  )
  let token_hash = deps.crypto.hash_onboarding_secret(secret)
  use inv <- result.try(
    invitation.create_bind_managed_invitation(
      id: inv_id,
      org: org,
      target_account: target_account,
      email: email,
      token_hash: token_hash,
      expires_at: expires_at,
      invited_by: invited_by,
      created_at: now,
    )
    |> result.map_error(DomainInvitationError),
  )
  Ok(#(inv, ticket))
}

fn build_join_invitation(
  deps: MitamaDeps,
  org: Organization,
  basis: InviteMembershipBasis,
  eng_opt: Option(Engagement),
  role: OrgRole,
  email: String,
  expires_at: Timestamp,
  invited_by: Option(Subject),
  now: Timestamp,
) -> Result(#(Invitation, OnboardingTicket), MitamaError) {
  let raw_inv_id = deps.crypto.random_id("inv")
  use inv_id <- result.try(
    mitama_account.new_invitation_id(raw_inv_id)
    |> result.replace_error(InvalidInput("invalid_inv_id")),
  )
  use ticket_id <- result.try(
    mikoshi_kernel.new_onboarding_ticket_id(raw_inv_id)
    |> result.replace_error(InvalidInput("invalid_ticket_id")),
  )
  let secret = deps.crypto.random_secret()
  use ticket <- result.try(
    credential.new_onboarding_ticket(ticket_id, secret)
    |> result.replace_error(InvalidInput("invalid_ticket")),
  )
  let token_hash = deps.crypto.hash_onboarding_secret(secret)
  use inv <- result.try(
    invitation.create_join_organization_invitation(
      id: inv_id,
      org: org,
      basis: basis,
      engagement_opt: eng_opt,
      role: role,
      email: email,
      token_hash: token_hash,
      expires_at: expires_at,
      invited_by: invited_by,
      created_at: now,
    )
    |> result.map_error(DomainInvitationError),
  )
  Ok(#(inv, ticket))
}

fn gen_subject(deps: MitamaDeps) -> Result(Subject, MitamaError) {
  mikoshi_kernel.new_subject(deps.crypto.random_id("usr"))
  |> result.replace_error(InvalidInput("invalid_generated_subject"))
}

fn validate_ttl(ttl: Int) -> Result(Nil, MitamaError) {
  case ttl > 0 && ttl <= 2_592_000 {
    True -> Ok(Nil)
    False -> Error(InvalidInput("invalid_invite_ttl"))
  }
}

fn add_ttl(now: Timestamp, ttl: Int) -> Result(Timestamp, MitamaError) {
  mikoshi_kernel.timestamp_add_seconds(now, ttl)
  |> result.replace_error(InvalidInput("invite_expiry_overflow"))
}

fn map_membership_error(err: membership.MembershipError) -> MitamaError {
  case err {
    membership.LastOwnerProtection(oid) -> LastOwnerProtected(oid)
    other -> DomainMembershipError(other)
  }
}

fn ownership_org_opt(acc: Account) -> Option(OrgId) {
  case acc.ownership {
    OwnedByOrg(oid) -> Some(oid)
    SelfOwned -> None
  }
}

fn role_string(role: OrgRole) -> String {
  case role {
    OrgOwner -> "owner"
    OrgMember -> "member"
  }
}

fn store_error_label(err: StoreError) -> String {
  case err {
    NotFound(m) -> "not_found:" <> m
    Conflict(m) -> "conflict:" <> m
    Retryable(m) -> "retryable:" <> m
    StorageFailure(m) -> "storage_failure:" <> m
  }
}

fn append_opt(items: List(a), item_opt: Option(a)) -> List(a) {
  case item_opt {
    Some(x) -> [x, ..items]
    None -> items
  }
}

fn sort_unique_subjects(items: List(Subject)) -> List(Subject) {
  items
  |> list.sort(fn(a, b) {
    string.compare(
      mikoshi_kernel.subject_to_string(a),
      mikoshi_kernel.subject_to_string(b),
    )
  })
  |> dedup_subjects([])
}

fn dedup_subjects(rest: List(Subject), acc: List(Subject)) -> List(Subject) {
  case rest {
    [] -> list.reverse(acc)
    [x, ..xs] ->
      case acc {
        [prev, ..] ->
          case
            mikoshi_kernel.subject_to_string(prev)
            == mikoshi_kernel.subject_to_string(x)
          {
            True -> dedup_subjects(xs, acc)
            False -> dedup_subjects(xs, [x, ..acc])
          }
        [] -> dedup_subjects(xs, [x])
      }
  }
}
