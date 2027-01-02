import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import mikoshi_contracts.{type AssertedEmail, type VerifiedExternalIdentity}
import mikoshi_kernel.{type Subject, type Timestamp}
import mitama_account.{type OrgId}

/// Immutable ownership axis deciding who may suspend, reclaim, or withdraw an Account.
pub type AccountOwnership {
  OwnedByOrg(org_id: OrgId)
  SelfOwned
}

pub type TerminationKind {
  ReclaimedByOrg
  WithdrawnBySelf
}

/// Authority passed when suspending an account.
/// Organization and operator suspensions are tracked orthogonally so lifting
/// an operator suspension never clears a pre-existing organization suspension.
pub type SuspensionAuthority {
  SuspendedByOrg
  SuspendedByOperator
}

pub type SuspensionDetail {
  SuspensionDetail(suspended_at: Timestamp, reason: String)
}

pub type AccountSuspension {
  OrgSuspended(org: SuspensionDetail)
  OperatorSuspended(operator: SuspensionDetail)
  BothSuspended(org: SuspensionDetail, operator: SuspensionDetail)
}

/// Lifecycle state orthogonal to whether an `ExternalIdentity` is currently linked.
/// A managed employee awaiting initial bind or re-bind is `OwnedByOrg` + `AccountActive`
/// + zero active `ExternalIdentity` rows.
pub type AccountLifecycle {
  AccountActive
  AccountSuspended(suspension: AccountSuspension)
  AccountTerminated(
    terminated_at: Timestamp,
    kind: TerminationKind,
    operator_hold: Option(SuspensionDetail),
  )
}

pub type ExternalIdentity {
  ExternalIdentity(
    subject: Subject,
    provider: String,
    provider_sub: String,
    email: AssertedEmail,
    linked_at: Timestamp,
    last_login_at: Timestamp,
    unlinked_at: Option(Timestamp),
    unlink_reason: Option(String),
  )
}

pub type AccountProfile {
  AccountProfile(
    display_name: Option(String),
    given_name: Option(String),
    family_name: Option(String),
    picture_url: Option(String),
    locale: Option(String),
    updated_at: Timestamp,
  )
}

pub type Account {
  Account(
    subject: Subject,
    ownership: AccountOwnership,
    lifecycle: AccountLifecycle,
    profile: AccountProfile,
    created_at: Timestamp,
  )
}

pub type DeactivationAction {
  SuspendAccount
  ReclaimAccount
  UnlinkIdentities
  UnlinkSelfIdentity
  WithdrawSelf
  QuarantineLinkedSubject
}

/// Opaque pending deactivation enforcing that `kukuri.withdraw_subject` runs
/// before updated account/identity rows can be finalized and persisted.
pub opaque type PendingAccountDeactivation {
  PendingAccountDeactivation(
    action: DeactivationAction,
    account: Account,
    identities_to_unlink: List(ExternalIdentity),
    occurred_at: Timestamp,
  )
}

/// Unforgeable receipt produced only after `withdraw_subject` completes.
/// Call `acknowledge_subject_revocation` strictly from the `SubjectRevocationPort`
/// adapter after the revocation transaction succeeds.
pub opaque type SubjectRevocationReceipt {
  SubjectRevocationReceipt(
    action: DeactivationAction,
    subject: Subject,
    occurred_at: Timestamp,
  )
}

pub type FinalizedDeactivation {
  FinalizedDeactivation(
    action: DeactivationAction,
    account: Account,
    unlinked_identities: List(ExternalIdentity),
    should_end_all_memberships: Bool,
    occurred_at: Timestamp,
  )
}

pub type AccountError {
  InvalidSuspensionReason
  AccountNotManagedByOrg
  AccountNotSelfOwned
  AccountAlreadySuspended
  AccountNotSuspended
  AccountNotSuspendedByOperator
  AccountIsSuspended
  AccountSuspendedByOperator
  CannotResumeOperatorSuspension
  AccountAlreadyTerminated
  IdentityAlreadyUnlinked
  InvalidDeactivationReceipt
  AccountHasNoUsableIdentity
  IdentityAlreadyLinked
  CannotUnlinkLastIdentity
  CannotUnlinkLastVerifiedEmailIdentity
  ManagedAccountCannotUnlinkEmailIdentity
}

pub fn empty_profile(now: Timestamp) -> AccountProfile {
  AccountProfile(
    display_name: None,
    given_name: None,
    family_name: None,
    picture_url: None,
    locale: None,
    updated_at: now,
  )
}

pub fn profile_from_identity(
  identity: VerifiedExternalIdentity,
  now: Timestamp,
) -> AccountProfile {
  AccountProfile(
    display_name: mikoshi_contracts.verified_identity_display_name(identity),
    given_name: mikoshi_contracts.verified_identity_given_name(identity),
    family_name: mikoshi_contracts.verified_identity_family_name(identity),
    picture_url: mikoshi_contracts.verified_identity_picture_url(identity),
    locale: mikoshi_contracts.verified_identity_locale(identity),
    updated_at: now,
  )
}

/// Updates stored profile fields from a fresh verified login without wiping
/// previously stored values when the provider omits optional fields.
/// Only advances `updated_at` when at least one profile field changes.
pub fn merge_profile_from_identity(
  existing: AccountProfile,
  identity: VerifiedExternalIdentity,
  now: Timestamp,
) -> AccountProfile {
  let display_name =
    option.or(
      mikoshi_contracts.verified_identity_display_name(identity),
      existing.display_name,
    )
  let given_name =
    option.or(
      mikoshi_contracts.verified_identity_given_name(identity),
      existing.given_name,
    )
  let family_name =
    option.or(
      mikoshi_contracts.verified_identity_family_name(identity),
      existing.family_name,
    )
  let picture_url =
    option.or(
      mikoshi_contracts.verified_identity_picture_url(identity),
      existing.picture_url,
    )
  let locale =
    option.or(
      mikoshi_contracts.verified_identity_locale(identity),
      existing.locale,
    )
  let changed =
    display_name != existing.display_name
    || given_name != existing.given_name
    || family_name != existing.family_name
    || picture_url != existing.picture_url
    || locale != existing.locale
  let next_updated_at = case changed {
    True -> now
    False -> existing.updated_at
  }
  AccountProfile(
    display_name: display_name,
    given_name: given_name,
    family_name: family_name,
    picture_url: picture_url,
    locale: locale,
    updated_at: next_updated_at,
  )
}

pub fn create_managed_account(
  subject subject: Subject,
  owner_org_id owner_org_id: OrgId,
  display_name display_name: Option(String),
  created_at created_at: Timestamp,
) -> Account {
  Account(
    subject: subject,
    ownership: OwnedByOrg(owner_org_id),
    lifecycle: AccountActive,
    profile: AccountProfile(
      display_name: display_name,
      given_name: None,
      family_name: None,
      picture_url: None,
      locale: None,
      updated_at: created_at,
    ),
    created_at: created_at,
  )
}

pub fn create_self_owned_account(
  subject subject: Subject,
  identity identity: VerifiedExternalIdentity,
  created_at created_at: Timestamp,
) -> Account {
  Account(
    subject: subject,
    ownership: SelfOwned,
    lifecycle: AccountActive,
    profile: profile_from_identity(identity, created_at),
    created_at: created_at,
  )
}

pub fn link_external_identity(
  subject subject: Subject,
  identity identity: VerifiedExternalIdentity,
  now now: Timestamp,
) -> ExternalIdentity {
  ExternalIdentity(
    subject: subject,
    provider: mikoshi_contracts.verified_identity_provider(identity),
    provider_sub: mikoshi_contracts.verified_identity_sub(identity),
    email: mikoshi_contracts.verified_identity_email(identity),
    linked_at: now,
    last_login_at: now,
    unlinked_at: None,
    unlink_reason: None,
  )
}

/// Refreshes login timestamp and email on an existing active identity.
/// Never overwrites a stored verified email with an `UnverifiedEmail` or `NoEmail`.
pub fn refresh_identity_on_login(
  existing: ExternalIdentity,
  identity: VerifiedExternalIdentity,
  now: Timestamp,
) -> ExternalIdentity {
  let incoming_email = mikoshi_contracts.verified_identity_email(identity)
  let next_email = case
    mikoshi_contracts.inspect_asserted_email(incoming_email)
  {
    mikoshi_contracts.VerifiedEmailView(..) -> incoming_email
    mikoshi_contracts.NoEmailView | mikoshi_contracts.UnverifiedEmailView(_) ->
      case mikoshi_contracts.inspect_asserted_email(existing.email) {
        mikoshi_contracts.VerifiedEmailView(..) -> existing.email
        mikoshi_contracts.NoEmailView
        | mikoshi_contracts.UnverifiedEmailView(_) -> incoming_email
      }
  }
  ExternalIdentity(..existing, email: next_email, last_login_at: now)
}

pub fn is_identity_active(identity: ExternalIdentity) -> Bool {
  case identity.unlinked_at {
    None -> True
    Some(_) -> False
  }
}

/// Canonical account usability predicate (Spec v3 §2.3):
/// `AccountActive` AND at least one active (non-unlinked) `ExternalIdentity`.
pub fn is_usable_account(
  account: Account,
  identities: List(ExternalIdentity),
) -> Bool {
  case account.lifecycle {
    AccountActive ->
      list.any(identities, fn(id) {
        id.subject == account.subject && is_identity_active(id)
      })
    AccountSuspended(..) | AccountTerminated(..) -> False
  }
}

pub fn is_account_active(account: Account) -> Bool {
  case account.lifecycle {
    AccountActive -> True
    AccountSuspended(..) | AccountTerminated(..) -> False
  }
}

pub fn is_account_terminated(account: Account) -> Bool {
  case account.lifecycle {
    AccountTerminated(..) -> True
    AccountActive | AccountSuspended(..) -> False
  }
}

pub fn is_owned_by_org(account: Account, org_id: OrgId) -> Bool {
  case account.ownership {
    OwnedByOrg(owner) -> owner == org_id
    SelfOwned -> False
  }
}

pub fn has_operator_suspension(account: Account) -> Bool {
  case account.lifecycle {
    AccountSuspended(OperatorSuspended(..))
    | AccountSuspended(BothSuspended(..))
    | AccountTerminated(operator_hold: Some(_), ..) -> True
    AccountActive
    | AccountSuspended(OrgSuspended(..))
    | AccountTerminated(operator_hold: None, ..) -> False
  }
}

pub fn has_org_suspension(account: Account) -> Bool {
  case account.lifecycle {
    AccountSuspended(OrgSuspended(..)) | AccountSuspended(BothSuspended(..)) ->
      True
    AccountActive
    | AccountSuspended(OperatorSuspended(..))
    | AccountTerminated(..) -> False
  }
}

/// Builds a `PendingAccountDeactivation` solely to revoke `kukuri` sessions,
/// consents, grants, and in-flight flows on another subject actively holding a
/// quarantined external identity without mutating that subject's own lifecycle
/// or ending its memberships.
pub fn quarantine_linked_account(
  account: Account,
  now: Timestamp,
) -> PendingAccountDeactivation {
  PendingAccountDeactivation(
    action: QuarantineLinkedSubject,
    account: account,
    identities_to_unlink: [],
    occurred_at: now,
  )
}

pub fn suspend_account(
  account: Account,
  reason: String,
  by: SuspensionAuthority,
  now: Timestamp,
) -> Result(PendingAccountDeactivation, AccountError) {
  let clean_reason = string.trim(reason)
  use _ <- result.try(case clean_reason != "" {
    True -> Ok(Nil)
    False -> Error(InvalidSuspensionReason)
  })
  let detail = SuspensionDetail(suspended_at: now, reason: clean_reason)
  case account.lifecycle, by {
    AccountTerminated(..), SuspendedByOrg -> Error(AccountAlreadyTerminated)
    AccountSuspended(OperatorSuspended(..)), SuspendedByOrg
    | AccountSuspended(BothSuspended(..)), SuspendedByOrg
    -> Error(AccountSuspendedByOperator)
    AccountSuspended(OrgSuspended(..)), SuspendedByOrg ->
      Error(AccountAlreadySuspended)
    AccountActive, SuspendedByOrg ->
      Ok(PendingAccountDeactivation(
        action: SuspendAccount,
        account: Account(
          ..account,
          lifecycle: AccountSuspended(OrgSuspended(detail)),
        ),
        identities_to_unlink: [],
        occurred_at: now,
      ))
    AccountActive, SuspendedByOperator ->
      Ok(PendingAccountDeactivation(
        action: SuspendAccount,
        account: Account(
          ..account,
          lifecycle: AccountSuspended(OperatorSuspended(detail)),
        ),
        identities_to_unlink: [],
        occurred_at: now,
      ))
    AccountSuspended(OrgSuspended(org)), SuspendedByOperator ->
      Ok(PendingAccountDeactivation(
        action: SuspendAccount,
        account: Account(
          ..account,
          lifecycle: AccountSuspended(BothSuspended(org: org, operator: detail)),
        ),
        identities_to_unlink: [],
        occurred_at: now,
      ))
    AccountSuspended(OperatorSuspended(_)), SuspendedByOperator ->
      Ok(PendingAccountDeactivation(
        action: SuspendAccount,
        account: Account(
          ..account,
          lifecycle: AccountSuspended(OperatorSuspended(detail)),
        ),
        identities_to_unlink: [],
        occurred_at: now,
      ))
    AccountSuspended(BothSuspended(org:, operator: _)), SuspendedByOperator ->
      Ok(PendingAccountDeactivation(
        action: SuspendAccount,
        account: Account(
          ..account,
          lifecycle: AccountSuspended(BothSuspended(org: org, operator: detail)),
        ),
        identities_to_unlink: [],
        occurred_at: now,
      ))
    AccountTerminated(terminated_at:, kind:, ..), SuspendedByOperator ->
      Ok(PendingAccountDeactivation(
        action: SuspendAccount,
        account: Account(
          ..account,
          lifecycle: AccountTerminated(
            terminated_at: terminated_at,
            kind: kind,
            operator_hold: Some(detail),
          ),
        ),
        identities_to_unlink: [],
        occurred_at: now,
      ))
  }
}

pub fn resume_managed_account(
  account: Account,
  actor_org_id: OrgId,
) -> Result(Account, AccountError) {
  use _ <- result.try(case is_owned_by_org(account, actor_org_id) {
    True -> Ok(Nil)
    False -> Error(AccountNotManagedByOrg)
  })
  case account.lifecycle {
    AccountSuspended(OrgSuspended(_)) ->
      Ok(Account(..account, lifecycle: AccountActive))
    AccountSuspended(OperatorSuspended(_))
    | AccountSuspended(BothSuspended(..)) ->
      Error(CannotResumeOperatorSuspension)
    AccountActive -> Error(AccountNotSuspended)
    AccountTerminated(..) -> Error(AccountAlreadyTerminated)
  }
}

/// Lifts only the platform operator's suspension or post-termination hold.
/// Pre-existing organization suspensions are preserved.
/// Authorization (operator-only) is enforced by the caller.
pub fn operator_resume_account(
  account: Account,
) -> Result(Account, AccountError) {
  case account.lifecycle {
    AccountSuspended(OperatorSuspended(_)) ->
      Ok(Account(..account, lifecycle: AccountActive))
    AccountSuspended(BothSuspended(org:, operator: _)) ->
      Ok(Account(..account, lifecycle: AccountSuspended(OrgSuspended(org))))
    AccountSuspended(OrgSuspended(_)) -> Error(AccountNotSuspendedByOperator)
    AccountActive -> Error(AccountNotSuspended)
    AccountTerminated(terminated_at:, kind:, operator_hold: Some(_)) ->
      Ok(
        Account(
          ..account,
          lifecycle: AccountTerminated(
            terminated_at: terminated_at,
            kind: kind,
            operator_hold: None,
          ),
        ),
      )
    AccountTerminated(operator_hold: None, ..) ->
      Error(AccountAlreadyTerminated)
  }
}

pub fn reclaim_managed_account(
  account: Account,
  actor_org_id: OrgId,
  active_identities: List(ExternalIdentity),
  now: Timestamp,
) -> Result(PendingAccountDeactivation, AccountError) {
  use _ <- result.try(case is_owned_by_org(account, actor_org_id) {
    True -> Ok(Nil)
    False -> Error(AccountNotManagedByOrg)
  })
  case account.lifecycle {
    AccountTerminated(..) -> Error(AccountAlreadyTerminated)
    AccountActive
    | AccountSuspended(OrgSuspended(..))
    | AccountSuspended(OperatorSuspended(..))
    | AccountSuspended(BothSuspended(..)) -> {
      let preserved_hold = case account.lifecycle {
        AccountSuspended(OperatorSuspended(op))
        | AccountSuspended(BothSuspended(org: _, operator: op)) -> Some(op)
        _ -> None
      }
      let next =
        Account(
          ..account,
          lifecycle: AccountTerminated(
            terminated_at: now,
            kind: ReclaimedByOrg,
            operator_hold: preserved_hold,
          ),
        )
      let unlinked =
        active_identities
        |> list.filter(is_identity_active)
        |> list.map(fn(id) {
          ExternalIdentity(
            ..id,
            unlinked_at: Some(now),
            unlink_reason: Some("reclaimed_by_org"),
          )
        })
      Ok(PendingAccountDeactivation(
        action: ReclaimAccount,
        account: next,
        identities_to_unlink: unlinked,
        occurred_at: now,
      ))
    }
  }
}

pub fn unlink_managed_account_identities(
  account: Account,
  actor_org_id: OrgId,
  active_identities: List(ExternalIdentity),
  reason: String,
  now: Timestamp,
) -> Result(PendingAccountDeactivation, AccountError) {
  use _ <- result.try(case is_owned_by_org(account, actor_org_id) {
    True -> Ok(Nil)
    False -> Error(AccountNotManagedByOrg)
  })
  let clean_reason = case string.trim(reason) {
    "" -> "unlinked_by_org"
    r -> r
  }
  case account.lifecycle {
    AccountTerminated(..) -> Error(AccountAlreadyTerminated)
    AccountSuspended(OperatorSuspended(..))
    | AccountSuspended(BothSuspended(..)) -> Error(AccountSuspendedByOperator)
    AccountActive | AccountSuspended(OrgSuspended(..)) -> {
      let unlinked =
        active_identities
        |> list.filter(is_identity_active)
        |> list.map(fn(id) {
          ExternalIdentity(
            ..id,
            unlinked_at: Some(now),
            unlink_reason: Some(clean_reason),
          )
        })
      Ok(PendingAccountDeactivation(
        action: UnlinkIdentities,
        account: account,
        identities_to_unlink: unlinked,
        occurred_at: now,
      ))
    }
  }
}

pub fn withdraw_self_account(
  account: Account,
  active_identities: List(ExternalIdentity),
  now: Timestamp,
) -> Result(PendingAccountDeactivation, AccountError) {
  use _ <- result.try(case account.ownership {
    SelfOwned -> Ok(Nil)
    OwnedByOrg(_) -> Error(AccountNotSelfOwned)
  })
  case account.lifecycle {
    AccountTerminated(..) -> Error(AccountAlreadyTerminated)
    AccountSuspended(..) -> Error(AccountIsSuspended)
    AccountActive -> {
      let next =
        Account(
          ..account,
          lifecycle: AccountTerminated(
            terminated_at: now,
            kind: WithdrawnBySelf,
            operator_hold: None,
          ),
        )
      let unlinked =
        active_identities
        |> list.filter(is_identity_active)
        |> list.map(fn(id) {
          ExternalIdentity(
            ..id,
            unlinked_at: Some(now),
            unlink_reason: Some("withdrawn_by_self"),
          )
        })
      Ok(PendingAccountDeactivation(
        action: WithdrawSelf,
        account: next,
        identities_to_unlink: unlinked,
        occurred_at: now,
      ))
    }
  }
}

pub fn pending_deactivation_subject(
  pending: PendingAccountDeactivation,
) -> Subject {
  pending.account.subject
}

pub fn pending_deactivation_timestamp(
  pending: PendingAccountDeactivation,
) -> Timestamp {
  pending.occurred_at
}

pub fn pending_deactivation_action(
  pending: PendingAccountDeactivation,
) -> DeactivationAction {
  pending.action
}

/// Called strictly by the `SubjectRevocationPort` adapter after
/// `kukuri.withdraw_subject_with_repos` succeeds on the same transaction and timestamp.
pub fn acknowledge_subject_revocation(
  pending: PendingAccountDeactivation,
) -> SubjectRevocationReceipt {
  SubjectRevocationReceipt(
    action: pending.action,
    subject: pending.account.subject,
    occurred_at: pending.occurred_at,
  )
}

pub fn finalize_deactivation(
  pending: PendingAccountDeactivation,
  receipt: SubjectRevocationReceipt,
) -> Result(FinalizedDeactivation, AccountError) {
  case
    receipt.action == pending.action
    && receipt.subject == pending.account.subject
    && receipt.occurred_at == pending.occurred_at
  {
    False -> Error(InvalidDeactivationReceipt)
    True -> {
      let end_memberships = case pending.action {
        ReclaimAccount | WithdrawSelf -> True
        SuspendAccount
        | UnlinkIdentities
        | UnlinkSelfIdentity
        | QuarantineLinkedSubject -> False
      }
      Ok(FinalizedDeactivation(
        action: pending.action,
        account: pending.account,
        unlinked_identities: pending.identities_to_unlink,
        should_end_all_memberships: end_memberships,
        occurred_at: pending.occurred_at,
      ))
    }
  }
}

/// Validates linking an additional external identity onto an existing active
/// and usable account (`1 Subject : N ExternalIdentity`).
pub fn validate_link_additional_identity(
  account: Account,
  usable_identities: List(ExternalIdentity),
  incoming: VerifiedExternalIdentity,
  now: Timestamp,
) -> Result(ExternalIdentity, AccountError) {
  use _ <- result.try(case account.lifecycle {
    AccountActive -> Ok(Nil)
    AccountSuspended(..) -> Error(AccountIsSuspended)
    AccountTerminated(..) -> Error(AccountAlreadyTerminated)
  })
  use _ <- result.try(case is_usable_account(account, usable_identities) {
    True -> Ok(Nil)
    False -> Error(AccountHasNoUsableIdentity)
  })
  let provider = mikoshi_contracts.verified_identity_provider(incoming)
  let provider_sub = mikoshi_contracts.verified_identity_sub(incoming)
  let duplicate =
    list.any(usable_identities, fn(id) {
      id.subject == account.subject
      && is_identity_active(id)
      && id.provider == provider
      && id.provider_sub == provider_sub
    })
  case duplicate {
    True -> Error(IdentityAlreadyLinked)
    False -> Ok(link_external_identity(account.subject, incoming, now))
  }
}

/// Pure read-only check verifying whether `target` can be unlinked by self
/// while keeping the account usable with at least one verified-email identity
/// (and preventing managed employees from detaching corporate email identities).
pub fn can_unlink_self_identity(
  account: Account,
  target: ExternalIdentity,
  remaining_usable_identities: List(ExternalIdentity),
) -> Result(Nil, AccountError) {
  use _ <- result.try(case account.lifecycle {
    AccountActive -> Ok(Nil)
    AccountSuspended(..) -> Error(AccountIsSuspended)
    AccountTerminated(..) -> Error(AccountAlreadyTerminated)
  })
  use _ <- result.try(
    case target.subject == account.subject && is_identity_active(target) {
      True -> Ok(Nil)
      False -> Error(IdentityAlreadyUnlinked)
    },
  )
  use _ <- result.try(case account.ownership {
    OwnedByOrg(_) ->
      case mikoshi_contracts.inspect_asserted_email(target.email) {
        mikoshi_contracts.NoEmailView -> Ok(Nil)
        mikoshi_contracts.VerifiedEmailView(..)
        | mikoshi_contracts.UnverifiedEmailView(_) ->
          Error(ManagedAccountCannotUnlinkEmailIdentity)
      }
    SelfOwned -> Ok(Nil)
  })
  let active_remaining =
    list.filter(remaining_usable_identities, fn(id) {
      id.subject == account.subject && is_identity_active(id)
    })
  use _ <- result.try(case active_remaining {
    [] -> Error(CannotUnlinkLastIdentity)
    _ -> Ok(Nil)
  })
  let has_verified_email_remaining =
    list.any(active_remaining, fn(id) {
      case mikoshi_contracts.inspect_asserted_email(id.email) {
        mikoshi_contracts.VerifiedEmailView(..) -> True
        mikoshi_contracts.NoEmailView
        | mikoshi_contracts.UnverifiedEmailView(_) -> False
      }
    })
  case has_verified_email_remaining {
    False -> Error(CannotUnlinkLastVerifiedEmailIdentity)
    True -> Ok(Nil)
  }
}

/// Validates self-service unlinking of one external identity and returns an
/// opaque `PendingAccountDeactivation` requiring session & grant revocation
/// before persistence via `finalize_deactivation`.
pub fn unlink_self_identity(
  account: Account,
  target: ExternalIdentity,
  remaining_usable_identities: List(ExternalIdentity),
  now: Timestamp,
) -> Result(PendingAccountDeactivation, AccountError) {
  use _ <- result.try(can_unlink_self_identity(
    account,
    target,
    remaining_usable_identities,
  ))
  let unlinked =
    ExternalIdentity(
      ..target,
      unlinked_at: Some(now),
      unlink_reason: Some("unlinked_by_self"),
    )
  Ok(PendingAccountDeactivation(
    action: UnlinkSelfIdentity,
    account: account,
    identities_to_unlink: [unlinked],
    occurred_at: now,
  ))
}
