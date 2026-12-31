import gleam/bit_array
import gleam/dynamic/decode
import gleam/json.{type Json}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/order
import gleam/result
import gleam/string
import mikoshi_contracts
import mikoshi_kernel.{type Subject, type Timestamp, type TokenHash}
import mitama/port.{type StoreError, Conflict, Retryable, StorageFailure}
import mitama/postgres/schema
import mitama_account.{type EngagementId, type InvitationId, type OrgId}
import mitama_account/account.{
  type Account, type AccountLifecycle, type ExternalIdentity,
  type SuspensionAuthority, type TerminationKind, Account, AccountActive,
  AccountProfile, AccountSuspended, AccountTerminated, ExternalIdentity,
  OwnedByOrg, ReclaimedByOrg, SelfOwned, SuspendedByOperator, SuspendedByOrg,
  WithdrawnBySelf,
}
import mitama_account/invitation.{
  type Invitation, type InvitationState, BindManagedAccount, Invitation,
  InvitationAccepted, InvitationExpiredState, InvitationPending,
  InvitationRevoked, InviteDirect, InviteUnderEngagement, JoinOrganization,
}
import mitama_account/membership.{
  type Membership, type OrgRole, type OwnerSnapshot, DirectMembership,
  HomeMembership, Membership, OrgMember, OrgOwner, OwnerSnapshot,
  UnderEngagement,
}
import mitama_account/organization.{
  type Engagement, type Organization, Engagement, Organization,
  PartnerIndividual, PartnerOrg,
}
import pog

/// Stored identity row including its surrogate `id` for exact updates.
pub type StoredIdentity {
  StoredIdentity(id: Int, identity: ExternalIdentity)
}

/// Stored membership row including its surrogate `id` for exact updates.
pub type StoredMembership {
  StoredMembership(id: Int, membership: Membership)
}

/// Actor metadata recorded on every append-only `mitama_audit_events` row.
pub type AuditActor {
  SubjectActor(Subject)
  OperatorActor(String)
  SystemActor
}

// ---------------------------------------------------------------------------
// M1: Organizations
// ---------------------------------------------------------------------------

pub fn insert_organization(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org: Organization,
) -> Result(Nil, StoreError) {
  pog.query(
    "INSERT INTO mitama_organizations (id, name, created_at, dissolved_at) VALUES ($1, $2, $3, $4)",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org.id)))
  |> pog.parameter(pog.text(org.name))
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(org.created_at)),
  )
  |> pog.parameter(opt_ts_param(org.dissolved_at))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn get_organization(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  for_update: Bool,
) -> Result(Option(Organization), StoreError) {
  let lock = case for_update {
    True -> " FOR UPDATE"
    False -> ""
  }
  pog.query(
    "SELECT id, name, created_at, dissolved_at FROM mitama_organizations WHERE id = $1"
    <> lock,
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.returning(org_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(first_decoded_org)
}

pub fn lock_organizations_sorted(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_ids: List(OrgId),
) -> Result(List(Organization), StoreError) {
  let sorted =
    org_ids
    |> list.map(mitama_account.org_id_to_string)
    |> list.unique
    |> list.sort(string.compare)
  case sorted {
    [] -> Ok([])
    _ ->
      pog.query(
        "SELECT id, name, created_at, dissolved_at FROM mitama_organizations WHERE id = ANY($1::text[]) ORDER BY id COLLATE \"C\" FOR UPDATE",
      )
      |> pog.parameter(pog.array(pog.text, sorted))
      |> pog.returning(org_decoder())
      |> pog.execute(conn)
      |> result.map_error(classify)
      |> result.try(fn(res) { list.try_map(res.rows, decode_org_row) })
  }
}

pub fn mark_organization_dissolved(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org: Organization,
) -> Result(Nil, StoreError) {
  pog.query(
    "UPDATE mitama_organizations SET dissolved_at = $2 WHERE id = $1 AND dissolved_at IS NULL",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org.id)))
  |> pog.parameter(opt_ts_param(org.dissolved_at))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

// ---------------------------------------------------------------------------
// M2: Engagements
// ---------------------------------------------------------------------------

pub fn insert_engagement(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  eng: Engagement,
) -> Result(Nil, StoreError) {
  let #(partner_kind, partner_org_id) = case eng.partner {
    PartnerOrg(pid) -> #("org", Some(mitama_account.org_id_to_string(pid)))
    PartnerIndividual -> #("individual", None)
  }
  pog.query(
    "INSERT INTO mitama_engagements (id, host_org_id, partner_kind, partner_org_id, label, ends_at, created_at, ended_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
  )
  |> pog.parameter(pog.text(mitama_account.engagement_id_to_string(eng.id)))
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(eng.host_org_id)))
  |> pog.parameter(pog.text(partner_kind))
  |> pog.parameter(pog.nullable(pog.text, partner_org_id))
  |> pog.parameter(pog.text(eng.label))
  |> pog.parameter(opt_ts_param(eng.ends_at))
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(eng.created_at)),
  )
  |> pog.parameter(opt_ts_param(eng.ended_at))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn get_engagement(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  eng_id: EngagementId,
  for_update: Bool,
) -> Result(Option(Engagement), StoreError) {
  let lock = case for_update {
    True -> " FOR UPDATE"
    False -> ""
  }
  pog.query(
    "SELECT id, host_org_id, partner_kind, partner_org_id, label, ends_at, created_at, ended_at FROM mitama_engagements WHERE id = $1"
    <> lock,
  )
  |> pog.parameter(pog.text(mitama_account.engagement_id_to_string(eng_id)))
  |> pog.returning(engagement_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(first_decoded_engagement)
}

pub fn list_active_engagements_by_org(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  for_update: Bool,
) -> Result(List(Engagement), StoreError) {
  let lock = case for_update {
    True -> " FOR UPDATE"
    False -> ""
  }
  pog.query(
    "SELECT id, host_org_id, partner_kind, partner_org_id, label, ends_at, created_at, ended_at FROM mitama_engagements WHERE host_org_id = $1 AND ended_at IS NULL ORDER BY id COLLATE \"C\""
    <> lock,
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.returning(engagement_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) { list.try_map(res.rows, decode_engagement_row) })
}

pub fn list_engagements_by_org(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
) -> Result(List(Engagement), StoreError) {
  pog.query(
    "SELECT id, host_org_id, partner_kind, partner_org_id, label, ends_at, created_at, ended_at FROM mitama_engagements WHERE host_org_id = $1 ORDER BY created_at DESC, id COLLATE \"C\"",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.returning(engagement_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) { list.try_map(res.rows, decode_engagement_row) })
}

pub fn update_engagement_ended(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  eng: Engagement,
) -> Result(Nil, StoreError) {
  pog.query(
    "UPDATE mitama_engagements SET ended_at = $2 WHERE id = $1 AND ended_at IS NULL",
  )
  |> pog.parameter(pog.text(mitama_account.engagement_id_to_string(eng.id)))
  |> pog.parameter(opt_ts_param(eng.ended_at))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

/// Ends active engagements hosted by OTHER organizations where `partner_org_id`
/// equals the dissolving organization, returning the ended engagement IDs.
pub fn end_partner_engagements_for_dissolved_org(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  dissolved_org_id: OrgId,
  ended_at: Timestamp,
) -> Result(List(EngagementId), StoreError) {
  pog.query(
    "UPDATE mitama_engagements SET ended_at = $2 WHERE partner_kind = 'org' AND partner_org_id = $1 AND ended_at IS NULL RETURNING id",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(dissolved_org_id)))
  |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(ended_at)))
  |> pog.returning({
    use id <- decode.field(0, decode.string)
    decode.success(id)
  })
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) { list.try_map(res.rows, parse_eng_id) })
}

// ---------------------------------------------------------------------------
// M3: Accounts (with owner-org lock-order discipline)
// ---------------------------------------------------------------------------

pub fn list_active_partner_engagements_for_org(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  partner_org_id: OrgId,
  for_update: Bool,
) -> Result(List(Engagement), StoreError) {
  let lock = case for_update {
    True -> " FOR UPDATE"
    False -> ""
  }
  pog.query(
    "SELECT id, host_org_id, partner_kind, partner_org_id, label, ends_at, created_at, ended_at FROM mitama_engagements WHERE partner_kind = 'org' AND partner_org_id = $1 AND ended_at IS NULL ORDER BY id COLLATE \"C\""
    <> lock,
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(partner_org_id)))
  |> pog.returning(engagement_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) { list.try_map(res.rows, decode_engagement_row) })
}

/// Locks all active engagements where `org_id` is either host or partner in a
/// single deterministic `id COLLATE "C"` query to avoid reciprocal deadlocks.
pub fn lock_all_active_engagements_involving_org(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
) -> Result(List(Engagement), StoreError) {
  pog.query(
    "SELECT id, host_org_id, partner_kind, partner_org_id, label, ends_at, created_at, ended_at FROM mitama_engagements WHERE (host_org_id = $1 OR (partner_kind = 'org' AND partner_org_id = $1)) AND ended_at IS NULL ORDER BY id COLLATE \"C\" FOR UPDATE",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.returning(engagement_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) { list.try_map(res.rows, decode_engagement_row) })
}

pub fn lock_accounts_sorted(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subjects: List(Subject),
) -> Result(List(Account), StoreError) {
  let sorted =
    subjects
    |> list.map(mikoshi_kernel.subject_to_string)
    |> list.unique
    |> list.sort(string.compare)
  case sorted {
    [] -> Ok([])
    _ ->
      pog.query(
        "SELECT subject, owner_org_id, status, termination_kind, display_name, given_name, family_name, picture_url, locale, profile_updated_at, created_at, suspended_at, suspension_reason, suspended_by, terminated_at FROM mitama_accounts WHERE subject = ANY($1::text[]) ORDER BY subject COLLATE \"C\" FOR UPDATE",
      )
      |> pog.parameter(pog.array(pog.text, sorted))
      |> pog.returning(account_decoder())
      |> pog.execute(conn)
      |> result.map_error(classify)
      |> result.try(fn(res) { list.try_map(res.rows, decode_account_row) })
  }
}

/// Locks `mitama_accounts` rows for `subjects` with `FOR NO KEY UPDATE` in sorted order.
pub fn lock_accounts_no_key_update_sorted(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subjects: List(Subject),
) -> Result(List(Account), StoreError) {
  let sorted =
    subjects
    |> list.map(mikoshi_kernel.subject_to_string)
    |> list.unique
    |> list.sort(string.compare)
  case sorted {
    [] -> Ok([])
    _ ->
      pog.query(
        "SELECT subject, owner_org_id, status, termination_kind, display_name, given_name, family_name, picture_url, locale, profile_updated_at, created_at, suspended_at, suspension_reason, suspended_by, terminated_at FROM mitama_accounts WHERE subject = ANY($1::text[]) ORDER BY subject COLLATE \"C\" FOR NO KEY UPDATE",
      )
      |> pog.parameter(pog.array(pog.text, sorted))
      |> pog.returning(account_decoder())
      |> pog.execute(conn)
      |> result.map_error(classify)
      |> result.try(fn(res) { list.try_map(res.rows, decode_account_row) })
  }
}

/// Spec v3 §3.2 lock-order protocol:
/// 1. Pre-read active `OrgOwner` org IDs for `subject`.
/// 2. Union with `extra_org_ids`, lock ALL organizations in `ORDER BY id COLLATE "C" FOR UPDATE` (M1).
/// 3. Lock `mitama_accounts` rows for `target_subject` and `extra_subjects` in sorted order (M3).
/// 4. Re-read active `OrgOwner` org IDs; if any new org appeared, return `Retryable`
///    so the caller's transaction retries cleanly with the expanded org set.
pub fn lock_orgs_and_accounts_for_owner_check(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  extra_org_ids: List(OrgId),
  target_subject: Subject,
  extra_subjects: List(Subject),
) -> Result(#(List(Organization), Option(Account), List(OrgId)), StoreError) {
  use pre_owner_orgs <- result.try(list_active_owner_org_ids(
    conn,
    classify,
    target_subject,
  ))
  let all_org_ids = list.append(extra_org_ids, pre_owner_orgs) |> unique_org_ids
  use locked_orgs <- result.try(lock_organizations_sorted(
    conn,
    classify,
    all_org_ids,
  ))
  use locked_accs <- result.try(
    lock_accounts_sorted(conn, classify, [target_subject, ..extra_subjects]),
  )
  let acc_opt =
    list.find(locked_accs, fn(a) { a.subject == target_subject })
    |> option.from_result
  use post_owner_orgs <- result.try(list_active_owner_org_ids(
    conn,
    classify,
    target_subject,
  ))
  let locked_strs = list.map(all_org_ids, mitama_account.org_id_to_string)
  let missing =
    list.any(post_owner_orgs, fn(oid) {
      !list.contains(locked_strs, mitama_account.org_id_to_string(oid))
    })
  case missing {
    True -> Error(Retryable("owner_org_set_changed_during_lock"))
    False -> Ok(#(locked_orgs, acc_opt, post_owner_orgs))
  }
}

pub fn lock_orgs_and_account_for_owner_check(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  extra_org_ids: List(OrgId),
  target_subject: Subject,
) -> Result(#(List(Organization), Option(Account), List(OrgId)), StoreError) {
  lock_orgs_and_accounts_for_owner_check(
    conn,
    classify,
    extra_org_ids,
    target_subject,
    [],
  )
}

pub fn list_active_owner_org_ids(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subject: Subject,
) -> Result(List(OrgId), StoreError) {
  pog.query(
    "SELECT m.org_id FROM mitama_memberships m JOIN mitama_organizations o ON o.id = m.org_id WHERE m.subject = $1 AND m.role = 'owner' AND m.ended_at IS NULL AND o.dissolved_at IS NULL ORDER BY m.org_id COLLATE \"C\"",
  )
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
  |> pog.returning({
    use id <- decode.field(0, decode.string)
    decode.success(id)
  })
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) {
    list.try_map(res.rows, fn(raw) {
      mitama_account.new_org_id(raw)
      |> result.replace_error(StorageFailure("invalid_org_id_in_db"))
    })
  })
}

pub fn insert_account(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  acc: Account,
) -> Result(Nil, StoreError) {
  let owner_org = case acc.ownership {
    OwnedByOrg(oid) -> Some(mitama_account.org_id_to_string(oid))
    SelfOwned -> None
  }
  let #(status, term_kind, susp_at, susp_reason, susp_by, term_at) =
    encode_lifecycle(acc.lifecycle)
  pog.query(
    "INSERT INTO mitama_accounts (subject, owner_org_id, status, termination_kind, display_name, given_name, family_name, picture_url, locale, profile_updated_at, created_at, suspended_at, suspension_reason, suspended_by, terminated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
  )
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(acc.subject)))
  |> pog.parameter(pog.nullable(pog.text, owner_org))
  |> pog.parameter(pog.text(status))
  |> pog.parameter(pog.nullable(pog.text, term_kind))
  |> pog.parameter(pog.nullable(pog.text, acc.profile.display_name))
  |> pog.parameter(pog.nullable(pog.text, acc.profile.given_name))
  |> pog.parameter(pog.nullable(pog.text, acc.profile.family_name))
  |> pog.parameter(pog.nullable(pog.text, acc.profile.picture_url))
  |> pog.parameter(pog.nullable(pog.text, acc.profile.locale))
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(acc.profile.updated_at)),
  )
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(acc.created_at)),
  )
  |> pog.parameter(opt_ts_param(susp_at))
  |> pog.parameter(pog.nullable(pog.text, susp_reason))
  |> pog.parameter(pog.nullable(pog.text, susp_by))
  |> pog.parameter(opt_ts_param(term_at))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn get_account(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subject: Subject,
  for_update: Bool,
) -> Result(Option(Account), StoreError) {
  let lock = case for_update {
    True -> " FOR UPDATE"
    False -> ""
  }
  get_account_with_lock(conn, classify, subject, lock)
}

pub fn get_account_for_no_key_update(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subject: Subject,
) -> Result(Option(Account), StoreError) {
  get_account_with_lock(conn, classify, subject, " FOR NO KEY UPDATE")
}

fn get_account_with_lock(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subject: Subject,
  lock: String,
) -> Result(Option(Account), StoreError) {
  pog.query(
    "SELECT subject, owner_org_id, status, termination_kind, display_name, given_name, family_name, picture_url, locale, profile_updated_at, created_at, suspended_at, suspension_reason, suspended_by, terminated_at FROM mitama_accounts WHERE subject = $1"
    <> lock,
  )
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
  |> pog.returning(account_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(first_decoded_account)
}

pub fn update_account(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  acc: Account,
) -> Result(Nil, StoreError) {
  let #(status, term_kind, susp_at, susp_reason, susp_by, term_at) =
    encode_lifecycle(acc.lifecycle)
  pog.query(
    "UPDATE mitama_accounts SET status = $2, termination_kind = $3, display_name = $4, given_name = $5, family_name = $6, picture_url = $7, locale = $8, profile_updated_at = $9, suspended_at = $10, suspension_reason = $11, suspended_by = $12, terminated_at = $13 WHERE subject = $1",
  )
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(acc.subject)))
  |> pog.parameter(pog.text(status))
  |> pog.parameter(pog.nullable(pog.text, term_kind))
  |> pog.parameter(pog.nullable(pog.text, acc.profile.display_name))
  |> pog.parameter(pog.nullable(pog.text, acc.profile.given_name))
  |> pog.parameter(pog.nullable(pog.text, acc.profile.family_name))
  |> pog.parameter(pog.nullable(pog.text, acc.profile.picture_url))
  |> pog.parameter(pog.nullable(pog.text, acc.profile.locale))
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(acc.profile.updated_at)),
  )
  |> pog.parameter(opt_ts_param(susp_at))
  |> pog.parameter(pog.nullable(pog.text, susp_reason))
  |> pog.parameter(pog.nullable(pog.text, susp_by))
  |> pog.parameter(opt_ts_param(term_at))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn count_other_non_terminated_managed_accounts(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  exclude_subject: Subject,
) -> Result(Int, StoreError) {
  pog.query(
    "SELECT count(*)::int FROM mitama_accounts WHERE owner_org_id = $1 AND status <> 'terminated' AND subject <> $2",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(exclude_subject)))
  |> pog.returning({
    use n <- decode.field(0, decode.int)
    decode.success(n)
  })
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) {
    case res.rows {
      [n] -> Ok(n)
      _ -> Error(StorageFailure("count_query_returned_unexpected_rows"))
    }
  })
}

pub fn list_managed_accounts_by_org(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
) -> Result(List(Account), StoreError) {
  pog.query(
    "SELECT subject, owner_org_id, status, termination_kind, display_name, given_name, family_name, picture_url, locale, profile_updated_at, created_at, suspended_at, suspension_reason, suspended_by, terminated_at FROM mitama_accounts WHERE owner_org_id = $1 ORDER BY subject COLLATE \"C\"",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.returning(account_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) { list.try_map(res.rows, decode_account_row) })
}

/// Finds an active, **never-bound** `OwnedByOrg` `OrgOwner` account for `org_id`
/// whose `bind_managed` invitation history matches `normalized_email` exclusively,
/// so operator owner-recovery never hands an existing owner account (e.g. one
/// mid-rebind with unlinked identity history or belonging to another email) to
/// a different person.
pub fn find_reusable_unbound_owner_account(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  normalized_email: String,
) -> Result(Option(Account), StoreError) {
  pog.query(
    "SELECT a.subject, a.owner_org_id, a.status, a.termination_kind, a.display_name, a.given_name, a.family_name, a.picture_url, a.locale, a.profile_updated_at, a.created_at, a.suspended_at, a.suspension_reason, a.suspended_by, a.terminated_at
     FROM mitama_accounts a
     JOIN mitama_memberships m ON m.subject = a.subject AND m.org_id = a.owner_org_id AND m.basis = 'home' AND m.role = 'owner' AND m.ended_at IS NULL
     WHERE a.owner_org_id = $1
       AND a.status = 'active'
       AND NOT EXISTS (SELECT 1 FROM mitama_external_identities e WHERE e.subject = a.subject)
       AND EXISTS (SELECT 1 FROM mitama_invitations i WHERE i.org_id = a.owner_org_id AND i.target_kind = 'bind_managed' AND i.target_subject = a.subject AND i.normalized_email = $2)
       AND NOT EXISTS (SELECT 1 FROM mitama_invitations i2 WHERE i2.org_id = a.owner_org_id AND i2.target_kind = 'bind_managed' AND i2.target_subject = a.subject AND i2.normalized_email <> $2)
     ORDER BY a.created_at ASC, a.subject COLLATE \"C\"
     LIMIT 1
     FOR UPDATE OF a",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.parameter(pog.text(normalized_email))
  |> pog.returning(account_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(first_decoded_account)
}

// ---------------------------------------------------------------------------
// M4: External Identities
// ---------------------------------------------------------------------------

pub fn insert_external_identity(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  ext: ExternalIdentity,
) -> Result(Nil, StoreError) {
  let #(email, norm_email, email_verified) = encode_asserted_email(ext.email)
  pog.query(
    "INSERT INTO mitama_external_identities (subject, provider, provider_sub, email, normalized_email, email_verified, linked_at, last_login_at, unlinked_at, unlink_reason) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
  )
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(ext.subject)))
  |> pog.parameter(pog.text(ext.provider))
  |> pog.parameter(pog.text(ext.provider_sub))
  |> pog.parameter(pog.nullable(pog.text, email))
  |> pog.parameter(pog.nullable(pog.text, norm_email))
  |> pog.parameter(pog.bool(email_verified))
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(ext.linked_at)),
  )
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(ext.last_login_at)),
  )
  |> pog.parameter(opt_ts_param(ext.unlinked_at))
  |> pog.parameter(pog.nullable(pog.text, ext.unlink_reason))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn find_active_identity_by_provider_sub(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  provider: String,
  provider_sub: String,
  for_update: Bool,
) -> Result(Option(StoredIdentity), StoreError) {
  let lock = case for_update {
    True -> " FOR UPDATE"
    False -> ""
  }
  pog.query(
    "SELECT id, subject, provider, provider_sub, email, normalized_email, email_verified, linked_at, last_login_at, unlinked_at, unlink_reason FROM mitama_external_identities WHERE provider = $1 AND provider_sub = $2 AND unlinked_at IS NULL"
    <> lock,
  )
  |> pog.parameter(pog.text(provider))
  |> pog.parameter(pog.text(provider_sub))
  |> pog.returning(identity_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(first_decoded_identity)
}

pub fn list_active_identities_by_subject(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subject: Subject,
  for_update: Bool,
) -> Result(List(StoredIdentity), StoreError) {
  let lock = case for_update {
    True -> " FOR UPDATE"
    False -> ""
  }
  pog.query(
    "SELECT id, subject, provider, provider_sub, email, normalized_email, email_verified, linked_at, last_login_at, unlinked_at, unlink_reason FROM mitama_external_identities WHERE subject = $1 AND unlinked_at IS NULL ORDER BY id ASC"
    <> lock,
  )
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
  |> pog.returning(identity_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) { list.try_map(res.rows, decode_identity_row) })
}

pub fn update_identity(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  id: Int,
  ext: ExternalIdentity,
) -> Result(Nil, StoreError) {
  let #(email, norm_email, email_verified) = encode_asserted_email(ext.email)
  pog.query(
    "UPDATE mitama_external_identities SET email = $2, normalized_email = $3, email_verified = $4, last_login_at = $5, unlinked_at = $6, unlink_reason = $7 WHERE id = $1",
  )
  |> pog.parameter(pog.int(id))
  |> pog.parameter(pog.nullable(pog.text, email))
  |> pog.parameter(pog.nullable(pog.text, norm_email))
  |> pog.parameter(pog.bool(email_verified))
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(ext.last_login_at)),
  )
  |> pog.parameter(opt_ts_param(ext.unlinked_at))
  |> pog.parameter(pog.nullable(pog.text, ext.unlink_reason))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn unlink_identities_for_subject(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subject: Subject,
  unlinked_at: Timestamp,
  reason: String,
) -> Result(Nil, StoreError) {
  pog.query(
    "UPDATE mitama_external_identities SET unlinked_at = $2, unlink_reason = $3 WHERE subject = $1 AND unlinked_at IS NULL",
  )
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(unlinked_at)),
  )
  |> pog.parameter(pog.text(reason))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn has_active_managed_identity_with_email(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  normalized_email: String,
) -> Result(Bool, StoreError) {
  pog.query(
    "SELECT EXISTS (SELECT 1 FROM mitama_external_identities e JOIN mitama_accounts a ON a.subject = e.subject WHERE a.owner_org_id = $1 AND a.status <> 'terminated' AND e.unlinked_at IS NULL AND e.normalized_email = $2)",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.parameter(pog.text(normalized_email))
  |> pog.returning({
    use exists <- decode.field(0, decode.bool)
    decode.success(exists)
  })
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) {
    case res.rows {
      [exists] -> Ok(exists)
      _ -> Error(StorageFailure("exists_query_failed"))
    }
  })
}

pub fn has_other_active_managed_identity_with_email(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  normalized_email: String,
  exclude_subject: Subject,
) -> Result(Bool, StoreError) {
  pog.query(
    "SELECT EXISTS (SELECT 1 FROM mitama_external_identities e JOIN mitama_accounts a ON a.subject = e.subject WHERE a.owner_org_id = $1 AND a.status <> 'terminated' AND a.subject <> $3 AND e.unlinked_at IS NULL AND e.normalized_email = $2)",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.parameter(pog.text(normalized_email))
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(exclude_subject)))
  |> pog.returning({
    use exists <- decode.field(0, decode.bool)
    decode.success(exists)
  })
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) {
    case res.rows {
      [exists] -> Ok(exists)
      _ -> Error(StorageFailure("exists_query_failed"))
    }
  })
}

pub fn list_accounts_by_subjects(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subjects: List(Subject),
) -> Result(List(Account), StoreError) {
  let strs =
    subjects
    |> list.map(mikoshi_kernel.subject_to_string)
    |> list.unique
  case strs {
    [] -> Ok([])
    _ ->
      pog.query(
        "SELECT subject, owner_org_id, status, termination_kind, display_name, given_name, family_name, picture_url, locale, profile_updated_at, created_at, suspended_at, suspension_reason, suspended_by, terminated_at FROM mitama_accounts WHERE subject = ANY($1::text[]) ORDER BY subject COLLATE \"C\"",
      )
      |> pog.parameter(pog.array(pog.text, strs))
      |> pog.returning(account_decoder())
      |> pog.execute(conn)
      |> result.map_error(classify)
      |> result.try(fn(res) { list.try_map(res.rows, decode_account_row) })
  }
}

pub fn list_active_identities_by_subjects(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subjects: List(Subject),
) -> Result(List(StoredIdentity), StoreError) {
  let strs =
    subjects
    |> list.map(mikoshi_kernel.subject_to_string)
    |> list.unique
  case strs {
    [] -> Ok([])
    _ ->
      pog.query(
        "SELECT id, subject, provider, provider_sub, email, normalized_email, email_verified, linked_at, last_login_at, unlinked_at, unlink_reason FROM mitama_external_identities WHERE subject = ANY($1::text[]) AND unlinked_at IS NULL ORDER BY subject COLLATE \"C\", last_login_at DESC, id DESC",
      )
      |> pog.parameter(pog.array(pog.text, strs))
      |> pog.returning(identity_decoder())
      |> pog.execute(conn)
      |> result.map_error(classify)
      |> result.try(fn(res) { list.try_map(res.rows, decode_identity_row) })
  }
}

// ---------------------------------------------------------------------------
// M5: Memberships
// ---------------------------------------------------------------------------

pub fn insert_membership(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  mem: Membership,
) -> Result(Nil, StoreError) {
  let #(basis, eng_id) = case mem.basis {
    HomeMembership -> #("home", None)
    DirectMembership -> #("direct", None)
    UnderEngagement(eid) -> #(
      "under_engagement",
      Some(mitama_account.engagement_id_to_string(eid)),
    )
  }
  pog.query(
    "INSERT INTO mitama_memberships (org_id, subject, basis, engagement_id, role, created_at, ended_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(mem.org_id)))
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(mem.subject)))
  |> pog.parameter(pog.text(basis))
  |> pog.parameter(pog.nullable(pog.text, eng_id))
  |> pog.parameter(pog.text(encode_role(mem.role)))
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(mem.created_at)),
  )
  |> pog.parameter(opt_ts_param(mem.ended_at))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn get_active_membership(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  subject: Subject,
  for_update: Bool,
) -> Result(Option(StoredMembership), StoreError) {
  let lock = case for_update {
    True -> " FOR UPDATE"
    False -> ""
  }
  pog.query(
    "SELECT id, org_id, subject, basis, engagement_id, role, created_at, ended_at FROM mitama_memberships WHERE org_id = $1 AND subject = $2 AND ended_at IS NULL"
    <> lock,
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
  |> pog.returning(membership_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(first_decoded_membership)
}

pub fn list_active_memberships_by_org(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  for_update: Bool,
) -> Result(List(StoredMembership), StoreError) {
  let lock = case for_update {
    True -> " FOR UPDATE"
    False -> ""
  }
  pog.query(
    "SELECT id, org_id, subject, basis, engagement_id, role, created_at, ended_at FROM mitama_memberships WHERE org_id = $1 AND ended_at IS NULL ORDER BY subject COLLATE \"C\""
    <> lock,
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.returning(membership_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) { list.try_map(res.rows, decode_membership_row) })
}

pub fn list_active_memberships_by_subject(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subject: Subject,
  for_update: Bool,
) -> Result(List(StoredMembership), StoreError) {
  let lock = case for_update {
    True -> " FOR UPDATE"
    False -> ""
  }
  pog.query(
    "SELECT id, org_id, subject, basis, engagement_id, role, created_at, ended_at FROM mitama_memberships WHERE subject = $1 AND ended_at IS NULL ORDER BY org_id COLLATE \"C\""
    <> lock,
  )
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
  |> pog.returning(membership_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) { list.try_map(res.rows, decode_membership_row) })
}

pub fn update_membership_role(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  id: Int,
  role: OrgRole,
) -> Result(Nil, StoreError) {
  pog.query(
    "UPDATE mitama_memberships SET role = $2 WHERE id = $1 AND ended_at IS NULL",
  )
  |> pog.parameter(pog.int(id))
  |> pog.parameter(pog.text(encode_role(role)))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn end_membership(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  id: Int,
  ended_at: Timestamp,
) -> Result(Nil, StoreError) {
  pog.query(
    "UPDATE mitama_memberships SET ended_at = $2 WHERE id = $1 AND ended_at IS NULL",
  )
  |> pog.parameter(pog.int(id))
  |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(ended_at)))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn end_all_memberships_for_subject(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  subject: Subject,
  ended_at: Timestamp,
) -> Result(Nil, StoreError) {
  pog.query(
    "UPDATE mitama_memberships SET ended_at = $2 WHERE subject = $1 AND ended_at IS NULL",
  )
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
  |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(ended_at)))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn end_all_memberships_for_org(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  ended_at: Timestamp,
) -> Result(Nil, StoreError) {
  pog.query(
    "UPDATE mitama_memberships SET ended_at = $2 WHERE org_id = $1 AND ended_at IS NULL",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(ended_at)))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

/// Loads `OwnerSnapshot` rows for an organization whose `M1` lock is already held.
pub fn load_owner_snapshots(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
) -> Result(List(OwnerSnapshot), StoreError) {
  use mems <- result.try(
    pog.query(
      "SELECT id, org_id, subject, basis, engagement_id, role, created_at, ended_at FROM mitama_memberships WHERE org_id = $1 AND role = 'owner' AND ended_at IS NULL ORDER BY subject COLLATE \"C\"",
    )
    |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
    |> pog.returning(membership_decoder())
    |> pog.execute(conn)
    |> result.map_error(classify)
    |> result.try(fn(res) { list.try_map(res.rows, decode_membership_row) }),
  )
  list.try_map(mems, fn(sm) {
    use acc_opt <- result.try(get_account(
      conn,
      classify,
      sm.membership.subject,
      False,
    ))
    case acc_opt {
      None -> Error(StorageFailure("owner_membership_missing_account"))
      Some(acc) -> {
        use ids <- result.try(list_active_identities_by_subject(
          conn,
          classify,
          acc.subject,
          False,
        ))
        Ok(OwnerSnapshot(
          membership: sm.membership,
          account: acc,
          identities: list.map(ids, fn(si) { si.identity }),
        ))
      }
    }
  })
}

// ---------------------------------------------------------------------------
// M6: Invitations
// ---------------------------------------------------------------------------

pub fn insert_invitation(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  inv: Invitation,
) -> Result(Nil, StoreError) {
  let #(target_kind, target_subject, eng_id, role) = case inv.target {
    BindManagedAccount(tsub) -> #(
      "bind_managed",
      Some(mikoshi_kernel.subject_to_string(tsub)),
      None,
      "member",
    )
    JoinOrganization(basis: InviteDirect, role:) -> #(
      "join_direct",
      None,
      None,
      encode_role(role),
    )
    JoinOrganization(basis: InviteUnderEngagement(eid), role:) -> #(
      "join_under_engagement",
      None,
      Some(mitama_account.engagement_id_to_string(eid)),
      encode_role(role),
    )
  }
  let #(state, accepted_by, resolved_at) = encode_invitation_state(inv.state)
  pog.query(
    "INSERT INTO mitama_invitations (id, org_id, target_kind, target_subject, engagement_id, normalized_email, role, token_hash, expires_at, state, invited_by, accepted_by, created_at, resolved_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
  )
  |> pog.parameter(pog.text(mitama_account.invitation_id_to_string(inv.id)))
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(inv.org_id)))
  |> pog.parameter(pog.text(target_kind))
  |> pog.parameter(pog.nullable(pog.text, target_subject))
  |> pog.parameter(pog.nullable(pog.text, eng_id))
  |> pog.parameter(pog.text(inv.normalized_email))
  |> pog.parameter(pog.text(role))
  |> pog.parameter(
    pog.bytea(mikoshi_kernel.token_hash_to_bytes(inv.token_hash)),
  )
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(inv.expires_at)),
  )
  |> pog.parameter(pog.text(state))
  |> pog.parameter(pog.nullable(
    pog.text,
    option.map(inv.invited_by, mikoshi_kernel.subject_to_string),
  ))
  |> pog.parameter(pog.nullable(
    pog.text,
    option.map(accepted_by, mikoshi_kernel.subject_to_string),
  ))
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(inv.created_at)),
  )
  |> pog.parameter(opt_ts_param(resolved_at))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn get_invitation(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  inv_id: InvitationId,
  for_update: Bool,
) -> Result(Option(Invitation), StoreError) {
  let lock = case for_update {
    True -> " FOR UPDATE"
    False -> ""
  }
  pog.query(
    "SELECT id, org_id, target_kind, target_subject, engagement_id, normalized_email, role, token_hash, expires_at, state, invited_by, accepted_by, created_at, resolved_at FROM mitama_invitations WHERE id = $1"
    <> lock,
  )
  |> pog.parameter(pog.text(mitama_account.invitation_id_to_string(inv_id)))
  |> pog.returning(invitation_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(first_decoded_invitation)
}

pub fn update_invitation_state(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  inv: Invitation,
) -> Result(Nil, StoreError) {
  let #(state, accepted_by, resolved_at) = encode_invitation_state(inv.state)
  pog.query(
    "UPDATE mitama_invitations SET state = $2, accepted_by = $3, resolved_at = $4 WHERE id = $1 AND state = 'pending'",
  )
  |> pog.parameter(pog.text(mitama_account.invitation_id_to_string(inv.id)))
  |> pog.parameter(pog.text(state))
  |> pog.parameter(pog.nullable(
    pog.text,
    option.map(accepted_by, mikoshi_kernel.subject_to_string),
  ))
  |> pog.parameter(opt_ts_param(resolved_at))
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) {
    case res.count == 1 {
      True -> Ok(Nil)
      False -> Error(Conflict("invitation_state_conflict"))
    }
  })
}

pub fn revoke_pending_bind_invitations_for_subject(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  target_subject: Subject,
  now: Timestamp,
) -> Result(Nil, StoreError) {
  pog.query(
    "UPDATE mitama_invitations SET state = 'revoked', resolved_at = $2 WHERE target_subject = $1 AND state = 'pending'",
  )
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(target_subject)))
  |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(now)))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn revoke_pending_invitations_for_org_and_email(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  normalized_email: String,
  now: Timestamp,
) -> Result(Nil, StoreError) {
  pog.query(
    "UPDATE mitama_invitations SET state = 'revoked', resolved_at = $3 WHERE org_id = $1 AND normalized_email = $2 AND state = 'pending'",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.parameter(pog.text(normalized_email))
  |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(now)))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn revoke_pending_invitations_for_engagement(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  eng_id: EngagementId,
  now: Timestamp,
) -> Result(Nil, StoreError) {
  pog.query(
    "UPDATE mitama_invitations SET state = 'revoked', resolved_at = $2 WHERE engagement_id = $1 AND state = 'pending'",
  )
  |> pog.parameter(pog.text(mitama_account.engagement_id_to_string(eng_id)))
  |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(now)))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn revoke_pending_invitations_for_engagements(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  eng_ids: List(EngagementId),
  now: Timestamp,
) -> Result(Nil, StoreError) {
  let ids = list.map(eng_ids, mitama_account.engagement_id_to_string)
  case ids {
    [] -> Ok(Nil)
    _ ->
      pog.query(
        "UPDATE mitama_invitations SET state = 'revoked', resolved_at = $2 WHERE engagement_id = ANY($1::text[]) AND state = 'pending'",
      )
      |> pog.parameter(pog.array(pog.text, ids))
      |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(now)))
      |> pog.execute(conn)
      |> result.map(fn(_) { Nil })
      |> result.map_error(classify)
  }
}

pub fn revoke_pending_invitations_for_org(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  now: Timestamp,
) -> Result(Nil, StoreError) {
  pog.query(
    "UPDATE mitama_invitations SET state = 'revoked', resolved_at = $2 WHERE org_id = $1 AND state = 'pending'",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(now)))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

/// Marks elapsed `pending` invitations (`expires_at <= now`) in `org_id` as
/// `expired` so partial unique indexes stop blocking re-invitations.
pub fn expire_elapsed_pending_invitations_for_org(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  now: Timestamp,
) -> Result(Int, StoreError) {
  pog.query(
    "UPDATE mitama_invitations SET state = 'expired', resolved_at = $2 WHERE org_id = $1 AND state = 'pending' AND expires_at <= $2",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(now)))
  |> pog.execute(conn)
  |> result.map(fn(r) { r.count })
  |> result.map_error(classify)
}

/// Periodic maintenance sweep across all organizations guarded by mitama's
/// dedicated purge advisory lock `(1835627617, 2)`.
pub fn expire_all_elapsed_pending_invitations(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  now: Timestamp,
) -> Result(Int, StoreError) {
  let #(lock_class, lock_obj) = schema.purge_advisory_lock_key()
  let tx_res =
    pog.transaction(conn, fn(tx) {
      use locked <- result.try(
        pog.query("SELECT pg_try_advisory_xact_lock($1, $2)::bool AS acquired")
        |> pog.parameter(pog.int(lock_class))
        |> pog.parameter(pog.int(lock_obj))
        |> pog.returning({
          use b <- decode.field(0, decode.bool)
          decode.success(b)
        })
        |> pog.execute(tx)
        |> result.map_error(classify)
        |> result.try(fn(r) {
          case r.rows {
            [b] -> Ok(b)
            _ -> Error(StorageFailure("advisory_try_lock_failed"))
          }
        }),
      )
      case locked {
        False -> Ok(0)
        True ->
          pog.query(
            "UPDATE mitama_invitations SET state = 'expired', resolved_at = $1 WHERE state = 'pending' AND expires_at <= $1",
          )
          |> pog.parameter(
            pog.int(mikoshi_kernel.timestamp_to_unix_seconds(now)),
          )
          |> pog.execute(tx)
          |> result.map(fn(r) { r.count })
          |> result.map_error(classify)
      }
    })
  case tx_res {
    Ok(count) -> Ok(count)
    Error(pog.TransactionRolledBack(err)) -> Error(err)
    Error(pog.TransactionQueryError(qerr)) -> Error(classify(qerr))
  }
}

pub fn list_pending_invitations_by_org(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  now: Timestamp,
) -> Result(List(Invitation), StoreError) {
  pog.query(
    "SELECT id, org_id, target_kind, target_subject, engagement_id, normalized_email, role, token_hash, expires_at, state, invited_by, accepted_by, created_at, resolved_at FROM mitama_invitations WHERE org_id = $1 AND state = 'pending' AND expires_at > $2 ORDER BY created_at DESC, id COLLATE \"C\"",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(now)))
  |> pog.returning(invitation_decoder())
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) { list.try_map(res.rows, decode_invitation_row) })
}

pub fn has_live_pending_invitation_for_org_and_email(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  normalized_email: String,
  now: Timestamp,
) -> Result(Bool, StoreError) {
  pog.query(
    "SELECT EXISTS (SELECT 1 FROM mitama_invitations WHERE org_id = $1 AND normalized_email = $2 AND state = 'pending' AND expires_at > $3)",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.parameter(pog.text(normalized_email))
  |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(now)))
  |> pog.returning({
    use exists <- decode.field(0, decode.bool)
    decode.success(exists)
  })
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) {
    case res.rows {
      [exists] -> Ok(exists)
      _ -> Error(StorageFailure("exists_query_failed"))
    }
  })
}

pub fn has_other_live_pending_invitation_for_org_and_email(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  org_id: OrgId,
  normalized_email: String,
  exclude_subject: Subject,
  now: Timestamp,
) -> Result(Bool, StoreError) {
  pog.query(
    "SELECT EXISTS (SELECT 1 FROM mitama_invitations WHERE org_id = $1 AND normalized_email = $2 AND state = 'pending' AND expires_at > $3 AND (target_subject IS NULL OR target_subject <> $4))",
  )
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.parameter(pog.text(normalized_email))
  |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(now)))
  |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(exclude_subject)))
  |> pog.returning({
    use exists <- decode.field(0, decode.bool)
    decode.success(exists)
  })
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) {
    case res.rows {
      [exists] -> Ok(exists)
      _ -> Error(StorageFailure("exists_query_failed"))
    }
  })
}

// ---------------------------------------------------------------------------
// check_access allowlist
// ---------------------------------------------------------------------------

pub fn allow_access_check_client(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  client_id: mikoshi_kernel.ClientId,
  org_id: OrgId,
  created_at: Timestamp,
) -> Result(Nil, StoreError) {
  pog.query(
    "INSERT INTO mitama_access_check_clients (client_id, org_id, created_at) VALUES ($1, $2, $3) ON CONFLICT (client_id, org_id) DO NOTHING",
  )
  |> pog.parameter(pog.text(mikoshi_kernel.client_id_to_string(client_id)))
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(created_at)),
  )
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn revoke_access_check_client(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  client_id: mikoshi_kernel.ClientId,
  org_id: OrgId,
) -> Result(Nil, StoreError) {
  pog.query(
    "DELETE FROM mitama_access_check_clients WHERE client_id = $1 AND org_id = $2",
  )
  |> pog.parameter(pog.text(mikoshi_kernel.client_id_to_string(client_id)))
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

pub fn is_access_check_client_allowed(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  client_id: mikoshi_kernel.ClientId,
  org_id: OrgId,
) -> Result(Bool, StoreError) {
  pog.query(
    "SELECT EXISTS (SELECT 1 FROM mitama_access_check_clients WHERE client_id = $1 AND org_id = $2)",
  )
  |> pog.parameter(pog.text(mikoshi_kernel.client_id_to_string(client_id)))
  |> pog.parameter(pog.text(mitama_account.org_id_to_string(org_id)))
  |> pog.returning({
    use ok <- decode.field(0, decode.bool)
    decode.success(ok)
  })
  |> pog.execute(conn)
  |> result.map_error(classify)
  |> result.try(fn(res) {
    case res.rows {
      [ok] -> Ok(ok)
      _ -> Error(StorageFailure("allowlist_query_failed"))
    }
  })
}

// ---------------------------------------------------------------------------
// Append-only audit events
// ---------------------------------------------------------------------------

pub fn insert_audit_event(
  conn: pog.Connection,
  classify: fn(pog.QueryError) -> StoreError,
  occurred_at occurred_at: Timestamp,
  actor actor: AuditActor,
  action action: String,
  org_id org_id: Option(OrgId),
  target_subject target_subject: Option(Subject),
  detail detail: Json,
) -> Result(Nil, StoreError) {
  let #(actor_kind, actor_id) = case actor {
    SubjectActor(s) -> #("subject", Some(mikoshi_kernel.subject_to_string(s)))
    OperatorActor(id) -> #("operator", Some(id))
    SystemActor -> #("system", None)
  }
  pog.query(
    "INSERT INTO mitama_audit_events (occurred_at, actor_kind, actor_id, action, org_id, target_subject, detail_json) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)",
  )
  |> pog.parameter(
    pog.int(mikoshi_kernel.timestamp_to_unix_seconds(occurred_at)),
  )
  |> pog.parameter(pog.text(actor_kind))
  |> pog.parameter(pog.nullable(pog.text, actor_id))
  |> pog.parameter(pog.text(action))
  |> pog.parameter(pog.nullable(
    pog.text,
    option.map(org_id, mitama_account.org_id_to_string),
  ))
  |> pog.parameter(pog.nullable(
    pog.text,
    option.map(target_subject, mikoshi_kernel.subject_to_string),
  ))
  |> pog.parameter(pog.text(json.to_string(detail)))
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(classify)
}

// ---------------------------------------------------------------------------
// Helpers & decoders
// ---------------------------------------------------------------------------

fn opt_ts_param(ts: Option(Timestamp)) -> pog.Value {
  pog.nullable(
    pog.int,
    option.map(ts, mikoshi_kernel.timestamp_to_unix_seconds),
  )
}

fn encode_role(role: OrgRole) -> String {
  case role {
    OrgOwner -> "owner"
    OrgMember -> "member"
  }
}

fn decode_role(raw: String) -> Result(OrgRole, StoreError) {
  case raw {
    "owner" -> Ok(OrgOwner)
    "member" -> Ok(OrgMember)
    _ -> Error(StorageFailure("invalid_role_in_db"))
  }
}

fn encode_lifecycle(
  lc: AccountLifecycle,
) -> #(
  String,
  Option(String),
  Option(Timestamp),
  Option(String),
  Option(String),
  Option(Timestamp),
) {
  case lc {
    AccountActive -> #("active", None, None, None, None, None)
    AccountSuspended(suspended_at:, reason:, by:) -> {
      let by_str = case by {
        SuspendedByOrg -> "org"
        SuspendedByOperator -> "operator"
      }
      #("suspended", None, Some(suspended_at), Some(reason), Some(by_str), None)
    }
    AccountTerminated(terminated_at:, kind:) -> {
      let kind_str = case kind {
        ReclaimedByOrg -> "reclaimed"
        WithdrawnBySelf -> "withdrawn"
      }
      #("terminated", Some(kind_str), None, None, None, Some(terminated_at))
    }
  }
}

fn decode_suspension_authority(
  raw: String,
) -> Result(SuspensionAuthority, StoreError) {
  case raw {
    "org" -> Ok(SuspendedByOrg)
    "operator" -> Ok(SuspendedByOperator)
    _ -> Error(StorageFailure("invalid_suspension_authority_in_db"))
  }
}

fn decode_termination_kind(raw: String) -> Result(TerminationKind, StoreError) {
  case raw {
    "reclaimed" -> Ok(ReclaimedByOrg)
    "withdrawn" -> Ok(WithdrawnBySelf)
    _ -> Error(StorageFailure("invalid_termination_kind_in_db"))
  }
}

fn encode_asserted_email(
  email: mikoshi_contracts.AssertedEmail,
) -> #(Option(String), Option(String), Bool) {
  case mikoshi_contracts.inspect_asserted_email(email) {
    mikoshi_contracts.NoEmailView -> #(None, None, False)
    mikoshi_contracts.UnverifiedEmailView(raw) -> #(Some(raw), None, False)
    mikoshi_contracts.VerifiedEmailView(raw:, normalized:) -> #(
      Some(raw),
      Some(normalized),
      True,
    )
  }
}

fn encode_invitation_state(
  state: InvitationState,
) -> #(String, Option(Subject), Option(Timestamp)) {
  case state {
    InvitationPending -> #("pending", None, None)
    InvitationAccepted(accepted_by:, resolved_at:) -> #(
      "accepted",
      Some(accepted_by),
      Some(resolved_at),
    )
    InvitationRevoked(resolved_at:) -> #("revoked", None, Some(resolved_at))
    InvitationExpiredState(resolved_at:) -> #(
      "expired",
      None,
      Some(resolved_at),
    )
  }
}

fn unique_org_ids(ids: List(OrgId)) -> List(OrgId) {
  ids
  |> list.sort(fn(a, b) {
    string.compare(
      mitama_account.org_id_to_string(a),
      mitama_account.org_id_to_string(b),
    )
  })
  |> dedup_sorted_orgs([])
}

fn dedup_sorted_orgs(rest: List(OrgId), acc: List(OrgId)) -> List(OrgId) {
  case rest {
    [] -> list.reverse(acc)
    [x, ..xs] ->
      case acc {
        [prev, ..] ->
          case
            string.compare(
              mitama_account.org_id_to_string(prev),
              mitama_account.org_id_to_string(x),
            )
          {
            order.Eq -> dedup_sorted_orgs(xs, acc)
            _ -> dedup_sorted_orgs(xs, [x, ..acc])
          }
        [] -> dedup_sorted_orgs(xs, [x])
      }
  }
}

fn parse_ts(sec: Int) -> Result(Timestamp, StoreError) {
  mikoshi_kernel.timestamp_from_unix_seconds(sec)
  |> result.replace_error(StorageFailure("invalid_timestamp_in_db"))
}

fn parse_opt_ts(sec_opt: Option(Int)) -> Result(Option(Timestamp), StoreError) {
  case sec_opt {
    None -> Ok(None)
    Some(sec) -> parse_ts(sec) |> result.map(Some)
  }
}

fn parse_subject(raw: String) -> Result(Subject, StoreError) {
  mikoshi_kernel.new_subject(raw)
  |> result.replace_error(StorageFailure("invalid_subject_in_db"))
}

fn parse_org_id(raw: String) -> Result(OrgId, StoreError) {
  mitama_account.new_org_id(raw)
  |> result.replace_error(StorageFailure("invalid_org_id_in_db"))
}

fn parse_eng_id(raw: String) -> Result(EngagementId, StoreError) {
  mitama_account.new_engagement_id(raw)
  |> result.replace_error(StorageFailure("invalid_engagement_id_in_db"))
}

fn parse_inv_id(raw: String) -> Result(InvitationId, StoreError) {
  mitama_account.new_invitation_id(raw)
  |> result.replace_error(StorageFailure("invalid_invitation_id_in_db"))
}

fn parse_token_hash(bytes: BitArray) -> Result(TokenHash, StoreError) {
  case bit_array.byte_size(bytes) == 32 {
    False -> Error(StorageFailure("invalid_token_hash_in_db"))
    True ->
      mikoshi_kernel.token_hash_from_bytes(bytes)
      |> result.replace_error(StorageFailure("invalid_token_hash_in_db"))
  }
}

type OrgRow {
  OrgRow(id: String, name: String, created_at: Int, dissolved_at: Option(Int))
}

fn org_decoder() -> decode.Decoder(OrgRow) {
  use id <- decode.field(0, decode.string)
  use name <- decode.field(1, decode.string)
  use created_at <- decode.field(2, decode.int)
  use dissolved_at <- decode.field(3, decode.optional(decode.int))
  decode.success(OrgRow(id:, name:, created_at:, dissolved_at:))
}

fn decode_org_row(row: OrgRow) -> Result(Organization, StoreError) {
  use id <- result.try(parse_org_id(row.id))
  use created_at <- result.try(parse_ts(row.created_at))
  use dissolved_at <- result.try(parse_opt_ts(row.dissolved_at))
  Ok(Organization(
    id: id,
    name: row.name,
    created_at: created_at,
    dissolved_at: dissolved_at,
  ))
}

fn first_decoded_org(
  res: pog.Returned(OrgRow),
) -> Result(Option(Organization), StoreError) {
  case res.rows {
    [] -> Ok(None)
    [r, ..] -> decode_org_row(r) |> result.map(Some)
  }
}

type EngagementRow {
  EngagementRow(
    id: String,
    host_org_id: String,
    partner_kind: String,
    partner_org_id: Option(String),
    label: String,
    ends_at: Option(Int),
    created_at: Int,
    ended_at: Option(Int),
  )
}

fn engagement_decoder() -> decode.Decoder(EngagementRow) {
  use id <- decode.field(0, decode.string)
  use host_org_id <- decode.field(1, decode.string)
  use partner_kind <- decode.field(2, decode.string)
  use partner_org_id <- decode.field(3, decode.optional(decode.string))
  use label <- decode.field(4, decode.string)
  use ends_at <- decode.field(5, decode.optional(decode.int))
  use created_at <- decode.field(6, decode.int)
  use ended_at <- decode.field(7, decode.optional(decode.int))
  decode.success(EngagementRow(
    id:,
    host_org_id:,
    partner_kind:,
    partner_org_id:,
    label:,
    ends_at:,
    created_at:,
    ended_at:,
  ))
}

fn decode_engagement_row(row: EngagementRow) -> Result(Engagement, StoreError) {
  use id <- result.try(parse_eng_id(row.id))
  use host_org_id <- result.try(parse_org_id(row.host_org_id))
  use partner <- result.try(case row.partner_kind, row.partner_org_id {
    "org", Some(pid) -> parse_org_id(pid) |> result.map(PartnerOrg)
    "individual", None -> Ok(PartnerIndividual)
    _, _ -> Error(StorageFailure("invalid_engagement_partner_in_db"))
  })
  use ends_at <- result.try(parse_opt_ts(row.ends_at))
  use created_at <- result.try(parse_ts(row.created_at))
  use ended_at <- result.try(parse_opt_ts(row.ended_at))
  Ok(Engagement(
    id: id,
    host_org_id: host_org_id,
    partner: partner,
    label: row.label,
    ends_at: ends_at,
    created_at: created_at,
    ended_at: ended_at,
  ))
}

fn first_decoded_engagement(
  res: pog.Returned(EngagementRow),
) -> Result(Option(Engagement), StoreError) {
  case res.rows {
    [] -> Ok(None)
    [r, ..] -> decode_engagement_row(r) |> result.map(Some)
  }
}

type AccountRow {
  AccountRow(
    subject: String,
    owner_org_id: Option(String),
    status: String,
    termination_kind: Option(String),
    display_name: Option(String),
    given_name: Option(String),
    family_name: Option(String),
    picture_url: Option(String),
    locale: Option(String),
    profile_updated_at: Int,
    created_at: Int,
    suspended_at: Option(Int),
    suspension_reason: Option(String),
    suspended_by: Option(String),
    terminated_at: Option(Int),
  )
}

fn account_decoder() -> decode.Decoder(AccountRow) {
  use subject <- decode.field(0, decode.string)
  use owner_org_id <- decode.field(1, decode.optional(decode.string))
  use status <- decode.field(2, decode.string)
  use termination_kind <- decode.field(3, decode.optional(decode.string))
  use display_name <- decode.field(4, decode.optional(decode.string))
  use given_name <- decode.field(5, decode.optional(decode.string))
  use family_name <- decode.field(6, decode.optional(decode.string))
  use picture_url <- decode.field(7, decode.optional(decode.string))
  use locale <- decode.field(8, decode.optional(decode.string))
  use profile_updated_at <- decode.field(9, decode.int)
  use created_at <- decode.field(10, decode.int)
  use suspended_at <- decode.field(11, decode.optional(decode.int))
  use suspension_reason <- decode.field(12, decode.optional(decode.string))
  use suspended_by <- decode.field(13, decode.optional(decode.string))
  use terminated_at <- decode.field(14, decode.optional(decode.int))
  decode.success(AccountRow(
    subject:,
    owner_org_id:,
    status:,
    termination_kind:,
    display_name:,
    given_name:,
    family_name:,
    picture_url:,
    locale:,
    profile_updated_at:,
    created_at:,
    suspended_at:,
    suspension_reason:,
    suspended_by:,
    terminated_at:,
  ))
}

fn decode_account_row(row: AccountRow) -> Result(Account, StoreError) {
  use subject <- result.try(parse_subject(row.subject))
  use ownership <- result.try(case row.owner_org_id {
    Some(oid) -> parse_org_id(oid) |> result.map(OwnedByOrg)
    None -> Ok(SelfOwned)
  })
  use profile_updated_at <- result.try(parse_ts(row.profile_updated_at))
  use created_at <- result.try(parse_ts(row.created_at))
  use lifecycle <- result.try(
    case
      row.status,
      row.suspended_at,
      row.suspension_reason,
      row.suspended_by,
      row.terminated_at,
      row.termination_kind
    {
      "active", None, None, None, None, None -> Ok(AccountActive)
      "suspended", Some(sa), Some(reason), Some(sb), None, None -> {
        use ts <- result.try(parse_ts(sa))
        use by <- result.try(decode_suspension_authority(sb))
        Ok(AccountSuspended(suspended_at: ts, reason: reason, by: by))
      }
      "terminated", _, _, _, Some(ta), Some(tk) -> {
        use ts <- result.try(parse_ts(ta))
        use kind <- result.try(decode_termination_kind(tk))
        Ok(AccountTerminated(terminated_at: ts, kind: kind))
      }
      _, _, _, _, _, _ ->
        Error(StorageFailure("invalid_account_lifecycle_in_db"))
    },
  )
  Ok(Account(
    subject: subject,
    ownership: ownership,
    lifecycle: lifecycle,
    profile: AccountProfile(
      display_name: row.display_name,
      given_name: row.given_name,
      family_name: row.family_name,
      picture_url: row.picture_url,
      locale: row.locale,
      updated_at: profile_updated_at,
    ),
    created_at: created_at,
  ))
}

fn first_decoded_account(
  res: pog.Returned(AccountRow),
) -> Result(Option(Account), StoreError) {
  case res.rows {
    [] -> Ok(None)
    [r, ..] -> decode_account_row(r) |> result.map(Some)
  }
}

type IdentityRow {
  IdentityRow(
    id: Int,
    subject: String,
    provider: String,
    provider_sub: String,
    email: Option(String),
    email_verified: Bool,
    linked_at: Int,
    last_login_at: Int,
    unlinked_at: Option(Int),
    unlink_reason: Option(String),
  )
}

fn identity_decoder() -> decode.Decoder(IdentityRow) {
  use id <- decode.field(0, decode.int)
  use subject <- decode.field(1, decode.string)
  use provider <- decode.field(2, decode.string)
  use provider_sub <- decode.field(3, decode.string)
  use email <- decode.field(4, decode.optional(decode.string))
  use _norm <- decode.field(5, decode.optional(decode.string))
  use email_verified <- decode.field(6, decode.bool)
  use linked_at <- decode.field(7, decode.int)
  use last_login_at <- decode.field(8, decode.int)
  use unlinked_at <- decode.field(9, decode.optional(decode.int))
  use unlink_reason <- decode.field(10, decode.optional(decode.string))
  decode.success(IdentityRow(
    id:,
    subject:,
    provider:,
    provider_sub:,
    email:,
    email_verified:,
    linked_at:,
    last_login_at:,
    unlinked_at:,
    unlink_reason:,
  ))
}

fn decode_identity_row(row: IdentityRow) -> Result(StoredIdentity, StoreError) {
  use subject <- result.try(parse_subject(row.subject))
  use linked_at <- result.try(parse_ts(row.linked_at))
  use last_login_at <- result.try(parse_ts(row.last_login_at))
  use unlinked_at <- result.try(parse_opt_ts(row.unlinked_at))
  use email <- result.try(case row.email, row.email_verified {
    None, False -> Ok(mikoshi_contracts.no_asserted_email())
    Some(raw), True ->
      mikoshi_contracts.verified_email(raw)
      |> result.replace_error(StorageFailure("invalid_verified_email_in_db"))
    Some(raw), False ->
      mikoshi_contracts.unverified_email(raw)
      |> result.replace_error(StorageFailure("invalid_unverified_email_in_db"))
    None, True -> Error(StorageFailure("verified_email_missing_in_db"))
  })
  Ok(StoredIdentity(
    id: row.id,
    identity: ExternalIdentity(
      subject: subject,
      provider: row.provider,
      provider_sub: row.provider_sub,
      email: email,
      linked_at: linked_at,
      last_login_at: last_login_at,
      unlinked_at: unlinked_at,
      unlink_reason: row.unlink_reason,
    ),
  ))
}

fn first_decoded_identity(
  res: pog.Returned(IdentityRow),
) -> Result(Option(StoredIdentity), StoreError) {
  case res.rows {
    [] -> Ok(None)
    [r, ..] -> decode_identity_row(r) |> result.map(Some)
  }
}

type MembershipRow {
  MembershipRow(
    id: Int,
    org_id: String,
    subject: String,
    basis: String,
    engagement_id: Option(String),
    role: String,
    created_at: Int,
    ended_at: Option(Int),
  )
}

fn membership_decoder() -> decode.Decoder(MembershipRow) {
  use id <- decode.field(0, decode.int)
  use org_id <- decode.field(1, decode.string)
  use subject <- decode.field(2, decode.string)
  use basis <- decode.field(3, decode.string)
  use engagement_id <- decode.field(4, decode.optional(decode.string))
  use role <- decode.field(5, decode.string)
  use created_at <- decode.field(6, decode.int)
  use ended_at <- decode.field(7, decode.optional(decode.int))
  decode.success(MembershipRow(
    id:,
    org_id:,
    subject:,
    basis:,
    engagement_id:,
    role:,
    created_at:,
    ended_at:,
  ))
}

fn decode_membership_row(
  row: MembershipRow,
) -> Result(StoredMembership, StoreError) {
  use org_id <- result.try(parse_org_id(row.org_id))
  use subject <- result.try(parse_subject(row.subject))
  use basis <- result.try(case row.basis, row.engagement_id {
    "home", None -> Ok(HomeMembership)
    "direct", None -> Ok(DirectMembership)
    "under_engagement", Some(eid) ->
      parse_eng_id(eid) |> result.map(UnderEngagement)
    _, _ -> Error(StorageFailure("invalid_membership_basis_in_db"))
  })
  use role <- result.try(decode_role(row.role))
  use created_at <- result.try(parse_ts(row.created_at))
  use ended_at <- result.try(parse_opt_ts(row.ended_at))
  Ok(StoredMembership(
    id: row.id,
    membership: Membership(
      org_id: org_id,
      subject: subject,
      basis: basis,
      role: role,
      created_at: created_at,
      ended_at: ended_at,
    ),
  ))
}

fn first_decoded_membership(
  res: pog.Returned(MembershipRow),
) -> Result(Option(StoredMembership), StoreError) {
  case res.rows {
    [] -> Ok(None)
    [r, ..] -> decode_membership_row(r) |> result.map(Some)
  }
}

type InvitationRow {
  InvitationRow(
    id: String,
    org_id: String,
    target_kind: String,
    target_subject: Option(String),
    engagement_id: Option(String),
    normalized_email: String,
    role: String,
    token_hash: BitArray,
    expires_at: Int,
    state: String,
    invited_by: Option(String),
    accepted_by: Option(String),
    created_at: Int,
    resolved_at: Option(Int),
  )
}

fn invitation_decoder() -> decode.Decoder(InvitationRow) {
  use id <- decode.field(0, decode.string)
  use org_id <- decode.field(1, decode.string)
  use target_kind <- decode.field(2, decode.string)
  use target_subject <- decode.field(3, decode.optional(decode.string))
  use engagement_id <- decode.field(4, decode.optional(decode.string))
  use normalized_email <- decode.field(5, decode.string)
  use role <- decode.field(6, decode.string)
  use token_hash <- decode.field(7, decode.bit_array)
  use expires_at <- decode.field(8, decode.int)
  use state <- decode.field(9, decode.string)
  use invited_by <- decode.field(10, decode.optional(decode.string))
  use accepted_by <- decode.field(11, decode.optional(decode.string))
  use created_at <- decode.field(12, decode.int)
  use resolved_at <- decode.field(13, decode.optional(decode.int))
  decode.success(InvitationRow(
    id:,
    org_id:,
    target_kind:,
    target_subject:,
    engagement_id:,
    normalized_email:,
    role:,
    token_hash:,
    expires_at:,
    state:,
    invited_by:,
    accepted_by:,
    created_at:,
    resolved_at:,
  ))
}

fn decode_invitation_row(row: InvitationRow) -> Result(Invitation, StoreError) {
  use id <- result.try(parse_inv_id(row.id))
  use org_id <- result.try(parse_org_id(row.org_id))
  use role <- result.try(decode_role(row.role))
  use target <- result.try(
    case row.target_kind, row.target_subject, row.engagement_id {
      "bind_managed", Some(tsub), None ->
        parse_subject(tsub) |> result.map(BindManagedAccount)
      "join_direct", None, None ->
        Ok(JoinOrganization(basis: InviteDirect, role: role))
      "join_under_engagement", None, Some(eid) ->
        parse_eng_id(eid)
        |> result.map(fn(id) {
          JoinOrganization(basis: InviteUnderEngagement(id), role: role)
        })
      _, _, _ -> Error(StorageFailure("invalid_invitation_target_in_db"))
    },
  )
  use token_hash <- result.try(parse_token_hash(row.token_hash))
  use expires_at <- result.try(parse_ts(row.expires_at))
  use created_at <- result.try(parse_ts(row.created_at))
  use state <- result.try(case row.state, row.accepted_by, row.resolved_at {
    "pending", None, None -> Ok(InvitationPending)
    "accepted", Some(ab), Some(ra) -> {
      use sub <- result.try(parse_subject(ab))
      use ts <- result.try(parse_ts(ra))
      Ok(InvitationAccepted(accepted_by: sub, resolved_at: ts))
    }
    "revoked", None, Some(ra) -> parse_ts(ra) |> result.map(InvitationRevoked)
    "expired", None, Some(ra) ->
      parse_ts(ra) |> result.map(InvitationExpiredState)
    _, _, _ -> Error(StorageFailure("invalid_invitation_state_in_db"))
  })
  use invited_by <- result.try(case row.invited_by {
    None -> Ok(None)
    Some(s) -> parse_subject(s) |> result.map(Some)
  })
  Ok(Invitation(
    id: id,
    org_id: org_id,
    target: target,
    normalized_email: row.normalized_email,
    token_hash: token_hash,
    expires_at: expires_at,
    state: state,
    invited_by: invited_by,
    created_at: created_at,
  ))
}

fn first_decoded_invitation(
  res: pog.Returned(InvitationRow),
) -> Result(Option(Invitation), StoreError) {
  case res.rows {
    [] -> Ok(None)
    [r, ..] -> decode_invitation_row(r) |> result.map(Some)
  }
}
