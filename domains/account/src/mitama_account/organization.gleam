import gleam/bit_array
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import mikoshi_kernel.{type Timestamp}
import mitama_account.{type EngagementId, type OrgId}

const max_label_bytes = 256

const max_reason_bytes = 512

pub type OrganizationError {
  InvalidOrganizationName
  InvalidOrganizationReason
  OrganizationIsSuspended
  OrganizationNotSuspended
  OrganizationAlreadyDissolved
  InvalidEngagementLabel
  EngagementPartnerSameAsHost
  InvalidEngagementEndTime
  EngagementAlreadyEnded
}

pub type OrgDissolutionKind {
  DissolvedByOwner
  DissolvedByOperator(reason: String)
}

pub type OrganizationLifecycle {
  OrganizationActive
  OrganizationSuspended(suspended_at: Timestamp, reason: String)
  OrganizationDissolved(dissolved_at: Timestamp, kind: OrgDissolutionKind)
}

/// Pure organization entity with zero authentication-provider-specific fields.
pub type Organization {
  Organization(
    id: OrgId,
    name: String,
    lifecycle: OrganizationLifecycle,
    created_at: Timestamp,
  )
}

pub type EngagementPartner {
  PartnerOrg(org_id: OrgId)
  PartnerIndividual
}

/// Unilateral contract created and ended by `host_org_id`.
pub type Engagement {
  Engagement(
    id: EngagementId,
    host_org_id: OrgId,
    partner: EngagementPartner,
    label: String,
    ends_at: Option(Timestamp),
    created_at: Timestamp,
    ended_at: Option(Timestamp),
  )
}

pub fn create_organization(
  id id: OrgId,
  name name: String,
  created_at created_at: Timestamp,
) -> Result(Organization, OrganizationError) {
  use clean_name <- result.try(validate_label(name, InvalidOrganizationName))
  Ok(Organization(
    id: id,
    name: clean_name,
    lifecycle: OrganizationActive,
    created_at: created_at,
  ))
}

pub fn is_organization_active(org: Organization) -> Bool {
  case org.lifecycle {
    OrganizationActive -> True
    OrganizationSuspended(..) | OrganizationDissolved(..) -> False
  }
}

pub fn is_organization_suspended(org: Organization) -> Bool {
  case org.lifecycle {
    OrganizationSuspended(..) -> True
    OrganizationActive | OrganizationDissolved(..) -> False
  }
}

pub fn is_organization_dissolved(org: Organization) -> Bool {
  case org.lifecycle {
    OrganizationDissolved(..) -> True
    OrganizationActive | OrganizationSuspended(..) -> False
  }
}

pub fn suspend_organization(
  org: Organization,
  reason: String,
  now: Timestamp,
) -> Result(Organization, OrganizationError) {
  use clean_reason <- result.try(validate_reason(reason))
  case org.lifecycle {
    OrganizationActive | OrganizationSuspended(..) ->
      Ok(
        Organization(
          ..org,
          lifecycle: OrganizationSuspended(
            suspended_at: now,
            reason: clean_reason,
          ),
        ),
      )
    OrganizationDissolved(..) -> Error(OrganizationAlreadyDissolved)
  }
}

pub fn resume_organization(
  org: Organization,
) -> Result(Organization, OrganizationError) {
  case org.lifecycle {
    OrganizationSuspended(..) ->
      Ok(Organization(..org, lifecycle: OrganizationActive))
    OrganizationActive -> Error(OrganizationNotSuspended)
    OrganizationDissolved(..) -> Error(OrganizationAlreadyDissolved)
  }
}

pub fn mark_organization_dissolved(
  org: Organization,
  now: Timestamp,
) -> Result(Organization, OrganizationError) {
  case org.lifecycle {
    OrganizationActive ->
      Ok(
        Organization(
          ..org,
          lifecycle: OrganizationDissolved(
            dissolved_at: now,
            kind: DissolvedByOwner,
          ),
        ),
      )
    OrganizationSuspended(..) -> Error(OrganizationIsSuspended)
    OrganizationDissolved(..) -> Error(OrganizationAlreadyDissolved)
  }
}

pub fn operator_dissolve_organization(
  org: Organization,
  reason: String,
  now: Timestamp,
) -> Result(Organization, OrganizationError) {
  use clean_reason <- result.try(validate_reason(reason))
  case org.lifecycle {
    OrganizationActive | OrganizationSuspended(..) ->
      Ok(
        Organization(
          ..org,
          lifecycle: OrganizationDissolved(
            dissolved_at: now,
            kind: DissolvedByOperator(reason: clean_reason),
          ),
        ),
      )
    OrganizationDissolved(..) -> Error(OrganizationAlreadyDissolved)
  }
}

pub fn create_engagement(
  id id: EngagementId,
  host_org host_org: Organization,
  partner partner: EngagementPartner,
  label label: String,
  ends_at ends_at: Option(Timestamp),
  created_at created_at: Timestamp,
) -> Result(Engagement, OrganizationError) {
  use _ <- result.try(case host_org.lifecycle {
    OrganizationActive -> Ok(Nil)
    OrganizationSuspended(..) -> Error(OrganizationIsSuspended)
    OrganizationDissolved(..) -> Error(OrganizationAlreadyDissolved)
  })
  use _ <- result.try(case partner {
    PartnerOrg(partner_org_id) if partner_org_id == host_org.id ->
      Error(EngagementPartnerSameAsHost)
    _ -> Ok(Nil)
  })
  use clean_label <- result.try(validate_label(label, InvalidEngagementLabel))
  use _ <- result.try(case ends_at {
    None -> Ok(Nil)
    Some(end_ts) ->
      case mikoshi_kernel.timestamp_is_after(end_ts, created_at) {
        True -> Ok(Nil)
        False -> Error(InvalidEngagementEndTime)
      }
  })
  Ok(Engagement(
    id: id,
    host_org_id: host_org.id,
    partner: partner,
    label: clean_label,
    ends_at: ends_at,
    created_at: created_at,
    ended_at: None,
  ))
}

pub fn end_engagement(
  engagement: Engagement,
  now: Timestamp,
) -> Result(Engagement, OrganizationError) {
  case engagement.ended_at {
    Some(_) -> Error(EngagementAlreadyEnded)
    None -> Ok(Engagement(..engagement, ended_at: Some(now)))
  }
}

/// Evaluates whether an engagement is active at `now`.
/// Expiration (`ends_at`) is checked lazily at query time without cron jobs.
pub fn is_engagement_active(engagement: Engagement, now: Timestamp) -> Bool {
  case engagement.ended_at {
    Some(_) -> False
    None ->
      case engagement.ends_at {
        None -> True
        Some(end_ts) -> mikoshi_kernel.timestamp_is_before(now, end_ts)
      }
  }
}

fn validate_label(
  raw: String,
  err: OrganizationError,
) -> Result(String, OrganizationError) {
  let trimmed = string.trim(raw)
  let bytes = <<trimmed:utf8>>
  let size = bit_array.byte_size(bytes)
  case size >= 1 && size <= max_label_bytes && no_ascii_control(bytes) {
    True -> Ok(trimmed)
    False -> Error(err)
  }
}

pub fn validate_reason(raw: String) -> Result(String, OrganizationError) {
  let trimmed = string.trim(raw)
  let bytes = <<trimmed:utf8>>
  let size = bit_array.byte_size(bytes)
  case size >= 1 && size <= max_reason_bytes && no_ascii_control(bytes) {
    True -> Ok(trimmed)
    False -> Error(InvalidOrganizationReason)
  }
}

fn no_ascii_control(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> if b >= 0x20 && b != 0x7F -> no_ascii_control(rest)
    _ -> False
  }
}
