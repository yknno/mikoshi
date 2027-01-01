import gleam/bit_array
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import mikoshi_kernel.{type Timestamp}
import mitama_account.{type EngagementId, type OrgId}

const max_label_bytes = 256

pub type OrganizationError {
  InvalidOrganizationName
  OrganizationAlreadyDissolved
  InvalidEngagementLabel
  EngagementPartnerSameAsHost
  InvalidEngagementEndTime
  EngagementAlreadyEnded
}

/// Pure organization entity with zero authentication-provider-specific fields.
pub type Organization {
  Organization(
    id: OrgId,
    name: String,
    created_at: Timestamp,
    dissolved_at: Option(Timestamp),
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
    created_at: created_at,
    dissolved_at: None,
  ))
}

pub fn is_organization_active(org: Organization) -> Bool {
  case org.dissolved_at {
    None -> True
    Some(_) -> False
  }
}

pub fn mark_organization_dissolved(
  org: Organization,
  now: Timestamp,
) -> Result(Organization, OrganizationError) {
  case org.dissolved_at {
    Some(_) -> Error(OrganizationAlreadyDissolved)
    None -> Ok(Organization(..org, dissolved_at: Some(now)))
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
  use _ <- result.try(case is_organization_active(host_org) {
    True -> Ok(Nil)
    False -> Error(OrganizationAlreadyDissolved)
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

fn no_ascii_control(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> if b >= 0x20 && b != 0x7F -> no_ascii_control(rest)
    _ -> False
  }
}
