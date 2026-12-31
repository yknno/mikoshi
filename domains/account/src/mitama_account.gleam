//// Pure account, organization, engagement, membership, and invitation domain (`mitama_account`).
////
//// Strictly pure Gleam with zero I/O, zero Erlang FFI, and zero identity-provider
//// specifics (no Google `hd` / domain-binding / awaiting-email fields).

import gleam/bit_array
import gleam/result
import gleam/string
import mikoshi_kernel.{type OnboardingTicketId}

const max_id_bytes = 128

pub type AccountIdError {
  InvalidOrgId
  InvalidEngagementId
  InvalidInvitationId
}

pub opaque type OrgId {
  OrgId(String)
}

pub opaque type EngagementId {
  EngagementId(String)
}

pub opaque type InvitationId {
  InvitationId(String)
}

pub fn new_org_id(raw: String) -> Result(OrgId, AccountIdError) {
  case is_valid_id(raw) {
    True -> Ok(OrgId(raw))
    False -> Error(InvalidOrgId)
  }
}

pub fn org_id_to_string(id: OrgId) -> String {
  let OrgId(raw) = id
  raw
}

pub fn new_engagement_id(raw: String) -> Result(EngagementId, AccountIdError) {
  case is_valid_id(raw) {
    True -> Ok(EngagementId(raw))
    False -> Error(InvalidEngagementId)
  }
}

pub fn engagement_id_to_string(id: EngagementId) -> String {
  let EngagementId(raw) = id
  raw
}

pub fn new_invitation_id(raw: String) -> Result(InvitationId, AccountIdError) {
  case is_valid_id(raw) {
    True -> Ok(InvitationId(raw))
    False -> Error(InvalidInvitationId)
  }
}

pub fn invitation_id_to_string(id: InvitationId) -> String {
  let InvitationId(raw) = id
  raw
}

pub fn invitation_id_from_ticket_id(
  ticket_id: OnboardingTicketId,
) -> InvitationId {
  InvitationId(mikoshi_kernel.onboarding_ticket_id_to_string(ticket_id))
}

pub fn invitation_id_to_ticket_id(
  id: InvitationId,
) -> Result(OnboardingTicketId, AccountIdError) {
  mikoshi_kernel.new_onboarding_ticket_id(invitation_id_to_string(id))
  |> result.replace_error(InvalidInvitationId)
}

fn is_valid_id(raw: String) -> Bool {
  let bytes = <<raw:utf8>>
  let size = bit_array.byte_size(bytes)
  raw != ""
  && string.trim(raw) == raw
  && size >= 1
  && size <= max_id_bytes
  && all_id_bytes(bytes)
}

fn all_id_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>>
      if { b >= 0x30 && b <= 0x39 }
      || { b >= 0x41 && b <= 0x5A }
      || { b >= 0x61 && b <= 0x7A }
      || b == 0x2D
      || b == 0x5F
    -> all_id_bytes(rest)
    _ -> False
  }
}
