import gleam/crypto
import gleam/dict
import gleam/dynamic/decode
import gleam/http.{Get, Post}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/io
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import mikoshi_contracts
import mikoshi_kernel
import mikoshi_kernel/credential
import mitama/port as mitama_port
import mitama/service as mitama_service
import mitama_account
import mitama_account/account
import mitama_account/invitation
import mitama_account/membership
import mitama_account/organization
import yata/passkey as yata_passkey
import yata_authn/webauthn

/// Handles operator-only `<base_path>/internal/mitama/*` endpoints authenticated
/// with the configured Bearer token using constant-time comparison.
pub fn try_handle(
  base_path: String,
  mitama_deps: mitama_service.MitamaDeps,
  passkey_deps: yata_passkey.PasskeyDeps,
  operator_token_opt: Option(String),
  req: Request(String),
) -> Option(Response(String)) {
  case strip_base_path(req.path, base_path) {
    Error(Nil) -> None
    Ok(rel_path) ->
      case string.starts_with(rel_path, "/internal/mitama/") {
        False -> None
        True ->
          case authorize_operator(operator_token_opt, req) {
            Error(resp) -> Some(resp)
            Ok(Nil) ->
              case req.method {
                Post ->
                  case require_json_content_type(req) {
                    Error(resp) -> Some(resp)
                    Ok(Nil) ->
                      Some(dispatch(mitama_deps, passkey_deps, rel_path, req))
                  }
                _ -> Some(dispatch(mitama_deps, passkey_deps, rel_path, req))
              }
          }
      }
  }
}

fn dispatch(
  deps: mitama_service.MitamaDeps,
  passkey_deps: yata_passkey.PasskeyDeps,
  rel_path: String,
  req: Request(String),
) -> Response(String) {
  let segments =
    rel_path
    |> string.split("/")
    |> list.filter(fn(s) { s != "" })
  case req.method, segments {
    Get, ["internal", "mitama", "organizations"] -> handle_list_orgs(deps, req)
    Get, ["internal", "mitama", "organizations", raw_org] ->
      handle_get_org(deps, raw_org)
    Get, ["internal", "mitama", "accounts", raw_sub] ->
      handle_get_account(deps, raw_sub)
    Get, ["internal", "mitama", "audit-events"] ->
      handle_list_audit_events(deps, req)
    Post, ["internal", "mitama", "organizations"] ->
      handle_create_org(deps, req)
    Post, ["internal", "mitama", "organizations", raw_org, "suspend"] ->
      handle_suspend_org(deps, raw_org, req)
    Post, ["internal", "mitama", "organizations", raw_org, "resume"] ->
      handle_resume_org(deps, raw_org, req)
    Post, ["internal", "mitama", "organizations", raw_org, "dissolve"] ->
      handle_dissolve_org(deps, passkey_deps, raw_org, req)
    Post, ["internal", "mitama", "accounts", raw_sub, "suspend"] ->
      handle_emergency_suspend(deps, raw_sub, req)
    Post, ["internal", "mitama", "accounts", raw_sub, "resume"] ->
      handle_operator_resume(deps, raw_sub, req)
    Post,
      ["internal", "mitama", "organizations", raw_org, "recovery-invitations"]
    -> handle_owner_recovery(deps, raw_org, req)
    Post, ["internal", "mitama", "access-check-clients"] ->
      handle_allow_access_check(deps, req)
    Post, ["internal", "mitama", "access-check-clients", "revoke"] ->
      handle_revoke_access_check(deps, req)
    _, _ -> json_error(404, "not_found", "unknown internal mitama endpoint")
  }
}

fn handle_list_orgs(
  deps: mitama_service.MitamaDeps,
  req: Request(String),
) -> Response(String) {
  use params <- with_query_params(req, ["status", "after", "limit"])
  use status_opt <- with_optional_nonempty_param(params, "status")
  use after_opt <- with_optional_param(params, "after", fn(raw) {
    mitama_account.new_org_id(raw)
    |> result.replace_error("invalid_after")
  })
  use limit <- with_limit_param(params, 50)
  case
    mitama_service.operator_list_organizations(
      deps,
      status_opt,
      after_opt,
      limit,
    )
  {
    Error(err) -> map_mitama_error(err)
    Ok(page) ->
      json_response(
        200,
        json.object([
          #(
            "organizations",
            json.preprocessed_array(list.map(
              page.organizations,
              serialize_org_metadata,
            )),
          ),
          #(
            "next_after",
            json.nullable(
              option.map(page.next_after, mitama_account.org_id_to_string),
              json.string,
            ),
          ),
        ]),
      )
  }
}

fn handle_get_org(
  deps: mitama_service.MitamaDeps,
  raw_org: String,
) -> Response(String) {
  case mitama_account.new_org_id(raw_org) {
    Error(_) -> json_error(400, "invalid_request", "invalid org_id")
    Ok(org_id) ->
      case mitama_service.operator_get_organization(deps, org_id) {
        Error(err) -> map_mitama_error(err)
        Ok(detail) -> json_response(200, serialize_org_detail(detail))
      }
  }
}

fn handle_get_account(
  deps: mitama_service.MitamaDeps,
  raw_sub: String,
) -> Response(String) {
  case mikoshi_kernel.new_subject(raw_sub) {
    Error(_) -> json_error(400, "invalid_request", "invalid subject")
    Ok(subject) ->
      case mitama_service.operator_get_account(deps, subject) {
        Error(err) -> map_mitama_error(err)
        Ok(detail) -> json_response(200, serialize_account_detail(detail))
      }
  }
}

fn handle_list_audit_events(
  deps: mitama_service.MitamaDeps,
  req: Request(String),
) -> Response(String) {
  use params <- with_query_params(req, [
    "org_id",
    "target_subject",
    "action",
    "before_id",
    "limit",
  ])
  use org_id_opt <- with_optional_param(params, "org_id", fn(raw) {
    mitama_account.new_org_id(raw)
    |> result.replace_error("invalid_org_id")
  })
  use target_sub_opt <- with_optional_param(params, "target_subject", fn(raw) {
    mikoshi_kernel.new_subject(raw)
    |> result.replace_error("invalid_target_subject")
  })
  use action_opt <- with_optional_nonempty_param(params, "action")
  use before_id_opt <- with_optional_param(params, "before_id", fn(raw) {
    case int.parse(raw) {
      Ok(n) if n > 0 && n <= 9_223_372_036_854_775_807 -> Ok(n)
      _ -> Error("invalid_before_id")
    }
  })
  use limit <- with_limit_param(params, 50)
  case
    mitama_service.operator_list_audit_events(
      deps,
      org_id_opt,
      target_sub_opt,
      action_opt,
      before_id_opt,
      limit,
    )
  {
    Error(err) -> map_mitama_error(err)
    Ok(page) ->
      json_response(
        200,
        json.object([
          #(
            "events",
            json.preprocessed_array(list.map(page.events, serialize_audit_event)),
          ),
          #("next_before_id", json.nullable(page.next_before_id, json.int)),
        ]),
      )
  }
}

fn with_query_params(
  req: Request(String),
  allowed_keys: List(String),
  next: fn(dict.Dict(String, String)) -> Response(String),
) -> Response(String) {
  case req.query {
    None | Some("") -> next(dict.new())
    Some(q) ->
      case uri.parse_query(q) {
        Error(Nil) -> json_error(400, "invalid_request", "invalid query string")
        Ok(pairs) ->
          case build_unique_query_dict(pairs, allowed_keys, dict.new()) {
            Error(msg) -> json_error(400, "invalid_request", msg)
            Ok(d) -> next(d)
          }
      }
  }
}

fn build_unique_query_dict(
  pairs: List(#(String, String)),
  allowed_keys: List(String),
  acc: dict.Dict(String, String),
) -> Result(dict.Dict(String, String), String) {
  case pairs {
    [] -> Ok(acc)
    [#(k, v), ..rest] ->
      case list.contains(allowed_keys, k) {
        False -> Error("unknown query parameter: " <> k)
        True ->
          case dict.has_key(acc, k) {
            True -> Error("duplicate query parameter: " <> k)
            False ->
              build_unique_query_dict(
                rest,
                allowed_keys,
                dict.insert(acc, k, v),
              )
          }
      }
  }
}

fn with_optional_nonempty_param(
  params: dict.Dict(String, String),
  key: String,
  next: fn(Option(String)) -> Response(String),
) -> Response(String) {
  case dict.get(params, key) {
    Error(Nil) -> next(None)
    Ok("") -> json_error(400, "invalid_request", "empty parameter: " <> key)
    Ok(val) -> next(Some(val))
  }
}

fn with_optional_param(
  params: dict.Dict(String, String),
  key: String,
  parse: fn(String) -> Result(a, String),
  next: fn(Option(a)) -> Response(String),
) -> Response(String) {
  case dict.get(params, key) {
    Error(Nil) -> next(None)
    Ok(raw) ->
      case parse(raw) {
        Ok(val) -> next(Some(val))
        Error(msg) -> json_error(400, "invalid_request", msg)
      }
  }
}

fn with_limit_param(
  params: dict.Dict(String, String),
  default_limit: Int,
  next: fn(Int) -> Response(String),
) -> Response(String) {
  case dict.get(params, "limit") {
    Error(Nil) -> next(default_limit)
    Ok(raw) ->
      case int.parse(raw) {
        Ok(n) if n >= 1 && n <= 200 -> next(n)
        _ -> json_error(400, "invalid_request", "invalid_limit")
      }
  }
}

fn org_metadata_fields(
  org: organization.Organization,
) -> List(#(String, json.Json)) {
  let #(
    status,
    suspended,
    dissolved,
    suspended_at,
    suspension_reason,
    dissolved_at,
    dissolved_by,
    dissolution_reason,
  ) = case org.lifecycle {
    organization.OrganizationActive -> #(
      "active",
      False,
      False,
      None,
      None,
      None,
      None,
      None,
    )
    organization.OrganizationSuspended(suspended_at:, reason:) -> #(
      "suspended",
      True,
      False,
      Some(suspended_at),
      Some(reason),
      None,
      None,
      None,
    )
    organization.OrganizationDissolved(dissolved_at:, kind:) -> {
      let #(by, reason) = case kind {
        organization.DissolvedByOwner -> #("owner", None)
        organization.DissolvedByOperator(r) -> #("operator", Some(r))
      }
      #(
        "dissolved",
        False,
        True,
        None,
        None,
        Some(dissolved_at),
        Some(by),
        reason,
      )
    }
  }
  [
    #("org_id", json.string(mitama_account.org_id_to_string(org.id))),
    #("name", json.string(org.name)),
    #("status", json.string(status)),
    #("dissolved", json.bool(dissolved)),
    #("suspended", json.bool(suspended)),
    #(
      "created_at",
      json.int(mikoshi_kernel.timestamp_to_unix_seconds(org.created_at)),
    ),
    #(
      "suspended_at",
      json.nullable(
        option.map(suspended_at, mikoshi_kernel.timestamp_to_unix_seconds),
        json.int,
      ),
    ),
    #("suspension_reason", json.nullable(suspension_reason, json.string)),
    #(
      "dissolved_at",
      json.nullable(
        option.map(dissolved_at, mikoshi_kernel.timestamp_to_unix_seconds),
        json.int,
      ),
    ),
    #("dissolved_by", json.nullable(dissolved_by, json.string)),
    #("dissolution_reason", json.nullable(dissolution_reason, json.string)),
  ]
}

fn serialize_org_metadata(org: organization.Organization) -> json.Json {
  json.object(org_metadata_fields(org))
}

fn serialize_org_detail(detail: mitama_service.OperatorOrgDetail) -> json.Json {
  let mo = detail.summary
  let employees =
    list.map(mo.employee_summaries, fn(e) {
      json.object([
        #(
          "subject",
          json.string(mikoshi_kernel.subject_to_string(e.account.subject)),
        ),
        #(
          "display_name",
          json.nullable(e.account.profile.display_name, json.string),
        ),
        #("role", json.string(role_str(e.role))),
        #("status", json.string(e.effective_status)),
        #("is_bound", json.bool(e.is_bound)),
        #(
          "has_operator_hold",
          json.bool(
            account.has_operator_suspension(e.account)
            || e.effective_status == "suspended_operator",
          ),
        ),
        #("active_email", json.nullable(e.active_email, json.string)),
        #(
          "pending_invitation_id",
          json.nullable(
            option.map(
              e.pending_invitation_id,
              mitama_account.invitation_id_to_string,
            ),
            json.string,
          ),
        ),
        #(
          "pending_invitation_email",
          json.nullable(e.pending_invitation_email, json.string),
        ),
        #(
          "pending_invitation_expires_at",
          json.nullable(
            option.map(
              e.pending_invitation_expires_at,
              mikoshi_kernel.timestamp_to_unix_seconds,
            ),
            json.int,
          ),
        ),
      ])
    })
  let members =
    list.map(mo.member_summaries, fn(m) {
      json.object([
        #(
          "subject",
          json.string(mikoshi_kernel.subject_to_string(m.membership.subject)),
        ),
        #("display_name", json.nullable(m.display_name, json.string)),
        #("active_email", json.nullable(m.active_email, json.string)),
        #("basis", json.string(basis_str(m.membership.basis))),
        #(
          "engagement_id",
          json.nullable(
            case m.membership.basis {
              membership.UnderEngagement(eid) ->
                Some(mitama_account.engagement_id_to_string(eid))
              _ -> None
            },
            json.string,
          ),
        ),
        #("role", json.string(role_str(m.membership.role))),
        #(
          "owner_org_id",
          json.nullable(
            option.map(m.owner_org_id, mitama_account.org_id_to_string),
            json.string,
          ),
        ),
        #("is_bound", json.bool(m.is_bound)),
        #("account_status", json.string(m.account_status)),
      ])
    })
  let engagements =
    list.map(mo.engagement_summaries, fn(es) {
      let eg = es.engagement
      let #(partner_kind, partner_org_id) = case eg.partner {
        organization.PartnerOrg(pid) -> #(
          "org",
          Some(mitama_account.org_id_to_string(pid)),
        )
        organization.PartnerIndividual -> #("individual", None)
      }
      json.object([
        #(
          "engagement_id",
          json.string(mitama_account.engagement_id_to_string(eg.id)),
        ),
        #("label", json.string(eg.label)),
        #("partner_kind", json.string(partner_kind)),
        #("partner_org_id", json.nullable(partner_org_id, json.string)),
        #("active", json.bool(es.is_active)),
        #("expired", json.bool(es.is_expired)),
        #("partner_suspended", json.bool(es.partner_suspended)),
        #(
          "ends_at",
          json.nullable(
            option.map(eg.ends_at, mikoshi_kernel.timestamp_to_unix_seconds),
            json.int,
          ),
        ),
        #(
          "ended_at",
          json.nullable(
            option.map(eg.ended_at, mikoshi_kernel.timestamp_to_unix_seconds),
            json.int,
          ),
        ),
      ])
    })
  let pending_invitations =
    list.map(mo.pending_invitations, fn(iv) {
      let #(kind, target_subject, role_opt, eng_opt) = case iv.target {
        invitation.BindManagedAccount(sub) -> #(
          "bind_managed",
          Some(mikoshi_kernel.subject_to_string(sub)),
          None,
          None,
        )
        invitation.JoinOrganization(invitation.InviteDirect, role) -> #(
          "join_direct",
          None,
          Some(role_str(role)),
          None,
        )
        invitation.JoinOrganization(invitation.InviteUnderEngagement(eid), role) -> #(
          "join_engagement",
          None,
          Some(role_str(role)),
          Some(mitama_account.engagement_id_to_string(eid)),
        )
      }
      json.object([
        #(
          "invitation_id",
          json.string(mitama_account.invitation_id_to_string(iv.id)),
        ),
        #("email", json.string(iv.normalized_email)),
        #("kind", json.string(kind)),
        #("target_subject", json.nullable(target_subject, json.string)),
        #("role", json.nullable(role_opt, json.string)),
        #("engagement_id", json.nullable(eng_opt, json.string)),
        #(
          "expires_at",
          json.int(mikoshi_kernel.timestamp_to_unix_seconds(iv.expires_at)),
        ),
      ])
    })
  json.object(
    list.append(org_metadata_fields(mo.organization), [
      #("employees", json.preprocessed_array(employees)),
      #("members", json.preprocessed_array(members)),
      #("engagements", json.preprocessed_array(engagements)),
      #("pending_invitations", json.preprocessed_array(pending_invitations)),
      #(
        "access_check_clients",
        json.array(detail.access_check_clients, json.string),
      ),
    ]),
  )
}

fn serialize_account_detail(
  detail: mitama_service.OperatorAccountDetail,
) -> json.Json {
  let acc = detail.account
  let #(ownership, owner_org_id) = case acc.ownership {
    account.OwnedByOrg(oid) -> #(
      "managed",
      Some(mitama_account.org_id_to_string(oid)),
    )
    account.SelfOwned -> #("self", None)
  }
  let #(
    org_suspended_at,
    org_suspension_reason,
    operator_suspended_at,
    operator_suspension_reason,
    terminated_at,
    termination_kind,
  ) = case acc.lifecycle {
    account.AccountActive -> #(None, None, None, None, None, None)
    account.AccountSuspended(account.OrgSuspended(org)) -> #(
      Some(org.suspended_at),
      Some(org.reason),
      None,
      None,
      None,
      None,
    )
    account.AccountSuspended(account.OperatorSuspended(op)) -> #(
      None,
      None,
      Some(op.suspended_at),
      Some(op.reason),
      None,
      None,
    )
    account.AccountSuspended(account.BothSuspended(org, op)) -> #(
      Some(org.suspended_at),
      Some(org.reason),
      Some(op.suspended_at),
      Some(op.reason),
      None,
      None,
    )
    account.AccountTerminated(terminated_at:, kind:, operator_hold:) -> {
      let kind_str = case kind {
        account.ReclaimedByOrg -> "reclaimed_by_org"
        account.WithdrawnBySelf -> "withdrawn_by_self"
      }
      let #(op_at, op_reason) = case operator_hold {
        Some(op) -> #(Some(op.suspended_at), Some(op.reason))
        None -> #(None, None)
      }
      #(None, None, op_at, op_reason, Some(terminated_at), Some(kind_str))
    }
  }
  let profile =
    json.object([
      #("display_name", json.nullable(acc.profile.display_name, json.string)),
      #("given_name", json.nullable(acc.profile.given_name, json.string)),
      #("family_name", json.nullable(acc.profile.family_name, json.string)),
      #("picture_url", json.nullable(acc.profile.picture_url, json.string)),
      #("locale", json.nullable(acc.profile.locale, json.string)),
      #(
        "updated_at",
        json.int(mikoshi_kernel.timestamp_to_unix_seconds(
          acc.profile.updated_at,
        )),
      ),
    ])
  let identities =
    list.map(detail.identities, fn(iv) {
      let id = iv.identity
      let #(email_opt, email_verified) = case
        mikoshi_contracts.inspect_asserted_email(id.email)
      {
        mikoshi_contracts.VerifiedEmailView(raw:, ..) -> #(Some(raw), True)
        mikoshi_contracts.UnverifiedEmailView(raw) -> #(Some(raw), False)
        mikoshi_contracts.NoEmailView -> #(None, False)
      }
      json.object([
        #("id", json.int(iv.id)),
        #("provider", json.string(id.provider)),
        #("provider_sub", json.string(id.provider_sub)),
        #("email", json.nullable(email_opt, json.string)),
        #("email_verified", json.bool(email_verified)),
        #(
          "linked_at",
          json.int(mikoshi_kernel.timestamp_to_unix_seconds(id.linked_at)),
        ),
        #(
          "last_login_at",
          json.int(mikoshi_kernel.timestamp_to_unix_seconds(id.last_login_at)),
        ),
        #(
          "unlinked_at",
          json.nullable(
            option.map(id.unlinked_at, mikoshi_kernel.timestamp_to_unix_seconds),
            json.int,
          ),
        ),
        #("unlink_reason", json.nullable(id.unlink_reason, json.string)),
        #("is_operator_blocked", json.bool(iv.is_operator_blocked)),
      ])
    })
  let active_memberships =
    list.map(detail.active_memberships, fn(mv) {
      let m = mv.membership
      let eng_id = case m.basis {
        membership.UnderEngagement(eid) ->
          Some(mitama_account.engagement_id_to_string(eid))
        _ -> None
      }
      json.object([
        #("org_id", json.string(mitama_account.org_id_to_string(m.org_id))),
        #("org_name", json.string(mv.org_name)),
        #("org_status", json.string(mv.org_status)),
        #("basis", json.string(basis_str(m.basis))),
        #("engagement_id", json.nullable(eng_id, json.string)),
        #("role", json.string(role_str(m.role))),
        #(
          "created_at",
          json.int(mikoshi_kernel.timestamp_to_unix_seconds(m.created_at)),
        ),
      ])
    })
  json.object([
    #("subject", json.string(mikoshi_kernel.subject_to_string(acc.subject))),
    #("ownership", json.string(ownership)),
    #("owner_org_id", json.nullable(owner_org_id, json.string)),
    #("status", json.string(detail.effective_status)),
    #("has_operator_suspension", json.bool(detail.has_operator_suspension)),
    #(
      "org_suspended_at",
      json.nullable(
        option.map(org_suspended_at, mikoshi_kernel.timestamp_to_unix_seconds),
        json.int,
      ),
    ),
    #(
      "org_suspension_reason",
      json.nullable(org_suspension_reason, json.string),
    ),
    #(
      "operator_suspended_at",
      json.nullable(
        option.map(
          operator_suspended_at,
          mikoshi_kernel.timestamp_to_unix_seconds,
        ),
        json.int,
      ),
    ),
    #(
      "operator_suspension_reason",
      json.nullable(operator_suspension_reason, json.string),
    ),
    #(
      "terminated_at",
      json.nullable(
        option.map(terminated_at, mikoshi_kernel.timestamp_to_unix_seconds),
        json.int,
      ),
    ),
    #("termination_kind", json.nullable(termination_kind, json.string)),
    #(
      "created_at",
      json.int(mikoshi_kernel.timestamp_to_unix_seconds(acc.created_at)),
    ),
    #("profile", profile),
    #("identities", json.preprocessed_array(identities)),
    #("active_memberships", json.preprocessed_array(active_memberships)),
  ])
}

fn serialize_audit_event(ev: mitama_service.AuditEventRecord) -> json.Json {
  let detail_json = case json.parse(ev.detail_json_raw, decode_json_value()) {
    Ok(parsed) -> parsed
    Error(_) -> json.object([])
  }
  json.object([
    #("id", json.int(ev.id)),
    #(
      "occurred_at",
      json.int(mikoshi_kernel.timestamp_to_unix_seconds(ev.occurred_at)),
    ),
    #("actor_kind", json.string(ev.actor_kind)),
    #("actor_id", json.nullable(ev.actor_id, json.string)),
    #("action", json.string(ev.action)),
    #(
      "org_id",
      json.nullable(
        option.map(ev.org_id, mitama_account.org_id_to_string),
        json.string,
      ),
    ),
    #(
      "target_subject",
      json.nullable(
        option.map(ev.target_subject, mikoshi_kernel.subject_to_string),
        json.string,
      ),
    ),
    #("detail", detail_json),
  ])
}

fn decode_json_value() -> decode.Decoder(json.Json) {
  decode.one_of(decode.map(decode.string, json.string), or: [
    decode.map(decode.bool, json.bool),
    decode.map(decode.int, json.int),
    decode.map(decode.float, json.float),
    decode.map(decode.list(decode.recursive(decode_json_value)), fn(items) {
      json.preprocessed_array(items)
    }),
    decode.map(
      decode.dict(decode.string, decode.recursive(decode_json_value)),
      fn(d) { dict.to_list(d) |> json.object },
    ),
    decode.map(decode.optional(decode.string), fn(_) { json.null() }),
  ])
}

fn role_str(role: membership.OrgRole) -> String {
  case role {
    membership.OrgOwner -> "owner"
    membership.OrgMember -> "member"
  }
}

fn basis_str(basis: membership.MembershipBasis) -> String {
  case basis {
    membership.HomeMembership -> "home"
    membership.DirectMembership -> "direct"
    membership.UnderEngagement(_) -> "under_engagement"
  }
}

fn handle_create_org(
  deps: mitama_service.MitamaDeps,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use org_id <- decode.optional_field(
      "org_id",
      None,
      decode.optional(decode.string),
    )
    use name <- decode.field("name", decode.string)
    use owner_kind <- decode.optional_field(
      "initial_owner_kind",
      "managed",
      decode.string,
    )
    use owner_name <- decode.optional_field(
      "owner_display_name",
      None,
      decode.optional(decode.string),
    )
    use owner_email <- decode.field("owner_email", decode.string)
    use ttl <- decode.optional_field(
      "invite_ttl_seconds",
      mitama_service.default_invite_ttl_seconds,
      decode.int,
    )
    decode.success(#(org_id, name, owner_kind, owner_name, owner_email, ttl))
  }
  case json.parse(from: req.body, using: decoder) {
    Error(_) -> json_error(400, "invalid_request", "invalid JSON body")
    Ok(#(org_id_raw, name, owner_kind_raw, owner_name, owner_email, ttl)) -> {
      let parsed_org_id = case org_id_raw {
        None -> Ok(None)
        Some(raw) ->
          mitama_account.new_org_id(raw)
          |> result.map(Some)
          |> result.replace_error("invalid_org_id")
      }
      let parsed_kind = case owner_kind_raw {
        "managed" -> Ok(mitama_service.InitialManagedOwner(owner_name))
        "direct" -> Ok(mitama_service.InitialDirectOwner)
        _ -> Error("invalid_initial_owner_kind")
      }
      case parsed_org_id, parsed_kind {
        Ok(oid_opt), Ok(kind) ->
          case
            mitama_service.operator_create_organization(
              deps,
              oid_opt,
              name,
              kind,
              owner_email,
              ttl,
            )
          {
            Ok(created) ->
              json_response(
                201,
                json.object([
                  #(
                    "org_id",
                    json.string(mitama_account.org_id_to_string(
                      created.organization.id,
                    )),
                  ),
                  #("name", json.string(created.organization.name)),
                  #(
                    "initial_owner_subject",
                    json.nullable(
                      option.map(
                        created.initial_owner_subject,
                        mikoshi_kernel.subject_to_string,
                      ),
                      json.string,
                    ),
                  ),
                  #(
                    "invitation_id",
                    json.string(mitama_account.invitation_id_to_string(
                      created.initial_invitation.id,
                    )),
                  ),
                  #(
                    "onboarding_ticket",
                    json.string(credential.onboarding_ticket_to_string(
                      created.initial_ticket,
                    )),
                  ),
                ]),
              )
            Error(err) -> map_mitama_error(err)
          }
        Error(msg), _ | _, Error(msg) -> json_error(400, "invalid_request", msg)
      }
    }
  }
}

fn handle_suspend_org(
  deps: mitama_service.MitamaDeps,
  raw_org: String,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use reason <- decode.field("reason", decode.string)
    decode.success(reason)
  }
  case
    mitama_account.new_org_id(raw_org),
    json.parse(from: req.body, using: decoder)
  {
    Error(_), _ -> json_error(400, "invalid_request", "invalid org_id")
    _, Error(_) -> json_error(400, "invalid_request", "reason is required")
    Ok(org_id), Ok(reason) ->
      case mitama_service.operator_suspend_organization(deps, org_id, reason) {
        Ok(outcome) ->
          json_response(
            200,
            json.object([
              #(
                "org_id",
                json.string(mitama_account.org_id_to_string(
                  outcome.organization.id,
                )),
              ),
              #("status", json.string("suspended")),
              #(
                "revoked_managed_subjects_count",
                json.int(outcome.revoked_managed_subjects_count),
              ),
            ]),
          )
        Error(err) -> map_mitama_error(err)
      }
  }
}

fn handle_resume_org(
  deps: mitama_service.MitamaDeps,
  raw_org: String,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use reason <- decode.field("reason", decode.string)
    decode.success(reason)
  }
  case
    mitama_account.new_org_id(raw_org),
    json.parse(from: req.body, using: decoder)
  {
    Error(_), _ -> json_error(400, "invalid_request", "invalid org_id")
    _, Error(_) -> json_error(400, "invalid_request", "reason is required")
    Ok(org_id), Ok(reason) ->
      case mitama_service.operator_resume_organization(deps, org_id, reason) {
        Ok(org) ->
          json_response(
            200,
            json.object([
              #("org_id", json.string(mitama_account.org_id_to_string(org.id))),
              #("status", json.string("active")),
            ]),
          )
        Error(err) -> map_mitama_error(err)
      }
  }
}

fn handle_dissolve_org(
  deps: mitama_service.MitamaDeps,
  passkey_deps: yata_passkey.PasskeyDeps,
  raw_org: String,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use reason <- decode.field("reason", decode.string)
    decode.success(reason)
  }
  case
    mitama_account.new_org_id(raw_org),
    json.parse(from: req.body, using: decoder)
  {
    Error(_), _ -> json_error(400, "invalid_request", "invalid org_id")
    _, Error(_) -> json_error(400, "invalid_request", "reason is required")
    Ok(org_id), Ok(reason) ->
      case mitama_service.operator_dissolve_organization(deps, org_id, reason) {
        Ok(outcome) -> {
          list.each(outcome.unlinked_identities, fn(id) {
            case id.provider == webauthn.passkey_provider {
              False -> Nil
              True ->
                case
                  yata_passkey.delete_credential(passkey_deps, id.provider_sub)
                {
                  Ok(Nil) -> Nil
                  Error(_) ->
                    io.println_error(
                      "{\"level\":\"warn\",\"msg\":\"passkey_credential_cleanup_failed\"}",
                    )
                }
            }
          })
          json_response(
            200,
            json.object([
              #(
                "org_id",
                json.string(mitama_account.org_id_to_string(
                  outcome.organization.id,
                )),
              ),
              #("status", json.string("dissolved")),
              #("dissolved_by", json.string("operator")),
              #(
                "reclaimed_managed_accounts_count",
                json.int(outcome.reclaimed_managed_accounts_count),
              ),
              #(
                "ended_host_engagements_count",
                json.int(outcome.ended_host_engagements_count),
              ),
              #(
                "ended_partner_engagements_count",
                json.int(outcome.ended_partner_engagements_count),
              ),
            ]),
          )
        }
        Error(err) -> map_mitama_error(err)
      }
  }
}

fn handle_emergency_suspend(
  deps: mitama_service.MitamaDeps,
  raw_sub: String,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use reason <- decode.field("reason", decode.string)
    decode.success(reason)
  }
  case
    mikoshi_kernel.new_subject(raw_sub),
    json.parse(from: req.body, using: decoder)
  {
    Error(_), _ -> json_error(400, "invalid_request", "invalid subject")
    _, Error(_) -> json_error(400, "invalid_request", "reason is required")
    Ok(subject), Ok(reason) ->
      case
        mitama_service.operator_emergency_suspend_account(deps, subject, reason)
      {
        Ok(acc) -> {
          let status = case acc.lifecycle {
            account.AccountTerminated(..) -> "terminated_quarantined"
            _ -> "suspended"
          }
          json_response(
            200,
            json.object([
              #(
                "subject",
                json.string(mikoshi_kernel.subject_to_string(acc.subject)),
              ),
              #("status", json.string(status)),
            ]),
          )
        }
        Error(err) -> map_mitama_error(err)
      }
  }
}

fn handle_owner_recovery(
  deps: mitama_service.MitamaDeps,
  raw_org: String,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use owner_kind <- decode.optional_field(
      "owner_kind",
      "managed",
      decode.string,
    )
    use owner_name <- decode.optional_field(
      "owner_display_name",
      None,
      decode.optional(decode.string),
    )
    use owner_email <- decode.field("owner_email", decode.string)
    use ttl <- decode.optional_field(
      "invite_ttl_seconds",
      mitama_service.default_invite_ttl_seconds,
      decode.int,
    )
    decode.success(#(owner_kind, owner_name, owner_email, ttl))
  }
  case
    mitama_account.new_org_id(raw_org),
    json.parse(from: req.body, using: decoder)
  {
    Error(_), _ -> json_error(400, "invalid_request", "invalid org_id")
    _, Error(_) -> json_error(400, "invalid_request", "invalid JSON body")
    Ok(org_id), Ok(#(kind_raw, owner_name, email, ttl)) -> {
      let kind_res = case kind_raw {
        "managed" -> Ok(mitama_service.InitialManagedOwner(owner_name))
        "direct" -> Ok(mitama_service.InitialDirectOwner)
        _ -> Error("invalid_owner_kind")
      }
      case kind_res {
        Error(m) -> json_error(400, "invalid_request", m)
        Ok(kind) ->
          case
            mitama_service.operator_issue_owner_recovery_invitation(
              deps,
              org_id,
              kind,
              email,
              ttl,
            )
          {
            Ok(issued) ->
              json_response(
                201,
                json.object([
                  #(
                    "invitation_id",
                    json.string(mitama_account.invitation_id_to_string(
                      issued.invitation.id,
                    )),
                  ),
                  #(
                    "onboarding_ticket",
                    json.string(credential.onboarding_ticket_to_string(
                      issued.ticket,
                    )),
                  ),
                ]),
              )
            Error(err) -> map_mitama_error(err)
          }
      }
    }
  }
}

fn handle_allow_access_check(
  deps: mitama_service.MitamaDeps,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use client_id <- decode.field("client_id", decode.string)
    use org_id <- decode.field("org_id", decode.string)
    decode.success(#(client_id, org_id))
  }
  case json.parse(from: req.body, using: decoder) {
    Error(_) -> json_error(400, "invalid_request", "invalid JSON body")
    Ok(#(raw_cid, raw_oid)) ->
      case
        mikoshi_kernel.new_client_id(raw_cid),
        mitama_account.new_org_id(raw_oid)
      {
        Ok(cid), Ok(oid) ->
          case
            mitama_service.operator_allow_access_check_client(deps, cid, oid)
          {
            Ok(Nil) ->
              json_response(
                200,
                json.object([#("status", json.string("allowed"))]),
              )
            Error(err) -> map_mitama_error(err)
          }
        _, _ ->
          json_error(400, "invalid_request", "invalid client_id or org_id")
      }
  }
}

fn handle_operator_resume(
  deps: mitama_service.MitamaDeps,
  raw_sub: String,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use reason <- decode.field("reason", decode.string)
    decode.success(reason)
  }
  case
    mikoshi_kernel.new_subject(raw_sub),
    json.parse(from: req.body, using: decoder)
  {
    Error(_), _ -> json_error(400, "invalid_request", "invalid subject")
    _, Error(_) -> json_error(400, "invalid_request", "reason is required")
    Ok(subject), Ok(reason) ->
      case mitama_service.operator_resume_account(deps, subject, reason) {
        Ok(acc) -> {
          let status = case acc.lifecycle {
            account.AccountActive -> "active"
            account.AccountSuspended(account.OrgSuspended(..)) ->
              "suspended_org"
            account.AccountSuspended(..) -> "suspended_operator"
            account.AccountTerminated(..) -> "terminated"
          }
          json_response(
            200,
            json.object([
              #(
                "subject",
                json.string(mikoshi_kernel.subject_to_string(acc.subject)),
              ),
              #("status", json.string(status)),
            ]),
          )
        }
        Error(err) -> map_mitama_error(err)
      }
  }
}

fn handle_revoke_access_check(
  deps: mitama_service.MitamaDeps,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use client_id <- decode.field("client_id", decode.string)
    use org_id <- decode.field("org_id", decode.string)
    decode.success(#(client_id, org_id))
  }
  case json.parse(from: req.body, using: decoder) {
    Error(_) -> json_error(400, "invalid_request", "invalid JSON body")
    Ok(#(raw_cid, raw_oid)) ->
      case
        mikoshi_kernel.new_client_id(raw_cid),
        mitama_account.new_org_id(raw_oid)
      {
        Ok(cid), Ok(oid) ->
          case
            mitama_service.operator_revoke_access_check_client(deps, cid, oid)
          {
            Ok(Nil) ->
              json_response(
                200,
                json.object([#("status", json.string("revoked"))]),
              )
            Error(err) -> map_mitama_error(err)
          }
        _, _ ->
          json_error(400, "invalid_request", "invalid client_id or org_id")
      }
  }
}

fn authorize_operator(
  expected_opt: Option(String),
  req: Request(String),
) -> Result(Nil, Response(String)) {
  case expected_opt {
    None -> Error(json_error(404, "not_found", "operator API disabled"))
    Some(expected) ->
      case get_single_header(req, "authorization") {
        Ok(hdr) ->
          case string.split_once(hdr, " ") {
            Ok(#(scheme, presented)) ->
              case
                string.lowercase(scheme) == "bearer"
                && crypto.secure_compare(<<presented:utf8>>, <<expected:utf8>>)
              {
                True -> Ok(Nil)
                False -> Error(json_error(401, "invalid_token", "unauthorized"))
              }
            Error(Nil) ->
              Error(json_error(401, "invalid_token", "unauthorized"))
          }
        Error(Nil) -> Error(json_error(401, "invalid_token", "unauthorized"))
      }
  }
}

fn strip_base_path(path: String, base_path: String) -> Result(String, Nil) {
  case base_path {
    "" -> Ok(path)
    prefix ->
      case path == prefix {
        True -> Ok("/")
        False ->
          case string.starts_with(path, prefix <> "/") {
            True -> Ok(string.drop_start(path, string.length(prefix)))
            False -> Error(Nil)
          }
      }
  }
}

fn get_single_header(
  req: Request(String),
  name: String,
) -> Result(String, Nil) {
  let target = string.lowercase(name)
  let matches =
    list.filter_map(req.headers, fn(h) {
      case string.lowercase(h.0) == target {
        True -> Ok(h.1)
        False -> Error(Nil)
      }
    })
  case matches {
    [single] -> Ok(single)
    _ -> Error(Nil)
  }
}

fn require_json_content_type(
  req: Request(String),
) -> Result(Nil, Response(String)) {
  case get_single_header(req, "content-type") {
    Ok(ct) -> {
      let media =
        ct
        |> string.split(";")
        |> list.first
        |> result.unwrap("")
        |> string.trim
        |> string.lowercase
      case media == "application/json" {
        True -> Ok(Nil)
        False ->
          Error(json_error(
            415,
            "unsupported_media_type",
            "content-type must be application/json",
          ))
      }
    }
    Error(Nil) ->
      Error(json_error(
        415,
        "unsupported_media_type",
        "content-type must be application/json",
      ))
  }
}

fn map_mitama_error(err: mitama_service.MitamaError) -> Response(String) {
  case err {
    mitama_service.Unauthenticated ->
      json_error(401, "invalid_token", "account is inactive")
    mitama_service.Forbidden(m) -> json_error(403, "access_denied", m)
    mitama_service.EntityNotFound(m) -> json_error(404, "not_found", m)
    mitama_service.InvalidInput(m) | mitama_service.InvalidInvitation(m) ->
      json_error(400, "invalid_request", m)
    mitama_service.LastOwnerProtected(_) ->
      json_error(
        409,
        "last_owner_protection",
        "organization must retain a usable owner",
      )
    mitama_service.ConflictError(m) -> json_error(409, "conflict", m)
    mitama_service.DomainAccountError(account.AccountNotSuspendedByOperator) ->
      json_error(
        409,
        "account_not_suspended_by_operator",
        "account is not suspended by platform operator",
      )
    mitama_service.DomainOrgError(organization.OrganizationNotSuspended) ->
      json_error(
        409,
        "organization_not_suspended",
        "organization is not suspended",
      )
    mitama_service.DomainOrgError(organization.OrganizationAlreadyDissolved) ->
      json_error(
        409,
        "organization_already_dissolved",
        "organization is already dissolved",
      )
    mitama_service.DomainOrgError(organization.OrganizationIsSuspended) ->
      json_error(
        409,
        "organization_suspended",
        "organization is suspended by platform operator",
      )
    mitama_service.DomainOrgError(organization.InvalidOrganizationReason) ->
      json_error(400, "invalid_request", "invalid reason")
    mitama_service.DomainAccountError(_)
    | mitama_service.DomainOrgError(_)
    | mitama_service.DomainMembershipError(_)
    | mitama_service.DomainInvitationError(_) ->
      json_error(409, "domain_error", "operation rejected")
    mitama_service.StorageError(mitama_port.Conflict(_)) ->
      json_error(409, "conflict", "resource conflict")
    mitama_service.StorageError(_) ->
      json_error(503, "temporarily_unavailable", "storage error")
  }
}

fn json_response(status: Int, body: json.Json) -> Response(String) {
  response.new(status)
  |> response.set_header("content-type", "application/json; charset=utf-8")
  |> response.set_header("cache-control", "no-store")
  |> response.set_header("x-content-type-options", "nosniff")
  |> response.set_body(json.to_string(body))
}

fn json_error(
  status: Int,
  code: String,
  description: String,
) -> Response(String) {
  json_response(
    status,
    json.object([
      #("error", json.string(code)),
      #("error_description", json.string(description)),
    ]),
  )
}
