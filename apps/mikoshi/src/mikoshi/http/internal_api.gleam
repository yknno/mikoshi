import gleam/crypto
import gleam/dynamic/decode
import gleam/http.{Post}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import mikoshi_kernel
import mikoshi_kernel/credential
import mitama/port as mitama_port
import mitama/service as mitama_service
import mitama_account
import mitama_account/account
import mitama_account/organization

/// Handles operator-only `<base_path>/internal/mitama/*` endpoints authenticated
/// with the configured Bearer token using constant-time comparison.
pub fn try_handle(
  base_path: String,
  mitama_deps: mitama_service.MitamaDeps,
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
                    Ok(Nil) -> Some(dispatch(mitama_deps, rel_path, req))
                  }
                _ -> Some(dispatch(mitama_deps, rel_path, req))
              }
          }
      }
  }
}

fn dispatch(
  deps: mitama_service.MitamaDeps,
  rel_path: String,
  req: Request(String),
) -> Response(String) {
  let segments =
    rel_path
    |> string.split("/")
    |> list.filter(fn(s) { s != "" })
  case req.method, segments {
    Post, ["internal", "mitama", "organizations"] ->
      handle_create_org(deps, req)
    Post, ["internal", "mitama", "organizations", raw_org, "suspend"] ->
      handle_suspend_org(deps, raw_org, req)
    Post, ["internal", "mitama", "organizations", raw_org, "resume"] ->
      handle_resume_org(deps, raw_org, req)
    Post, ["internal", "mitama", "organizations", raw_org, "dissolve"] ->
      handle_dissolve_org(deps, raw_org, req)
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
