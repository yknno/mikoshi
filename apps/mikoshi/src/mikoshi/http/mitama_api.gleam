import gleam/dynamic/decode
import gleam/http.{Get, Post}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import kukuri/usecase/types as kukuri_types
import kukuri/usecase/userinfo_service
import mikoshi_kernel.{type ResourceUri, type Subject}
import mikoshi_kernel/credential
import mitama/service as mitama_service
import mitama_account
import mitama_account/access
import mitama_account/account
import mitama_account/invitation
import mitama_account/membership
import mitama_account/organization
import yata/http as yata_http

const scope_access_check = "mitama:access_check"

const scope_portal = "mitama:portal"

/// Handles public Bearer-authenticated `/mitama/*` APIs using `kukuri`'s
/// generic RFC 9068 `at+jwt` verifier (`userinfo_service.verify_access_token`)
/// scoped to `aud = https://<issuer>/mitama`.
pub fn try_handle(
  kukuri_deps: kukuri_types.Deps,
  mitama_deps: mitama_service.MitamaDeps,
  mitama_audience: ResourceUri,
  req: Request(String),
) -> Option(Response(String)) {
  case string.starts_with(req.path, "/mitama/") {
    False -> None
    True ->
      case extract_bearer_token(req) {
        Error(Nil) ->
          Some(json_error(401, "invalid_token", "missing bearer token"))
        Ok(raw_token) ->
          case
            userinfo_service.verify_access_token(
              kukuri_deps,
              mitama_audience,
              raw_token,
            )
          {
            Error(kukuri_types.Storage(_)) ->
              Some(json_error(503, "temporarily_unavailable", "storage error"))
            Error(_) ->
              Some(json_error(401, "invalid_token", "invalid access token"))
            Ok(verified) -> Some(dispatch(mitama_deps, verified, req))
          }
      }
  }
}

fn dispatch(
  deps: mitama_service.MitamaDeps,
  tok: userinfo_service.VerifiedAccessToken,
  req: Request(String),
) -> Response(String) {
  let segments =
    req.path
    |> string.split("/")
    |> list.filter(fn(s) { s != "" })
  case req.method, segments {
    Post, ["mitama", "access", "check"] ->
      require_scope(tok, scope_access_check, fn() {
        handle_check_access(deps, tok.client_id, req)
      })
    _, _ ->
      require_scope(tok, scope_portal, fn() {
        dispatch_portal(deps, tok.subject, segments, req)
      })
  }
}

fn dispatch_portal(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  segments: List(String),
  req: Request(String),
) -> Response(String) {
  case req.method, segments {
    Get, ["mitama", "me"] -> handle_me(deps, actor)
    Post, ["mitama", "invitations", "accept"] ->
      handle_accept_invitation(deps, actor, req)
    Post, ["mitama", "me", "withdraw"] -> handle_withdraw_self(deps, actor)
    Post, ["mitama", "organizations", raw_org, "leave"] ->
      handle_leave(deps, actor, raw_org)
    Post, ["mitama", "organizations", raw_org, "employees"] ->
      handle_provision_employee(deps, actor, raw_org, req)
    Post, ["mitama", "organizations", raw_org, "employees", raw_sub, "suspend"]
    -> handle_suspend_employee(deps, actor, raw_org, raw_sub, req)
    Post, ["mitama", "organizations", raw_org, "employees", raw_sub, "resume"]
    -> handle_resume_employee(deps, actor, raw_org, raw_sub)
    Post, ["mitama", "organizations", raw_org, "employees", raw_sub, "reclaim"]
    -> handle_reclaim_employee(deps, actor, raw_org, raw_sub)
    Post, ["mitama", "organizations", raw_org, "employees", raw_sub, "rebind"]
    -> handle_rebind_employee(deps, actor, raw_org, raw_sub, req)
    Post, ["mitama", "organizations", raw_org, "engagements"] ->
      handle_create_engagement(deps, actor, raw_org, req)
    Post, ["mitama", "organizations", raw_org, "engagements", raw_eng, "end"] ->
      handle_end_engagement(deps, actor, raw_org, raw_eng)
    Post, ["mitama", "organizations", raw_org, "invitations"] ->
      handle_invite_collaborator(deps, actor, raw_org, req)
    Post, ["mitama", "organizations", raw_org, "invitations", raw_inv, "revoke"]
    -> handle_revoke_invitation(deps, actor, raw_org, raw_inv)
    Post, ["mitama", "organizations", raw_org, "members", raw_sub, "revoke"] ->
      handle_revoke_member(deps, actor, raw_org, raw_sub)
    Post, ["mitama", "organizations", raw_org, "members", raw_sub, "role"] ->
      handle_change_role(deps, actor, raw_org, raw_sub, req)
    Post, ["mitama", "organizations", raw_org, "dissolve"] ->
      handle_dissolve(deps, actor, raw_org)
    _, _ -> json_error(404, "not_found", "unknown mitama endpoint")
  }
}

fn handle_check_access(
  deps: mitama_service.MitamaDeps,
  client_id: mikoshi_kernel.ClientId,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use raw_sub <- decode.field("subject", decode.string)
    use raw_org <- decode.field("org_id", decode.string)
    decode.success(#(raw_sub, raw_org))
  }
  case json.parse(from: req.body, using: decoder) {
    Error(_) -> json_error(400, "invalid_request", "invalid JSON body")
    Ok(#(raw_sub, raw_org)) ->
      case
        mikoshi_kernel.new_subject(raw_sub),
        mitama_account.new_org_id(raw_org)
      {
        Ok(sub), Ok(org_id) ->
          case
            mitama_service.check_access_for_client(deps, client_id, sub, org_id)
          {
            Ok(access.AccessAllowed(role)) ->
              json_response(
                200,
                json.object([
                  #("allowed", json.bool(True)),
                  #("role", json.string(role_str(role))),
                ]),
              )
            Ok(access.AccessDenied(reason)) ->
              json_response(
                200,
                json.object([
                  #("allowed", json.bool(False)),
                  #("reason", json.string(denial_str(reason))),
                ]),
              )
            Error(mitama_service.ClientNotAuthorizedForOrg) ->
              json_error(403, "access_denied", "client not allowed for org")
            Error(mitama_service.CheckAccessStorageError(_)) ->
              json_error(503, "temporarily_unavailable", "storage error")
          }
        _, _ -> json_error(400, "invalid_request", "invalid subject or org_id")
      }
  }
}

fn handle_me(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
) -> Response(String) {
  case mitama_service.get_actor_summary(deps, actor) {
    Error(err) -> map_mitama_error(err)
    Ok(summary) -> {
      let ownership = case summary.account.ownership {
        account.OwnedByOrg(oid) ->
          "org:" <> mitama_account.org_id_to_string(oid)
        account.SelfOwned -> "self"
      }
      let mems =
        list.map(summary.memberships, fn(m) {
          json.object([
            #("org_id", json.string(mitama_account.org_id_to_string(m.org_id))),
            #("org_name", json.string(m.org_name)),
            #("role", json.string(role_str(m.role))),
            #("org_dissolved", json.bool(m.org_dissolved)),
            #(
              "engagement_active",
              json.nullable(m.engagement_active, json.bool),
            ),
          ])
        })
      let managed_orgs =
        list.map(summary.managed_orgs, fn(mo) {
          json.object([
            #(
              "org_id",
              json.string(mitama_account.org_id_to_string(mo.organization.id)),
            ),
            #("name", json.string(mo.organization.name)),
            #("member_count", json.int(list.length(mo.memberships))),
            #("engagement_count", json.int(list.length(mo.engagements))),
            #(
              "pending_invitation_count",
              json.int(list.length(mo.pending_invitations)),
            ),
          ])
        })
      json_response(
        200,
        json.object([
          #(
            "subject",
            json.string(mikoshi_kernel.subject_to_string(
              summary.account.subject,
            )),
          ),
          #("ownership", json.string(ownership)),
          #("memberships", json.preprocessed_array(mems)),
          #("managed_orgs", json.preprocessed_array(managed_orgs)),
        ]),
      )
    }
  }
}

fn handle_accept_invitation(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  req: Request(String),
) -> Response(String) {
  let body_ticket =
    json.parse(from: req.body, using: {
      use ticket <- decode.optional_field(
        "ticket",
        None,
        decode.optional(decode.string),
      )
      decode.success(ticket)
    })
    |> result.unwrap(None)
    |> option.then(fn(raw) {
      credential.parse_onboarding_ticket(raw) |> option.from_result
    })
  let cookie_ticket = yata_http.read_staged_invite_cookie(req)
  let ticket_opt = option.or(body_ticket, cookie_ticket)
  case ticket_opt {
    None -> json_error(400, "invalid_request", "invitation ticket is required")
    Some(ticket) ->
      case mitama_service.accept_invitation_authenticated(deps, actor, ticket) {
        Ok(mem) -> {
          let resp =
            json_response(
              200,
              json.object([
                #(
                  "org_id",
                  json.string(mitama_account.org_id_to_string(mem.org_id)),
                ),
                #("role", json.string(role_str(mem.role))),
              ]),
            )
          case cookie_ticket {
            Some(_) ->
              response.prepend_header(
                resp,
                "set-cookie",
                yata_http.clear_staged_invite_cookie_header(),
              )
            None -> resp
          }
        }
        Error(err) -> {
          let resp = map_mitama_error(err)
          case err, cookie_ticket {
            mitama_service.InvalidInvitation(_), Some(_) ->
              response.prepend_header(
                resp,
                "set-cookie",
                yata_http.clear_staged_invite_cookie_header(),
              )
            _, _ -> resp
          }
        }
      }
  }
}

fn handle_withdraw_self(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
) -> Response(String) {
  case mitama_service.withdraw_self(deps, actor) {
    Ok(_) ->
      json_response(200, json.object([#("status", json.string("terminated"))]))
    Error(err) -> map_mitama_error(err)
  }
}

fn handle_leave(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
) -> Response(String) {
  case mitama_account.new_org_id(raw_org) {
    Error(_) -> json_error(400, "invalid_request", "invalid org_id")
    Ok(org_id) ->
      case mitama_service.leave_organization(deps, actor, org_id) {
        Ok(_) ->
          json_response(200, json.object([#("status", json.string("left"))]))
        Error(err) -> map_mitama_error(err)
      }
  }
}

fn handle_provision_employee(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use email <- decode.field("email", decode.string)
    use display_name <- decode.optional_field(
      "display_name",
      None,
      decode.optional(decode.string),
    )
    use role <- decode.optional_field("role", "member", decode.string)
    use ttl <- decode.optional_field(
      "invite_ttl_seconds",
      mitama_service.default_invite_ttl_seconds,
      decode.int,
    )
    decode.success(#(email, display_name, role, ttl))
  }
  case
    mitama_account.new_org_id(raw_org),
    json.parse(from: req.body, using: decoder)
  {
    Error(_), _ -> json_error(400, "invalid_request", "invalid org_id")
    _, Error(_) -> json_error(400, "invalid_request", "invalid JSON body")
    Ok(org_id), Ok(#(email, dname, role_raw, ttl)) ->
      case parse_role(role_raw) {
        Error(_) -> json_error(400, "invalid_request", "invalid role")
        Ok(role) ->
          case
            mitama_service.provision_employee(
              deps,
              actor,
              org_id,
              email,
              dname,
              role,
              ttl,
            )
          {
            Ok(p) ->
              json_response(
                201,
                json.object([
                  #(
                    "subject",
                    json.string(mikoshi_kernel.subject_to_string(
                      p.account.subject,
                    )),
                  ),
                  #(
                    "invitation_id",
                    json.string(mitama_account.invitation_id_to_string(
                      p.invitation.id,
                    )),
                  ),
                  #(
                    "onboarding_ticket",
                    json.string(credential.onboarding_ticket_to_string(p.ticket)),
                  ),
                ]),
              )
            Error(err) -> map_mitama_error(err)
          }
      }
  }
}

fn handle_suspend_employee(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
  raw_sub: String,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use reason <- decode.field("reason", decode.string)
    decode.success(reason)
  }
  case
    mitama_account.new_org_id(raw_org),
    mikoshi_kernel.new_subject(raw_sub),
    json.parse(from: req.body, using: decoder)
  {
    Ok(org_id), Ok(target), Ok(reason) ->
      case
        mitama_service.suspend_managed_account(
          deps,
          actor,
          org_id,
          target,
          reason,
        )
      {
        Ok(_) ->
          json_response(
            200,
            json.object([#("status", json.string("suspended"))]),
          )
        Error(err) -> map_mitama_error(err)
      }
    _, _, _ -> json_error(400, "invalid_request", "invalid request")
  }
}

fn handle_resume_employee(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
  raw_sub: String,
) -> Response(String) {
  case mitama_account.new_org_id(raw_org), mikoshi_kernel.new_subject(raw_sub) {
    Ok(org_id), Ok(target) ->
      case mitama_service.resume_managed_account(deps, actor, org_id, target) {
        Ok(_) ->
          json_response(200, json.object([#("status", json.string("active"))]))
        Error(err) -> map_mitama_error(err)
      }
    _, _ -> json_error(400, "invalid_request", "invalid org_id or subject")
  }
}

fn handle_reclaim_employee(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
  raw_sub: String,
) -> Response(String) {
  case mitama_account.new_org_id(raw_org), mikoshi_kernel.new_subject(raw_sub) {
    Ok(org_id), Ok(target) ->
      case mitama_service.reclaim_managed_account(deps, actor, org_id, target) {
        Ok(_) ->
          json_response(
            200,
            json.object([#("status", json.string("terminated"))]),
          )
        Error(err) -> map_mitama_error(err)
      }
    _, _ -> json_error(400, "invalid_request", "invalid org_id or subject")
  }
}

fn handle_rebind_employee(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
  raw_sub: String,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use email <- decode.field("email", decode.string)
    use reason <- decode.optional_field("reason", "rebind", decode.string)
    use ttl <- decode.optional_field(
      "invite_ttl_seconds",
      mitama_service.default_invite_ttl_seconds,
      decode.int,
    )
    decode.success(#(email, reason, ttl))
  }
  case
    mitama_account.new_org_id(raw_org),
    mikoshi_kernel.new_subject(raw_sub),
    json.parse(from: req.body, using: decoder)
  {
    Ok(org_id), Ok(target), Ok(#(email, reason, ttl)) ->
      case
        mitama_service.unlink_and_reinvite_managed_account(
          deps,
          actor,
          org_id,
          target,
          email,
          reason,
          ttl,
        )
      {
        Ok(out) ->
          json_response(
            200,
            json.object([
              #(
                "invitation_id",
                json.string(mitama_account.invitation_id_to_string(
                  out.invitation.id,
                )),
              ),
              #(
                "onboarding_ticket",
                json.string(credential.onboarding_ticket_to_string(out.ticket)),
              ),
            ]),
          )
        Error(err) -> map_mitama_error(err)
      }
    _, _, _ -> json_error(400, "invalid_request", "invalid request")
  }
}

fn handle_create_engagement(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use partner_kind <- decode.field("partner_kind", decode.string)
    use partner_org_id <- decode.optional_field(
      "partner_org_id",
      None,
      decode.optional(decode.string),
    )
    use label <- decode.field("label", decode.string)
    use ends_at <- decode.optional_field(
      "ends_at",
      None,
      decode.optional(decode.int),
    )
    decode.success(#(partner_kind, partner_org_id, label, ends_at))
  }
  case
    mitama_account.new_org_id(raw_org),
    json.parse(from: req.body, using: decoder)
  {
    Ok(org_id), Ok(#(pkind, porg_opt, label, ends_opt)) -> {
      let partner_res = case pkind, porg_opt {
        "org", Some(raw_pid) ->
          mitama_account.new_org_id(raw_pid)
          |> result.map(organization.PartnerOrg)
          |> result.replace_error("invalid_partner_org_id")
        "individual", None -> Ok(organization.PartnerIndividual)
        _, _ -> Error("invalid_partner")
      }
      let ends_res = case ends_opt {
        None -> Ok(None)
        Some(sec) ->
          mikoshi_kernel.timestamp_from_unix_seconds(sec)
          |> result.map(Some)
          |> result.replace_error("invalid_ends_at")
      }
      case partner_res, ends_res {
        Ok(partner), Ok(ends_at) ->
          case
            mitama_service.create_engagement(
              deps,
              actor,
              org_id,
              partner,
              label,
              ends_at,
            )
          {
            Ok(eng) ->
              json_response(
                201,
                json.object([
                  #(
                    "engagement_id",
                    json.string(mitama_account.engagement_id_to_string(eng.id)),
                  ),
                ]),
              )
            Error(err) -> map_mitama_error(err)
          }
        Error(m), _ | _, Error(m) -> json_error(400, "invalid_request", m)
      }
    }
    _, _ -> json_error(400, "invalid_request", "invalid request")
  }
}

fn handle_end_engagement(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
  raw_eng: String,
) -> Response(String) {
  case
    mitama_account.new_org_id(raw_org),
    mitama_account.new_engagement_id(raw_eng)
  {
    Ok(org_id), Ok(eng_id) ->
      case mitama_service.end_engagement(deps, actor, org_id, eng_id) {
        Ok(_) ->
          json_response(200, json.object([#("status", json.string("ended"))]))
        Error(err) -> map_mitama_error(err)
      }
    _, _ ->
      json_error(400, "invalid_request", "invalid org_id or engagement_id")
  }
}

fn handle_invite_collaborator(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use email <- decode.field("email", decode.string)
    use role <- decode.optional_field("role", "member", decode.string)
    use eng_id <- decode.optional_field(
      "engagement_id",
      None,
      decode.optional(decode.string),
    )
    use ttl <- decode.optional_field(
      "invite_ttl_seconds",
      mitama_service.default_invite_ttl_seconds,
      decode.int,
    )
    decode.success(#(email, role, eng_id, ttl))
  }
  case
    mitama_account.new_org_id(raw_org),
    json.parse(from: req.body, using: decoder)
  {
    Ok(org_id), Ok(#(email, role_raw, eng_opt, ttl)) -> {
      let basis_res = case eng_opt {
        None -> Ok(invitation.InviteDirect)
        Some(raw_eid) ->
          mitama_account.new_engagement_id(raw_eid)
          |> result.map(invitation.InviteUnderEngagement)
          |> result.replace_error("invalid_engagement_id")
      }
      case basis_res, parse_role(role_raw) {
        Ok(basis), Ok(role) ->
          case
            mitama_service.invite_collaborator(
              deps,
              actor,
              org_id,
              basis,
              role,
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
        _, _ -> json_error(400, "invalid_request", "invalid basis or role")
      }
    }
    _, _ -> json_error(400, "invalid_request", "invalid request")
  }
}

fn handle_revoke_invitation(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
  raw_inv: String,
) -> Response(String) {
  case
    mitama_account.new_org_id(raw_org),
    mitama_account.new_invitation_id(raw_inv)
  {
    Ok(org_id), Ok(inv_id) ->
      case mitama_service.revoke_invitation(deps, actor, org_id, inv_id) {
        Ok(_) ->
          json_response(200, json.object([#("status", json.string("revoked"))]))
        Error(err) -> map_mitama_error(err)
      }
    _, _ -> json_error(400, "invalid_request", "invalid ids")
  }
}

fn handle_revoke_member(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
  raw_sub: String,
) -> Response(String) {
  case mitama_account.new_org_id(raw_org), mikoshi_kernel.new_subject(raw_sub) {
    Ok(org_id), Ok(target) ->
      case mitama_service.revoke_member(deps, actor, org_id, target) {
        Ok(_) ->
          json_response(200, json.object([#("status", json.string("revoked"))]))
        Error(err) -> map_mitama_error(err)
      }
    _, _ -> json_error(400, "invalid_request", "invalid ids")
  }
}

fn handle_change_role(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
  raw_sub: String,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use role <- decode.field("role", decode.string)
    decode.success(role)
  }
  case
    mitama_account.new_org_id(raw_org),
    mikoshi_kernel.new_subject(raw_sub),
    json.parse(from: req.body, using: decoder)
  {
    Ok(org_id), Ok(target), Ok(role_raw) ->
      case parse_role(role_raw) {
        Error(_) -> json_error(400, "invalid_request", "invalid role")
        Ok(role) ->
          case
            mitama_service.change_member_role(deps, actor, org_id, target, role)
          {
            Ok(_) ->
              json_response(
                200,
                json.object([#("role", json.string(role_str(role)))]),
              )
            Error(err) -> map_mitama_error(err)
          }
      }
    _, _, _ -> json_error(400, "invalid_request", "invalid request")
  }
}

fn handle_dissolve(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
) -> Response(String) {
  case mitama_account.new_org_id(raw_org) {
    Error(_) -> json_error(400, "invalid_request", "invalid org_id")
    Ok(org_id) ->
      case mitama_service.dissolve_organization(deps, actor, org_id) {
        Ok(_) ->
          json_response(
            200,
            json.object([#("status", json.string("dissolved"))]),
          )
        Error(err) -> map_mitama_error(err)
      }
  }
}

fn require_scope(
  tok: userinfo_service.VerifiedAccessToken,
  required: String,
  next: fn() -> Response(String),
) -> Response(String) {
  let has =
    list.any(tok.scopes, fn(s) { mikoshi_kernel.scope_to_string(s) == required })
  case has {
    True -> next()
    False -> json_error(403, "insufficient_scope", "required scope missing")
  }
}

fn extract_bearer_token(req: Request(String)) -> Result(String, Nil) {
  use hdr <- result.try(request.get_header(req, "authorization"))
  use #(scheme, tok) <- result.try(string.split_once(hdr, " "))
  case string.lowercase(scheme) == "bearer" && string.trim(tok) != "" {
    True -> Ok(string.trim(tok))
    False -> Error(Nil)
  }
}

fn parse_role(raw: String) -> Result(membership.OrgRole, Nil) {
  case raw {
    "owner" -> Ok(membership.OrgOwner)
    "member" -> Ok(membership.OrgMember)
    _ -> Error(Nil)
  }
}

fn role_str(role: membership.OrgRole) -> String {
  case role {
    membership.OrgOwner -> "owner"
    membership.OrgMember -> "member"
  }
}

fn denial_str(reason: access.AccessDenialReason) -> String {
  case reason {
    access.AccountNotUsable -> "account_not_usable"
    access.OrganizationDissolved -> "organization_dissolved"
    access.MembershipInactiveOrMissing -> "membership_inactive_or_missing"
    access.EngagementInactiveOrMissing -> "engagement_inactive_or_missing"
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
    mitama_service.DomainAccountError(_)
    | mitama_service.DomainOrgError(_)
    | mitama_service.DomainMembershipError(_)
    | mitama_service.DomainInvitationError(_) ->
      json_error(409, "domain_error", "operation rejected")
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
