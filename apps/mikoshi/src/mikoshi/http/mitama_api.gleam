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
import kukuri/usecase/types as kukuri_types
import kukuri/usecase/userinfo_service
import mikoshi_contracts
import mikoshi_kernel.{type ResourceUri, type Subject}
import mikoshi_kernel/credential
import mitama/port as mitama_port
import mitama/service as mitama_service
import mitama_account
import mitama_account/access
import mitama_account/account
import mitama_account/invitation
import mitama_account/membership
import mitama_account/organization
import yata/http as yata_http
import yata/passkey as yata_passkey
import yata_authn/webauthn

const scope_access_check = "mitama:access_check"

const scope_portal = "mitama:portal"

/// Handles public Bearer-authenticated `<base_path>/mitama/*` APIs using
/// `kukuri`'s generic RFC 9068 `at+jwt` verifier (`userinfo_service.verify_access_token`)
/// scoped to `aud = https://<issuer>/mitama`.
pub fn try_handle(
  base_path: String,
  kukuri_deps: kukuri_types.Deps,
  mitama_deps: mitama_service.MitamaDeps,
  passkey_deps: yata_passkey.PasskeyDeps,
  mitama_audience: ResourceUri,
  req: Request(String),
) -> Option(Response(String)) {
  case strip_base_path(req.path, base_path) {
    Error(Nil) -> None
    Ok(rel_path) ->
      case string.starts_with(rel_path, "/mitama/") {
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
                  Some(json_error(
                    503,
                    "temporarily_unavailable",
                    "storage error",
                  ))
                Error(_) ->
                  Some(json_error(401, "invalid_token", "invalid access token"))
                Ok(verified) ->
                  case req.method {
                    Post ->
                      case require_json_content_type(req) {
                        Error(resp) -> Some(resp)
                        Ok(Nil) ->
                          Some(dispatch(
                            mitama_deps,
                            passkey_deps,
                            verified,
                            rel_path,
                            req,
                          ))
                      }
                    _ ->
                      Some(dispatch(
                        mitama_deps,
                        passkey_deps,
                        verified,
                        rel_path,
                        req,
                      ))
                  }
              }
          }
      }
  }
}

fn dispatch(
  deps: mitama_service.MitamaDeps,
  passkey_deps: yata_passkey.PasskeyDeps,
  tok: userinfo_service.VerifiedAccessToken,
  rel_path: String,
  req: Request(String),
) -> Response(String) {
  let segments =
    rel_path
    |> string.split("/")
    |> list.filter(fn(s) { s != "" })
  case req.method, segments {
    Post, ["mitama", "access", "check"] ->
      require_scope(tok, scope_access_check, fn() {
        case
          mikoshi_kernel.subject_to_string(tok.subject)
          == mikoshi_kernel.client_id_to_string(tok.client_id)
        {
          True -> handle_check_access(deps, tok.client_id, req)
          False ->
            json_error(
              403,
              "access_denied",
              "access check requires client credentials token",
            )
        }
      })
    _, _ ->
      require_scope(tok, scope_portal, fn() {
        dispatch_portal(deps, passkey_deps, tok.subject, segments, req)
      })
  }
}

fn dispatch_portal(
  deps: mitama_service.MitamaDeps,
  passkey_deps: yata_passkey.PasskeyDeps,
  actor: Subject,
  segments: List(String),
  req: Request(String),
) -> Response(String) {
  case req.method, segments {
    Get, ["mitama", "me"] -> handle_me(deps, passkey_deps, actor)
    Post, ["mitama", "me", "passkeys", "register", "start"] ->
      handle_passkey_register_start(deps, passkey_deps, actor)
    Post, ["mitama", "me", "passkeys", "register", "finish"] ->
      handle_passkey_register_finish(deps, passkey_deps, actor, req)
    Post, ["mitama", "me", "identities", raw_id, "unlink"] ->
      handle_unlink_identity(deps, passkey_deps, actor, raw_id)
    Get, ["mitama", "organizations", raw_org] ->
      handle_get_org_view(deps, actor, raw_org)
    Post, ["mitama", "invitations", "accept"] ->
      handle_accept_invitation(deps, actor, req)
    Post, ["mitama", "me", "withdraw"] ->
      handle_withdraw_self(deps, passkey_deps, actor)
    Post, ["mitama", "organizations", raw_org, "leave"] ->
      handle_leave(deps, actor, raw_org)
    Post, ["mitama", "organizations", raw_org, "employees"] ->
      handle_provision_employee(deps, actor, raw_org, req)
    Post, ["mitama", "organizations", raw_org, "employees", raw_sub, "reinvite"]
    -> handle_reinvite_employee(deps, actor, raw_org, raw_sub, req)
    Post, ["mitama", "organizations", raw_org, "employees", raw_sub, "suspend"]
    -> handle_suspend_employee(deps, actor, raw_org, raw_sub, req)
    Post, ["mitama", "organizations", raw_org, "employees", raw_sub, "resume"]
    -> handle_resume_employee(deps, actor, raw_org, raw_sub)
    Post, ["mitama", "organizations", raw_org, "employees", raw_sub, "reclaim"]
    -> handle_reclaim_employee(deps, passkey_deps, actor, raw_org, raw_sub)
    Post, ["mitama", "organizations", raw_org, "employees", raw_sub, "rebind"]
    -> handle_rebind_employee(deps, passkey_deps, actor, raw_org, raw_sub, req)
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
      handle_dissolve(deps, passkey_deps, actor, raw_org)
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
  passkey_deps: yata_passkey.PasskeyDeps,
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
      let passkey_ids =
        list.filter_map(summary.identity_summaries, fn(entry) {
          case entry.identity.provider == webauthn.passkey_provider {
            True -> Ok(entry.identity.provider_sub)
            False -> Error(Nil)
          }
        })
      case yata_passkey.get_credentials_metadata(passkey_deps, passkey_ids) {
        Error(err) -> map_passkey_error(err)
        Ok(pk_meta_map) -> {
          let identities =
            list.map(summary.identity_summaries, fn(entry) {
              let id = entry.identity
              let email_opt = case
                mikoshi_contracts.inspect_asserted_email(id.email)
              {
                mikoshi_contracts.VerifiedEmailView(raw:, ..) -> Some(raw)
                mikoshi_contracts.UnverifiedEmailView(raw) -> Some(raw)
                mikoshi_contracts.NoEmailView -> None
              }
              let #(label_opt, algorithm_opt) = case
                id.provider == webauthn.passkey_provider
              {
                True ->
                  case dict.get(pk_meta_map, id.provider_sub) {
                    Ok(m) -> #(Some(m.label), case m.cose_alg {
                      -7 -> Some("ES256")
                      -257 -> Some("RS256")
                      _ -> None
                    })
                    Error(Nil) -> #(None, None)
                  }
                False -> #(None, None)
              }
              let others =
                list.filter_map(summary.identity_summaries, fn(other) {
                  case other.id == entry.id {
                    True -> Error(Nil)
                    False -> Ok(other.identity)
                  }
                })
              let can_unlink =
                result.is_ok(account.unlink_self_identity(
                  summary.account,
                  id,
                  others,
                  summary.account.profile.updated_at,
                ))
              json.object([
                #("id", json.int(entry.id)),
                #("provider", json.string(id.provider)),
                #("provider_sub", json.string(id.provider_sub)),
                #("email", json.nullable(email_opt, json.string)),
                #("label", json.nullable(label_opt, json.string)),
                #("algorithm", json.nullable(algorithm_opt, json.string)),
                #(
                  "linked_at",
                  json.int(mikoshi_kernel.timestamp_to_unix_seconds(
                    id.linked_at,
                  )),
                ),
                #(
                  "last_login_at",
                  json.int(mikoshi_kernel.timestamp_to_unix_seconds(
                    id.last_login_at,
                  )),
                ),
                #("can_unlink", json.bool(can_unlink)),
              ])
            })
          let mems =
            list.map(summary.memberships, fn(m) {
              json.object([
                #(
                  "org_id",
                  json.string(mitama_account.org_id_to_string(m.org_id)),
                ),
                #("org_name", json.string(m.org_name)),
                #("role", json.string(role_str(m.role))),
                #("org_dissolved", json.bool(m.org_dissolved)),
                #("org_suspended", json.bool(m.org_suspended)),
                #("org_status", json.string(m.org_status)),
                #(
                  "engagement_active",
                  json.nullable(m.engagement_active, json.bool),
                ),
              ])
            })
          let managed_orgs =
            list.map(summary.managed_orgs, serialize_managed_org)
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
              #(
                "passkey_enabled",
                json.bool(yata_passkey.is_supported(passkey_deps.issuer_origin)),
              ),
              #("identities", json.preprocessed_array(identities)),
              #("memberships", json.preprocessed_array(mems)),
              #("managed_orgs", json.preprocessed_array(managed_orgs)),
            ]),
          )
        }
      }
    }
  }
}

fn handle_passkey_register_start(
  deps: mitama_service.MitamaDeps,
  passkey_deps: yata_passkey.PasskeyDeps,
  actor: Subject,
) -> Response(String) {
  case mitama_service.get_actor_summary(deps, actor) {
    Error(err) -> map_mitama_error(err)
    Ok(summary) -> {
      let existing_passkey_ids =
        list.filter_map(summary.identity_summaries, fn(entry) {
          case entry.identity.provider == webauthn.passkey_provider {
            True -> Ok(entry.identity.provider_sub)
            False -> Error(Nil)
          }
        })
      let user_name =
        list.find_map(summary.identity_summaries, fn(entry) {
          case mikoshi_contracts.inspect_asserted_email(entry.identity.email) {
            mikoshi_contracts.VerifiedEmailView(raw:, ..) -> Ok(raw)
            mikoshi_contracts.UnverifiedEmailView(_)
            | mikoshi_contracts.NoEmailView -> Error(Nil)
          }
        })
        |> result.unwrap(mikoshi_kernel.subject_to_string(actor))
      let display_name =
        option.unwrap(summary.account.profile.display_name, user_name)
      case
        yata_passkey.start_registration(
          passkey_deps,
          actor,
          user_name,
          display_name,
          existing_passkey_ids,
        )
      {
        Ok(payload) -> json_response(200, payload)
        Error(err) -> map_passkey_error(err)
      }
    }
  }
}

fn handle_passkey_register_finish(
  deps: mitama_service.MitamaDeps,
  passkey_deps: yata_passkey.PasskeyDeps,
  actor: Subject,
  req: Request(String),
) -> Response(String) {
  case mitama_service.get_actor_summary(deps, actor) {
    Error(err) -> map_mitama_error(err)
    Ok(_) ->
      case yata_passkey.finish_registration(passkey_deps, actor, req.body) {
        Error(err) -> map_passkey_error(err)
        Ok(#(stored_pk, verified_identity)) ->
          case
            mitama_service.link_external_identity_authenticated(
              deps,
              actor,
              verified_identity,
            )
          {
            Ok(id_sum) ->
              json_response(
                201,
                json.object([
                  #("identity_id", json.int(id_sum.id)),
                  #("provider", json.string(id_sum.identity.provider)),
                  #("credential_id", json.string(stored_pk.credential_id)),
                  #("label", json.string(stored_pk.label)),
                ]),
              )
            Error(err) -> {
              // Compensate so orphaned credentials do not linger in yata.
              cleanup_passkey_credential(passkey_deps, stored_pk.credential_id)
              map_mitama_error(err)
            }
          }
      }
  }
}

fn handle_unlink_identity(
  deps: mitama_service.MitamaDeps,
  passkey_deps: yata_passkey.PasskeyDeps,
  actor: Subject,
  raw_id: String,
) -> Response(String) {
  case int.parse(raw_id) {
    Error(Nil) -> json_error(400, "invalid_request", "invalid identity id")
    Ok(id) ->
      case mitama_service.unlink_own_external_identity(deps, actor, id) {
        Error(err) -> map_mitama_error(err)
        Ok(unlinked) -> {
          cleanup_unlinked_passkeys(passkey_deps, [unlinked])
          json_response(
            200,
            json.object([#("status", json.string("unlinked"))]),
          )
        }
      }
  }
}

fn cleanup_passkey_credential(
  passkey_deps: yata_passkey.PasskeyDeps,
  credential_id: String,
) -> Nil {
  case yata_passkey.delete_credential(passkey_deps, credential_id) {
    Ok(Nil) -> Nil
    Error(_) ->
      io.println_error(
        "{\"level\":\"warn\",\"msg\":\"passkey_credential_cleanup_failed\"}",
      )
  }
}

pub fn cleanup_unlinked_passkeys(
  passkey_deps: yata_passkey.PasskeyDeps,
  identities: List(account.ExternalIdentity),
) -> Nil {
  list.each(identities, fn(id) {
    case id.provider == webauthn.passkey_provider {
      True -> cleanup_passkey_credential(passkey_deps, id.provider_sub)
      False -> Nil
    }
  })
}

fn map_passkey_error(err: yata_passkey.PasskeyError) -> Response(String) {
  case err {
    yata_passkey.PasskeyNotSupported ->
      json_error(
        400,
        "passkey_not_supported",
        "passkeys are not supported for this issuer origin",
      )
    yata_passkey.PasskeyBadRequest(msg) ->
      json_error(400, "invalid_request", msg)
    yata_passkey.PasskeyCsrfRejected ->
      json_error(403, "access_denied", "passkey challenge rejected")
    yata_passkey.PasskeyChallengeInvalid ->
      json_error(400, "invalid_challenge", "passkey challenge is invalid")
    yata_passkey.PasskeyCredentialNotFound ->
      json_error(404, "not_found", "passkey credential not found")
    yata_passkey.PasskeyVerificationFailed(msg) ->
      json_error(400, "passkey_verification_failed", msg)
    yata_passkey.PasskeyConflict(msg) -> json_error(409, "conflict", msg)
    yata_passkey.PasskeyStorageError(_) ->
      json_error(503, "temporarily_unavailable", "storage error")
  }
}

fn handle_get_org_view(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
) -> Response(String) {
  case mitama_account.new_org_id(raw_org) {
    Error(_) -> json_error(400, "invalid_request", "invalid org_id")
    Ok(org_id) ->
      case
        mitama_service.get_organization_management_view(deps, actor, org_id)
      {
        Error(err) -> map_mitama_error(err)
        Ok(mo) -> json_response(200, serialize_managed_org(mo))
      }
  }
}

fn serialize_managed_org(mo: mitama_service.ManagedOrgSummary) -> json.Json {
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
  json.object([
    #(
      "org_id",
      json.string(mitama_account.org_id_to_string(mo.organization.id)),
    ),
    #("name", json.string(mo.organization.name)),
    #(
      "dissolved",
      json.bool(organization.is_organization_dissolved(mo.organization)),
    ),
    #(
      "suspended",
      json.bool(organization.is_organization_suspended(mo.organization)),
    ),
    #(
      "status",
      json.string(case mo.organization.lifecycle {
        organization.OrganizationActive -> "active"
        organization.OrganizationSuspended(..) -> "suspended"
        organization.OrganizationDissolved(..) -> "dissolved"
      }),
    ),
    #("member_count", json.int(list.length(mo.memberships))),
    #("engagement_count", json.int(list.length(mo.engagements))),
    #("pending_invitation_count", json.int(list.length(mo.pending_invitations))),
    #("employees", json.preprocessed_array(employees)),
    #("members", json.preprocessed_array(members)),
    #("engagements", json.preprocessed_array(engagements)),
    #("pending_invitations", json.preprocessed_array(pending_invitations)),
  ])
}

fn handle_accept_invitation(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  req: Request(String),
) -> Response(String) {
  let obj_decoder = decode.dict(decode.string, decode.dynamic)
  case json.parse(from: req.body, using: obj_decoder) {
    Error(_) -> json_error(400, "invalid_request", "invalid JSON body")
    Ok(obj) ->
      case dict.get(obj, "ticket") {
        // Explicit ticket field present: validate strictly, never fall back to
        // cookie and never clear the staged invite cookie.
        Ok(dyn) ->
          case decode.run(dyn, decode.string) {
            Error(_) ->
              json_error(400, "invalid_request", "ticket must be a string")
            Ok(raw) ->
              case credential.parse_onboarding_ticket(raw) {
                Error(_) ->
                  json_error(
                    400,
                    "invalid_request",
                    "invalid invitation ticket",
                  )
                Ok(ticket) ->
                  case
                    mitama_service.accept_invitation_authenticated(
                      deps,
                      actor,
                      ticket,
                    )
                  {
                    Ok(mem) -> accept_success_response(mem)
                    Error(err) -> map_mitama_error(err)
                  }
              }
          }
        // Key absent: use staged cookie if present.
        Error(Nil) ->
          case yata_http.read_staged_invite_cookie(req) {
            None ->
              json_error(
                400,
                "invalid_request",
                "invitation ticket is required",
              )
            Some(ticket) ->
              case
                mitama_service.accept_invitation_authenticated(
                  deps,
                  actor,
                  ticket,
                )
              {
                Ok(mem) ->
                  accept_success_response(mem)
                  |> response.prepend_header(
                    "set-cookie",
                    yata_http.clear_staged_invite_cookie_header(),
                  )
                Error(err) -> {
                  let resp = map_mitama_error(err)
                  case err {
                    mitama_service.InvalidInvitation(reason) ->
                      case is_terminal_invitation_error(reason) {
                        True ->
                          response.prepend_header(
                            resp,
                            "set-cookie",
                            yata_http.clear_staged_invite_cookie_header(),
                          )
                        False -> resp
                      }
                    mitama_service.ConflictError("organization_dissolved") ->
                      response.prepend_header(
                        resp,
                        "set-cookie",
                        yata_http.clear_staged_invite_cookie_header(),
                      )
                    _ -> resp
                  }
                }
              }
          }
      }
  }
}

fn accept_success_response(mem: membership.Membership) -> Response(String) {
  json_response(
    200,
    json.object([
      #("org_id", json.string(mitama_account.org_id_to_string(mem.org_id))),
      #("role", json.string(role_str(mem.role))),
    ]),
  )
}

fn is_terminal_invitation_error(reason: String) -> Bool {
  case reason {
    "invitation_not_found"
    | "invalid_ticket_secret"
    | "invitation_unavailable"
    | "invitation_not_pending"
    | "invitation_expired"
    | "organization_dissolved"
    | "organization_not_active"
    | "engagement_not_active" -> True
    _ -> False
  }
}

fn handle_withdraw_self(
  deps: mitama_service.MitamaDeps,
  passkey_deps: yata_passkey.PasskeyDeps,
  actor: Subject,
) -> Response(String) {
  case mitama_service.withdraw_self_with_unlinked(deps, actor) {
    Ok(#(_, unlinked_ids)) -> {
      cleanup_unlinked_passkeys(passkey_deps, unlinked_ids)
      json_response(200, json.object([#("status", json.string("terminated"))]))
    }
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

fn handle_reinvite_employee(
  deps: mitama_service.MitamaDeps,
  actor: Subject,
  raw_org: String,
  raw_sub: String,
  req: Request(String),
) -> Response(String) {
  let decoder = {
    use email <- decode.field("email", decode.string)
    use ttl <- decode.optional_field(
      "invite_ttl_seconds",
      mitama_service.default_invite_ttl_seconds,
      decode.int,
    )
    decode.success(#(email, ttl))
  }
  case
    mitama_account.new_org_id(raw_org),
    mikoshi_kernel.new_subject(raw_sub),
    json.parse(from: req.body, using: decoder)
  {
    Ok(org_id), Ok(target), Ok(#(email, ttl)) ->
      case
        mitama_service.reissue_managed_bind_invitation(
          deps,
          actor,
          org_id,
          target,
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
    _, _, _ -> json_error(400, "invalid_request", "invalid request")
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
  passkey_deps: yata_passkey.PasskeyDeps,
  actor: Subject,
  raw_org: String,
  raw_sub: String,
) -> Response(String) {
  case mitama_account.new_org_id(raw_org), mikoshi_kernel.new_subject(raw_sub) {
    Ok(org_id), Ok(target) ->
      case
        mitama_service.reclaim_managed_account_with_unlinked(
          deps,
          actor,
          org_id,
          target,
        )
      {
        Ok(#(_, unlinked_ids)) -> {
          cleanup_unlinked_passkeys(passkey_deps, unlinked_ids)
          json_response(
            200,
            json.object([#("status", json.string("terminated"))]),
          )
        }
        Error(err) -> map_mitama_error(err)
      }
    _, _ -> json_error(400, "invalid_request", "invalid org_id or subject")
  }
}

fn handle_rebind_employee(
  deps: mitama_service.MitamaDeps,
  passkey_deps: yata_passkey.PasskeyDeps,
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
        Ok(out) -> {
          cleanup_unlinked_passkeys(passkey_deps, out.unlinked_identities)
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
        }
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
  passkey_deps: yata_passkey.PasskeyDeps,
  actor: Subject,
  raw_org: String,
) -> Response(String) {
  case mitama_account.new_org_id(raw_org) {
    Error(_) -> json_error(400, "invalid_request", "invalid org_id")
    Ok(org_id) ->
      case
        mitama_service.dissolve_organization_with_unlinked(deps, actor, org_id)
      {
        Ok(#(_, unlinked_ids)) -> {
          cleanup_unlinked_passkeys(passkey_deps, unlinked_ids)
          json_response(
            200,
            json.object([#("status", json.string("dissolved"))]),
          )
        }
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
  use hdr <- result.try(get_single_header(req, "authorization"))
  use #(scheme, tok) <- result.try(string.split_once(hdr, " "))
  case string.lowercase(scheme) == "bearer" && string.trim(tok) != "" {
    True -> Ok(string.trim(tok))
    False -> Error(Nil)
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

fn basis_str(basis: membership.MembershipBasis) -> String {
  case basis {
    membership.HomeMembership -> "home"
    membership.DirectMembership -> "direct"
    membership.UnderEngagement(_) -> "engagement"
  }
}

fn denial_str(reason: access.AccessDenialReason) -> String {
  case reason {
    access.AccountNotUsable -> "account_not_usable"
    access.OrganizationSuspended -> "organization_suspended"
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
    mitama_service.DomainAccountError(account.AccountSuspendedByOperator) ->
      json_error(
        403,
        "account_suspended_by_operator",
        "account is suspended by platform operator",
      )
    mitama_service.DomainAccountError(account.CannotResumeOperatorSuspension) ->
      json_error(
        403,
        "cannot_resume_operator_suspension",
        "operator suspension can only be lifted by platform operator",
      )
    mitama_service.DomainOrgError(organization.OrganizationIsSuspended)
    | mitama_service.DomainMembershipError(membership.OrganizationIsSuspended)
    | mitama_service.DomainInvitationError(invitation.OrganizationSuspended) ->
      json_error(
        403,
        "organization_suspended",
        "organization is suspended by platform operator",
      )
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
    mitama_service.DomainAccountError(account.CannotUnlinkLastIdentity) ->
      json_error(
        409,
        "cannot_unlink_last_identity",
        "cannot unlink the last authentication method",
      )
    mitama_service.DomainAccountError(
      account.CannotUnlinkLastVerifiedEmailIdentity,
    ) ->
      json_error(
        409,
        "cannot_unlink_last_verified_email_identity",
        "at least one verified email identity must remain linked",
      )
    mitama_service.DomainAccountError(
      account.ManagedAccountCannotUnlinkEmailIdentity,
    ) ->
      json_error(
        409,
        "managed_account_cannot_unlink_email_identity",
        "managed accounts cannot unlink corporate email identities",
      )
    mitama_service.DomainAccountError(account.IdentityAlreadyLinked) ->
      json_error(
        409,
        "identity_already_linked",
        "identity is already linked to an active account",
      )
    mitama_service.DomainAccountError(account.AccountHasNoUsableIdentity) ->
      json_error(
        409,
        "account_has_no_usable_identity",
        "account has no usable identity",
      )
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
