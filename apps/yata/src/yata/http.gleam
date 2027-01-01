import gleam/crypto
import gleam/dynamic/decode
import gleam/http.{Get, Post}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/time/timestamp
import gleam/uri
import mikoshi_contracts.{
  type AuthCeremonySpec, ExternalOidc, LoginAllowed, LoginRejected,
  ManagedAccountBindingNotice, OrganizationJoinNotice,
}
import mikoshi_kernel.{type AuthFlowId, type Timestamp}
import mikoshi_kernel/credential.{
  type FlowBrowserCookie, type LoginAttemptCookie, type OnboardingTicket,
}
import pog
import yata/google_client
import yata/jwks_actor
import yata/metrics
import yata/passkey
import yata/port.{
  type AccountResolverPort, type ClockPort, type LoginFlowPort,
  type OnboardingInspectorPort, type YataConfig, CompletedExternalAuth,
  FlowCsrfRejected, FlowExpiredOrClosed,
}
import yata/postgres/store as attempt_store
import yata_authn/attempt

pub const attempt_ttl_seconds = 600

pub const invite_ttl_seconds = 600

const strict_csp =
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"

pub type YataHttpDeps {
  YataHttpDeps(
    config: YataConfig,
    conn: pog.Connection,
    jwks: jwks_actor.JwksActorHandle,
    inspector: OnboardingInspectorPort,
    resolver: AccountResolverPort,
    flow: LoginFlowPort,
    clock: ClockPort,
    crypto: attempt.AttemptCrypto,
    metrics: Option(metrics.MetricsHandle),
  )
}

/// Handles `yata`-owned `<base_path>/login/*` HTTP routes, returning `None` for any other path.
pub fn try_handle(
  deps: YataHttpDeps,
  req: Request(String),
) -> Option(Response(String)) {
  case strip_base_path(req.path, deps.config.base_path) {
    Error(Nil) -> None
    Ok(rel_path) ->
      case req.method, rel_path {
        Post, "/login/invite/prepare" -> Some(handle_invite_prepare(deps, req))
        Get, "/login/invite/current" -> Some(handle_invite_current(deps, req))
        Post, "/login/invite/clear" -> Some(handle_invite_clear(deps, req))
        Get, "/login/context" -> Some(handle_login_context(deps, req))
        Post, "/login/google/start" -> Some(handle_google_start(deps, req))
        Get, "/login/google/callback" -> Some(handle_google_callback(deps, req))
        Post, "/login/passkey/start" -> Some(handle_passkey_start(deps, req))
        Post, "/login/passkey/finish" -> Some(handle_passkey_finish(deps, req))
        _, _ -> None
      }
  }
}

/// Helper exported for `apps/mikoshi` (`/mitama/invitations/accept` Path B)
/// to read the staged `__Host-yata_invite` cookie without duplicating cookie names.
pub fn read_staged_invite_cookie(
  req: Request(String),
) -> Option(OnboardingTicket) {
  let cookie_name = credential.invite_staging_cookie_name
  case read_cookie(req, cookie_name) {
    None -> None
    Some(raw) -> credential.parse_onboarding_ticket(raw) |> option.from_result
  }
}

pub fn clear_staged_invite_cookie_header() -> String {
  clear_host_cookie_header(credential.invite_staging_cookie_name)
}

// ---------------------------------------------------------------------------
// POST /login/invite/prepare
// ---------------------------------------------------------------------------

fn handle_invite_prepare(
  deps: YataHttpDeps,
  req: Request(String),
) -> Response(String) {
  case verify_same_origin_post(deps.config.issuer_origin, req) {
    Error(resp) -> resp
    Ok(Nil) ->
      case require_json_content_type(req) {
        Error(resp) -> resp
        Ok(Nil) -> {
          let decoder = {
            use raw_ticket <- decode.field("ticket", decode.string)
            decode.success(raw_ticket)
          }
          case json.parse(from: req.body, using: decoder) {
            Error(_) ->
              json_error(400, "invalid_request", "invalid ticket payload")
            Ok(raw_ticket) ->
              case credential.parse_onboarding_ticket(raw_ticket) {
                Error(_) ->
                  json_error(
                    400,
                    "invalid_invitation",
                    "invitation is unavailable",
                  )
                Ok(ticket) ->
                  case deps.inspector.inspect(ticket) {
                    Error(port.OnboardingTicketInvalid) ->
                      json_error(
                        400,
                        "invalid_invitation",
                        "invitation is unavailable",
                      )
                    Error(port.OnboardingTicketUnavailable(_)) ->
                      json_error(
                        503,
                        "temporarily_unavailable",
                        "unable to verify invitation",
                      )
                    Ok(spec) -> {
                      let cookie_header =
                        set_host_cookie_header(
                          credential.invite_staging_cookie_name,
                          credential.onboarding_ticket_to_string(ticket),
                          invite_ttl_seconds,
                        )
                      json_response(
                        200,
                        json.object([
                          #("status", json.string("ok")),
                          #(
                            "portal_authorize_url",
                            json.string(deps.config.portal_authorize_url),
                          ),
                          #("ceremony", encode_ceremony_spec(spec)),
                        ]),
                      )
                      |> response.prepend_header("set-cookie", cookie_header)
                    }
                  }
              }
          }
        }
      }
  }
}

// ---------------------------------------------------------------------------
// GET /login/invite/current & POST /login/invite/clear
// ---------------------------------------------------------------------------

fn handle_invite_current(
  deps: YataHttpDeps,
  req: Request(String),
) -> Response(String) {
  case verify_same_origin_fetch(req) {
    Error(resp) -> resp
    Ok(Nil) ->
      case read_staged_invite_cookie(req) {
        None ->
          json_response(
            200,
            json.object([#("has_invitation", json.bool(False))]),
          )
        Some(ticket) ->
          case deps.inspector.inspect(ticket) {
            Ok(spec) ->
              json_response(
                200,
                json.object([
                  #("has_invitation", json.bool(True)),
                  #("ceremony", encode_ceremony_spec(spec)),
                ]),
              )
            Error(port.OnboardingTicketInvalid) ->
              json_response(
                200,
                json.object([#("has_invitation", json.bool(False))]),
              )
              |> response.prepend_header(
                "set-cookie",
                clear_staged_invite_cookie_header(),
              )
            Error(port.OnboardingTicketUnavailable(_)) ->
              json_error(
                503,
                "temporarily_unavailable",
                "unable to verify invitation",
              )
          }
      }
  }
}

fn handle_invite_clear(
  deps: YataHttpDeps,
  req: Request(String),
) -> Response(String) {
  case verify_same_origin_post(deps.config.issuer_origin, req) {
    Error(resp) -> resp
    Ok(Nil) ->
      json_response(200, json.object([#("status", json.string("cleared"))]))
      |> response.prepend_header(
        "set-cookie",
        clear_staged_invite_cookie_header(),
      )
  }
}

// ---------------------------------------------------------------------------
// GET /login/context?flow_id=<id>
// ---------------------------------------------------------------------------

fn handle_login_context(
  deps: YataHttpDeps,
  req: Request(String),
) -> Response(String) {
  case verify_same_origin_fetch(req) {
    Error(resp) -> resp
    Ok(Nil) ->
      case parse_single_query_param(req, "flow_id") {
        Error(_) -> json_error(400, "invalid_request", "flow_id is required")
        Ok(raw_flow_id) ->
          case mikoshi_kernel.new_auth_flow_id(raw_flow_id) {
            Error(_) -> json_error(400, "invalid_request", "invalid flow_id")
            Ok(flow_id) ->
              case read_flow_cookie(req, flow_id) {
                None ->
                  json_error(
                    400,
                    "flow_expired",
                    "authorization flow is expired or missing",
                  )
                Some(_) -> {
                  let pk_supported =
                    passkey.is_supported(deps.config.issuer_origin)
                  case read_staged_invite_cookie(req) {
                    None ->
                      json_response(
                        200,
                        json.object([
                          #("flow_id", json.string(raw_flow_id)),
                          #("has_invitation", json.bool(False)),
                          #("passkey_enabled", json.bool(pk_supported)),
                        ]),
                      )
                    Some(ticket) ->
                      case deps.inspector.inspect(ticket) {
                        Ok(spec) -> {
                          let allow_pk = case spec.notice {
                            ManagedAccountBindingNotice(_) -> False
                            OrganizationJoinNotice(_) -> pk_supported
                          }
                          json_response(
                            200,
                            json.object([
                              #("flow_id", json.string(raw_flow_id)),
                              #("has_invitation", json.bool(True)),
                              #("passkey_enabled", json.bool(allow_pk)),
                              #("ceremony", encode_ceremony_spec(spec)),
                            ]),
                          )
                        }
                        Error(port.OnboardingTicketInvalid) ->
                          json_response(
                            200,
                            json.object([
                              #("flow_id", json.string(raw_flow_id)),
                              #("has_invitation", json.bool(False)),
                              #("passkey_enabled", json.bool(pk_supported)),
                            ]),
                          )
                          |> response.prepend_header(
                            "set-cookie",
                            clear_staged_invite_cookie_header(),
                          )
                        Error(port.OnboardingTicketUnavailable(_)) ->
                          json_error(
                            503,
                            "temporarily_unavailable",
                            "unable to verify invitation",
                          )
                      }
                  }
                }
              }
          }
      }
  }
}

// ---------------------------------------------------------------------------
// POST /login/passkey/start & POST /login/passkey/finish
// ---------------------------------------------------------------------------

fn passkey_deps_from_http(deps: YataHttpDeps) -> passkey.PasskeyDeps {
  passkey.PasskeyDeps(
    conn: deps.conn,
    issuer_origin: deps.config.issuer_origin,
    clock: deps.clock,
    crypto: deps.crypto,
    metrics: deps.metrics,
  )
}

fn handle_passkey_start(
  deps: YataHttpDeps,
  req: Request(String),
) -> Response(String) {
  case verify_same_origin_post(deps.config.issuer_origin, req) {
    Error(resp) -> resp
    Ok(Nil) ->
      case require_json_content_type(req) {
        Error(resp) -> resp
        Ok(Nil) -> {
          let decoder = {
            use raw_flow_id <- decode.field("flow_id", decode.string)
            decode.success(raw_flow_id)
          }
          case json.parse(from: req.body, using: decoder) {
            Error(_) ->
              json_error(400, "invalid_request", "invalid start payload")
            Ok(raw_flow_id) ->
              case mikoshi_kernel.new_auth_flow_id(raw_flow_id) {
                Error(_) ->
                  json_error(400, "invalid_request", "invalid flow_id")
                Ok(flow_id) ->
                  case read_flow_cookie(req, flow_id) {
                    None ->
                      json_error(
                        400,
                        "flow_expired",
                        "authorization flow is expired or missing",
                      )
                    Some(flow_cookie) ->
                      case deps.flow.extend_login(flow_cookie) {
                        Error(FlowExpiredOrClosed) ->
                          json_error(
                            400,
                            "flow_expired",
                            "authorization flow is expired or closed",
                          )
                        Error(FlowCsrfRejected) ->
                          json_error(
                            403,
                            "access_denied",
                            "invalid flow cookie",
                          )
                        Error(port.FlowOpFailed(_)) ->
                          json_error(
                            500,
                            "server_error",
                            "failed to extend login flow",
                          )
                        Ok(ext) if ext.remaining_seconds <= 0 ->
                          json_error(
                            400,
                            "flow_expired",
                            "authorization flow is expired or closed",
                          )
                        Ok(ext) ->
                          case
                            check_passkey_login_not_managed_binding(deps, req)
                          {
                            Error(resp) -> resp
                            Ok(clear_stale_invite) -> {
                              let maybe_clear = fn(resp: Response(String)) {
                                case clear_stale_invite {
                                  True ->
                                    response.prepend_header(
                                      resp,
                                      "set-cookie",
                                      clear_staged_invite_cookie_header(),
                                    )
                                  False -> resp
                                }
                              }
                              case
                                passkey.start_login(
                                  passkey_deps_from_http(deps),
                                  flow_id,
                                  ext.remaining_seconds,
                                )
                              {
                                Error(passkey.PasskeyNotSupported) ->
                                  maybe_clear(json_error(
                                    400,
                                    "passkey_not_supported",
                                    "passkey is not enabled for this origin",
                                  ))
                                Error(_) ->
                                  maybe_clear(json_error(
                                    503,
                                    "temporarily_unavailable",
                                    "failed to start passkey login",
                                  ))
                                Ok(#(_raw_attempt_id, cookie, ttl, payload)) -> {
                                  let attempt_id =
                                    credential.login_attempt_cookie_attempt_id(
                                      cookie,
                                    )
                                  case
                                    credential.login_attempt_cookie_name(
                                      attempt_id,
                                    )
                                  {
                                    Error(_) ->
                                      maybe_clear(json_error(
                                        500,
                                        "server_error",
                                        "failed to construct attempt cookie",
                                      ))
                                    Ok(cookie_name) -> {
                                      let set_cookie =
                                        set_host_cookie_header(
                                          cookie_name,
                                          credential.login_attempt_cookie_to_string(
                                            cookie,
                                          ),
                                          ttl,
                                        )
                                      json_response(200, payload)
                                      |> response.prepend_header(
                                        "set-cookie",
                                        set_cookie,
                                      )
                                      |> maybe_clear
                                    }
                                  }
                                }
                              }
                            }
                          }
                      }
                  }
              }
          }
        }
      }
  }
}

fn check_passkey_login_not_managed_binding(
  deps: YataHttpDeps,
  req: Request(String),
) -> Result(Bool, Response(String)) {
  case read_staged_invite_cookie(req) {
    None -> Ok(False)
    Some(ticket) ->
      case deps.inspector.inspect(ticket) {
        Ok(spec) ->
          case spec.notice {
            ManagedAccountBindingNotice(_) ->
              Error(json_error(
                400,
                "invalid_request",
                "initial managed account binding requires external identity provider",
              ))
            OrganizationJoinNotice(_) -> Ok(False)
          }
        Error(port.OnboardingTicketUnavailable(_)) ->
          Error(json_error(503, "temporarily_unavailable", "temporary error"))
        Error(port.OnboardingTicketInvalid) -> Ok(True)
      }
  }
}

fn handle_passkey_finish(
  deps: YataHttpDeps,
  req: Request(String),
) -> Response(String) {
  case verify_same_origin_post(deps.config.issuer_origin, req) {
    Error(resp) -> resp
    Ok(Nil) ->
      case require_json_content_type(req) {
        Error(resp) -> resp
        Ok(Nil) -> {
          let decoder = {
            use raw_flow_id <- decode.field("flow_id", decode.string)
            use raw_attempt_id <- decode.field("attempt_id", decode.string)
            decode.success(#(raw_flow_id, raw_attempt_id))
          }
          case json.parse(from: req.body, using: decoder) {
            Error(_) ->
              json_error(400, "invalid_request", "invalid finish payload")
            Ok(#(raw_flow_id, raw_attempt_id)) ->
              case
                mikoshi_kernel.new_auth_flow_id(raw_flow_id),
                mikoshi_kernel.new_login_attempt_id(raw_attempt_id)
              {
                Ok(flow_id), Ok(attempt_id) ->
                  case credential.login_attempt_cookie_name(attempt_id) {
                    Error(_) ->
                      json_error(400, "invalid_request", "invalid attempt_id")
                    Ok(cookie_name) -> {
                      let clear_attempt_hdr =
                        clear_host_cookie_header(cookie_name)
                      case
                        read_flow_cookie(req, flow_id),
                        read_attempt_cookie(req, cookie_name)
                      {
                        None, _ ->
                          json_error(
                            400,
                            "flow_expired",
                            "authorization flow is expired or missing",
                          )
                        _, None ->
                          json_error(
                            403,
                            "access_denied",
                            "passkey login challenge is missing or invalid",
                          )
                        Some(flow_cookie), Some(attempt_cookie) ->
                          finish_passkey_login(
                            deps,
                            flow_id,
                            flow_cookie,
                            attempt_id,
                            attempt_cookie,
                            req.body,
                            clear_attempt_hdr,
                          )
                      }
                    }
                  }
                _, _ ->
                  json_error(
                    400,
                    "invalid_request",
                    "invalid flow_id or attempt_id",
                  )
              }
          }
        }
      }
  }
}

fn finish_passkey_login(
  deps: YataHttpDeps,
  flow_id: AuthFlowId,
  flow_cookie: FlowBrowserCookie,
  attempt_id: mikoshi_kernel.LoginAttemptId,
  attempt_cookie: LoginAttemptCookie,
  raw_body: String,
  clear_attempt_hdr: String,
) -> Response(String) {
  let with_clear = fn(resp: Response(String)) {
    response.prepend_header(resp, "set-cookie", clear_attempt_hdr)
  }
  case
    passkey.verify_login_assertion(
      passkey_deps_from_http(deps),
      flow_id,
      attempt_id,
      attempt_cookie,
      raw_body,
    )
  {
    Error(passkey.PasskeyCsrfRejected) ->
      json_error(
        403,
        "access_denied",
        "passkey login challenge is missing or invalid",
      )
    Error(passkey.PasskeyStorageError(_)) ->
      json_error(503, "temporarily_unavailable", "temporary error")
    Error(passkey.PasskeyNotSupported) ->
      json_error(
        400,
        "passkey_not_supported",
        "passkey is not enabled for this origin",
      )
    Error(passkey.PasskeyBadRequest(msg)) ->
      json_error(400, "invalid_request", msg)
    Error(passkey.PasskeyChallengeInvalid) ->
      json_error(
        400,
        "invalid_challenge",
        "passkey login challenge is missing or expired",
      )
      |> with_clear
    Error(_) ->
      json_error(401, "access_denied", "このアカウントではログインできません。")
      |> with_clear
    Ok(verified_identity) ->
      case deps.flow.extend_login(flow_cookie) {
        Error(FlowExpiredOrClosed) ->
          json_error(
            400,
            "flow_expired",
            "authorization flow is expired or closed",
          )
          |> with_clear
        Error(FlowCsrfRejected) ->
          json_error(403, "access_denied", "invalid flow cookie")
          |> with_clear
        Error(port.FlowOpFailed(_)) ->
          json_error(503, "temporarily_unavailable", "temporary error")
          |> with_clear
        Ok(ext) if ext.remaining_seconds <= 0 ->
          json_error(
            400,
            "flow_expired",
            "authorization flow is expired or closed",
          )
          |> with_clear
        Ok(_) ->
          case deps.resolver.resolve(verified_identity, None) {
            Error(_) ->
              json_error(503, "temporarily_unavailable", "temporary error")
              |> with_clear
            Ok(LoginRejected(_audit_reason)) -> {
              record_login_rejected(deps.metrics)
              json_error(403, "access_denied", "このアカウントではログインできません。")
              |> with_clear
            }
            Ok(LoginAllowed(subject:, claim_material:)) -> {
              record_login_allowed(deps.metrics)
              let completed =
                CompletedExternalAuth(
                  subject: subject,
                  authenticated_at: mikoshi_contracts.verified_identity_authenticated_at(
                    verified_identity,
                  ),
                  amr: mikoshi_contracts.verified_identity_amr(
                    verified_identity,
                  ),
                  acr: mikoshi_contracts.verified_identity_acr(
                    verified_identity,
                  ),
                  claim_material: claim_material,
                )
              case deps.flow.complete_login(flow_cookie, completed) {
                Ok(verifier) -> {
                  let callback =
                    deps.config.base_path
                    <> "/oauth/login/callback?verifier="
                    <> uri.percent_encode(credential.login_verifier_to_string(
                      verifier,
                    ))
                  json_response(
                    200,
                    json.object([
                      #("status", json.string("ok")),
                      #("redirect_to", json.string(callback)),
                    ]),
                  )
                  |> with_clear
                }
                Error(FlowExpiredOrClosed) ->
                  json_error(
                    400,
                    "flow_expired",
                    "authorization flow is expired or closed",
                  )
                  |> with_clear
                Error(FlowCsrfRejected) ->
                  json_error(403, "access_denied", "invalid flow cookie")
                  |> with_clear
                Error(port.FlowOpFailed(_)) ->
                  json_error(503, "temporarily_unavailable", "temporary error")
                  |> with_clear
              }
            }
          }
      }
  }
}

// ---------------------------------------------------------------------------
// POST /login/google/start
// ---------------------------------------------------------------------------

fn handle_google_start(
  deps: YataHttpDeps,
  req: Request(String),
) -> Response(String) {
  case verify_same_origin_post(deps.config.issuer_origin, req) {
    Error(resp) -> resp
    Ok(Nil) ->
      case require_json_content_type(req) {
        Error(resp) -> resp
        Ok(Nil) -> {
          let decoder = {
            use raw_flow_id <- decode.field("flow_id", decode.string)
            use use_invitation <- decode.optional_field(
              "use_invitation",
              False,
              decode.bool,
            )
            decode.success(#(raw_flow_id, use_invitation))
          }
          case json.parse(from: req.body, using: decoder) {
            Error(_) ->
              json_error(400, "invalid_request", "invalid start payload")
            Ok(#(raw_flow_id, use_invitation)) ->
              case mikoshi_kernel.new_auth_flow_id(raw_flow_id) {
                Error(_) ->
                  json_error(400, "invalid_request", "invalid flow_id")
                Ok(flow_id) ->
                  case read_flow_cookie(req, flow_id) {
                    None ->
                      json_error(
                        400,
                        "flow_expired",
                        "authorization flow is expired or missing",
                      )
                    Some(flow_cookie) ->
                      start_google_attempt(
                        deps,
                        req,
                        flow_id,
                        flow_cookie,
                        use_invitation,
                      )
                  }
              }
          }
        }
      }
  }
}

fn start_google_attempt(
  deps: YataHttpDeps,
  req: Request(String),
  flow_id: AuthFlowId,
  flow_cookie: FlowBrowserCookie,
  use_invitation: Bool,
) -> Response(String) {
  case deps.flow.extend_login(flow_cookie) {
    Error(FlowExpiredOrClosed) ->
      json_error(400, "flow_expired", "authorization flow is expired or closed")
    Error(FlowCsrfRejected) ->
      json_error(403, "access_denied", "invalid flow cookie")
    Error(port.FlowOpFailed(_)) ->
      json_error(500, "server_error", "failed to extend login flow")
    Ok(ext) ->
      case ext.remaining_seconds <= 0 {
        True ->
          json_error(
            400,
            "flow_expired",
            "authorization flow is expired or closed",
          )
        False -> {
          let ttl_seconds = int.min(attempt_ttl_seconds, ext.remaining_seconds)
          let invite_res = case use_invitation {
            False -> Ok(#(None, None))
            True ->
              case read_staged_invite_cookie(req) {
                None ->
                  Error(json_error(
                    400,
                    "invalid_invitation",
                    "invitation is unavailable",
                  ))
                Some(ticket) ->
                  case deps.inspector.inspect(ticket) {
                    Ok(spec) ->
                      case
                        list.contains(
                          spec.allowed_methods,
                          ExternalOidc("google"),
                        )
                      {
                        True -> Ok(#(Some(ticket), spec.expected_email_hint))
                        False ->
                          Error(json_error(
                            400,
                            "method_not_allowed",
                            "google sign-in is not allowed for this invitation",
                          ))
                      }
                    Error(port.OnboardingTicketInvalid) ->
                      Error(
                        json_error(
                          400,
                          "invalid_invitation",
                          "invitation is unavailable",
                        )
                        |> response.prepend_header(
                          "set-cookie",
                          clear_staged_invite_cookie_header(),
                        ),
                      )
                    Error(port.OnboardingTicketUnavailable(_)) ->
                      Error(json_error(
                        503,
                        "temporarily_unavailable",
                        "unable to verify invitation",
                      ))
                  }
              }
          }
          case invite_res {
            Error(resp) -> resp
            Ok(#(ticket_opt, login_hint_opt)) ->
              create_and_redirect_attempt(
                deps,
                flow_id,
                ticket_opt,
                login_hint_opt,
                ttl_seconds,
              )
          }
        }
      }
  }
}

fn create_and_redirect_attempt(
  deps: YataHttpDeps,
  flow_id: AuthFlowId,
  ticket_opt: Option(OnboardingTicket),
  login_hint_opt: Option(String),
  ttl_seconds: Int,
) -> Response(String) {
  let raw_attempt_id = port.random_attempt_id()
  let cookie_secret = port.random_token_secret()
  let state_secret = port.random_token_secret()
  let now = deps.clock.now()
  let built = {
    use attempt_id <- result.try(
      mikoshi_kernel.new_login_attempt_id(raw_attempt_id)
      |> result.replace_error("invalid_attempt_id"),
    )
    use attempt_cookie <- result.try(
      credential.new_login_attempt_cookie(attempt_id, cookie_secret)
      |> result.replace_error("invalid_attempt_cookie"),
    )
    use state_token <- result.try(
      credential.new_login_state_token(attempt_id, state_secret)
      |> result.replace_error("invalid_state_token"),
    )
    use expires_at <- result.try(
      mikoshi_kernel.timestamp_add_seconds(now, ttl_seconds)
      |> result.replace_error("invalid_expiry"),
    )
    use att <- result.try(
      attempt.new_attempt(
        id: attempt_id,
        auth_flow_id: flow_id,
        cookie: attempt_cookie,
        state_token: state_token,
        onboarding_ticket: ticket_opt,
        created_at: now,
        expires_at: expires_at,
        crypto: deps.crypto,
      )
      |> result.replace_error("attempt_build_failed"),
    )
    use attempt_cookie_name <- result.try(
      credential.login_attempt_cookie_name(attempt_id)
      |> result.replace_error("invalid_attempt_cookie_name"),
    )
    use _ <- result.try(
      attempt_store.insert_attempt(deps.conn, att)
      |> result.replace_error("attempt_insert_failed"),
    )
    Ok(#(attempt_id, attempt_cookie_name, attempt_cookie, state_token))
  }
  case built {
    Error(_) -> json_error(500, "server_error", "unable to start login attempt")
    Ok(#(_attempt_id, attempt_cookie_name, attempt_cookie, state_token)) -> {
      let verifier = attempt.derive_pkce_verifier(deps.crypto, attempt_cookie)
      let challenge = attempt.derive_pkce_s256_challenge(deps.crypto, verifier)
      let nonce = attempt.derive_oidc_nonce(deps.crypto, attempt_cookie)
      let base_params = [
        #("response_type", "code"),
        #("client_id", deps.config.google_client_id),
        #("redirect_uri", deps.config.callback_url),
        #("scope", "openid email profile"),
        #("state", credential.login_state_token_to_string(state_token)),
        #("nonce", nonce),
        #("code_challenge", challenge),
        #("code_challenge_method", "S256"),
        #("prompt", "select_account"),
      ]
      let params = case login_hint_opt {
        Some(hint) -> list.append(base_params, [#("login_hint", hint)])
        None -> base_params
      }
      let redirect_to =
        append_query(deps.config.endpoints.authorization_url, params)
      let attempt_cookie_hdr =
        set_host_cookie_header(
          attempt_cookie_name,
          credential.login_attempt_cookie_to_string(attempt_cookie),
          ttl_seconds,
        )
      // Preserve __Host-yata_invite until callback returns LoginAllowed so
      // failing with the wrong account lets the user switch accounts and retry.
      json_response(
        200,
        json.object([#("redirect_to", json.string(redirect_to))]),
      )
      |> response.prepend_header("set-cookie", attempt_cookie_hdr)
    }
  }
}

// ---------------------------------------------------------------------------
// GET /login/google/callback
// ---------------------------------------------------------------------------

fn handle_google_callback(
  deps: YataHttpDeps,
  req: Request(String),
) -> Response(String) {
  let params =
    req.query
    |> option.unwrap("")
    |> uri.parse_query
    |> result.unwrap([])
  let state_opt = list.key_find(params, "state") |> option.from_result
  let code_opt = list.key_find(params, "code") |> option.from_result
  let err_opt = list.key_find(params, "error") |> option.from_result
  case state_opt {
    None -> render_generic_error(deps.config.base_path, 400, "ログインを開始し直してください。")
    Some(raw_state) ->
      case credential.parse_login_state_token(raw_state) {
        Error(_) ->
          render_generic_error(deps.config.base_path, 400, "ログインを開始し直してください。")
        Ok(state_token) -> {
          let attempt_id = credential.login_state_token_attempt_id(state_token)
          case credential.login_attempt_cookie_name(attempt_id) {
            Error(_) ->
              render_generic_error(
                deps.config.base_path,
                400,
                "ログインを開始し直してください。",
              )
            Ok(attempt_cookie_name) ->
              case read_attempt_cookie(req, attempt_cookie_name) {
                // Missing or malformed cookie: non-destructive 403 (do NOT consume attempt!).
                None ->
                  render_generic_error(
                    deps.config.base_path,
                    403,
                    "ログインを続行できませんでした。",
                  )
                Some(attempt_cookie) ->
                  consume_and_complete_callback(
                    deps,
                    req,
                    attempt_id,
                    attempt_cookie_name,
                    attempt_cookie,
                    state_token,
                    code_opt,
                    err_opt,
                  )
              }
          }
        }
      }
  }
}

fn consume_and_complete_callback(
  deps: YataHttpDeps,
  req: Request(String),
  attempt_id: mikoshi_kernel.LoginAttemptId,
  attempt_cookie_name: String,
  attempt_cookie: LoginAttemptCookie,
  state_token: credential.LoginStateToken,
  code_opt: Option(String),
  err_opt: Option(String),
) -> Response(String) {
  let now = deps.clock.now()
  let clear_attempt_hdr = clear_host_cookie_header(attempt_cookie_name)
  case
    attempt_store.consume_attempt_tx(
      deps.conn,
      attempt_id,
      attempt_cookie,
      state_token,
      now,
      deps.crypto,
    )
  {
    // Non-destructive CSRF rejection: leave attempt pending & do not clear legit cookie.
    Error(attempt_store.AttemptCsrfRejected) ->
      render_generic_error(deps.config.base_path, 403, "ログインを続行できませんでした。")
    Error(attempt_store.AttemptExpiredError)
    | Error(attempt_store.AttemptAlreadyConsumedError)
    | Error(attempt_store.AttemptNotFound) ->
      render_generic_error(deps.config.base_path, 400, "ログインの有効期限が切れました。")
      |> response.prepend_header("set-cookie", clear_attempt_hdr)
    Error(attempt_store.AttemptStorageFailure(_)) ->
      render_generic_error(deps.config.base_path, 503, "一時的なエラーが発生しました。")
      |> response.prepend_header("set-cookie", clear_attempt_hdr)
    Ok(consumed) -> {
      let flow_id = attempt.attempt_auth_flow_id(consumed.attempt)
      case read_flow_cookie(req, flow_id) {
        None ->
          render_generic_error(
            deps.config.base_path,
            400,
            "ログインの有効期限が切れました。アプリからやり直してください。",
          )
          |> response.prepend_header("set-cookie", clear_attempt_hdr)
        Some(flow_cookie) ->
          case err_opt, code_opt {
            // User cancelled at Google -> immediately cancel kukuri flow & redirect back to RP.
            Some(_), _ ->
              case deps.flow.cancel_login(flow_cookie) {
                Ok(rp_url) ->
                  redirect_303(rp_url)
                  |> response.prepend_header("set-cookie", clear_attempt_hdr)
                Error(_) ->
                  render_generic_error(
                    deps.config.base_path,
                    400,
                    "ログインをキャンセルしました。アプリからやり直してください。",
                  )
                  |> response.prepend_header("set-cookie", clear_attempt_hdr)
              }
            None, None ->
              render_generic_error(
                deps.config.base_path,
                400,
                "ログインを続行できませんでした。",
              )
              |> response.prepend_header("set-cookie", clear_attempt_hdr)
            None, Some(code) ->
              exchange_verify_and_resolve(
                deps,
                flow_id,
                flow_cookie,
                consumed,
                code,
                now,
                clear_attempt_hdr,
              )
          }
      }
    }
  }
}

fn exchange_verify_and_resolve(
  deps: YataHttpDeps,
  flow_id: AuthFlowId,
  flow_cookie: FlowBrowserCookie,
  consumed: attempt.ConsumedAttempt,
  code: String,
  now: Timestamp,
  clear_attempt_hdr: String,
) -> Response(String) {
  let started_ts = timestamp.system_time()
  let token_res =
    google_client.exchange_code_for_id_token(
      endpoints: deps.config.endpoints,
      client_id: deps.config.google_client_id,
      client_secret: deps.config.google_client_secret,
      redirect_uri: deps.config.callback_url,
      code: code,
      code_verifier: consumed.pkce_verifier,
    )
  let elapsed_ms = elapsed_ms_between(started_ts, timestamp.system_time())
  record_google_duration_ms(deps.metrics, elapsed_ms)
  case token_res {
    Error(_) -> {
      record_google_err(deps.metrics)
      render_generic_error(
        deps.config.base_path,
        502,
        "外部認証の確認に失敗しました。やり直してください。",
      )
      |> response.prepend_header("set-cookie", clear_attempt_hdr)
    }
    Ok(id_token) -> {
      record_google_ok(deps.metrics)
      let verified_res = {
        use kid <- result.try(google_client.parse_and_validate_id_token_header(
          id_token,
        ))
        use jwk_entry <- result.try(
          jwks_actor.get_key(deps.jwks, kid)
          |> result.replace_error(google_client.UnknownSigningKey(kid)),
        )
        google_client.verify_id_token_with_jwk(
          id_token: id_token,
          jwk: jwk_entry,
          expected_client_id: deps.config.google_client_id,
          expected_nonce: consumed.expected_nonce,
          now: now,
        )
      }
      case verified_res {
        Error(_) ->
          render_generic_error(deps.config.base_path, 401, "ログインできませんでした。")
          |> response.prepend_header("set-cookie", clear_attempt_hdr)
        Ok(verified_identity) ->
          // Verify kukuri flow cookie & remaining TTL BEFORE calling resolver.resolve
          // so a forged/expired FlowBrowserCookie never consumes a one-time invitation ticket.
          case deps.flow.extend_login(flow_cookie) {
            Error(FlowExpiredOrClosed) ->
              render_generic_error(
                deps.config.base_path,
                400,
                "ログインの有効期限が切れました。アプリからやり直してください。",
              )
              |> response.prepend_header("set-cookie", clear_attempt_hdr)
            Error(FlowCsrfRejected) ->
              render_generic_error(
                deps.config.base_path,
                403,
                "ログインを続行できませんでした。",
              )
              |> response.prepend_header("set-cookie", clear_attempt_hdr)
            Error(port.FlowOpFailed(_)) ->
              render_generic_error(
                deps.config.base_path,
                503,
                "一時的なエラーが発生しました。",
              )
              |> response.prepend_header("set-cookie", clear_attempt_hdr)
            Ok(ext) if ext.remaining_seconds <= 0 ->
              render_generic_error(
                deps.config.base_path,
                400,
                "ログインの有効期限が切れました。アプリからやり直してください。",
              )
              |> response.prepend_header("set-cookie", clear_attempt_hdr)
            Ok(_) ->
              case
                deps.resolver.resolve(
                  verified_identity,
                  consumed.onboarding_ticket,
                )
              {
                Error(_) ->
                  render_generic_error(
                    deps.config.base_path,
                    503,
                    "一時的なエラーが発生しました。",
                  )
                  |> response.prepend_header("set-cookie", clear_attempt_hdr)
                // Uniform rejection screen; do NOT call cancel_login prematurely
                // and do NOT clear __Host-yata_invite so user can switch accounts and retry.
                Ok(LoginRejected(_audit_reason)) -> {
                  record_login_rejected(deps.metrics)
                  render_login_rejected_page(deps.config.base_path, flow_id)
                  |> response.prepend_header("set-cookie", clear_attempt_hdr)
                }
                Ok(LoginAllowed(subject:, claim_material:)) -> {
                  record_login_allowed(deps.metrics)
                  let completed =
                    CompletedExternalAuth(
                      subject: subject,
                      authenticated_at: mikoshi_contracts.verified_identity_authenticated_at(
                        verified_identity,
                      ),
                      amr: mikoshi_contracts.verified_identity_amr(
                        verified_identity,
                      ),
                      acr: mikoshi_contracts.verified_identity_acr(
                        verified_identity,
                      ),
                      claim_material: claim_material,
                    )
                  case deps.flow.complete_login(flow_cookie, completed) {
                    Ok(verifier) -> {
                      let callback =
                        deps.config.base_path
                        <> "/oauth/login/callback?verifier="
                        <> uri.percent_encode(
                          credential.login_verifier_to_string(verifier),
                        )
                      let resp =
                        redirect_303(callback)
                        |> response.prepend_header(
                          "set-cookie",
                          clear_attempt_hdr,
                        )
                      case consumed.onboarding_ticket {
                        Some(_) ->
                          response.prepend_header(
                            resp,
                            "set-cookie",
                            clear_staged_invite_cookie_header(),
                          )
                        None -> resp
                      }
                    }
                    Error(FlowExpiredOrClosed) ->
                      render_generic_error(
                        deps.config.base_path,
                        400,
                        "ログインの有効期限が切れました。アプリからやり直してください。",
                      )
                      |> response.prepend_header(
                        "set-cookie",
                        clear_attempt_hdr,
                      )
                    Error(FlowCsrfRejected) ->
                      render_generic_error(
                        deps.config.base_path,
                        403,
                        "ログインを続行できませんでした。",
                      )
                      |> response.prepend_header(
                        "set-cookie",
                        clear_attempt_hdr,
                      )
                    Error(port.FlowOpFailed(_)) ->
                      render_generic_error(
                        deps.config.base_path,
                        500,
                        "一時的なエラーが発生しました。",
                      )
                      |> response.prepend_header(
                        "set-cookie",
                        clear_attempt_hdr,
                      )
                  }
                }
              }
          }
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Cookie, CSRF, and response helpers
// ---------------------------------------------------------------------------

fn encode_ceremony_spec(spec: AuthCeremonySpec) -> json.Json {
  let #(notice_kind, org_name) = case spec.notice {
    ManagedAccountBindingNotice(org_name:) -> #("managed_binding", org_name)
    OrganizationJoinNotice(org_name:) -> #("org_join", org_name)
  }
  let methods =
    list.map(spec.allowed_methods, fn(m) {
      case m {
        ExternalOidc(provider) -> json.string(provider)
      }
    })
  json.object([
    #("notice_kind", json.string(notice_kind)),
    #("org_name", json.string(org_name)),
    #(
      "expected_email_hint",
      json.nullable(spec.expected_email_hint, json.string),
    ),
    #("allowed_methods", json.preprocessed_array(methods)),
    #(
      "expires_at",
      json.int(mikoshi_kernel.timestamp_to_unix_seconds(spec.expires_at)),
    ),
  ])
}

fn read_flow_cookie(
  req: Request(String),
  flow_id: AuthFlowId,
) -> Option(FlowBrowserCookie) {
  case credential.flow_browser_cookie_name(flow_id) {
    Error(_) -> None
    Ok(name) ->
      case read_cookie(req, name) {
        None -> None
        Some(raw) ->
          credential.parse_flow_browser_cookie(raw) |> option.from_result
      }
  }
}

fn read_attempt_cookie(
  req: Request(String),
  cookie_name: String,
) -> Option(LoginAttemptCookie) {
  case read_cookie(req, cookie_name) {
    None -> None
    Some(raw) ->
      credential.parse_login_attempt_cookie(raw) |> option.from_result
  }
}

const max_cookie_header_bytes = 8192

fn read_cookie(req: Request(String), target: String) -> Option(String) {
  let headers =
    list.filter_map(req.headers, fn(h) {
      case string.lowercase(h.0) == "cookie" {
        True -> Ok(h.1)
        False -> Error(Nil)
      }
    })
  let total_bytes =
    list.fold(headers, 0, fn(acc, hdr) { acc + string.code_unit_size(hdr) })
  case total_bytes > max_cookie_header_bytes {
    True -> None
    False -> {
      let matches =
        list.flat_map(headers, fn(hdr) {
          string.split(hdr, ";")
          |> list.filter_map(fn(part) {
            case string.split_once(string.trim(part), "=") {
              Ok(#(k, v)) -> {
                let name = string.trim(k)
                case name == target {
                  True -> Ok(string.trim(v))
                  False -> Error(Nil)
                }
              }
              Error(Nil) -> Error(Nil)
            }
          })
        })
      // Reject duplicate occurrences of the target __Host- cookie.
      case matches {
        [single] -> Some(single)
        _ -> None
      }
    }
  }
}

fn set_host_cookie_header(name: String, value: String, max_age: Int) -> String {
  name
  <> "="
  <> value
  <> "; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age="
  <> int.to_string(max_age)
}

fn clear_host_cookie_header(name: String) -> String {
  name <> "=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
}

fn get_single_header(
  headers: List(#(String, String)),
  target_lower: String,
) -> Result(Option(String), Nil) {
  let values =
    list.filter_map(headers, fn(h) {
      case string.lowercase(h.0) == target_lower {
        True -> Ok(h.1)
        False -> Error(Nil)
      }
    })
  case values {
    [] -> Ok(None)
    [v] -> Ok(Some(v))
    _ -> Error(Nil)
  }
}

fn verify_same_origin_post(
  issuer_origin: String,
  req: Request(String),
) -> Result(Nil, Response(String)) {
  use _ <- result.try(verify_same_origin_fetch(req))
  case get_single_header(req.headers, "origin") {
    Error(Nil) ->
      Error(json_error(403, "access_denied", "duplicate origin header"))
    Ok(Some(origin)) ->
      case
        crypto.secure_compare(<<string.lowercase(origin):utf8>>, <<
          string.lowercase(issuer_origin):utf8,
        >>)
      {
        True -> Ok(Nil)
        False ->
          Error(json_error(403, "access_denied", "invalid request origin"))
      }
    Ok(None) ->
      Error(json_error(403, "access_denied", "origin header required"))
  }
}

fn verify_same_origin_fetch(
  req: Request(String),
) -> Result(Nil, Response(String)) {
  case get_single_header(req.headers, "sec-fetch-site") {
    Error(Nil) ->
      Error(json_error(403, "access_denied", "duplicate sec-fetch-site header"))
    Ok(Some(val)) ->
      case string.lowercase(val) {
        "same-origin" | "none" -> Ok(Nil)
        _ ->
          Error(json_error(403, "access_denied", "cross-site request blocked"))
      }
    Ok(None) -> Ok(Nil)
  }
}

fn require_json_content_type(
  req: Request(String),
) -> Result(Nil, Response(String)) {
  case get_single_header(req.headers, "content-type") {
    Ok(Some(raw)) -> {
      let media_type =
        case string.split_once(raw, ";") {
          Ok(#(mt, _)) -> mt
          Error(Nil) -> raw
        }
        |> string.trim
        |> string.lowercase
      case media_type == "application/json" {
        True -> Ok(Nil)
        False ->
          Error(json_error(
            415,
            "unsupported_media_type",
            "content-type must be application/json",
          ))
      }
    }
    _ ->
      Error(json_error(
        415,
        "unsupported_media_type",
        "content-type must be application/json",
      ))
  }
}

fn strip_base_path(path: String, base_path: String) -> Result(String, Nil) {
  case base_path {
    "" -> Ok(path)
    prefix ->
      case string.starts_with(path, prefix <> "/") {
        True -> Ok(string.drop_start(path, string.length(prefix)))
        False ->
          case path == prefix {
            True -> Ok("/")
            False -> Error(Nil)
          }
      }
  }
}

fn parse_single_query_param(
  req: Request(String),
  key: String,
) -> Result(String, Nil) {
  let pairs =
    req.query
    |> option.unwrap("")
    |> uri.parse_query
    |> result.unwrap([])
  list.key_find(pairs, key)
}

fn append_query(base: String, params: List(#(String, String))) -> String {
  let sep = case string.contains(base, "?") {
    True -> "&"
    False -> "?"
  }
  base <> sep <> uri.query_to_string(params)
}

fn redirect_303(location: String) -> Response(String) {
  response.new(303)
  |> response.set_header("location", location)
  |> response.set_header("cache-control", "no-store")
  |> response.set_header("referrer-policy", "no-referrer")
  |> response.set_body("")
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

fn render_generic_error(
  base_path: String,
  status: Int,
  message: String,
) -> Response(String) {
  let bp = escape_html(base_path)
  let html =
    "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>ログインエラー</title><link rel=\"stylesheet\" href=\""
    <> bp
    <> "/assets/mikoshi.css\"></head><body data-page=\"error\" data-base-path=\""
    <> bp
    <> "\"><main class=\"card\"><h1>ログインできませんでした</h1><p>"
    <> escape_html(message)
    <> "</p></main></body></html>"
  html_response(status, html)
}

fn render_login_rejected_page(
  base_path: String,
  flow_id: AuthFlowId,
) -> Response(String) {
  let bp = escape_html(base_path)
  let fid_raw = mikoshi_kernel.auth_flow_id_to_string(flow_id)
  let fid = escape_html(fid_raw)
  let retry_href =
    escape_html(base_path <> "/login?flow_id=" <> uri.percent_encode(fid_raw))
  let html =
    "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>ログインできませんでした</title><link rel=\"stylesheet\" href=\""
    <> bp
    <> "/assets/mikoshi.css\"><script src=\""
    <> bp
    <> "/assets/mikoshi.js\" defer></script></head><body data-page=\"login-rejected\" data-flow-id=\""
    <> fid
    <> "\" data-base-path=\""
    <> bp
    <> "\"><main class=\"card\"><h1>ログインできませんでした</h1><p>このアカウントではログインを続行できません。招待メールとアカウントを確認するか、管理者にお問い合わせください。</p><p id=\"error-msg\" class=\"error\" hidden></p><p><a id=\"retry-login-link\" class=\"btn\" href=\""
    <> retry_href
    <> "\">別のアカウントでログインし直す</a></p><button id=\"cancel-flow-btn\" type=\"button\">アプリに戻る</button></main></body></html>"
  html_response(403, html)
}

fn html_response(status: Int, html: String) -> Response(String) {
  response.new(status)
  |> response.set_header("content-type", "text/html; charset=utf-8")
  |> response.set_header("cache-control", "no-store")
  |> response.set_header("content-security-policy", strict_csp)
  |> response.set_header("x-content-type-options", "nosniff")
  |> response.set_header("referrer-policy", "no-referrer")
  |> response.set_body(html)
}

fn escape_html(raw: String) -> String {
  raw
  |> string.replace("&", "&amp;")
  |> string.replace("<", "&lt;")
  |> string.replace(">", "&gt;")
  |> string.replace("\"", "&quot;")
  |> string.replace("'", "&#39;")
}

fn record_google_ok(m: Option(metrics.MetricsHandle)) -> Nil {
  case m {
    Some(h) -> metrics.inc_google_token_ok(h)
    None -> Nil
  }
}

fn record_google_err(m: Option(metrics.MetricsHandle)) -> Nil {
  case m {
    Some(h) -> metrics.inc_google_token_err(h)
    None -> Nil
  }
}

fn record_login_allowed(m: Option(metrics.MetricsHandle)) -> Nil {
  case m {
    Some(h) -> metrics.inc_login_allowed(h)
    None -> Nil
  }
}

fn record_login_rejected(m: Option(metrics.MetricsHandle)) -> Nil {
  case m {
    Some(h) -> metrics.inc_login_rejected(h)
    None -> Nil
  }
}

fn record_google_duration_ms(
  m: Option(metrics.MetricsHandle),
  duration_ms: Int,
) -> Nil {
  case m {
    Some(h) -> metrics.observe_google_token_duration_ms(h, duration_ms)
    None -> Nil
  }
}

fn elapsed_ms_between(
  start: timestamp.Timestamp,
  end: timestamp.Timestamp,
) -> Int {
  let #(s_sec, s_ns) = timestamp.to_unix_seconds_and_nanoseconds(start)
  let #(e_sec, e_ns) = timestamp.to_unix_seconds_and_nanoseconds(end)
  let ms = { e_sec - s_sec } * 1000 + { e_ns - s_ns } / 1_000_000
  case ms < 0 {
    True -> 0
    False -> ms
  }
}
