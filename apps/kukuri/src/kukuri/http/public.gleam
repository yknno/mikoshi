import gleam/bit_array
import gleam/dynamic/decode
import gleam/http.{Get, Post}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/json.{type Json}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import kukuri/internal/http/client_auth
import kukuri/internal/http/wire.{type ParsedParams}
import kukuri/usecase/admin_service
import kukuri/usecase/authorize_service
import kukuri/usecase/error_mapping.{
  type AuthorizationRedirectTarget, type BrowserErrorResponse,
  type EndpointContext, AuthorizeEndpoint, ConsentEndpoint, LogoutEndpoint,
  ParEndpoint, RedirectErrorToClient, RenderDirectError, RevokeEndpoint,
  TokenEndpoint, UnsupportedGrantType, UnsupportedResponseType, UserInfoEndpoint,
}
import kukuri/usecase/token_service
import kukuri/usecase/types.{
  type CookieDirectives, type Deps, type UsecaseError, ClearSessionCookie,
  CookieDirectives, KeepFlowBrowserCookie, KeepSessionCookie,
}
import kukuri/usecase/userinfo_service
import kukuri_client
import kukuri_flow.{type AuthorizationRequest}
import kukuri_grant/scope.{type ScopeGrant}
import kukuri_keyring.{type JwkEntry}
import mikoshi_kernel.{
  type AuthFlowId, type IssuerUri, type ResourceUri, type Scope,
}
import mikoshi_kernel/credential.{
  type ConsentCsrfToken, type FlowBrowserCookie, type SessionCookie,
}

pub const default_max_body_bytes = 16_384

const max_allowed_body_bytes = 65_536

pub opaque type PublicConfig {
  PublicConfig(
    issuer: IssuerUri,
    login_ui_url: String,
    consent_ui_url: String,
    max_body_bytes: Int,
  )
}

pub type PublicConfigError {
  InvalidLoginUiUrl(String)
  InvalidConsentUiUrl(String)
  InvalidMaxBodyBytes(Int)
}

/// Constructs a `PublicConfig` with default request body size limits.
/// `consent_ui_url` MUST be an `https://` URL on the same origin as `issuer`
/// and outside reserved `/.well-known/*` and `/oauth/*` paths.
/// `login_ui_url` MUST be an `https://` URL (and outside reserved paths when
/// same-origin with `issuer`).
pub fn new_config(
  issuer issuer: IssuerUri,
  login_ui_url login_ui_url: String,
  consent_ui_url consent_ui_url: String,
) -> Result(PublicConfig, PublicConfigError) {
  new_config_with_limits(
    issuer: issuer,
    login_ui_url: login_ui_url,
    consent_ui_url: consent_ui_url,
    max_body_bytes: default_max_body_bytes,
  )
}

pub fn new_config_with_limits(
  issuer issuer: IssuerUri,
  login_ui_url login_ui_url: String,
  consent_ui_url consent_ui_url: String,
  max_body_bytes max_body_bytes: Int,
) -> Result(PublicConfig, PublicConfigError) {
  use login_url <- result.try(validate_ui_url(
    issuer,
    login_ui_url,
    False,
    InvalidLoginUiUrl,
  ))
  use consent_url <- result.try(validate_ui_url(
    issuer,
    consent_ui_url,
    True,
    InvalidConsentUiUrl,
  ))
  case max_body_bytes > 0 && max_body_bytes <= max_allowed_body_bytes {
    True ->
      Ok(PublicConfig(
        issuer: issuer,
        login_ui_url: login_url,
        consent_ui_url: consent_url,
        max_body_bytes: max_body_bytes,
      ))
    False -> Error(InvalidMaxBodyBytes(max_body_bytes))
  }
}

fn validate_ui_url(
  issuer: IssuerUri,
  raw: String,
  require_same_origin: Bool,
  wrap_error: fn(String) -> PublicConfigError,
) -> Result(String, PublicConfigError) {
  case mikoshi_kernel.new_redirect_uri(raw), uri.parse(raw) {
    Ok(_), Ok(parsed) ->
      case parsed.scheme, parsed.host {
        Some("https"), Some(host) -> {
          let port_suffix = case parsed.port {
            Some(p) -> ":" <> int.to_string(p)
            None -> ""
          }
          let origin = "https://" <> host <> port_suffix
          let same_origin = mikoshi_kernel.issuer_origin_matches(issuer, origin)
          case require_same_origin && !same_origin {
            True ->
              Error(wrap_error(
                "consent UI URL must share the exact https origin of issuer",
              ))
            False ->
              case same_origin && is_reserved_public_path(issuer, parsed.path) {
                True ->
                  Error(wrap_error(
                    "UI URL path must not collide with reserved /.well-known or /oauth endpoints",
                  ))
                False -> Ok(raw)
              }
          }
        }
        _, _ -> Error(wrap_error("UI URL must use https scheme"))
      }
    Error(_), _ -> Error(wrap_error("UI URL must be a valid https URL"))
    _, Error(_) -> Error(wrap_error("UI URL must be a valid https URL"))
  }
}

fn is_reserved_public_path(issuer: IssuerUri, path: String) -> Bool {
  let effective_path = case path {
    "" -> "/"
    other -> other
  }
  let segments =
    effective_path
    |> string.split("/")
    |> list.filter(fn(seg) { seg != "" })
  let issuer_prefix = wire.issuer_path_segments(issuer)
  case segments {
    [".well-known", ..] -> True
    _ ->
      case wire.strip_prefix_segments(segments, issuer_prefix) {
        Ok([".well-known", ..]) | Ok(["oauth", ..]) -> True
        _ -> False
      }
  }
}

/// Pure `gleam_http` handler for the public OAuth 2.1 / OIDC role (`kukuri/http/public`).
pub fn handle(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  case http_config.issuer == deps.config.issuer {
    False ->
      wire.oauth_error_json(
        500,
        "server_error",
        "server configuration error",
        False,
      )
    True ->
      case wire.strict_path_segments(req.path) {
        Error(Nil) -> wire.not_found_json()
        Ok(segments) -> {
          let issuer_prefix = wire.issuer_path_segments(deps.config.issuer)
          let rfc8414_path =
            list.append(
              [".well-known", "oauth-authorization-server"],
              issuer_prefix,
            )
          case segments == rfc8414_path {
            True ->
              require_method(req, Get, "GET", fn() { handle_discovery(deps) })
            False ->
              case wire.strip_prefix_segments(segments, issuer_prefix) {
                Error(Nil) -> wire.not_found_json()
                Ok(rel) -> dispatch(deps, http_config, req, rel)
              }
          }
        }
      }
  }
}

fn dispatch(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
  rel: List(String),
) -> Response(String) {
  case rel {
    [".well-known", "openid-configuration"] ->
      require_method(req, Get, "GET", fn() { handle_discovery(deps) })
    [".well-known", "jwks.json"] ->
      require_method(req, Get, "GET", fn() { handle_jwks(deps) })
    ["oauth", "par"] ->
      require_method(req, Post, "POST", fn() {
        handle_par(deps, http_config, req)
      })
    ["oauth", "authorize"] ->
      require_method(req, Get, "GET", fn() {
        handle_authorize(deps, http_config, req)
      })
      |> wire.with_vary_cookie
    ["oauth", "login", "callback"] ->
      require_method(req, Get, "GET", fn() {
        handle_login_callback(deps, http_config, req)
      })
      |> wire.with_vary_cookie
    ["oauth", "login", "extend"] ->
      require_method(req, Post, "POST", fn() {
        handle_login_extend(deps, http_config, req)
      })
      |> wire.with_vary_cookie
    ["oauth", "login", "cancel"] ->
      require_method(req, Post, "POST", fn() {
        handle_login_cancel(deps, http_config, req)
      })
      |> wire.with_vary_cookie
    ["oauth", "consent"] ->
      require_method(req, Get, "GET", fn() { handle_consent_prompt(deps, req) })
      |> wire.with_vary_cookie
    ["oauth", "consent", "approve"] ->
      require_method(req, Post, "POST", fn() {
        handle_consent_approve(deps, http_config, req)
      })
      |> wire.with_vary_cookie
    ["oauth", "consent", "deny"] ->
      require_method(req, Post, "POST", fn() {
        handle_consent_deny(deps, http_config, req)
      })
      |> wire.with_vary_cookie
    ["oauth", "consent", "extend"] ->
      require_method(req, Post, "POST", fn() {
        handle_consent_extend(deps, http_config, req)
      })
      |> wire.with_vary_cookie
    ["oauth", "consent", "continue"] ->
      require_method(req, Post, "POST", fn() {
        handle_consent_continue(deps, http_config, req)
      })
      |> wire.with_vary_cookie
    ["oauth", "token"] ->
      require_method(req, Post, "POST", fn() {
        handle_token(deps, http_config, req)
      })
    ["oauth", "userinfo"] ->
      case req.method {
        Get | Post -> handle_userinfo(deps, http_config, req)
        _ -> wire.method_not_allowed("GET, POST")
      }
      |> wire.with_vary_authorization
    ["oauth", "revoke"] ->
      require_method(req, Post, "POST", fn() {
        handle_revoke(deps, http_config, req)
      })
    ["oauth", "logout"] ->
      require_method(req, Post, "POST", fn() {
        handle_logout(deps, http_config, req)
      })
      |> wire.with_vary_cookie
    _ -> wire.not_found_json()
  }
}

fn require_method(
  req: Request(String),
  expected: http.Method,
  allow_header: String,
  handler: fn() -> Response(String),
) -> Response(String) {
  case req.method == expected {
    True -> handler()
    False -> wire.method_not_allowed(allow_header)
  }
}

// ---------------------------------------------------------------------------
// Discovery & JWKS
// ---------------------------------------------------------------------------

fn handle_discovery(deps: Deps) -> Response(String) {
  case types.ensure_valid_config(deps) {
    Error(err) -> mapped_error_response(err, ParEndpoint, False)
    Ok(Nil) -> {
      let issuer_str = mikoshi_kernel.issuer_uri_to_string(deps.config.issuer)
      let base = trim_trailing_slash(issuer_str)
      let doc =
        json.object([
          #("issuer", json.string(issuer_str)),
          #("authorization_endpoint", json.string(base <> "/oauth/authorize")),
          #("token_endpoint", json.string(base <> "/oauth/token")),
          #("userinfo_endpoint", json.string(base <> "/oauth/userinfo")),
          #("jwks_uri", json.string(base <> "/.well-known/jwks.json")),
          #(
            "pushed_authorization_request_endpoint",
            json.string(base <> "/oauth/par"),
          ),
          #("revocation_endpoint", json.string(base <> "/oauth/revoke")),
          #("response_types_supported", json.array(["code"], json.string)),
          #("response_modes_supported", json.array(["query"], json.string)),
          #(
            "grant_types_supported",
            json.array(
              ["authorization_code", "refresh_token", "client_credentials"],
              json.string,
            ),
          ),
          #("subject_types_supported", json.array(["public"], json.string)),
          #(
            "id_token_signing_alg_values_supported",
            json.array(["RS256"], json.string),
          ),
          #(
            "token_endpoint_auth_methods_supported",
            json.array(
              ["client_secret_basic", "client_secret_post", "none"],
              json.string,
            ),
          ),
          #(
            "revocation_endpoint_auth_methods_supported",
            json.array(
              ["client_secret_basic", "client_secret_post", "none"],
              json.string,
            ),
          ),
          #(
            "code_challenge_methods_supported",
            json.array(["S256"], json.string),
          ),
          #("authorization_response_iss_parameter_supported", json.bool(True)),
          #("backchannel_logout_supported", json.bool(True)),
          #("backchannel_logout_session_supported", json.bool(True)),
          #(
            "scopes_supported",
            json.array(
              [
                "openid",
                "profile",
                "email",
                "address",
                "phone",
                "offline_access",
              ],
              json.string,
            ),
          ),
          #(
            "claims_supported",
            json.array(
              [
                "sub",
                "iss",
                "aud",
                "exp",
                "iat",
                "jti",
                "nonce",
                "auth_time",
                "amr",
                "acr",
                "sid",
                "name",
                "given_name",
                "family_name",
                "middle_name",
                "nickname",
                "preferred_username",
                "profile",
                "picture",
                "website",
                "gender",
                "birthdate",
                "zoneinfo",
                "locale",
                "updated_at",
                "email",
                "email_verified",
                "address",
                "phone_number",
                "phone_number_verified",
              ],
              json.string,
            ),
          ),
        ])
      wire.json_response(200, doc)
      |> response.set_header("cache-control", "public, max-age=300")
    }
  }
}

fn handle_jwks(deps: Deps) -> Response(String) {
  case types.ensure_valid_config(deps) {
    Error(err) -> mapped_error_response(err, ParEndpoint, False)
    Ok(Nil) ->
      case admin_service.public_jwks(deps) {
        Error(err) -> mapped_error_response(err, ParEndpoint, False)
        Ok(entries) -> {
          let max_age = int.min(deps.config.min_key_publish_seconds, 300)
          let body =
            json.object([#("keys", json.array(entries, encode_jwk_entry))])
          wire.json_response(200, body)
          |> response.set_header(
            "cache-control",
            "public, max-age=" <> int.to_string(max_age),
          )
        }
      }
  }
}

fn encode_jwk_entry(entry: JwkEntry) -> Json {
  json.object([
    #("kty", json.string(entry.kty)),
    #("use", json.string(entry.use_)),
    #("alg", json.string(entry.alg)),
    #("kid", json.string(mikoshi_kernel.key_id_to_string(entry.kid))),
    #("n", json.string(entry.n)),
    #("e", json.string(entry.e)),
  ])
}

fn trim_trailing_slash(value: String) -> String {
  case string.ends_with(value, "/") {
    True -> string.slice(value, 0, string.length(value) - 1)
    False -> value
  }
}

// ---------------------------------------------------------------------------
// POST /oauth/par
// ---------------------------------------------------------------------------

fn handle_par(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  case parse_raw_form_body(req, http_config.max_body_bytes) {
    Error(resp) -> resp
    Ok(params) ->
      case client_auth.extract(req, params) {
        Error(auth_err) -> client_auth_error_response(deps, auth_err)
        Ok(auth) -> {
          let auth_guard = fn(fallback) {
            authenticate_then_respond(deps, auth, ParEndpoint, fallback)
          }
          use <- reject_post_query_or_duplicates(
            req,
            params,
            ["resource"],
            auth_guard,
          )
          case
            wire.has_param(params, "request_uri")
            || wire.has_param(params, "request")
          {
            True ->
              case
                authorize_service.authenticate_client_only(
                  deps,
                  auth.client_id,
                  auth.raw_client_secret,
                )
              {
                Error(err) -> mapped_error_response(err, ParEndpoint, True)
                Ok(Nil) ->
                  wire.oauth_error_json(
                    400,
                    "invalid_request",
                    "request_uri and request parameters are not allowed at PAR endpoint",
                    False,
                  )
              }
            False ->
              case parse_authorization_request(params, Some(auth.client_id)) {
                Error(err_kind) ->
                  case
                    authorize_service.authenticate_client_only(
                      deps,
                      auth.client_id,
                      auth.raw_client_secret,
                    )
                  {
                    Error(err) -> mapped_error_response(err, ParEndpoint, True)
                    Ok(Nil) -> direct_auth_param_error(err_kind)
                  }
                Ok(auth_req) ->
                  case
                    authorize_service.submit_par(
                      deps,
                      auth_req,
                      auth.raw_client_secret,
                    )
                  {
                    Ok(par_res) ->
                      wire.json_response(
                        201,
                        json.object([
                          #(
                            "request_uri",
                            json.string(credential.par_request_uri_to_string(
                              par_res.request_uri,
                            )),
                          ),
                          #("expires_in", json.int(deps.config.par_ttl_seconds)),
                        ]),
                      )
                      |> wire.with_no_store
                    Error(err) -> mapped_error_response(err, ParEndpoint, True)
                  }
              }
          }
        }
      }
  }
}

// ---------------------------------------------------------------------------
// GET /oauth/authorize
// ---------------------------------------------------------------------------

type SessionCookieRead {
  SessionCookieRead(
    parsed: Option(SessionCookie),
    had_raw: Bool,
    initial_directive: CookieDirectives,
  )
}

fn read_optional_session_cookie(req: Request(String)) -> SessionCookieRead {
  let base_empty = fn(had_raw: Bool) {
    let dir = case had_raw {
      True ->
        CookieDirectives(
          flow_cookie: KeepFlowBrowserCookie,
          session_cookie: ClearSessionCookie,
        )
      False ->
        CookieDirectives(
          flow_cookie: KeepFlowBrowserCookie,
          session_cookie: KeepSessionCookie,
        )
    }
    SessionCookieRead(parsed: None, had_raw: had_raw, initial_directive: dir)
  }
  case wire.parse_cookies(req) {
    Error(Nil) -> base_empty(True)
    Ok(cookies) ->
      case wire.lookup_single_cookie(cookies, credential.session_cookie_name) {
        wire.CookieAbsent -> base_empty(False)
        wire.CookieDuplicate -> base_empty(True)
        wire.CookiePresent(raw) ->
          case credential.parse_session_cookie(raw) {
            Ok(sc) ->
              SessionCookieRead(
                parsed: Some(sc),
                had_raw: True,
                initial_directive: CookieDirectives(
                  flow_cookie: KeepFlowBrowserCookie,
                  session_cookie: KeepSessionCookie,
                ),
              )
            Error(_) -> base_empty(True)
          }
      }
  }
}

fn handle_authorize(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  let raw_query = option.unwrap(req.query, "")
  case wire.parse_params(raw_query, wire.max_query_bytes) {
    Error(Nil) ->
      wire.oauth_error_json(
        400,
        "invalid_request",
        "invalid query string",
        False,
      )
    Ok(params) ->
      case wire.reject_duplicate_params_except(params, ["resource"]) {
        Error(Nil) ->
          wire.oauth_error_json(
            400,
            "invalid_request",
            "duplicate parameter in authorization request",
            False,
          )
        Ok(Nil) -> {
          let sess = read_optional_session_cookie(req)
          case wire.has_param(params, "request_uri") {
            True -> handle_authorize_par(deps, http_config, params, sess)
            False -> handle_authorize_public(deps, http_config, params, sess)
          }
        }
      }
  }
}

fn handle_authorize_par(
  deps: Deps,
  http_config: PublicConfig,
  params: ParsedParams,
  sess: SessionCookieRead,
) -> Response(String) {
  let only_par_params =
    list.all(params, fn(pair) {
      pair.0 == "client_id" || pair.0 == "request_uri"
    })
  case only_par_params {
    False ->
      wire.oauth_error_json(
        400,
        "invalid_request",
        "only client_id and request_uri may accompany a PAR authorization request",
        False,
      )
    True ->
      case
        wire.get_unique_param(params, "client_id"),
        wire.get_unique_param(params, "request_uri")
      {
        Ok(Some(raw_cid)), Ok(Some(raw_uri)) ->
          case
            wire.is_valid_vschar_bounded(raw_cid, 256),
            mikoshi_kernel.new_client_id(raw_cid)
          {
            True, Ok(client_id) ->
              case
                authorize_service.start_authorization_from_par(
                  deps,
                  client_id,
                  raw_uri,
                  sess.parsed,
                )
              {
                Ok(start) -> finish_auth_start(deps, http_config, start, sess)
                Error(err) ->
                  browser_error_to_http(
                    deps,
                    error_mapping.map_browser_error_for_endpoint(
                      err,
                      AuthorizeEndpoint,
                      None,
                      sess.had_raw,
                    ),
                    sess.initial_directive,
                    None,
                    sess.had_raw,
                    False,
                  )
              }
            _, _ ->
              wire.oauth_error_json(
                400,
                "invalid_request",
                "invalid client_id",
                False,
              )
          }
        _, _ ->
          wire.oauth_error_json(
            400,
            "invalid_request",
            "client_id and request_uri are required",
            False,
          )
      }
  }
}

fn handle_authorize_public(
  deps: Deps,
  http_config: PublicConfig,
  params: ParsedParams,
  sess: SessionCookieRead,
) -> Response(String) {
  let raw_cid = unwrap_unique(params, "client_id")
  let raw_redir = unwrap_unique(params, "redirect_uri")
  let raw_state = unwrap_unique(params, "state")
  let verified_target =
    authorize_service.resolve_verified_public_redirect_target(
      deps,
      raw_cid,
      raw_redir,
      raw_state,
    )
  case parse_authorization_request(params, None) {
    Error(err_kind) ->
      auth_param_error_for_browser(
        deps,
        err_kind,
        verified_target,
        sess.initial_directive,
        sess.had_raw,
      )
    Ok(auth_req) ->
      case
        authorize_service.start_public_authorization(
          deps,
          auth_req,
          sess.parsed,
        )
      {
        Ok(start) -> finish_auth_start(deps, http_config, start, sess)
        Error(err) ->
          browser_error_to_http(
            deps,
            error_mapping.map_browser_error_for_endpoint(
              err,
              AuthorizeEndpoint,
              verified_target,
              sess.had_raw,
            ),
            sess.initial_directive,
            None,
            sess.had_raw,
            False,
          )
      }
  }
}

fn finish_auth_start(
  deps: Deps,
  http_config: PublicConfig,
  start: types.AuthStartResult,
  sess: SessionCookieRead,
) -> Response(String) {
  let flow_id_str = mikoshi_kernel.auth_flow_id_to_string(start.auth_flow_id)
  let base_cookies =
    wire.merge_sequential_cookie_directives(
      sess.initial_directive,
      start.cookies,
    )
  case start.step {
    types.ProceedToExternalLogin -> {
      let location =
        wire.append_query_params(http_config.login_ui_url, [
          #("flow_id", flow_id_str),
        ])
      wire.redirect_303(location)
      |> wire.apply_cookie_directives(
        base_cookies,
        deps.config,
        Some(#(start.auth_flow_id, True)),
        sess.had_raw,
      )
    }
    types.ProceedWithActiveSession(
      next_step: kukuri_flow.RequireConsent,
      consent_csrf_token: Some(csrf),
      ..,
    ) -> {
      let location =
        wire.append_query_and_fragment(
          http_config.consent_ui_url,
          [#("flow_id", flow_id_str)],
          [#("csrf_token", credential.consent_csrf_token_to_string(csrf))],
        )
      wire.redirect_303(location)
      |> wire.apply_cookie_directives(
        base_cookies,
        deps.config,
        Some(#(start.auth_flow_id, True)),
        sess.had_raw,
      )
    }
    types.ProceedWithActiveSession(
      next_step: kukuri_flow.SkipConsentReadyToIssueCode,
      ..,
    ) ->
      case sess.parsed {
        None ->
          wire.oauth_error_json(
            500,
            "server_error",
            "internal server error",
            False,
          )
        Some(active_session_cookie) ->
          case
            authorize_service.issue_code_with_skipped_consent(
              deps,
              start.browser_cookie,
              active_session_cookie,
            )
          {
            Ok(code_res) -> {
              let merged =
                wire.merge_sequential_cookie_directives(
                  base_cookies,
                  code_res.cookies,
                )
              let location =
                build_code_redirect_url(
                  code_res.redirect_uri,
                  code_res.code,
                  code_res.state,
                  code_res.issuer,
                )
              // Browser never received the flow cookie on single-hop SSO skip.
              wire.redirect_303(location)
              |> wire.apply_cookie_directives(
                merged,
                deps.config,
                Some(#(start.auth_flow_id, False)),
                sess.had_raw,
              )
            }
            Error(err) -> {
              let verified_target =
                authorize_service.resolve_verified_flow_redirect_target(
                  deps,
                  start.browser_cookie,
                )
              browser_error_to_http(
                deps,
                error_mapping.map_browser_error_for_endpoint(
                  err,
                  AuthorizeEndpoint,
                  verified_target,
                  sess.had_raw,
                ),
                sess.initial_directive,
                Some(#(start.auth_flow_id, False)),
                sess.had_raw,
                False,
              )
            }
          }
      }
    _ ->
      wire.oauth_error_json(500, "server_error", "internal server error", False)
  }
}

// ---------------------------------------------------------------------------
// Login Callback / Extend / Cancel
// ---------------------------------------------------------------------------

fn handle_login_callback(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  let raw_query = option.unwrap(req.query, "")
  case wire.parse_params(raw_query, wire.max_query_bytes) {
    Error(Nil) ->
      wire.oauth_error_json(
        400,
        "invalid_request",
        "invalid query string",
        False,
      )
    Ok(params) ->
      case params {
        [#("verifier", raw_verifier)] ->
          case credential.parse_login_verifier(raw_verifier) {
            Error(_) -> {
              types.dummy_hash_check(deps, raw_verifier)
              wire.oauth_error_json(
                400,
                "invalid_request",
                "invalid login verifier",
                False,
              )
            }
            Ok(verifier) -> {
              let flow_id = credential.login_verifier_flow_id(verifier)
              let sess = read_optional_session_cookie(req)
              case read_flow_cookie(deps, req, flow_id) {
                Error(resp) -> resp
                Ok(browser_cookie) ->
                  case
                    authorize_service.verify_login_callback(
                      deps,
                      browser_cookie,
                      verifier,
                      sess.parsed,
                    )
                  {
                    Ok(types.LoginCallbackCancelled(denial)) -> {
                      let merged =
                        wire.merge_sequential_cookie_directives(
                          sess.initial_directive,
                          denial.cookies,
                        )
                      let url = wire.build_denial_redirect_url(denial)
                      wire.redirect_303(url)
                      |> wire.apply_cookie_directives(
                        merged,
                        deps.config,
                        Some(#(flow_id, True)),
                        sess.had_raw,
                      )
                    }
                    Ok(types.LoginCallbackCompleted(ret)) -> {
                      let after_login_cookies =
                        wire.merge_sequential_cookie_directives(
                          sess.initial_directive,
                          ret.cookies,
                        )
                      let flow_id_str =
                        mikoshi_kernel.auth_flow_id_to_string(flow_id)
                      case ret.next_step, ret.consent_csrf_token {
                        kukuri_flow.RequireConsent, Some(csrf) -> {
                          let location =
                            wire.append_query_and_fragment(
                              http_config.consent_ui_url,
                              [#("flow_id", flow_id_str)],
                              [
                                #(
                                  "csrf_token",
                                  credential.consent_csrf_token_to_string(csrf),
                                ),
                              ],
                            )
                          wire.redirect_303(location)
                          |> wire.apply_cookie_directives(
                            after_login_cookies,
                            deps.config,
                            Some(#(flow_id, True)),
                            sess.had_raw,
                          )
                        }
                        kukuri_flow.SkipConsentReadyToIssueCode, _ ->
                          case
                            authorize_service.issue_code_with_skipped_consent(
                              deps,
                              browser_cookie,
                              ret.session_cookie,
                            )
                          {
                            Ok(code_res) -> {
                              let merged =
                                wire.merge_sequential_cookie_directives(
                                  after_login_cookies,
                                  code_res.cookies,
                                )
                              let location =
                                build_code_redirect_url(
                                  code_res.redirect_uri,
                                  code_res.code,
                                  code_res.state,
                                  code_res.issuer,
                                )
                              wire.redirect_303(location)
                              |> wire.apply_cookie_directives(
                                merged,
                                deps.config,
                                Some(#(flow_id, True)),
                                sess.had_raw,
                              )
                            }
                            Error(err) -> {
                              let verified_target =
                                authorize_service.resolve_verified_flow_redirect_target(
                                  deps,
                                  browser_cookie,
                                )
                              let had_session_for_error =
                                sess.had_raw
                                || case after_login_cookies.session_cookie {
                                  types.SetSessionCookie(_) -> True
                                  _ -> False
                                }
                              browser_error_to_http(
                                deps,
                                error_mapping.map_browser_error_for_endpoint(
                                  err,
                                  AuthorizeEndpoint,
                                  verified_target,
                                  had_session_for_error,
                                ),
                                after_login_cookies,
                                Some(#(flow_id, True)),
                                sess.had_raw,
                                False,
                              )
                            }
                          }
                        _, _ ->
                          wire.oauth_error_json(
                            500,
                            "server_error",
                            "internal server error",
                            False,
                          )
                      }
                    }
                    Error(err) -> {
                      let verified_target =
                        authorize_service.resolve_verified_flow_redirect_target(
                          deps,
                          browser_cookie,
                        )
                      browser_error_to_http(
                        deps,
                        error_mapping.map_browser_error_for_endpoint(
                          err,
                          AuthorizeEndpoint,
                          verified_target,
                          sess.had_raw,
                        ),
                        sess.initial_directive,
                        Some(#(flow_id, True)),
                        sess.had_raw,
                        False,
                      )
                    }
                  }
              }
            }
          }
        _ ->
          wire.oauth_error_json(
            400,
            "invalid_request",
            "verifier query parameter is required",
            False,
          )
      }
  }
}

fn handle_login_extend(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  case verify_same_origin_post(deps, req) {
    Error(resp) -> resp
    Ok(Nil) ->
      case parse_action_body(req, http_config.max_body_bytes, False) {
        Error(resp) -> resp
        Ok(body) ->
          case require_body_flow_id(body) {
            Error(resp) -> resp
            Ok(flow_id) ->
              case read_flow_cookie(deps, req, flow_id) {
                Error(resp) -> resp
                Ok(browser_cookie) ->
                  case
                    authorize_service.extend_login_ttl(deps, browser_cookie)
                  {
                    Ok(ext) ->
                      wire.json_response(
                        200,
                        json.object([
                          #(
                            "flow_id",
                            json.string(mikoshi_kernel.auth_flow_id_to_string(
                              flow_id,
                            )),
                          ),
                          #(
                            "expires_at",
                            json.int(mikoshi_kernel.timestamp_to_unix_seconds(
                              ext.expires_at,
                            )),
                          ),
                          #(
                            "remaining_seconds",
                            json.int(ext.remaining_seconds),
                          ),
                        ]),
                      )
                      |> wire.with_no_store
                    Error(err) -> {
                      let verified_target = case
                        error_mapping.is_terminal_browser_flow_error(err)
                      {
                        True ->
                          authorize_service.resolve_verified_flow_redirect_target(
                            deps,
                            browser_cookie,
                          )
                        False -> None
                      }
                      browser_error_to_http(
                        deps,
                        error_mapping.map_browser_error_for_endpoint(
                          err,
                          AuthorizeEndpoint,
                          verified_target,
                          False,
                        ),
                        CookieDirectives(
                          KeepFlowBrowserCookie,
                          KeepSessionCookie,
                        ),
                        Some(#(flow_id, True)),
                        False,
                        True,
                      )
                    }
                  }
              }
          }
      }
  }
}

fn handle_login_cancel(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  case verify_same_origin_post(deps, req) {
    Error(resp) -> resp
    Ok(Nil) ->
      case parse_action_body(req, http_config.max_body_bytes, False) {
        Error(resp) -> resp
        Ok(body) ->
          case require_body_flow_id(body) {
            Error(resp) -> resp
            Ok(flow_id) ->
              case read_flow_cookie(deps, req, flow_id) {
                Error(resp) -> resp
                Ok(browser_cookie) ->
                  case authorize_service.cancel_login(deps, browser_cookie) {
                    Ok(denial) -> {
                      let url = wire.build_denial_redirect_url(denial)
                      let resp = case body.is_json {
                        True ->
                          wire.json_response(
                            200,
                            json.object([#("redirect_to", json.string(url))]),
                          )
                          |> wire.with_no_store
                        False -> wire.redirect_303(url)
                      }
                      wire.apply_cookie_directives(
                        resp,
                        denial.cookies,
                        deps.config,
                        Some(#(flow_id, True)),
                        False,
                      )
                    }
                    Error(err) -> {
                      let verified_target =
                        authorize_service.resolve_verified_flow_redirect_target(
                          deps,
                          browser_cookie,
                        )
                      browser_error_to_http(
                        deps,
                        error_mapping.map_browser_error_for_endpoint(
                          err,
                          AuthorizeEndpoint,
                          verified_target,
                          False,
                        ),
                        CookieDirectives(
                          KeepFlowBrowserCookie,
                          KeepSessionCookie,
                        ),
                        Some(#(flow_id, True)),
                        False,
                        body.is_json,
                      )
                    }
                  }
              }
          }
      }
  }
}

// ---------------------------------------------------------------------------
// Headless Consent API
// ---------------------------------------------------------------------------

fn handle_consent_prompt(deps: Deps, req: Request(String)) -> Response(String) {
  case wire.verify_sec_fetch_site(req, True) {
    Error(Nil) ->
      wire.oauth_error_json(
        403,
        "access_denied",
        "invalid request origin",
        False,
      )
    Ok(Nil) -> {
      let raw_query = option.unwrap(req.query, "")
      case wire.parse_params(raw_query, wire.max_query_bytes) {
        Error(Nil) ->
          wire.oauth_error_json(
            400,
            "invalid_request",
            "invalid query string",
            False,
          )
        Ok(params) ->
          case params {
            [#("flow_id", raw_flow_id)] ->
              case
                wire.is_valid_vschar_bounded(raw_flow_id, 256),
                mikoshi_kernel.new_auth_flow_id(raw_flow_id)
              {
                False, _ | _, Error(_) ->
                  wire.oauth_error_json(
                    400,
                    "invalid_request",
                    "invalid flow_id",
                    False,
                  )
                True, Ok(flow_id) -> {
                  let sess = read_optional_session_cookie(req)
                  case read_flow_cookie(deps, req, flow_id) {
                    Error(resp) -> resp
                    Ok(browser_cookie) ->
                      case sess.parsed {
                        None ->
                          wire.oauth_error_json(
                            401,
                            "login_required",
                            "authentication required",
                            False,
                          )
                          |> wire.apply_cookie_directives(
                            sess.initial_directive,
                            deps.config,
                            None,
                            sess.had_raw,
                          )
                        Some(session_cookie) ->
                          case
                            authorize_service.get_consent_prompt(
                              deps,
                              browser_cookie,
                              session_cookie,
                            )
                          {
                            Ok(status) ->
                              encode_consent_prompt_response(
                                deps,
                                flow_id,
                                status,
                                sess,
                              )
                            Error(err) ->
                              browser_error_to_http(
                                deps,
                                error_mapping.map_browser_error_for_endpoint(
                                  err,
                                  ConsentEndpoint,
                                  None,
                                  sess.had_raw,
                                ),
                                sess.initial_directive,
                                Some(#(flow_id, True)),
                                sess.had_raw,
                                True,
                              )
                          }
                      }
                  }
                }
              }
            _ ->
              wire.oauth_error_json(
                400,
                "invalid_request",
                "flow_id query parameter is required",
                False,
              )
          }
      }
    }
  }
}

fn encode_consent_prompt_response(
  deps: Deps,
  flow_id: AuthFlowId,
  status: types.ConsentPromptStatus,
  sess: SessionCookieRead,
) -> Response(String) {
  let fid_str = mikoshi_kernel.auth_flow_id_to_string(flow_id)
  case status {
    types.ConsentPromptRequired(ctx) ->
      wire.json_response(
        200,
        json.object([
          #("status", json.string("consent_required")),
          #("flow_id", json.string(fid_str)),
          #(
            "client_id",
            json.string(mikoshi_kernel.client_id_to_string(ctx.client_id)),
          ),
          #(
            "redirect_uri",
            json.string(mikoshi_kernel.redirect_uri_to_string(ctx.redirect_uri)),
          ),
          #("state", json.nullable(ctx.state, json.string)),
          #(
            "subject",
            json.string(mikoshi_kernel.subject_to_string(ctx.subject)),
          ),
          #(
            "requested_permissions",
            json.array(ctx.requested_permissions, encode_scope_grant),
          ),
          #(
            "missing_permissions",
            json.array(ctx.missing_permissions, encode_scope_grant),
          ),
          #(
            "expires_at",
            json.int(mikoshi_kernel.timestamp_to_unix_seconds(ctx.expires_at)),
          ),
          #("remaining_seconds", json.int(ctx.remaining_seconds)),
        ]),
      )
      |> wire.with_no_store
    types.ConsentAlreadySatisfied(
      redirect_uri:,
      state:,
      expires_at:,
      remaining_seconds:,
      ..,
    ) ->
      wire.json_response(
        200,
        json.object([
          #("status", json.string("consent_satisfied")),
          #("flow_id", json.string(fid_str)),
          #(
            "redirect_uri",
            json.string(mikoshi_kernel.redirect_uri_to_string(redirect_uri)),
          ),
          #("state", json.nullable(state, json.string)),
          #(
            "expires_at",
            json.int(mikoshi_kernel.timestamp_to_unix_seconds(expires_at)),
          ),
          #("remaining_seconds", json.int(remaining_seconds)),
        ]),
      )
      |> wire.with_no_store
    types.ConsentCodeAlreadyIssued(redirect_uri:, state:, issuer:) -> {
      let url =
        wire.build_error_redirect_url(
          redirect_uri,
          "invalid_request",
          Some("authorization code already issued"),
          state,
          issuer,
        )
      wire.json_response(
        200,
        json.object([
          #("status", json.string("code_already_issued")),
          #("flow_id", json.string(fid_str)),
          #("redirect_to", json.string(url)),
        ]),
      )
      |> wire.with_no_store
    }
    types.ConsentPromptExpired(redirect_uri:, state:, issuer:, cookies:) -> {
      let url =
        wire.build_error_redirect_url(
          redirect_uri,
          "invalid_request",
          Some("authorization flow is expired or closed"),
          state,
          issuer,
        )
      let merged =
        wire.merge_sequential_cookie_directives(sess.initial_directive, cookies)
      wire.json_response(
        200,
        json.object([
          #("status", json.string("expired")),
          #("flow_id", json.string(fid_str)),
          #("redirect_to", json.string(url)),
        ]),
      )
      |> wire.with_no_store
      |> wire.apply_cookie_directives(
        merged,
        deps.config,
        Some(#(flow_id, True)),
        sess.had_raw,
      )
    }
  }
}

fn encode_scope_grant(sg: ScopeGrant) -> Json {
  json.object([
    #("scope", json.string(mikoshi_kernel.scope_to_string(sg.scope))),
    #(
      "resource",
      json.string(mikoshi_kernel.resource_uri_to_string(sg.resource)),
    ),
  ])
}

fn handle_consent_approve(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  handle_consent_decision(deps, http_config, req, True)
}

fn handle_consent_deny(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  handle_consent_decision(deps, http_config, req, False)
}

fn handle_consent_decision(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
  approve: Bool,
) -> Response(String) {
  case verify_same_origin_post(deps, req) {
    Error(resp) -> resp
    Ok(Nil) ->
      case parse_action_body(req, http_config.max_body_bytes, True) {
        Error(resp) -> resp
        Ok(body) ->
          case extract_consent_csrf(req, body) {
            Error(resp) -> resp
            Ok(csrf_token) -> {
              let flow_id = credential.consent_csrf_token_flow_id(csrf_token)
              let sess = read_optional_session_cookie(req)
              case read_flow_cookie(deps, req, flow_id) {
                Error(resp) -> resp
                Ok(browser_cookie) ->
                  case sess.parsed {
                    None ->
                      wire.oauth_error_json(
                        401,
                        "login_required",
                        "authentication required",
                        False,
                      )
                      |> wire.apply_cookie_directives(
                        sess.initial_directive,
                        deps.config,
                        None,
                        sess.had_raw,
                      )
                    Some(session_cookie) ->
                      case approve {
                        True ->
                          case
                            authorize_service.approve_consent_and_issue_code(
                              deps,
                              browser_cookie,
                              session_cookie,
                              csrf_token,
                            )
                          {
                            Ok(code_res) -> {
                              let url =
                                build_code_redirect_url(
                                  code_res.redirect_uri,
                                  code_res.code,
                                  code_res.state,
                                  code_res.issuer,
                                )
                              let merged =
                                wire.merge_sequential_cookie_directives(
                                  sess.initial_directive,
                                  code_res.cookies,
                                )
                              let resp = case body.is_json {
                                True ->
                                  wire.json_response(
                                    200,
                                    json.object([
                                      #("redirect_to", json.string(url)),
                                    ]),
                                  )
                                  |> wire.with_no_store
                                False -> wire.redirect_303(url)
                              }
                              wire.apply_cookie_directives(
                                resp,
                                merged,
                                deps.config,
                                Some(#(flow_id, True)),
                                sess.had_raw,
                              )
                            }
                            Error(err) -> {
                              let verified_target =
                                authorize_service.resolve_verified_flow_redirect_target(
                                  deps,
                                  browser_cookie,
                                )
                              browser_error_to_http(
                                deps,
                                error_mapping.map_browser_error_for_endpoint(
                                  err,
                                  ConsentEndpoint,
                                  verified_target,
                                  sess.had_raw,
                                ),
                                sess.initial_directive,
                                Some(#(flow_id, True)),
                                sess.had_raw,
                                body.is_json,
                              )
                            }
                          }
                        False ->
                          case
                            authorize_service.deny_consent(
                              deps,
                              browser_cookie,
                              session_cookie,
                              csrf_token,
                            )
                          {
                            Ok(denial) -> {
                              let url = wire.build_denial_redirect_url(denial)
                              let merged =
                                wire.merge_sequential_cookie_directives(
                                  sess.initial_directive,
                                  denial.cookies,
                                )
                              let resp = case body.is_json {
                                True ->
                                  wire.json_response(
                                    200,
                                    json.object([
                                      #("redirect_to", json.string(url)),
                                    ]),
                                  )
                                  |> wire.with_no_store
                                False -> wire.redirect_303(url)
                              }
                              wire.apply_cookie_directives(
                                resp,
                                merged,
                                deps.config,
                                Some(#(flow_id, True)),
                                sess.had_raw,
                              )
                            }
                            Error(err) -> {
                              let verified_target =
                                authorize_service.resolve_verified_flow_redirect_target(
                                  deps,
                                  browser_cookie,
                                )
                              browser_error_to_http(
                                deps,
                                error_mapping.map_browser_error_for_endpoint(
                                  err,
                                  ConsentEndpoint,
                                  verified_target,
                                  sess.had_raw,
                                ),
                                sess.initial_directive,
                                Some(#(flow_id, True)),
                                sess.had_raw,
                                body.is_json,
                              )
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

fn handle_consent_extend(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  case verify_same_origin_post(deps, req) {
    Error(resp) -> resp
    Ok(Nil) ->
      case parse_action_body(req, http_config.max_body_bytes, False) {
        Error(resp) -> resp
        Ok(body) ->
          case require_body_flow_id(body) {
            Error(resp) -> resp
            Ok(flow_id) -> {
              let sess = read_optional_session_cookie(req)
              case read_flow_cookie(deps, req, flow_id) {
                Error(resp) -> resp
                Ok(browser_cookie) ->
                  case sess.parsed {
                    None ->
                      wire.oauth_error_json(
                        401,
                        "login_required",
                        "authentication required",
                        False,
                      )
                      |> wire.apply_cookie_directives(
                        sess.initial_directive,
                        deps.config,
                        None,
                        sess.had_raw,
                      )
                    Some(session_cookie) ->
                      case
                        authorize_service.extend_consent_ttl(
                          deps,
                          browser_cookie,
                          session_cookie,
                        )
                      {
                        Ok(ext) ->
                          wire.json_response(
                            200,
                            json.object([
                              #(
                                "flow_id",
                                json.string(
                                  mikoshi_kernel.auth_flow_id_to_string(flow_id),
                                ),
                              ),
                              #(
                                "expires_at",
                                json.int(
                                  mikoshi_kernel.timestamp_to_unix_seconds(
                                    ext.expires_at,
                                  ),
                                ),
                              ),
                              #(
                                "remaining_seconds",
                                json.int(ext.remaining_seconds),
                              ),
                            ]),
                          )
                          |> wire.with_no_store
                        Error(err) -> {
                          let verified_target = case
                            error_mapping.is_terminal_browser_flow_error(err)
                          {
                            True ->
                              authorize_service.resolve_verified_flow_redirect_target(
                                deps,
                                browser_cookie,
                              )
                            False -> None
                          }
                          browser_error_to_http(
                            deps,
                            error_mapping.map_browser_error_for_endpoint(
                              err,
                              ConsentEndpoint,
                              verified_target,
                              sess.had_raw,
                            ),
                            sess.initial_directive,
                            Some(#(flow_id, True)),
                            sess.had_raw,
                            True,
                          )
                        }
                      }
                  }
              }
            }
          }
      }
  }
}

fn handle_consent_continue(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  case verify_same_origin_post(deps, req) {
    Error(resp) -> resp
    Ok(Nil) ->
      case parse_action_body(req, http_config.max_body_bytes, False) {
        Error(resp) -> resp
        Ok(body) ->
          case require_body_flow_id(body) {
            Error(resp) -> resp
            Ok(flow_id) -> {
              let sess = read_optional_session_cookie(req)
              case read_flow_cookie(deps, req, flow_id) {
                Error(resp) -> resp
                Ok(browser_cookie) ->
                  case sess.parsed {
                    None ->
                      wire.oauth_error_json(
                        401,
                        "login_required",
                        "authentication required",
                        False,
                      )
                      |> wire.apply_cookie_directives(
                        sess.initial_directive,
                        deps.config,
                        None,
                        sess.had_raw,
                      )
                    Some(session_cookie) ->
                      case
                        authorize_service.issue_code_with_skipped_consent(
                          deps,
                          browser_cookie,
                          session_cookie,
                        )
                      {
                        Ok(code_res) -> {
                          let url =
                            build_code_redirect_url(
                              code_res.redirect_uri,
                              code_res.code,
                              code_res.state,
                              code_res.issuer,
                            )
                          let merged =
                            wire.merge_sequential_cookie_directives(
                              sess.initial_directive,
                              code_res.cookies,
                            )
                          let resp = case body.is_json {
                            True ->
                              wire.json_response(
                                200,
                                json.object([#("redirect_to", json.string(url))]),
                              )
                              |> wire.with_no_store
                            False -> wire.redirect_303(url)
                          }
                          wire.apply_cookie_directives(
                            resp,
                            merged,
                            deps.config,
                            Some(#(flow_id, True)),
                            sess.had_raw,
                          )
                        }
                        Error(err) -> {
                          let verified_target =
                            authorize_service.resolve_verified_flow_redirect_target(
                              deps,
                              browser_cookie,
                            )
                          browser_error_to_http(
                            deps,
                            error_mapping.map_browser_error_for_endpoint(
                              err,
                              ConsentEndpoint,
                              verified_target,
                              sess.had_raw,
                            ),
                            sess.initial_directive,
                            Some(#(flow_id, True)),
                            sess.had_raw,
                            body.is_json,
                          )
                        }
                      }
                  }
              }
            }
          }
      }
  }
}

// ---------------------------------------------------------------------------
// POST /oauth/token
// ---------------------------------------------------------------------------

fn handle_token(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  case parse_raw_form_body(req, http_config.max_body_bytes) {
    Error(resp) -> resp
    Ok(params) ->
      case client_auth.extract(req, params) {
        Error(auth_err) -> client_auth_error_response(deps, auth_err)
        Ok(auth) -> {
          let grant_type_param = wire.get_unique_param(params, "grant_type")
          let auth_guard = case grant_type_param {
            Ok(Some("client_credentials")) -> fn(fallback) {
              authenticate_confidential_then_respond(deps, auth, fallback)
            }
            Ok(Some("refresh_token")) ->
              case wire.get_unique_param(params, "refresh_token") {
                Ok(Some(raw_rt)) -> fn(fallback) {
                  guard_refresh_then_respond(deps, raw_rt, auth, fallback)
                }
                _ -> fn(fallback) {
                  authenticate_then_respond(deps, auth, TokenEndpoint, fallback)
                }
              }
            _ -> fn(fallback) {
              authenticate_then_respond(deps, auth, TokenEndpoint, fallback)
            }
          }
          use <- reject_post_query_or_duplicates(
            req,
            params,
            ["resource"],
            auth_guard,
          )
          case grant_type_param {
            Error(Nil) | Ok(None) | Ok(Some("")) ->
              authenticate_then_respond(deps, auth, TokenEndpoint, fn() {
                wire.oauth_error_json(
                  400,
                  "invalid_request",
                  "grant_type is required",
                  False,
                )
              })
            Ok(Some("authorization_code")) ->
              handle_token_authorization_code(deps, params, auth)
            Ok(Some("refresh_token")) ->
              handle_token_refresh_token(deps, params, auth)
            Ok(Some("client_credentials")) ->
              handle_token_client_credentials(deps, params, auth)
            Ok(Some(_)) ->
              authenticate_then_respond(deps, auth, TokenEndpoint, fn() {
                wire.oauth_error_json(
                  400,
                  error_mapping.oauth_code_to_string(UnsupportedGrantType),
                  "unsupported grant_type",
                  False,
                )
              })
          }
        }
      }
  }
}

fn authenticate_then_respond(
  deps: Deps,
  auth: client_auth.ExtractedClientAuth,
  endpoint: EndpointContext,
  fallback: fn() -> Response(String),
) -> Response(String) {
  case
    authorize_service.authenticate_client_only(
      deps,
      auth.client_id,
      auth.raw_client_secret,
    )
  {
    Error(err) -> mapped_error_response(err, endpoint, True)
    Ok(Nil) -> fallback()
  }
}

fn handle_token_authorization_code(
  deps: Deps,
  params: ParsedParams,
  auth: client_auth.ExtractedClientAuth,
) -> Response(String) {
  let code_opt = unwrap_unique(params, "code")
  let redir_opt = unwrap_unique(params, "redirect_uri")
  let verifier_opt = unwrap_unique(params, "code_verifier")
  let resources = wire.get_multi_param(params, "resource")
  case code_opt, redir_opt, verifier_opt, resources {
    Some(raw_code), Some(raw_redir), Some(raw_verifier), [] ->
      case mikoshi_kernel.new_redirect_uri(raw_redir) {
        Error(_) ->
          authenticate_then_respond(deps, auth, TokenEndpoint, fn() {
            wire.oauth_error_json(400, "invalid_grant", "invalid grant", False)
          })
        Ok(redirect_uri) ->
          call_exchange_code(
            deps,
            raw_code,
            raw_verifier,
            auth,
            redirect_uri,
            None,
          )
      }
    Some(raw_code), Some(raw_redir), Some(raw_verifier), [raw_res] ->
      case
        mikoshi_kernel.new_redirect_uri(raw_redir),
        mikoshi_kernel.new_resource_uri(raw_res)
      {
        Ok(redirect_uri), Ok(resource_uri) ->
          call_exchange_code(
            deps,
            raw_code,
            raw_verifier,
            auth,
            redirect_uri,
            Some(resource_uri),
          )
        _, Error(_) ->
          authenticate_then_respond(deps, auth, TokenEndpoint, fn() {
            wire.oauth_error_json(
              400,
              "invalid_target",
              "invalid target resource",
              False,
            )
          })
        Error(_), _ ->
          authenticate_then_respond(deps, auth, TokenEndpoint, fn() {
            wire.oauth_error_json(400, "invalid_grant", "invalid grant", False)
          })
      }
    Some(_), Some(_), Some(_), _ ->
      authenticate_then_respond(deps, auth, TokenEndpoint, fn() {
        wire.oauth_error_json(
          400,
          "invalid_target",
          "multiple resource parameters are not supported for authorization_code exchange",
          False,
        )
      })
    _, _, _, _ ->
      authenticate_then_respond(deps, auth, TokenEndpoint, fn() {
        wire.oauth_error_json(
          400,
          "invalid_request",
          "code, redirect_uri, and code_verifier are required",
          False,
        )
      })
  }
}

fn call_exchange_code(
  deps: Deps,
  raw_code: String,
  raw_verifier: String,
  auth: client_auth.ExtractedClientAuth,
  redirect_uri: mikoshi_kernel.RedirectUri,
  requested_resource: Option(ResourceUri),
) -> Response(String) {
  case
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: raw_code,
      pkce_verifier: raw_verifier,
      client_id: auth.client_id,
      redirect_uri: redirect_uri,
      raw_client_secret: auth.raw_client_secret,
      requested_resource: requested_resource,
    )
  {
    Ok(tok) -> token_json_response(tok)
    Error(types.ClientPolicy(kukuri_client.ScopeNotAllowed(_))) ->
      wire.oauth_error_json(
        400,
        "unauthorized_client",
        "client policy rejected the request",
        False,
      )
    Error(err) -> mapped_error_response(err, TokenEndpoint, True)
  }
}

fn handle_token_refresh_token(
  deps: Deps,
  params: ParsedParams,
  auth: client_auth.ExtractedClientAuth,
) -> Response(String) {
  case unwrap_unique(params, "refresh_token") {
    None ->
      authenticate_then_respond(deps, auth, TokenEndpoint, fn() {
        wire.oauth_error_json(
          400,
          "invalid_request",
          "refresh_token is required",
          False,
        )
      })
    Some(raw_rt) -> {
      let scopes_res = case unwrap_unique(params, "scope") {
        None -> Ok(None)
        Some(raw_scope) ->
          parse_scopes(raw_scope)
          |> result.map(Some)
      }
      let resources_res = case wire.get_multi_param(params, "resource") {
        [] -> Ok(None)
        raw_resources ->
          list.try_map(raw_resources, mikoshi_kernel.new_resource_uri)
          |> result.map(Some)
      }
      case scopes_res, resources_res {
        Error(Nil), _ ->
          guard_refresh_then_respond(deps, raw_rt, auth, fn() {
            wire.oauth_error_json(400, "invalid_scope", "invalid scope", False)
          })
        _, Error(_) ->
          guard_refresh_then_respond(deps, raw_rt, auth, fn() {
            wire.oauth_error_json(
              400,
              "invalid_target",
              "invalid target resource",
              False,
            )
          })
        Ok(requested_scopes), Ok(requested_resources) ->
          // Pass requested_aud: None so R-64 replay revocation executes inside
          // token_service before audience ambiguity checks.
          case
            token_service.exchange_refresh_token(
              deps: deps,
              raw_refresh_token: raw_rt,
              client_id: auth.client_id,
              raw_client_secret: auth.raw_client_secret,
              requested_scopes: requested_scopes,
              requested_resources: requested_resources,
              requested_aud: None,
            )
          {
            Ok(tok) -> token_json_response(tok)
            Error(err) -> mapped_error_response(err, TokenEndpoint, True)
          }
      }
    }
  }
}

fn guard_refresh_then_respond(
  deps: Deps,
  raw_rt: String,
  auth: client_auth.ExtractedClientAuth,
  fallback: fn() -> Response(String),
) -> Response(String) {
  case
    token_service.guard_refresh_before_param_error(
      deps: deps,
      raw_refresh_token: raw_rt,
      client_id: auth.client_id,
      raw_client_secret: auth.raw_client_secret,
    )
  {
    Error(err) -> mapped_error_response(err, TokenEndpoint, True)
    Ok(Nil) -> fallback()
  }
}

fn token_json_response(tok: types.TokenResponse) -> Response(String) {
  let base_fields = [
    #("access_token", json.string(tok.access_token)),
    #("token_type", json.string(tok.token_type)),
    #("expires_in", json.int(tok.expires_in)),
  ]
  let with_id = case tok.id_token {
    Some(idt) -> [#("id_token", json.string(idt)), ..base_fields]
    None -> base_fields
  }
  let with_rt = case tok.refresh_token {
    Some(rt) -> [
      #("refresh_token", json.string(credential.refresh_token_to_string(rt))),
      ..with_id
    ]
    None -> with_id
  }
  wire.json_response(200, json.object(with_rt)) |> wire.with_no_store
}

fn authenticate_confidential_then_respond(
  deps: Deps,
  auth: client_auth.ExtractedClientAuth,
  fallback: fn() -> Response(String),
) -> Response(String) {
  case
    token_service.authenticate_confidential_client_only(
      deps,
      auth.client_id,
      auth.raw_client_secret,
    )
  {
    Error(err) -> mapped_error_response(err, TokenEndpoint, True)
    Ok(Nil) -> fallback()
  }
}

fn handle_token_client_credentials(
  deps: Deps,
  params: ParsedParams,
  auth: client_auth.ExtractedClientAuth,
) -> Response(String) {
  let has_cross_grant_param =
    list.any(params, fn(pair) {
      case pair.0 {
        "code"
        | "redirect_uri"
        | "code_verifier"
        | "refresh_token"
        | "username"
        | "password"
        | "assertion"
        | "device_code"
        | "request"
        | "request_uri"
        | "response_type" -> True
        _ -> False
      }
    })
  case has_cross_grant_param {
    True ->
      authenticate_confidential_then_respond(deps, auth, fn() {
        wire.oauth_error_json(
          400,
          "invalid_request",
          "unsupported parameter for client_credentials grant",
          False,
        )
      })
    False -> {
      let scopes_res = case unwrap_unique(params, "scope") {
        None -> Ok(None)
        Some(raw_scope) ->
          parse_scopes(raw_scope)
          |> result.map(Some)
      }
      let resource_res = case wire.get_multi_param(params, "resource") {
        [] -> Ok(Ok(None))
        [raw_res] ->
          mikoshi_kernel.new_resource_uri(raw_res)
          |> result.map(Some)
          |> Ok
        [_, _, ..] -> Error(Nil)
      }
      case scopes_res, resource_res {
        Error(Nil), _ ->
          authenticate_confidential_then_respond(deps, auth, fn() {
            wire.oauth_error_json(400, "invalid_scope", "invalid scope", False)
          })
        _, Error(Nil) ->
          authenticate_confidential_then_respond(deps, auth, fn() {
            wire.oauth_error_json(
              400,
              "invalid_target",
              "multiple resource parameters are not supported for client_credentials",
              False,
            )
          })
        _, Ok(Error(_)) ->
          authenticate_confidential_then_respond(deps, auth, fn() {
            wire.oauth_error_json(
              400,
              "invalid_target",
              "invalid target resource",
              False,
            )
          })
        Ok(requested_scopes), Ok(Ok(requested_resource)) ->
          case
            token_service.issue_client_credentials_token(
              deps: deps,
              client_id: auth.client_id,
              raw_client_secret: auth.raw_client_secret,
              requested_scopes: requested_scopes,
              requested_resource: requested_resource,
            )
          {
            Ok(tok) -> client_credentials_json_response(tok)
            Error(err) -> mapped_error_response(err, TokenEndpoint, True)
          }
      }
    }
  }
}

fn client_credentials_json_response(
  tok: types.ClientCredentialsTokenResponse,
) -> Response(String) {
  let scope_str =
    tok.scopes
    |> list.map(mikoshi_kernel.scope_to_string)
    |> string.join(" ")
  json.object([
    #("access_token", json.string(tok.access_token)),
    #("token_type", json.string(tok.token_type)),
    #("expires_in", json.int(tok.expires_in)),
    #("scope", json.string(scope_str)),
  ])
  |> wire.json_response(200, _)
  |> wire.with_no_store
}

// ---------------------------------------------------------------------------
// GET & POST /oauth/userinfo (OIDC Core 1.0 §5.3 / RFC 6750 header-only)
// ---------------------------------------------------------------------------

const max_userinfo_token_bytes = 8192

const max_userinfo_auth_header_bytes = 8256

const bearer_challenge_no_error = "Bearer realm=\"kukuri\""

const bearer_challenge_invalid_request =
  "Bearer realm=\"kukuri\", error=\"invalid_request\""

const bearer_challenge_invalid_token =
  "Bearer realm=\"kukuri\", error=\"invalid_token\""

const bearer_challenge_insufficient_scope =
  "Bearer realm=\"kukuri\", error=\"insufficient_scope\", scope=\"openid\""

type BearerExtractError {
  MissingOrNonBearerAuth
  MalformedBearerToken
}

fn unauthenticated_bearer_challenge() -> Response(String) {
  wire.empty_response(401)
  |> response.set_header("www-authenticate", bearer_challenge_no_error)
}

fn has_prohibited_access_token_param(
  req: Request(String),
  max_body_bytes: Int,
) -> Bool {
  let query_has_token = case option.unwrap(req.query, "") {
    "" -> False
    raw_query ->
      case wire.parse_params(raw_query, wire.max_query_bytes) {
        Ok(qp) -> wire.has_param(qp, "access_token")
        Error(Nil) -> False
      }
  }
  case query_has_token {
    True -> True
    False ->
      case req.body == "" {
        True -> False
        False -> {
          let is_form_or_absent = case
            wire.get_single_header(req, "content-type")
          {
            Ok(None) -> True
            Ok(Some(ct)) ->
              wire.parse_media_type(ct)
              == Ok("application/x-www-form-urlencoded")
            Error(Nil) -> False
          }
          case is_form_or_absent {
            False -> False
            True ->
              case wire.parse_params(req.body, max_body_bytes) {
                Ok(bp) -> wire.has_param(bp, "access_token")
                Error(Nil) -> False
              }
          }
        }
      }
  }
}

fn reject_userinfo_query_or_body(
  req: Request(String),
  on_clean: fn() -> Response(String),
) -> Response(String) {
  case has_non_empty_query(req) {
    True ->
      wire.bearer_error_json(
        400,
        "invalid_request",
        "userinfo request must not include query parameters",
        Some(bearer_challenge_invalid_request),
      )
    False ->
      case req.body != "" {
        True ->
          wire.bearer_error_json(
            400,
            "invalid_request",
            "userinfo request must not include a request body",
            Some(bearer_challenge_invalid_request),
          )
        False -> on_clean()
      }
  }
}

fn handle_userinfo(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  case bit_array.byte_size(<<req.body:utf8>>) > http_config.max_body_bytes {
    True -> wire.payload_too_large_json()
    False ->
      case wire.get_single_header(req, "authorization") {
        Error(Nil) ->
          wire.bearer_error_json(
            400,
            "invalid_request",
            "duplicate authorization header",
            Some(bearer_challenge_invalid_request),
          )
        Ok(None) ->
          case
            has_prohibited_access_token_param(req, http_config.max_body_bytes)
          {
            True ->
              wire.bearer_error_json(
                400,
                "invalid_request",
                "access_token must be sent in the Authorization Bearer header",
                Some(bearer_challenge_invalid_request),
              )
            False -> unauthenticated_bearer_challenge()
          }
        Ok(Some(raw_header)) ->
          case parse_userinfo_bearer_header(raw_header) {
            Error(MissingOrNonBearerAuth) ->
              case
                has_prohibited_access_token_param(
                  req,
                  http_config.max_body_bytes,
                )
              {
                True ->
                  wire.bearer_error_json(
                    400,
                    "invalid_request",
                    "access_token must be sent in the Authorization Bearer header",
                    Some(bearer_challenge_invalid_request),
                  )
                False -> unauthenticated_bearer_challenge()
              }
            Error(MalformedBearerToken) -> {
              use <- reject_userinfo_query_or_body(req)
              wire.bearer_error_json(
                401,
                "invalid_token",
                "invalid or expired access token",
                Some(bearer_challenge_invalid_token),
              )
            }
            Ok(raw_token) -> {
              use <- reject_userinfo_query_or_body(req)
              case userinfo_service.get_userinfo(deps, raw_token) {
                Ok(res) ->
                  wire.json_response(200, wire.claims_to_json(res.claims))
                  |> wire.with_no_store
                Error(err) -> {
                  let mapped =
                    error_mapping.map_usecase_error(err, UserInfoEndpoint)
                  let challenge = case mapped.oauth_code {
                    error_mapping.InvalidToken ->
                      Some(bearer_challenge_invalid_token)
                    error_mapping.InsufficientScope ->
                      Some(bearer_challenge_insufficient_scope)
                    _ -> None
                  }
                  wire.bearer_error_json(
                    mapped.http_status,
                    mapped.oauth_code_string,
                    mapped.safe_description,
                    challenge,
                  )
                }
              }
            }
          }
      }
  }
}

fn parse_userinfo_bearer_header(
  raw_header: String,
) -> Result(String, BearerExtractError) {
  let raw_bytes = <<raw_header:utf8>>
  // Inspect scheme prefix before enforcing the header size cap so oversized
  // non-Bearer schemes (e.g. Kerberos/Negotiate or Basic) return 401 without error=.
  case strip_leading_ows_bytes(raw_bytes) {
    <<>> -> Error(MissingOrNonBearerAuth)
    after_leading_ows ->
      case match_bearer_scheme_prefix(after_leading_ows) {
        Error(Nil) -> Error(MissingOrNonBearerAuth)
        Ok(after_scheme) ->
          case
            bit_array.byte_size(raw_bytes) <= max_userinfo_auth_header_bytes
          {
            False -> Error(MalformedBearerToken)
            True ->
              case after_scheme {
                <<0x20, rest:bits>> -> {
                  let token_bytes =
                    rest
                    |> strip_leading_sp_bytes
                    |> strip_trailing_ows_bytes
                  let size = bit_array.byte_size(token_bytes)
                  case
                    size > 0
                    && size <= max_userinfo_token_bytes
                    && wire.is_non_ws_vchar_bytes(token_bytes)
                  {
                    True ->
                      bit_array.to_string(token_bytes)
                      |> result.replace_error(MalformedBearerToken)
                    False -> Error(MalformedBearerToken)
                  }
                }
                _ -> Error(MalformedBearerToken)
              }
          }
      }
  }
}

fn match_bearer_scheme_prefix(bytes: BitArray) -> Result(BitArray, Nil) {
  case bytes {
    <<b, e1, a, r1, e2, r2, rest:bits>>
      if { b == 0x42 || b == 0x62 }
      && { e1 == 0x45 || e1 == 0x65 }
      && { a == 0x41 || a == 0x61 }
      && { r1 == 0x52 || r1 == 0x72 }
      && { e2 == 0x45 || e2 == 0x65 }
      && { r2 == 0x52 || r2 == 0x72 }
    ->
      case rest {
        <<>> | <<0x20, _:bits>> | <<0x09, _:bits>> -> Ok(rest)
        _ -> Error(Nil)
      }
    _ -> Error(Nil)
  }
}

fn strip_leading_ows_bytes(bytes: BitArray) -> BitArray {
  case bytes {
    <<0x20, rest:bits>> | <<0x09, rest:bits>> -> strip_leading_ows_bytes(rest)
    other -> other
  }
}

fn strip_leading_sp_bytes(bytes: BitArray) -> BitArray {
  case bytes {
    <<0x20, rest:bits>> -> strip_leading_sp_bytes(rest)
    other -> other
  }
}

fn strip_trailing_ows_bytes(bytes: BitArray) -> BitArray {
  let total = bit_array.byte_size(bytes)
  let trimmed_len = find_trimmed_ows_len(bytes, total)
  case trimmed_len == total {
    True -> bytes
    False -> bit_array.slice(bytes, 0, trimmed_len) |> result.unwrap(bytes)
  }
}

fn find_trimmed_ows_len(bytes: BitArray, len: Int) -> Int {
  case len > 0 {
    False -> 0
    True ->
      case bit_array.slice(bytes, len - 1, 1) {
        Ok(<<0x20>>) | Ok(<<0x09>>) -> find_trimmed_ows_len(bytes, len - 1)
        _ -> len
      }
  }
}

// ---------------------------------------------------------------------------
// POST /oauth/revoke & POST /oauth/logout
// ---------------------------------------------------------------------------

fn handle_revoke(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  case parse_raw_form_body(req, http_config.max_body_bytes) {
    Error(resp) -> resp
    Ok(params) ->
      case client_auth.extract(req, params) {
        Error(auth_err) -> client_auth_error_response(deps, auth_err)
        Ok(auth) -> {
          let auth_guard = fn(fallback) {
            authenticate_then_respond(deps, auth, RevokeEndpoint, fallback)
          }
          use <- reject_post_query_or_duplicates(req, params, [], auth_guard)
          // Always pass through revoke_token even when `token` is omitted so
          // unauthenticated callers receive 401 invalid_client first (RFC 7009 §2.1).
          let raw_token = option.unwrap(unwrap_unique(params, "token"), "")
          let hint = unwrap_unique(params, "token_type_hint")
          case
            token_service.revoke_token(
              deps: deps,
              raw_token: raw_token,
              token_type_hint: hint,
              client_id: auth.client_id,
              raw_client_secret: auth.raw_client_secret,
            )
          {
            Ok(Nil) -> wire.empty_response(200)
            Error(err) -> mapped_error_response(err, RevokeEndpoint, True)
          }
        }
      }
  }
}

fn handle_logout(
  deps: Deps,
  http_config: PublicConfig,
  req: Request(String),
) -> Response(String) {
  case bit_array.byte_size(<<req.body:utf8>>) > http_config.max_body_bytes {
    True -> wire.payload_too_large_json()
    False ->
      case wire.verify_sec_fetch_site(req, False) {
        Error(Nil) ->
          mapped_error_response(types.LogoutCsrfRejected, LogoutEndpoint, False)
        Ok(Nil) ->
          case wire.get_single_header(req, "origin") {
            Error(Nil) ->
              mapped_error_response(
                types.LogoutCsrfRejected,
                LogoutEndpoint,
                False,
              )
            Ok(origin_opt) ->
              case
                types.verify_same_origin_logout_post(deps, "POST", origin_opt)
              {
                Error(err) -> mapped_error_response(err, LogoutEndpoint, False)
                Ok(origin_proof) ->
                  case has_non_empty_query(req) {
                    True ->
                      wire.oauth_error_json(
                        400,
                        "invalid_request",
                        "POST request must not include query parameters",
                        False,
                      )
                    False -> {
                      let raw_session_cookie = case wire.parse_cookies(req) {
                        Error(Nil) -> None
                        Ok(cookies) ->
                          case
                            wire.lookup_single_cookie(
                              cookies,
                              credential.session_cookie_name,
                            )
                          {
                            wire.CookiePresent(raw) -> Some(raw)
                            wire.CookieAbsent | wire.CookieDuplicate -> None
                          }
                      }
                      case
                        authorize_service.logout_session(
                          deps,
                          origin_proof,
                          raw_session_cookie,
                        )
                      {
                        Ok(logout_res) ->
                          wire.json_response(
                            200,
                            json.object([#("status", json.string("logged_out"))]),
                          )
                          |> wire.with_no_store
                          |> wire.apply_cookie_directives(
                            CookieDirectives(
                              flow_cookie: KeepFlowBrowserCookie,
                              session_cookie: logout_res.session_cookie,
                            ),
                            deps.config,
                            None,
                            True,
                          )
                        Error(err) ->
                          mapped_error_response(err, LogoutEndpoint, False)
                      }
                    }
                  }
              }
          }
      }
  }
}

// ---------------------------------------------------------------------------
// Shared Parsing & Response Helpers
// ---------------------------------------------------------------------------

type ActionBody {
  ActionBody(is_json: Bool, flow_id: Option(String), csrf_token: Option(String))
}

fn parse_action_body(
  req: Request(String),
  max_body_bytes: Int,
  allow_csrf_field: Bool,
) -> Result(ActionBody, Response(String)) {
  case bit_array.byte_size(<<req.body:utf8>>) > max_body_bytes {
    True -> Error(wire.payload_too_large_json())
    False ->
      case has_non_empty_query(req) {
        True ->
          Error(wire.oauth_error_json(
            400,
            "invalid_request",
            "POST request must not include query parameters",
            False,
          ))
        False ->
          case wire.get_single_header(req, "content-type") {
            Error(Nil) | Ok(None) ->
              Error(wire.oauth_error_json(
                400,
                "invalid_request",
                "content-type header is required",
                False,
              ))
            Ok(Some(ct)) ->
              case wire.parse_media_type(ct) {
                Ok("application/x-www-form-urlencoded") ->
                  case wire.parse_params(req.body, max_body_bytes) {
                    Error(Nil) ->
                      Error(wire.oauth_error_json(
                        400,
                        "invalid_request",
                        "invalid form body",
                        False,
                      ))
                    Ok(params) ->
                      case wire.reject_duplicate_params_except(params, []) {
                        Error(Nil) ->
                          Error(wire.oauth_error_json(
                            400,
                            "invalid_request",
                            "duplicate form parameter",
                            False,
                          ))
                        Ok(Nil) ->
                          Ok(
                            ActionBody(
                              is_json: False,
                              flow_id: unwrap_unique(params, "flow_id"),
                              csrf_token: case allow_csrf_field {
                                True -> unwrap_unique(params, "csrf_token")
                                False -> None
                              },
                            ),
                          )
                      }
                  }
                Ok("application/json") -> {
                  let decoder = {
                    use flow_id <- decode.optional_field(
                      "flow_id",
                      None,
                      decode.optional(decode.string),
                    )
                    use csrf_token <- decode.optional_field(
                      "csrf_token",
                      None,
                      decode.optional(decode.string),
                    )
                    decode.success(
                      ActionBody(
                        is_json: True,
                        flow_id: flow_id,
                        csrf_token: case allow_csrf_field {
                          True -> csrf_token
                          False -> None
                        },
                      ),
                    )
                  }
                  json.parse(req.body, decoder)
                  |> result.replace_error(wire.oauth_error_json(
                    400,
                    "invalid_request",
                    "invalid JSON body",
                    False,
                  ))
                }
                _ ->
                  Error(wire.oauth_error_json(
                    400,
                    "invalid_request",
                    "unsupported content-type",
                    False,
                  ))
              }
          }
      }
  }
}

fn require_body_flow_id(
  body: ActionBody,
) -> Result(AuthFlowId, Response(String)) {
  case body.flow_id {
    None ->
      Error(wire.oauth_error_json(
        400,
        "invalid_request",
        "flow_id is required",
        False,
      ))
    Some(raw) ->
      case
        wire.is_valid_vschar_bounded(raw, 256),
        mikoshi_kernel.new_auth_flow_id(raw)
      {
        True, Ok(flow_id) -> Ok(flow_id)
        _, _ ->
          Error(wire.oauth_error_json(
            400,
            "invalid_request",
            "invalid flow_id",
            False,
          ))
      }
  }
}

fn extract_consent_csrf(
  req: Request(String),
  body: ActionBody,
) -> Result(ConsentCsrfToken, Response(String)) {
  let header_res = wire.get_single_header(req, "x-kukuri-csrf-token")
  use raw_csrf <- result.try(case header_res, body.csrf_token {
    Error(Nil), _ ->
      Error(wire.oauth_error_json(
        403,
        "access_denied",
        "invalid request binding",
        False,
      ))
    Ok(Some(h)), Some(b) ->
      case h == b {
        True -> Ok(b)
        False ->
          Error(wire.oauth_error_json(
            403,
            "access_denied",
            "invalid request binding",
            False,
          ))
      }
    Ok(Some(h)), None -> Ok(h)
    Ok(None), Some(b) -> Ok(b)
    Ok(None), None ->
      Error(wire.oauth_error_json(
        403,
        "access_denied",
        "missing csrf_token",
        False,
      ))
  })
  use token <- result.try(
    credential.parse_consent_csrf_token(raw_csrf)
    |> result.replace_error(wire.oauth_error_json(
      403,
      "access_denied",
      "invalid request binding",
      False,
    )),
  )
  case body.flow_id {
    None -> Ok(token)
    Some(raw_fid) ->
      case
        raw_fid
        == mikoshi_kernel.auth_flow_id_to_string(
          credential.consent_csrf_token_flow_id(token),
        )
      {
        True -> Ok(token)
        False ->
          Error(wire.oauth_error_json(
            403,
            "access_denied",
            "invalid request binding",
            False,
          ))
      }
  }
}

fn verify_same_origin_post(
  deps: Deps,
  req: Request(String),
) -> Result(Nil, Response(String)) {
  case wire.verify_sec_fetch_site(req, False) {
    Error(Nil) ->
      Error(wire.oauth_error_json(
        403,
        "access_denied",
        "invalid request origin",
        False,
      ))
    Ok(Nil) ->
      case wire.get_single_header(req, "origin") {
        Error(Nil) ->
          Error(wire.oauth_error_json(
            403,
            "access_denied",
            "invalid request origin",
            False,
          ))
        Ok(origin_opt) ->
          case types.verify_same_origin_logout_post(deps, "POST", origin_opt) {
            Ok(_) -> Ok(Nil)
            Error(_) ->
              Error(wire.oauth_error_json(
                403,
                "access_denied",
                "invalid request origin",
                False,
              ))
          }
      }
  }
}

fn has_non_empty_query(req: Request(String)) -> Bool {
  case req.query {
    Some(q) if q != "" -> True
    _ -> False
  }
}

fn reject_post_query_or_duplicates(
  req: Request(String),
  params: ParsedParams,
  multi_allowed_keys: List(String),
  auth_guard: fn(fn() -> Response(String)) -> Response(String),
  next: fn() -> Response(String),
) -> Response(String) {
  case has_non_empty_query(req) {
    True ->
      auth_guard(fn() {
        wire.oauth_error_json(
          400,
          "invalid_request",
          "POST request must not include query parameters",
          False,
        )
      })
    False ->
      case wire.reject_duplicate_params_except(params, multi_allowed_keys) {
        Ok(Nil) -> next()
        Error(Nil) ->
          auth_guard(fn() {
            wire.oauth_error_json(
              400,
              "invalid_request",
              "duplicate form parameter",
              False,
            )
          })
      }
  }
}

fn parse_raw_form_body(
  req: Request(String),
  max_body_bytes: Int,
) -> Result(ParsedParams, Response(String)) {
  case bit_array.byte_size(<<req.body:utf8>>) > max_body_bytes {
    True -> Error(wire.payload_too_large_json())
    False ->
      case wire.get_single_header(req, "content-type") {
        Ok(Some(ct)) ->
          case wire.parse_media_type(ct) {
            Ok("application/x-www-form-urlencoded") ->
              case wire.parse_params(req.body, max_body_bytes) {
                Error(Nil) ->
                  Error(wire.oauth_error_json(
                    400,
                    "invalid_request",
                    "invalid form body",
                    False,
                  ))
                Ok(params) -> Ok(params)
              }
            _ ->
              Error(wire.oauth_error_json(
                400,
                "invalid_request",
                "content-type must be application/x-www-form-urlencoded",
                False,
              ))
          }
        _ ->
          Error(wire.oauth_error_json(
            400,
            "invalid_request",
            "content-type must be application/x-www-form-urlencoded",
            False,
          ))
      }
  }
}

fn read_flow_cookie(
  deps: Deps,
  req: Request(String),
  expected_flow_id: AuthFlowId,
) -> Result(FlowBrowserCookie, Response(String)) {
  let reject = fn() {
    types.dummy_hash_check(deps, "kukuri-invalid-flow-cookie")
    Error(wire.oauth_error_json(
      403,
      "access_denied",
      "invalid request binding",
      False,
    ))
  }
  case credential.flow_browser_cookie_name(expected_flow_id) {
    Error(_) -> reject()
    Ok(name) ->
      case wire.parse_cookies(req) {
        Error(Nil) -> reject()
        Ok(cookies) ->
          case wire.lookup_single_cookie(cookies, name) {
            wire.CookieAbsent | wire.CookieDuplicate -> reject()
            wire.CookiePresent(raw) ->
              case credential.parse_flow_browser_cookie(raw) {
                Error(_) -> reject()
                Ok(fc) ->
                  case
                    credential.flow_browser_cookie_flow_id(fc)
                    == expected_flow_id
                  {
                    True -> Ok(fc)
                    False -> reject()
                  }
              }
          }
      }
  }
}

type AuthParamError {
  NonRedirectableInvalidRequest(String)
  RedirectableInvalidRequest(String)
  UnsupportedResponseTypeParam
  InvalidScopeParam
  InvalidTargetParam
}

fn parse_authorization_request(
  params: ParsedParams,
  authenticated_client_id: Option(mikoshi_kernel.ClientId),
) -> Result(AuthorizationRequest, AuthParamError) {
  use client_id <- result.try(case authenticated_client_id {
    Some(cid) -> Ok(cid)
    None ->
      case unwrap_unique(params, "client_id") {
        None -> Error(NonRedirectableInvalidRequest("client_id is required"))
        Some(raw_cid) ->
          case
            wire.is_valid_vschar_bounded(raw_cid, 256),
            mikoshi_kernel.new_client_id(raw_cid)
          {
            True, Ok(cid) -> Ok(cid)
            _, _ -> Error(NonRedirectableInvalidRequest("invalid client_id"))
          }
      }
  })
  use redirect_uri <- result.try(case unwrap_unique(params, "redirect_uri") {
    None -> Error(NonRedirectableInvalidRequest("redirect_uri is required"))
    Some(raw_redir) ->
      mikoshi_kernel.new_redirect_uri(raw_redir)
      |> result.replace_error(NonRedirectableInvalidRequest(
        "invalid redirect_uri",
      ))
  })
  use state <- result.try(case unwrap_unique(params, "state") {
    None -> Ok(None)
    Some(raw_state) ->
      case authorize_service.is_valid_oauth_state(raw_state) {
        True -> Ok(Some(raw_state))
        False -> Error(NonRedirectableInvalidRequest("invalid state"))
      }
  })
  use _ <- result.try(case wire.has_param(params, "request") {
    True ->
      Error(RedirectableInvalidRequest("request parameter is not supported"))
    False -> Ok(Nil)
  })
  use _ <- result.try(case unwrap_unique(params, "response_mode") {
    None | Some("query") -> Ok(Nil)
    Some(_) -> Error(RedirectableInvalidRequest("unsupported response_mode"))
  })
  use _ <- result.try(case unwrap_unique(params, "response_type") {
    None -> Error(RedirectableInvalidRequest("response_type is required"))
    Some("code") -> Ok(Nil)
    Some(_) -> Error(UnsupportedResponseTypeParam)
  })
  use scopes <- result.try(case unwrap_unique(params, "scope") {
    None -> Error(InvalidScopeParam)
    Some(raw_scope) ->
      parse_scopes(raw_scope) |> result.replace_error(InvalidScopeParam)
  })
  use _ <- result.try(case unwrap_unique(params, "code_challenge_method") {
    Some("S256") -> Ok(Nil)
    _ -> Error(RedirectableInvalidRequest("code_challenge_method must be S256"))
  })
  use pkce_challenge <- result.try(
    case unwrap_unique(params, "code_challenge") {
      None -> Error(RedirectableInvalidRequest("code_challenge is required"))
      Some(raw_challenge) ->
        kukuri_flow.new_pkce_s256_challenge(raw_challenge)
        |> result.replace_error(RedirectableInvalidRequest(
          "invalid code_challenge",
        ))
    },
  )
  use nonce <- result.try(case unwrap_unique(params, "nonce") {
    None -> Ok(None)
    Some(raw_nonce) ->
      case
        authorize_service.is_valid_oauth_state(raw_nonce)
        && string.trim(raw_nonce) != ""
      {
        True -> Ok(Some(raw_nonce))
        False -> Error(RedirectableInvalidRequest("invalid nonce"))
      }
  })
  use resources <- result.try(
    wire.get_multi_param(params, "resource")
    |> list.try_map(mikoshi_kernel.new_resource_uri)
    |> result.replace_error(InvalidTargetParam),
  )
  Ok(kukuri_flow.AuthorizationRequest(
    client_id: client_id,
    redirect_uri: redirect_uri,
    scopes: scopes,
    resources: resources,
    state: state,
    nonce: nonce,
    pkce_challenge: pkce_challenge,
  ))
}

fn parse_scopes(raw_scope: String) -> Result(List(Scope), Nil) {
  case raw_scope {
    "" -> Error(Nil)
    _ ->
      raw_scope
      |> string.split(" ")
      |> list.try_map(mikoshi_kernel.new_scope)
      |> result.replace_error(Nil)
  }
}

fn direct_auth_param_error(err_kind: AuthParamError) -> Response(String) {
  case err_kind {
    NonRedirectableInvalidRequest(desc) | RedirectableInvalidRequest(desc) ->
      wire.oauth_error_json(400, "invalid_request", desc, False)
    UnsupportedResponseTypeParam ->
      wire.oauth_error_json(
        400,
        error_mapping.oauth_code_to_string(UnsupportedResponseType),
        "unsupported response_type",
        False,
      )
    InvalidScopeParam ->
      wire.oauth_error_json(400, "invalid_scope", "invalid scope", False)
    InvalidTargetParam ->
      wire.oauth_error_json(
        400,
        "invalid_target",
        "invalid target resource",
        False,
      )
  }
}

fn auth_param_error_for_browser(
  deps: Deps,
  err_kind: AuthParamError,
  verified_target: Option(AuthorizationRedirectTarget),
  initial_directive: CookieDirectives,
  had_session_cookie: Bool,
) -> Response(String) {
  let redirect_with = fn(
    code: types.AuthorizationRedirectErrorCode,
    desc: String,
    fallback: fn() -> Response(String),
  ) {
    case verified_target {
      None -> fallback()
      Some(target) -> {
        let code_str = types.redirect_error_code_to_string(code)
        let url =
          wire.build_error_redirect_url(
            target.redirect_uri,
            code_str,
            Some(desc),
            target.state,
            target.issuer,
          )
        wire.redirect_303(url)
        |> wire.apply_cookie_directives(
          initial_directive,
          deps.config,
          None,
          had_session_cookie,
        )
      }
    }
  }
  case err_kind {
    NonRedirectableInvalidRequest(_) -> direct_auth_param_error(err_kind)
    RedirectableInvalidRequest(desc) ->
      redirect_with(types.RedirectInvalidRequest, desc, fn() {
        direct_auth_param_error(err_kind)
      })
    UnsupportedResponseTypeParam ->
      redirect_with(
        types.RedirectUnsupportedResponseType,
        "unsupported response_type",
        fn() { direct_auth_param_error(err_kind) },
      )
    InvalidScopeParam ->
      redirect_with(types.RedirectInvalidScope, "invalid scope", fn() {
        direct_auth_param_error(err_kind)
      })
    InvalidTargetParam ->
      redirect_with(
        types.RedirectInvalidRequest,
        "invalid target resource",
        fn() { direct_auth_param_error(err_kind) },
      )
  }
}

fn client_auth_error_response(
  deps: Deps,
  err: client_auth.ClientAuthParseError,
) -> Response(String) {
  types.dummy_client_secret_check(deps)
  case err {
    client_auth.InvalidBasicHeader ->
      wire.oauth_error_json(
        401,
        "invalid_client",
        "client authentication failed",
        True,
      )
    client_auth.DualClientCredentials ->
      wire.oauth_error_json(
        400,
        "invalid_request",
        "multiple client authentication methods provided",
        False,
      )
    client_auth.MissingOrInvalidClientId ->
      wire.oauth_error_json(
        400,
        "invalid_request",
        "client_id is required and must be valid",
        False,
      )
  }
}

fn mapped_error_response(
  err: UsecaseError,
  endpoint: EndpointContext,
  include_basic_www_auth: Bool,
) -> Response(String) {
  let mapped = error_mapping.map_usecase_error(err, endpoint)
  wire.oauth_error_json(
    mapped.http_status,
    mapped.oauth_code_string,
    mapped.safe_description,
    include_basic_www_auth,
  )
}

fn redirect_error_http_status(
  code: types.AuthorizationRedirectErrorCode,
) -> Int {
  case code {
    types.RedirectTemporarilyUnavailable -> 503
    types.RedirectServerError -> 500
    types.RedirectLoginRequired -> 401
    types.RedirectAccessDenied -> 403
    types.RedirectInvalidRequest
    | types.RedirectInvalidScope
    | types.RedirectUnsupportedResponseType -> 400
  }
}

fn browser_error_to_http(
  deps: Deps,
  browser_err: BrowserErrorResponse,
  initial_cookies: CookieDirectives,
  flow_cookie_ctx: Option(#(AuthFlowId, Bool)),
  had_session_cookie: Bool,
  prefer_json: Bool,
) -> Response(String) {
  case browser_err {
    RenderDirectError(mapped:, cookies:) -> {
      let merged =
        wire.merge_sequential_cookie_directives(initial_cookies, cookies)
      wire.oauth_error_json(
        mapped.http_status,
        mapped.oauth_code_string,
        mapped.safe_description,
        False,
      )
      |> wire.apply_cookie_directives(
        merged,
        deps.config,
        flow_cookie_ctx,
        had_session_cookie,
      )
    }
    RedirectErrorToClient(
      redirect_uri:,
      error:,
      error_string:,
      state:,
      issuer:,
      safe_description:,
      cookies:,
    ) -> {
      let url =
        wire.build_error_redirect_url(
          redirect_uri,
          error_string,
          Some(safe_description),
          state,
          issuer,
        )
      let merged =
        wire.merge_sequential_cookie_directives(initial_cookies, cookies)
      let resp = case prefer_json {
        True ->
          wire.json_response(
            redirect_error_http_status(error),
            json.object([
              #("error", json.string(error_string)),
              #("error_description", json.string(safe_description)),
              #("redirect_to", json.string(url)),
            ]),
          )
          |> wire.with_no_store
        False -> wire.redirect_303(url)
      }
      wire.apply_cookie_directives(
        resp,
        merged,
        deps.config,
        flow_cookie_ctx,
        had_session_cookie,
      )
    }
  }
}

fn build_code_redirect_url(
  redirect_uri: mikoshi_kernel.RedirectUri,
  code: credential.AuthorizationCode,
  state: Option(String),
  issuer: IssuerUri,
) -> String {
  let base = mikoshi_kernel.redirect_uri_to_string(redirect_uri)
  let base_params = [
    #("code", credential.authorization_code_to_string(code)),
    #("iss", mikoshi_kernel.issuer_uri_to_string(issuer)),
  ]
  let params = case state {
    Some(s) -> [
      #("code", credential.authorization_code_to_string(code)),
      #("state", s),
      #("iss", mikoshi_kernel.issuer_uri_to_string(issuer)),
    ]
    None -> base_params
  }
  wire.append_query_params(base, params)
}

fn unwrap_unique(params: ParsedParams, key: String) -> Option(String) {
  case wire.get_unique_param(params, key) {
    Ok(val) -> val
    Error(Nil) -> None
  }
}
