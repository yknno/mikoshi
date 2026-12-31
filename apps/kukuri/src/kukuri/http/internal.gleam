import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode.{type Decoder}
import gleam/http.{type Method, Get, Post}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/json.{type Json}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import kagura
import kagura/backend.{type KaguraBackend}
import kagura/notifier.{type NotifierPort}
import kukuri/internal/http/wire
import kukuri/port/authn
import kukuri/usecase/admin_service
import kukuri/usecase/authorize_service
import kukuri/usecase/error_mapping.{AdminEndpoint}
import kukuri/usecase/types.{type Deps, type UsecaseError}
import kukuri_client.{type Client}
import kukuri_grant/grant
import kukuri_keyring.{type KeyRecord}
import kukuri_session
import mikoshi_contracts.{type ClaimMaterial, type ClaimValue}
import mikoshi_kernel.{
  type BackChannelLogoutUri, type ClientId, type IssuerUri, type KeyId,
  type RedirectUri, type ResourceUri, type Scope, type Timestamp,
}
import mikoshi_kernel/credential

pub const default_max_body_bytes = 16_384

const min_max_body_bytes = 256

const max_allowed_body_bytes = 65_536

const min_bearer_token_bytes = 32

const max_bearer_token_bytes = 256

const max_presented_bearer_bytes = 512

const max_auth_header_bytes = 1024

const max_content_type_header_bytes = 256

const max_pg_int4 = 2_147_483_647

const max_timestamp_unix_seconds = 253_402_300_799

const max_identifier_bytes = 256

const max_secret_id_bytes = 128

const max_assertion_bytes = 8192

const max_reason_bytes = 512

const max_amr_items = 32

const max_amr_item_bytes = 128

const max_acr_bytes = 256

const max_list_items = 64

const max_uri_bytes = 2048

const max_scope_bytes = 256

const max_claim_depth = 8

const max_claim_nodes = 256

const max_claim_key_bytes = 128

const max_claim_string_bytes = 4096

const dummy_bearer_payload = "kukuri-internal-dummy-bearer-0123456789abcdef"

/// Authorization scopes enforced on `kukuri/http/internal` routes.
pub type InternalScope {
  LoginCompletionScope
  AdminControlScope
}

/// Controls which `ExternalLoginSubmission` variant `POST /internal/login/complete`
/// accepts, preventing cross-mode downgrade between signed assertions and direct calls.
/// Note: `POST /internal/login/extend` and `POST /internal/login/cancel` are
/// authorized by `LoginCompletionScope` in both modes for S2S lifecycle control
/// of cross-origin `login_ui_url` backends; neither accepts login assertions nor
/// discloses client `redirect_uri` or `state` (`cancel` returns only an opaque verifier).
pub type LoginSubmissionMode {
  SignedAssertionOnly
  TrustedDirectOnly
}

pub type InternalAuthError {
  MissingCredentials
  InvalidCredentials
  InsufficientScope
}

pub type BearerCredential {
  BearerCredential(token: String, scopes: List(InternalScope))
}

pub type InternalConfigError {
  EmptyCredentials
  InvalidBearerToken
  EmptyCredentialScopes
  DuplicateBearerToken
  InvalidMaxBodyBytes(Int)
}

/// Validated configuration for the pure `gleam_http` internal/admin handler.
pub opaque type InternalConfig {
  InternalConfig(
    issuer: IssuerUri,
    login_submission_mode: LoginSubmissionMode,
    max_body_bytes: Int,
    authenticate: fn(Deps, Request(String)) ->
      Result(List(InternalScope), InternalAuthError),
    kagura_admin: Option(#(KaguraBackend, NotifierPort)),
  )
}

/// Builds an `InternalConfig` authenticating callers with scoped Bearer tokens
/// using the default body limit (`16_384` bytes).
pub fn new_bearer_config(
  issuer issuer: IssuerUri,
  login_submission_mode login_submission_mode: LoginSubmissionMode,
  credentials credentials: List(BearerCredential),
) -> Result(InternalConfig, InternalConfigError) {
  new_bearer_config_with_limits(
    issuer: issuer,
    login_submission_mode: login_submission_mode,
    credentials: credentials,
    max_body_bytes: default_max_body_bytes,
  )
}

/// Builds an `InternalConfig` authenticating callers with scoped Bearer tokens
/// and an explicit JSON body limit (`256..65_536` bytes).
pub fn new_bearer_config_with_limits(
  issuer issuer: IssuerUri,
  login_submission_mode login_submission_mode: LoginSubmissionMode,
  credentials credentials: List(BearerCredential),
  max_body_bytes max_body_bytes: Int,
) -> Result(InternalConfig, InternalConfigError) {
  use _ <- result.try(validate_max_body_bytes(max_body_bytes))
  use _ <- result.try(case credentials {
    [] -> Error(EmptyCredentials)
    _ -> Ok(Nil)
  })
  use _ <- result.try(list.try_each(credentials, validate_bearer_credential))
  use _ <- result.try(reject_duplicate_bearer_tokens(credentials))
  let authenticator = fn(deps: Deps, req: Request(String)) {
    authenticate_bearer(deps, req, credentials)
  }
  Ok(InternalConfig(
    issuer: issuer,
    login_submission_mode: login_submission_mode,
    max_body_bytes: max_body_bytes,
    authenticate: authenticator,
    kagura_admin: None,
  ))
}

/// Builds an `InternalConfig` with a caller-supplied authenticator (e.g. mTLS
/// identity extraction or custom token verification).
pub fn new_config_with_authenticator(
  issuer issuer: IssuerUri,
  login_submission_mode login_submission_mode: LoginSubmissionMode,
  max_body_bytes max_body_bytes: Int,
  authenticate authenticate: fn(Deps, Request(String)) ->
    Result(List(InternalScope), InternalAuthError),
) -> Result(InternalConfig, InternalConfigError) {
  use _ <- result.try(validate_max_body_bytes(max_body_bytes))
  Ok(InternalConfig(
    issuer: issuer,
    login_submission_mode: login_submission_mode,
    max_body_bytes: max_body_bytes,
    authenticate: authenticate,
    kagura_admin: None,
  ))
}

/// Enables `AdminControlScope`-protected `/internal/queue/*` endpoints backed
/// by `backend` and `notifier`.
pub fn with_kagura_admin(
  config: InternalConfig,
  backend: KaguraBackend,
  notifier: NotifierPort,
) -> InternalConfig {
  InternalConfig(..config, kagura_admin: Some(#(backend, notifier)))
}

fn validate_max_body_bytes(
  max_body_bytes: Int,
) -> Result(Nil, InternalConfigError) {
  case
    max_body_bytes >= min_max_body_bytes
    && max_body_bytes <= max_allowed_body_bytes
  {
    True -> Ok(Nil)
    False -> Error(InvalidMaxBodyBytes(max_body_bytes))
  }
}

fn validate_bearer_credential(
  cred: BearerCredential,
) -> Result(Nil, InternalConfigError) {
  let bytes = <<cred.token:utf8>>
  let size = bit_array.byte_size(bytes)
  use _ <- result.try(
    case
      size >= min_bearer_token_bytes
      && size <= max_bearer_token_bytes
      && wire.is_non_ws_vchar_bytes(bytes)
    {
      True -> Ok(Nil)
      False -> Error(InvalidBearerToken)
    },
  )
  case cred.scopes {
    [] -> Error(EmptyCredentialScopes)
    _ -> Ok(Nil)
  }
}

fn reject_duplicate_bearer_tokens(
  credentials: List(BearerCredential),
) -> Result(Nil, InternalConfigError) {
  case credentials {
    [] -> Ok(Nil)
    [head, ..rest] ->
      case list.any(rest, fn(other) { other.token == head.token }) {
        True -> Error(DuplicateBearerToken)
        False -> reject_duplicate_bearer_tokens(rest)
      }
  }
}

fn authenticate_bearer(
  deps: Deps,
  req: Request(String),
  credentials: List(BearerCredential),
) -> Result(List(InternalScope), InternalAuthError) {
  let candidate_res = case wire.get_single_header(req, "authorization") {
    Error(Nil) -> Error(InvalidCredentials)
    Ok(None) -> Error(MissingCredentials)
    Ok(Some(header)) ->
      parse_bearer_header(header) |> result.replace_error(InvalidCredentials)
  }
  let subject_hash = case candidate_res {
    Ok(presented_token) -> deps.crypto.sha256_hash(<<presented_token:utf8>>)
    Error(_) -> deps.crypto.sha256_hash(<<dummy_bearer_payload:utf8>>)
  }
  let match_opt =
    list.fold(credentials, None, fn(acc, cred) {
      let expected_hash = deps.crypto.sha256_hash(<<cred.token:utf8>>)
      let eq = deps.crypto.hash_equal(subject_hash, expected_hash)
      case eq, acc {
        True, None -> Some(cred.scopes)
        _, _ -> acc
      }
    })
  case candidate_res, match_opt {
    Ok(_), Some(scopes) -> Ok(scopes)
    Ok(_), None -> Error(InvalidCredentials)
    Error(err), _ -> Error(err)
  }
}

fn parse_bearer_header(header: String) -> Result(String, Nil) {
  case bit_array.byte_size(<<header:utf8>>) <= max_auth_header_bytes {
    False -> Error(Nil)
    True -> {
      let trimmed = wire.trim_http_ows(header)
      case string.split_once(trimmed, " ") {
        Ok(#(scheme, rest)) ->
          case string.lowercase(scheme) == "bearer" {
            False -> Error(Nil)
            True -> {
              let bytes = <<rest:utf8>>
              let size = bit_array.byte_size(bytes)
              case
                size > 0
                && size <= max_presented_bearer_bytes
                && wire.is_non_ws_vchar_bytes(bytes)
              {
                True -> Ok(rest)
                False -> Error(Nil)
              }
            }
          }
        Error(Nil) -> Error(Nil)
      }
    }
  }
}

/// Pure `gleam_http` handler for the internal/admin role (`kukuri/http/internal`).
pub fn handle(
  deps: Deps,
  http_config: InternalConfig,
  req: Request(String),
) -> Response(String) {
  case http_config.issuer == deps.config.issuer {
    False -> error_json(500, "server_error", "server configuration error")
    True ->
      case http_config.authenticate(deps, req) {
        Error(MissingCredentials) | Error(InvalidCredentials) ->
          unauthorized_response()
        Error(InsufficientScope) -> insufficient_scope_response()
        Ok(scopes) ->
          case wire.strict_path_segments(req.path) {
            Error(Nil) -> not_found_or_forbidden(scopes)
            Ok(segments) -> {
              let prefix = wire.issuer_path_segments(deps.config.issuer)
              case wire.strip_prefix_segments(segments, prefix) {
                Error(Nil) -> not_found_or_forbidden(scopes)
                Ok(rel) -> dispatch(deps, http_config, req, scopes, rel)
              }
            }
          }
      }
  }
}

fn not_found_or_forbidden(scopes: List(InternalScope)) -> Response(String) {
  case list.contains(scopes, AdminControlScope) {
    True -> wire.not_found_json() |> wire.with_no_store
    False -> insufficient_scope_response()
  }
}

fn dispatch(
  deps: Deps,
  http_config: InternalConfig,
  req: Request(String),
  scopes: List(InternalScope),
  rel: List(String),
) -> Response(String) {
  case rel {
    ["internal", "login", "complete"] ->
      route_post(http_config, req, scopes, LoginCompletionScope, fn(obj) {
        handle_complete_login(deps, http_config, obj)
      })
    ["internal", "login", "extend"] ->
      route_post(http_config, req, scopes, LoginCompletionScope, fn(obj) {
        handle_extend_login(deps, obj)
      })
    ["internal", "login", "cancel"] ->
      route_post(http_config, req, scopes, LoginCompletionScope, fn(obj) {
        handle_cancel_login(deps, obj)
      })
    ["internal", "keyring"] ->
      route_get(req, scopes, AdminControlScope, fn() {
        handle_get_keyring(deps, req)
      })
    ["internal", "keyring", "init"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_keyring_init(deps, obj)
      })
    ["internal", "keyring", "keys"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_keyring_add_key(deps, obj)
      })
    ["internal", "keyring", "promote"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_keyring_promote(deps, obj)
      })
    ["internal", "keyring", "retire"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_keyring_retire(deps, obj)
      })
    ["internal", "keyring", "revoke"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_keyring_revoke(deps, obj)
      })
    ["internal", "clients"] ->
      route_get(req, scopes, AdminControlScope, fn() {
        handle_get_client(deps, req)
      })
    ["internal", "clients", "public"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_register_public_client(deps, obj)
      })
    ["internal", "clients", "confidential"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_register_confidential_client(deps, obj)
      })
    ["internal", "clients", "metadata"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_update_client_metadata(deps, obj)
      })
    ["internal", "clients", "secrets", "rotate"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_rotate_client_secret(deps, obj)
      })
    ["internal", "clients", "secrets", "replace"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_replace_client_secret(deps, obj)
      })
    ["internal", "clients", "secrets", "complete"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_complete_client_secret_rotation(deps, obj)
      })
    ["internal", "clients", "secrets", "cancel"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_cancel_client_secret_rotation(deps, obj)
      })
    ["internal", "sessions", "terminate"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_terminate_session(deps, obj)
      })
    ["internal", "consents", "revoke"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_revoke_consent(deps, obj)
      })
    ["internal", "subjects", "withdraw"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        handle_withdraw_subject(deps, obj)
      })
    ["internal", "queue", "health"] ->
      route_get(req, scopes, AdminControlScope, fn() {
        require_kagura_admin(http_config, fn(backend, _notifier) {
          handle_queue_health(deps, backend, req)
        })
      })
    ["internal", "queue", "dlq"] ->
      route_get(req, scopes, AdminControlScope, fn() {
        require_kagura_admin(http_config, fn(backend, _notifier) {
          handle_queue_dlq_list(backend, req)
        })
      })
    ["internal", "queue", "dlq", "replay"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        require_kagura_admin(http_config, fn(backend, notifier) {
          handle_queue_dlq_replay(deps, backend, notifier, obj)
        })
      })
    ["internal", "queue", "dlq", "discard"] ->
      route_post(http_config, req, scopes, AdminControlScope, fn(obj) {
        require_kagura_admin(http_config, fn(backend, _notifier) {
          handle_queue_dlq_discard(backend, obj)
        })
      })
    _ -> not_found_or_forbidden(scopes)
  }
}

fn route_get(
  req: Request(String),
  scopes: List(InternalScope),
  required_scope: InternalScope,
  run: fn() -> Response(String),
) -> Response(String) {
  use _ <- require_scope(scopes, required_scope)
  use _ <- require_method(req, Get, "GET")
  case req.body == "" {
    False ->
      error_json(400, "invalid_request", "GET request must not include a body")
    True -> run()
  }
}

fn route_post(
  http_config: InternalConfig,
  req: Request(String),
  scopes: List(InternalScope),
  required_scope: InternalScope,
  run: fn(Dict(String, Dynamic)) -> Response(String),
) -> Response(String) {
  use _ <- require_scope(scopes, required_scope)
  use _ <- require_method(req, Post, "POST")
  case req.query {
    Some(q) if q != "" ->
      error_json(
        400,
        "invalid_request",
        "POST request must not include query parameters",
      )
    _ ->
      case parse_json_object_body(req, http_config.max_body_bytes) {
        Error(resp) -> resp
        Ok(obj) -> run(obj)
      }
  }
}

fn require_method(
  req: Request(String),
  expected: Method,
  allowed_header: String,
  next: fn(Nil) -> Response(String),
) -> Response(String) {
  case req.method == expected {
    True -> next(Nil)
    False -> wire.method_not_allowed(allowed_header) |> wire.with_no_store
  }
}

fn require_scope(
  scopes: List(InternalScope),
  required_scope: InternalScope,
  next: fn(Nil) -> Response(String),
) -> Response(String) {
  case list.contains(scopes, required_scope) {
    True -> next(Nil)
    False -> insufficient_scope_response()
  }
}

fn unauthorized_response() -> Response(String) {
  error_json(401, "unauthorized", "internal authentication failed")
  |> response.set_header("www-authenticate", "Bearer realm=\"kukuri-internal\"")
}

fn insufficient_scope_response() -> Response(String) {
  error_json(403, "insufficient_scope", "caller lacks required internal scope")
  |> response.set_header(
    "www-authenticate",
    "Bearer realm=\"kukuri-internal\", error=\"insufficient_scope\"",
  )
}

fn parse_json_object_body(
  req: Request(String),
  max_body_bytes: Int,
) -> Result(Dict(String, Dynamic), Response(String)) {
  case bit_array.byte_size(<<req.body:utf8>>) > max_body_bytes {
    True -> Error(wire.payload_too_large_json() |> wire.with_no_store)
    False ->
      case wire.get_single_header(req, "content-type") {
        Ok(Some(ct)) ->
          case
            bit_array.byte_size(<<ct:utf8>>) <= max_content_type_header_bytes
          {
            False ->
              Error(error_json(
                400,
                "invalid_request",
                "content-type must be application/json",
              ))
            True ->
              case wire.parse_media_type(ct) {
                Ok("application/json") ->
                  case
                    json.parse(
                      from: req.body,
                      using: decode.dict(decode.string, decode.dynamic),
                    )
                  {
                    Ok(obj) -> Ok(obj)
                    Error(_) ->
                      Error(error_json(
                        400,
                        "invalid_request",
                        "request body must be a valid JSON object",
                      ))
                  }
                _ ->
                  Error(error_json(
                    400,
                    "invalid_request",
                    "content-type must be application/json",
                  ))
              }
          }
        _ ->
          Error(error_json(
            400,
            "invalid_request",
            "content-type must be application/json",
          ))
      }
  }
}

// ---------------------------------------------------------------------------
// POST /internal/login/complete
// ---------------------------------------------------------------------------

fn handle_complete_login(
  deps: Deps,
  http_config: InternalConfig,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use raw_flow_id <- try_resp(require_string_field(obj, "flow_id"))
  use auth_flow_id <- try_resp(parse_auth_flow_id(raw_flow_id))
  use submission <- try_resp(case http_config.login_submission_mode {
    SignedAssertionOnly -> parse_signed_assertion_submission(obj)
    TrustedDirectOnly -> parse_trusted_direct_submission(obj)
  })
  case
    authorize_service.complete_external_login(deps, auth_flow_id, submission)
  {
    Error(err) -> admin_error_response(err)
    Ok(done) ->
      ok_json(
        200,
        json.object([
          #("flow_id", json.string(raw_flow_id)),
          #(
            "verifier",
            json.string(credential.login_verifier_to_string(done.verifier)),
          ),
        ]),
      )
  }
}

// ---------------------------------------------------------------------------
// POST /internal/login/extend & POST /internal/login/cancel
// ---------------------------------------------------------------------------

/// Extends an active external login flow for cross-origin `login_ui_url` backends.
/// Authorized by `LoginCompletionScope` in both `LoginSubmissionMode` variants.
fn handle_extend_login(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["flow_id"]))
  use raw_flow_id <- try_resp(require_string_field(obj, "flow_id"))
  use auth_flow_id <- try_resp(parse_auth_flow_id(raw_flow_id))
  case authorize_service.extend_external_login_ttl(deps, auth_flow_id) {
    Error(err) -> admin_error_response(err)
    Ok(ext) ->
      ok_json(
        200,
        json.object([
          #("flow_id", json.string(raw_flow_id)),
          #(
            "expires_at",
            json.int(mikoshi_kernel.timestamp_to_unix_seconds(ext.expires_at)),
          ),
          #("remaining_seconds", json.int(ext.remaining_seconds)),
        ]),
      )
  }
}

/// Arms a one-time cancel verifier for cross-origin `login_ui_url` backends so
/// the browser returns through `GET /oauth/login/callback?verifier=...` on the
/// issuer origin to clear `__Host-kukuri_flow_<id>` before redirecting to the RP.
/// Authorized by `LoginCompletionScope` in both `LoginSubmissionMode` variants;
/// never returns `redirect_uri` or `state` over S2S.
fn handle_cancel_login(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["flow_id"]))
  use raw_flow_id <- try_resp(require_string_field(obj, "flow_id"))
  use auth_flow_id <- try_resp(parse_auth_flow_id(raw_flow_id))
  case authorize_service.cancel_external_login(deps, auth_flow_id) {
    Error(err) -> admin_error_response(err)
    Ok(done) ->
      ok_json(
        200,
        json.object([
          #("flow_id", json.string(raw_flow_id)),
          #(
            "verifier",
            json.string(credential.login_verifier_to_string(done.verifier)),
          ),
        ]),
      )
  }
}

fn parse_signed_assertion_submission(
  obj: Dict(String, Dynamic),
) -> Result(authn.ExternalLoginSubmission, Response(String)) {
  use _ <- result.try(reject_unknown_fields(obj, ["flow_id", "assertion"]))
  use assertion <- result.try(require_string_field(obj, "assertion"))
  case
    wire.is_valid_vschar_bounded(assertion, max_assertion_bytes)
    && !wire.invalid_utf8_or_whitespace(assertion)
  {
    True -> Ok(authn.SignedLoginAssertion(assertion: assertion))
    False ->
      Error(error_json(400, "invalid_request", "invalid login assertion"))
  }
}

fn parse_trusted_direct_submission(
  obj: Dict(String, Dynamic),
) -> Result(authn.ExternalLoginSubmission, Response(String)) {
  use _ <- result.try(
    reject_unknown_fields(obj, [
      "flow_id",
      "subject",
      "authenticated_at",
      "amr",
      "acr",
      "claim_material",
    ]),
  )
  use raw_subject <- result.try(require_string_field(obj, "subject"))
  use subject <- result.try(parse_subject(raw_subject))
  use auth_ts_int <- result.try(require_int_field(obj, "authenticated_at"))
  use authenticated_at <- result.try(parse_timestamp(auth_ts_int))
  use amr <- result.try(parse_amr_field(obj))
  use acr <- result.try(parse_optional_acr_field(obj))
  use claim_material <- result.try(parse_optional_claim_material(obj))
  Ok(authn.TrustedDirectLogin(
    subject: subject,
    authenticated_at: authenticated_at,
    amr: amr,
    acr: acr,
    claim_material: claim_material,
  ))
}

fn parse_amr_field(
  obj: Dict(String, Dynamic),
) -> Result(List(String), Response(String)) {
  use raw_items <- result.try(require_string_list_field(obj, "amr"))
  case list.length(raw_items) <= max_amr_items {
    False -> Error(error_json(400, "invalid_request", "too many amr entries"))
    True ->
      list.try_each(raw_items, fn(item) {
        case
          wire.is_valid_non_control_utf8_bounded(item, max_amr_item_bytes)
          && string.trim(item) == item
        {
          True -> Ok(Nil)
          False ->
            Error(error_json(400, "invalid_request", "invalid amr entry"))
        }
      })
      |> result.replace(raw_items)
  }
}

fn parse_optional_acr_field(
  obj: Dict(String, Dynamic),
) -> Result(Option(String), Response(String)) {
  use opt <- result.try(optional_string_field(obj, "acr"))
  case opt {
    None -> Ok(None)
    Some(value) ->
      case
        wire.is_valid_non_control_utf8_bounded(value, max_acr_bytes)
        && string.trim(value) == value
      {
        True -> Ok(Some(value))
        False -> Error(error_json(400, "invalid_request", "invalid acr value"))
      }
  }
}

fn parse_optional_claim_material(
  obj: Dict(String, Dynamic),
) -> Result(ClaimMaterial, Response(String)) {
  case dict.get(obj, "claim_material") {
    Error(Nil) ->
      mikoshi_contracts.new_claim_material(1, dict.new())
      |> result.replace_error(error_json(
        500,
        "server_error",
        "internal server error",
      ))
    Ok(raw_mat) ->
      case
        decode.run(
          raw_mat,
          decode.optional(decode.dict(decode.string, decode.dynamic)),
        )
      {
        Error(_) ->
          Error(error_json(400, "invalid_request", "invalid claim_material"))
        Ok(None) ->
          mikoshi_contracts.new_claim_material(1, dict.new())
          |> result.replace_error(error_json(
            500,
            "server_error",
            "internal server error",
          ))
        Ok(Some(mat_obj)) -> {
          use _ <- result.try(
            reject_unknown_fields(mat_obj, ["schema_version", "claims"]),
          )
          use schema_version <- result.try(require_int_field(
            mat_obj,
            "schema_version",
          ))
          use _ <- result.try(
            case schema_version >= 1 && schema_version <= max_pg_int4 {
              True -> Ok(Nil)
              False ->
                Error(error_json(
                  400,
                  "invalid_request",
                  "invalid claim_material.schema_version",
                ))
            },
          )
          use raw_claims <- result.try(case dict.get(mat_obj, "claims") {
            Ok(v) ->
              decode.run(v, decode.dict(decode.string, claim_value_decoder()))
              |> result.replace_error(error_json(
                400,
                "invalid_request",
                "invalid claim_material.claims",
              ))
            Error(Nil) ->
              Error(error_json(
                400,
                "invalid_request",
                "claim_material.claims is required",
              ))
          })
          use _ <- result.try(
            validate_claim_dict(raw_claims, 1, max_claim_nodes)
            |> result.map_error(fn(msg) {
              error_json(400, "invalid_request", msg)
            }),
          )
          mikoshi_contracts.new_claim_material(schema_version, raw_claims)
          |> result.replace_error(error_json(
            400,
            "invalid_request",
            "invalid claim_material",
          ))
        }
      }
  }
}

/// Decodes JSON values to `ClaimValue`, checking `decode.int` before
/// `decode.float` so integer and floating-point claims preserve exact variants.
fn claim_value_decoder() -> Decoder(ClaimValue) {
  use <- decode.recursive
  let inner =
    decode.one_of(decode.map(decode.bool, mikoshi_contracts.BoolClaim), [
      decode.map(decode.int, mikoshi_contracts.IntClaim),
      decode.map(decode.float, mikoshi_contracts.FloatClaim),
      decode.map(decode.string, mikoshi_contracts.StringClaim),
      decode.map(
        decode.list(claim_value_decoder()),
        mikoshi_contracts.ListClaim,
      ),
      decode.map(
        decode.dict(decode.string, claim_value_decoder()),
        mikoshi_contracts.ObjectClaim,
      ),
    ])
  decode.optional(inner)
  |> decode.map(option.unwrap(_, mikoshi_contracts.NullClaim))
}

fn validate_claim_dict(
  claims: Dict(String, ClaimValue),
  depth: Int,
  remaining_nodes: Int,
) -> Result(Int, String) {
  case depth > max_claim_depth {
    True -> Error("claim_material exceeds maximum nesting depth")
    False ->
      dict.to_list(claims)
      |> list.try_fold(remaining_nodes, fn(rem, entry) {
        let #(key, value) = entry
        case
          wire.is_valid_non_control_utf8_bounded(key, max_claim_key_bytes)
          && string.trim(key) == key
        {
          False -> Error("invalid claim key")
          True -> validate_claim_value(value, depth, rem - 1)
        }
      })
  }
}

fn validate_claim_value(
  value: ClaimValue,
  depth: Int,
  remaining_nodes: Int,
) -> Result(Int, String) {
  case remaining_nodes < 0 {
    True -> Error("claim_material exceeds maximum node count")
    False ->
      case value {
        mikoshi_contracts.StringClaim(s) ->
          case is_valid_claim_string_utf8(<<s:utf8>>) {
            False -> Error("claim string contains invalid control characters")
            True ->
              case bit_array.byte_size(<<s:utf8>>) <= max_claim_string_bytes {
                True -> Ok(remaining_nodes)
                False -> Error("claim string exceeds maximum length")
              }
          }
        mikoshi_contracts.IntClaim(_)
        | mikoshi_contracts.FloatClaim(_)
        | mikoshi_contracts.BoolClaim(_)
        | mikoshi_contracts.NullClaim -> Ok(remaining_nodes)
        mikoshi_contracts.ListClaim(items) ->
          case depth + 1 > max_claim_depth {
            True -> Error("claim_material exceeds maximum nesting depth")
            False ->
              list.try_fold(items, remaining_nodes, fn(rem, item) {
                validate_claim_value(item, depth + 1, rem - 1)
              })
          }
        mikoshi_contracts.ObjectClaim(nested) ->
          validate_claim_dict(nested, depth + 1, remaining_nodes)
      }
  }
}

// ---------------------------------------------------------------------------
// Keyring endpoints
// ---------------------------------------------------------------------------

fn handle_get_keyring(deps: Deps, req: Request(String)) -> Response(String) {
  case req.query {
    Some(q) if q != "" ->
      error_json(400, "invalid_request", "unexpected query parameters")
    _ ->
      case admin_service.keyring_status(deps) {
        Error(err) -> admin_error_response(err)
        Ok(#(active_kid, records)) ->
          ok_json(
            200,
            json.object([
              #(
                "active_signing_key_id",
                json.string(mikoshi_kernel.key_id_to_string(active_kid)),
              ),
              #("keys", json.array(records, encode_key_record)),
            ]),
          )
      }
  }
}

fn handle_keyring_init(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["key_id"]))
  use raw_kid <- try_resp(require_string_field(obj, "key_id"))
  use key_id <- try_resp(parse_key_id(raw_kid))
  case admin_service.init_signing_key(deps, key_id) {
    Error(err) -> admin_error_response(err)
    Ok(Nil) ->
      ok_json(
        201,
        json.object([
          #("key_id", json.string(raw_kid)),
          #("status", json.string("active_signing")),
        ]),
      )
  }
}

fn handle_keyring_add_key(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["key_id"]))
  use raw_kid <- try_resp(require_string_field(obj, "key_id"))
  use key_id <- try_resp(parse_key_id(raw_kid))
  case admin_service.add_publish_only_key(deps, key_id) {
    Error(err) -> admin_error_response(err)
    Ok(Nil) ->
      ok_json(
        201,
        json.object([
          #("key_id", json.string(raw_kid)),
          #("status", json.string("publish_only")),
        ]),
      )
  }
}

fn handle_keyring_promote(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["key_id"]))
  use raw_kid <- try_resp(require_string_field(obj, "key_id"))
  use key_id <- try_resp(parse_key_id(raw_kid))
  case admin_service.promote_key(deps, key_id) {
    Error(err) -> admin_error_response(err)
    Ok(Nil) ->
      ok_json(
        200,
        json.object([
          #("key_id", json.string(raw_kid)),
          #("status", json.string("active_signing")),
        ]),
      )
  }
}

fn handle_keyring_retire(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["key_id", "retain_until"]))
  use raw_kid <- try_resp(require_string_field(obj, "key_id"))
  use key_id <- try_resp(parse_key_id(raw_kid))
  use retain_int <- try_resp(require_int_field(obj, "retain_until"))
  use retain_until <- try_resp(parse_timestamp(retain_int))
  case admin_service.retire_key(deps, key_id, retain_until) {
    Error(err) -> admin_error_response(err)
    Ok(Nil) ->
      ok_json(
        200,
        json.object([
          #("key_id", json.string(raw_kid)),
          #("status", json.string("retired")),
          #("retain_until", json.int(retain_int)),
        ]),
      )
  }
}

fn handle_keyring_revoke(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["key_id", "reason"]))
  use raw_kid <- try_resp(require_string_field(obj, "key_id"))
  use key_id <- try_resp(parse_key_id(raw_kid))
  use reason <- try_resp(require_string_field(obj, "reason"))
  case
    wire.is_valid_non_control_utf8_bounded(reason, max_reason_bytes)
    && string.trim(reason) == reason
  {
    False -> error_json(400, "invalid_request", "invalid revocation reason")
    True ->
      case admin_service.revoke_key_compromised(deps, key_id, reason) {
        Error(err) -> admin_error_response(err)
        Ok(Nil) ->
          ok_json(
            200,
            json.object([
              #("key_id", json.string(raw_kid)),
              #("status", json.string("revoked_compromised")),
            ]),
          )
      }
  }
}

fn encode_key_record(record: KeyRecord) -> Json {
  let kid_json = json.string(mikoshi_kernel.key_id_to_string(record.id))
  let ts_json = fn(t: Timestamp) {
    json.int(mikoshi_kernel.timestamp_to_unix_seconds(t))
  }
  case record.status {
    kukuri_keyring.PublishOnly(published_at:) ->
      json.object([
        #("key_id", kid_json),
        #("status", json.string("publish_only")),
        #("published_at", ts_json(published_at)),
        #("activated_at", json.null()),
        #("retired_at", json.null()),
        #("retain_until", json.null()),
        #("revoked_at", json.null()),
        #("revocation_reason", json.null()),
      ])
    kukuri_keyring.ActiveSigning(published_at:, activated_at:) ->
      json.object([
        #("key_id", kid_json),
        #("status", json.string("active_signing")),
        #("published_at", ts_json(published_at)),
        #("activated_at", ts_json(activated_at)),
        #("retired_at", json.null()),
        #("retain_until", json.null()),
        #("revoked_at", json.null()),
        #("revocation_reason", json.null()),
      ])
    kukuri_keyring.Retired(
      published_at:,
      activated_at:,
      retired_at:,
      retain_until:,
    ) ->
      json.object([
        #("key_id", kid_json),
        #("status", json.string("retired")),
        #("published_at", ts_json(published_at)),
        #("activated_at", ts_json(activated_at)),
        #("retired_at", ts_json(retired_at)),
        #("retain_until", ts_json(retain_until)),
        #("revoked_at", json.null()),
        #("revocation_reason", json.null()),
      ])
    kukuri_keyring.RevokedCompromised(
      published_at:,
      activated_at:,
      retired_at:,
      retain_until:,
      revoked_at:,
      reason:,
    ) ->
      json.object([
        #("key_id", kid_json),
        #("status", json.string("revoked_compromised")),
        #("published_at", ts_json(published_at)),
        #("activated_at", json.nullable(activated_at, ts_json)),
        #("retired_at", json.nullable(retired_at, ts_json)),
        #("retain_until", json.nullable(retain_until, ts_json)),
        #("revoked_at", ts_json(revoked_at)),
        #("revocation_reason", json.string(reason)),
      ])
  }
}

// ---------------------------------------------------------------------------
// Client & secret endpoints
// ---------------------------------------------------------------------------

fn handle_get_client(deps: Deps, req: Request(String)) -> Response(String) {
  let raw_query = option.unwrap(req.query, "")
  use params <- try_resp(
    wire.parse_params(raw_query, wire.max_query_bytes)
    |> result.replace_error(error_json(
      400,
      "invalid_request",
      "invalid query string",
    )),
  )
  case list.any(params, fn(pair) { pair.0 != "client_id" }) {
    True -> error_json(400, "invalid_request", "unexpected query parameters")
    False ->
      case wire.get_multi_param(params, "client_id") {
        [] -> error_json(400, "invalid_request", "client_id is required")
        [raw_cid] -> {
          use client_id <- try_resp(parse_client_id(raw_cid))
          case admin_service.get_client(deps, client_id) {
            Error(err) -> admin_error_response(err)
            Ok(client) ->
              ok_json(200, json.object([#("client", encode_client(client))]))
          }
        }
        [_, _, ..] ->
          error_json(400, "invalid_request", "duplicate client_id parameter")
      }
  }
}

fn handle_register_public_client(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(
    reject_unknown_fields(obj, [
      "client_id",
      "redirect_uris",
      "allowed_scopes",
      "allowed_resources",
      "backchannel_logout_uri",
    ]),
  )
  use meta <- try_resp(parse_client_metadata(obj))
  case
    admin_service.register_public_client(
      deps: deps,
      id: meta.client_id,
      redirect_uris: meta.redirect_uris,
      allowed_scopes: meta.allowed_scopes,
      allowed_resources: meta.allowed_resources,
      backchannel_logout_uri: meta.backchannel_logout_uri,
    )
  {
    Error(err) -> admin_error_response(err)
    Ok(client) ->
      ok_json(201, json.object([#("client", encode_client(client))]))
  }
}

fn handle_register_confidential_client(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(
    reject_unknown_fields(obj, [
      "client_id",
      "redirect_uris",
      "allowed_scopes",
      "allowed_resources",
      "backchannel_logout_uri",
      "initial_secret_id",
    ]),
  )
  use meta <- try_resp(parse_client_metadata(obj))
  use secret_id <- try_resp(parse_secret_id_field(obj, "initial_secret_id"))
  case
    admin_service.register_confidential_client(
      deps: deps,
      id: meta.client_id,
      redirect_uris: meta.redirect_uris,
      allowed_scopes: meta.allowed_scopes,
      allowed_resources: meta.allowed_resources,
      backchannel_logout_uri: meta.backchannel_logout_uri,
      initial_secret_id: secret_id,
    )
  {
    Error(err) -> admin_error_response(err)
    Ok(#(client, issued)) ->
      ok_json(
        201,
        json.object([
          #("client", encode_client(client)),
          #("issued_secret", encode_issued_secret(issued)),
        ]),
      )
  }
}

fn handle_update_client_metadata(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(
    reject_unknown_fields(obj, [
      "client_id",
      "redirect_uris",
      "allowed_scopes",
      "allowed_resources",
      "backchannel_logout_uri",
    ]),
  )
  use meta <- try_resp(parse_client_metadata(obj))
  case
    admin_service.update_client_metadata(
      deps: deps,
      id: meta.client_id,
      redirect_uris: meta.redirect_uris,
      allowed_scopes: meta.allowed_scopes,
      allowed_resources: meta.allowed_resources,
      backchannel_logout_uri: meta.backchannel_logout_uri,
    )
  {
    Error(err) -> admin_error_response(err)
    Ok(client) ->
      ok_json(200, json.object([#("client", encode_client(client))]))
  }
}

fn handle_rotate_client_secret(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["client_id", "new_secret_id"]))
  use raw_cid <- try_resp(require_string_field(obj, "client_id"))
  use client_id <- try_resp(parse_client_id(raw_cid))
  use new_secret_id <- try_resp(parse_secret_id_field(obj, "new_secret_id"))
  case
    admin_service.start_client_secret_rotation(deps, client_id, new_secret_id)
  {
    Error(err) -> admin_error_response(err)
    Ok(issued) ->
      ok_json(
        200,
        json.object([
          #("client_id", json.string(raw_cid)),
          #("issued_secret", encode_issued_secret(issued)),
        ]),
      )
  }
}

fn handle_replace_client_secret(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["client_id", "new_secret_id"]))
  use raw_cid <- try_resp(require_string_field(obj, "client_id"))
  use client_id <- try_resp(parse_client_id(raw_cid))
  use new_secret_id <- try_resp(parse_secret_id_field(obj, "new_secret_id"))
  case
    admin_service.replace_client_secret_immediately(
      deps,
      client_id,
      new_secret_id,
    )
  {
    Error(err) -> admin_error_response(err)
    Ok(issued) ->
      ok_json(
        200,
        json.object([
          #("client_id", json.string(raw_cid)),
          #("issued_secret", encode_issued_secret(issued)),
        ]),
      )
  }
}

fn handle_complete_client_secret_rotation(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["client_id"]))
  use raw_cid <- try_resp(require_string_field(obj, "client_id"))
  use client_id <- try_resp(parse_client_id(raw_cid))
  case admin_service.complete_client_secret_rotation(deps, client_id) {
    Error(err) -> admin_error_response(err)
    Ok(Nil) ->
      ok_json(
        200,
        json.object([
          #("client_id", json.string(raw_cid)),
          #("status", json.string("single_secret")),
        ]),
      )
  }
}

fn handle_cancel_client_secret_rotation(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["client_id"]))
  use raw_cid <- try_resp(require_string_field(obj, "client_id"))
  use client_id <- try_resp(parse_client_id(raw_cid))
  case admin_service.cancel_client_secret_rotation(deps, client_id) {
    Error(err) -> admin_error_response(err)
    Ok(Nil) ->
      ok_json(
        200,
        json.object([
          #("client_id", json.string(raw_cid)),
          #("status", json.string("rotation_cancelled")),
        ]),
      )
  }
}

type ParsedClientMetadata {
  ParsedClientMetadata(
    client_id: ClientId,
    redirect_uris: List(RedirectUri),
    allowed_scopes: List(Scope),
    allowed_resources: List(ResourceUri),
    backchannel_logout_uri: Option(BackChannelLogoutUri),
  )
}

fn parse_client_metadata(
  obj: Dict(String, Dynamic),
) -> Result(ParsedClientMetadata, Response(String)) {
  use raw_cid <- result.try(require_string_field(obj, "client_id"))
  use client_id <- result.try(parse_client_id(raw_cid))
  use raw_redirects <- result.try(require_string_list_field(
    obj,
    "redirect_uris",
  ))
  use redirect_uris <- result.try(parse_redirect_uris(raw_redirects))
  use raw_scopes <- result.try(require_string_list_field(obj, "allowed_scopes"))
  use allowed_scopes <- result.try(parse_scopes(raw_scopes))
  use raw_resources <- result.try(optional_string_list_field(
    obj,
    "allowed_resources",
  ))
  use allowed_resources <- result.try(parse_resource_uris(raw_resources))
  use raw_bcl <- result.try(optional_string_field(obj, "backchannel_logout_uri"))
  use backchannel_logout_uri <- result.try(parse_optional_bcl_uri(raw_bcl))
  Ok(ParsedClientMetadata(
    client_id: client_id,
    redirect_uris: redirect_uris,
    allowed_scopes: allowed_scopes,
    allowed_resources: allowed_resources,
    backchannel_logout_uri: backchannel_logout_uri,
  ))
}

fn encode_issued_secret(issued: types.IssuedClientSecret) -> Json {
  json.object([
    #("secret_id", json.string(issued.secret_id)),
    #("client_secret", json.string(issued.raw_secret)),
  ])
}

/// Serializes client metadata without ever exposing `client_secret_hash` or raw secrets.
fn encode_client(client: Client) -> Json {
  let ts_json = fn(t: Timestamp) {
    json.int(mikoshi_kernel.timestamp_to_unix_seconds(t))
  }
  let base = [
    #(
      "client_id",
      json.string(
        mikoshi_kernel.client_id_to_string(kukuri_client.client_id(client)),
      ),
    ),
    #(
      "redirect_uris",
      json.array(kukuri_client.client_redirect_uris(client), fn(u) {
        json.string(mikoshi_kernel.redirect_uri_to_string(u))
      }),
    ),
    #(
      "allowed_scopes",
      json.array(kukuri_client.client_allowed_scopes(client), fn(s) {
        json.string(mikoshi_kernel.scope_to_string(s))
      }),
    ),
    #(
      "allowed_resources",
      json.array(kukuri_client.client_allowed_resources(client), fn(r) {
        json.string(mikoshi_kernel.resource_uri_to_string(r))
      }),
    ),
    #(
      "backchannel_logout_uri",
      json.nullable(kukuri_client.client_backchannel_logout_uri(client), fn(u) {
        json.string(mikoshi_kernel.backchannel_logout_uri_to_string(u))
      }),
    ),
    #(
      "has_rotation_warning",
      json.bool(kukuri_client.has_rotation_warning(client)),
    ),
  ]
  let profile_fields = case kukuri_client.client_profile(client) {
    kukuri_client.PublicClient -> [
      #("client_kind", json.string("public")),
      #("current_secret_id", json.null()),
      #("current_secret_created_at", json.null()),
      #("previous_secret_id", json.null()),
      #("previous_secret_created_at", json.null()),
      #("rotation_started_at", json.null()),
      #("previous_secret_expires_at", json.null()),
    ]
    kukuri_client.ConfidentialClient(secrets:) -> {
      let current = kukuri_client.current_secret(secrets)
      let prev = kukuri_client.previous_secret(secrets)
      [
        #("client_kind", json.string("confidential")),
        #(
          "current_secret_id",
          json.string(kukuri_client.client_secret_id(current)),
        ),
        #(
          "current_secret_created_at",
          ts_json(kukuri_client.client_secret_created_at(current)),
        ),
        #(
          "previous_secret_id",
          json.nullable(prev, fn(s) {
            json.string(kukuri_client.client_secret_id(s))
          }),
        ),
        #(
          "previous_secret_created_at",
          json.nullable(prev, fn(s) {
            ts_json(kukuri_client.client_secret_created_at(s))
          }),
        ),
        #(
          "rotation_started_at",
          json.nullable(
            kukuri_client.secret_rotation_started_at(secrets),
            ts_json,
          ),
        ),
        #(
          "previous_secret_expires_at",
          json.nullable(
            kukuri_client.secret_rotation_expires_at(secrets),
            ts_json,
          ),
        ),
      ]
    }
  }
  json.object(list.append(base, profile_fields))
}

// ---------------------------------------------------------------------------
// Session, Consent & Subject endpoints
// ---------------------------------------------------------------------------

fn handle_terminate_session(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["session_id", "reason"]))
  use raw_sid <- try_resp(require_string_field(obj, "session_id"))
  use session_id <- try_resp(parse_session_id(raw_sid))
  use raw_reason <- try_resp(optional_string_field(obj, "reason"))
  use reason <- try_resp(case raw_reason {
    None | Some("admin_revoked") -> Ok(kukuri_session.AdminRevoked)
    Some("user_logout") -> Ok(kukuri_session.UserLogout)
    Some(_) ->
      Error(error_json(400, "invalid_request", "invalid termination reason"))
  })
  case admin_service.force_terminate_session(deps, session_id, reason) {
    Error(err) -> admin_error_response(err)
    Ok(jobs) ->
      ok_json(
        200,
        json.object([
          #("session_id", json.string(raw_sid)),
          #("bcl_jobs_enqueued", json.int(list.length(jobs))),
        ]),
      )
  }
}

fn handle_revoke_consent(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(
    reject_unknown_fields(obj, ["subject", "client_id", "reason"]),
  )
  use raw_subject <- try_resp(require_string_field(obj, "subject"))
  use subject <- try_resp(parse_subject(raw_subject))
  use raw_cid <- try_resp(require_string_field(obj, "client_id"))
  use client_id <- try_resp(parse_client_id(raw_cid))
  use raw_reason <- try_resp(optional_string_field(obj, "reason"))
  use reason <- try_resp(case raw_reason {
    None | Some("admin_revoked") -> Ok(grant.AdminRevoked)
    Some("user_revoked") -> Ok(grant.UserRevoked)
    Some(_) ->
      Error(error_json(400, "invalid_request", "invalid revocation reason"))
  })
  case admin_service.revoke_consent(deps, subject, client_id, reason) {
    Error(err) -> admin_error_response(err)
    Ok(grants_revoked) ->
      ok_json(
        200,
        json.object([
          #("subject", json.string(raw_subject)),
          #("client_id", json.string(raw_cid)),
          #("grants_revoked", json.int(grants_revoked)),
        ]),
      )
  }
}

fn handle_withdraw_subject(
  deps: Deps,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["subject", "reason"]))
  use raw_subject <- try_resp(require_string_field(obj, "subject"))
  use subject <- try_resp(parse_subject(raw_subject))
  use raw_reason <- try_resp(optional_string_field(obj, "reason"))
  use #(session_reason, grant_reason) <- try_resp(case raw_reason {
    None | Some("admin_revoked") ->
      Ok(#(kukuri_session.AdminRevoked, grant.AdminRevoked))
    Some("user_revoked") -> Ok(#(kukuri_session.UserLogout, grant.UserRevoked))
    Some(_) ->
      Error(error_json(400, "invalid_request", "invalid withdrawal reason"))
  })
  case
    admin_service.withdraw_subject(deps, subject, session_reason, grant_reason)
  {
    Error(err) -> admin_error_response(err)
    Ok(stats) ->
      ok_json(
        200,
        json.object([
          #("subject", json.string(raw_subject)),
          #("sessions_terminated", json.int(stats.sessions_terminated)),
          #("consents_deleted", json.int(stats.consents_deleted)),
          #("grants_revoked", json.int(stats.grants_revoked)),
          #("bcl_jobs_enqueued", json.int(stats.bcl_jobs_enqueued)),
        ]),
      )
  }
}

// ---------------------------------------------------------------------------
// Queue administration endpoints (kagura)
// ---------------------------------------------------------------------------

fn require_kagura_admin(
  http_config: InternalConfig,
  next: fn(KaguraBackend, NotifierPort) -> Response(String),
) -> Response(String) {
  case http_config.kagura_admin {
    None -> wire.not_found_json() |> wire.with_no_store
    Some(#(backend, notifier)) -> next(backend, notifier)
  }
}

fn handle_queue_health(
  deps: Deps,
  backend: KaguraBackend,
  req: Request(String),
) -> Response(String) {
  let raw_query = option.unwrap(req.query, "")
  use params <- try_resp(
    wire.parse_params(raw_query, wire.max_query_bytes)
    |> result.replace_error(error_json(
      400,
      "invalid_request",
      "invalid query string",
    )),
  )
  use _ <- try_resp(case list.any(params, fn(pair) { pair.0 != "topic" }) {
    True ->
      Error(error_json(400, "invalid_request", "unexpected query parameters"))
    False -> Ok(Nil)
  })
  use topic_opt <- try_resp(parse_optional_topic_param(params))
  case backend.inspect_health(topic_opt, deps.clock.now()) {
    Error(err) -> kagura_error_response(err)
    Ok(stats) ->
      ok_json(
        200,
        json.object([
          #("ready_total", json.int(stats.ready_total)),
          #("ready_due", json.int(stats.ready_due)),
          #("leased_active", json.int(stats.leased_active)),
          #("leased_expired", json.int(stats.leased_expired)),
          #("failed_dlq", json.int(stats.failed_dlq)),
          #("max_due_lag_seconds", json.int(stats.max_due_lag_seconds)),
        ]),
      )
  }
}

fn handle_queue_dlq_list(
  backend: KaguraBackend,
  req: Request(String),
) -> Response(String) {
  let raw_query = option.unwrap(req.query, "")
  use params <- try_resp(
    wire.parse_params(raw_query, wire.max_query_bytes)
    |> result.replace_error(error_json(
      400,
      "invalid_request",
      "invalid query string",
    )),
  )
  let allowed = ["topic", "limit", "before_failed_at", "before_job_id"]
  use _ <- try_resp(
    case list.any(params, fn(pair) { !list.contains(allowed, pair.0) }) {
      True ->
        Error(error_json(400, "invalid_request", "unexpected query parameters"))
      False -> Ok(Nil)
    },
  )
  use topic_opt <- try_resp(parse_optional_topic_param(params))
  use limit <- try_resp(parse_dlq_limit_param(params))
  use cursor_opt <- try_resp(parse_dlq_cursor_params(params))
  case backend.list_failed(topic_opt, limit, cursor_opt) {
    Error(err) -> kagura_error_response(err)
    Ok(items) ->
      ok_json(
        200,
        json.object([
          #(
            "items",
            json.array(items, fn(item) {
              json.object([
                #("job_id", json.int(kagura.job_id_to_int(item.job_id))),
                #("topic", json.string(kagura.topic_name_to_string(item.topic))),
                #("dedup_key", case item.dedup_key {
                  None -> json.null()
                  Some(dk) -> json.string(kagura.dedup_key_to_string(dk))
                }),
                #(
                  "partition_key",
                  json.string(kagura.partition_key_to_string(item.partition_key)),
                ),
                #("schema_version", json.int(item.schema_version)),
                #("attempt", json.int(item.attempt)),
                #("max_attempts", json.int(item.max_attempts)),
                #(
                  "failed_at",
                  json.int(mikoshi_kernel.timestamp_to_unix_seconds(
                    item.failed_at,
                  )),
                ),
                #(
                  "last_error",
                  json.string(kagura.error_reason_to_string(item.last_error)),
                ),
              ])
            }),
          ),
        ]),
      )
  }
}

fn handle_queue_dlq_replay(
  deps: Deps,
  backend: KaguraBackend,
  notifier: NotifierPort,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["job_ids"]))
  use job_ids <- try_resp(parse_job_ids_field(obj))
  case
    kagura.run_autocommit_notify(
      execute: fn() { backend.replay_failed(job_ids, deps.clock.now()) },
      notify_committed: notifier.notify,
    )
  {
    Error(err) -> kagura_error_response(err)
    Ok(count) -> ok_json(200, json.object([#("replayed", json.int(count))]))
  }
}

fn handle_queue_dlq_discard(
  backend: KaguraBackend,
  obj: Dict(String, Dynamic),
) -> Response(String) {
  use _ <- try_resp(reject_unknown_fields(obj, ["job_ids"]))
  use job_ids <- try_resp(parse_job_ids_field(obj))
  case backend.discard_failed(job_ids) {
    Error(err) -> kagura_error_response(err)
    Ok(count) -> ok_json(200, json.object([#("discarded", json.int(count))]))
  }
}

fn parse_optional_topic_param(
  params: List(#(String, String)),
) -> Result(Option(kagura.TopicName), Response(String)) {
  case wire.get_multi_param(params, "topic") {
    [] -> Ok(None)
    [raw] ->
      kagura.new_topic_name(raw)
      |> result.map(Some)
      |> result.replace_error(error_json(
        400,
        "invalid_request",
        "invalid topic",
      ))
    [_, _, ..] ->
      Error(error_json(400, "invalid_request", "duplicate topic parameter"))
  }
}

fn parse_dlq_limit_param(
  params: List(#(String, String)),
) -> Result(kagura.PositiveLimit, Response(String)) {
  case wire.get_multi_param(params, "limit") {
    [] -> {
      let assert Ok(default_limit) = kagura.new_positive_limit(50)
      Ok(default_limit)
    }
    [raw] ->
      case int.parse(raw) {
        Ok(n) if n >= 1 && n <= 100 ->
          kagura.new_positive_limit(n)
          |> result.replace_error(error_json(
            400,
            "invalid_request",
            "invalid limit",
          ))
        _ -> Error(error_json(400, "invalid_request", "invalid limit"))
      }
    [_, _, ..] ->
      Error(error_json(400, "invalid_request", "duplicate limit parameter"))
  }
}

fn parse_dlq_cursor_params(
  params: List(#(String, String)),
) -> Result(Option(backend.FailedCursor), Response(String)) {
  case
    wire.get_multi_param(params, "before_failed_at"),
    wire.get_multi_param(params, "before_job_id")
  {
    [], [] -> Ok(None)
    [raw_ts], [raw_id] -> {
      use ts_int <- result.try(
        int.parse(raw_ts)
        |> result.replace_error(error_json(
          400,
          "invalid_request",
          "invalid before_failed_at",
        )),
      )
      use ts <- result.try(parse_timestamp(ts_int))
      use id_int <- result.try(
        int.parse(raw_id)
        |> result.replace_error(error_json(
          400,
          "invalid_request",
          "invalid before_job_id",
        )),
      )
      use job_id <- result.try(
        kagura.new_job_id(id_int)
        |> result.replace_error(error_json(
          400,
          "invalid_request",
          "invalid before_job_id",
        )),
      )
      Ok(
        Some(backend.FailedCursor(before_failed_at: ts, before_job_id: job_id)),
      )
    }
    _, _ ->
      Error(error_json(
        400,
        "invalid_request",
        "before_failed_at and before_job_id must both be provided exactly once",
      ))
  }
}

fn parse_job_ids_field(
  obj: Dict(String, Dynamic),
) -> Result(List(kagura.JobId), Response(String)) {
  case dict.get(obj, "job_ids") {
    Error(Nil) ->
      Error(error_json(400, "invalid_request", "job_ids is required"))
    Ok(val) ->
      case decode.run(val, decode.list(decode.int)) {
        Error(_) ->
          Error(error_json(
            400,
            "invalid_request",
            "job_ids must be a list of integers",
          ))
        Ok([]) ->
          Error(error_json(400, "invalid_request", "job_ids must not be empty"))
        Ok(raw_ids) ->
          case list.length(raw_ids) <= max_list_items {
            False ->
              Error(error_json(
                400,
                "invalid_request",
                "job_ids has too many items",
              ))
            True ->
              list.try_map(raw_ids, fn(raw) {
                kagura.new_job_id(raw)
                |> result.replace_error(error_json(
                  400,
                  "invalid_request",
                  "invalid job_id",
                ))
              })
          }
      }
  }
}

fn kagura_error_response(err: kagura.KaguraError) -> Response(String) {
  case err {
    kagura.BackendRetryable(_) ->
      error_json(
        503,
        "temporarily_unavailable",
        "queue backend temporarily unavailable",
      )
    _ -> error_json(500, "server_error", "queue operation failed")
  }
}

// ---------------------------------------------------------------------------
// JSON field & kernel type parsers
// ---------------------------------------------------------------------------

fn require_string_field(
  obj: Dict(String, Dynamic),
  key: String,
) -> Result(String, Response(String)) {
  case dict.get(obj, key) {
    Ok(val) ->
      decode.run(val, decode.string)
      |> result.replace_error(error_json(
        400,
        "invalid_request",
        key <> " must be a string",
      ))
    Error(Nil) ->
      Error(error_json(400, "invalid_request", key <> " is required"))
  }
}

fn optional_string_field(
  obj: Dict(String, Dynamic),
  key: String,
) -> Result(Option(String), Response(String)) {
  case dict.get(obj, key) {
    Error(Nil) -> Ok(None)
    Ok(val) ->
      decode.run(val, decode.optional(decode.string))
      |> result.replace_error(error_json(
        400,
        "invalid_request",
        key <> " must be a string or null",
      ))
  }
}

fn require_int_field(
  obj: Dict(String, Dynamic),
  key: String,
) -> Result(Int, Response(String)) {
  case dict.get(obj, key) {
    Ok(val) ->
      decode.run(val, decode.int)
      |> result.replace_error(error_json(
        400,
        "invalid_request",
        key <> " must be an integer",
      ))
    Error(Nil) ->
      Error(error_json(400, "invalid_request", key <> " is required"))
  }
}

fn require_string_list_field(
  obj: Dict(String, Dynamic),
  key: String,
) -> Result(List(String), Response(String)) {
  case dict.get(obj, key) {
    Ok(val) ->
      decode.run(val, decode.list(decode.string))
      |> result.replace_error(error_json(
        400,
        "invalid_request",
        key <> " must be a list of strings",
      ))
      |> result.try(fn(items) {
        case list.length(items) <= max_list_items {
          True -> Ok(items)
          False ->
            Error(error_json(
              400,
              "invalid_request",
              key <> " has too many items",
            ))
        }
      })
    Error(Nil) ->
      Error(error_json(400, "invalid_request", key <> " is required"))
  }
}

fn reject_unknown_fields(
  obj: Dict(String, Dynamic),
  allowed_keys: List(String),
) -> Result(Nil, Response(String)) {
  case list.any(dict.keys(obj), fn(key) { !list.contains(allowed_keys, key) }) {
    True -> Error(error_json(400, "invalid_request", "unexpected JSON fields"))
    False -> Ok(Nil)
  }
}

fn optional_string_list_field(
  obj: Dict(String, Dynamic),
  key: String,
) -> Result(List(String), Response(String)) {
  case dict.get(obj, key) {
    Error(Nil) -> Ok([])
    Ok(val) ->
      decode.run(val, decode.optional(decode.list(decode.string)))
      |> result.replace_error(error_json(
        400,
        "invalid_request",
        key <> " must be a list of strings or null",
      ))
      |> result.try(fn(opt_items) {
        case opt_items {
          None -> Ok([])
          Some(items) ->
            case list.length(items) <= max_list_items {
              True -> Ok(items)
              False ->
                Error(error_json(
                  400,
                  "invalid_request",
                  key <> " has too many items",
                ))
            }
        }
      })
  }
}

fn parse_auth_flow_id(
  raw: String,
) -> Result(mikoshi_kernel.AuthFlowId, Response(String)) {
  case wire.is_valid_vschar_bounded(raw, max_identifier_bytes) {
    False -> Error(error_json(400, "invalid_request", "invalid flow_id"))
    True ->
      mikoshi_kernel.new_auth_flow_id(raw)
      |> result.replace_error(error_json(
        400,
        "invalid_request",
        "invalid flow_id",
      ))
  }
}

fn parse_key_id(raw: String) -> Result(KeyId, Response(String)) {
  case wire.is_valid_vschar_bounded(raw, max_identifier_bytes) {
    False -> Error(error_json(400, "invalid_request", "invalid key_id"))
    True ->
      mikoshi_kernel.new_key_id(raw)
      |> result.replace_error(error_json(
        400,
        "invalid_request",
        "invalid key_id",
      ))
  }
}

fn parse_client_id(raw: String) -> Result(ClientId, Response(String)) {
  case wire.is_valid_vschar_bounded(raw, max_identifier_bytes) {
    False -> Error(error_json(400, "invalid_request", "invalid client_id"))
    True ->
      mikoshi_kernel.new_client_id(raw)
      |> result.replace_error(error_json(
        400,
        "invalid_request",
        "invalid client_id",
      ))
  }
}

fn parse_session_id(
  raw: String,
) -> Result(mikoshi_kernel.SessionId, Response(String)) {
  case wire.is_valid_vschar_bounded(raw, max_identifier_bytes) {
    False -> Error(error_json(400, "invalid_request", "invalid session_id"))
    True ->
      mikoshi_kernel.new_session_id(raw)
      |> result.replace_error(error_json(
        400,
        "invalid_request",
        "invalid session_id",
      ))
  }
}

fn parse_subject(
  raw: String,
) -> Result(mikoshi_kernel.Subject, Response(String)) {
  case
    wire.is_valid_non_control_utf8_bounded(raw, max_identifier_bytes)
    && string.trim(raw) == raw
  {
    False -> Error(error_json(400, "invalid_request", "invalid subject"))
    True ->
      mikoshi_kernel.new_subject(raw)
      |> result.replace_error(error_json(
        400,
        "invalid_request",
        "invalid subject",
      ))
  }
}

fn parse_secret_id_field(
  obj: Dict(String, Dynamic),
  key: String,
) -> Result(String, Response(String)) {
  use raw <- result.try(require_string_field(obj, key))
  let bytes = <<raw:utf8>>
  let size = bit_array.byte_size(bytes)
  case
    size > 0 && size <= max_secret_id_bytes && wire.is_non_ws_vchar_bytes(bytes)
  {
    True -> Ok(raw)
    False -> Error(error_json(400, "invalid_request", "invalid " <> key))
  }
}

fn parse_timestamp(seconds: Int) -> Result(Timestamp, Response(String)) {
  case seconds >= 0 && seconds <= max_timestamp_unix_seconds {
    False -> Error(error_json(400, "invalid_request", "invalid timestamp"))
    True ->
      mikoshi_kernel.timestamp_from_unix_seconds(seconds)
      |> result.replace_error(error_json(
        400,
        "invalid_request",
        "invalid timestamp",
      ))
  }
}

fn parse_redirect_uris(
  raw_uris: List(String),
) -> Result(List(RedirectUri), Response(String)) {
  list.try_map(raw_uris, fn(raw) {
    case wire.is_valid_vschar_bounded(raw, max_uri_bytes) {
      False -> Error(error_json(400, "invalid_request", "invalid redirect_uri"))
      True ->
        mikoshi_kernel.new_redirect_uri(raw)
        |> result.replace_error(error_json(
          400,
          "invalid_request",
          "invalid redirect_uri",
        ))
    }
  })
}

fn parse_scopes(
  raw_scopes: List(String),
) -> Result(List(Scope), Response(String)) {
  list.try_map(raw_scopes, fn(raw) {
    case wire.is_valid_vschar_bounded(raw, max_scope_bytes) {
      False -> Error(error_json(400, "invalid_request", "invalid scope"))
      True ->
        mikoshi_kernel.new_scope(raw)
        |> result.replace_error(error_json(
          400,
          "invalid_request",
          "invalid scope",
        ))
    }
  })
}

fn parse_resource_uris(
  raw_uris: List(String),
) -> Result(List(ResourceUri), Response(String)) {
  list.try_map(raw_uris, fn(raw) {
    case wire.is_valid_vschar_bounded(raw, max_uri_bytes) {
      False -> Error(error_json(400, "invalid_request", "invalid resource URI"))
      True ->
        mikoshi_kernel.new_resource_uri(raw)
        |> result.replace_error(error_json(
          400,
          "invalid_request",
          "invalid resource URI",
        ))
    }
  })
}

fn parse_optional_bcl_uri(
  raw_opt: Option(String),
) -> Result(Option(BackChannelLogoutUri), Response(String)) {
  case raw_opt {
    None -> Ok(None)
    Some(raw) ->
      case wire.is_valid_vschar_bounded(raw, max_uri_bytes) {
        False ->
          Error(error_json(
            400,
            "invalid_request",
            "invalid backchannel_logout_uri",
          ))
        True ->
          mikoshi_kernel.new_backchannel_logout_uri(raw)
          |> result.map(Some)
          |> result.replace_error(error_json(
            400,
            "invalid_request",
            "invalid backchannel_logout_uri",
          ))
      }
  }
}

// ---------------------------------------------------------------------------
// Byte validators & response helpers
// ---------------------------------------------------------------------------

fn is_valid_claim_string_utf8(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<0xC2, b, _:bits>> if b >= 0x80 && b <= 0x9F -> False
    <<0x09, rest:bits>> | <<0x0A, rest:bits>> | <<0x0D, rest:bits>> ->
      is_valid_claim_string_utf8(rest)
    <<byte, rest:bits>> if byte >= 0x20 && byte != 0x7F ->
      is_valid_claim_string_utf8(rest)
    _ -> False
  }
}

fn ok_json(status: Int, body: Json) -> Response(String) {
  wire.json_response(status, body) |> wire.with_no_store
}

fn error_json(
  status: Int,
  code: String,
  description: String,
) -> Response(String) {
  wire.oauth_error_json(status, code, description, False) |> wire.with_no_store
}

fn admin_error_response(err: UsecaseError) -> Response(String) {
  let mapped = error_mapping.map_usecase_error(err, AdminEndpoint)
  error_json(
    mapped.http_status,
    mapped.oauth_code_string,
    mapped.safe_description,
  )
}

fn try_resp(
  res: Result(a, Response(String)),
  next: fn(a) -> Response(String),
) -> Response(String) {
  case res {
    Ok(value) -> next(value)
    Error(resp) -> resp
  }
}
