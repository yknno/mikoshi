import gleam/http.{Get}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/json
import gleam/option.{None, Some}
import kukuri/internal/http/wire
import kukuri/usecase/admin_service
import kukuri/usecase/types.{type Deps}
import mikoshi_kernel.{type IssuerUri}

/// Configuration for the operational liveness/readiness HTTP adapter (`kukuri/http/ops`).
pub opaque type OpsConfig {
  OpsConfig(issuer: IssuerUri, is_draining: fn() -> Bool)
}

pub fn new_config(issuer issuer: IssuerUri) -> OpsConfig {
  OpsConfig(issuer: issuer, is_draining: fn() { False })
}

pub fn new_config_with_drain_check(
  issuer issuer: IssuerUri,
  is_draining is_draining: fn() -> Bool,
) -> OpsConfig {
  OpsConfig(issuer: issuer, is_draining: is_draining)
}

/// Pure `gleam_http` handler serving `GET /healthz` (liveness) and
/// `GET /readyz` (readiness: not draining, valid config, reachable DB read-only
/// tx, active signing key, and wrapped private key present).
/// Never echoes internal error details or key IDs.
pub fn handle(
  deps: Deps,
  ops_config: OpsConfig,
  req: Request(String),
) -> Response(String) {
  case ops_config.issuer == deps.config.issuer {
    False ->
      wire.json_response(500, json.object([#("status", json.string("error"))]))
      |> wire.with_no_store
    True ->
      case wire.strict_path_segments(req.path) {
        Error(Nil) -> wire.not_found_json()
        Ok(["healthz"]) ->
          handle_probe_request(req, fn() {
            case types.ensure_valid_config(deps) {
              Ok(Nil) ->
                wire.json_response(
                  200,
                  json.object([#("status", json.string("ok"))]),
                )
                |> wire.with_no_store
              Error(_) ->
                wire.json_response(
                  500,
                  json.object([#("status", json.string("error"))]),
                )
                |> wire.with_no_store
            }
          })
        Ok(["readyz"]) ->
          handle_probe_request(req, fn() {
            case ops_config.is_draining() {
              True ->
                wire.json_response(
                  503,
                  json.object([#("status", json.string("draining"))]),
                )
                |> wire.with_no_store
              False ->
                case admin_service.check_readiness(deps) {
                  Ok(_) ->
                    wire.json_response(
                      200,
                      json.object([#("status", json.string("ready"))]),
                    )
                    |> wire.with_no_store
                  Error(_) ->
                    wire.json_response(
                      503,
                      json.object([#("status", json.string("not_ready"))]),
                    )
                    |> wire.with_no_store
                }
            }
          })
        Ok(_) -> wire.not_found_json()
      }
  }
}

fn handle_probe_request(
  req: Request(String),
  on_ok: fn() -> Response(String),
) -> Response(String) {
  case req.method {
    Get ->
      case req.query, req.body {
        None, "" | Some(""), "" -> on_ok()
        _, _ ->
          wire.oauth_error_json(
            400,
            "invalid_request",
            "unexpected request parameters or body",
            False,
          )
      }
    _ -> wire.method_not_allowed("GET")
  }
}
