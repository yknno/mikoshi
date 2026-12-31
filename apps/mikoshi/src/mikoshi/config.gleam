import envoy
import gleam/int
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import kukuri/config as kukuri_config
import mikoshi_kernel.{type IssuerUri, type ResourceUri}
import yata/port as yata_port

/// Combined single-BEAM configuration for `apps/mikoshi`.
/// Google OIDC endpoints are intentionally NOT loaded from environment variables;
/// tests override them exclusively through programmatic struct construction.
pub type MikoshiConfig {
  MikoshiConfig(
    kukuri: kukuri_config.AppConfig,
    google_client_id: String,
    google_client_secret: String,
    google_endpoints: yata_port.GoogleProviderEndpoints,
    mitama_resource_uri: ResourceUri,
    operator_bearer_token: Option(String),
    portal_client_id: String,
    portal_redirect_uri: String,
  )
}

pub fn issuer_origin(issuer: IssuerUri) -> Result(String, String) {
  let raw = mikoshi_kernel.issuer_uri_to_string(issuer)
  use parsed <- result.try(
    uri.parse(raw) |> result.replace_error("invalid_issuer_uri"),
  )
  case parsed.scheme, parsed.host {
    Some(scheme), Some(host) -> {
      let port_suffix = case parsed.port {
        Some(p) -> ":" <> int.to_string(p)
        None -> ""
      }
      Ok(scheme <> "://" <> host <> port_suffix)
    }
    _, _ -> Error("issuer_uri_missing_scheme_or_host")
  }
}

pub fn issuer_base_path(issuer: IssuerUri) -> Result(String, String) {
  let raw = mikoshi_kernel.issuer_uri_to_string(issuer)
  use parsed <- result.try(
    uri.parse(raw) |> result.replace_error("invalid_issuer_uri"),
  )
  let trimmed = trim_trailing_slashes(parsed.path)
  case trimmed {
    "" | "/" -> Ok("")
    p ->
      case string.starts_with(p, "/") {
        True -> Ok(p)
        False -> Ok("/" <> p)
      }
  }
}

pub fn derive_mitama_resource_uri(
  issuer: IssuerUri,
) -> Result(ResourceUri, String) {
  let base =
    mikoshi_kernel.issuer_uri_to_string(issuer) |> trim_trailing_slashes
  mikoshi_kernel.new_resource_uri(base <> "/mitama")
  |> result.replace_error("invalid_mitama_resource_uri")
}

pub fn derive_yata_config(
  cfg: MikoshiConfig,
) -> Result(yata_port.YataConfig, String) {
  use origin <- result.try(issuer_origin(cfg.kukuri.usecase_config.issuer))
  use base_path <- result.try(issuer_base_path(cfg.kukuri.usecase_config.issuer))
  let callback_url = origin <> base_path <> "/login/google/callback"
  let portal_authorize_url = origin <> base_path <> "/portal?autostart=1"
  Ok(yata_port.YataConfig(
    issuer_origin: origin,
    base_path: base_path,
    google_client_id: cfg.google_client_id,
    google_client_secret: cfg.google_client_secret,
    callback_url: callback_url,
    portal_authorize_url: portal_authorize_url,
    endpoints: cfg.google_endpoints,
  ))
}

/// Loads `MikoshiConfig` from environment variables with strict production
/// defaults (Google endpoints are pinned to `default_google_endpoints()`).
pub fn from_env() -> Result(MikoshiConfig, String) {
  use kukuri_cfg <- result.try(
    kukuri_config.load_from_env()
    |> result.map_error(fn(e) {
      "invalid_kukuri_config: " <> kukuri_config.format_error(e)
    }),
  )
  use google_client_id <- result.try(require_non_empty_env(
    "MIKOSHI_GOOGLE_CLIENT_ID",
  ))
  use google_client_secret <- result.try(require_non_empty_env(
    "MIKOSHI_GOOGLE_CLIENT_SECRET",
  ))
  use mitama_aud <- result.try(derive_mitama_resource_uri(
    kukuri_cfg.usecase_config.issuer,
  ))
  use origin <- result.try(issuer_origin(kukuri_cfg.usecase_config.issuer))
  use base_path <- result.try(issuer_base_path(kukuri_cfg.usecase_config.issuer))
  let operator_token =
    envoy.get("MIKOSHI_OPERATOR_BEARER_TOKEN")
    |> option.from_result
    |> option.then(fn(t) {
      case string.trim(t) {
        "" -> None
        v -> Some(v)
      }
    })
  let portal_client_id =
    envoy.get("MIKOSHI_PORTAL_CLIENT_ID")
    |> result.unwrap("mikoshi-portal")
  Ok(MikoshiConfig(
    kukuri: kukuri_cfg,
    google_client_id: google_client_id,
    google_client_secret: google_client_secret,
    google_endpoints: yata_port.default_google_endpoints(),
    mitama_resource_uri: mitama_aud,
    operator_bearer_token: operator_token,
    portal_client_id: portal_client_id,
    portal_redirect_uri: origin <> base_path <> "/portal",
  ))
}

fn require_non_empty_env(name: String) -> Result(String, String) {
  case envoy.get(name) {
    Ok(val) ->
      case string.trim(val) {
        "" -> Error("missing_env:" <> name)
        v -> Ok(v)
      }
    Error(Nil) -> Error("missing_env:" <> name)
  }
}

fn trim_trailing_slashes(s: String) -> String {
  case string.ends_with(s, "/") {
    True -> trim_trailing_slashes(string.drop_end(s, 1))
    False -> s
  }
}
