import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/otp/static_supervisor
import gleam/otp/supervision
import gleam/result
import kukuri/crypto/adapter
import kukuri/http/internal as http_internal
import kukuri/http/ops as http_ops
import kukuri/http/public as http_public
import kukuri/http/server as http_server
import kukuri/internal/http/wire
import kukuri/port/authn.{type AuthnPort}
import kukuri/port/bcl_client.{type BclTransportPort, type DnsResolverPort}
import kukuri/port/clock.{type Clock}
import kukuri/port/id_token_claims.{type IdTokenClaimsPort}
import kukuri/port/store.{type Store}
import kukuri/usecase/types.{type Config, type Deps, type UsecaseError}
import kukuri/worker/bcl_worker
import kukuri/worker/maintenance_worker

/// Mandatory 256-bit secrets required to construct production `Deps`.
/// Prevents falling back to ephemeral unpeppered `adapter.default_crypto()` (L-4).
pub type PepperedSecrets {
  PepperedSecrets(
    current_client_secret_pepper: BitArray,
    previous_client_secret_peppers: List(BitArray),
    key_encryption_key: BitArray,
  )
}

pub type RuntimeDepsError {
  InvalidClientSecretPepper(String)
  InvalidKeyEncryptionKey(String)
  InvalidUsecaseConfig(UsecaseError)
}

/// Builds production `Deps` backed by the real wall-clock (`clock.system_clock()`),
/// a validated 256-bit `HMAC-SHA256` pepper ring, and a 256-bit JWE KEK.
pub fn new_production_deps(
  config config: Config,
  store store: Store,
  secrets secrets: PepperedSecrets,
  id_token_claims id_token_claims: IdTokenClaimsPort,
  authn authn: AuthnPort,
) -> Result(Deps, RuntimeDepsError) {
  new_production_deps_with_clock(
    config: config,
    store: store,
    clock: clock.system_clock(),
    secrets: secrets,
    id_token_claims: id_token_claims,
    authn: authn,
  )
}

/// Builds production `Deps` with an explicit `Clock` (for deterministic tests
/// that still exercise the strict pepper/KEK bootstrap validation).
pub fn new_production_deps_with_clock(
  config config: Config,
  store store: Store,
  clock clock: Clock,
  secrets secrets: PepperedSecrets,
  id_token_claims id_token_claims: IdTokenClaimsPort,
  authn authn: AuthnPort,
) -> Result(Deps, RuntimeDepsError) {
  use crypto <- result.try(
    adapter.crypto_with_pepper_ring(
      secrets.current_client_secret_pepper,
      secrets.previous_client_secret_peppers,
    )
    |> result.map_error(InvalidClientSecretPepper),
  )
  use key_protector <- result.try(
    adapter.jwe_aes256_gcm_key_protector(secrets.key_encryption_key)
    |> result.map_error(InvalidKeyEncryptionKey),
  )
  types.new_deps_with_ports(
    config: config,
    store: store,
    clock: clock,
    crypto: crypto,
    id_token_claims: id_token_claims,
    authn: authn,
    key_protector: key_protector,
  )
  |> result.map_error(InvalidUsecaseConfig)
}

/// Routes requests strictly between enabled `ops`, `internal`, and `public`
/// handlers. Requests matching `/internal/...` (or `<issuer_prefix>/internal/...`)
/// never fall through to `public.handle` even when `internal_config` is `None`.
pub fn combine_http_handlers(
  deps deps: Deps,
  public_config public_config: Option(http_public.PublicConfig),
  internal_config internal_config: Option(http_internal.InternalConfig),
  ops_config ops_config: Option(http_ops.OpsConfig),
) -> fn(Request(String)) -> Response(String) {
  let issuer_prefix = wire.issuer_path_segments(deps.config.issuer)
  fn(req: Request(String)) {
    case wire.strict_path_segments(req.path) {
      Error(Nil) -> wire.not_found_json()
      Ok(["healthz"]) | Ok(["readyz"]) ->
        case ops_config {
          Some(cfg) -> http_ops.handle(deps, cfg, req)
          None -> wire.not_found_json()
        }
      Ok(segments) ->
        case is_internal_segments(segments, issuer_prefix) {
          True ->
            case internal_config {
              Some(cfg) -> http_internal.handle(deps, cfg, req)
              None -> wire.not_found_json()
            }
          False ->
            case public_config {
              Some(cfg) -> http_public.handle(deps, cfg, req)
              None -> wire.not_found_json()
            }
        }
    }
  }
}

fn is_internal_segments(
  segments: List(String),
  issuer_prefix: List(String),
) -> Bool {
  case segments {
    ["internal", ..] -> True
    _ ->
      case wire.strip_prefix_segments(segments, issuer_prefix) {
        Ok(["internal", ..]) -> True
        _ -> False
      }
  }
}

/// Configurable multi-role deployment topology (`public` / `internal` / `ops`
/// listeners plus BCL delivery and maintenance workers).
pub type RuntimeRoles {
  RuntimeRoles(
    public_listener: Option(#(http_server.BindConfig, http_public.PublicConfig)),
    internal_listener: Option(
      #(http_server.BindConfig, http_internal.InternalConfig),
    ),
    ops_listener: Option(#(http_server.BindConfig, http_ops.OpsConfig)),
    bcl_worker: Option(
      #(bcl_worker.BclWorkerConfig, DnsResolverPort, BclTransportPort),
    ),
    maintenance_worker: Option(maintenance_worker.MaintenanceConfig),
  )
}

pub type RuntimeTopologyError {
  EmptyRuntimeTopology
  DuplicateListenerBinding(interface: String, port: Int)
}

pub fn validate_roles(
  roles: RuntimeRoles,
) -> Result(RuntimeRoles, RuntimeTopologyError) {
  let listener_bindings =
    []
    |> add_binding(roles.public_listener)
    |> add_binding(roles.internal_listener)
    |> add_binding(roles.ops_listener)
  let has_worker =
    option.is_some(roles.bcl_worker) || option.is_some(roles.maintenance_worker)
  case listener_bindings, has_worker {
    [], False -> Error(EmptyRuntimeTopology)
    _, _ -> {
      use _ <- result.try(check_unique_nonzero_bindings(listener_bindings, []))
      Ok(roles)
    }
  }
}

fn add_binding(
  acc: List(#(String, Int)),
  listener: Option(#(http_server.BindConfig, a)),
) -> List(#(String, Int)) {
  case listener {
    None -> acc
    Some(#(bind, _)) -> [
      #(http_server.bind_interface(bind), http_server.bind_port(bind)),
      ..acc
    ]
  }
}

fn check_unique_nonzero_bindings(
  bindings: List(#(String, Int)),
  seen: List(#(String, Int)),
) -> Result(Nil, RuntimeTopologyError) {
  case bindings {
    [] -> Ok(Nil)
    [#(iface, port), ..rest] ->
      case port == 0 {
        True -> check_unique_nonzero_bindings(rest, seen)
        False ->
          case list.contains(seen, #(iface, port)) {
            True ->
              Error(DuplicateListenerBinding(interface: iface, port: port))
            False ->
              check_unique_nonzero_bindings(rest, [#(iface, port), ..seen])
          }
      }
  }
}

pub fn supervised(
  deps: Deps,
  roles: RuntimeRoles,
) -> Result(
  supervision.ChildSpecification(static_supervisor.Supervisor),
  RuntimeTopologyError,
) {
  use builder <- result.try(build_supervisor(deps, roles))
  Ok(static_supervisor.supervised(builder))
}

pub fn start_supervised(
  deps: Deps,
  roles: RuntimeRoles,
) -> Result(
  Result(actor.Started(static_supervisor.Supervisor), actor.StartError),
  RuntimeTopologyError,
) {
  use builder <- result.try(build_supervisor(deps, roles))
  Ok(static_supervisor.start(builder))
}

fn build_supervisor(
  deps: Deps,
  roles: RuntimeRoles,
) -> Result(static_supervisor.Builder, RuntimeTopologyError) {
  use valid <- result.try(validate_roles(roles))
  let sup = static_supervisor.new(static_supervisor.OneForOne)
  let sup = case valid.public_listener {
    None -> sup
    Some(#(bind, cfg)) ->
      static_supervisor.add(
        sup,
        http_server.supervised(bind, fn(req) {
          http_public.handle(deps, cfg, req)
        }),
      )
  }
  let sup = case valid.internal_listener {
    None -> sup
    Some(#(bind, cfg)) ->
      static_supervisor.add(
        sup,
        http_server.supervised(bind, fn(req) {
          http_internal.handle(deps, cfg, req)
        }),
      )
  }
  let sup = case valid.ops_listener {
    None -> sup
    Some(#(bind, cfg)) ->
      static_supervisor.add(
        sup,
        http_server.supervised(bind, fn(req) { http_ops.handle(deps, cfg, req) }),
      )
  }
  let sup = case valid.bcl_worker {
    None -> sup
    Some(#(cfg, dns, transport)) ->
      static_supervisor.add(
        sup,
        bcl_worker.supervised(deps, cfg, dns, transport),
      )
  }
  let sup = case valid.maintenance_worker {
    None -> sup
    Some(cfg) ->
      static_supervisor.add(sup, maintenance_worker.supervised(deps, cfg))
  }
  Ok(sup)
}
