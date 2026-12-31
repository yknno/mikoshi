import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/otp/static_supervisor
import gleam/otp/supervision
import gleam/result
import gleam/string
import kagura
import kagura/backend.{type KaguraBackend}
import kagura/notifier.{type NotifierPort}
import kukuri/crypto/adapter
import kukuri/http/internal as http_internal
import kukuri/http/ops as http_ops
import kukuri/http/public as http_public
import kukuri/http/server as http_server
import kukuri/internal/http/wire
import kukuri/observability
import kukuri/port/authn.{type AuthnPort}
import kukuri/port/bcl_client.{type BclTransportPort, type DnsResolverPort}
import kukuri/port/clock.{type Clock}
import kukuri/port/id_token_claims.{type IdTokenClaimsPort}
import kukuri/port/store.{type Store}
import kukuri/port/userinfo_claims.{type UserInfoClaimsPort}
import kukuri/usecase/types.{type Config, type Deps, type UsecaseError}
import kukuri/worker/bcl_worker
import kukuri/worker/maintenance_worker
import mikoshi_kernel

/// Mandatory 256-bit secrets required to construct production `Deps`.
/// Prevents falling back to ephemeral unpeppered `adapter.default_crypto()` (L-4).
pub type PepperedSecrets {
  PepperedSecrets(
    current_client_secret_pepper: BitArray,
    previous_client_secret_peppers: List(BitArray),
    key_encryption_key: BitArray,
    previous_key_encryption_keys: List(BitArray),
  )
}

pub type RuntimeDepsError {
  InvalidClientSecretPepper(String)
  InvalidKeyEncryptionKey(String)
  InvalidUsecaseConfig(UsecaseError)
}

/// Builds production `Deps` backed by the real wall-clock (`clock.system_clock()`),
/// a validated 256-bit `HMAC-SHA256` pepper ring, and a 256-bit JWE KEK ring.
pub fn new_production_deps(
  config config: Config,
  store store: Store,
  secrets secrets: PepperedSecrets,
  id_token_claims id_token_claims: IdTokenClaimsPort,
  authn authn: AuthnPort,
) -> Result(Deps, RuntimeDepsError) {
  new_production_deps_with_userinfo_claims_and_clock(
    config: config,
    store: store,
    clock: clock.system_clock(),
    secrets: secrets,
    id_token_claims: id_token_claims,
    userinfo_claims: userinfo_claims.default_oidc_userinfo_claims(),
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
  new_production_deps_with_userinfo_claims_and_clock(
    config: config,
    store: store,
    clock: clock,
    secrets: secrets,
    id_token_claims: id_token_claims,
    userinfo_claims: userinfo_claims.default_oidc_userinfo_claims(),
    authn: authn,
  )
}

/// Builds production `Deps` with an explicit `UserInfoClaimsPort` and real wall-clock.
pub fn new_production_deps_with_userinfo_claims(
  config config: Config,
  store store: Store,
  secrets secrets: PepperedSecrets,
  id_token_claims id_token_claims: IdTokenClaimsPort,
  userinfo_claims userinfo_claims: UserInfoClaimsPort,
  authn authn: AuthnPort,
) -> Result(Deps, RuntimeDepsError) {
  new_production_deps_with_userinfo_claims_and_clock(
    config: config,
    store: store,
    clock: clock.system_clock(),
    secrets: secrets,
    id_token_claims: id_token_claims,
    userinfo_claims: userinfo_claims,
    authn: authn,
  )
}

/// Builds production `Deps` with explicit `UserInfoClaimsPort` and `Clock`.
pub fn new_production_deps_with_userinfo_claims_and_clock(
  config config: Config,
  store store: Store,
  clock clock: Clock,
  secrets secrets: PepperedSecrets,
  id_token_claims id_token_claims: IdTokenClaimsPort,
  userinfo_claims userinfo_claims: UserInfoClaimsPort,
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
    adapter.jwe_aes256_gcm_key_protector_ring(
      secrets.key_encryption_key,
      secrets.previous_key_encryption_keys,
    )
    |> result.map_error(InvalidKeyEncryptionKey),
  )
  types.new_deps_with_userinfo_claims(
    config: config,
    store: store,
    clock: clock,
    crypto: crypto,
    id_token_claims: id_token_claims,
    userinfo_claims: userinfo_claims,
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
      Ok(["healthz"]) | Ok(["readyz"]) | Ok(["metrics"]) ->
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

/// Lock-free shutdown coordinator shared by `kukuri/http/ops` (`/readyz`) and
/// `kukuri/worker/bcl_worker` (`kagura/dispatcher`).
pub opaque type DrainController {
  DrainController(flag: kagura.DrainFlag)
}

pub fn new_drain_controller() -> DrainController {
  DrainController(flag: kagura.new_drain_flag())
}

pub fn begin_drain(ctrl: DrainController) -> Nil {
  kagura.mark_draining(ctrl.flag)
}

pub fn is_draining(ctrl: DrainController) -> Bool {
  kagura.is_draining(ctrl.flag)
}

pub type BclWorkerRole {
  BclWorkerRole(
    backend: KaguraBackend,
    notifier: NotifierPort,
    config: bcl_worker.BclWorkerConfig,
    dns: DnsResolverPort,
    transport: BclTransportPort,
    drain_controller: Option(DrainController),
  )
}

pub type MaintenanceWorkerRole {
  MaintenanceWorkerRole(
    backend: KaguraBackend,
    config: maintenance_worker.MaintenanceConfig,
    node_id: kagura.NodeId,
    drain_controller: Option(DrainController),
  )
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
    bcl_worker: Option(BclWorkerRole),
    maintenance_worker: Option(MaintenanceWorkerRole),
  )
}

pub type RuntimeTopologyError {
  EmptyRuntimeTopology
  DuplicateListenerBinding(interface: String, port: Int)
}

/// Optional extension points allowing a single-BEAM composition root
/// (`apps/mikoshi`) to mount additional routes and supervised child actors
/// inside `kukuri`'s supervision tree without adding tenant knowledge to `kukuri`.
pub type RuntimeExtensions {
  RuntimeExtensions(
    wrap_public_handler: Option(
      fn(Deps, fn(Request(String)) -> Response(String)) ->
        fn(Request(String)) -> Response(String),
    ),
    wrap_internal_handler: Option(
      fn(Deps, fn(Request(String)) -> Response(String)) ->
        fn(Request(String)) -> Response(String),
    ),
    has_extra_children: Bool,
    configure_supervisor: fn(static_supervisor.Builder) ->
      static_supervisor.Builder,
    extra_maintenance_hook: Option(
      fn(mikoshi_kernel.Timestamp) -> Result(Nil, String),
    ),
  )
}

pub fn empty_extensions() -> RuntimeExtensions {
  RuntimeExtensions(
    wrap_public_handler: None,
    wrap_internal_handler: None,
    has_extra_children: False,
    configure_supervisor: fn(sup) { sup },
    extra_maintenance_hook: None,
  )
}

pub fn validate_roles(
  roles: RuntimeRoles,
) -> Result(RuntimeRoles, RuntimeTopologyError) {
  validate_roles_with_extensions(roles, False)
}

fn validate_roles_with_extensions(
  roles: RuntimeRoles,
  has_extra_children: Bool,
) -> Result(RuntimeRoles, RuntimeTopologyError) {
  let listener_bindings =
    []
    |> add_binding(roles.public_listener)
    |> add_binding(roles.internal_listener)
    |> add_binding(roles.ops_listener)
  let has_worker =
    option.is_some(roles.bcl_worker)
    || option.is_some(roles.maintenance_worker)
    || has_extra_children
  case listener_bindings, has_worker {
    [], False -> Error(EmptyRuntimeTopology)
    _, _ -> {
      use _ <- result.try(check_unique_nonzero_bindings(listener_bindings, []))
      Ok(roles)
    }
  }
}

pub fn validate_listener_binds(
  binds: List(http_server.BindConfig),
) -> Result(Nil, RuntimeTopologyError) {
  let pairs =
    list.map(binds, fn(bind) {
      #(http_server.bind_interface(bind), http_server.bind_port(bind))
    })
  check_unique_nonzero_bindings(pairs, [])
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
  seen: List(#(String, CanonicalBind, Int)),
) -> Result(Nil, RuntimeTopologyError) {
  case bindings {
    [] -> Ok(Nil)
    [#(iface, port), ..rest] ->
      case port == 0 {
        True -> check_unique_nonzero_bindings(rest, seen)
        False -> {
          let canon = canonicalize_bind(iface)
          case
            list.any(seen, fn(prev) {
              prev.2 == port && binds_overlap(prev.1, canon)
            })
          {
            True ->
              Error(DuplicateListenerBinding(interface: iface, port: port))
            False ->
              check_unique_nonzero_bindings(rest, [
                #(iface, canon, port),
                ..seen
              ])
          }
        }
      }
  }
}

type CanonicalBind {
  Ipv4Wildcard
  Ipv4Specific(#(Int, Int, Int, Int))
  Ipv6Wildcard
  Ipv6Specific(#(Int, Int, Int, Int, Int, Int, Int, Int))
  OtherBind(String)
}

fn binds_overlap(a: CanonicalBind, b: CanonicalBind) -> Bool {
  case a, b {
    Ipv4Wildcard, Ipv4Wildcard
    | Ipv4Wildcard, Ipv4Specific(_)
    | Ipv4Specific(_), Ipv4Wildcard
    -> True
    Ipv4Specific(x), Ipv4Specific(y) -> x == y
    Ipv6Wildcard, Ipv6Wildcard
    | Ipv6Wildcard, Ipv6Specific(_)
    | Ipv6Specific(_), Ipv6Wildcard
    -> True
    Ipv6Specific(x), Ipv6Specific(y) -> x == y
    OtherBind(x), OtherBind(y) -> x == y
    _, _ -> False
  }
}

fn canonicalize_bind(raw: String) -> CanonicalBind {
  let lower = string.lowercase(raw)
  case lower {
    "localhost" | "127.0.0.1" -> Ipv4Specific(#(127, 0, 0, 1))
    "0.0.0.0" -> Ipv4Wildcard
    "::" -> Ipv6Wildcard
    _ ->
      case parse_ipv4(lower) {
        Ok(v4) -> Ipv4Specific(v4)
        Error(Nil) ->
          case parse_ipv6(lower) {
            Ok(#(0, 0, 0, 0, 0, 0, 0, 0)) -> Ipv6Wildcard
            Ok(v6) -> Ipv6Specific(v6)
            Error(Nil) -> OtherBind(lower)
          }
      }
  }
}

fn parse_ipv4(raw: String) -> Result(#(Int, Int, Int, Int), Nil) {
  case string.split(raw, ".") {
    [a, b, c, d] -> {
      use o1 <- result.try(int.parse(a))
      use o2 <- result.try(int.parse(b))
      use o3 <- result.try(int.parse(c))
      use o4 <- result.try(int.parse(d))
      case
        o1 >= 0
        && o1 <= 255
        && o2 >= 0
        && o2 <= 255
        && o3 >= 0
        && o3 <= 255
        && o4 >= 0
        && o4 <= 255
      {
        True -> Ok(#(o1, o2, o3, o4))
        False -> Error(Nil)
      }
    }
    _ -> Error(Nil)
  }
}

fn parse_ipv6(
  raw: String,
) -> Result(#(Int, Int, Int, Int, Int, Int, Int, Int), Nil) {
  use groups <- result.try(case string.split(raw, "::") {
    [only] -> {
      use gs <- result.try(list.try_map(string.split(only, ":"), parse_hextet))
      case list.length(gs) == 8 {
        True -> Ok(gs)
        False -> Error(Nil)
      }
    }
    [left, right] -> {
      use lgs <- result.try(case left {
        "" -> Ok([])
        _ -> list.try_map(string.split(left, ":"), parse_hextet)
      })
      use rgs <- result.try(case right {
        "" -> Ok([])
        _ -> list.try_map(string.split(right, ":"), parse_hextet)
      })
      let total = list.length(lgs) + list.length(rgs)
      case total <= 7 {
        False -> Error(Nil)
        True -> Ok(list.flatten([lgs, list.repeat(0, 8 - total), rgs]))
      }
    }
    _ -> Error(Nil)
  })
  case groups {
    [g0, g1, g2, g3, g4, g5, g6, g7] -> Ok(#(g0, g1, g2, g3, g4, g5, g6, g7))
    _ -> Error(Nil)
  }
}

fn parse_hextet(part: String) -> Result(Int, Nil) {
  case int.base_parse(part, 16) {
    Ok(n) if n >= 0 && n <= 0xffff -> Ok(n)
    _ -> Error(Nil)
  }
}

pub fn supervised(
  deps: Deps,
  roles: RuntimeRoles,
) -> Result(
  supervision.ChildSpecification(static_supervisor.Supervisor),
  RuntimeTopologyError,
) {
  use builder <- result.try(build_supervisor_with_extensions(
    deps,
    roles,
    observability.noop(),
    empty_extensions(),
  ))
  Ok(static_supervisor.supervised(builder))
}

pub fn start_supervised(
  deps: Deps,
  roles: RuntimeRoles,
) -> Result(
  Result(actor.Started(static_supervisor.Supervisor), actor.StartError),
  RuntimeTopologyError,
) {
  start_supervised_with_observability(deps, roles, observability.noop())
}

pub fn start_supervised_with_observability(
  deps: Deps,
  roles: RuntimeRoles,
  obs: observability.Observability,
) -> Result(
  Result(actor.Started(static_supervisor.Supervisor), actor.StartError),
  RuntimeTopologyError,
) {
  start_supervised_with_extensions(deps, roles, obs, empty_extensions())
}

pub fn start_supervised_with_extensions(
  deps: Deps,
  roles: RuntimeRoles,
  obs: observability.Observability,
  extensions: RuntimeExtensions,
) -> Result(
  Result(actor.Started(static_supervisor.Supervisor), actor.StartError),
  RuntimeTopologyError,
) {
  use builder <- result.try(build_supervisor_with_extensions(
    deps,
    roles,
    obs,
    extensions,
  ))
  Ok(static_supervisor.start(builder))
}

fn build_supervisor_with_extensions(
  deps: Deps,
  roles: RuntimeRoles,
  obs: observability.Observability,
  extensions: RuntimeExtensions,
) -> Result(static_supervisor.Builder, RuntimeTopologyError) {
  use valid <- result.try(validate_roles_with_extensions(
    roles,
    extensions.has_extra_children,
  ))
  // Add extension child actors before HTTP listeners so actors (e.g. JWKS cache)
  // start before requests arrive and shut down after listeners stop.
  let sup =
    static_supervisor.new(static_supervisor.OneForOne)
    |> extensions.configure_supervisor
  let sup = case valid.public_listener {
    None -> sup
    Some(#(bind, cfg)) -> {
      let base_handler = fn(req) { http_public.handle(deps, cfg, req) }
      let handler = case extensions.wrap_public_handler {
        None -> base_handler
        Some(wrap) -> wrap(deps, base_handler)
      }
      static_supervisor.add(
        sup,
        http_server.supervised_with_observer(
          bind,
          handler,
          fn(method, path, status, duration_ms, panic_info) {
            observability.observe_http_exchange(
              obs,
              observability.PublicRole,
              deps.config.issuer,
              method,
              path,
              status,
              duration_ms,
              panic_info,
            )
          },
        ),
      )
    }
  }
  let sup = case valid.internal_listener {
    None -> sup
    Some(#(bind, cfg)) -> {
      let base_handler = fn(req) { http_internal.handle(deps, cfg, req) }
      let handler = case extensions.wrap_internal_handler {
        None -> base_handler
        Some(wrap) -> wrap(deps, base_handler)
      }
      static_supervisor.add(
        sup,
        http_server.supervised_with_observer(
          bind,
          handler,
          fn(method, path, status, duration_ms, panic_info) {
            observability.observe_http_exchange(
              obs,
              observability.InternalRole,
              deps.config.issuer,
              method,
              path,
              status,
              duration_ms,
              panic_info,
            )
          },
        ),
      )
    }
  }
  let sup = case valid.ops_listener {
    None -> sup
    Some(#(bind, cfg)) ->
      static_supervisor.add(
        sup,
        http_server.supervised_with_observer(
          bind,
          fn(req) { http_ops.handle(deps, cfg, req) },
          fn(method, path, status, duration_ms, panic_info) {
            observability.observe_http_exchange(
              obs,
              observability.OpsRole,
              deps.config.issuer,
              method,
              path,
              status,
              duration_ms,
              panic_info,
            )
          },
        ),
      )
  }
  let sup = case valid.bcl_worker {
    None -> sup
    Some(role) -> {
      let drain_check = case role.drain_controller {
        None -> fn() { False }
        Some(ctrl) -> fn() { is_draining(ctrl) }
      }
      static_supervisor.add(
        sup,
        bcl_worker.supervised_with_drain_check_and_observer(
          deps,
          role.backend,
          role.notifier,
          role.config,
          role.dns,
          role.transport,
          drain_check,
          observability.bcl_dispatcher_observer(obs),
        ),
      )
    }
  }
  let sup = case valid.maintenance_worker {
    None -> sup
    Some(role) -> {
      let drain_check = case role.drain_controller {
        None -> fn() { False }
        Some(ctrl) -> fn() { is_draining(ctrl) }
      }
      static_supervisor.add(
        sup,
        maintenance_worker.supervised_recurring_with_observability_and_hook(
          deps: deps,
          backend: role.backend,
          config: role.config,
          node_id: role.node_id,
          external_is_draining: drain_check,
          extra_hook: extensions.extra_maintenance_hook,
          on_event: observability.maintenance_recurring_observer(obs),
          on_stats: fn(stats) {
            observability.record_maintenance_stats(
              obs,
              stats.sweep,
              stats.purge,
            )
          },
        ),
      )
    }
  }
  Ok(sup)
}
