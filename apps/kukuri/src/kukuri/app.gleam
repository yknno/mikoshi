import exception
import gleam/dynamic.{type Dynamic}
import gleam/erlang/atom
import gleam/erlang/process.{type Pid, type Subject}
import gleam/int
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/otp/static_supervisor
import gleam/result
import gleam/string
import kagura
import kagura/backend.{type KaguraBackend}
import kagura/notifier.{
  type LocalNotifier, type NotifierPort, type PostgresNotifier,
}
import kagura/postgres as kagura_pg
import kukuri/bcl/transport as bcl_transport
import kukuri/config.{
  type AppConfig, type BootstrapKeyConfig, type DatabaseConfig,
  type RewrapKeysConfig, type ShutdownConfig, LocalNotifierMode,
  NoopNotifierMode, PostgresNotifierMode,
}
import kukuri/crypto/adapter
import kukuri/http/internal as http_internal
import kukuri/http/ops as http_ops
import kukuri/http/server as http_server
import kukuri/observability
import kukuri/port/authn.{type AuthnPort}
import kukuri/port/bcl_client.{type BclTransportPort, type DnsResolverPort}
import kukuri/port/bcl_topic
import kukuri/port/id_token_claims.{type IdTokenClaimsPort}
import kukuri/port/store
import kukuri/port/userinfo_claims.{type UserInfoClaimsPort}
import kukuri/postgres/schema as pg_schema
import kukuri/postgres/store as pg_store
import kukuri/runtime.{type DrainController, type RuntimeDepsError}
import kukuri/usecase/admin_service
import kukuri/usecase/types.{type Deps, type UsecaseError}
import mikoshi_kernel
import pog

const listen_wait_timeout_ms = 5000

const cleanup_timeout_ms = 5000

const notifier_kill_timeout_ms = 2000

type SignalRef

type OnceFlag

@external(erlang, "log_redaction_ffi", "install")
fn install_log_redaction() -> Nil

@external(erlang, "os_signal_ffi", "install")
fn os_signal_install(target: Pid) -> Result(SignalRef, String)

@external(erlang, "os_signal_ffi", "uninstall")
fn os_signal_uninstall(ref: SignalRef) -> Nil

@external(erlang, "os_signal_ffi", "set_trap_exits")
fn set_trap_exits(enabled: Bool) -> Bool

@external(erlang, "os_signal_ffi", "match_signal_msg")
fn match_signal_msg(msg: Dynamic, ref: SignalRef) -> Result(String, Nil)

@external(erlang, "os_signal_ffi", "stop_supervisor")
fn stop_supervisor_ffi(pid: Pid, timeout_ms: Int) -> Nil

@external(erlang, "os_signal_ffi", "kill_and_wait")
fn kill_and_wait_ffi(pid: Pid, timeout_ms: Int) -> Nil

@external(erlang, "os_signal_ffi", "drain_exit")
fn drain_exit_ffi(pid: Pid) -> Nil

@external(erlang, "os_signal_ffi", "new_once_flag")
fn new_once_flag() -> OnceFlag

@external(erlang, "os_signal_ffi", "claim_once")
fn claim_once(flag: OnceFlag) -> Bool

@external(erlang, "os_signal_ffi", "is_process_alive")
fn is_process_alive_ffi(pid: Pid) -> Bool

pub type AppPorts {
  AppPorts(
    authn: AuthnPort,
    id_token_claims: IdTokenClaimsPort,
    userinfo_claims: UserInfoClaimsPort,
    dns: DnsResolverPort,
    bcl_transport: BclTransportPort,
  )
}

/// Shared infrastructure passed to a single-BEAM composition root (`apps/mikoshi`)
/// after PostgreSQL readiness, migrations, and the `kagura` notifier are started.
pub type AppCompositionContext {
  AppCompositionContext(
    config: AppConfig,
    conn: pog.Connection,
    composed_store: pg_store.ComposedStore,
    store: store.Store,
    kagura_backend: KaguraBackend,
    notifier: NotifierPort,
    observability: observability.Observability,
    drain_controller: DrainController,
  )
}

/// Ports and runtime extensions returned by a composition callback passed to `start_composed`.
pub type AppComposition {
  AppComposition(
    ports: AppPorts,
    runtime_extensions: runtime.RuntimeExtensions,
    extra_metrics_renderer: Option(fn() -> String),
  )
}

pub type ListenerPorts {
  ListenerPorts(
    public_port: Option(Int),
    internal_port: Option(Int),
    ops_port: Option(Int),
  )
}

type ManagedNotifier {
  ManagedPostgres(PostgresNotifier, Pid)
  ManagedLocal(LocalNotifier, Pid)
  ManagedNoop
}

pub opaque type RunningApp {
  RunningApp(
    pg_sup_pid: Pid,
    notifier: ManagedNotifier,
    runtime_sup_pid: Pid,
    drain_controller: DrainController,
    listener_ports: ListenerPorts,
    deps: Deps,
    observability: observability.Observability,
    shutdown_config: ShutdownConfig,
    prev_otp_logger: observability.OtpLoggerRestore,
  )
}

pub type AppStartError {
  InvalidDatabaseConfig(String)
  DatabasePoolStartFailed(String)
  DatabaseNotReady(store.StoreError)
  MigrationFailed(store.StoreError)
  RewrapKeysFailed(store.StoreError)
  InvalidKeyEncryptionKey(String)
  NotifierStartFailed(String)
  ExtensionInitFailed(String)
  DepsBuildFailed(RuntimeDepsError)
  InvalidTopology(runtime.RuntimeTopologyError)
  RuntimeStartFailed(String)
  InvalidKeyId(String)
  BootstrapKeyFailed(UsecaseError)
  TransportInitFailed(String)
  UnsupportedStandaloneLoginMode
  UnexpectedStartupPanic(String)
}

pub fn listener_ports(app: RunningApp) -> ListenerPorts {
  app.listener_ports
}

pub fn drain_controller(app: RunningApp) -> DrainController {
  app.drain_controller
}

pub fn deps(app: RunningApp) -> Deps {
  app.deps
}

pub fn observability(app: RunningApp) -> observability.Observability {
  app.observability
}

pub fn runtime_supervisor_pid(app: RunningApp) -> Pid {
  app.runtime_sup_pid
}

pub type AppRunError {
  StartupFailed(AppStartError)
  ShutdownWaitFailed(String)
}

/// Validates that `cfg` is compatible with standalone CLI execution (no
/// injected signature-verifying `AuthnPort`). Shared by `kukuri check-config`
/// and `default_production_ports_for_config`.
pub fn validate_standalone_login_mode(
  cfg: AppConfig,
) -> Result(Nil, AppStartError) {
  case cfg.internal_role {
    Some(int_role) ->
      case int_role.login_submission_mode {
        http_internal.SignedAssertionOnly ->
          Error(UnsupportedStandaloneLoginMode)
        http_internal.TrustedDirectOnly -> Ok(Nil)
      }
    None -> Ok(Nil)
  }
}

/// Builds standalone CLI `AppPorts` for `cfg`. Fails closed when the `internal`
/// role uses `SignedAssertionOnly`, because the standalone binary does not wire
/// a signature-verifying `AuthnPort`. Only loads OS CA certs when `bcl_worker`
/// is enabled.
pub fn default_production_ports_for_config(
  cfg: AppConfig,
) -> Result(AppPorts, AppStartError) {
  use _ <- result.try(validate_standalone_login_mode(cfg))
  use bcl_t <- result.try(case cfg.bcl_worker {
    Some(_) ->
      bcl_transport.erlang_https_transport()
      |> result.map_error(TransportInitFailed)
    None ->
      Ok(
        bcl_client.BclTransportPort(send_pinned_https: fn(_) {
          Error(bcl_client.ConnectionFailed("bcl_worker_disabled"))
        }),
      )
  })
  Ok(AppPorts(
    authn: authn.trusted_in_process_authn(),
    id_token_claims: id_token_claims.default_oidc_id_token_claims(),
    userinfo_claims: userinfo_claims.default_oidc_userinfo_claims(),
    dns: bcl_transport.erlang_dns_resolver(),
    bcl_transport: bcl_t,
  ))
}

/// Starts the application and waits for `SIGTERM` (or unexpected supervisor /
/// notifier death) while keeping `trap_exit` continuously enabled across both
/// phases so there is no unguarded window between `start` and `await_shutdown`.
pub fn start_and_await_shutdown(
  cfg: AppConfig,
  ports: AppPorts,
  on_ready: fn(RunningApp) -> Nil,
) -> Result(String, AppRunError) {
  start_composed_and_await_shutdown(
    cfg,
    fn(_ctx) {
      Ok(AppComposition(
        ports: ports,
        runtime_extensions: runtime.empty_extensions(),
        extra_metrics_renderer: None,
      ))
    },
    on_ready,
  )
}

/// Starts the composed application and waits for `SIGTERM` (or unexpected
/// supervisor / notifier death) while keeping `trap_exit` continuously enabled.
pub fn start_composed_and_await_shutdown(
  cfg: AppConfig,
  build: fn(AppCompositionContext) -> Result(AppComposition, String),
  on_ready: fn(RunningApp) -> Nil,
) -> Result(String, AppRunError) {
  let prev_trap = set_trap_exits(True)
  use <- exception.defer(fn() {
    let _ = set_trap_exits(prev_trap)
    Nil
  })
  use running <- result.try(
    start_composed(cfg, build) |> result.map_error(StartupFailed),
  )
  await_shutdown_with_ready_hook(running, fn() { on_ready(running) })
  |> result.map_error(ShutdownWaitFailed)
}

pub fn start(
  cfg: AppConfig,
  ports: AppPorts,
) -> Result(RunningApp, AppStartError) {
  start_composed(cfg, fn(_ctx) {
    Ok(AppComposition(
      ports: ports,
      runtime_extensions: runtime.empty_extensions(),
      extra_metrics_renderer: None,
    ))
  })
}

/// Starts PostgreSQL pool, migrations, and `kagura` notifier, invokes `build`
/// with the shared infrastructure context so a single-BEAM composition root can
/// construct domain adapters sharing the same DB pool and transaction runner,
/// and starts the unified supervision tree.
pub fn start_composed(
  cfg: AppConfig,
  build: fn(AppCompositionContext) -> Result(AppComposition, String),
) -> Result(RunningApp, AppStartError) {
  let prev_trap = set_trap_exits(True)
  use <- exception.defer(fn() {
    let _ = set_trap_exits(prev_trap)
    Nil
  })
  install_log_redaction()
  let prev_otp_logger =
    observability.configure_otp_logger(
      cfg.observability.log_format,
      cfg.observability.log_level,
    )
  case start_pg_pool(cfg.database) {
    Error(err) -> {
      observability.restore_otp_logger(prev_otp_logger)
      Error(err)
    }
    Ok(#(pg_sup_pid, conn)) ->
      case
        exception.rescue(fn() {
          start_with_pg(cfg, build, pg_sup_pid, conn, prev_otp_logger)
        })
      {
        Ok(Ok(running)) -> Ok(running)
        Ok(Error(err)) -> {
          stop_supervisor_cleanly(pg_sup_pid, cleanup_timeout_ms)
          drain_exit_ffi(pg_sup_pid)
          observability.restore_otp_logger(prev_otp_logger)
          Error(err)
        }
        Error(_) -> {
          stop_supervisor_cleanly(pg_sup_pid, cleanup_timeout_ms)
          drain_exit_ffi(pg_sup_pid)
          observability.restore_otp_logger(prev_otp_logger)
          Error(UnexpectedStartupPanic("startup_panicked"))
        }
      }
  }
}

fn start_with_pg(
  cfg: AppConfig,
  build: fn(AppCompositionContext) -> Result(AppComposition, String),
  pg_sup_pid: Pid,
  conn: pog.Connection,
  prev_otp_logger: observability.OtpLoggerRestore,
) -> Result(RunningApp, AppStartError) {
  use _ <- result.try(
    pg_store.wait_until_ready(conn, cfg.database.connect_timeout_ms)
    |> result.map_error(DatabaseNotReady),
  )
  use _ <- result.try(case cfg.database.auto_migrate {
    False -> Ok(Nil)
    True -> pg_schema.migrate(conn) |> result.map_error(MigrationFailed)
  })
  use #(managed_notifier, notifier_port) <- result.try(start_notifier(
    cfg.notifier_mode,
    cfg.database.database_url,
    conn,
  ))
  case
    exception.rescue(fn() {
      start_with_notifier(
        cfg,
        build,
        pg_sup_pid,
        conn,
        managed_notifier,
        notifier_port,
        prev_otp_logger,
      )
    })
  {
    Ok(Ok(running)) -> Ok(running)
    Ok(Error(err)) -> {
      stop_managed_notifier(managed_notifier)
      Error(err)
    }
    Error(_) -> {
      stop_managed_notifier(managed_notifier)
      Error(UnexpectedStartupPanic("startup_panicked"))
    }
  }
}

fn start_with_notifier(
  cfg: AppConfig,
  build: fn(AppCompositionContext) -> Result(AppComposition, String),
  pg_sup_pid: Pid,
  conn: pog.Connection,
  managed_notifier: ManagedNotifier,
  notifier_port: NotifierPort,
  prev_otp_logger: observability.OtpLoggerRestore,
) -> Result(RunningApp, AppStartError) {
  let composed_store =
    pg_store.new_composed_store_with_notifier(conn, notifier_port)
  let app_store = pg_store.store_from_composed(composed_store)
  let kagura_backend = kagura_pg.new_backend(conn)
  let drain_ctrl = runtime.new_drain_controller()
  let obs =
    observability.new(cfg.observability.log_format, cfg.observability.log_level)
  let ctx =
    AppCompositionContext(
      config: cfg,
      conn: conn,
      composed_store: composed_store,
      store: app_store,
      kagura_backend: kagura_backend,
      notifier: notifier_port,
      observability: obs,
      drain_controller: drain_ctrl,
    )
  use composition <- result.try(
    build(ctx) |> result.map_error(ExtensionInitFailed),
  )
  let ports = composition.ports
  use app_deps <- result.try(
    runtime.new_production_deps_with_userinfo_claims(
      config: cfg.usecase_config,
      store: app_store,
      secrets: cfg.secrets,
      id_token_claims: ports.id_token_claims,
      userinfo_claims: ports.userinfo_claims,
      authn: ports.authn,
    )
    |> result.map_error(DepsBuildFailed),
  )

  let public_port_box = process.new_subject()
  let internal_port_box = process.new_subject()
  let ops_port_box = process.new_subject()

  let public_once = new_once_flag()
  let internal_once = new_once_flag()
  let ops_once = new_once_flag()

  let public_listener = case cfg.public_role {
    None -> None
    Some(role) ->
      Some(#(
        http_server.with_on_listen(role.bind, fn(port, _scheme, _addr) {
          case claim_once(public_once) {
            True -> process.send(public_port_box, port)
            False -> Nil
          }
        }),
        role.config,
      ))
  }
  let internal_listener = case cfg.internal_role {
    None -> None
    Some(role) ->
      Some(#(
        http_server.with_on_listen(role.bind, fn(port, _scheme, _addr) {
          case claim_once(internal_once) {
            True -> process.send(internal_port_box, port)
            False -> Nil
          }
        }),
        http_internal.with_kagura_admin(
          role.config,
          kagura_backend,
          notifier_port,
        ),
      ))
  }
  let ops_listener = case cfg.ops_role {
    None -> None
    Some(role) ->
      Some(#(
        http_server.with_on_listen(role.bind, fn(port, _scheme, _addr) {
          case claim_once(ops_once) {
            True -> process.send(ops_port_box, port)
            False -> Nil
          }
        }),
        http_ops.new_config_with_drain_check(
          issuer: cfg.usecase_config.issuer,
          is_draining: fn() { runtime.is_draining(drain_ctrl) },
        )
          |> http_ops.with_metrics_renderer(observability.logger(obs), fn() {
            let bcl_health = case
              observability.rescue_safe(fn() {
                kagura_backend.inspect_health(
                  Some(bcl_topic.topic_name()),
                  app_deps.clock.now(),
                )
              })
            {
              Ok(res) -> res
              Error(panic_info) -> {
                observability.log_panic(
                  observability.logger(obs),
                  "metrics_queue_health",
                  panic_info,
                )
                Error(kagura.BackendFailure("inspect_health_panicked"))
              }
            }
            let base =
              observability.render_prometheus(
                observability.metrics(obs),
                runtime.is_draining(drain_ctrl),
                [#(bcl_topic.topic_name_str, bcl_health)],
              )
            case composition.extra_metrics_renderer {
              None -> base
              Some(render_extra) ->
                case observability.rescue_safe(render_extra) {
                  Ok(extra) ->
                    case string.trim(extra) == "" {
                      True -> base
                      False ->
                        case string.ends_with(extra, "\n") {
                          True -> base <> extra
                          False -> base <> extra <> "\n"
                        }
                    }
                  Error(panic_info) -> {
                    observability.log_panic(
                      observability.logger(obs),
                      "extra_metrics_render",
                      panic_info,
                    )
                    base
                  }
                }
            }
          }),
      ))
  }
  let bcl_role = case cfg.bcl_worker {
    None -> None
    Some(bcl_cfg) ->
      Some(runtime.BclWorkerRole(
        backend: kagura_backend,
        notifier: notifier_port,
        config: bcl_cfg,
        dns: ports.dns,
        transport: ports.bcl_transport,
        drain_controller: Some(drain_ctrl),
      ))
  }
  let maint_role = case cfg.maintenance_worker {
    None -> None
    Some(maint_cfg) ->
      Some(runtime.MaintenanceWorkerRole(
        backend: kagura_backend,
        config: maint_cfg,
        node_id: cfg.node_id,
        drain_controller: Some(drain_ctrl),
      ))
  }
  let roles =
    runtime.RuntimeRoles(
      public_listener: public_listener,
      internal_listener: internal_listener,
      ops_listener: ops_listener,
      bcl_worker: bcl_role,
      maintenance_worker: maint_role,
    )

  let drain_port_boxes = fn() {
    drain_subject(public_port_box)
    drain_subject(internal_port_box)
    drain_subject(ops_port_box)
  }

  use started_res <- result.try(
    case
      runtime.start_supervised_with_extensions(
        app_deps,
        roles,
        obs,
        composition.runtime_extensions,
      )
    {
      Ok(res) -> Ok(res)
      Error(err) -> {
        drain_port_boxes()
        Error(InvalidTopology(err))
      }
    },
  )
  use started <- result.try(case started_res {
    Ok(s) -> Ok(s)
    Error(err) -> {
      drain_port_boxes()
      Error(RuntimeStartFailed(format_actor_start_error(err)))
    }
  })
  let runtime_sup_pid = started.pid

  case
    collect_ports(
      option.is_some(cfg.public_role),
      public_port_box,
      option.is_some(cfg.internal_role),
      internal_port_box,
      option.is_some(cfg.ops_role),
      ops_port_box,
    )
  {
    Ok(ports_info) ->
      Ok(RunningApp(
        pg_sup_pid: pg_sup_pid,
        notifier: managed_notifier,
        runtime_sup_pid: runtime_sup_pid,
        drain_controller: drain_ctrl,
        listener_ports: ports_info,
        deps: app_deps,
        observability: obs,
        shutdown_config: cfg.shutdown,
        prev_otp_logger: prev_otp_logger,
      ))
    Error(err) -> {
      stop_supervisor_cleanly(runtime_sup_pid, cleanup_timeout_ms)
      drain_exit_ffi(runtime_sup_pid)
      drain_port_boxes()
      Error(err)
    }
  }
}

fn drain_subject(box: Subject(a)) -> Nil {
  case process.receive(box, within: 0) {
    Ok(_) -> drain_subject(box)
    Error(Nil) -> Nil
  }
}

fn collect_ports(
  expect_public: Bool,
  public_box: Subject(Int),
  expect_internal: Bool,
  internal_box: Subject(Int),
  expect_ops: Bool,
  ops_box: Subject(Int),
) -> Result(ListenerPorts, AppStartError) {
  use pub_port <- result.try(await_optional_port(
    "public",
    expect_public,
    public_box,
  ))
  use int_port <- result.try(await_optional_port(
    "internal",
    expect_internal,
    internal_box,
  ))
  use ops_port <- result.try(await_optional_port("ops", expect_ops, ops_box))
  Ok(ListenerPorts(
    public_port: pub_port,
    internal_port: int_port,
    ops_port: ops_port,
  ))
}

fn await_optional_port(
  role: String,
  expected: Bool,
  box: Subject(Int),
) -> Result(Option(Int), AppStartError) {
  case expected {
    False -> Ok(None)
    True ->
      case process.receive(box, within: listen_wait_timeout_ms) {
        Ok(port) -> Ok(Some(port))
        Error(Nil) ->
          Error(RuntimeStartFailed(
            "timed out waiting for " <> role <> " listener port",
          ))
      }
  }
}

fn start_pg_pool(
  db: DatabaseConfig,
) -> Result(#(Pid, pog.Connection), AppStartError) {
  use _ <- result.try(
    pg_store.validate_database_url(db.database_url)
    |> result.map_error(InvalidDatabaseConfig),
  )
  // Connection processes dump their config on crash, so redact before any start.
  install_log_redaction()
  let pool_name = process.new_name("kukuri_pg_pool")
  use pg_cfg <- result.try(
    pg_store.config_from_url(pool_name, db.database_url, db.pool_size)
    |> result.map_error(InvalidDatabaseConfig),
  )
  let sup_builder =
    static_supervisor.new(static_supervisor.OneForOne)
    |> static_supervisor.add(pog.supervised(pg_cfg))
  use started <- result.try(
    static_supervisor.start(sup_builder)
    |> result.map_error(fn(err) {
      DatabasePoolStartFailed(format_actor_start_error(err))
    }),
  )
  Ok(#(started.pid, pog.named_connection(pool_name)))
}

fn start_notifier(
  mode: config.NotifierMode,
  database_url: String,
  conn: pog.Connection,
) -> Result(#(ManagedNotifier, NotifierPort), AppStartError) {
  case mode {
    NoopNotifierMode -> Ok(#(ManagedNoop, notifier.noop_notifier()))
    LocalNotifierMode -> {
      use started <- result.try(
        notifier.start_local_notifier()
        |> result.map_error(fn(err) {
          NotifierStartFailed(format_actor_start_error(err))
        }),
      )
      Ok(#(
        ManagedLocal(started.data, started.pid),
        notifier.local_port(started.data),
      ))
    }
    PostgresNotifierMode -> {
      use direct_cfg <- result.try(
        notifier.direct_pg_config_from_url(database_url)
        |> result.map_error(InvalidDatabaseConfig),
      )
      use started <- result.try(
        notifier.start_postgres_notifier(direct_cfg, conn)
        |> result.map_error(fn(err) {
          NotifierStartFailed(format_actor_start_error(err))
        }),
      )
      Ok(#(
        ManagedPostgres(started.data, started.pid),
        notifier.postgres_port(started.data),
      ))
    }
  }
}

fn stop_notifier_with_monitor(pid: Pid, stop_fn: fn() -> Nil) -> Nil {
  let mon = process.monitor(pid)
  let _ = exception.rescue(stop_fn)
  let down_sel =
    process.new_selector()
    |> process.select_specific_monitor(mon, fn(_) { Nil })
  case process.selector_receive(down_sel, within: notifier_kill_timeout_ms) {
    Ok(Nil) -> {
      process.demonitor_process(mon)
      drain_exit_ffi(pid)
    }
    Error(Nil) -> {
      process.demonitor_process(mon)
      kill_and_wait_ffi(pid, notifier_kill_timeout_ms)
    }
  }
}

fn stop_managed_notifier(managed: ManagedNotifier) -> Nil {
  case managed {
    ManagedNoop -> Nil
    ManagedLocal(n, pid) ->
      stop_notifier_with_monitor(pid, fn() { notifier.stop_local_notifier(n) })
    ManagedPostgres(n, pid) ->
      stop_notifier_with_monitor(pid, fn() {
        notifier.stop_postgres_notifier(n)
      })
  }
}

pub fn shutdown(running: RunningApp) -> Nil {
  shutdown_with_options(
    running,
    running.shutdown_config.drain_grace_ms,
    running.shutdown_config.shutdown_timeout_ms,
  )
}

pub fn shutdown_with_options(
  running: RunningApp,
  drain_grace_ms: Int,
  timeout_ms: Int,
) -> Nil {
  let prev_trap = set_trap_exits(True)
  use <- exception.defer(fn() {
    let _ = set_trap_exits(prev_trap)
    Nil
  })
  runtime.begin_drain(running.drain_controller)
  case drain_grace_ms > 0 {
    True -> process.sleep(drain_grace_ms)
    False -> Nil
  }
  let safe_timeout = int.max(timeout_ms, 100)
  stop_supervisor_cleanly(running.runtime_sup_pid, safe_timeout)
  drain_exit_ffi(running.runtime_sup_pid)
  stop_managed_notifier(running.notifier)
  stop_supervisor_cleanly(running.pg_sup_pid, safe_timeout)
  drain_exit_ffi(running.pg_sup_pid)
  observability.restore_otp_logger(running.prev_otp_logger)
}

fn stop_supervisor_cleanly(pid: Pid, timeout_ms: Int) -> Nil {
  stop_supervisor_ffi(pid, timeout_ms)
}

type AwaitEvent {
  OsSignal(String)
  IgnoredSignal
  SupervisorDown
  NotifierDown
}

pub fn await_shutdown(running: RunningApp) -> Result(String, String) {
  await_shutdown_with_ready_hook(running, fn() { Nil })
}

pub fn await_shutdown_with_ready_hook(
  running: RunningApp,
  on_ready: fn() -> Nil,
) -> Result(String, String) {
  let prev_trap = set_trap_exits(True)
  use <- exception.defer(fn() {
    let _ = set_trap_exits(prev_trap)
    Nil
  })
  use ref <- result.try(case os_signal_install(process.self()) {
    Ok(r) -> Ok(r)
    Error(err) -> {
      shutdown_with_options(
        running,
        0,
        running.shutdown_config.shutdown_timeout_ms,
      )
      Error(err)
    }
  })
  use <- exception.defer(fn() { os_signal_uninstall(ref) })

  let runtime_mon = process.monitor(running.runtime_sup_pid)
  let pg_mon = process.monitor(running.pg_sup_pid)
  let notifier_mon = case running.notifier {
    ManagedNoop -> None
    ManagedLocal(_, pid) -> Some(process.monitor(pid))
    ManagedPostgres(_, pid) -> Some(process.monitor(pid))
  }
  use <- exception.defer(fn() {
    process.demonitor_process(runtime_mon)
    process.demonitor_process(pg_mon)
    case notifier_mon {
      None -> Nil
      Some(m) -> process.demonitor_process(m)
    }
  })

  let notifier_dead = case running.notifier {
    ManagedNoop -> False
    ManagedLocal(_, pid) | ManagedPostgres(_, pid) -> !is_process_alive_ffi(pid)
  }
  case
    !is_process_alive_ffi(running.runtime_sup_pid)
    || !is_process_alive_ffi(running.pg_sup_pid),
    notifier_dead
  {
    True, _ -> {
      shutdown_with_options(
        running,
        0,
        running.shutdown_config.shutdown_timeout_ms,
      )
      Error("supervisor_exited_unexpectedly")
    }
    False, True -> {
      shutdown_with_options(
        running,
        0,
        running.shutdown_config.shutdown_timeout_ms,
      )
      Error("notifier_exited_unexpectedly")
    }
    False, False -> {
      let signal_tag = atom.create("kukuri_os_signal")
      let base_sel =
        process.new_selector()
        |> process.select_record(tag: signal_tag, fields: 2, mapping: fn(msg) {
          case match_signal_msg(msg, ref) {
            Ok(sig_name) -> OsSignal(sig_name)
            Error(Nil) -> IgnoredSignal
          }
        })
        |> process.select_specific_monitor(runtime_mon, fn(_) { SupervisorDown })
        |> process.select_specific_monitor(pg_mon, fn(_) { SupervisorDown })
      let sel = case notifier_mon {
        None -> base_sel
        Some(m) ->
          process.select_specific_monitor(base_sel, m, fn(_) { NotifierDown })
      }

      on_ready()
      await_shutdown_loop(running, sel)
    }
  }
}

fn await_shutdown_loop(
  running: RunningApp,
  sel: process.Selector(AwaitEvent),
) -> Result(String, String) {
  case process.selector_receive_forever(sel) {
    IgnoredSignal -> await_shutdown_loop(running, sel)
    OsSignal(sig_name) -> {
      shutdown(running)
      Ok(sig_name)
    }
    SupervisorDown -> {
      shutdown_with_options(
        running,
        0,
        running.shutdown_config.shutdown_timeout_ms,
      )
      Error("supervisor_exited_unexpectedly")
    }
    NotifierDown -> {
      shutdown_with_options(
        running,
        0,
        running.shutdown_config.shutdown_timeout_ms,
      )
      Error("notifier_exited_unexpectedly")
    }
  }
}

fn with_single_pg_conn(
  db: DatabaseConfig,
  f: fn(pog.Connection) -> Result(a, AppStartError),
) -> Result(a, AppStartError) {
  let prev_trap = set_trap_exits(True)
  use <- exception.defer(fn() {
    let _ = set_trap_exits(prev_trap)
    Nil
  })
  let single_conn_db = config.DatabaseConfig(..db, pool_size: 1)
  use #(pg_sup_pid, conn) <- result.try(start_pg_pool(single_conn_db))
  use <- exception.defer(fn() {
    stop_supervisor_cleanly(pg_sup_pid, cleanup_timeout_ms)
    drain_exit_ffi(pg_sup_pid)
  })
  case
    exception.rescue(fn() {
      use _ <- result.try(
        pg_store.wait_until_ready(conn, single_conn_db.connect_timeout_ms)
        |> result.map_error(DatabaseNotReady),
      )
      f(conn)
    })
  {
    Ok(res) -> res
    Error(_) -> Error(UnexpectedStartupPanic("cli_operation_panicked"))
  }
}

pub fn with_database_connection(
  db: DatabaseConfig,
  f: fn(pog.Connection) -> Result(a, AppStartError),
) -> Result(a, AppStartError) {
  with_single_pg_conn(db, f)
}

pub fn run_migrations(db: DatabaseConfig) -> Result(Nil, AppStartError) {
  with_single_pg_conn(db, fn(conn) {
    pg_schema.migrate(conn) |> result.map_error(MigrationFailed)
  })
}

pub fn migration_status(
  db: DatabaseConfig,
) -> Result(pg_schema.SchemaMigrationStatus, AppStartError) {
  with_single_pg_conn(db, fn(conn) {
    pg_schema.migration_status(conn) |> result.map_error(MigrationFailed)
  })
}

pub fn run_rewrap_keys(
  cfg: RewrapKeysConfig,
) -> Result(pg_store.RewrapKeysSummary, AppStartError) {
  use #(current_protector, fallback_unwrapper) <- result.try(
    adapter.jwe_aes256_gcm_rewrap_protectors(
      cfg.key_encryption_key,
      cfg.previous_key_encryption_keys,
    )
    |> result.map_error(InvalidKeyEncryptionKey),
  )
  with_single_pg_conn(cfg.database, fn(conn) {
    pg_store.rewrap_private_keys(conn, current_protector, fallback_unwrapper)
    |> result.map_error(RewrapKeysFailed)
  })
}

pub fn run_bootstrap_key(
  cfg: BootstrapKeyConfig,
  key_id_raw: String,
) -> Result(Nil, AppStartError) {
  use key_id <- result.try(
    mikoshi_kernel.new_key_id(key_id_raw)
    |> result.map_error(fn(_) { InvalidKeyId("invalid key_id") }),
  )
  with_single_pg_conn(cfg.database, fn(conn) {
    let app_store = pg_store.new_store(conn)
    let usecase_cfg = types.default_config(cfg.issuer)
    use app_deps <- result.try(
      runtime.new_production_deps(
        config: usecase_cfg,
        store: app_store,
        secrets: cfg.secrets,
        id_token_claims: id_token_claims.default_oidc_id_token_claims(),
        authn: authn.trusted_in_process_authn(),
      )
      |> result.map_error(DepsBuildFailed),
    )
    admin_service.init_signing_key(app_deps, key_id)
    |> result.map_error(BootstrapKeyFailed)
  })
}

fn format_actor_start_error(err: actor.StartError) -> String {
  case err {
    actor.InitTimeout -> "init_timeout"
    actor.InitFailed(reason) -> reason
    actor.InitExited(_) -> "init_exited"
  }
}

fn format_store_error(err: store.StoreError) -> String {
  case err {
    store.Retryable(reason) -> "retryable: " <> reason
    store.StorageFailure(reason) -> reason
    store.Conflict(reason) -> "conflict: " <> reason
    store.NotFound(entity) -> "not_found: " <> entity
  }
}

fn is_rewrap_decrypt_failure(err: store.StoreError) -> Bool {
  case err {
    store.StorageFailure(reason) ->
      string.starts_with(reason, "failed_to_unwrap_private_key:")
      && string.ends_with(reason, ":decrypt_failed")
    _ -> False
  }
}

pub fn format_start_error(err: AppStartError) -> String {
  case err {
    InvalidDatabaseConfig(reason) -> "invalid database config: " <> reason
    DatabasePoolStartFailed(reason) -> "database pool start failed: " <> reason
    DatabaseNotReady(e) -> "database not ready: " <> format_store_error(e)
    MigrationFailed(e) -> "migration failed: " <> format_store_error(e)
    RewrapKeysFailed(e) ->
      case is_rewrap_decrypt_failure(e) {
        True ->
          "rewrap keys failed: "
          <> format_store_error(e)
          <> " (ensure KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS includes every active legacy KEK)"
        False -> "rewrap keys failed: " <> format_store_error(e)
      }
    InvalidKeyEncryptionKey(reason) -> "invalid key encryption key: " <> reason
    NotifierStartFailed(reason) -> "notifier start failed: " <> reason
    ExtensionInitFailed(reason) -> "extension init failed: " <> reason
    DepsBuildFailed(e) -> "deps build failed: " <> string.inspect(e)
    InvalidTopology(e) -> "invalid runtime topology: " <> string.inspect(e)
    RuntimeStartFailed(reason) -> "runtime start failed: " <> reason
    InvalidKeyId(reason) -> "invalid key id: " <> reason
    BootstrapKeyFailed(e) -> "bootstrap key failed: " <> string.inspect(e)
    TransportInitFailed(reason) -> "bcl transport init failed: " <> reason
    UnsupportedStandaloneLoginMode ->
      "KUKURI_INTERNAL_LOGIN_MODE=signed_assertion requires injecting a signature-verifying AuthnPort via app.start(cfg, ports); for trusted standalone deployments behind mTLS/VPC, explicitly set KUKURI_INTERNAL_LOGIN_MODE=trusted_direct"
    UnexpectedStartupPanic(reason) -> "unexpected startup error: " <> reason
  }
}
