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
import kagura/notifier.{
  type LocalNotifier, type NotifierPort, type PostgresNotifier,
}
import kagura/postgres as kagura_pg
import kukuri/bcl/transport as bcl_transport
import kukuri/config.{
  type AppConfig, type BootstrapKeyConfig, type DatabaseConfig,
  type ShutdownConfig, LocalNotifierMode, NoopNotifierMode, PostgresNotifierMode,
}
import kukuri/http/internal as http_internal
import kukuri/http/ops as http_ops
import kukuri/http/server as http_server
import kukuri/port/authn.{type AuthnPort}
import kukuri/port/bcl_client.{type BclTransportPort, type DnsResolverPort}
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

type SignalRef

@external(erlang, "os_signal_ffi", "install")
fn os_signal_install(target: Pid) -> Result(SignalRef, String)

@external(erlang, "os_signal_ffi", "uninstall")
fn os_signal_uninstall(ref: SignalRef) -> Nil

@external(erlang, "os_signal_ffi", "match_signal_msg")
fn match_signal_msg(msg: Dynamic, ref: SignalRef) -> Result(String, Nil)

@external(erlang, "os_signal_ffi", "stop_supervisor")
fn stop_supervisor_ffi(pid: Pid, timeout_ms: Int) -> Nil

pub type AppPorts {
  AppPorts(
    authn: AuthnPort,
    id_token_claims: IdTokenClaimsPort,
    userinfo_claims: UserInfoClaimsPort,
    dns: DnsResolverPort,
    bcl_transport: BclTransportPort,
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
  ManagedPostgres(PostgresNotifier)
  ManagedLocal(LocalNotifier)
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
    shutdown_config: ShutdownConfig,
  )
}

pub type AppStartError {
  InvalidDatabaseConfig(String)
  DatabasePoolStartFailed(String)
  DatabaseNotReady(store.StoreError)
  MigrationFailed(store.StoreError)
  NotifierStartFailed(String)
  DepsBuildFailed(RuntimeDepsError)
  InvalidTopology(runtime.RuntimeTopologyError)
  RuntimeStartFailed(String)
  InvalidKeyId(String)
  BootstrapKeyFailed(UsecaseError)
  TransportInitFailed(String)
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

pub fn default_production_ports() -> Result(AppPorts, AppStartError) {
  use bcl_t <- result.try(
    bcl_transport.erlang_https_transport()
    |> result.map_error(TransportInitFailed),
  )
  Ok(AppPorts(
    authn: authn.trusted_in_process_authn(),
    id_token_claims: id_token_claims.default_oidc_id_token_claims(),
    userinfo_claims: userinfo_claims.default_oidc_userinfo_claims(),
    dns: bcl_transport.erlang_dns_resolver(),
    bcl_transport: bcl_t,
  ))
}

pub fn start(
  cfg: AppConfig,
  ports: AppPorts,
) -> Result(RunningApp, AppStartError) {
  use #(pg_sup_pid, conn) <- result.try(start_pg_pool(cfg.database))
  case start_with_pg(cfg, ports, pg_sup_pid, conn) {
    Ok(running) -> Ok(running)
    Error(err) -> {
      stop_supervisor_cleanly(pg_sup_pid, cleanup_timeout_ms)
      Error(err)
    }
  }
}

fn start_with_pg(
  cfg: AppConfig,
  ports: AppPorts,
  pg_sup_pid: Pid,
  conn: pog.Connection,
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
    start_with_notifier(
      cfg,
      ports,
      pg_sup_pid,
      conn,
      managed_notifier,
      notifier_port,
    )
  {
    Ok(running) -> Ok(running)
    Error(err) -> {
      stop_managed_notifier(managed_notifier)
      Error(err)
    }
  }
}

fn start_with_notifier(
  cfg: AppConfig,
  ports: AppPorts,
  pg_sup_pid: Pid,
  conn: pog.Connection,
  managed_notifier: ManagedNotifier,
  notifier_port: NotifierPort,
) -> Result(RunningApp, AppStartError) {
  let app_store = pg_store.new_store_with_notifier(conn, notifier_port)
  let kagura_backend = kagura_pg.new_backend(conn)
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
  let drain_ctrl = runtime.new_drain_controller()

  let public_port_box = process.new_subject()
  let internal_port_box = process.new_subject()
  let ops_port_box = process.new_subject()

  let public_listener = case cfg.public_role {
    None -> None
    Some(role) ->
      Some(#(
        http_server.with_on_listen(role.bind, fn(port, _scheme, _addr) {
          process.send(public_port_box, port)
        }),
        role.config,
      ))
  }
  let internal_listener = case cfg.internal_role {
    None -> None
    Some(role) ->
      Some(#(
        http_server.with_on_listen(role.bind, fn(port, _scheme, _addr) {
          process.send(internal_port_box, port)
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
          process.send(ops_port_box, port)
        }),
        http_ops.new_config_with_drain_check(
          issuer: cfg.usecase_config.issuer,
          is_draining: fn() { runtime.is_draining(drain_ctrl) },
        ),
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

  use started_res <- result.try(
    runtime.start_supervised(app_deps, roles)
    |> result.map_error(InvalidTopology),
  )
  use started <- result.try(
    started_res
    |> result.map_error(fn(err) {
      RuntimeStartFailed(format_actor_start_error(err))
    }),
  )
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
        shutdown_config: cfg.shutdown,
      ))
    Error(err) -> {
      stop_supervisor_cleanly(runtime_sup_pid, cleanup_timeout_ms)
      Error(err)
    }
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
      Ok(#(ManagedLocal(started.data), notifier.local_port(started.data)))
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
      Ok(#(ManagedPostgres(started.data), notifier.postgres_port(started.data)))
    }
  }
}

fn stop_managed_notifier(managed: ManagedNotifier) -> Nil {
  let _ = case managed {
    ManagedNoop -> Ok(Nil)
    ManagedLocal(n) ->
      exception.rescue(fn() { notifier.stop_local_notifier(n) })
    ManagedPostgres(n) ->
      exception.rescue(fn() { notifier.stop_postgres_notifier(n) })
  }
  Nil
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
  runtime.begin_drain(running.drain_controller)
  case drain_grace_ms > 0 {
    True -> process.sleep(drain_grace_ms)
    False -> Nil
  }
  let safe_timeout = int.max(timeout_ms, 100)
  stop_supervisor_cleanly(running.runtime_sup_pid, safe_timeout)
  stop_managed_notifier(running.notifier)
  stop_supervisor_cleanly(running.pg_sup_pid, safe_timeout)
}

fn stop_supervisor_cleanly(pid: Pid, timeout_ms: Int) -> Nil {
  stop_supervisor_ffi(pid, timeout_ms)
}

type AwaitEvent {
  OsSignal(String)
  IgnoredSignal
  SupervisorDown
}

pub fn await_shutdown(running: RunningApp) -> Result(String, String) {
  await_shutdown_with_ready_hook(running, fn() { Nil })
}

pub fn await_shutdown_with_ready_hook(
  running: RunningApp,
  on_ready: fn() -> Nil,
) -> Result(String, String) {
  use ref <- result.try(os_signal_install(process.self()))
  use <- exception.defer(fn() { os_signal_uninstall(ref) })

  let runtime_mon = process.monitor(running.runtime_sup_pid)
  let pg_mon = process.monitor(running.pg_sup_pid)
  use <- exception.defer(fn() {
    process.demonitor_process(runtime_mon)
    process.demonitor_process(pg_mon)
  })

  let signal_tag = atom.create("kukuri_os_signal")
  let sel =
    process.new_selector()
    |> process.select_record(tag: signal_tag, fields: 2, mapping: fn(msg) {
      case match_signal_msg(msg, ref) {
        Ok(sig_name) -> OsSignal(sig_name)
        Error(Nil) -> IgnoredSignal
      }
    })
    |> process.select_specific_monitor(runtime_mon, fn(_) { SupervisorDown })
    |> process.select_specific_monitor(pg_mon, fn(_) { SupervisorDown })

  on_ready()
  await_shutdown_loop(running, sel)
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
  }
}

pub fn run_migrations(db: DatabaseConfig) -> Result(Nil, AppStartError) {
  use #(pg_sup_pid, conn) <- result.try(start_pg_pool(db))
  use <- exception.defer(fn() {
    stop_supervisor_cleanly(pg_sup_pid, cleanup_timeout_ms)
  })
  use _ <- result.try(
    pg_store.wait_until_ready(conn, db.connect_timeout_ms)
    |> result.map_error(DatabaseNotReady),
  )
  pg_schema.migrate(conn) |> result.map_error(MigrationFailed)
}

pub fn run_bootstrap_key(
  cfg: BootstrapKeyConfig,
  key_id_raw: String,
) -> Result(Nil, AppStartError) {
  use key_id <- result.try(
    mikoshi_kernel.new_key_id(key_id_raw)
    |> result.map_error(fn(_) { InvalidKeyId("invalid key_id") }),
  )
  use #(pg_sup_pid, conn) <- result.try(start_pg_pool(cfg.database))
  use <- exception.defer(fn() {
    stop_supervisor_cleanly(pg_sup_pid, cleanup_timeout_ms)
  })
  use _ <- result.try(
    pg_store.wait_until_ready(conn, cfg.database.connect_timeout_ms)
    |> result.map_error(DatabaseNotReady),
  )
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
}

fn format_actor_start_error(err: actor.StartError) -> String {
  case err {
    actor.InitTimeout -> "init_timeout"
    actor.InitFailed(reason) -> reason
    actor.InitExited(_) -> "init_exited"
  }
}

pub fn format_start_error(err: AppStartError) -> String {
  case err {
    InvalidDatabaseConfig(reason) -> "invalid database config: " <> reason
    DatabasePoolStartFailed(reason) -> "database pool start failed: " <> reason
    DatabaseNotReady(e) -> "database not ready: " <> string.inspect(e)
    MigrationFailed(e) -> "migration failed: " <> string.inspect(e)
    NotifierStartFailed(reason) -> "notifier start failed: " <> reason
    DepsBuildFailed(e) -> "deps build failed: " <> string.inspect(e)
    InvalidTopology(e) -> "invalid runtime topology: " <> string.inspect(e)
    RuntimeStartFailed(reason) -> "runtime start failed: " <> reason
    InvalidKeyId(reason) -> "invalid key id: " <> reason
    BootstrapKeyFailed(e) -> "bootstrap key failed: " <> string.inspect(e)
    TransportInitFailed(reason) -> "bcl transport init failed: " <> reason
  }
}
