import envoy
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import kagura
import kagura/notifier
import kukuri/crypto/adapter
import kukuri/http/internal as http_internal
import kukuri/http/public as http_public
import kukuri/http/server as http_server
import kukuri/observability
import kukuri/port/bcl_client
import kukuri/postgres/store as pg_store
import kukuri/runtime
import kukuri/usecase/types
import kukuri/worker/bcl_worker
import kukuri/worker/maintenance_worker
import kukuri_grant/refresh
import mikoshi_kernel.{type IssuerUri}

const default_roles_csv = "public,internal,ops,bcl_worker,maintenance_worker"

const default_db_pool_size = 10

const default_db_connect_timeout_ms = 10_000

const default_public_host = "127.0.0.1"

const default_public_port = 8080

const default_internal_host = "127.0.0.1"

const default_internal_port = 8081

const default_ops_host = "127.0.0.1"

const default_ops_port = 9090

const default_ops_max_body_bytes = 4096

const default_shutdown_drain_ms = 5000

const default_shutdown_timeout_ms = 30_000

@external(erlang, "os_signal_ffi", "default_node_id_raw")
fn default_node_id_raw() -> String

pub type NotifierMode {
  PostgresNotifierMode
  LocalNotifierMode
  NoopNotifierMode
}

pub type DatabaseConfig {
  DatabaseConfig(
    database_url: String,
    pool_size: Int,
    connect_timeout_ms: Int,
    auto_migrate: Bool,
  )
}

pub type PublicRoleConfig {
  PublicRoleConfig(
    bind: http_server.BindConfig,
    config: http_public.PublicConfig,
  )
}

pub type InternalRoleConfig {
  InternalRoleConfig(
    bind: http_server.BindConfig,
    config: http_internal.InternalConfig,
    login_submission_mode: http_internal.LoginSubmissionMode,
  )
}

pub type OpsRoleConfig {
  OpsRoleConfig(bind: http_server.BindConfig)
}

pub type ShutdownConfig {
  ShutdownConfig(drain_grace_ms: Int, shutdown_timeout_ms: Int)
}

pub type ObservabilityConfig {
  ObservabilityConfig(
    log_format: observability.LogFormat,
    log_level: observability.LogLevel,
  )
}

pub type BootstrapKeyConfig {
  BootstrapKeyConfig(
    issuer: IssuerUri,
    database: DatabaseConfig,
    secrets: runtime.PepperedSecrets,
  )
}

pub type RewrapKeysConfig {
  RewrapKeysConfig(
    database: DatabaseConfig,
    key_encryption_key: BitArray,
    previous_key_encryption_keys: List(BitArray),
  )
}

pub type AppConfig {
  AppConfig(
    usecase_config: types.Config,
    database: DatabaseConfig,
    secrets: runtime.PepperedSecrets,
    node_id: kagura.NodeId,
    notifier_mode: NotifierMode,
    public_role: Option(PublicRoleConfig),
    internal_role: Option(InternalRoleConfig),
    ops_role: Option(OpsRoleConfig),
    bcl_worker: Option(bcl_worker.BclWorkerConfig),
    maintenance_worker: Option(maintenance_worker.MaintenanceConfig),
    shutdown: ShutdownConfig,
    observability: ObservabilityConfig,
  )
}

pub type ConfigLoadError {
  MissingEnvVar(name: String)
  InvalidEnvVar(name: String, reason: String)
  InvalidUsecaseConfig(types.ConfigError)
  InvalidDatabaseUrl(String)
  InvalidPublicConfig(http_public.PublicConfigError)
  InvalidInternalConfig(http_internal.InternalConfigError)
  InvalidBindConfig(role: String, error: http_server.BindConfigError)
  InvalidBclWorkerConfig(bcl_worker.BclWorkerConfigError)
  InvalidMaintenanceConfig(maintenance_worker.MaintenanceConfigError)
  InvalidTopology(runtime.RuntimeTopologyError)
}

type RoleSet {
  RoleSet(
    public: Bool,
    internal: Bool,
    ops: Bool,
    bcl_worker: Bool,
    maintenance_worker: Bool,
  )
}

pub fn load_from_env() -> Result(AppConfig, ConfigLoadError) {
  from_lookup(envoy.get)
}

pub fn load_database_config_from_env() -> Result(
  DatabaseConfig,
  ConfigLoadError,
) {
  database_config_from_lookup(envoy.get)
}

pub fn load_bootstrap_key_config_from_env() -> Result(
  BootstrapKeyConfig,
  ConfigLoadError,
) {
  bootstrap_key_config_from_lookup(envoy.get)
}

pub fn load_rewrap_keys_config_from_env() -> Result(
  RewrapKeysConfig,
  ConfigLoadError,
) {
  rewrap_keys_config_from_lookup(envoy.get)
}

pub fn database_config_from_lookup(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(DatabaseConfig, ConfigLoadError) {
  parse_database_config(lookup, NoopNotifierMode)
}

pub fn bootstrap_key_config_from_lookup(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(BootstrapKeyConfig, ConfigLoadError) {
  use issuer <- result.try(parse_issuer(lookup))
  use database <- result.try(parse_database_config(lookup, NoopNotifierMode))
  use secrets <- result.try(parse_secrets(lookup))
  Ok(BootstrapKeyConfig(issuer: issuer, database: database, secrets: secrets))
}

pub fn rewrap_keys_config_from_lookup(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(RewrapKeysConfig, ConfigLoadError) {
  use database <- result.try(parse_database_config(lookup, NoopNotifierMode))
  use #(current_kek, previous_keks) <- result.try(parse_kek_ring(lookup))
  Ok(RewrapKeysConfig(
    database: database,
    key_encryption_key: current_kek,
    previous_key_encryption_keys: previous_keks,
  ))
}

pub fn from_lookup(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(AppConfig, ConfigLoadError) {
  use issuer <- result.try(parse_issuer(lookup))
  use usecase_config <- result.try(parse_usecase_config(lookup, issuer))
  use roles <- result.try(parse_roles(lookup))
  use notifier_mode <- result.try(parse_notifier_mode(lookup))
  use database <- result.try(parse_database_config(lookup, notifier_mode))
  use secrets <- result.try(parse_secrets(lookup))
  use node_id <- result.try(parse_node_id(lookup))

  use public_role <- result.try(case roles.public {
    False -> Ok(None)
    True -> parse_public_role(lookup, issuer) |> result.map(Some)
  })
  use internal_role <- result.try(case roles.internal {
    False -> Ok(None)
    True -> parse_internal_role(lookup, issuer) |> result.map(Some)
  })
  use ops_role <- result.try(case roles.ops {
    False -> Ok(None)
    True -> parse_ops_role(lookup) |> result.map(Some)
  })

  let binds =
    []
    |> prepend_bind(public_role, fn(r: PublicRoleConfig) { r.bind })
    |> prepend_bind(internal_role, fn(r: InternalRoleConfig) { r.bind })
    |> prepend_bind(ops_role, fn(r: OpsRoleConfig) { r.bind })
  use _ <- result.try(
    runtime.validate_listener_binds(binds) |> result.map_error(InvalidTopology),
  )

  use bcl_cfg <- result.try(case roles.bcl_worker {
    False -> Ok(None)
    True -> parse_bcl_worker_config(lookup) |> result.map(Some)
  })
  use maint_cfg <- result.try(case roles.maintenance_worker {
    False -> Ok(None)
    True -> parse_maintenance_config(lookup) |> result.map(Some)
  })
  use shutdown <- result.try(parse_shutdown_config(lookup))
  use obs_cfg <- result.try(parse_observability_config(lookup))

  Ok(AppConfig(
    usecase_config: usecase_config,
    database: database,
    secrets: secrets,
    node_id: node_id,
    notifier_mode: notifier_mode,
    public_role: public_role,
    internal_role: internal_role,
    ops_role: ops_role,
    bcl_worker: bcl_cfg,
    maintenance_worker: maint_cfg,
    shutdown: shutdown,
    observability: obs_cfg,
  ))
}

fn prepend_bind(
  acc: List(http_server.BindConfig),
  role: Option(a),
  get_bind: fn(a) -> http_server.BindConfig,
) -> List(http_server.BindConfig) {
  case role {
    None -> acc
    Some(r) -> [get_bind(r), ..acc]
  }
}

fn lookup_optional_non_empty(
  lookup: fn(String) -> Result(String, Nil),
  name: String,
) -> Option(String) {
  case lookup(name) {
    Error(Nil) -> None
    Ok(raw) ->
      case string.trim(raw) {
        "" -> None
        trimmed -> Some(trimmed)
      }
  }
}

fn lookup_required(
  lookup: fn(String) -> Result(String, Nil),
  name: String,
) -> Result(String, ConfigLoadError) {
  case lookup(name) {
    Error(Nil) -> Error(MissingEnvVar(name))
    Ok(raw) ->
      case string.trim(raw) == "" {
        True -> Error(InvalidEnvVar(name, "must not be blank"))
        False -> Ok(raw)
      }
  }
}

fn parse_optional_int(
  lookup: fn(String) -> Result(String, Nil),
  name: String,
  default: Int,
  min_val: Int,
  max_val: Int,
) -> Result(Int, ConfigLoadError) {
  case lookup_optional_non_empty(lookup, name) {
    None -> Ok(default)
    Some(raw) ->
      case int.parse(raw) {
        Ok(n) if n >= min_val && n <= max_val -> Ok(n)
        Ok(_) ->
          Error(InvalidEnvVar(
            name,
            "must be between "
              <> int.to_string(min_val)
              <> " and "
              <> int.to_string(max_val),
          ))
        Error(Nil) -> Error(InvalidEnvVar(name, "must be an integer"))
      }
  }
}

fn parse_optional_positive_int(
  lookup: fn(String) -> Result(String, Nil),
  name: String,
  default: Int,
) -> Result(Int, ConfigLoadError) {
  case lookup_optional_non_empty(lookup, name) {
    None -> Ok(default)
    Some(raw) ->
      case int.parse(raw) {
        Ok(n) if n > 0 -> Ok(n)
        Ok(_) -> Error(InvalidEnvVar(name, "must be a positive integer"))
        Error(Nil) -> Error(InvalidEnvVar(name, "must be an integer"))
      }
  }
}

fn parse_optional_bool(
  lookup: fn(String) -> Result(String, Nil),
  name: String,
  default: Bool,
) -> Result(Bool, ConfigLoadError) {
  case lookup_optional_non_empty(lookup, name) {
    None -> Ok(default)
    Some(raw) ->
      case string.lowercase(raw) {
        "true" | "1" -> Ok(True)
        "false" | "0" -> Ok(False)
        _ -> Error(InvalidEnvVar(name, "must be true, false, 1, or 0"))
      }
  }
}

fn parse_issuer(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(IssuerUri, ConfigLoadError) {
  use raw <- result.try(lookup_required(lookup, "KUKURI_ISSUER"))
  mikoshi_kernel.new_issuer_uri(raw)
  |> result.map_error(fn(_) {
    InvalidEnvVar("KUKURI_ISSUER", "must be a valid https issuer URI")
  })
}

fn parse_usecase_config(
  lookup: fn(String) -> Result(String, Nil),
  issuer: IssuerUri,
) -> Result(types.Config, ConfigLoadError) {
  let d = types.default_config(issuer)
  use par_ttl <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_PAR_TTL_SECONDS",
    d.par_ttl_seconds,
  ))
  use login_ttl <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_LOGIN_TTL_SECONDS",
    d.login_ttl_seconds,
  ))
  use verifier_ttl <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_VERIFIER_TTL_SECONDS",
    d.verifier_ttl_seconds,
  ))
  use consent_ttl <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_CONSENT_TTL_SECONDS",
    d.consent_ttl_seconds,
  ))
  use max_flow_ttl <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_MAX_FLOW_LIFETIME_SECONDS",
    d.max_flow_lifetime_seconds,
  ))
  use consent_record_ttl <- result.try(
    case
      lookup_optional_non_empty(lookup, "KUKURI_CONSENT_RECORD_TTL_SECONDS")
    {
      None -> Ok(d.consent_record_ttl_seconds)
      Some(raw) ->
        case int.parse(raw) {
          Ok(n) if n > 0 -> Ok(Some(n))
          Ok(_) ->
            Error(InvalidEnvVar(
              "KUKURI_CONSENT_RECORD_TTL_SECONDS",
              "must be a positive integer",
            ))
          Error(Nil) ->
            Error(InvalidEnvVar(
              "KUKURI_CONSENT_RECORD_TTL_SECONDS",
              "must be an integer",
            ))
        }
    },
  )
  use code_ttl <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_CODE_TTL_SECONDS",
    d.code_ttl_seconds,
  ))
  use session_idle <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_SESSION_IDLE_TTL_SECONDS",
    d.session_idle_ttl_seconds,
  ))
  use session_abs <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_SESSION_ABSOLUTE_TTL_SECONDS",
    d.session_absolute_ttl_seconds,
  ))
  use at_ttl <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_ACCESS_TOKEN_TTL_SECONDS",
    d.access_token_ttl_seconds,
  ))
  use id_ttl <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_ID_TOKEN_TTL_SECONDS",
    d.id_token_ttl_seconds,
  ))
  use rt_idle <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_REFRESH_IDLE_TTL_SECONDS",
    d.refresh_idle_ttl_seconds,
  ))
  use rt_abs <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_REFRESH_ABSOLUTE_TTL_SECONDS",
    d.refresh_absolute_ttl_seconds,
  ))
  use rt_grace <- result.try(parse_optional_int(
    lookup,
    "KUKURI_REFRESH_GRACE_SECONDS",
    d.refresh_grace_seconds,
    0,
    refresh.max_grace_period_seconds,
  ))
  use client_rot <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_CLIENT_SECRET_ROTATION_TTL_SECONDS",
    d.client_secret_rotation_ttl_seconds,
  ))
  use min_pub <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_MIN_KEY_PUBLISH_SECONDS",
    d.min_key_publish_seconds,
  ))
  use min_ret <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_MIN_KEY_RETAIN_SECONDS",
    d.min_key_retain_seconds,
  ))
  use logout_ttl <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_LOGOUT_TOKEN_TTL_SECONDS",
    d.logout_token_ttl_seconds,
  ))
  let cfg =
    types.Config(
      issuer: issuer,
      par_ttl_seconds: par_ttl,
      login_ttl_seconds: login_ttl,
      verifier_ttl_seconds: verifier_ttl,
      consent_ttl_seconds: consent_ttl,
      max_flow_lifetime_seconds: max_flow_ttl,
      consent_record_ttl_seconds: consent_record_ttl,
      code_ttl_seconds: code_ttl,
      session_idle_ttl_seconds: session_idle,
      session_absolute_ttl_seconds: session_abs,
      access_token_ttl_seconds: at_ttl,
      id_token_ttl_seconds: id_ttl,
      refresh_idle_ttl_seconds: rt_idle,
      refresh_absolute_ttl_seconds: rt_abs,
      refresh_grace_seconds: rt_grace,
      client_secret_rotation_ttl_seconds: client_rot,
      min_key_publish_seconds: min_pub,
      min_key_retain_seconds: min_ret,
      logout_token_ttl_seconds: logout_ttl,
    )
  types.validate_config(cfg) |> result.map_error(InvalidUsecaseConfig)
}

fn parse_roles(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(RoleSet, ConfigLoadError) {
  use raw <- result.try(case lookup("KUKURI_ROLES") {
    Error(Nil) -> Ok(default_roles_csv)
    Ok(v) ->
      case string.trim(v) == "" {
        True -> Error(InvalidEnvVar("KUKURI_ROLES", "must not be blank"))
        False -> Ok(v)
      }
  })
  let parts = string.split(raw, ",")
  list.try_fold(
    parts,
    RoleSet(
      public: False,
      internal: False,
      ops: False,
      bcl_worker: False,
      maintenance_worker: False,
    ),
    fn(set, part) {
      let name = string.lowercase(string.trim(part))
      case name {
        "" ->
          Error(InvalidEnvVar("KUKURI_ROLES", "must not contain empty items"))
        "public" ->
          case set.public {
            True ->
              Error(InvalidEnvVar("KUKURI_ROLES", "duplicate role: public"))
            False -> Ok(RoleSet(..set, public: True))
          }
        "internal" ->
          case set.internal {
            True ->
              Error(InvalidEnvVar("KUKURI_ROLES", "duplicate role: internal"))
            False -> Ok(RoleSet(..set, internal: True))
          }
        "ops" ->
          case set.ops {
            True -> Error(InvalidEnvVar("KUKURI_ROLES", "duplicate role: ops"))
            False -> Ok(RoleSet(..set, ops: True))
          }
        "bcl_worker" ->
          case set.bcl_worker {
            True ->
              Error(InvalidEnvVar("KUKURI_ROLES", "duplicate role: bcl_worker"))
            False -> Ok(RoleSet(..set, bcl_worker: True))
          }
        "maintenance_worker" ->
          case set.maintenance_worker {
            True ->
              Error(InvalidEnvVar(
                "KUKURI_ROLES",
                "duplicate role: maintenance_worker",
              ))
            False -> Ok(RoleSet(..set, maintenance_worker: True))
          }
        _ -> Error(InvalidEnvVar("KUKURI_ROLES", "unknown role: " <> name))
      }
    },
  )
}

fn parse_notifier_mode(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(NotifierMode, ConfigLoadError) {
  case lookup_optional_non_empty(lookup, "KUKURI_NOTIFIER_MODE") {
    None -> Ok(PostgresNotifierMode)
    Some(raw) ->
      case string.lowercase(raw) {
        "postgres" -> Ok(PostgresNotifierMode)
        "local" -> Ok(LocalNotifierMode)
        "noop" -> Ok(NoopNotifierMode)
        _ ->
          Error(InvalidEnvVar(
            "KUKURI_NOTIFIER_MODE",
            "must be postgres, local, or noop",
          ))
      }
  }
}

fn parse_database_config(
  lookup: fn(String) -> Result(String, Nil),
  notifier_mode: NotifierMode,
) -> Result(DatabaseConfig, ConfigLoadError) {
  use database_url <- result.try(case lookup("KUKURI_DATABASE_URL") {
    Ok(v) ->
      case string.trim(v) == "" {
        True -> Error(InvalidEnvVar("KUKURI_DATABASE_URL", "must not be blank"))
        False -> Ok(v)
      }
    Error(Nil) ->
      case lookup("DATABASE_URL") {
        Error(Nil) -> Error(MissingEnvVar("KUKURI_DATABASE_URL"))
        Ok(v) ->
          case string.trim(v) == "" {
            True -> Error(InvalidEnvVar("DATABASE_URL", "must not be blank"))
            False -> Ok(v)
          }
      }
  })
  use pool_size <- result.try(parse_optional_int(
    lookup,
    "KUKURI_DB_POOL_SIZE",
    default_db_pool_size,
    1,
    200,
  ))
  use connect_timeout_ms <- result.try(parse_optional_int(
    lookup,
    "KUKURI_DB_CONNECT_TIMEOUT_MS",
    default_db_connect_timeout_ms,
    100,
    120_000,
  ))
  use auto_migrate <- result.try(parse_optional_bool(
    lookup,
    "KUKURI_DB_AUTO_MIGRATE",
    False,
  ))
  use _ <- result.try(
    pg_store.validate_database_url(database_url)
    |> result.map_error(InvalidDatabaseUrl),
  )
  use _ <- result.try(case notifier_mode {
    PostgresNotifierMode ->
      notifier.direct_pg_config_from_url(database_url)
      |> result.map_error(InvalidDatabaseUrl)
      |> result.map(fn(_) { Nil })
    LocalNotifierMode | NoopNotifierMode -> Ok(Nil)
  })
  Ok(DatabaseConfig(
    database_url: database_url,
    pool_size: pool_size,
    connect_timeout_ms: connect_timeout_ms,
    auto_migrate: auto_migrate,
  ))
}

fn is_base64url_unpadded_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>>
      if { b >= 0x41 && b <= 0x5a }
      || { b >= 0x61 && b <= 0x7a }
      || { b >= 0x30 && b <= 0x39 }
      || b == 0x2d
      || b == 0x5f
    -> is_base64url_unpadded_bytes(rest)
    _ -> False
  }
}

fn parse_base64url_32_bytes(
  name: String,
  raw: String,
) -> Result(BitArray, ConfigLoadError) {
  let trimmed = string.trim(raw)
  case
    bit_array.byte_size(<<trimmed:utf8>>) == 43
    && is_base64url_unpadded_bytes(<<trimmed:utf8>>)
  {
    False ->
      Error(InvalidEnvVar(
        name,
        "must be canonical unpadded base64url (43 chars / 32 bytes)",
      ))
    True ->
      case adapter.base64url_decode(trimmed) {
        Ok(bytes) ->
          case
            bit_array.byte_size(bytes) == 32
            && adapter.base64url_encode(bytes) == trimmed
          {
            True -> Ok(bytes)
            False ->
              Error(InvalidEnvVar(
                name,
                "must be canonical unpadded base64url encoding of 32 bytes",
              ))
          }
        Error(Nil) ->
          Error(InvalidEnvVar(
            name,
            "must be canonical unpadded base64url encoding of 32 bytes",
          ))
      }
  }
}

fn parse_secrets(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(runtime.PepperedSecrets, ConfigLoadError) {
  use current_raw <- result.try(lookup_required(
    lookup,
    "KUKURI_CLIENT_SECRET_PEPPER",
  ))
  use current <- result.try(parse_base64url_32_bytes(
    "KUKURI_CLIENT_SECRET_PEPPER",
    current_raw,
  ))
  use previous <- result.try(
    case lookup("KUKURI_PREVIOUS_CLIENT_SECRET_PEPPERS") {
      Error(Nil) -> Ok([])
      Ok(raw) ->
        case string.trim(raw) == "" {
          True -> Ok([])
          False ->
            string.split(raw, ",")
            |> list.try_map(fn(part) {
              case string.trim(part) {
                "" ->
                  Error(InvalidEnvVar(
                    "KUKURI_PREVIOUS_CLIENT_SECRET_PEPPERS",
                    "must not contain empty items",
                  ))
                item ->
                  parse_base64url_32_bytes(
                    "KUKURI_PREVIOUS_CLIENT_SECRET_PEPPERS",
                    item,
                  )
              }
            })
        }
    },
  )
  use _ <- result.try(
    adapter.crypto_with_pepper_ring(current, previous)
    |> result.map_error(fn(reason) {
      let var_name = case previous {
        [] -> "KUKURI_CLIENT_SECRET_PEPPER"
        _ -> "KUKURI_PREVIOUS_CLIENT_SECRET_PEPPERS"
      }
      InvalidEnvVar(var_name, reason)
    }),
  )
  use #(kek, previous_keks) <- result.try(parse_kek_ring(lookup))
  Ok(runtime.PepperedSecrets(
    current_client_secret_pepper: current,
    previous_client_secret_peppers: previous,
    key_encryption_key: kek,
    previous_key_encryption_keys: previous_keks,
  ))
}

fn parse_kek_ring(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(#(BitArray, List(BitArray)), ConfigLoadError) {
  use kek_raw <- result.try(lookup_required(lookup, "KUKURI_KEY_ENCRYPTION_KEY"))
  use kek <- result.try(parse_base64url_32_bytes(
    "KUKURI_KEY_ENCRYPTION_KEY",
    kek_raw,
  ))
  use previous_keks <- result.try(
    case lookup("KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS") {
      Error(Nil) -> Ok([])
      Ok(raw) ->
        case string.trim(raw) == "" {
          True -> Ok([])
          False ->
            string.split(raw, ",")
            |> list.try_map(fn(part) {
              case string.trim(part) {
                "" ->
                  Error(InvalidEnvVar(
                    "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
                    "must not contain empty items",
                  ))
                item ->
                  parse_base64url_32_bytes(
                    "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS",
                    item,
                  )
              }
            })
        }
    },
  )
  use _ <- result.try(
    adapter.jwe_aes256_gcm_key_protector_ring(kek, previous_keks)
    |> result.map_error(fn(reason) {
      let var_name = case previous_keks {
        [] -> "KUKURI_KEY_ENCRYPTION_KEY"
        _ -> "KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS"
      }
      InvalidEnvVar(var_name, reason)
    }),
  )
  Ok(#(kek, previous_keks))
}

fn parse_node_id(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(kagura.NodeId, ConfigLoadError) {
  let raw = case lookup_optional_non_empty(lookup, "KUKURI_NODE_ID") {
    Some(v) -> v
    None -> default_node_id_raw()
  }
  kagura.new_node_id(raw)
  |> result.map_error(fn(_) {
    InvalidEnvVar("KUKURI_NODE_ID", "invalid node id")
  })
}

fn parse_bind_config(
  lookup: fn(String) -> Result(String, Nil),
  role: String,
  host_var: String,
  default_host: String,
  port_var: String,
  default_port: Int,
  max_body_var: String,
  default_max_body: Int,
  min_max_body: Int,
) -> Result(#(http_server.BindConfig, Int), ConfigLoadError) {
  let host =
    lookup_optional_non_empty(lookup, host_var)
    |> option.unwrap(default_host)
  use port <- result.try(parse_optional_int(
    lookup,
    port_var,
    default_port,
    0,
    65_535,
  ))
  use max_body <- result.try(parse_optional_int(
    lookup,
    max_body_var,
    default_max_body,
    min_max_body,
    65_536,
  ))
  use bind <- result.try(
    http_server.new_bind_config(
      interface: host,
      port: port,
      max_body_bytes: max_body,
      on_listen: None,
    )
    |> result.map_error(fn(err) { InvalidBindConfig(role, err) }),
  )
  Ok(#(bind, max_body))
}

fn parse_public_role(
  lookup: fn(String) -> Result(String, Nil),
  issuer: IssuerUri,
) -> Result(PublicRoleConfig, ConfigLoadError) {
  use #(bind, max_body) <- result.try(parse_bind_config(
    lookup,
    "public",
    "KUKURI_PUBLIC_HOST",
    default_public_host,
    "KUKURI_PUBLIC_PORT",
    default_public_port,
    "KUKURI_PUBLIC_MAX_BODY_BYTES",
    http_public.default_max_body_bytes,
    1,
  ))
  use login_ui_url <- result.try(lookup_required(lookup, "KUKURI_LOGIN_UI_URL"))
  use consent_ui_url <- result.try(lookup_required(
    lookup,
    "KUKURI_CONSENT_UI_URL",
  ))
  use pub_cfg <- result.try(
    http_public.new_config_with_limits(
      issuer: issuer,
      login_ui_url: login_ui_url,
      consent_ui_url: consent_ui_url,
      max_body_bytes: max_body,
    )
    |> result.map_error(InvalidPublicConfig),
  )
  Ok(PublicRoleConfig(bind: bind, config: pub_cfg))
}

fn parse_token_list(
  lookup: fn(String) -> Result(String, Nil),
  name: String,
) -> Result(List(String), ConfigLoadError) {
  case lookup(name) {
    Error(Nil) -> Ok([])
    Ok(raw) ->
      case string.trim(raw) == "" {
        True -> Ok([])
        False -> {
          use items <- result.try(
            string.split(raw, ",")
            |> list.try_map(fn(part) {
              let trimmed = string.trim(part)
              case trimmed == "" {
                True ->
                  Error(InvalidEnvVar(name, "must not contain empty tokens"))
                False -> Ok(trimmed)
              }
            }),
          )
          use _ <- result.try(reject_duplicate_tokens(items, []))
          Ok(items)
        }
      }
  }
}

fn reject_duplicate_tokens(
  tokens: List(String),
  seen: List(String),
) -> Result(Nil, ConfigLoadError) {
  case tokens {
    [] -> Ok(Nil)
    [t, ..rest] ->
      case list.contains(seen, t) {
        True -> Error(InvalidInternalConfig(http_internal.DuplicateBearerToken))
        False -> reject_duplicate_tokens(rest, [t, ..seen])
      }
  }
}

fn merge_bearer_credentials(
  admin_tokens: List(String),
  login_tokens: List(String),
) -> List(http_internal.BearerCredential) {
  let admin_creds =
    list.map(admin_tokens, fn(tok) {
      case list.contains(login_tokens, tok) {
        True ->
          http_internal.BearerCredential(token: tok, scopes: [
            http_internal.AdminControlScope,
            http_internal.LoginCompletionScope,
          ])
        False ->
          http_internal.BearerCredential(token: tok, scopes: [
            http_internal.AdminControlScope,
          ])
      }
    })
  let login_only_creds =
    login_tokens
    |> list.filter(fn(tok) { !list.contains(admin_tokens, tok) })
    |> list.map(fn(tok) {
      http_internal.BearerCredential(token: tok, scopes: [
        http_internal.LoginCompletionScope,
      ])
    })
  list.append(admin_creds, login_only_creds)
}

fn parse_internal_role(
  lookup: fn(String) -> Result(String, Nil),
  issuer: IssuerUri,
) -> Result(InternalRoleConfig, ConfigLoadError) {
  use #(bind, max_body) <- result.try(parse_bind_config(
    lookup,
    "internal",
    "KUKURI_INTERNAL_HOST",
    default_internal_host,
    "KUKURI_INTERNAL_PORT",
    default_internal_port,
    "KUKURI_INTERNAL_MAX_BODY_BYTES",
    http_internal.default_max_body_bytes,
    256,
  ))
  use login_mode <- result.try(
    case lookup_optional_non_empty(lookup, "KUKURI_INTERNAL_LOGIN_MODE") {
      None -> Ok(http_internal.SignedAssertionOnly)
      Some(raw) ->
        case string.lowercase(raw) {
          "signed_assertion" -> Ok(http_internal.SignedAssertionOnly)
          "trusted_direct" -> Ok(http_internal.TrustedDirectOnly)
          _ ->
            Error(InvalidEnvVar(
              "KUKURI_INTERNAL_LOGIN_MODE",
              "must be signed_assertion or trusted_direct",
            ))
        }
    },
  )
  use admin_tokens <- result.try(parse_token_list(
    lookup,
    "KUKURI_INTERNAL_ADMIN_TOKENS",
  ))
  use login_tokens <- result.try(parse_token_list(
    lookup,
    "KUKURI_INTERNAL_LOGIN_TOKENS",
  ))
  let creds = merge_bearer_credentials(admin_tokens, login_tokens)
  use int_cfg <- result.try(
    http_internal.new_bearer_config_with_limits(
      issuer: issuer,
      login_submission_mode: login_mode,
      credentials: creds,
      max_body_bytes: max_body,
    )
    |> result.map_error(InvalidInternalConfig),
  )
  Ok(InternalRoleConfig(
    bind: bind,
    config: int_cfg,
    login_submission_mode: login_mode,
  ))
}

fn parse_ops_role(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(OpsRoleConfig, ConfigLoadError) {
  use #(bind, _max_body) <- result.try(parse_bind_config(
    lookup,
    "ops",
    "KUKURI_OPS_HOST",
    default_ops_host,
    "KUKURI_OPS_PORT",
    default_ops_port,
    "KUKURI_OPS_MAX_BODY_BYTES",
    default_ops_max_body_bytes,
    1,
  ))
  Ok(OpsRoleConfig(bind: bind))
}

fn parse_bcl_worker_config(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(bcl_worker.BclWorkerConfig, ConfigLoadError) {
  use poll_ms <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_BCL_POLL_INTERVAL_MS",
    1000,
  ))
  use batch_size <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_BCL_BATCH_SIZE",
    10,
  ))
  use lease_seconds <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_BCL_LEASE_SECONDS",
    60,
  ))
  use base_backoff <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_BCL_BASE_BACKOFF_SECONDS",
    5,
  ))
  use max_backoff <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_BCL_MAX_BACKOFF_SECONDS",
    300,
  ))
  use timeout_ms <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_BCL_REQUEST_TIMEOUT_MS",
    bcl_client.default_timeout_ms,
  ))
  bcl_worker.new_config(
    poll_interval_ms: poll_ms,
    batch_size: batch_size,
    lease_seconds: lease_seconds,
    base_backoff_seconds: base_backoff,
    max_backoff_seconds: max_backoff,
    request_timeout_ms: timeout_ms,
  )
  |> result.map_error(InvalidBclWorkerConfig)
}

fn parse_maintenance_config(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(maintenance_worker.MaintenanceConfig, ConfigLoadError) {
  use poll_ms <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_MAINTENANCE_POLL_INTERVAL_MS",
    60_000,
  ))
  use sweep_limit <- result.try(parse_optional_positive_int(
    lookup,
    "KUKURI_MAINTENANCE_SWEEP_LIMIT",
    100,
  ))
  use retention <- result.try(parse_optional_int(
    lookup,
    "KUKURI_MAINTENANCE_PURGE_RETENTION_SECONDS",
    300,
    0,
    31_536_000,
  ))
  maintenance_worker.new_config(
    poll_interval_ms: poll_ms,
    session_sweep_limit: sweep_limit,
    purge_retention_seconds: retention,
  )
  |> result.map_error(InvalidMaintenanceConfig)
}

fn parse_shutdown_config(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(ShutdownConfig, ConfigLoadError) {
  use drain_ms <- result.try(parse_optional_int(
    lookup,
    "KUKURI_SHUTDOWN_DRAIN_MS",
    default_shutdown_drain_ms,
    0,
    300_000,
  ))
  use timeout_ms <- result.try(parse_optional_int(
    lookup,
    "KUKURI_SHUTDOWN_TIMEOUT_MS",
    default_shutdown_timeout_ms,
    1000,
    300_000,
  ))
  Ok(ShutdownConfig(drain_grace_ms: drain_ms, shutdown_timeout_ms: timeout_ms))
}

fn parse_observability_config(
  lookup: fn(String) -> Result(String, Nil),
) -> Result(ObservabilityConfig, ConfigLoadError) {
  use log_format <- result.try(
    case lookup_optional_non_empty(lookup, "KUKURI_LOG_FORMAT") {
      None -> Ok(observability.JsonLogFormat)
      Some(raw) ->
        case string.lowercase(raw) {
          "json" -> Ok(observability.JsonLogFormat)
          "none" -> Ok(observability.NoLogFormat)
          _ ->
            Error(InvalidEnvVar("KUKURI_LOG_FORMAT", "expected json or none"))
        }
    },
  )
  use log_level <- result.try(
    case lookup_optional_non_empty(lookup, "KUKURI_LOG_LEVEL") {
      None -> Ok(observability.InfoLevel)
      Some(raw) ->
        case string.lowercase(raw) {
          "debug" -> Ok(observability.DebugLevel)
          "info" -> Ok(observability.InfoLevel)
          "warn" | "warning" -> Ok(observability.WarnLevel)
          "error" -> Ok(observability.ErrorLevel)
          _ ->
            Error(InvalidEnvVar(
              "KUKURI_LOG_LEVEL",
              "expected debug, info, warn, warning, or error",
            ))
        }
    },
  )
  Ok(ObservabilityConfig(log_format: log_format, log_level: log_level))
}

pub fn format_error(err: ConfigLoadError) -> String {
  case err {
    MissingEnvVar(name) -> "missing required environment variable: " <> name
    InvalidEnvVar(name, reason) ->
      "invalid environment variable " <> name <> ": " <> reason
    InvalidUsecaseConfig(e) ->
      "invalid usecase configuration: " <> string.inspect(e)
    InvalidDatabaseUrl(reason) -> "invalid database URL: " <> reason
    InvalidPublicConfig(e) ->
      "invalid public HTTP configuration: " <> string.inspect(e)
    InvalidInternalConfig(e) ->
      "invalid internal HTTP configuration: " <> string.inspect(e)
    InvalidBindConfig(role, e) ->
      "invalid bind configuration for " <> role <> ": " <> string.inspect(e)
    InvalidBclWorkerConfig(e) ->
      "invalid bcl_worker configuration: " <> string.inspect(e)
    InvalidMaintenanceConfig(e) ->
      "invalid maintenance_worker configuration: " <> string.inspect(e)
    InvalidTopology(e) -> "invalid runtime topology: " <> string.inspect(e)
  }
}

pub fn format_summary(cfg: AppConfig) -> String {
  format_summary_with_ports(cfg, None, None, None)
}

pub fn format_summary_with_ports(
  cfg: AppConfig,
  public_port: Option(Int),
  internal_port: Option(Int),
  ops_port: Option(Int),
) -> String {
  let notifier_label = case cfg.notifier_mode {
    PostgresNotifierMode -> "postgres"
    LocalNotifierMode -> "local"
    NoopNotifierMode -> "noop"
  }
  let roles =
    []
    |> append_role(cfg.public_role, fn(r: PublicRoleConfig) {
      "public(" <> format_bind(r.bind, public_port) <> ")"
    })
    |> append_role(cfg.internal_role, fn(r: InternalRoleConfig) {
      let mode = case r.login_submission_mode {
        http_internal.SignedAssertionOnly -> "signed_assertion"
        http_internal.TrustedDirectOnly -> "trusted_direct"
      }
      "internal("
      <> format_bind(r.bind, internal_port)
      <> ", login_mode="
      <> mode
      <> ")"
    })
    |> append_role(cfg.ops_role, fn(r: OpsRoleConfig) {
      "ops(" <> format_bind(r.bind, ops_port) <> ")"
    })
    |> append_role(cfg.bcl_worker, fn(_) { "bcl_worker" })
    |> append_role(cfg.maintenance_worker, fn(_) { "maintenance_worker" })
    |> list.reverse

  string.join(
    [
      "issuer="
        <> mikoshi_kernel.issuer_uri_to_string(cfg.usecase_config.issuer),
      "node_id=" <> kagura.node_id_to_string(cfg.node_id),
      "notifier=" <> notifier_label,
      "db_pool_size=" <> int.to_string(cfg.database.pool_size),
      "db_auto_migrate=" <> bool_to_string(cfg.database.auto_migrate),
      "roles=" <> string.join(roles, ","),
      "shutdown_drain_ms=" <> int.to_string(cfg.shutdown.drain_grace_ms),
      "shutdown_timeout_ms=" <> int.to_string(cfg.shutdown.shutdown_timeout_ms),
      "log_format="
        <> observability.log_format_to_string(cfg.observability.log_format),
      "log_level="
        <> observability.log_level_to_string(cfg.observability.log_level),
    ],
    " ",
  )
}

fn append_role(
  acc: List(String),
  role: Option(a),
  label: fn(a) -> String,
) -> List(String) {
  case role {
    None -> acc
    Some(r) -> [label(r), ..acc]
  }
}

fn format_bind(
  bind: http_server.BindConfig,
  actual_port: Option(Int),
) -> String {
  let port = option.unwrap(actual_port, http_server.bind_port(bind))
  http_server.bind_interface(bind) <> ":" <> int.to_string(port)
}

fn bool_to_string(b: Bool) -> String {
  case b {
    True -> "true"
    False -> "false"
  }
}
