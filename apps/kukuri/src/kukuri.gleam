import gleam/int
import gleam/io
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import kagura/postgres/schema as kagura_schema
import kukuri/app
import kukuri/config
import kukuri/observability
import kukuri/postgres/schema as pg_schema
import mikoshi_kernel

@external(erlang, "os_signal_ffi", "get_plain_args")
fn get_plain_args() -> List(String)

@external(erlang, "os_signal_ffi", "halt_with_code")
fn halt_with_code(code: Int) -> Nil

/// Public wrapper exposing BEAM plain CLI args so composition roots
/// (`apps/mikoshi`) do not need duplicate Erlang FFI files.
pub fn cli_args() -> List(String) {
  get_plain_args()
}

/// Public wrapper halting the BEAM VM with an exit status code.
pub fn halt(code: Int) -> Nil {
  halt_with_code(code)
}

pub type CliCommand {
  ServeCommand
  MigrateCommand
  MigrateStatusCommand
  CheckConfigCommand
  BootstrapKeyCommand(key_id: String)
  RewrapKeysCommand
  HelpCommand
}

pub fn parse_command(args: List(String)) -> Result(CliCommand, String) {
  case args {
    [] | ["serve"] -> Ok(ServeCommand)
    ["serve", "--help"] | ["serve", "-h"] -> Ok(HelpCommand)
    ["serve", ..] -> Error("unexpected arguments for serve")
    ["migrate"] -> Ok(MigrateCommand)
    ["migrate", "--status"] -> Ok(MigrateStatusCommand)
    ["migrate", "--help"] | ["migrate", "-h"] -> Ok(HelpCommand)
    ["migrate", ..] -> Error("unexpected arguments for migrate")
    ["check-config"] -> Ok(CheckConfigCommand)
    ["check-config", "--help"] | ["check-config", "-h"] -> Ok(HelpCommand)
    ["check-config", ..] -> Error("unexpected arguments for check-config")
    ["bootstrap-key", "--help"] | ["bootstrap-key", "-h"] -> Ok(HelpCommand)
    ["bootstrap-key", key_id] ->
      case string.trim(key_id) {
        "" -> Error("bootstrap-key <key_id> must not be empty")
        trimmed ->
          case key_id != trimmed {
            True ->
              Error(
                "bootstrap-key <key_id> must not have leading or trailing whitespace",
              )
            False ->
              case string.starts_with(trimmed, "-") {
                True -> Error("bootstrap-key <key_id> must not start with '-'")
                False -> Ok(BootstrapKeyCommand(key_id: key_id))
              }
          }
      }
    ["bootstrap-key"] -> Error("bootstrap-key requires a <key_id> argument")
    ["bootstrap-key", _, ..] -> Error("unexpected arguments for bootstrap-key")
    ["rewrap-keys"] -> Ok(RewrapKeysCommand)
    ["rewrap-keys", "--help"] | ["rewrap-keys", "-h"] -> Ok(HelpCommand)
    ["rewrap-keys", ..] -> Error("unexpected arguments for rewrap-keys")
    ["--help"] | ["-h"] | ["help"] -> Ok(HelpCommand)
    ["--help", ..] | ["-h", ..] | ["help", ..] ->
      Error("unexpected arguments for help")
    [other, ..] -> Error("unknown command: " <> other)
  }
}

pub fn usage_text() -> String {
  "Usage: kukuri <command>\n\n"
  <> "Commands:\n"
  <> "  serve                   Start HTTP listeners and background workers (default)\n"
  <> "  migrate [--status]      Run PostgreSQL schema migrations (or print status; exits 0 if readable)\n"
  <> "  check-config            Validate environment configuration and print summary\n"
  <> "  bootstrap-key <key_id>  Initialize the first active RS256 signing key\n"
  <> "  rewrap-keys             Re-encrypt signing private keys with the current KEK\n"
  <> "                          (KEK rotation order: 1. roll pods with new KEK in PREVIOUS,\n"
  <> "                           2. roll pods with CURRENT=new & PREVIOUS=old,\n"
  <> "                           3. run rewrap-keys, 4. remove old KEK from PREVIOUS)\n"
  <> "  help, -h, --help        Show this help text"
}

pub fn format_migration_status(
  status: pg_schema.SchemaMigrationStatus,
) -> String {
  let kukuri_known = list.map(pg_schema.migrations(), fn(m) { m.version })
  let kukuri_applied_versions =
    list.map(status.kukuri_applied, fn(a) { a.version })
  let kukuri_pending_versions =
    list.map(status.kukuri_pending, fn(m) { m.version })
  let kukuri_unknown_versions =
    list.filter(kukuri_applied_versions, fn(v) {
      !list.contains(kukuri_known, v)
    })
  let kagura_known = list.map(kagura_schema.migrations(), fn(m) { m.version })
  let kagura_applied_versions =
    list.map(status.kagura_applied, fn(a) { a.version })
  let kagura_pending_versions =
    list.map(status.kagura_pending, fn(m) { m.version })
  let kagura_unknown_versions =
    list.filter(kagura_applied_versions, fn(v) {
      !list.contains(kagura_known, v)
    })
  let state = case
    kukuri_pending_versions,
    kagura_pending_versions,
    kukuri_unknown_versions,
    kagura_unknown_versions
  {
    [], [], [], [] -> "up_to_date"
    [], [], _, _ -> "ahead"
    _, _, _, _ -> "pending"
  }
  let fmt_versions = fn(versions: List(Int)) {
    case versions {
      [] -> "none"
      _ -> string.join(list.map(versions, int.to_string), ",")
    }
  }
  string.join(
    [
      "status=" <> state,
      "kukuri_applied=" <> fmt_versions(kukuri_applied_versions),
      "kukuri_pending=" <> fmt_versions(kukuri_pending_versions),
      "kukuri_unknown=" <> fmt_versions(kukuri_unknown_versions),
      "kagura_applied=" <> fmt_versions(kagura_applied_versions),
      "kagura_pending=" <> fmt_versions(kagura_pending_versions),
      "kagura_unknown=" <> fmt_versions(kagura_unknown_versions),
    ],
    " ",
  )
}

pub fn main() -> Nil {
  case parse_command(get_plain_args()) {
    Error(msg) -> {
      io.println_error("error: " <> msg)
      io.println_error(usage_text())
      halt_with_code(2)
    }
    Ok(HelpCommand) -> {
      io.println(usage_text())
      halt_with_code(0)
    }
    Ok(CheckConfigCommand) ->
      case config.load_from_env() {
        Error(err) -> {
          io.println_error("error: " <> config.format_error(err))
          halt_with_code(1)
        }
        Ok(cfg) ->
          case app.validate_standalone_login_mode(cfg) {
            Error(err) -> {
              io.println_error("error: " <> app.format_start_error(err))
              halt_with_code(1)
            }
            Ok(Nil) -> {
              io.println("ok " <> config.format_summary(cfg))
              halt_with_code(0)
            }
          }
      }
    Ok(MigrateCommand) ->
      case config.load_database_config_from_env() {
        Error(err) -> {
          io.println_error("error: " <> config.format_error(err))
          halt_with_code(1)
        }
        Ok(db_cfg) ->
          case app.run_migrations(db_cfg) {
            Ok(Nil) -> {
              io.println("migrations complete")
              halt_with_code(0)
            }
            Error(err) -> {
              io.println_error("error: " <> app.format_start_error(err))
              halt_with_code(1)
            }
          }
      }
    Ok(MigrateStatusCommand) ->
      case config.load_database_config_from_env() {
        Error(err) -> {
          io.println_error("error: " <> config.format_error(err))
          halt_with_code(1)
        }
        Ok(db_cfg) ->
          case app.migration_status(db_cfg) {
            Ok(status) -> {
              io.println(format_migration_status(status))
              halt_with_code(0)
            }
            Error(err) -> {
              io.println_error("error: " <> app.format_start_error(err))
              halt_with_code(1)
            }
          }
      }
    Ok(BootstrapKeyCommand(key_id)) ->
      case config.load_bootstrap_key_config_from_env() {
        Error(err) -> {
          io.println_error("error: " <> config.format_error(err))
          halt_with_code(1)
        }
        Ok(cfg) ->
          case app.run_bootstrap_key(cfg, key_id) {
            Ok(Nil) -> {
              io.println("signing key initialized")
              halt_with_code(0)
            }
            Error(err) -> {
              io.println_error("error: " <> app.format_start_error(err))
              halt_with_code(1)
            }
          }
      }
    Ok(RewrapKeysCommand) ->
      case config.load_rewrap_keys_config_from_env() {
        Error(err) -> {
          io.println_error("error: " <> config.format_error(err))
          halt_with_code(1)
        }
        Ok(cfg) ->
          case app.run_rewrap_keys(cfg) {
            Ok(summary) -> {
              io.println(
                "rewrap complete total="
                <> int.to_string(summary.total)
                <> " rewrapped="
                <> int.to_string(summary.rewrapped)
                <> " already_current="
                <> int.to_string(summary.already_current),
              )
              halt_with_code(0)
            }
            Error(err) -> {
              io.println_error("error: " <> app.format_start_error(err))
              halt_with_code(1)
            }
          }
      }
    Ok(ServeCommand) ->
      case config.load_from_env() {
        Error(err) -> {
          io.println_error("error: " <> config.format_error(err))
          halt_with_code(1)
        }
        Ok(cfg) ->
          case app.default_production_ports_for_config(cfg) {
            Error(err) -> {
              io.println_error("error: " <> app.format_start_error(err))
              halt_with_code(1)
            }
            Ok(ports) ->
              case
                app.start_and_await_shutdown(cfg, ports, fn(running) {
                  let bound = app.listener_ports(running)
                  let base_fields = [
                    #(
                      "issuer",
                      json.string(mikoshi_kernel.issuer_uri_to_string(
                        cfg.usecase_config.issuer,
                      )),
                    ),
                    #(
                      "summary",
                      json.string(config.format_summary_with_ports(
                        cfg,
                        bound.public_port,
                        bound.internal_port,
                        bound.ops_port,
                      )),
                    ),
                  ]
                  let fields =
                    base_fields
                    |> append_optional_port("public_port", bound.public_port)
                    |> append_optional_port(
                      "internal_port",
                      bound.internal_port,
                    )
                    |> append_optional_port("ops_port", bound.ops_port)
                  observability.log_lifecycle(
                    observability.logger(app.observability(running)),
                    observability.InfoLevel,
                    "server_started",
                    fields,
                  )
                })
              {
                Ok(sig_name) -> {
                  let stop_obs =
                    observability.new(
                      cfg.observability.log_format,
                      cfg.observability.log_level,
                    )
                  observability.log_lifecycle(
                    observability.logger(stop_obs),
                    observability.InfoLevel,
                    "server_stopped",
                    [#("signal", json.string(sig_name))],
                  )
                  case cfg.observability.log_format {
                    observability.JsonLogFormat -> observability.flush_stdout()
                    observability.NoLogFormat -> Nil
                  }
                  halt_with_code(0)
                }
                Error(app.StartupFailed(err)) -> {
                  io.println_error("error: " <> app.format_start_error(err))
                  halt_with_code(1)
                }
                Error(app.ShutdownWaitFailed(reason)) -> {
                  io.println_error("error: " <> reason)
                  halt_with_code(1)
                }
              }
          }
      }
  }
}

fn append_optional_port(
  fields: List(#(String, json.Json)),
  key: String,
  port: option.Option(Int),
) -> List(#(String, json.Json)) {
  case port {
    Some(p) -> [#(key, json.int(p)), ..fields]
    None -> fields
  }
}
