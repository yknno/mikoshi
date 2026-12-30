import gleam/io
import gleam/string
import kukuri/app
import kukuri/config

@external(erlang, "os_signal_ffi", "get_plain_args")
fn get_plain_args() -> List(String)

@external(erlang, "os_signal_ffi", "halt_with_code")
fn halt_with_code(code: Int) -> Nil

pub type CliCommand {
  ServeCommand
  MigrateCommand
  CheckConfigCommand
  BootstrapKeyCommand(key_id: String)
  HelpCommand
}

pub fn parse_command(args: List(String)) -> Result(CliCommand, String) {
  case args {
    [] | ["serve"] -> Ok(ServeCommand)
    ["serve", ..] -> Error("unexpected arguments for serve")
    ["migrate"] -> Ok(MigrateCommand)
    ["migrate", ..] -> Error("unexpected arguments for migrate")
    ["check-config"] -> Ok(CheckConfigCommand)
    ["check-config", ..] -> Error("unexpected arguments for check-config")
    ["bootstrap-key", "--help"] | ["bootstrap-key", "-h"] -> Ok(HelpCommand)
    ["bootstrap-key", key_id] ->
      case string.trim(key_id) {
        "" -> Error("bootstrap-key <key_id> must not be empty")
        trimmed ->
          case string.starts_with(trimmed, "-") {
            True -> Error("bootstrap-key <key_id> must not start with '-'")
            False -> Ok(BootstrapKeyCommand(key_id: key_id))
          }
      }
    ["bootstrap-key"] -> Error("bootstrap-key requires a <key_id> argument")
    ["bootstrap-key", _, ..] -> Error("unexpected arguments for bootstrap-key")
    ["--help"] | ["-h"] | ["help"] -> Ok(HelpCommand)
    ["help", ..] -> Error("unexpected arguments for help")
    [other, ..] -> Error("unknown command: " <> other)
  }
}

pub fn usage_text() -> String {
  "Usage: kukuri <command>\n\n"
  <> "Commands:\n"
  <> "  serve                   Start HTTP listeners and background workers (default)\n"
  <> "  migrate                 Run PostgreSQL schema migrations and exit\n"
  <> "  check-config            Validate environment configuration and print summary\n"
  <> "  bootstrap-key <key_id>  Initialize the first active RS256 signing key\n"
  <> "  help, -h, --help        Show this help text"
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
        Ok(cfg) -> {
          io.println("ok " <> config.format_summary(cfg))
          halt_with_code(0)
        }
        Error(err) -> {
          io.println_error("error: " <> config.format_error(err))
          halt_with_code(1)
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
              case app.start(cfg, ports) {
                Error(err) -> {
                  io.println_error("error: " <> app.format_start_error(err))
                  halt_with_code(1)
                }
                Ok(running) -> {
                  let bound = app.listener_ports(running)
                  case
                    app.await_shutdown_with_ready_hook(running, fn() {
                      io.println(
                        "serving "
                        <> config.format_summary_with_ports(
                          cfg,
                          bound.public_port,
                          bound.internal_port,
                          bound.ops_port,
                        ),
                      )
                    })
                  {
                    Ok(sig_name) -> {
                      io.println("shutdown complete signal=" <> sig_name)
                      halt_with_code(0)
                    }
                    Error(reason) -> {
                      io.println_error("error: " <> reason)
                      halt_with_code(1)
                    }
                  }
                }
              }
          }
      }
  }
}
