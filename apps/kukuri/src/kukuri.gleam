import gleam/io
import kukuri/app
import kukuri/config

@external(erlang, "os_signal_ffi", "get_plain_args")
fn get_plain_args() -> List(String)

@external(erlang, "os_signal_ffi", "write_stderr")
fn write_stderr(msg: String) -> Nil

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
    ["migrate"] -> Ok(MigrateCommand)
    ["check-config"] -> Ok(CheckConfigCommand)
    ["bootstrap-key", key_id] if key_id != "" ->
      Ok(BootstrapKeyCommand(key_id: key_id))
    ["bootstrap-key"] -> Error("bootstrap-key requires a <key_id> argument")
    ["bootstrap-key", _] -> Error("bootstrap-key <key_id> must not be empty")
    ["--help"] | ["-h"] | ["help"] -> Ok(HelpCommand)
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
      write_stderr("error: " <> msg)
      write_stderr(usage_text())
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
          write_stderr("error: " <> config.format_error(err))
          halt_with_code(1)
        }
      }
    Ok(MigrateCommand) ->
      case config.load_database_config_from_env() {
        Error(err) -> {
          write_stderr("error: " <> config.format_error(err))
          halt_with_code(1)
        }
        Ok(db_cfg) ->
          case app.run_migrations(db_cfg) {
            Ok(Nil) -> {
              io.println("migrations complete")
              halt_with_code(0)
            }
            Error(err) -> {
              write_stderr("error: " <> app.format_start_error(err))
              halt_with_code(1)
            }
          }
      }
    Ok(BootstrapKeyCommand(key_id)) ->
      case config.load_bootstrap_key_config_from_env() {
        Error(err) -> {
          write_stderr("error: " <> config.format_error(err))
          halt_with_code(1)
        }
        Ok(cfg) ->
          case app.run_bootstrap_key(cfg, key_id) {
            Ok(Nil) -> {
              io.println("signing key initialized")
              halt_with_code(0)
            }
            Error(err) -> {
              write_stderr("error: " <> app.format_start_error(err))
              halt_with_code(1)
            }
          }
      }
    Ok(ServeCommand) ->
      case config.load_from_env() {
        Error(err) -> {
          write_stderr("error: " <> config.format_error(err))
          halt_with_code(1)
        }
        Ok(cfg) ->
          case app.default_production_ports() {
            Error(err) -> {
              write_stderr("error: " <> app.format_start_error(err))
              halt_with_code(1)
            }
            Ok(ports) ->
              case app.start(cfg, ports) {
                Error(err) -> {
                  write_stderr("error: " <> app.format_start_error(err))
                  halt_with_code(1)
                }
                Ok(running) -> {
                  io.println("serving " <> config.format_summary(cfg))
                  case app.await_shutdown(running) {
                    Ok(sig_name) -> {
                      io.println("shutdown complete signal=" <> sig_name)
                      halt_with_code(0)
                    }
                    Error(reason) -> {
                      write_stderr("error: " <> reason)
                      halt_with_code(1)
                    }
                  }
                }
              }
          }
      }
  }
}
