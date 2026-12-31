//// Single-BEAM composition root (`mikoshi`) wiring `kukuri` (OAuth/OIDC core),
//// `yata` (Google OIDC RP), and `mitama` (unified account & org lifecycle) in-process.

import gleam/int
import gleam/io
import gleam/list
import gleam/string
import kukuri
import kukuri/app as kukuri_app
import kukuri/config as kukuri_config
import mikoshi/app
import mikoshi/config

pub const package_name = "mikoshi"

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
          case key_id != trimmed || string.starts_with(trimmed, "-") {
            True ->
              Error(
                "bootstrap-key <key_id> must be a non-flag value without surrounding whitespace",
              )
            False -> Ok(BootstrapKeyCommand(key_id: key_id))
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
  "Usage: mikoshi <command>\n\n"
  <> "Commands:\n"
  <> "  serve                   Start kukuri + yata + mitama HTTP listeners & workers (default)\n"
  <> "  migrate [--status]      Run kukuri, mitama, and yata PostgreSQL migrations (or print status)\n"
  <> "  check-config            Validate environment configuration and print summary\n"
  <> "  bootstrap-key <key_id>  Initialize the first active RS256 signing key\n"
  <> "  rewrap-keys             Re-encrypt signing private keys with the current KEK\n"
  <> "  help, -h, --help        Show this help text"
}

pub fn format_all_migration_status(status: app.AllMigrationStatus) -> String {
  let fmt_versions = fn(vs: List(Int)) {
    case vs {
      [] -> "none"
      _ -> string.join(list.map(vs, int.to_string), ",")
    }
  }
  let kukuri_line = kukuri.format_migration_status(status.kukuri)
  let mitama_state = case status.mitama.pending_versions {
    [] -> "up_to_date"
    _ -> "pending"
  }
  let yata_state = case status.yata.pending_versions {
    [] -> "up_to_date"
    _ -> "pending"
  }
  string.join(
    [
      "kukuri(" <> kukuri_line <> ")",
      "mitama(status="
        <> mitama_state
        <> " applied="
        <> fmt_versions(status.mitama.applied_versions)
        <> " pending="
        <> fmt_versions(status.mitama.pending_versions)
        <> ")",
      "yata(status="
        <> yata_state
        <> " applied="
        <> fmt_versions(status.yata.applied_versions)
        <> " pending="
        <> fmt_versions(status.yata.pending_versions)
        <> ")",
    ],
    " ",
  )
}

pub fn main() -> Nil {
  case parse_command(kukuri.cli_args()) {
    Error(msg) -> {
      io.println_error("error: " <> msg)
      io.println_error(usage_text())
      kukuri.halt(2)
    }
    Ok(HelpCommand) -> {
      io.println(usage_text())
      kukuri.halt(0)
    }
    Ok(CheckConfigCommand) ->
      case config.from_env() {
        Error(msg) -> {
          io.println_error("error: " <> msg)
          kukuri.halt(1)
        }
        Ok(cfg) -> {
          io.println("ok " <> kukuri_config.format_summary(cfg.kukuri))
          kukuri.halt(0)
        }
      }
    Ok(MigrateCommand) ->
      case kukuri_config.load_database_config_from_env() {
        Error(err) -> {
          io.println_error("error: " <> kukuri_config.format_error(err))
          kukuri.halt(1)
        }
        Ok(db_cfg) ->
          case app.run_all_migrations(db_cfg) {
            Ok(Nil) -> {
              io.println("migrations complete (kukuri, mitama, yata)")
              kukuri.halt(0)
            }
            Error(msg) -> {
              io.println_error("error: " <> msg)
              kukuri.halt(1)
            }
          }
      }
    Ok(MigrateStatusCommand) ->
      case kukuri_config.load_database_config_from_env() {
        Error(err) -> {
          io.println_error("error: " <> kukuri_config.format_error(err))
          kukuri.halt(1)
        }
        Ok(db_cfg) ->
          case app.all_migration_status(db_cfg) {
            Ok(status) -> {
              io.println(format_all_migration_status(status))
              kukuri.halt(0)
            }
            Error(msg) -> {
              io.println_error("error: " <> msg)
              kukuri.halt(1)
            }
          }
      }
    Ok(BootstrapKeyCommand(key_id)) ->
      case kukuri_config.load_bootstrap_key_config_from_env() {
        Error(err) -> {
          io.println_error("error: " <> kukuri_config.format_error(err))
          kukuri.halt(1)
        }
        Ok(cfg) ->
          case kukuri_app.run_bootstrap_key(cfg, key_id) {
            Ok(Nil) -> {
              io.println("signing key initialized")
              kukuri.halt(0)
            }
            Error(err) -> {
              io.println_error("error: " <> kukuri_app.format_start_error(err))
              kukuri.halt(1)
            }
          }
      }
    Ok(RewrapKeysCommand) ->
      case kukuri_config.load_rewrap_keys_config_from_env() {
        Error(err) -> {
          io.println_error("error: " <> kukuri_config.format_error(err))
          kukuri.halt(1)
        }
        Ok(cfg) ->
          case kukuri_app.run_rewrap_keys(cfg) {
            Ok(summary) -> {
              io.println(
                "rewrap complete total="
                <> int.to_string(summary.total)
                <> " rewrapped="
                <> int.to_string(summary.rewrapped)
                <> " already_current="
                <> int.to_string(summary.already_current),
              )
              kukuri.halt(0)
            }
            Error(err) -> {
              io.println_error("error: " <> kukuri_app.format_start_error(err))
              kukuri.halt(1)
            }
          }
      }
    Ok(ServeCommand) ->
      case config.from_env() {
        Error(msg) -> {
          io.println_error("error: " <> msg)
          kukuri.halt(1)
        }
        Ok(cfg) ->
          case
            app.start_and_await_shutdown(cfg, fn(_running) {
              io.println("mikoshi ready")
            })
          {
            Ok(_sig) -> kukuri.halt(0)
            Error(msg) -> {
              io.println_error("error: " <> msg)
              kukuri.halt(1)
            }
          }
      }
  }
}
