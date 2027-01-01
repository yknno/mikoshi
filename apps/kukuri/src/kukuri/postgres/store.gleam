import exception
import gleam/dynamic/decode
import gleam/erlang/process.{type Subject}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/set
import gleam/string
import gleam/uri
import kagura
import kagura/notifier.{type NotifierPort}
import kagura/postgres as kagura_pg
import kukuri/crypto/adapter
import kukuri/internal/postgres/codec
import kukuri/port/bcl_topic
import kukuri/port/key_protector.{type KeyProtectorPort, type KeyUnwrapperPort}
import kukuri/port/store.{
  type PurgeStats, type Repositories, type Store, type StoreError, type TxAbort,
  type TxError, AbortedByCallback, Conflict, NotFound, PurgeStats, Repositories,
  Retryable, StorageFailure, Store, TransactionStoreError,
}
import kukuri_client.{type Client}
import kukuri_flow.{type AuthFlow}
import kukuri_grant/consent
import kukuri_grant/grant.{type Grant}
import kukuri_grant/refresh.{type RefreshTokenRecord}
import kukuri_keyring.{type KeyRecord, type Keyring}
import kukuri_session.{type BackChannelLogoutJob, type Session}
import mikoshi_contracts
import mikoshi_kernel.{type Timestamp}
import pog

pub const default_database_url =
  "postgres://mikoshi:mikoshi@127.0.0.1:5432/mikoshi"

const default_max_transient_retries = 3

const ready_poll_interval_ms = 20

const retry_backoff_step_ms = 5

const read_only_error_msg = "write_not_allowed_in_read_transaction"

const reentrant_error_msg = "reentrant_transaction_not_supported"

const purge_advisory_lock_class = 1_801_545_586

const purge_advisory_lock_obj = 2

const purge_chunk_limit = 500

type StoreGuardRef

@external(erlang, "reentrancy_ffi", "new_ref")
fn new_guard_ref() -> StoreGuardRef

@external(erlang, "reentrancy_ffi", "acquire")
fn acquire_guard(ref: StoreGuardRef) -> Bool

@external(erlang, "reentrancy_ffi", "release")
fn release_guard(ref: StoreGuardRef) -> Nil

type ParsedDatabaseUrl {
  ParsedDatabaseUrl(
    host: String,
    port: Int,
    database: String,
    user: String,
    password: Option(String),
    ssl: pog.Ssl,
    ip_version: pog.IpVersion,
    app_name: Option(String),
  )
}

fn parse_database_url(
  database_url: String,
) -> Result(ParsedDatabaseUrl, String) {
  case string.contains(database_url, "#") {
    True -> Error("invalid_database_url")
    False -> {
      let #(before_query, raw_query) = case
        string.split_once(database_url, "?")
      {
        Ok(#(left, right)) -> #(left, Some(right))
        Error(Nil) -> #(database_url, None)
      }
      use query_params <- result.try(parse_url_query(raw_query))
      use #(scheme, after_scheme) <- result.try(
        string.split_once(before_query, "://")
        |> result.replace_error("invalid_database_url"),
      )
      use _ <- result.try(case string.lowercase(scheme) {
        "postgres" | "postgresql" -> Ok(Nil)
        _ -> Error("invalid_database_url")
      })
      use #(authority, raw_db) <- result.try(
        case string.split(after_scheme, "/") {
          [auth, db] if auth != "" && db != "" -> Ok(#(auth, db))
          _ -> Error("invalid_database_url")
        },
      )
      use database <- result.try(decode_non_empty_no_nul(raw_db))
      use #(raw_userinfo, raw_hostport) <- result.try(
        case string.split(authority, "@") {
          [ui, hp] if ui != "" && hp != "" -> Ok(#(ui, hp))
          _ -> Error("invalid_database_url")
        },
      )
      use #(user, password) <- result.try(parse_userinfo(raw_userinfo))
      use #(host, port, ip_version) <- result.try(parse_hostport(raw_hostport))
      let is_loopback = is_loopback_host(host)
      use #(ssl, app_name) <- result.try(parse_url_options(
        query_params,
        is_loopback,
      ))
      Ok(ParsedDatabaseUrl(
        host: host,
        port: port,
        database: database,
        user: user,
        password: password,
        ssl: ssl,
        ip_version: ip_version,
        app_name: app_name,
      ))
    }
  }
}

/// Validates a PostgreSQL URL without allocating a `process.Name` atom or
/// constructing a `pog.Config`. Never echoes the input URL or credentials.
pub fn validate_database_url(database_url: String) -> Result(Nil, String) {
  parse_database_url(database_url) |> result.map(fn(_) { Nil })
}

/// Parses a PostgreSQL URL into a `pog.Config` with UTC session timezone,
/// tuple row decoding (`rows_as_map: False`), strict query parameter validation,
/// IPv6 and percent-decoding support, and secure TLS defaults
/// (`SslVerified` for remote hosts; `SslDisabled` allowed only on loopback).
/// Never echoes the input URL or credentials in error strings.
pub fn config_from_url(
  pool_name: process.Name(pog.Message),
  database_url: String,
  pool_size: Int,
) -> Result(pog.Config, String) {
  use parsed <- result.try(parse_database_url(database_url))
  let safe_size = int.max(pool_size, 1)
  let base_cfg =
    pog.default_config(pool_name)
    |> pog.host(parsed.host)
    |> pog.port(parsed.port)
    |> pog.database(parsed.database)
    |> pog.user(parsed.user)
    |> pog.password(parsed.password)
    |> pog.ssl(parsed.ssl)
    |> pog.ip_version(parsed.ip_version)
    |> pog.pool_size(safe_size)
    |> pog.rows_as_map(False)
    |> pog.connection_parameter(name: "timezone", value: "UTC")
  Ok(case parsed.app_name {
    Some(name) ->
      pog.connection_parameter(base_cfg, name: "application_name", value: name)
    None -> base_cfg
  })
}

fn parse_url_query(
  raw_query: Option(String),
) -> Result(List(#(String, String)), String) {
  case raw_query {
    None | Some("") -> Ok([])
    Some(q) -> {
      use pairs <- result.try(
        uri.parse_query(q) |> result.replace_error("invalid_database_url"),
      )
      use _ <- result.try(ensure_unique_query_keys(pairs, set.new()))
      Ok(pairs)
    }
  }
}

fn ensure_unique_query_keys(
  pairs: List(#(String, String)),
  seen: set.Set(String),
) -> Result(Nil, String) {
  case pairs {
    [] -> Ok(Nil)
    [#(k, _), ..rest] ->
      case set.contains(seen, k) {
        True -> Error("invalid_database_url")
        False -> ensure_unique_query_keys(rest, set.insert(seen, k))
      }
  }
}

fn decode_non_empty_no_nul(raw: String) -> Result(String, String) {
  use decoded <- result.try(
    uri.percent_decode(raw) |> result.replace_error("invalid_database_url"),
  )
  case decoded != "" && !string.contains(decoded, "\u{0000}") {
    True -> Ok(decoded)
    False -> Error("invalid_database_url")
  }
}

fn decode_no_nul(raw: String) -> Result(String, String) {
  use decoded <- result.try(
    uri.percent_decode(raw) |> result.replace_error("invalid_database_url"),
  )
  case string.contains(decoded, "\u{0000}") {
    True -> Error("invalid_database_url")
    False -> Ok(decoded)
  }
}

fn parse_userinfo(
  raw_userinfo: String,
) -> Result(#(String, Option(String)), String) {
  case string.split_once(raw_userinfo, ":") {
    Error(Nil) -> {
      use user <- result.try(decode_non_empty_no_nul(raw_userinfo))
      Ok(#(user, None))
    }
    Ok(#(raw_user, raw_pass)) -> {
      use user <- result.try(decode_non_empty_no_nul(raw_user))
      use pass <- result.try(decode_no_nul(raw_pass))
      Ok(#(user, Some(pass)))
    }
  }
}

fn parse_hostport(
  raw_hostport: String,
) -> Result(#(String, Int, pog.IpVersion), String) {
  case string.starts_with(raw_hostport, "[") {
    True -> {
      let without_open = string.drop_start(raw_hostport, 1)
      use #(ipv6_host, rest) <- result.try(
        string.split_once(without_open, "]")
        |> result.replace_error("invalid_database_url"),
      )
      use _ <- result.try(
        case
          ipv6_host != ""
          && string.contains(ipv6_host, ":")
          && !string.contains(ipv6_host, "[")
          && !string.contains(ipv6_host, "\u{0000}")
        {
          True -> Ok(Nil)
          False -> Error("invalid_database_url")
        },
      )
      use port <- result.try(case rest {
        "" -> Ok(5432)
        ":" <> port_str -> parse_port_number(port_str)
        _ -> Error("invalid_database_url")
      })
      Ok(#(ipv6_host, port, pog.Ipv6))
    }
    False -> {
      use _ <- result.try(
        case
          string.contains(raw_hostport, "[")
          || string.contains(raw_hostport, "]")
        {
          True -> Error("invalid_database_url")
          False -> Ok(Nil)
        },
      )
      case string.split(raw_hostport, ":") {
        [raw_host] -> {
          use host <- result.try(decode_non_empty_no_nul(raw_host))
          Ok(#(host, 5432, pog.Ipv4))
        }
        [raw_host, port_str] -> {
          use host <- result.try(decode_non_empty_no_nul(raw_host))
          use port <- result.try(parse_port_number(port_str))
          Ok(#(host, port, pog.Ipv4))
        }
        _ -> Error("invalid_database_url")
      }
    }
  }
}

fn parse_port_number(raw: String) -> Result(Int, String) {
  case raw != "" && is_ascii_digits(string.to_graphemes(raw)) {
    False -> Error("invalid_database_url")
    True ->
      case int.parse(raw) {
        Ok(port) if port >= 1 && port <= 65_535 -> Ok(port)
        _ -> Error("invalid_database_url")
      }
  }
}

fn is_ascii_digits(chars: List(String)) -> Bool {
  list.all(chars, fn(ch) {
    case ch {
      "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" -> True
      _ -> False
    }
  })
}

fn is_loopback_host(host: String) -> Bool {
  case string.lowercase(host) {
    "127.0.0.1" | "::1" | "localhost" -> True
    _ -> False
  }
}

fn parse_url_options(
  pairs: List(#(String, String)),
  is_loopback: Bool,
) -> Result(#(pog.Ssl, Option(String)), String) {
  let default_ssl = case is_loopback {
    True -> pog.SslDisabled
    False -> pog.SslVerified
  }
  list.try_fold(pairs, #(default_ssl, None), fn(acc, pair) {
    let #(cur_ssl, cur_app) = acc
    case pair {
      #("sslmode", mode) ->
        case mode {
          "verify-full" | "verify-ca" -> Ok(#(pog.SslVerified, cur_app))
          "disable" ->
            case is_loopback {
              True -> Ok(#(pog.SslDisabled, cur_app))
              False -> Error("insecure_sslmode_for_remote_host")
            }
          "require" | "prefer" | "allow" ->
            Error("unverified_sslmode_not_supported")
          _ -> Error("invalid_database_url")
        }
      #("application_name", name) ->
        case name != "" && !string.contains(name, "\u{0000}") {
          True -> Ok(#(cur_ssl, Some(name)))
          False -> Error("invalid_database_url")
        }
      _ -> Error("unsupported_database_url_parameter")
    }
  })
}

type TimeUnit {
  Millisecond
}

@external(erlang, "erlang", "monotonic_time")
fn monotonic_time(unit: TimeUnit) -> Int

/// Polls `SELECT 1` until the asynchronous `pog` connection pool becomes ready
/// or `timeout_ms` of wall time elapses. No attempt starts after the deadline,
/// but one already waiting in the pool queue may overrun it by about 2 seconds.
pub fn wait_until_ready(
  conn: pog.Connection,
  timeout_ms: Int,
) -> Result(Nil, StoreError) {
  let deadline_ms = monotonic_time(Millisecond) + int.max(timeout_ms, 0)
  wait_until_ready_loop(conn, deadline_ms)
}

fn wait_until_ready_loop(
  conn: pog.Connection,
  deadline_ms: Int,
) -> Result(Nil, StoreError) {
  let remaining_ms = deadline_ms - monotonic_time(Millisecond)
  let query_timeout_ms = int.clamp(remaining_ms, min: 50, max: 1000)
  case
    pog.query("SELECT 1") |> pog.timeout(query_timeout_ms) |> pog.execute(conn)
  {
    Ok(_) -> Ok(Nil)
    Error(err) -> {
      let can_retry = case err {
        pog.ConnectionUnavailable
        | pog.QueryTimeout
        | pog.PostgresqlError(code: "57P03", ..) ->
          monotonic_time(Millisecond) + ready_poll_interval_ms < deadline_ms
        _ -> False
      }
      case can_retry {
        True -> {
          process.sleep(ready_poll_interval_ms)
          wait_until_ready_loop(conn, deadline_ms)
        }
        False -> Error(StorageFailure(codec.format_query_error(err)))
      }
    }
  }
}

/// Creates a PostgreSQL-backed `Store` with default transient retry limit (3)
/// for SQLSTATE `40001` (`serialization_failure`) and `40P01` (`deadlock_detected`).
pub fn new_store(conn: pog.Connection) -> Store {
  new_store_with_retry_limit_and_notifier(
    conn,
    default_max_transient_retries,
    notifier.noop_notifier(),
  )
}

/// Creates a PostgreSQL-backed `Store` emitting post-commit wakeup signals to
/// `notifier_port` whenever a transaction enqueues `kagura` BCL jobs.
pub fn new_store_with_notifier(
  conn: pog.Connection,
  notifier_port: NotifierPort,
) -> Store {
  new_store_with_retry_limit_and_notifier(
    conn,
    default_max_transient_retries,
    notifier_port,
  )
}

/// Creates a PostgreSQL-backed `Store` with an explicit transient retry limit
/// for SQLSTATE `40001` and `40P01` (clamped to `>= 0`).
pub fn new_store_with_retry_limit(
  conn: pog.Connection,
  max_transient_retries: Int,
) -> Store {
  new_store_with_retry_limit_and_notifier(
    conn,
    max_transient_retries,
    notifier.noop_notifier(),
  )
}

/// Opaque handle exposing both a standard `Store` and `run_composed_write_tx`
/// while sharing a single reentrancy guard across both APIs.
pub opaque type ComposedStore {
  ComposedStore(
    conn: pog.Connection,
    guard_ref: StoreGuardRef,
    retry_limit: Int,
    notifier_port: NotifierPort,
  )
}

pub type ComposedTxAbort(e) {
  AbortBusiness(e)
  AbortStore(StoreError)
}

pub type ComposedTxError(e) {
  ComposedTxAborted(e)
  ComposedTxStoreError(StoreError)
}

/// Creates a `ComposedStore` with default transient retry limit and `notifier_port`.
pub fn new_composed_store_with_notifier(
  conn: pog.Connection,
  notifier_port: NotifierPort,
) -> ComposedStore {
  new_composed_store(conn, default_max_transient_retries, notifier_port)
}

/// Creates a `ComposedStore` with an explicit transient retry limit (clamped to `>= 0`)
/// and a post-commit `NotifierPort`.
pub fn new_composed_store(
  conn: pog.Connection,
  max_transient_retries: Int,
  notifier_port: NotifierPort,
) -> ComposedStore {
  ComposedStore(
    conn: conn,
    guard_ref: new_guard_ref(),
    retry_limit: int.max(max_transient_retries, 0),
    notifier_port: notifier_port,
  )
}

/// Builds a `Store` sharing `composed`'s reentrancy guard, retry limit, and notifier.
pub fn store_from_composed(composed: ComposedStore) -> Store {
  let conn = composed.conn
  let guard_ref = composed.guard_ref
  let retry_limit = composed.retry_limit
  let notifier_port = composed.notifier_port

  Store(
    run_transaction: fn(callback) {
      case acquire_guard(guard_ref) {
        False ->
          Error(TransactionStoreError(StorageFailure(reentrant_error_msg)))
        True -> {
          use <- exception.defer(fn() { release_guard(guard_ref) })
          run_write_tx_with_retry(conn, callback, notifier_port, 1, retry_limit)
        }
      }
    },
    run_read_transaction: fn(callback) {
      case acquire_guard(guard_ref) {
        False ->
          Error(TransactionStoreError(StorageFailure(reentrant_error_msg)))
        True -> {
          use <- exception.defer(fn() { release_guard(guard_ref) })
          let transient_box = process.new_subject()
          let staged_box = process.new_subject()
          use <- exception.defer(fn() {
            let _ = drain_last_reason(transient_box, None)
            let _ = drain_staged_signals(staged_box, kagura.no_signal())
            Nil
          })
          let res =
            pog.transaction(conn, fn(tx_conn) {
              case
                pog.query(
                  "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY",
                )
                |> pog.execute(tx_conn)
              {
                Error(err) -> Error(map_tx_setup_error(err))
                Ok(_) -> {
                  let repos =
                    build_repos(tx_conn, True, transient_box, staged_box)
                  case callback(repos) {
                    Ok(Nil) -> Ok(Nil)
                    Error(_) -> Error(TxCallbackAbort)
                  }
                }
              }
            })
          case res {
            Ok(Nil) -> Ok(Nil)
            Error(pog.TransactionRolledBack(TxCallbackAbort)) ->
              Error(AbortedByCallback)
            Error(pog.TransactionRolledBack(TxSetupError(err))) ->
              Error(TransactionStoreError(err))
            Error(pog.TransactionQueryError(err)) ->
              Error(TransactionStoreError(map_query_error(err, transient_box)))
          }
        }
      }
    },
  )
}

/// Runs a caller-composed read-write transaction passing the raw `pog.Connection`,
/// `kukuri` `Repositories`, and query-error classifier (recording SQLSTATE `40001`
/// and `40P01` for automatic retry). Reuses the same `pgo` checkout, reentrancy
/// guard, transient retry policy, and post-commit `kagura` wakeup signals.
pub fn run_composed_write_tx(
  composed: ComposedStore,
  callback: fn(pog.Connection, Repositories, fn(pog.QueryError) -> StoreError) ->
    Result(a, ComposedTxAbort(e)),
) -> Result(a, ComposedTxError(e)) {
  case acquire_guard(composed.guard_ref) {
    False -> Error(ComposedTxStoreError(StorageFailure(reentrant_error_msg)))
    True -> {
      use <- exception.defer(fn() { release_guard(composed.guard_ref) })
      run_composed_write_tx_with_retry(
        composed.conn,
        callback,
        composed.notifier_port,
        1,
        composed.retry_limit,
      )
    }
  }
}

/// Creates a PostgreSQL-backed `Store` with an explicit transient retry limit
/// and a post-commit `NotifierPort`.
pub fn new_store_with_retry_limit_and_notifier(
  conn: pog.Connection,
  max_transient_retries: Int,
  notifier_port: NotifierPort,
) -> Store {
  new_composed_store(conn, max_transient_retries, notifier_port)
  |> store_from_composed
}

type InternalTxAbort {
  TxCallbackAbort
  TxSetupError(StoreError)
}

type InternalComposedAbort(e) {
  ComposedBusinessAbort(e)
  ComposedStoreAbort(StoreError)
}

fn run_composed_write_tx_with_retry(
  conn: pog.Connection,
  callback: fn(pog.Connection, Repositories, fn(pog.QueryError) -> StoreError) ->
    Result(a, ComposedTxAbort(e)),
  notifier_port: NotifierPort,
  attempt: Int,
  retries_left: Int,
) -> Result(a, ComposedTxError(e)) {
  let transient_box = process.new_subject()
  let staged_box = process.new_subject()
  use <- exception.defer(fn() {
    let _ = drain_last_reason(transient_box, None)
    let _ = drain_staged_signals(staged_box, kagura.no_signal())
    Nil
  })
  let classify = fn(qerr) { map_query_error(qerr, transient_box) }
  let res =
    pog.transaction(conn, fn(tx_conn) {
      let repos = build_repos(tx_conn, False, transient_box, staged_box)
      case callback(tx_conn, repos, classify) {
        Ok(value) -> Ok(value)
        Error(AbortBusiness(err)) -> Error(ComposedBusinessAbort(err))
        Error(AbortStore(err)) -> Error(ComposedStoreAbort(err))
      }
    })
  let recorded_transient = drain_last_reason(transient_box, None)
  let staged_signal = drain_staged_signals(staged_box, kagura.no_signal())
  case res {
    Ok(value) ->
      case recorded_transient {
        Some(reason) ->
          retry_composed_or_fail(
            conn,
            callback,
            notifier_port,
            attempt,
            retries_left,
            reason,
          )
        None -> {
          let _ =
            kagura.run_transactional(
              execute_tx: fn(body) { body(Nil) },
              notify_committed: notifier_port.notify,
              body: fn(_) { Ok(#(Nil, staged_signal)) },
            )
          Ok(value)
        }
      }
    Error(pog.TransactionRolledBack(ComposedBusinessAbort(err))) ->
      case recorded_transient {
        Some(reason) ->
          retry_composed_or_fail(
            conn,
            callback,
            notifier_port,
            attempt,
            retries_left,
            reason,
          )
        None -> Error(ComposedTxAborted(err))
      }
    Error(pog.TransactionRolledBack(ComposedStoreAbort(err))) ->
      case recorded_transient {
        Some(reason) ->
          retry_composed_or_fail(
            conn,
            callback,
            notifier_port,
            attempt,
            retries_left,
            reason,
          )
        None -> Error(ComposedTxStoreError(err))
      }
    Error(pog.TransactionQueryError(err)) ->
      case transient_reason(err) |> option.or(recorded_transient) {
        Some(reason) ->
          retry_composed_or_fail(
            conn,
            callback,
            notifier_port,
            attempt,
            retries_left,
            reason,
          )
        None -> Error(ComposedTxStoreError(map_query_error(err, transient_box)))
      }
  }
}

fn retry_composed_or_fail(
  conn: pog.Connection,
  callback: fn(pog.Connection, Repositories, fn(pog.QueryError) -> StoreError) ->
    Result(a, ComposedTxAbort(e)),
  notifier_port: NotifierPort,
  attempt: Int,
  retries_left: Int,
  reason: String,
) -> Result(a, ComposedTxError(e)) {
  case retries_left > 0 {
    True -> {
      process.sleep(retry_backoff_step_ms * attempt)
      run_composed_write_tx_with_retry(
        conn,
        callback,
        notifier_port,
        attempt + 1,
        retries_left - 1,
      )
    }
    False -> Error(ComposedTxStoreError(Retryable(reason)))
  }
}

fn run_write_tx_with_retry(
  conn: pog.Connection,
  callback: fn(Repositories) -> Result(Nil, TxAbort),
  notifier_port: NotifierPort,
  attempt: Int,
  retries_left: Int,
) -> Result(Nil, TxError) {
  let transient_box = process.new_subject()
  let staged_box = process.new_subject()
  use <- exception.defer(fn() {
    let _ = drain_last_reason(transient_box, None)
    let _ = drain_staged_signals(staged_box, kagura.no_signal())
    Nil
  })
  let res =
    pog.transaction(conn, fn(tx_conn) {
      let repos = build_repos(tx_conn, False, transient_box, staged_box)
      callback(repos) |> result.replace_error(TxCallbackAbort)
    })
  let recorded_transient = drain_last_reason(transient_box, None)
  let staged_signal = drain_staged_signals(staged_box, kagura.no_signal())
  case res {
    Ok(Nil) ->
      case recorded_transient {
        Some(reason) ->
          retry_or_fail(
            conn,
            callback,
            notifier_port,
            attempt,
            retries_left,
            reason,
          )
        None -> {
          let _ =
            kagura.run_transactional(
              execute_tx: fn(body) { body(Nil) },
              notify_committed: notifier_port.notify,
              body: fn(_) { Ok(#(Nil, staged_signal)) },
            )
          Ok(Nil)
        }
      }
    Error(pog.TransactionRolledBack(TxCallbackAbort)) ->
      case recorded_transient {
        Some(reason) ->
          retry_or_fail(
            conn,
            callback,
            notifier_port,
            attempt,
            retries_left,
            reason,
          )
        None -> Error(AbortedByCallback)
      }
    Error(pog.TransactionRolledBack(TxSetupError(err))) ->
      Error(TransactionStoreError(err))
    Error(pog.TransactionQueryError(err)) ->
      case transient_reason(err) |> option.or(recorded_transient) {
        Some(reason) ->
          retry_or_fail(
            conn,
            callback,
            notifier_port,
            attempt,
            retries_left,
            reason,
          )
        None ->
          Error(TransactionStoreError(map_query_error(err, transient_box)))
      }
  }
}

fn retry_or_fail(
  conn: pog.Connection,
  callback: fn(Repositories) -> Result(Nil, TxAbort),
  notifier_port: NotifierPort,
  attempt: Int,
  retries_left: Int,
  reason: String,
) -> Result(Nil, TxError) {
  case retries_left > 0 {
    True -> {
      process.sleep(retry_backoff_step_ms * attempt)
      run_write_tx_with_retry(
        conn,
        callback,
        notifier_port,
        attempt + 1,
        retries_left - 1,
      )
    }
    False -> Error(TransactionStoreError(Retryable(reason)))
  }
}

fn drain_staged_signals(
  box: Subject(kagura.StagedSignal),
  acc: kagura.StagedSignal,
) -> kagura.StagedSignal {
  case process.receive(box, within: 0) {
    Ok(next) ->
      drain_staged_signals(box, kagura.merge_staged_signals(acc, next))
    Error(Nil) -> acc
  }
}

fn drain_last_reason(
  box: Subject(String),
  last: Option(String),
) -> Option(String) {
  case process.receive(box, within: 0) {
    Ok(next) -> drain_last_reason(box, Some(next))
    Error(Nil) -> last
  }
}

fn transient_reason(err: pog.QueryError) -> Option(String) {
  case err {
    pog.PostgresqlError(code: "40001", ..) -> Some("serialization_failure")
    pog.PostgresqlError(code: "40P01", ..) -> Some("deadlock_detected")
    _ -> None
  }
}

/// Same policy as `transient_reason`, for failures inside `kagura`: only
/// conflicts between transactions are worth an immediate re-run. Re-running
/// after a timeout or a lost connection would pile load on a struggling database.
fn enqueue_rerun_reason(reason: kagura_pg.TransientReason) -> Option(String) {
  case reason {
    kagura_pg.SerializationFailure -> Some("serialization_failure")
    kagura_pg.DeadlockDetected -> Some("deadlock_detected")
    kagura_pg.TransientSqlState(_)
    | kagura_pg.QueryTimeout
    | kagura_pg.ConnectionUnavailable -> None
  }
}

fn map_tx_setup_error(err: pog.QueryError) -> InternalTxAbort {
  case transient_reason(err) {
    Some(reason) -> TxSetupError(Retryable(reason))
    None -> TxSetupError(StorageFailure(codec.format_query_error(err)))
  }
}

fn map_query_error(
  err: pog.QueryError,
  transient_box: Subject(String),
) -> StoreError {
  case transient_reason(err) {
    Some(reason) -> {
      process.send(transient_box, reason)
      Retryable(reason)
    }
    None ->
      case err {
        pog.ConstraintViolated(constraint:, ..) ->
          codec.classify_constraint_violation(constraint)
        pog.QueryTimeout -> Retryable("query_timeout")
        pog.ConnectionUnavailable -> Retryable("connection_unavailable")
        _ -> StorageFailure(codec.format_query_error(err))
      }
  }
}

fn map_insert_error(
  err: pog.QueryError,
  dup_label: String,
  transient_box: Subject(String),
) -> StoreError {
  case err {
    pog.ConstraintViolated(constraint:, ..) ->
      case constraint {
        "clients_pkey"
        | "flows_pkey"
        | "sessions_pkey"
        | "grants_pkey"
        | "refresh_tokens_pkey"
        | "private_keys_pkey"
        | "keyring_meta_pkey" -> Conflict(dup_label)
        _ -> map_query_error(err, transient_box)
      }
    _ -> map_query_error(err, transient_box)
  }
}

type SavepointId {
  SavepointKeyringInit
  SavepointKeyringUpdate
}

fn savepoint_sqls(id: SavepointId) -> #(String, String, String) {
  case id {
    SavepointKeyringInit -> #(
      "SAVEPOINT kukuri_kr_init",
      "RELEASE SAVEPOINT kukuri_kr_init",
      "ROLLBACK TO SAVEPOINT kukuri_kr_init",
    )
    SavepointKeyringUpdate -> #(
      "SAVEPOINT kukuri_kr_upd",
      "RELEASE SAVEPOINT kukuri_kr_upd",
      "ROLLBACK TO SAVEPOINT kukuri_kr_upd",
    )
  }
}

/// Runs a multi-statement operation inside a named savepoint.
/// If a `40001`/`40P01` transient error occurs inside the savepoint, forwards
/// the reason to `transient_box` without rolling back to the savepoint so the
/// outer transaction aborts and retries cleanly.
fn with_savepoint(
  conn: pog.Connection,
  sp_id: SavepointId,
  transient_box: Subject(String),
  work: fn(Subject(String)) -> Result(a, StoreError),
) -> Result(a, StoreError) {
  let #(save_sql, release_sql, rollback_sql) = savepoint_sqls(sp_id)
  use _ <- result.try(case pog.query(save_sql) |> pog.execute(conn) {
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(map_query_error(err, transient_box))
  })
  let sub_box = process.new_subject()
  use <- exception.defer(fn() {
    let _ = drain_last_reason(sub_box, None)
    Nil
  })
  case work(sub_box) {
    Ok(val) ->
      case pog.query(release_sql) |> pog.execute(conn) {
        Ok(_) -> Ok(val)
        Error(err) -> Error(map_query_error(err, transient_box))
      }
    Error(orig_err) ->
      case drain_last_reason(sub_box, None) {
        Some(reason) -> {
          process.send(transient_box, reason)
          Error(Retryable(reason))
        }
        None -> {
          use _ <- result.try(
            case pog.query(rollback_sql) |> pog.execute(conn) {
              Ok(_) -> Ok(Nil)
              Error(err) -> Error(map_query_error(err, transient_box))
            },
          )
          use _ <- result.try(case pog.query(release_sql) |> pog.execute(conn) {
            Ok(_) -> Ok(Nil)
            Error(err) -> Error(map_query_error(err, transient_box))
          })
          Error(orig_err)
        }
      }
  }
}

fn ensure_writable(is_read_only: Bool) -> Result(Nil, StoreError) {
  case is_read_only {
    True -> Error(StorageFailure(read_only_error_msg))
    False -> Ok(Nil)
  }
}

fn build_repos(
  conn: pog.Connection,
  is_read_only: Bool,
  transient_box: Subject(String),
  staged_box: Subject(kagura.StagedSignal),
) -> Repositories {
  let exec_err = fn(err) { map_query_error(err, transient_box) }
  let for_update = case is_read_only {
    True -> ""
    False -> " FOR UPDATE"
  }
  let for_share = case is_read_only {
    True -> ""
    False -> " FOR SHARE"
  }
  let for_no_key_update = case is_read_only {
    True -> ""
    False -> " FOR NO KEY UPDATE"
  }
  let read_client = fn(id, lock_suffix) {
    let sql =
      "SELECT id, redirect_uris, allowed_scopes, allowed_resources, backchannel_logout_uri, client_kind, current_secret_id, current_secret_hash, current_secret_created_at, previous_secret_id, previous_secret_hash, previous_secret_created_at, rotation_started_at, previous_secret_expires_at FROM clients WHERE id = $1"
      <> lock_suffix
    case
      pog.query(sql)
      |> pog.parameter(pog.text(mikoshi_kernel.client_id_to_string(id)))
      |> pog.returning(codec.client_row_decoder())
      |> pog.execute(conn)
    {
      Ok(pog.Returned(rows: [], ..)) -> Ok(None)
      Ok(pog.Returned(rows: [row, ..], ..)) ->
        codec.hydrate_client(row) |> result.map(Some)
      Error(err) -> Error(exec_err(err))
    }
  }

  Repositories(
    // -----------------------------------------------------------------------
    // Clients (rank 1) — get_client uses plain SELECT; get_client_for_update
    // uses FOR NO KEY UPDATE in single-table admin mutations.
    // -----------------------------------------------------------------------
    get_client: fn(id) { read_client(id, "") },
    get_client_for_update: fn(id) { read_client(id, for_no_key_update) },
    insert_client: fn(client) {
      use _ <- result.try(ensure_writable(is_read_only))
      insert_client_row(conn, client, transient_box)
    },
    update_client: fn(client) {
      use _ <- result.try(ensure_writable(is_read_only))
      update_client_row(conn, client, transient_box)
    },
    // -----------------------------------------------------------------------
    // Keyring (rank 8) — FOR SHARE in write tx, FOR UPDATE in keyring admin.
    // -----------------------------------------------------------------------
    get_keyring: fn() { read_keyring(conn, for_share, transient_box) },
    get_keyring_for_update: fn() {
      read_keyring(conn, for_update, transient_box)
    },
    init_keyring: fn(ring) {
      use _ <- result.try(ensure_writable(is_read_only))
      use sub_box <- with_savepoint(conn, SavepointKeyringInit, transient_box)
      let sql =
        "INSERT INTO keyring_meta (id, updated_at) VALUES (TRUE, 0) ON CONFLICT (id) DO NOTHING"
      case pog.query(sql) |> pog.execute(conn) {
        Ok(pog.Returned(count: 0, ..)) ->
          Error(Conflict("keyring_already_initialized"))
        Ok(_) ->
          list.try_each(kukuri_keyring.to_records(ring), fn(rec) {
            upsert_keyring_key(conn, rec, sub_box)
          })
        Error(err) ->
          Error(map_insert_error(err, "keyring_already_initialized", sub_box))
      }
    },
    update_keyring: fn(ring) {
      use _ <- result.try(ensure_writable(is_read_only))
      use sub_box <- with_savepoint(conn, SavepointKeyringUpdate, transient_box)
      case
        pog.query("SELECT id FROM keyring_meta WHERE id = TRUE FOR UPDATE")
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows: [], ..)) ->
          Error(NotFound("keyring_not_initialized"))
        Ok(_) -> {
          let records = kukuri_keyring.to_records(ring)
          let keep_ids =
            list.map(records, fn(rec) {
              mikoshi_kernel.key_id_to_string(rec.id)
            })
          use _ <- result.try(
            case
              pog.query(
                "DELETE FROM keyring_keys WHERE NOT (id = ANY($1::text[]))",
              )
              |> pog.parameter(pog.array(pog.text, keep_ids))
              |> pog.execute(conn)
            {
              Ok(_) -> Ok(Nil)
              Error(err) -> Error(map_query_error(err, sub_box))
            },
          )
          use _ <- result.try(
            list.try_each(records, fn(rec) {
              upsert_keyring_key(conn, rec, sub_box)
            }),
          )
          case
            pog.query(
              "UPDATE keyring_meta SET updated_at = updated_at + 1 WHERE id = TRUE",
            )
            |> pog.execute(conn)
          {
            Ok(_) -> Ok(Nil)
            Error(err) -> Error(map_query_error(err, sub_box))
          }
        }
        Error(err) -> Error(map_query_error(err, sub_box))
      }
    },
    // -----------------------------------------------------------------------
    // PrivateKeys (rank 9)
    // -----------------------------------------------------------------------
    get_private_key: fn(kid) {
      let sql =
        "SELECT wrapped_private_key FROM private_keys WHERE key_id = $1"
        <> for_share
      case
        pog.query(sql)
        |> pog.parameter(pog.text(mikoshi_kernel.key_id_to_string(kid)))
        |> pog.returning(decode.at([0], decode.bit_array))
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows: [], ..)) -> Ok(None)
        Ok(pog.Returned(rows: [bytes, ..], ..)) -> Ok(Some(bytes))
        Error(err) -> Error(exec_err(err))
      }
    },
    insert_private_key: fn(kid, priv) {
      use _ <- result.try(ensure_writable(is_read_only))
      case priv {
        <<>> -> Error(StorageFailure("empty_wrapped_private_key"))
        _ -> {
          let sql =
            "INSERT INTO private_keys (key_id, wrapped_private_key) VALUES ($1, $2::bytea) ON CONFLICT (key_id) DO NOTHING"
          case
            pog.query(sql)
            |> pog.parameter(pog.text(mikoshi_kernel.key_id_to_string(kid)))
            |> pog.parameter(pog.bytea(priv))
            |> pog.execute(conn)
          {
            Ok(pog.Returned(count: 0, ..)) ->
              Error(Conflict("duplicate_private_key_id"))
            Ok(_) -> Ok(Nil)
            Error(err) ->
              Error(map_insert_error(
                err,
                "duplicate_private_key_id",
                transient_box,
              ))
          }
        }
      }
    },
    delete_private_key: fn(kid) {
      use _ <- result.try(ensure_writable(is_read_only))
      case
        pog.query("DELETE FROM private_keys WHERE key_id = $1")
        |> pog.parameter(pog.text(mikoshi_kernel.key_id_to_string(kid)))
        |> pog.execute(conn)
      {
        Ok(_) -> Ok(Nil)
        Error(err) -> Error(exec_err(err))
      }
    },
    // -----------------------------------------------------------------------
    // AuthFlows (rank 2)
    // -----------------------------------------------------------------------
    get_flow: fn(id) {
      let sql = flow_select_sql() <> " WHERE id = $1" <> for_update
      case
        pog.query(sql)
        |> pog.parameter(pog.text(mikoshi_kernel.auth_flow_id_to_string(id)))
        |> pog.returning(codec.flow_row_decoder())
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows: [], ..)) -> Ok(None)
        Ok(pog.Returned(rows: [row, ..], ..)) ->
          codec.hydrate_flow(row) |> result.map(Some)
        Error(err) -> Error(exec_err(err))
      }
    },
    insert_flow: fn(flow) {
      use _ <- result.try(ensure_writable(is_read_only))
      insert_flow_row(conn, flow, transient_box)
    },
    update_flow: fn(flow) {
      use _ <- result.try(ensure_writable(is_read_only))
      update_flow_row(conn, flow, transient_box)
    },
    // -----------------------------------------------------------------------
    // Subject withdrawals (locked between flows and sessions)
    // -----------------------------------------------------------------------
    record_subject_withdrawal: fn(subject, now) {
      use _ <- result.try(ensure_writable(is_read_only))
      use _ <- result.try(lock_subject_withdrawal(conn, subject, transient_box))
      let sql =
        "INSERT INTO subject_withdrawals (subject, withdrawn_at) VALUES ($1, $2::bigint) ON CONFLICT (subject) DO UPDATE SET withdrawn_at = GREATEST(subject_withdrawals.withdrawn_at, EXCLUDED.withdrawn_at)"
      case
        pog.query(sql)
        |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
        |> pog.parameter(pog.int(codec.ts_to_int(now)))
        |> pog.execute(conn)
      {
        Ok(_) -> Ok(Nil)
        Error(err) -> Error(exec_err(err))
      }
    },
    get_subject_withdrawn_at: fn(subject) {
      use _ <- result.try(case is_read_only {
        True -> Ok(Nil)
        False -> lock_subject_withdrawal(conn, subject, transient_box)
      })
      case
        pog.query(
          "SELECT withdrawn_at FROM subject_withdrawals WHERE subject = $1",
        )
        |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
        |> pog.returning(decode.at([0], decode.int))
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows: [], ..)) -> Ok(None)
        Ok(pog.Returned(rows: [withdrawn_at, ..], ..)) ->
          codec.ts_from_int("subject_withdrawn_at", withdrawn_at)
          |> result.map(Some)
        Error(err) -> Error(exec_err(err))
      }
    },
    // -----------------------------------------------------------------------
    // Sessions (rank 3)
    // -----------------------------------------------------------------------
    get_session: fn(id) {
      let sql = session_select_sql() <> " WHERE id = $1" <> for_update
      case
        pog.query(sql)
        |> pog.parameter(pog.text(mikoshi_kernel.session_id_to_string(id)))
        |> pog.returning(codec.session_row_decoder())
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows: [], ..)) -> Ok(None)
        Ok(pog.Returned(rows: [row, ..], ..)) ->
          codec.hydrate_session(row) |> result.map(Some)
        Error(err) -> Error(exec_err(err))
      }
    },
    list_sessions_by_subject: fn(subject) {
      let sql =
        session_select_sql()
        <> " WHERE subject = $1 ORDER BY id COLLATE \"C\" ASC"
        <> for_update
      case
        pog.query(sql)
        |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
        |> pog.returning(codec.session_row_decoder())
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows:, ..)) -> list.try_map(rows, codec.hydrate_session)
        Error(err) -> Error(exec_err(err))
      }
    },
    list_expired_active_sessions: fn(now, limit) {
      use _ <- result.try(ensure_writable(is_read_only))
      case limit <= 0 {
        True -> Ok([])
        False -> {
          let sql =
            session_select_sql()
            <> " WHERE status = 'active' AND effective_expires_at <= $1::bigint ORDER BY id COLLATE \"C\" ASC LIMIT $2::integer FOR UPDATE SKIP LOCKED"
          case
            pog.query(sql)
            |> pog.parameter(pog.int(codec.ts_to_int(now)))
            |> pog.parameter(pog.int(limit))
            |> pog.returning(codec.session_row_decoder())
            |> pog.execute(conn)
          {
            Ok(pog.Returned(rows:, ..)) ->
              list.try_map(rows, codec.hydrate_session)
            Error(err) -> Error(exec_err(err))
          }
        }
      }
    },
    insert_session: fn(session) {
      use _ <- result.try(ensure_writable(is_read_only))
      insert_session_row(conn, session, transient_box)
    },
    update_session: fn(session) {
      use _ <- result.try(ensure_writable(is_read_only))
      update_session_row(conn, session, transient_box)
    },
    // -----------------------------------------------------------------------
    // Consents (rank 4)
    // -----------------------------------------------------------------------
    get_consent: fn(subject, client_id) {
      let sql =
        "SELECT subject, client_id, issuer_resource, permissions_json::text, granted_at, updated_at, expires_at FROM consents WHERE subject = $1 AND client_id = $2"
        <> for_update
      case
        pog.query(sql)
        |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
        |> pog.parameter(
          pog.text(mikoshi_kernel.client_id_to_string(client_id)),
        )
        |> pog.returning(codec.consent_row_decoder())
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows: [], ..)) -> Ok(None)
        Ok(pog.Returned(rows: [row, ..], ..)) ->
          codec.hydrate_consent(row) |> result.map(Some)
        Error(err) -> Error(exec_err(err))
      }
    },
    save_consent: fn(c) {
      use _ <- result.try(ensure_writable(is_read_only))
      let sql =
        "INSERT INTO consents (subject, client_id, issuer_resource, permissions_json, granted_at, updated_at, expires_at) VALUES ($1, $2, $3, $4::jsonb, $5::bigint, $6::bigint, $7::bigint) ON CONFLICT (subject, client_id) DO UPDATE SET issuer_resource = EXCLUDED.issuer_resource, permissions_json = EXCLUDED.permissions_json, granted_at = EXCLUDED.granted_at, updated_at = EXCLUDED.updated_at, expires_at = EXCLUDED.expires_at"
      case
        pog.query(sql)
        |> pog.parameter(
          pog.text(mikoshi_kernel.subject_to_string(consent.consent_subject(c))),
        )
        |> pog.parameter(
          pog.text(
            mikoshi_kernel.client_id_to_string(consent.consent_client_id(c)),
          ),
        )
        |> pog.parameter(
          pog.text(
            mikoshi_kernel.resource_uri_to_string(
              consent.consent_issuer_resource(c),
            ),
          ),
        )
        |> pog.parameter(
          pog.text(
            codec.encode_scope_grants_json(consent.consent_permissions(c)),
          ),
        )
        |> pog.parameter(
          pog.int(codec.ts_to_int(consent.consent_granted_at(c))),
        )
        |> pog.parameter(
          pog.int(codec.ts_to_int(consent.consent_updated_at(c))),
        )
        |> pog.parameter(pog.nullable(
          fn(t) { pog.int(codec.ts_to_int(t)) },
          consent.consent_expires_at(c),
        ))
        |> pog.execute(conn)
      {
        Ok(_) -> Ok(Nil)
        Error(err) -> Error(exec_err(err))
      }
    },
    delete_consent: fn(subject, client_id) {
      use _ <- result.try(ensure_writable(is_read_only))
      case
        pog.query("DELETE FROM consents WHERE subject = $1 AND client_id = $2")
        |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
        |> pog.parameter(
          pog.text(mikoshi_kernel.client_id_to_string(client_id)),
        )
        |> pog.execute(conn)
      {
        Ok(_) -> Ok(Nil)
        Error(err) -> Error(exec_err(err))
      }
    },
    delete_consents_by_subject: fn(subject) {
      use _ <- result.try(ensure_writable(is_read_only))
      let sql =
        "WITH locked AS (SELECT subject, client_id FROM consents WHERE subject = $1 ORDER BY client_id COLLATE \"C\" ASC FOR UPDATE) DELETE FROM consents c USING locked l WHERE c.subject = l.subject AND c.client_id = l.client_id"
      case
        pog.query(sql)
        |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
        |> pog.execute(conn)
      {
        Ok(pog.Returned(count:, ..)) -> Ok(count)
        Error(err) -> Error(exec_err(err))
      }
    },
    // -----------------------------------------------------------------------
    // Grants (rank 5)
    // -----------------------------------------------------------------------
    get_grant: fn(id) {
      let sql = grant_select_sql() <> " WHERE id = $1" <> for_update
      case
        pog.query(sql)
        |> pog.parameter(pog.text(mikoshi_kernel.grant_id_to_string(id)))
        |> pog.returning(codec.grant_row_decoder())
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows: [], ..)) -> Ok(None)
        Ok(pog.Returned(rows: [row, ..], ..)) ->
          codec.hydrate_grant(row) |> result.map(Some)
        Error(err) -> Error(exec_err(err))
      }
    },
    list_grants_by_session: fn(session_id) {
      let sql =
        grant_select_sql()
        <> " WHERE session_id = $1 ORDER BY id COLLATE \"C\" ASC"
        <> for_update
      case
        pog.query(sql)
        |> pog.parameter(
          pog.text(mikoshi_kernel.session_id_to_string(session_id)),
        )
        |> pog.returning(codec.grant_row_decoder())
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows:, ..)) -> list.try_map(rows, codec.hydrate_grant)
        Error(err) -> Error(exec_err(err))
      }
    },
    list_grants_by_subject_and_client: fn(subject, client_id) {
      let sql =
        grant_select_sql()
        <> " WHERE subject = $1 AND client_id = $2 ORDER BY id COLLATE \"C\" ASC"
        <> for_update
      case
        pog.query(sql)
        |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
        |> pog.parameter(
          pog.text(mikoshi_kernel.client_id_to_string(client_id)),
        )
        |> pog.returning(codec.grant_row_decoder())
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows:, ..)) -> list.try_map(rows, codec.hydrate_grant)
        Error(err) -> Error(exec_err(err))
      }
    },
    list_grants_by_subject: fn(subject) {
      let sql =
        grant_select_sql()
        <> " WHERE subject = $1 ORDER BY id COLLATE \"C\" ASC"
        <> for_update
      case
        pog.query(sql)
        |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
        |> pog.returning(codec.grant_row_decoder())
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows:, ..)) -> list.try_map(rows, codec.hydrate_grant)
        Error(err) -> Error(exec_err(err))
      }
    },
    insert_grant: fn(g) {
      use _ <- result.try(ensure_writable(is_read_only))
      insert_grant_row(conn, g, transient_box)
    },
    update_grant: fn(g) {
      use _ <- result.try(ensure_writable(is_read_only))
      update_grant_row(conn, g, transient_box)
    },
    // -----------------------------------------------------------------------
    // RefreshTokens (rank 6)
    // -----------------------------------------------------------------------
    get_refresh_token: fn(id) {
      let sql = refresh_token_select_sql() <> " WHERE id = $1" <> for_update
      case
        pog.query(sql)
        |> pog.parameter(
          pog.text(mikoshi_kernel.refresh_token_id_to_string(id)),
        )
        |> pog.returning(codec.refresh_token_row_decoder())
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows: [], ..)) -> Ok(None)
        Ok(pog.Returned(rows: [row, ..], ..)) ->
          codec.hydrate_refresh_token(row) |> result.map(Some)
        Error(err) -> Error(exec_err(err))
      }
    },
    list_refresh_tokens_by_grant: fn(grant_id) {
      let sql =
        refresh_token_select_sql()
        <> " WHERE grant_id = $1 ORDER BY id COLLATE \"C\" ASC"
        <> for_update
      case
        pog.query(sql)
        |> pog.parameter(pog.text(mikoshi_kernel.grant_id_to_string(grant_id)))
        |> pog.returning(codec.refresh_token_row_decoder())
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows:, ..)) ->
          list.try_map(rows, codec.hydrate_refresh_token)
        Error(err) -> Error(exec_err(err))
      }
    },
    list_refresh_tokens_by_grants: fn(grant_ids) {
      case grant_ids {
        [] -> Ok([])
        _ -> {
          let raw_ids = list.map(grant_ids, mikoshi_kernel.grant_id_to_string)
          let sql =
            refresh_token_select_sql()
            <> " WHERE grant_id = ANY($1::text[]) ORDER BY id COLLATE \"C\" ASC"
            <> for_update
          case
            pog.query(sql)
            |> pog.parameter(pog.array(pog.text, raw_ids))
            |> pog.returning(codec.refresh_token_row_decoder())
            |> pog.execute(conn)
          {
            Ok(pog.Returned(rows:, ..)) ->
              list.try_map(rows, codec.hydrate_refresh_token)
            Error(err) -> Error(exec_err(err))
          }
        }
      }
    },
    insert_refresh_token: fn(rt) {
      use _ <- result.try(ensure_writable(is_read_only))
      insert_refresh_token_row(conn, rt, transient_box)
    },
    update_refresh_token: fn(rt) {
      use _ <- result.try(ensure_writable(is_read_only))
      update_refresh_token_row(conn, rt, transient_box)
    },
    // -----------------------------------------------------------------------
    // BCL Outbox (rank 7; backed by kagura)
    // -----------------------------------------------------------------------
    enqueue_bcl_jobs: fn(jobs) {
      use _ <- result.try(ensure_writable(is_read_only))
      enqueue_bcl_jobs_kagura(conn, jobs, transient_box, staged_box)
    },
    // -----------------------------------------------------------------------
    // GC / Purge (6-step child-to-parent order, advisory lock + chunked LIMIT)
    // -----------------------------------------------------------------------
    purge_expired: fn(cutoff) {
      use _ <- result.try(ensure_writable(is_read_only))
      do_purge_expired(conn, cutoff, transient_box)
    },
  )
}

// ---------------------------------------------------------------------------
// SQL helpers
// ---------------------------------------------------------------------------

/// Serializes `withdraw_subject` and login callbacks for one subject until the
/// transaction ends. An advisory lock is used because a subject normally has no
/// `subject_withdrawals` row to lock. It must be its own statement: under
/// `READ COMMITTED`, only statements issued after the lock is granted see what
/// the previous holder committed.
fn lock_subject_withdrawal(
  conn: pog.Connection,
  subject: mikoshi_kernel.Subject,
  transient_box: Subject(String),
) -> Result(Nil, StoreError) {
  case
    pog.query(
      "SELECT 1 FROM pg_advisory_xact_lock(hashtextextended('kukuri:subject_withdrawal:' || $1::text, 0))",
    )
    |> pog.parameter(pog.text(mikoshi_kernel.subject_to_string(subject)))
    |> pog.execute(conn)
  {
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(map_query_error(err, transient_box))
  }
}

fn client_params(query: pog.Query(a), client: Client) -> pog.Query(a) {
  let redirect_uris =
    list.map(
      kukuri_client.client_redirect_uris(client),
      mikoshi_kernel.redirect_uri_to_string,
    )
  let allowed_scopes =
    list.map(
      kukuri_client.client_allowed_scopes(client),
      mikoshi_kernel.scope_to_string,
    )
  let allowed_resources =
    list.map(
      kukuri_client.client_allowed_resources(client),
      mikoshi_kernel.resource_uri_to_string,
    )
  let bcl_uri =
    option.map(
      kukuri_client.client_backchannel_logout_uri(client),
      mikoshi_kernel.backchannel_logout_uri_to_string,
    )
  let #(
    kind,
    cur_id,
    cur_hash,
    cur_created,
    prev_id,
    prev_hash,
    prev_created,
    rot_started,
    prev_exp,
  ) = case kukuri_client.client_profile(client) {
    kukuri_client.PublicClient -> #(
      "public",
      None,
      None,
      None,
      None,
      None,
      None,
      None,
      None,
    )
    kukuri_client.ConfidentialClient(secrets:) -> {
      let cur = kukuri_client.current_secret(secrets)
      let prev = kukuri_client.previous_secret(secrets)
      #(
        "confidential",
        Some(kukuri_client.client_secret_id(cur)),
        Some(codec.hash_to_bytes(kukuri_client.client_secret_hash(cur))),
        Some(codec.ts_to_int(kukuri_client.client_secret_created_at(cur))),
        option.map(prev, kukuri_client.client_secret_id),
        option.map(prev, fn(s) {
          codec.hash_to_bytes(kukuri_client.client_secret_hash(s))
        }),
        option.map(prev, fn(s) {
          codec.ts_to_int(kukuri_client.client_secret_created_at(s))
        }),
        option.map(
          kukuri_client.secret_rotation_started_at(secrets),
          codec.ts_to_int,
        ),
        option.map(
          kukuri_client.secret_rotation_expires_at(secrets),
          codec.ts_to_int,
        ),
      )
    }
  }
  query
  |> pog.parameter(
    pog.text(
      mikoshi_kernel.client_id_to_string(kukuri_client.client_id(client)),
    ),
  )
  |> pog.parameter(pog.array(pog.text, redirect_uris))
  |> pog.parameter(pog.array(pog.text, allowed_scopes))
  |> pog.parameter(pog.array(pog.text, allowed_resources))
  |> pog.parameter(pog.nullable(pog.text, bcl_uri))
  |> pog.parameter(pog.text(kind))
  |> pog.parameter(pog.nullable(pog.text, cur_id))
  |> pog.parameter(pog.nullable(pog.bytea, cur_hash))
  |> pog.parameter(pog.nullable(pog.int, cur_created))
  |> pog.parameter(pog.nullable(pog.text, prev_id))
  |> pog.parameter(pog.nullable(pog.bytea, prev_hash))
  |> pog.parameter(pog.nullable(pog.int, prev_created))
  |> pog.parameter(pog.nullable(pog.int, rot_started))
  |> pog.parameter(pog.nullable(pog.int, prev_exp))
}

fn insert_client_row(
  conn: pog.Connection,
  client: Client,
  transient_box: Subject(String),
) -> Result(Nil, StoreError) {
  let sql =
    "INSERT INTO clients (id, redirect_uris, allowed_scopes, allowed_resources, backchannel_logout_uri, client_kind, current_secret_id, current_secret_hash, current_secret_created_at, previous_secret_id, previous_secret_hash, previous_secret_created_at, rotation_started_at, previous_secret_expires_at) VALUES ($1, $2::text[], $3::text[], $4::text[], $5, $6, $7, $8::bytea, $9::bigint, $10, $11::bytea, $12::bigint, $13::bigint, $14::bigint) ON CONFLICT (id) DO NOTHING"
  case pog.query(sql) |> client_params(client) |> pog.execute(conn) {
    Ok(pog.Returned(count: 0, ..)) -> Error(Conflict("duplicate_client_id"))
    Ok(_) -> Ok(Nil)
    Error(err) ->
      Error(map_insert_error(err, "duplicate_client_id", transient_box))
  }
}

fn update_client_row(
  conn: pog.Connection,
  client: Client,
  transient_box: Subject(String),
) -> Result(Nil, StoreError) {
  let sql =
    "UPDATE clients SET redirect_uris = $2::text[], allowed_scopes = $3::text[], allowed_resources = $4::text[], backchannel_logout_uri = $5, client_kind = $6, current_secret_id = $7, current_secret_hash = $8::bytea, current_secret_created_at = $9::bigint, previous_secret_id = $10, previous_secret_hash = $11::bytea, previous_secret_created_at = $12::bigint, rotation_started_at = $13::bigint, previous_secret_expires_at = $14::bigint WHERE id = $1"
  case pog.query(sql) |> client_params(client) |> pog.execute(conn) {
    Ok(pog.Returned(count: 0, ..)) -> Error(NotFound("client_not_found"))
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(map_query_error(err, transient_box))
  }
}

fn read_keyring(
  conn: pog.Connection,
  for_share: String,
  transient_box: Subject(String),
) -> Result(Option(Keyring), StoreError) {
  let meta_sql = "SELECT id FROM keyring_meta WHERE id = TRUE" <> for_share
  case pog.query(meta_sql) |> pog.execute(conn) {
    Ok(pog.Returned(rows: [], ..)) -> Ok(None)
    Ok(_) -> {
      let keys_sql =
        "SELECT id, public_key_n, public_key_e, status, published_at, activated_at, retired_at, retain_until, revoked_at, revocation_reason FROM keyring_keys ORDER BY id COLLATE \"C\" ASC"
      case
        pog.query(keys_sql)
        |> pog.returning(codec.key_record_row_decoder())
        |> pog.execute(conn)
      {
        Ok(pog.Returned(rows:, ..)) ->
          codec.hydrate_keyring(rows) |> result.map(Some)
        Error(err) -> Error(map_query_error(err, transient_box))
      }
    }
    Error(err) -> Error(map_query_error(err, transient_box))
  }
}

fn upsert_keyring_key(
  conn: pog.Connection,
  rec: KeyRecord,
  transient_box: Subject(String),
) -> Result(Nil, StoreError) {
  let kukuri_keyring.RsaPublicKey(n:, e:) = rec.public_key
  let #(
    status_str,
    published_at,
    activated_at,
    retired_at,
    retain_until,
    revoked_at,
    reason,
  ) = case rec.status {
    kukuri_keyring.PublishOnly(published_at:) -> #(
      "publish_only",
      published_at,
      None,
      None,
      None,
      None,
      None,
    )
    kukuri_keyring.ActiveSigning(published_at:, activated_at:) -> #(
      "active_signing",
      published_at,
      Some(activated_at),
      None,
      None,
      None,
      None,
    )
    kukuri_keyring.Retired(
      published_at:,
      activated_at:,
      retired_at:,
      retain_until:,
    ) -> #(
      "retired",
      published_at,
      Some(activated_at),
      Some(retired_at),
      Some(retain_until),
      None,
      None,
    )
    kukuri_keyring.RevokedCompromised(
      published_at:,
      activated_at:,
      retired_at:,
      retain_until:,
      revoked_at:,
      reason:,
    ) -> #(
      "revoked_compromised",
      published_at,
      activated_at,
      retired_at,
      retain_until,
      Some(revoked_at),
      Some(reason),
    )
  }
  let sql =
    "INSERT INTO keyring_keys (id, keyring_id, public_key_n, public_key_e, status, published_at, activated_at, retired_at, retain_until, revoked_at, revocation_reason) VALUES ($1, TRUE, $2, $3, $4, $5::bigint, $6::bigint, $7::bigint, $8::bigint, $9::bigint, $10) ON CONFLICT (id) DO UPDATE SET public_key_n = EXCLUDED.public_key_n, public_key_e = EXCLUDED.public_key_e, status = EXCLUDED.status, published_at = EXCLUDED.published_at, activated_at = EXCLUDED.activated_at, retired_at = EXCLUDED.retired_at, retain_until = EXCLUDED.retain_until, revoked_at = EXCLUDED.revoked_at, revocation_reason = EXCLUDED.revocation_reason"
  case
    pog.query(sql)
    |> pog.parameter(pog.text(mikoshi_kernel.key_id_to_string(rec.id)))
    |> pog.parameter(pog.text(n))
    |> pog.parameter(pog.text(e))
    |> pog.parameter(pog.text(status_str))
    |> pog.parameter(pog.int(codec.ts_to_int(published_at)))
    |> pog.parameter(pog.nullable(
      fn(t) { pog.int(codec.ts_to_int(t)) },
      activated_at,
    ))
    |> pog.parameter(pog.nullable(
      fn(t) { pog.int(codec.ts_to_int(t)) },
      retired_at,
    ))
    |> pog.parameter(pog.nullable(
      fn(t) { pog.int(codec.ts_to_int(t)) },
      retain_until,
    ))
    |> pog.parameter(pog.nullable(
      fn(t) { pog.int(codec.ts_to_int(t)) },
      revoked_at,
    ))
    |> pog.parameter(pog.nullable(pog.text, reason))
    |> pog.execute(conn)
  {
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(map_query_error(err, transient_box))
  }
}

fn session_select_sql() -> String {
  "SELECT id, oidc_sid, subject, cookie_hash, authenticated_at, amr, acr, created_at, last_seen_at, idle_timeout_seconds, absolute_timeout_seconds, status, terminated_at, termination_reason, bcl_targets_json::text FROM sessions"
}

fn session_params(query: pog.Query(a), session: Session) -> pog.Query(a) {
  let #(status_str, terminated_at, termination_reason) = case
    kukuri_session.session_status(session)
  {
    kukuri_session.Active -> #("active", None, None)
    kukuri_session.Terminated(terminated_at:, reason:) -> #(
      "terminated",
      Some(codec.ts_to_int(terminated_at)),
      Some(codec.termination_reason_to_string(reason)),
    )
  }
  query
  |> pog.parameter(
    pog.text(
      mikoshi_kernel.session_id_to_string(kukuri_session.session_id(session)),
    ),
  )
  |> pog.parameter(
    pog.text(
      kukuri_session.oidc_sid_to_string(kukuri_session.session_oidc_sid(session)),
    ),
  )
  |> pog.parameter(
    pog.text(
      mikoshi_kernel.subject_to_string(kukuri_session.session_subject(session)),
    ),
  )
  |> pog.parameter(
    pog.bytea(codec.hash_to_bytes(kukuri_session.session_cookie_hash(session))),
  )
  |> pog.parameter(
    pog.int(codec.ts_to_int(kukuri_session.session_authenticated_at(session))),
  )
  |> pog.parameter(pog.array(pog.text, kukuri_session.session_amr(session)))
  |> pog.parameter(pog.nullable(pog.text, kukuri_session.session_acr(session)))
  |> pog.parameter(
    pog.int(codec.ts_to_int(kukuri_session.session_created_at(session))),
  )
  |> pog.parameter(
    pog.int(codec.ts_to_int(kukuri_session.session_last_seen_at(session))),
  )
  |> pog.parameter(
    pog.int(kukuri_session.session_idle_timeout_seconds(session)),
  )
  |> pog.parameter(
    pog.int(kukuri_session.session_absolute_timeout_seconds(session)),
  )
  |> pog.parameter(pog.text(status_str))
  |> pog.parameter(pog.nullable(pog.int, terminated_at))
  |> pog.parameter(pog.nullable(pog.text, termination_reason))
  |> pog.parameter(
    pog.text(
      codec.encode_bcl_targets_json(kukuri_session.session_bcl_targets(session)),
    ),
  )
}

fn insert_session_row(
  conn: pog.Connection,
  session: Session,
  transient_box: Subject(String),
) -> Result(Nil, StoreError) {
  let sql =
    "INSERT INTO sessions (id, oidc_sid, subject, cookie_hash, authenticated_at, amr, acr, created_at, last_seen_at, idle_timeout_seconds, absolute_timeout_seconds, status, terminated_at, termination_reason, bcl_targets_json) VALUES ($1, $2, $3, $4::bytea, $5::bigint, $6::text[], $7, $8::bigint, $9::bigint, $10::integer, $11::integer, $12, $13::bigint, $14, $15::jsonb) ON CONFLICT (id) DO NOTHING"
  case pog.query(sql) |> session_params(session) |> pog.execute(conn) {
    Ok(pog.Returned(count: 0, ..)) -> Error(Conflict("duplicate_session_id"))
    Ok(_) -> Ok(Nil)
    Error(err) ->
      Error(map_insert_error(err, "duplicate_session_id", transient_box))
  }
}

fn update_session_row(
  conn: pog.Connection,
  session: Session,
  transient_box: Subject(String),
) -> Result(Nil, StoreError) {
  let sql =
    "UPDATE sessions SET oidc_sid = $2, subject = $3, cookie_hash = $4::bytea, authenticated_at = $5::bigint, amr = $6::text[], acr = $7, created_at = $8::bigint, last_seen_at = $9::bigint, idle_timeout_seconds = $10::integer, absolute_timeout_seconds = $11::integer, status = $12, terminated_at = $13::bigint, termination_reason = $14, bcl_targets_json = $15::jsonb WHERE id = $1"
  case pog.query(sql) |> session_params(session) |> pog.execute(conn) {
    Ok(pog.Returned(count: 0, ..)) -> Error(NotFound("session_not_found"))
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(map_query_error(err, transient_box))
  }
}

fn grant_select_sql() -> String {
  "SELECT id, subject, client_id, session_id, issuer_resource, permissions_json::text, auth_sid, auth_time, auth_amr, auth_acr, created_at, status, revoked_at, revocation_reason FROM grants"
}

fn grant_params(query: pog.Query(a), g: Grant) -> pog.Query(a) {
  let #(status_str, revoked_at, reason) = case grant.grant_status(g) {
    grant.GrantActive -> #("active", None, None)
    grant.GrantRevoked(revoked_at:, reason:) -> #(
      "revoked",
      Some(codec.ts_to_int(revoked_at)),
      Some(codec.grant_revocation_reason_to_string(reason)),
    )
  }
  query
  |> pog.parameter(
    pog.text(mikoshi_kernel.grant_id_to_string(grant.grant_id(g))),
  )
  |> pog.parameter(
    pog.text(mikoshi_kernel.subject_to_string(grant.grant_subject(g))),
  )
  |> pog.parameter(
    pog.text(mikoshi_kernel.client_id_to_string(grant.grant_client_id(g))),
  )
  |> pog.parameter(
    pog.text(mikoshi_kernel.session_id_to_string(grant.grant_session_id(g))),
  )
  |> pog.parameter(
    pog.text(
      mikoshi_kernel.resource_uri_to_string(grant.grant_issuer_resource(g)),
    ),
  )
  |> pog.parameter(
    pog.text(codec.encode_scope_grants_json(grant.grant_permissions(g))),
  )
  |> pog.parameter(pog.text(grant.grant_sid(g)))
  |> pog.parameter(pog.int(codec.ts_to_int(grant.grant_auth_time(g))))
  |> pog.parameter(pog.array(pog.text, grant.grant_amr(g)))
  |> pog.parameter(pog.nullable(pog.text, grant.grant_acr(g)))
  |> pog.parameter(pog.int(codec.ts_to_int(grant.grant_created_at(g))))
  |> pog.parameter(pog.text(status_str))
  |> pog.parameter(pog.nullable(pog.int, revoked_at))
  |> pog.parameter(pog.nullable(pog.text, reason))
}

fn insert_grant_row(
  conn: pog.Connection,
  g: Grant,
  transient_box: Subject(String),
) -> Result(Nil, StoreError) {
  let sql =
    "INSERT INTO grants (id, subject, client_id, session_id, issuer_resource, permissions_json, auth_sid, auth_time, auth_amr, auth_acr, created_at, status, revoked_at, revocation_reason) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8::bigint, $9::text[], $10, $11::bigint, $12, $13::bigint, $14) ON CONFLICT (id) DO NOTHING"
  case pog.query(sql) |> grant_params(g) |> pog.execute(conn) {
    Ok(pog.Returned(count: 0, ..)) -> Error(Conflict("duplicate_grant_id"))
    Ok(_) -> Ok(Nil)
    Error(err) ->
      Error(map_insert_error(err, "duplicate_grant_id", transient_box))
  }
}

fn update_grant_row(
  conn: pog.Connection,
  g: Grant,
  transient_box: Subject(String),
) -> Result(Nil, StoreError) {
  let sql =
    "UPDATE grants SET subject = $2, client_id = $3, session_id = $4, issuer_resource = $5, permissions_json = $6::jsonb, auth_sid = $7, auth_time = $8::bigint, auth_amr = $9::text[], auth_acr = $10, created_at = $11::bigint, status = $12, revoked_at = $13::bigint, revocation_reason = $14 WHERE id = $1"
  case pog.query(sql) |> grant_params(g) |> pog.execute(conn) {
    Ok(pog.Returned(count: 0, ..)) -> Error(NotFound("grant_not_found"))
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(map_query_error(err, transient_box))
  }
}

fn flow_select_sql() -> String {
  "SELECT id, client_id, redirect_uri, scopes, resources, state_param, nonce, pkce_challenge, created_at, flow_state, request_uri_hash, browser_cookie_hash, verifier_hash, consent_csrf_hash, code_hash, expires_at, session_id, auth_context_kind, auth_subject, authenticated_at, amr, acr, claim_schema_version, claim_material_json::text, terminated_at, termination_reason, consumed_grant_id FROM flows"
}

fn unpack_auth_context(
  ctx: kukuri_flow.FlowAuthContext,
) -> #(
  Option(String),
  Option(String),
  Option(Int),
  Option(List(String)),
  Option(String),
  Option(Int),
  Option(String),
) {
  case ctx {
    kukuri_flow.FreshExternalLogin(login_result:) -> {
      let mat = mikoshi_contracts.external_login_claim_material(login_result)
      #(
        Some("fresh_external_login"),
        Some(
          mikoshi_kernel.subject_to_string(
            mikoshi_contracts.external_login_subject(login_result),
          ),
        ),
        Some(
          codec.ts_to_int(mikoshi_contracts.external_login_authenticated_at(
            login_result,
          )),
        ),
        Some(mikoshi_contracts.external_login_amr(login_result)),
        mikoshi_contracts.external_login_acr(login_result),
        Some(mikoshi_contracts.claim_material_schema_version(mat)),
        Some(codec.encode_claim_material_json(mat)),
      )
    }
    kukuri_flow.ReusedActiveSession(subject:, authenticated_at:, amr:, acr:) -> #(
      Some("reused_active_session"),
      Some(mikoshi_kernel.subject_to_string(subject)),
      Some(codec.ts_to_int(authenticated_at)),
      Some(amr),
      acr,
      None,
      None,
    )
  }
}

fn flow_params(query: pog.Query(a), flow: AuthFlow) -> pog.Query(a) {
  let req = kukuri_flow.flow_request(flow)
  let #(
    state_str,
    req_uri_hash,
    bc_hash,
    verifier_hash,
    csrf_hash,
    code_hash,
    expires_at,
    session_id,
    auth_ctx_fields,
    terminated_at,
    termination_reason,
    consumed_grant_id,
  ) = case kukuri_flow.flow_state(flow) {
    kukuri_flow.ParStaged(request_uri_hash:, expires_at:) -> #(
      "par_staged",
      Some(codec.hash_to_bytes(request_uri_hash)),
      None,
      None,
      None,
      None,
      Some(codec.ts_to_int(expires_at)),
      None,
      #(None, None, None, None, None, None, None),
      None,
      None,
      None,
    )
    kukuri_flow.AwaitingExternalLogin(browser_cookie_hash:, expires_at:) -> #(
      "awaiting_external_login",
      None,
      Some(codec.hash_to_bytes(browser_cookie_hash)),
      None,
      None,
      None,
      Some(codec.ts_to_int(expires_at)),
      None,
      #(None, None, None, None, None, None, None),
      None,
      None,
      None,
    )
    kukuri_flow.LoginCompletedPendingReturn(
      browser_cookie_hash:,
      verifier_hash:,
      verifier_expires_at:,
      login_result:,
    ) -> #(
      "login_completed_pending_return",
      None,
      Some(codec.hash_to_bytes(browser_cookie_hash)),
      Some(codec.hash_to_bytes(verifier_hash)),
      None,
      None,
      Some(codec.ts_to_int(verifier_expires_at)),
      None,
      unpack_auth_context(kukuri_flow.FreshExternalLogin(login_result)),
      None,
      None,
      None,
    )
    kukuri_flow.LoginCancelledPendingReturn(
      browser_cookie_hash:,
      verifier_hash:,
      verifier_expires_at:,
    ) -> #(
      "login_cancelled_pending_return",
      None,
      Some(codec.hash_to_bytes(browser_cookie_hash)),
      Some(codec.hash_to_bytes(verifier_hash)),
      None,
      None,
      Some(codec.ts_to_int(verifier_expires_at)),
      None,
      #(None, None, None, None, None, None, None),
      None,
      None,
      None,
    )
    kukuri_flow.AwaitingExternalConsent(
      browser_cookie_hash:,
      consent_csrf_hash:,
      session_id:,
      auth_context:,
      expires_at:,
    ) -> #(
      "awaiting_external_consent",
      None,
      Some(codec.hash_to_bytes(browser_cookie_hash)),
      None,
      Some(codec.hash_to_bytes(consent_csrf_hash)),
      None,
      Some(codec.ts_to_int(expires_at)),
      Some(mikoshi_kernel.session_id_to_string(session_id)),
      unpack_auth_context(auth_context),
      None,
      None,
      None,
    )
    kukuri_flow.ConsentSatisfied(
      browser_cookie_hash:,
      consent_csrf_hash:,
      session_id:,
      auth_context:,
      expires_at:,
    ) -> #(
      "consent_satisfied",
      None,
      Some(codec.hash_to_bytes(browser_cookie_hash)),
      None,
      Some(codec.hash_to_bytes(consent_csrf_hash)),
      None,
      Some(codec.ts_to_int(expires_at)),
      Some(mikoshi_kernel.session_id_to_string(session_id)),
      unpack_auth_context(auth_context),
      None,
      None,
      None,
    )
    kukuri_flow.AuthorizationCodeIssued(
      browser_cookie_hash:,
      code_hash:,
      code_expires_at:,
      session_id:,
      auth_context:,
    ) -> #(
      "authorization_code_issued",
      None,
      Some(codec.hash_to_bytes(browser_cookie_hash)),
      None,
      None,
      Some(codec.hash_to_bytes(code_hash)),
      Some(codec.ts_to_int(code_expires_at)),
      Some(mikoshi_kernel.session_id_to_string(session_id)),
      unpack_auth_context(auth_context),
      None,
      None,
      None,
    )
    kukuri_flow.FlowTerminated(terminated_at:, reason:) -> {
      let #(ch, gid) = case reason {
        kukuri_flow.CodeConsumed(code_hash:, grant_id:) -> #(
          Some(codec.hash_to_bytes(code_hash)),
          Some(mikoshi_kernel.grant_id_to_string(grant_id)),
        )
        _ -> #(None, None)
      }
      #(
        "flow_terminated",
        None,
        None,
        None,
        None,
        ch,
        None,
        None,
        #(None, None, None, None, None, None, None),
        Some(codec.ts_to_int(terminated_at)),
        Some(codec.flow_termination_reason_to_string(reason)),
        gid,
      )
    }
  }
  let #(auth_kind, auth_sub, auth_time, amr, acr, claim_ver, claim_json) =
    auth_ctx_fields

  query
  |> pog.parameter(
    pog.text(mikoshi_kernel.auth_flow_id_to_string(kukuri_flow.flow_id(flow))),
  )
  |> pog.parameter(pog.text(mikoshi_kernel.client_id_to_string(req.client_id)))
  |> pog.parameter(
    pog.text(mikoshi_kernel.redirect_uri_to_string(req.redirect_uri)),
  )
  |> pog.parameter(pog.array(
    pog.text,
    list.map(req.scopes, mikoshi_kernel.scope_to_string),
  ))
  |> pog.parameter(pog.array(
    pog.text,
    list.map(req.resources, mikoshi_kernel.resource_uri_to_string),
  ))
  |> pog.parameter(pog.nullable(pog.text, req.state))
  |> pog.parameter(pog.nullable(pog.text, req.nonce))
  |> pog.parameter(
    pog.text(kukuri_flow.pkce_challenge_to_string(req.pkce_challenge)),
  )
  |> pog.parameter(pog.int(codec.ts_to_int(kukuri_flow.flow_created_at(flow))))
  |> pog.parameter(pog.text(state_str))
  |> pog.parameter(pog.nullable(pog.bytea, req_uri_hash))
  |> pog.parameter(pog.nullable(pog.bytea, bc_hash))
  |> pog.parameter(pog.nullable(pog.bytea, verifier_hash))
  |> pog.parameter(pog.nullable(pog.bytea, csrf_hash))
  |> pog.parameter(pog.nullable(pog.bytea, code_hash))
  |> pog.parameter(pog.nullable(pog.int, expires_at))
  |> pog.parameter(pog.nullable(pog.text, session_id))
  |> pog.parameter(pog.nullable(pog.text, auth_kind))
  |> pog.parameter(pog.nullable(pog.text, auth_sub))
  |> pog.parameter(pog.nullable(pog.int, auth_time))
  |> pog.parameter(pog.nullable(fn(xs) { pog.array(pog.text, xs) }, amr))
  |> pog.parameter(pog.nullable(pog.text, acr))
  |> pog.parameter(pog.nullable(pog.int, claim_ver))
  |> pog.parameter(pog.nullable(pog.text, claim_json))
  |> pog.parameter(pog.nullable(pog.int, terminated_at))
  |> pog.parameter(pog.nullable(pog.text, termination_reason))
  |> pog.parameter(pog.nullable(pog.text, consumed_grant_id))
}

fn insert_flow_row(
  conn: pog.Connection,
  flow: AuthFlow,
  transient_box: Subject(String),
) -> Result(Nil, StoreError) {
  let sql =
    "INSERT INTO flows (id, client_id, redirect_uri, scopes, resources, state_param, nonce, pkce_challenge, created_at, flow_state, request_uri_hash, browser_cookie_hash, verifier_hash, consent_csrf_hash, code_hash, expires_at, session_id, auth_context_kind, auth_subject, authenticated_at, amr, acr, claim_schema_version, claim_material_json, terminated_at, termination_reason, consumed_grant_id) VALUES ($1, $2, $3, $4::text[], $5::text[], $6, $7, $8, $9::bigint, $10, $11::bytea, $12::bytea, $13::bytea, $14::bytea, $15::bytea, $16::bigint, $17, $18, $19, $20::bigint, $21::text[], $22, $23::integer, $24::jsonb, $25::bigint, $26, $27) ON CONFLICT (id) DO NOTHING"
  case pog.query(sql) |> flow_params(flow) |> pog.execute(conn) {
    Ok(pog.Returned(count: 0, ..)) -> Error(Conflict("duplicate_flow_id"))
    Ok(_) -> Ok(Nil)
    Error(err) ->
      Error(map_insert_error(err, "duplicate_flow_id", transient_box))
  }
}

fn update_flow_row(
  conn: pog.Connection,
  flow: AuthFlow,
  transient_box: Subject(String),
) -> Result(Nil, StoreError) {
  let sql =
    "UPDATE flows SET client_id = $2, redirect_uri = $3, scopes = $4::text[], resources = $5::text[], state_param = $6, nonce = $7, pkce_challenge = $8, created_at = $9::bigint, flow_state = $10, request_uri_hash = $11::bytea, browser_cookie_hash = $12::bytea, verifier_hash = $13::bytea, consent_csrf_hash = $14::bytea, code_hash = $15::bytea, expires_at = $16::bigint, session_id = $17, auth_context_kind = $18, auth_subject = $19, authenticated_at = $20::bigint, amr = $21::text[], acr = $22, claim_schema_version = $23::integer, claim_material_json = $24::jsonb, terminated_at = $25::bigint, termination_reason = $26, consumed_grant_id = $27 WHERE id = $1"
  case pog.query(sql) |> flow_params(flow) |> pog.execute(conn) {
    Ok(pog.Returned(count: 0, ..)) -> Error(NotFound("flow_not_found"))
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(map_query_error(err, transient_box))
  }
}

fn refresh_token_select_sql() -> String {
  "SELECT id, grant_id, token_hash, issued_at, idle_expires_at, absolute_expires_at, state, rotated_at, successor_id, rotation_salt, requested_scopes, requested_resources, resolved_aud, revoked_at, revocation_reason, prior_rotated_at, prior_successor_id FROM refresh_tokens"
}

fn refresh_token_params(
  query: pog.Query(a),
  rt: RefreshTokenRecord,
) -> pog.Query(a) {
  let #(
    state_str,
    rotated_at,
    successor_id,
    rotation_salt,
    req_scopes,
    req_resources,
    resolved_aud,
    revoked_at,
    revocation_reason,
    prior_rotated_at,
    prior_successor_id,
  ) = case refresh.refresh_token_state(rt) {
    refresh.Unused -> #(
      "unused",
      None,
      None,
      None,
      None,
      None,
      None,
      None,
      None,
      None,
      None,
    )
    refresh.Rotated(
      rotated_at:,
      successor_id:,
      rotation_salt:,
      requested_scopes:,
      requested_resources:,
      resolved_aud:,
    ) -> #(
      "rotated",
      Some(codec.ts_to_int(rotated_at)),
      Some(mikoshi_kernel.refresh_token_id_to_string(successor_id)),
      rotation_salt,
      Some(list.map(requested_scopes, mikoshi_kernel.scope_to_string)),
      Some(list.map(requested_resources, mikoshi_kernel.resource_uri_to_string)),
      Some(mikoshi_kernel.resource_uri_to_string(resolved_aud)),
      None,
      None,
      None,
      None,
    )
    refresh.Revoked(
      revoked_at:,
      reason:,
      prior_rotated_at:,
      prior_successor_id:,
    ) -> #(
      "revoked",
      None,
      None,
      None,
      None,
      None,
      None,
      Some(codec.ts_to_int(revoked_at)),
      Some(codec.refresh_revocation_reason_to_string(reason)),
      option.map(prior_rotated_at, codec.ts_to_int),
      option.map(prior_successor_id, mikoshi_kernel.refresh_token_id_to_string),
    )
  }
  query
  |> pog.parameter(
    pog.text(
      mikoshi_kernel.refresh_token_id_to_string(refresh.refresh_token_id(rt)),
    ),
  )
  |> pog.parameter(
    pog.text(
      mikoshi_kernel.grant_id_to_string(refresh.refresh_token_grant_id(rt)),
    ),
  )
  |> pog.parameter(
    pog.bytea(codec.hash_to_bytes(refresh.refresh_token_hash(rt))),
  )
  |> pog.parameter(
    pog.int(codec.ts_to_int(refresh.refresh_token_issued_at(rt))),
  )
  |> pog.parameter(
    pog.int(codec.ts_to_int(refresh.refresh_token_idle_expires_at(rt))),
  )
  |> pog.parameter(
    pog.int(codec.ts_to_int(refresh.refresh_token_absolute_expires_at(rt))),
  )
  |> pog.parameter(pog.text(state_str))
  |> pog.parameter(pog.nullable(pog.int, rotated_at))
  |> pog.parameter(pog.nullable(pog.text, successor_id))
  |> pog.parameter(pog.nullable(pog.bytea, rotation_salt))
  |> pog.parameter(pog.nullable(fn(xs) { pog.array(pog.text, xs) }, req_scopes))
  |> pog.parameter(pog.nullable(
    fn(xs) { pog.array(pog.text, xs) },
    req_resources,
  ))
  |> pog.parameter(pog.nullable(pog.text, resolved_aud))
  |> pog.parameter(pog.nullable(pog.int, revoked_at))
  |> pog.parameter(pog.nullable(pog.text, revocation_reason))
  |> pog.parameter(pog.nullable(pog.int, prior_rotated_at))
  |> pog.parameter(pog.nullable(pog.text, prior_successor_id))
}

fn insert_refresh_token_row(
  conn: pog.Connection,
  rt: RefreshTokenRecord,
  transient_box: Subject(String),
) -> Result(Nil, StoreError) {
  let sql =
    "INSERT INTO refresh_tokens (id, grant_id, token_hash, issued_at, idle_expires_at, absolute_expires_at, state, rotated_at, successor_id, rotation_salt, requested_scopes, requested_resources, resolved_aud, revoked_at, revocation_reason, prior_rotated_at, prior_successor_id) VALUES ($1, $2, $3::bytea, $4::bigint, $5::bigint, $6::bigint, $7, $8::bigint, $9, $10::bytea, $11::text[], $12::text[], $13, $14::bigint, $15, $16::bigint, $17) ON CONFLICT (id) DO NOTHING"
  case pog.query(sql) |> refresh_token_params(rt) |> pog.execute(conn) {
    Ok(pog.Returned(count: 0, ..)) ->
      Error(Conflict("duplicate_refresh_token_id"))
    Ok(_) -> Ok(Nil)
    Error(err) ->
      Error(map_insert_error(err, "duplicate_refresh_token_id", transient_box))
  }
}

fn update_refresh_token_row(
  conn: pog.Connection,
  rt: RefreshTokenRecord,
  transient_box: Subject(String),
) -> Result(Nil, StoreError) {
  let sql =
    "UPDATE refresh_tokens SET grant_id = $2, token_hash = $3::bytea, issued_at = $4::bigint, idle_expires_at = $5::bigint, absolute_expires_at = $6::bigint, state = $7, rotated_at = $8::bigint, successor_id = $9, rotation_salt = $10::bytea, requested_scopes = $11::text[], requested_resources = $12::text[], resolved_aud = $13, revoked_at = $14::bigint, revocation_reason = $15, prior_rotated_at = $16::bigint, prior_successor_id = $17 WHERE id = $1"
  case pog.query(sql) |> refresh_token_params(rt) |> pog.execute(conn) {
    Ok(pog.Returned(count: 0, ..)) -> Error(NotFound("refresh_token_not_found"))
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(map_query_error(err, transient_box))
  }
}

fn enqueue_bcl_jobs_kagura(
  conn: pog.Connection,
  jobs: List(BackChannelLogoutJob),
  transient_box: Subject(String),
  staged_box: Subject(kagura.StagedSignal),
) -> Result(Nil, StoreError) {
  case jobs {
    [] -> Ok(Nil)
    [first, ..] -> {
      let kagura_tx =
        kagura_pg.tx_port_with_transient_hook(conn, fn(reason) {
          case enqueue_rerun_reason(reason) {
            Some(label) -> process.send(transient_box, label)
            None -> Nil
          }
        })
      let now = first.triggered_at
      case kagura.enqueue_all(kagura_tx, bcl_topic.topic(), jobs, now) {
        Ok(#(_receipt, staged)) -> {
          process.send(staged_box, staged)
          Ok(Nil)
        }
        Error(kagura.BackendRetryable(msg)) -> Error(Retryable(msg))
        Error(kagura.BackendFailure(msg)) -> Error(StorageFailure(msg))
        Error(kagura.CorruptPayload(msg)) -> Error(StorageFailure(msg))
        Error(kagura.InvalidKey(_)) -> Error(StorageFailure("invalid_bcl_key"))
        Error(kagura.UnsupportedFutureSchemaVersion(..)) ->
          Error(StorageFailure("unsupported_bcl_schema_version"))
      }
    }
  }
}

fn do_purge_expired(
  conn: pog.Connection,
  cutoff: Timestamp,
  transient_box: Subject(String),
) -> Result(PurgeStats, StoreError) {
  // Acquire distinct kukuri purge advisory lock (1801545586, 2) so concurrent
  // purge runs never pile up; kagura uses (1801545586, 1).
  use acquired <- result.try(
    case
      pog.query("SELECT pg_try_advisory_xact_lock($1::integer, $2::integer)")
      |> pog.parameter(pog.int(purge_advisory_lock_class))
      |> pog.parameter(pog.int(purge_advisory_lock_obj))
      |> pog.returning(decode.at([0], decode.bool))
      |> pog.execute(conn)
    {
      Ok(pog.Returned(rows: [True, ..], ..)) -> Ok(True)
      Ok(_) -> Ok(False)
      Error(err) -> Error(map_query_error(err, transient_box))
    },
  )
  case acquired {
    False ->
      Ok(PurgeStats(
        flows_deleted: 0,
        sessions_deleted: 0,
        grants_deleted: 0,
        refresh_tokens_deleted: 0,
        bcl_jobs_deleted: 0,
        consents_deleted: 0,
      ))
    True -> {
      let cutoff_int = codec.ts_to_int(cutoff)
      purge_expired_chunks_loop(
        conn,
        cutoff_int,
        transient_box,
        PurgeStats(0, 0, 0, 0, 0, 0),
      )
    }
  }
}

fn purge_expired_chunks_loop(
  conn: pog.Connection,
  cutoff_int: Int,
  transient_box: Subject(String),
  acc: PurgeStats,
) -> Result(PurgeStats, StoreError) {
  let exec_chunk = fn(sql: String) {
    case
      pog.query(sql)
      |> pog.parameter(pog.int(cutoff_int))
      |> pog.parameter(pog.int(purge_chunk_limit))
      |> pog.execute(conn)
    {
      Ok(pog.Returned(count:, ..)) -> Ok(count)
      Error(err) -> Error(map_query_error(err, transient_box))
    }
  }

  // 1a. Delete eligible refresh tokens leaf-first in bounded chunks so
  //     ON DELETE RESTRICT on successor_id never rejects multi-hop expired chains.
  use rt_deleted <- result.try(purge_refresh_tokens_leaf_loop(
    conn,
    cutoff_int,
    0,
    transient_box,
  ))

  // 1b. Scrub rotation_salt on surviving rotated tokens past max grace.
  use scrub_count <- result.try(
    case
      pog.query(
        "WITH to_scrub AS (SELECT id FROM refresh_tokens WHERE state = 'rotated' AND rotation_salt IS NOT NULL AND rotated_at < ($1::bigint - $2::bigint) ORDER BY id COLLATE \"C\" ASC LIMIT $3::integer FOR UPDATE SKIP LOCKED) UPDATE refresh_tokens rt SET rotation_salt = NULL FROM to_scrub s WHERE rt.id = s.id",
      )
      |> pog.parameter(pog.int(cutoff_int))
      |> pog.parameter(pog.int(refresh.max_grace_period_seconds))
      |> pog.parameter(pog.int(purge_chunk_limit))
      |> pog.execute(conn)
    {
      Ok(pog.Returned(count:, ..)) -> Ok(count)
      Error(err) -> Error(map_query_error(err, transient_box))
    },
  )

  // 2. Delete expired/terminated flows while retaining CodeConsumed tombstones for active grants (R-29).
  use flows_deleted <- result.try(exec_chunk(
    "WITH to_delete AS (SELECT f.id FROM flows f LEFT JOIN grants g ON g.id = f.consumed_grant_id WHERE (f.flow_state <> 'flow_terminated' AND f.expires_at <= $1::bigint) OR (f.flow_state = 'flow_terminated' AND f.termination_reason <> 'code_consumed' AND f.terminated_at <= $1::bigint) OR (f.flow_state = 'flow_terminated' AND f.termination_reason = 'code_consumed' AND f.terminated_at <= $1::bigint AND (g.id IS NULL OR g.status <> 'active')) LIMIT $2::integer FOR UPDATE OF f SKIP LOCKED) DELETE FROM flows f USING to_delete d WHERE f.id = d.id",
  ))

  // 3. Delete revoked grants at or before cutoff unreferenced by surviving refresh tokens or flows.
  use grants_deleted <- result.try(exec_chunk(
    "WITH to_delete AS (SELECT g.id FROM grants g WHERE g.status = 'revoked' AND g.revoked_at <= $1::bigint AND NOT EXISTS (SELECT 1 FROM refresh_tokens rt WHERE rt.grant_id = g.id) AND NOT EXISTS (SELECT 1 FROM flows f WHERE f.consumed_grant_id = g.id) LIMIT $2::integer FOR UPDATE OF g SKIP LOCKED) DELETE FROM grants g USING to_delete d WHERE g.id = d.id",
  ))

  // 4. Delete terminated or targetless expired sessions unreferenced by surviving grants/flows.
  //    (kagura_jobs holds self-contained payloads with no FK to sessions.)
  use sessions_deleted <- result.try(exec_chunk(
    "WITH to_delete AS (SELECT s.id FROM sessions s WHERE ((s.status = 'terminated' AND s.terminated_at <= $1::bigint) OR (s.status = 'active' AND s.effective_expires_at <= $1::bigint AND jsonb_array_length(s.bcl_targets_json) = 0)) AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.session_id = s.id) AND NOT EXISTS (SELECT 1 FROM flows f WHERE f.session_id = s.id) LIMIT $2::integer FOR UPDATE OF s SKIP LOCKED) DELETE FROM sessions s USING to_delete d WHERE s.id = d.id",
  ))

  // 5. Delete expired consents whose expires_at <= cutoff.
  use consents_deleted <- result.try(exec_chunk(
    "WITH to_delete AS (SELECT subject, client_id FROM consents WHERE expires_at IS NOT NULL AND expires_at <= $1::bigint LIMIT $2::integer FOR UPDATE SKIP LOCKED) DELETE FROM consents c USING to_delete d WHERE c.subject = d.subject AND c.client_id = d.client_id",
  ))

  // 6. Drop withdrawal times that no flow still waiting for a login return predates.
  use withdrawals_deleted <- result.try(exec_chunk(
    "WITH oldest_pending AS (SELECT MIN(created_at) AS created_at FROM flows WHERE flow_state IN ('par_staged', 'awaiting_external_login', 'login_completed_pending_return')), to_delete AS (SELECT w.subject FROM subject_withdrawals w WHERE w.withdrawn_at <= $1::bigint AND NOT EXISTS (SELECT 1 FROM oldest_pending o WHERE o.created_at <= w.withdrawn_at) LIMIT $2::integer FOR UPDATE OF w SKIP LOCKED) DELETE FROM subject_withdrawals w USING to_delete d WHERE w.subject = d.subject",
  ))

  let next_acc =
    PurgeStats(
      flows_deleted: acc.flows_deleted + flows_deleted,
      sessions_deleted: acc.sessions_deleted + sessions_deleted,
      grants_deleted: acc.grants_deleted + grants_deleted,
      refresh_tokens_deleted: acc.refresh_tokens_deleted + rt_deleted,
      bcl_jobs_deleted: 0,
      consents_deleted: acc.consents_deleted + consents_deleted,
    )
  let any_full =
    rt_deleted >= purge_chunk_limit
    || scrub_count >= purge_chunk_limit
    || flows_deleted >= purge_chunk_limit
    || grants_deleted >= purge_chunk_limit
    || sessions_deleted >= purge_chunk_limit
    || consents_deleted >= purge_chunk_limit
    || withdrawals_deleted >= purge_chunk_limit
  case any_full {
    True -> purge_expired_chunks_loop(conn, cutoff_int, transient_box, next_acc)
    False -> Ok(next_acc)
  }
}

fn purge_refresh_tokens_leaf_loop(
  conn: pog.Connection,
  cutoff_int: Int,
  acc: Int,
  transient_box: Subject(String),
) -> Result(Int, StoreError) {
  let sql =
    "WITH RECURSIVE base_kept AS (SELECT rt.id, rt.state, rt.successor_id FROM refresh_tokens rt LEFT JOIN grants g ON g.id = rt.grant_id WHERE NOT (rt.absolute_expires_at <= $1::bigint OR (rt.state = 'revoked' AND rt.revoked_at <= $1::bigint AND (g.id IS NULL OR (g.status = 'revoked' AND g.revoked_at <= $1::bigint))))), kept AS (SELECT id, state, successor_id FROM base_kept UNION SELECT rt.id, rt.state, rt.successor_id FROM refresh_tokens rt JOIN kept k ON k.state = 'rotated' AND k.successor_id = rt.id), to_delete AS (SELECT rt.id FROM refresh_tokens rt WHERE NOT EXISTS (SELECT 1 FROM kept k WHERE k.id = rt.id) AND NOT EXISTS (SELECT 1 FROM refresh_tokens parent WHERE parent.successor_id = rt.id) ORDER BY rt.id COLLATE \"C\" ASC LIMIT $2::integer FOR UPDATE OF rt SKIP LOCKED) DELETE FROM refresh_tokens rt USING to_delete d WHERE rt.id = d.id"
  case
    pog.query(sql)
    |> pog.parameter(pog.int(cutoff_int))
    |> pog.parameter(pog.int(purge_chunk_limit))
    |> pog.execute(conn)
  {
    Ok(pog.Returned(count: 0, ..)) -> Ok(acc)
    Ok(pog.Returned(count:, ..)) ->
      purge_refresh_tokens_leaf_loop(
        conn,
        cutoff_int,
        acc + count,
        transient_box,
      )
    Error(err) -> Error(map_query_error(err, transient_box))
  }
}

/// Summary returned after atomically re-wrapping rows in `private_keys`.
pub type RewrapKeysSummary {
  RewrapKeysSummary(total: Int, rewrapped: Int, already_current: Int)
}

const rewrap_tx_timeout_ms = 60_000

/// Atomically re-wraps every row in `private_keys` that fails decryption
/// under `current_protector` using `fallback_unwrapper`, verifying a round-trip
/// unwrap before updating. Structural/binding failures (such as `invalid_utf8`,
/// `kid_mismatch`, `cty_mismatch`, `unexpected_unprotected_header`, or
/// `invalid_jwe_format`) fail immediately without invoking `fallback_unwrapper`.
///
/// Acquires `LOCK TABLE private_keys IN SHARE ROW EXCLUSIVE MODE` (strictly
/// Rank 9; compatible with `FOR SHARE` reads from `get_private_key`, blocks
/// concurrent inserts/updates/deletes so no phantom row can slip past the
/// snapshot) and sets server-side `lock_timeout` / `statement_timeout`.
/// Uses an explicit `pgo_pool` holder deadline (`rewrap_tx_timeout_ms`) so
/// waits exceeding `pgo_pool`'s 5s default are not forcibly disconnected.
///
/// Zero-downtime KEK rotation order:
/// 1. Roll all serving pods with the new KEK in `KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS`
///    (keeping the old KEK as `KUKURI_KEY_ENCRYPTION_KEY`) so every pod can
///    decrypt ciphertexts written by the new KEK.
/// 2. Roll all serving pods to `KUKURI_KEY_ENCRYPTION_KEY=<new>` and
///    `KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS=<old>`.
/// 3. Run `kukuri rewrap-keys` with `KUKURI_KEY_ENCRYPTION_KEY=<new>` and
///    `KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS=<old>`.
/// 4. Roll all serving pods to remove `<old>` from
///    `KUKURI_PREVIOUS_KEY_ENCRYPTION_KEYS`.
pub fn rewrap_private_keys(
  conn: pog.Connection,
  current_protector: KeyProtectorPort,
  fallback_unwrapper: Option(KeyUnwrapperPort),
) -> Result(RewrapKeysSummary, StoreError) {
  let row_decoder = {
    use key_id_raw <- decode.field(0, decode.string)
    use wrapped_bytes <- decode.field(1, decode.bit_array)
    decode.success(#(key_id_raw, wrapped_bytes))
  }
  case
    kagura_pg.transaction_with_timeout(conn, rewrap_tx_timeout_ms, fn(tx) {
      use _ <- result.try(exec_rewrap_sql(
        tx,
        "SET LOCAL lock_timeout = '15000ms'",
      ))
      use _ <- result.try(exec_rewrap_sql(
        tx,
        "SET LOCAL statement_timeout = '30000ms'",
      ))
      use _ <- result.try(exec_rewrap_sql(
        tx,
        "LOCK TABLE private_keys IN SHARE ROW EXCLUSIVE MODE",
      ))
      use rows <- result.try(
        case
          pog.query(
            "SELECT key_id, wrapped_private_key FROM private_keys ORDER BY key_id COLLATE \"C\" ASC FOR UPDATE",
          )
          |> pog.returning(row_decoder)
          |> pog.execute(tx)
        {
          Ok(pog.Returned(rows:, ..)) -> Ok(rows)
          Error(err) -> Error(codec.map_query_error(err))
        },
      )
      list.try_fold(
        rows,
        RewrapKeysSummary(total: 0, rewrapped: 0, already_current: 0),
        fn(acc, row) {
          let #(key_id_raw, wrapped_bytes) = row
          let safe_kid = sanitize_key_id_for_error(key_id_raw)
          use key_id <- result.try(
            mikoshi_kernel.new_key_id(key_id_raw)
            |> result.replace_error(StorageFailure("invalid_private_key_id")),
          )
          case current_protector.unwrap_private_key(key_id, wrapped_bytes) {
            Ok(_) ->
              Ok(RewrapKeysSummary(
                total: acc.total + 1,
                rewrapped: acc.rewrapped,
                already_current: acc.already_current + 1,
              ))
            Error(current_err) -> {
              let current_code = classify_unwrap_error(current_err)
              use der <- result.try(case current_code, fallback_unwrapper {
                "decrypt_failed", Some(fallback) ->
                  fallback.unwrap_private_key(key_id, wrapped_bytes)
                  |> result.map_error(fn(fb_err) {
                    StorageFailure(
                      "failed_to_unwrap_private_key:"
                      <> safe_kid
                      <> ":"
                      <> classify_unwrap_error(fb_err),
                    )
                  })
                _, _ ->
                  Error(StorageFailure(
                    "failed_to_unwrap_private_key:"
                    <> safe_kid
                    <> ":"
                    <> current_code,
                  ))
              })
              use new_wrapped <- result.try(
                current_protector.wrap_private_key(key_id, der)
                |> result.replace_error(StorageFailure(
                  "failed_to_wrap_private_key:" <> safe_kid,
                )),
              )
              use _ <- result.try(case new_wrapped {
                <<>> ->
                  Error(StorageFailure("empty_wrapped_private_key:" <> safe_kid))
                _ -> Ok(Nil)
              })
              use roundtrip <- result.try(
                current_protector.unwrap_private_key(key_id, new_wrapped)
                |> result.replace_error(StorageFailure(
                  "failed_to_verify_rewrapped_private_key:" <> safe_kid,
                )),
              )
              use _ <- result.try(
                case adapter.secure_equal_bytes(der, roundtrip) {
                  True -> Ok(Nil)
                  False ->
                    Error(StorageFailure(
                      "rewrapped_private_key_mismatch:" <> safe_kid,
                    ))
                },
              )
              use _ <- result.try(
                case
                  pog.query(
                    "UPDATE private_keys SET wrapped_private_key = $2::bytea WHERE key_id = $1",
                  )
                  |> pog.parameter(pog.text(key_id_raw))
                  |> pog.parameter(pog.bytea(new_wrapped))
                  |> pog.execute(tx)
                {
                  Ok(pog.Returned(count: 1, ..)) -> Ok(Nil)
                  Ok(_) ->
                    Error(StorageFailure(
                      "rewrap_private_key_row_missing:" <> safe_kid,
                    ))
                  Error(err) -> Error(codec.map_query_error(err))
                },
              )
              Ok(RewrapKeysSummary(
                total: acc.total + 1,
                rewrapped: acc.rewrapped + 1,
                already_current: acc.already_current,
              ))
            }
          }
        },
      )
    })
  {
    Ok(summary) -> Ok(summary)
    Error(pog.TransactionRolledBack(err)) -> Error(err)
    Error(pog.TransactionQueryError(err)) -> Error(codec.map_query_error(err))
  }
}

fn exec_rewrap_sql(tx: pog.Connection, sql: String) -> Result(Nil, StoreError) {
  case pog.query(sql) |> pog.execute(tx) {
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(codec.map_query_error(err))
  }
}

fn classify_unwrap_error(reason: String) -> String {
  case reason {
    "wrapped private key is not valid UTF-8" -> "invalid_utf8"
    "unexpected unprotected header in wrapped private key" ->
      "unexpected_unprotected_header"
    "wrapped private key kid mismatch" -> "kid_mismatch"
    "wrapped private key cty mismatch" -> "cty_mismatch"
    _ ->
      case string.contains(string.lowercase(reason), "decrypt") {
        True -> "decrypt_failed"
        False -> "invalid_jwe_format"
      }
  }
}

fn sanitize_key_id_for_error(raw: String) -> String {
  let cleaned =
    raw
    |> string.to_graphemes
    |> list.take(128)
    |> list.map(fn(g) {
      case <<g:utf8>> {
        <<b>> if b >= 0x20 && b <= 0x7e -> g
        _ -> "?"
      }
    })
    |> string.concat
  case cleaned {
    "" -> "unknown"
    s -> s
  }
}
