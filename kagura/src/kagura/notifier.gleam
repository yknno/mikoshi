import exception
import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/dynamic/decode
import gleam/erlang/atom.{type Atom}
import gleam/erlang/process.{type Monitor, type Pid, type Subject}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/otp/supervision
import gleam/result
import gleam/set.{type Set}
import gleam/string
import gleam/uri
import kagura.{type CommittedSignal, type TopicName}
import pog

const actor_timeout_ms = 5000

const notify_query_timeout_ms = 2000

/// Wakeup signal delivered to subscribed dispatchers.
pub type WakeUp {
  WakeUp(topic: TopicName)
  /// Broadcast after a PostgreSQL LISTEN reconnect so dispatchers re-poll all
  /// topics to catch notifications missed while disconnected.
  CatchUpAll
}

/// Opaque handle returned from `NotifierPort.subscribe`.
pub opaque type Subscription {
  NoopSubscription
  ManagedSubscription(id: Int)
}

/// Port for post-commit wakeup notifications. `notify` accepts ONLY
/// `kagura.CommittedSignal`, making pre-COMMIT / rollback wakeups unrepresentable.
pub type NotifierPort {
  NotifierPort(
    notify: fn(CommittedSignal) -> Nil,
    subscribe: fn(TopicName, Subject(WakeUp)) -> Subscription,
    unsubscribe: fn(Subscription) -> Nil,
  )
}

pub fn noop_notifier() -> NotifierPort {
  NotifierPort(
    notify: fn(_) { Nil },
    subscribe: fn(_, _) { NoopSubscription },
    unsubscribe: fn(_) { Nil },
  )
}

// ---------------------------------------------------------------------------
// Subscriber registry shared by local, erlang_pg, and postgres notifiers
// ---------------------------------------------------------------------------

type SubEntry {
  SubEntry(topic: TopicName, subject: Subject(WakeUp), monitor: Option(Monitor))
}

type Registry {
  Registry(
    next_id: Int,
    by_id: Dict(Int, SubEntry),
    by_topic: Dict(TopicName, List(#(Int, Subject(WakeUp)))),
    by_monitor: Dict(Monitor, Int),
  )
}

fn empty_registry() -> Registry {
  Registry(
    next_id: 1,
    by_id: dict.new(),
    by_topic: dict.new(),
    by_monitor: dict.new(),
  )
}

fn registry_subscribe(
  reg: Registry,
  topic: TopicName,
  subject: Subject(WakeUp),
) -> #(Registry, Subscription, Bool) {
  let id = reg.next_id
  let mon_opt = case process.subject_owner(subject) {
    Ok(pid) -> Some(process.monitor(pid))
    Error(Nil) -> None
  }
  let entry = SubEntry(topic: topic, subject: subject, monitor: mon_opt)
  let existing = dict.get(reg.by_topic, topic) |> result.unwrap([])
  let was_empty = existing == []
  let next_by_topic =
    dict.insert(reg.by_topic, topic, [#(id, subject), ..existing])
  let next_by_mon = case mon_opt {
    Some(m) -> dict.insert(reg.by_monitor, m, id)
    None -> reg.by_monitor
  }
  #(
    Registry(
      next_id: id + 1,
      by_id: dict.insert(reg.by_id, id, entry),
      by_topic: next_by_topic,
      by_monitor: next_by_mon,
    ),
    ManagedSubscription(id),
    was_empty,
  )
}

fn registry_unsubscribe(
  reg: Registry,
  sub: Subscription,
) -> #(Registry, Option(#(TopicName, Bool))) {
  case sub {
    NoopSubscription -> #(reg, None)
    ManagedSubscription(id) -> remove_sub_id(reg, id, True)
  }
}

fn registry_handle_down(
  reg: Registry,
  monitor: Monitor,
) -> #(Registry, Option(#(TopicName, Bool))) {
  case dict.get(reg.by_monitor, monitor) {
    Error(Nil) -> #(reg, None)
    Ok(id) -> remove_sub_id(reg, id, False)
  }
}

fn remove_sub_id(
  reg: Registry,
  id: Int,
  demonitor: Bool,
) -> #(Registry, Option(#(TopicName, Bool))) {
  case dict.get(reg.by_id, id) {
    Error(Nil) -> #(reg, None)
    Ok(entry) -> {
      let next_by_mon = case entry.monitor {
        None -> reg.by_monitor
        Some(m) -> {
          case demonitor {
            True -> process.demonitor_process(m)
            False -> Nil
          }
          dict.delete(reg.by_monitor, m)
        }
      }
      let existing = dict.get(reg.by_topic, entry.topic) |> result.unwrap([])
      let filtered = list.filter(existing, fn(pair) { pair.0 != id })
      let #(next_by_topic, became_empty) = case filtered {
        [] -> #(dict.delete(reg.by_topic, entry.topic), True)
        non_empty -> #(dict.insert(reg.by_topic, entry.topic, non_empty), False)
      }
      #(
        Registry(
          ..reg,
          by_id: dict.delete(reg.by_id, id),
          by_topic: next_by_topic,
          by_monitor: next_by_mon,
        ),
        Some(#(entry.topic, became_empty)),
      )
    }
  }
}

fn registry_broadcast_topic(reg: Registry, topic: TopicName) -> Nil {
  case dict.get(reg.by_topic, topic) {
    Error(Nil) -> Nil
    Ok(subs) ->
      list.each(subs, fn(pair) { process.send(pair.1, WakeUp(topic)) })
  }
}

fn registry_broadcast_all(reg: Registry) -> Nil {
  list.each(dict.values(reg.by_id), fn(entry) {
    process.send(entry.subject, CatchUpAll)
  })
}

fn registry_cleanup(reg: Registry) -> Nil {
  list.each(dict.values(reg.by_id), fn(entry) {
    case entry.monitor {
      Some(m) -> process.demonitor_process(m)
      None -> Nil
    }
  })
}

// ---------------------------------------------------------------------------
// 1. Local Notifier (0ms intra-node fanout with dead subscriber cleanup)
// ---------------------------------------------------------------------------

pub opaque type LocalNotifier {
  LocalNotifier(subject: Subject(LocalMsg))
}

type LocalMsg {
  LocalNotify(topics: List(TopicName))
  LocalSubscribe(
    topic: TopicName,
    target: Subject(WakeUp),
    reply: Subject(Subscription),
  )
  LocalUnsubscribe(sub: Subscription)
  LocalDown(monitor: Monitor)
  LocalStop(reply: Subject(Nil))
}

pub fn start_local_notifier() -> actor.StartResult(LocalNotifier) {
  actor.new_with_initialiser(actor_timeout_ms, fn(self_subject) {
    let selector =
      process.new_selector()
      |> process.select(self_subject)
      |> process.select_monitors(fn(down) { LocalDown(down.monitor) })
    actor.initialised(empty_registry())
    |> actor.selecting(selector)
    |> actor.returning(LocalNotifier(subject: self_subject))
    |> Ok
  })
  |> actor.on_message(handle_local_msg)
  |> actor.start
}

pub fn supervised_local_notifier() -> supervision.ChildSpecification(
  LocalNotifier,
) {
  supervision.worker(start_local_notifier)
  |> supervision.restart(supervision.Transient)
}

pub fn local_port(n: LocalNotifier) -> NotifierPort {
  NotifierPort(
    notify: fn(signal) {
      let _ =
        exception.rescue(fn() {
          process.send(
            n.subject,
            LocalNotify(kagura.committed_signal_topics(signal)),
          )
        })
      Nil
    },
    subscribe: fn(topic, target) {
      process.call(
        n.subject,
        waiting: actor_timeout_ms,
        sending: LocalSubscribe(topic, target, _),
      )
    },
    unsubscribe: fn(sub) {
      let _ =
        exception.rescue(fn() { process.send(n.subject, LocalUnsubscribe(sub)) })
      Nil
    },
  )
}

pub fn stop_local_notifier(n: LocalNotifier) -> Nil {
  process.call(n.subject, waiting: actor_timeout_ms, sending: LocalStop)
}

fn handle_local_msg(
  reg: Registry,
  msg: LocalMsg,
) -> actor.Next(Registry, LocalMsg) {
  case msg {
    LocalNotify(topics) -> {
      list.each(topics, fn(t) { registry_broadcast_topic(reg, t) })
      actor.continue(reg)
    }
    LocalSubscribe(topic, target, reply) -> {
      let #(next_reg, sub, _) = registry_subscribe(reg, topic, target)
      process.send(reply, sub)
      actor.continue(next_reg)
    }
    LocalUnsubscribe(sub) -> {
      let #(next_reg, _) = registry_unsubscribe(reg, sub)
      actor.continue(next_reg)
    }
    LocalDown(mon) -> {
      let #(next_reg, _) = registry_handle_down(reg, mon)
      actor.continue(next_reg)
    }
    LocalStop(reply) -> {
      registry_cleanup(reg)
      process.send(reply, Nil)
      actor.stop()
    }
  }
}

// ---------------------------------------------------------------------------
// 2. OTP `:pg` Notifier (dedicated scope + per-node bridge actor)
// ---------------------------------------------------------------------------

@external(erlang, "pg_bridge_ffi", "ensure_scope")
fn pg_ensure_scope(scope: Atom) -> Result(Nil, String)

@external(erlang, "pg_bridge_ffi", "join")
fn pg_join(scope: Atom, group: String, pid: Pid) -> Nil

@external(erlang, "pg_bridge_ffi", "leave")
fn pg_leave(scope: Atom, group: String, pid: Pid) -> Nil

@external(erlang, "pg_bridge_ffi", "get_members")
fn pg_get_members(scope: Atom, group: String) -> List(Pid)

@external(erlang, "pg_bridge_ffi", "send_wakeup")
fn pg_send_wakeup(pid: Pid, topic_bin: BitArray) -> Nil

pub opaque type ErlangPgNotifier {
  ErlangPgNotifier(scope: Atom, subject: Subject(PgBridgeMsg))
}

type PgBridgeMsg {
  PgBridgeRemoteWakeup(topic_raw: String)
  PgBridgeSubscribe(
    topic: TopicName,
    target: Subject(WakeUp),
    reply: Subject(Subscription),
  )
  PgBridgeUnsubscribe(sub: Subscription)
  PgBridgeDown(monitor: Monitor)
  PgBridgeStop(reply: Subject(Nil))
}

type PgBridgeState {
  PgBridgeState(scope: Atom, self_pid: Pid, reg: Registry)
}

fn is_valid_pg_scope_name(name: String) -> Bool {
  let bytes = <<name:utf8>>
  let size = bit_array.byte_size(bytes)
  case size > 0 && size <= 128, bytes {
    True, <<first, rest:bits>> if first >= 0x61 && first <= 0x7A ->
      is_pg_scope_tail_bytes(rest)
    _, _ -> False
  }
}

fn is_pg_scope_tail_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>>
      if { b >= 0x61 && b <= 0x7A } || { b >= 0x30 && b <= 0x39 } || b == 0x5F
    -> is_pg_scope_tail_bytes(rest)
    _ -> False
  }
}

pub fn start_erlang_pg_notifier(
  scope_name: String,
) -> actor.StartResult(ErlangPgNotifier) {
  case is_valid_pg_scope_name(scope_name) {
    False -> Error(actor.InitFailed("invalid_pg_scope_name"))
    True -> {
      let scope_atom = atom.create(scope_name)
      actor.new_with_initialiser(actor_timeout_ms, fn(self_subject) {
        use Nil <- result.try(
          pg_ensure_scope(scope_atom)
          |> result.map_error(fn(r) { "pg_scope_start_failed:" <> r }),
        )
        let tag = atom.create("kagura_pg_wakeup")
        let selector =
          process.new_selector()
          |> process.select(self_subject)
          |> process.select_monitors(fn(down) { PgBridgeDown(down.monitor) })
          |> process.select_record(tag: tag, fields: 1, mapping: fn(dyn) {
            case decode.run(dyn, decode.at([1], decode.string)) {
              Ok(raw) -> PgBridgeRemoteWakeup(raw)
              Error(_) -> PgBridgeRemoteWakeup("")
            }
          })
        let state =
          PgBridgeState(
            scope: scope_atom,
            self_pid: process.self(),
            reg: empty_registry(),
          )
        actor.initialised(state)
        |> actor.selecting(selector)
        |> actor.returning(ErlangPgNotifier(
          scope: scope_atom,
          subject: self_subject,
        ))
        |> Ok
      })
      |> actor.on_message(handle_pg_bridge_msg)
      |> actor.start
    }
  }
}

pub fn supervised_erlang_pg_notifier(
  scope_name: String,
) -> supervision.ChildSpecification(ErlangPgNotifier) {
  supervision.worker(fn() { start_erlang_pg_notifier(scope_name) })
  |> supervision.restart(supervision.Transient)
}

pub fn erlang_pg_port(n: ErlangPgNotifier) -> NotifierPort {
  NotifierPort(
    notify: fn(signal) {
      let _ =
        exception.rescue(fn() {
          list.each(kagura.committed_signal_topics(signal), fn(topic) {
            let raw = kagura.topic_name_to_string(topic)
            let bin = <<raw:utf8>>
            list.each(pg_get_members(n.scope, raw), fn(member_pid) {
              pg_send_wakeup(member_pid, bin)
            })
          })
        })
      Nil
    },
    subscribe: fn(topic, target) {
      process.call(
        n.subject,
        waiting: actor_timeout_ms,
        sending: PgBridgeSubscribe(topic, target, _),
      )
    },
    unsubscribe: fn(sub) {
      let _ =
        exception.rescue(fn() {
          process.send(n.subject, PgBridgeUnsubscribe(sub))
        })
      Nil
    },
  )
}

pub fn stop_erlang_pg_notifier(n: ErlangPgNotifier) -> Nil {
  process.call(n.subject, waiting: actor_timeout_ms, sending: PgBridgeStop)
}

fn handle_pg_bridge_msg(
  state: PgBridgeState,
  msg: PgBridgeMsg,
) -> actor.Next(PgBridgeState, PgBridgeMsg) {
  case msg {
    PgBridgeRemoteWakeup(raw) -> {
      case kagura.new_topic_name(raw) {
        Ok(topic) -> registry_broadcast_topic(state.reg, topic)
        Error(_) -> Nil
      }
      actor.continue(state)
    }
    PgBridgeSubscribe(topic, target, reply) -> {
      let #(next_reg, sub, was_empty) =
        registry_subscribe(state.reg, topic, target)
      case was_empty {
        True ->
          pg_join(
            state.scope,
            kagura.topic_name_to_string(topic),
            state.self_pid,
          )
        False -> Nil
      }
      process.send(reply, sub)
      actor.continue(PgBridgeState(..state, reg: next_reg))
    }
    PgBridgeUnsubscribe(sub) -> {
      let #(next_reg, changed) = registry_unsubscribe(state.reg, sub)
      maybe_leave_pg_group(state.scope, state.self_pid, changed)
      actor.continue(PgBridgeState(..state, reg: next_reg))
    }
    PgBridgeDown(mon) -> {
      let #(next_reg, changed) = registry_handle_down(state.reg, mon)
      maybe_leave_pg_group(state.scope, state.self_pid, changed)
      actor.continue(PgBridgeState(..state, reg: next_reg))
    }
    PgBridgeStop(reply) -> {
      list.each(dict.keys(state.reg.by_topic), fn(topic) {
        pg_leave(
          state.scope,
          kagura.topic_name_to_string(topic),
          state.self_pid,
        )
      })
      registry_cleanup(state.reg)
      process.send(reply, Nil)
      actor.stop()
    }
  }
}

fn maybe_leave_pg_group(
  scope: Atom,
  self_pid: Pid,
  changed: Option(#(TopicName, Bool)),
) -> Nil {
  case changed {
    Some(#(topic, True)) ->
      pg_leave(scope, kagura.topic_name_to_string(topic), self_pid)
    _ -> Nil
  }
}

// ---------------------------------------------------------------------------
// 3. PostgreSQL LISTEN/NOTIFY Notifier (direct TLS-safe pg_listener.erl)
// ---------------------------------------------------------------------------

pub type SslMode {
  SslDisabled
  SslVerified
}

pub opaque type DirectPgConfig {
  DirectPgConfig(
    host: String,
    port: Int,
    database: String,
    user: String,
    password: Option(String),
    ssl_mode: SslMode,
    ip_version: pog.IpVersion,
    application_name: Option(String),
  )
}

pub fn direct_pg_ssl_mode(cfg: DirectPgConfig) -> SslMode {
  cfg.ssl_mode
}

pub fn direct_pg_application_name(cfg: DirectPgConfig) -> Option(String) {
  cfg.application_name
}

pub fn direct_pg_with_app_name(
  cfg: DirectPgConfig,
  application_name: Option(String),
) -> DirectPgConfig {
  DirectPgConfig(..cfg, application_name: application_name)
}

/// Builds a `pog.Config` from a validated `DirectPgConfig`.
pub fn pog_config_from_direct(
  pool_name: process.Name(pog.Message),
  cfg: DirectPgConfig,
  pool_size: Int,
) -> Result(pog.Config, String) {
  let ssl = case cfg.ssl_mode {
    SslDisabled -> pog.SslDisabled
    SslVerified -> pog.SslVerified
  }
  let base =
    pog.default_config(pool_name)
    |> pog.host(cfg.host)
    |> pog.port(cfg.port)
    |> pog.database(cfg.database)
    |> pog.user(cfg.user)
    |> pog.password(cfg.password)
    |> pog.ssl(ssl)
    |> pog.ip_version(cfg.ip_version)
    |> pog.pool_size(int.max(pool_size, 1))
    |> pog.rows_as_map(False)
    |> pog.connection_parameter(name: "timezone", value: "UTC")
  Ok(case cfg.application_name {
    Some(app) ->
      pog.connection_parameter(base, name: "application_name", value: app)
    None -> base
  })
}

/// Strictly parses a PostgreSQL URL for direct `LISTEN` connections.
/// Enforces `SslVerified` on all non-loopback hosts and never echoes raw URLs
/// or credentials in error strings.
pub fn direct_pg_config_from_url(
  database_url: String,
) -> Result(DirectPgConfig, String) {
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
      use #(ssl_mode, app_name) <- result.try(parse_url_options(
        query_params,
        is_loopback,
      ))
      Ok(DirectPgConfig(
        host: host,
        port: port,
        database: database,
        user: user,
        password: password,
        ssl_mode: ssl_mode,
        ip_version: ip_version,
        application_name: app_name,
      ))
    }
  }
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
  seen: Set(String),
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
        case ipv6_host != "" && string.contains(ipv6_host, ":") {
          True -> Ok(Nil)
          False -> Error("invalid_database_url")
        },
      )
      use port <- result.try(case rest {
        "" -> Ok(5432)
        ":" <> p_str -> parse_port(p_str)
        _ -> Error("invalid_database_url")
      })
      Ok(#(ipv6_host, port, pog.Ipv6))
    }
    False ->
      case string.split_once(raw_hostport, ":") {
        Error(Nil) -> {
          use _ <- result.try(case raw_hostport != "" {
            True -> Ok(Nil)
            False -> Error("invalid_database_url")
          })
          Ok(#(raw_hostport, 5432, pog.Ipv4))
        }
        Ok(#(host, p_str)) -> {
          use _ <- result.try(case host != "" && !string.contains(p_str, ":") {
            True -> Ok(Nil)
            False -> Error("invalid_database_url")
          })
          use port <- result.try(parse_port(p_str))
          Ok(#(host, port, pog.Ipv4))
        }
      }
  }
}

fn parse_port(raw: String) -> Result(Int, String) {
  case int.parse(raw) {
    Ok(p) if p >= 1 && p <= 65_535 -> Ok(p)
    _ -> Error("invalid_database_url")
  }
}

fn is_loopback_host(host: String) -> Bool {
  case string.lowercase(host) {
    "localhost" | "127.0.0.1" | "::1" -> True
    _ -> False
  }
}

fn parse_url_options(
  params: List(#(String, String)),
  is_loopback: Bool,
) -> Result(#(SslMode, Option(String)), String) {
  let default_ssl = case is_loopback {
    True -> SslDisabled
    False -> SslVerified
  }
  list.try_fold(params, #(default_ssl, None), fn(acc, pair) {
    let #(_cur_ssl, cur_app) = acc
    case pair {
      #("sslmode", mode) ->
        case string.lowercase(mode) {
          "disable" ->
            case is_loopback {
              True -> Ok(#(SslDisabled, cur_app))
              False -> Error("tls_required_for_non_loopback_database_url")
            }
          "verify-full" | "require" -> Ok(#(SslVerified, cur_app))
          _ -> Error("unsupported_sslmode")
        }
      #("application_name", raw_name) ->
        case raw_name != "" && !string.contains(raw_name, "\u{0000}") {
          True -> Ok(#(acc.0, Some(raw_name)))
          False -> Error("invalid_database_url")
        }
      _ -> Error("unsupported_database_url_parameter")
    }
  })
}

@external(erlang, "pg_listener", "start_link")
fn erlang_pg_listener_start_link(
  target_pid: Pid,
  host: String,
  port: Int,
  database: String,
  user: String,
  password: Option(String),
  ssl_mode: SslMode,
  ip_version: pog.IpVersion,
  app_name: Option(String),
) -> Result(Pid, String)

@external(erlang, "pg_listener", "stop")
fn erlang_pg_listener_stop(pid: Pid) -> Nil

pub opaque type PostgresNotifier {
  PostgresNotifier(
    subject: Subject(PgNotifierMsg),
    sender_subject: Subject(SenderMsg),
  )
}

type PgNotifierMsg {
  PgIncomingNotify(topic_raw: String)
  PgReconnected
  PgSubscribe(
    topic: TopicName,
    target: Subject(WakeUp),
    reply: Subject(Subscription),
  )
  PgUnsubscribe(sub: Subscription)
  PgDown(monitor: Monitor)
  PgStop(reply: Subject(Nil))
}

type PgNotifierState {
  PgNotifierState(
    listener_pid: Pid,
    sender_subject: Subject(SenderMsg),
    reg: Registry,
  )
}

type SenderMsg {
  SenderEnqueue(topics: List(TopicName))
  SenderFlush
  SenderStop(reply: Subject(Nil))
}

type SenderState {
  SenderState(
    self_subject: Subject(SenderMsg),
    pool_conn: pog.Connection,
    pending: Set(TopicName),
    flush_scheduled: Bool,
  )
}

pub fn start_postgres_notifier(
  direct_config: DirectPgConfig,
  pool_conn: pog.Connection,
) -> actor.StartResult(PostgresNotifier) {
  actor.new_with_initialiser(actor_timeout_ms, fn(self_subject) {
    let self_pid = process.self()
    // Start sender inside PgNotifier so both sender and listener are linked to
    // PgNotifier (never leaking onto the caller/supervisor on restart or stop).
    use sender_started <- result.try(
      start_pg_sender(pool_conn) |> result.map_error(format_start_error),
    )
    let sender_subject = sender_started.data
    case
      erlang_pg_listener_start_link(
        self_pid,
        direct_config.host,
        direct_config.port,
        direct_config.database,
        direct_config.user,
        direct_config.password,
        direct_config.ssl_mode,
        direct_config.ip_version,
        direct_config.application_name,
      )
    {
      Error(reason) -> {
        process.unlink(sender_started.pid)
        stop_pg_sender_best_effort(sender_subject)
        Error(reason)
      }
      Ok(listener_pid) -> {
        let notify_tag = atom.create("kagura_pg_notify")
        let reconnect_tag = atom.create("kagura_pg_reconnected")
        let selector =
          process.new_selector()
          |> process.select(self_subject)
          |> process.select_monitors(fn(down) { PgDown(down.monitor) })
          |> process.select_record(tag: notify_tag, fields: 1, mapping: fn(dyn) {
            case decode.run(dyn, decode.at([1], decode.string)) {
              Ok(raw) -> PgIncomingNotify(raw)
              Error(_) -> PgIncomingNotify("")
            }
          })
          |> process.select_record(
            tag: reconnect_tag,
            fields: 0,
            mapping: fn(_) { PgReconnected },
          )
        actor.initialised(PgNotifierState(
          listener_pid: listener_pid,
          sender_subject: sender_subject,
          reg: empty_registry(),
        ))
        |> actor.selecting(selector)
        |> actor.returning(PostgresNotifier(
          subject: self_subject,
          sender_subject: sender_subject,
        ))
        |> Ok
      }
    }
  })
  |> actor.on_message(handle_pg_notifier_msg)
  |> actor.start
}

fn format_start_error(err: actor.StartError) -> String {
  case err {
    actor.InitTimeout -> "pg_sender_init_timeout"
    actor.InitFailed(reason) -> reason
    actor.InitExited(_) -> "pg_sender_init_exited"
  }
}

fn stop_pg_sender_best_effort(sender_subject: Subject(SenderMsg)) -> Nil {
  let _ =
    exception.rescue(fn() {
      process.call(
        sender_subject,
        waiting: actor_timeout_ms,
        sending: SenderStop,
      )
    })
  Nil
}

pub fn supervised_postgres_notifier(
  direct_config: DirectPgConfig,
  pool_conn: pog.Connection,
) -> supervision.ChildSpecification(PostgresNotifier) {
  supervision.worker(fn() { start_postgres_notifier(direct_config, pool_conn) })
  |> supervision.restart(supervision.Transient)
}

pub fn postgres_port(n: PostgresNotifier) -> NotifierPort {
  NotifierPort(
    notify: fn(signal) {
      let _ =
        exception.rescue(fn() {
          process.send(
            n.sender_subject,
            SenderEnqueue(kagura.committed_signal_topics(signal)),
          )
        })
      Nil
    },
    subscribe: fn(topic, target) {
      process.call(n.subject, waiting: actor_timeout_ms, sending: PgSubscribe(
        topic,
        target,
        _,
      ))
    },
    unsubscribe: fn(sub) {
      let _ =
        exception.rescue(fn() { process.send(n.subject, PgUnsubscribe(sub)) })
      Nil
    },
  )
}

pub fn stop_postgres_notifier(n: PostgresNotifier) -> Nil {
  let _ =
    exception.rescue(fn() {
      process.call(n.subject, waiting: actor_timeout_ms, sending: PgStop)
    })
  Nil
}

fn handle_pg_notifier_msg(
  state: PgNotifierState,
  msg: PgNotifierMsg,
) -> actor.Next(PgNotifierState, PgNotifierMsg) {
  case msg {
    PgIncomingNotify(raw) -> {
      case kagura.new_topic_name(raw) {
        Ok(topic) -> registry_broadcast_topic(state.reg, topic)
        Error(_) -> Nil
      }
      actor.continue(state)
    }
    PgReconnected -> {
      registry_broadcast_all(state.reg)
      actor.continue(state)
    }
    PgSubscribe(topic, target, reply) -> {
      let #(next_reg, sub, _) = registry_subscribe(state.reg, topic, target)
      process.send(reply, sub)
      actor.continue(PgNotifierState(..state, reg: next_reg))
    }
    PgUnsubscribe(sub) -> {
      let #(next_reg, _) = registry_unsubscribe(state.reg, sub)
      actor.continue(PgNotifierState(..state, reg: next_reg))
    }
    PgDown(mon) -> {
      let #(next_reg, _) = registry_handle_down(state.reg, mon)
      actor.continue(PgNotifierState(..state, reg: next_reg))
    }
    PgStop(reply) -> {
      erlang_pg_listener_stop(state.listener_pid)
      stop_pg_sender_best_effort(state.sender_subject)
      registry_cleanup(state.reg)
      process.send(reply, Nil)
      actor.stop()
    }
  }
}

fn start_pg_sender(
  pool_conn: pog.Connection,
) -> actor.StartResult(Subject(SenderMsg)) {
  actor.new_with_initialiser(actor_timeout_ms, fn(self_subject) {
    actor.initialised(SenderState(
      self_subject: self_subject,
      pool_conn: pool_conn,
      pending: set.new(),
      flush_scheduled: False,
    ))
    |> actor.returning(self_subject)
    |> Ok
  })
  |> actor.on_message(handle_sender_msg)
  |> actor.start
}

fn handle_sender_msg(
  state: SenderState,
  msg: SenderMsg,
) -> actor.Next(SenderState, SenderMsg) {
  case msg {
    SenderEnqueue(topics) -> {
      let next_pending =
        list.fold(topics, state.pending, fn(acc, t) { set.insert(acc, t) })
      case state.flush_scheduled {
        True -> actor.continue(SenderState(..state, pending: next_pending))
        False -> {
          process.send(state.self_subject, SenderFlush)
          actor.continue(
            SenderState(..state, pending: next_pending, flush_scheduled: True),
          )
        }
      }
    }
    SenderFlush -> {
      list.each(set.to_list(state.pending), fn(topic) {
        let _ =
          exception.rescue(fn() {
            let _ =
              pog.query(
                "SELECT 1 AS sent FROM (SELECT pg_notify('kagura_wakeup', $1::text)) AS notify_call",
              )
              |> pog.parameter(pog.text(kagura.topic_name_to_string(topic)))
              |> pog.timeout(notify_query_timeout_ms)
              |> pog.execute(state.pool_conn)
            Nil
          })
        Nil
      })
      actor.continue(
        SenderState(..state, pending: set.new(), flush_scheduled: False),
      )
    }
    SenderStop(reply) -> {
      process.send(reply, Nil)
      actor.stop()
    }
  }
}
