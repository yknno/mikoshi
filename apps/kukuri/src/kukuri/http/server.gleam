import exception
import gleam/bit_array
import gleam/bytes_tree
import gleam/http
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
import kukuri/internal/http/wire
import kukuri/observability
import mist

const stream_chunk_bytes = 8192

const max_allowed_body_bytes = 65_536

pub opaque type BindConfig {
  BindConfig(
    interface: String,
    port: Int,
    max_body_bytes: Int,
    on_listen: fn(Int, http.Scheme, mist.IpAddress) -> Nil,
  )
}

pub type BindConfigError {
  InvalidInterface(String)
  InvalidPort(Int)
  InvalidMaxBodyBytes(Int)
}

pub fn new_bind_config(
  interface interface: String,
  port port: Int,
  max_body_bytes max_body_bytes: Int,
  on_listen on_listen: Option(fn(Int, http.Scheme, mist.IpAddress) -> Nil),
) -> Result(BindConfig, BindConfigError) {
  use _ <- result.try(case is_valid_interface(interface) {
    True -> Ok(Nil)
    False -> Error(InvalidInterface(interface))
  })
  use _ <- result.try(case port >= 0 && port <= 65_535 {
    True -> Ok(Nil)
    False -> Error(InvalidPort(port))
  })
  use _ <- result.try(
    case max_body_bytes >= 1 && max_body_bytes <= max_allowed_body_bytes {
      True -> Ok(Nil)
      False -> Error(InvalidMaxBodyBytes(max_body_bytes))
    },
  )
  let callback = case on_listen {
    Some(cb) -> cb
    None -> fn(_port, _scheme, _addr) { Nil }
  }
  Ok(BindConfig(
    interface: interface,
    port: port,
    max_body_bytes: max_body_bytes,
    on_listen: callback,
  ))
}

pub fn bind_interface(config: BindConfig) -> String {
  config.interface
}

pub fn bind_port(config: BindConfig) -> Int {
  config.port
}

pub fn bind_max_body_bytes(config: BindConfig) -> Int {
  config.max_body_bytes
}

pub fn with_on_listen(
  config: BindConfig,
  on_listen: fn(Int, http.Scheme, mist.IpAddress) -> Nil,
) -> BindConfig {
  let prev = config.on_listen
  BindConfig(..config, on_listen: fn(port, scheme, addr) {
    prev(port, scheme, addr)
    on_listen(port, scheme, addr)
  })
}

fn is_valid_interface(interface: String) -> Bool {
  case interface {
    "localhost" | "0.0.0.0" | "::" | "127.0.0.1" | "::1" -> True
    _ ->
      case string.trim(interface) != interface || interface == "" {
        True -> False
        False ->
          is_valid_ipv4(interface) || is_valid_unbracketed_ipv6(interface)
      }
  }
}

fn is_valid_ipv4(raw: String) -> Bool {
  case string.split(raw, ".") {
    [a, b, c, d] ->
      is_valid_ipv4_octet(a)
      && is_valid_ipv4_octet(b)
      && is_valid_ipv4_octet(c)
      && is_valid_ipv4_octet(d)
    _ -> False
  }
}

fn is_valid_ipv4_octet(raw: String) -> Bool {
  let len = string.length(raw)
  len >= 1
  && len <= 3
  && !{ len > 1 && string.starts_with(raw, "0") }
  && is_ascii_digits(<<raw:utf8>>)
  && case int.parse(raw) {
    Ok(n) if n >= 0 && n <= 255 -> True
    _ -> False
  }
}

fn is_valid_unbracketed_ipv6(raw: String) -> Bool {
  !string.contains(raw, "[")
  && !string.contains(raw, "]")
  && !string.contains(raw, ":::")
  && string.contains(raw, ":")
  && case string.split(raw, "::") {
    [only] -> {
      let groups = string.split(only, ":")
      list.length(groups) == 8 && list.all(groups, is_valid_hextet)
    }
    [left, right] -> {
      let left_groups = case left {
        "" -> []
        _ -> string.split(left, ":")
      }
      let right_groups = case right {
        "" -> []
        _ -> string.split(right, ":")
      }
      list.length(left_groups) + list.length(right_groups) <= 7
      && list.all(left_groups, is_valid_hextet)
      && list.all(right_groups, is_valid_hextet)
    }
    _ -> False
  }
}

fn is_valid_hextet(part: String) -> Bool {
  let len = string.length(part)
  len >= 1 && len <= 4 && is_hex_bytes(<<part:utf8>>)
}

fn is_hex_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>>
      if { b >= 0x30 && b <= 0x39 }
      || { b >= 0x61 && b <= 0x66 }
      || { b >= 0x41 && b <= 0x46 }
    -> is_hex_bytes(rest)
    _ -> False
  }
}

fn is_ascii_digits(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> if b >= 0x30 && b <= 0x39 -> is_ascii_digits(rest)
    _ -> False
  }
}

/// Adapts a pure `Request(String) -> Response(String)` handler into a
/// streaming, chunk-safe `mist` handler enforcing `max_body_bytes`, rejecting
/// duplicate/invalid framing headers, normalizing `Content-Length` / `Transfer-Encoding`
/// OWS before streaming, rescuing chunk-parser panics, attaching `Connection: close`
/// on framing/payload errors, and requiring valid UTF-8 bodies.
///
/// Production deployment note: upstream `mist` parses socket headers into a
/// `Dict(String, String)` (last-header-wins on duplicate wire headers) prior to
/// invoking this handler, and buffers individual HTTP/1.1 chunks before returning
/// them. Internet-facing deployments should sit behind an RFC 9112-normalizing
/// TLS reverse proxy / load balancer that rejects duplicate framing headers and
/// enforces chunk/header size limits.
pub fn adapt_handler(
  max_body_bytes: Int,
  handler: fn(Request(String)) -> Response(String),
) -> fn(Request(mist.Connection)) -> Response(mist.ResponseData) {
  adapt_handler_with_observer(max_body_bytes, handler, fn(_, _, _, _) { Nil })
}

/// Adapts a pure `Request(String) -> Response(String)` handler into a
/// streaming, chunk-safe `mist` handler and invokes `on_response` with
/// `(method, raw_path, status, duration_ms)` on every request — including
/// 400 framing/smuggling rejections, 413 body-limit rejections, and rescued
/// handler panics. Timing starts before framing checks and body streaming.
pub fn adapt_handler_with_observer(
  max_body_bytes: Int,
  handler: fn(Request(String)) -> Response(String),
  on_response: fn(http.Method, String, Int, Int) -> Nil,
) -> fn(Request(mist.Connection)) -> Response(mist.ResponseData) {
  fn(req) {
    let start_ms = observability.monotonic_ms()
    let body_result = case
      wire.get_single_header(req, "content-length"),
      wire.get_single_header(req, "transfer-encoding")
    {
      Error(Nil), _ | _, Error(Nil) ->
        Error(wire.oauth_error_json(
          400,
          "invalid_request",
          "duplicate framing header",
          False,
        ))
      Ok(Some(_)), Ok(Some(_)) ->
        Error(wire.oauth_error_json(
          400,
          "invalid_request",
          "conflicting content-length and transfer-encoding headers",
          False,
        ))
      Ok(None), Ok(Some(raw_te)) ->
        case string.lowercase(wire.trim_http_ows(raw_te)) {
          "chunked" -> {
            let normalized_req =
              request.set_header(req, "transfer-encoding", "chunked")
            read_stream_bounded(normalized_req, max_body_bytes, None)
          }
          _ ->
            Error(wire.oauth_error_json(
              400,
              "invalid_request",
              "unsupported transfer-encoding",
              False,
            ))
        }
      Ok(Some(raw_len)), Ok(None) -> {
        let trimmed = wire.trim_http_ows(raw_len)
        case trimmed != "" && is_ascii_digits(<<trimmed:utf8>>) {
          False ->
            Error(wire.oauth_error_json(
              400,
              "invalid_request",
              "invalid content-length header",
              False,
            ))
          True ->
            case int.parse(trimmed) {
              Ok(len) if len > max_body_bytes ->
                Error(wire.payload_too_large_json())
              Ok(0) -> Ok("")
              Ok(len) -> {
                // Normalize Content-Length so mist.stream parses the exact integer
                // even when the raw header carried trailing HTTP OWS (RFC 9110 §5.5).
                let normalized_req =
                  request.set_header(req, "content-length", int.to_string(len))
                read_stream_bounded(normalized_req, max_body_bytes, Some(len))
              }
              Error(Nil) ->
                Error(wire.oauth_error_json(
                  400,
                  "invalid_request",
                  "invalid content-length header",
                  False,
                ))
            }
        }
      }
      // RFC 9112 §6.3: requests without Content-Length or Transfer-Encoding have no body.
      Ok(None), Ok(None) -> Ok("")
    }
    let resp = case body_result {
      Error(err_resp) -> response.set_header(err_resp, "connection", "close")
      Ok(body_str) ->
        case
          exception.rescue(fn() { handler(request.set_body(req, body_str)) })
        {
          Ok(r) -> r
          Error(_) ->
            wire.oauth_error_json(
              500,
              "server_error",
              "internal server error",
              False,
            )
            |> wire.with_security_headers
        }
    }
    let duration_ms = int.max(observability.monotonic_ms() - start_ms, 0)
    let _ =
      exception.rescue(fn() {
        on_response(req.method, req.path, resp.status, duration_ms)
      })
    response.map(resp, fn(body) { mist.Bytes(bytes_tree.from_string(body)) })
  }
}

fn malformed_body_error() -> Response(String) {
  wire.oauth_error_json(400, "invalid_request", "malformed request body", False)
}

fn read_stream_bounded(
  req: Request(mist.Connection),
  max_body_bytes: Int,
  expected_len: Option(Int),
) -> Result(String, Response(String)) {
  case exception.rescue(fn() { mist.stream(req) }) {
    Error(_) -> Error(malformed_body_error())
    Ok(Error(_)) -> Error(malformed_body_error())
    Ok(Ok(consume)) ->
      read_chunks_loop(consume, max_body_bytes, expected_len, 0, [])
  }
}

fn read_chunks_loop(
  consume: fn(Int) -> Result(mist.Chunk, mist.ReadError),
  max_body_bytes: Int,
  expected_len: Option(Int),
  accumulated: Int,
  chunks_rev: List(BitArray),
) -> Result(String, Response(String)) {
  case exception.rescue(fn() { consume(stream_chunk_bytes) }) {
    Error(_) -> Error(malformed_body_error())
    Ok(Error(mist.ExcessBody)) -> Error(wire.payload_too_large_json())
    Ok(Error(mist.MalformedBody)) -> Error(malformed_body_error())
    Ok(Ok(mist.Done)) -> {
      let full = bit_array.concat(list.reverse(chunks_rev))
      let actual_len = bit_array.byte_size(full)
      case expected_len {
        Some(len) if len != actual_len -> Error(malformed_body_error())
        _ ->
          bit_array.to_string(full)
          |> result.replace_error(wire.oauth_error_json(
            400,
            "invalid_request",
            "request body must be valid utf-8",
            False,
          ))
      }
    }
    Ok(Ok(mist.Chunk(data, next_consume))) -> {
      let next_total = accumulated + bit_array.byte_size(data)
      case next_total > max_body_bytes {
        True -> Error(wire.payload_too_large_json())
        False ->
          read_chunks_loop(
            next_consume,
            max_body_bytes,
            expected_len,
            next_total,
            [data, ..chunks_rev],
          )
      }
    }
  }
}

fn build_mist_with_observer(
  config: BindConfig,
  handler: fn(Request(String)) -> Response(String),
  on_response: fn(http.Method, String, Int, Int) -> Nil,
) -> mist.Builder(mist.Connection, mist.ResponseData) {
  adapt_handler_with_observer(config.max_body_bytes, handler, on_response)
  |> mist.new
  |> mist.bind(config.interface)
  |> mist.port(config.port)
  |> mist.after_start(config.on_listen)
}

/// Starts the `mist` HTTP listener. See `adapt_handler` for upstream `mist`
/// header/chunk framing notes; terminate TLS and normalize HTTP/1.1 at a
/// reverse proxy in production.
pub fn start(
  config: BindConfig,
  handler: fn(Request(String)) -> Response(String),
) -> Result(actor.Started(static_supervisor.Supervisor), actor.StartError) {
  start_with_observer(config, handler, fn(_, _, _, _) { Nil })
}

/// Starts the `mist` HTTP listener with a low-overhead request observer invoked
/// on every request including 400/413 framing errors and rescued panics.
pub fn start_with_observer(
  config: BindConfig,
  handler: fn(Request(String)) -> Response(String),
  on_response: fn(http.Method, String, Int, Int) -> Nil,
) -> Result(actor.Started(static_supervisor.Supervisor), actor.StartError) {
  build_mist_with_observer(config, handler, on_response) |> mist.start
}

/// Returns a supervisor child spec for the `mist` HTTP listener. See
/// `adapt_handler` for upstream `mist` header/chunk framing notes; terminate
/// TLS and normalize HTTP/1.1 at a reverse proxy in production.
pub fn supervised(
  config: BindConfig,
  handler: fn(Request(String)) -> Response(String),
) -> supervision.ChildSpecification(static_supervisor.Supervisor) {
  supervised_with_observer(config, handler, fn(_, _, _, _) { Nil })
}

/// Returns a supervisor child spec for the `mist` HTTP listener with a request
/// observer invoked on every request including 400/413 framing errors and
/// rescued panics.
pub fn supervised_with_observer(
  config: BindConfig,
  handler: fn(Request(String)) -> Response(String),
  on_response: fn(http.Method, String, Int, Int) -> Nil,
) -> supervision.ChildSpecification(static_supervisor.Supervisor) {
  build_mist_with_observer(config, handler, on_response) |> mist.supervised
}
