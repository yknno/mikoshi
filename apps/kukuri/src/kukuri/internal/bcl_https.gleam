import exception
import gleam/bit_array
import gleam/erlang/process
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import kukuri/port/bcl_client.{
  type BclHttpResponse, type BclTransportError, type PinnedBclRequest,
  BclHttpResponse, ConnectionFailed, ProtocolError, RedirectBlocked,
  TlsVerificationFailed, TransportTimeout,
}
import mikoshi_kernel

const max_header_bytes = 16_384

const max_header_count = 100

const max_interim_responses = 5

const default_dns_grace_ms = 100

const default_user_agent = "mikoshi-kukuri-bcl/0.1"

type SslSocket

type FfiError {
  Timeout(String)
  TlsFailed(String)
  ConnFailed(String)
}

type FfiRecv {
  Data(BitArray)
  Closed
}

pub type RecvChunk {
  ChunkData(BitArray)
  ChunkClosed
}

pub type RawPinnedRequest {
  RawPinnedRequest(
    ip: String,
    tls_server_name: String,
    tls_server_is_dns_name: Bool,
    port: Int,
    path_and_query: String,
    headers: List(#(String, String)),
    body: String,
    timeout_ms: Int,
  )
}

@external(erlang, "bcl_https_ffi", "getaddrs_v4")
fn ffi_getaddrs_v4(
  host: String,
  timeout_ms: Int,
) -> Result(List(String), String)

@external(erlang, "bcl_https_ffi", "getaddrs_v6")
fn ffi_getaddrs_v6(
  host: String,
  timeout_ms: Int,
) -> Result(List(String), String)

@external(erlang, "bcl_https_ffi", "resolve_v4_with_nameserver")
fn ffi_resolve_v4_ns(
  host: String,
  timeout_ms: Int,
  ns_ip: String,
  ns_port: Int,
) -> Result(List(String), String)

@external(erlang, "bcl_https_ffi", "resolve_v6_with_nameserver")
fn ffi_resolve_v6_ns(
  host: String,
  timeout_ms: Int,
  ns_ip: String,
  ns_port: Int,
) -> Result(List(String), String)

@external(erlang, "bcl_https_ffi", "system_cacerts")
fn ffi_system_cacerts() -> Result(List(BitArray), String)

@external(erlang, "bcl_https_ffi", "connect")
fn ffi_connect(
  ip: String,
  port: Int,
  tls_server_name: String,
  tls_server_is_dns_name: Bool,
  der_cacerts: List(BitArray),
  timeout_ms: Int,
) -> Result(SslSocket, FfiError)

@external(erlang, "bcl_https_ffi", "send")
fn ffi_send(sock: SslSocket, data: BitArray) -> Result(Nil, FfiError)

@external(erlang, "bcl_https_ffi", "recv")
fn ffi_recv(sock: SslSocket, timeout_ms: Int) -> Result(FfiRecv, FfiError)

@external(erlang, "bcl_https_ffi", "close")
fn ffi_close(sock: SslSocket) -> Nil

@external(erlang, "bcl_https_ffi", "monotonic_ms")
fn ffi_monotonic_ms() -> Int

pub fn from_pinned_request(req: PinnedBclRequest) -> RawPinnedRequest {
  RawPinnedRequest(
    ip: mikoshi_kernel.public_ip_to_string(bcl_client.pinned_ip(req)),
    tls_server_name: bcl_client.tls_server_name(req),
    tls_server_is_dns_name: bcl_client.tls_server_is_dns_name(req),
    port: bcl_client.request_port(req),
    path_and_query: bcl_client.request_path_and_query(req),
    headers: bcl_client.request_headers(req),
    body: bcl_client.request_body(req),
    timeout_ms: bcl_client.request_timeout_ms(req),
  )
}

pub fn send_pinned(
  req: PinnedBclRequest,
  der_cacerts: List(BitArray),
) -> Result(BclHttpResponse, BclTransportError) {
  send_raw(from_pinned_request(req), der_cacerts)
}

pub fn system_cacerts() -> Result(List(BitArray), String) {
  ffi_system_cacerts()
}

fn default_v4_grace_ms(timeout_ms: Int) -> Int {
  int.min(timeout_ms / 2, 1500)
}

pub fn resolve_host(
  host: String,
  timeout_ms: Int,
) -> Result(List(String), String) {
  resolve_dual_stack_with(
    host,
    timeout_ms,
    default_dns_grace_ms,
    default_v4_grace_ms(timeout_ms),
    ffi_getaddrs_v4,
    ffi_getaddrs_v6,
  )
}

pub fn resolve_host_with_nameserver(
  host: String,
  timeout_ms: Int,
  ns_ip: String,
  ns_port: Int,
) -> Result(List(String), String) {
  resolve_dual_stack_with(
    host,
    timeout_ms,
    default_dns_grace_ms,
    default_v4_grace_ms(timeout_ms),
    fn(h, t) { ffi_resolve_v4_ns(h, t, ns_ip, ns_port) },
    fn(h, t) { ffi_resolve_v6_ns(h, t, ns_ip, ns_port) },
  )
}

type DnsLookupMsg {
  V4Res(Result(List(String), String))
  V6Res(Result(List(String), String))
}

/// Resolves IPv4 and IPv6 in parallel within `timeout_ms`.
/// When IPv4 returns first, waits at most `v6_grace_ms` for IPv6 so a silent
/// IPv6 DNS never stalls delivery. When IPv6 returns first, waits up to
/// `v4_grace_ms` (clamped to remaining deadline) so a slower IPv4 answer is
/// kept instead of discarded.
pub fn resolve_dual_stack_with(
  host: String,
  timeout_ms: Int,
  v6_grace_ms: Int,
  v4_grace_ms: Int,
  lookup_v4: fn(String, Int) -> Result(List(String), String),
  lookup_v6: fn(String, Int) -> Result(List(String), String),
) -> Result(List(String), String) {
  let host_bytes = <<host:utf8>>
  let host_len = bit_array.byte_size(host_bytes)
  case host_len > 0 && host_len <= 253 && is_non_ws_vchar_bytes(host_bytes) {
    False -> Error("invalid_hostname")
    True ->
      case timeout_ms <= 0 {
        True -> Error("timeout")
        False -> {
          let deadline_ms = ffi_monotonic_ms() + timeout_ms
          let reply = process.new_subject()
          let _ =
            process.spawn_unlinked(fn() {
              process.send(reply, V4Res(lookup_v4(host, timeout_ms)))
            })
          let _ =
            process.spawn_unlinked(fn() {
              process.send(reply, V6Res(lookup_v6(host, timeout_ms)))
            })
          let first_wait = int.max(remaining_ms(deadline_ms), 0)
          case process.receive(reply, within: first_wait) {
            Error(Nil) -> Error("timeout")
            Ok(first) -> {
              let #(first_is_v4, first_res) = case first {
                V4Res(r) -> #(True, r)
                V6Res(r) -> #(False, r)
              }
              case first_res {
                Ok([_, ..] as ips1) -> {
                  let grace = case first_is_v4 {
                    True -> v6_grace_ms
                    False -> v4_grace_ms
                  }
                  let second_wait =
                    int.min(
                      int.max(grace, 0),
                      int.max(remaining_ms(deadline_ms), 0),
                    )
                  case process.receive(reply, within: second_wait) {
                    Ok(second) -> {
                      let second_res = case second {
                        V4Res(r) | V6Res(r) -> r
                      }
                      case second_res {
                        Ok(ips2) ->
                          case first_is_v4 {
                            True -> Ok(dedup_strings(list.append(ips1, ips2)))
                            False -> Ok(dedup_strings(list.append(ips2, ips1)))
                          }
                        Error(_) -> Ok(dedup_strings(ips1))
                      }
                    }
                    Error(Nil) -> Ok(dedup_strings(ips1))
                  }
                }
                Ok([]) -> {
                  let second_wait = int.max(remaining_ms(deadline_ms), 0)
                  case process.receive(reply, within: second_wait) {
                    Error(Nil) -> Error("timeout")
                    Ok(second) ->
                      case second {
                        V4Res(Ok(ips2)) | V6Res(Ok(ips2)) ->
                          Ok(dedup_strings(ips2))
                        V4Res(Error(err2)) | V6Res(Error(err2)) -> Error(err2)
                      }
                  }
                }
                Error(err1) -> {
                  let second_wait = int.max(remaining_ms(deadline_ms), 0)
                  case process.receive(reply, within: second_wait) {
                    Error(Nil) -> Error("timeout")
                    Ok(second) ->
                      case second {
                        V4Res(Ok([_, ..] as ips2))
                        | V6Res(Ok([_, ..] as ips2)) -> Ok(dedup_strings(ips2))
                        V4Res(Ok([])) | V6Res(Ok([])) -> Error(err1)
                        V4Res(Error(err2)) | V6Res(Error(err2)) ->
                          Error(pick_dns_error(err1, err2))
                      }
                  }
                }
              }
            }
          }
        }
      }
  }
}

fn pick_dns_error(err1: String, err2: String) -> String {
  case err1 == "timeout" || err2 == "timeout" {
    True -> "timeout"
    False ->
      case err1 == "nxdomain" {
        True -> err2
        False -> err1
      }
  }
}

fn dedup_strings(items: List(String)) -> List(String) {
  do_dedup_strings(items, [])
}

fn do_dedup_strings(
  items: List(String),
  acc_rev: List(String),
) -> List(String) {
  case items {
    [] -> list.reverse(acc_rev)
    [head, ..tail] ->
      case list.contains(acc_rev, head) {
        True -> do_dedup_strings(tail, acc_rev)
        False -> do_dedup_strings(tail, [head, ..acc_rev])
      }
  }
}

/// Formats and validates a minimal HTTP/1.1 POST request with `Connection: close`.
/// Rejects CRLF, NUL, spaces in the request target, and invalid header names/values.
pub fn format_http1_post_request(
  path_and_query: String,
  headers: List(#(String, String)),
  body: String,
) -> Result(BitArray, BclTransportError) {
  use _ <- result.try(case is_valid_request_target(path_and_query) {
    True -> Ok(Nil)
    False -> Error(ProtocolError("invalid_request_target"))
  })
  use header_lines <- result.try(validate_and_format_headers(headers, []))
  let body_bytes = <<body:utf8>>
  let content_length = bit_array.byte_size(body_bytes)
  let base =
    "POST "
    <> path_and_query
    <> " HTTP/1.1\r\n"
    <> string.join(header_lines, "\r\n")
  let with_sep = case header_lines {
    [] -> base
    _ -> base <> "\r\n"
  }
  let head =
    with_sep
    <> "content-length: "
    <> int.to_string(content_length)
    <> "\r\nconnection: close\r\nuser-agent: "
    <> default_user_agent
    <> "\r\n\r\n"
  Ok(bit_array.concat([<<head:utf8>>, body_bytes]))
}

fn validate_and_format_headers(
  headers: List(#(String, String)),
  acc_rev: List(String),
) -> Result(List(String), BclTransportError) {
  case headers {
    [] -> Ok(list.reverse(acc_rev))
    [#(name, value), ..rest] -> {
      use _ <- result.try(case is_valid_header_name(name) {
        True -> Ok(Nil)
        False -> Error(ProtocolError("invalid_header_name"))
      })
      use _ <- result.try(case is_valid_header_value(value) {
        True -> Ok(Nil)
        False -> Error(ProtocolError("invalid_header_value"))
      })
      let lower = string.lowercase(name)
      case lower {
        "content-length" | "connection" | "user-agent" ->
          validate_and_format_headers(rest, acc_rev)
        _ ->
          validate_and_format_headers(rest, [lower <> ": " <> value, ..acc_rev])
      }
    }
  }
}

fn is_valid_request_target(target: String) -> Bool {
  case <<target:utf8>> {
    <<0x2F, rest:bits>> -> is_non_ws_vchar_bytes(rest)
    _ -> False
  }
}

fn is_non_ws_vchar_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> if b >= 0x21 && b <= 0x7E -> is_non_ws_vchar_bytes(rest)
    _ -> False
  }
}

fn is_valid_header_name(name: String) -> Bool {
  let bytes = <<name:utf8>>
  bit_array.byte_size(bytes) > 0 && is_token_bytes(bytes)
}

fn is_token_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>>
      if { b >= 0x61 && b <= 0x7A }
      || { b >= 0x41 && b <= 0x5A }
      || { b >= 0x30 && b <= 0x39 }
      || b == 0x21
      || b == 0x23
      || b == 0x24
      || b == 0x25
      || b == 0x26
      || b == 0x27
      || b == 0x2A
      || b == 0x2B
      || b == 0x2D
      || b == 0x2E
      || b == 0x5E
      || b == 0x5F
      || b == 0x60
      || b == 0x7C
      || b == 0x7E
    -> is_token_bytes(rest)
    _ -> False
  }
}

fn is_valid_header_value(value: String) -> Bool {
  is_header_value_bytes(<<value:utf8>>)
}

fn is_header_value_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> if b == 0x09 || { b >= 0x20 && b <= 0x7E } ->
      is_header_value_bytes(rest)
    _ -> False
  }
}

/// Sends an HTTP/1.1 POST request directly to `req.ip` over TLS 1.2/1.3 using
/// `der_cacerts`, verifying the peer certificate against `req.tls_server_name`.
/// Reads up to the final response headers (skipping 1xx interim responses except
/// 101) and closes the socket immediately without waiting for any response body.
pub fn send_raw(
  req: RawPinnedRequest,
  der_cacerts: List(BitArray),
) -> Result(BclHttpResponse, BclTransportError) {
  use _ <- result.try(case req.timeout_ms > 0 {
    True -> Ok(Nil)
    False -> Error(ProtocolError("invalid_transport_limits"))
  })
  use _ <- result.try(case der_cacerts {
    [] -> Error(TlsVerificationFailed("empty_ca_bundle"))
    _ -> Ok(Nil)
  })
  use payload <- result.try(format_http1_post_request(
    req.path_and_query,
    req.headers,
    req.body,
  ))
  let deadline_ms = ffi_monotonic_ms() + req.timeout_ms
  use sock <- result.try(
    ffi_connect(
      req.ip,
      req.port,
      req.tls_server_name,
      req.tls_server_is_dns_name,
      der_cacerts,
      remaining_ms(deadline_ms),
    )
    |> result.map_error(map_ffi_error),
  )
  use <- exception.defer(fn() { ffi_close(sock) })
  use _ <- result.try(case remaining_ms(deadline_ms) <= 0 {
    True -> Error(TransportTimeout)
    False -> ffi_send(sock, payload) |> result.map_error(map_ffi_error)
  })
  let next_chunk = fn() {
    let rem = remaining_ms(deadline_ms)
    case rem <= 0 {
      True -> Error(TransportTimeout)
      False ->
        case ffi_recv(sock, rem) {
          Ok(Data(bin)) -> Ok(ChunkData(bin))
          Ok(Closed) -> Ok(ChunkClosed)
          Error(err) -> Error(map_ffi_error(err))
        }
    }
  }
  read_final_response_head(
    fn(_state) {
      use chunk <- result.map(next_chunk())
      #(chunk, Nil)
    },
    Nil,
  )
}

fn remaining_ms(deadline_ms: Int) -> Int {
  deadline_ms - ffi_monotonic_ms()
}

fn map_ffi_error(err: FfiError) -> BclTransportError {
  case err {
    Timeout(_) -> TransportTimeout
    TlsFailed(msg) -> TlsVerificationFailed(msg)
    ConnFailed(msg) -> ConnectionFailed(msg)
  }
}

/// Pure response-head parser sharing the exact O(n) incremental reader state
/// machine used by `send_raw`, for deterministic fragmentation and 1xx tests.
pub fn parse_response_from_chunks(
  chunks: List(BitArray),
) -> Result(BclHttpResponse, BclTransportError) {
  read_final_response_head(
    fn(cur_chunks) {
      case cur_chunks {
        [] -> Ok(#(ChunkClosed, []))
        [h, ..t] -> Ok(#(ChunkData(h), t))
      }
    },
    chunks,
  )
}

fn read_final_response_head(
  pull: fn(state) -> Result(#(RecvChunk, state), BclTransportError),
  state: state,
) -> Result(BclHttpResponse, BclTransportError) {
  read_next_header_block(<<>>, [], 0, <<>>, 0, 0, pull, state)
}

fn read_next_header_block(
  pending: BitArray,
  chunks_rev: List(BitArray),
  accumulated_bytes: Int,
  tail_window: BitArray,
  prior_header_bytes: Int,
  interim_count: Int,
  pull: fn(state) -> Result(#(RecvChunk, state), BclTransportError),
  state: state,
) -> Result(BclHttpResponse, BclTransportError) {
  let feed = fn(data: BitArray, next_state: state) {
    let window = bit_array.concat([tail_window, data])
    case find_delimiter(window, <<"\r\n\r\n":utf8>>, 0) {
      Some(#(window_left, rest_bytes)) -> {
        let tail_len = bit_array.byte_size(tail_window)
        let pos = bit_array.byte_size(window_left)
        let head_len = accumulated_bytes - tail_len + pos
        let total_headers = prior_header_bytes + head_len
        case total_headers > max_header_bytes {
          True -> Error(ProtocolError("response_headers_too_large"))
          False -> {
            let full = bit_array.concat(list.reverse([data, ..chunks_rev]))
            case bit_array.slice(full, 0, head_len) {
              Error(Nil) -> Error(ProtocolError("invalid_header_slice"))
              Ok(head_bytes) -> {
                use #(status, headers) <- result.try(parse_head(head_bytes))
                case status {
                  101 ->
                    Error(ProtocolError("unexpected_101_switching_protocols"))
                  s if s >= 100 && s <= 199 ->
                    case interim_count + 1 > max_interim_responses {
                      True -> Error(ProtocolError("too_many_1xx_responses"))
                      False ->
                        read_next_header_block(
                          rest_bytes,
                          [],
                          0,
                          <<>>,
                          total_headers + 4,
                          interim_count + 1,
                          pull,
                          next_state,
                        )
                    }
                  s if s >= 300 && s <= 399 -> Error(RedirectBlocked(s))
                  s -> Ok(BclHttpResponse(status: s, headers: headers))
                }
              }
            }
          }
        }
      }
      None -> {
        let next_accum = accumulated_bytes + bit_array.byte_size(data)
        case prior_header_bytes + next_accum > max_header_bytes {
          True -> Error(ProtocolError("response_headers_too_large"))
          False ->
            read_next_header_block(
              <<>>,
              [data, ..chunks_rev],
              next_accum,
              last_3_bytes(window),
              prior_header_bytes,
              interim_count,
              pull,
              next_state,
            )
        }
      }
    }
  }
  case bit_array.byte_size(pending) > 0 {
    True -> feed(pending, state)
    False -> {
      use #(chunk, next_state) <- result.try(pull(state))
      case chunk {
        ChunkClosed -> Error(ProtocolError("unexpected_eof_in_headers"))
        ChunkData(data) -> feed(data, next_state)
      }
    }
  }
}

fn last_3_bytes(bytes: BitArray) -> BitArray {
  let len = bit_array.byte_size(bytes)
  case len <= 3 {
    True -> bytes
    False ->
      case bit_array.slice(bytes, len - 3, 3) {
        Ok(tail) -> tail
        Error(Nil) -> <<>>
      }
  }
}

fn parse_head(
  head_bytes: BitArray,
) -> Result(#(Int, List(#(String, String))), BclTransportError) {
  use head_str <- result.try(
    bit_array.to_string(head_bytes)
    |> result.replace_error(ProtocolError("invalid_header_encoding")),
  )
  case string.split(head_str, "\r\n") {
    [] | [""] -> Error(ProtocolError("empty_response_head"))
    [status_line, ..header_lines] -> {
      use status <- result.try(parse_status_line(status_line))
      use headers <- result.try(parse_header_lines(header_lines, [], 0))
      Ok(#(status, headers))
    }
  }
}

fn parse_status_line(line: String) -> Result(Int, BclTransportError) {
  let rest_opt = case line {
    "HTTP/1.1 " <> rest -> Some(rest)
    "HTTP/1.0 " <> rest -> Some(rest)
    _ -> None
  }
  case rest_opt {
    None -> Error(ProtocolError("invalid_status_line"))
    Some(rest) -> {
      let code_str = string.slice(rest, 0, 3)
      let after = string.drop_start(rest, 3)
      let valid_after = after == "" || string.starts_with(after, " ")
      case
        valid_after
        && string.length(code_str) == 3
        && is_ascii_digits(<<code_str:utf8>>)
      {
        False -> Error(ProtocolError("invalid_status_code"))
        True ->
          int.parse(code_str)
          |> result.replace_error(ProtocolError("invalid_status_code"))
      }
    }
  }
}

fn parse_header_lines(
  lines: List(String),
  acc_rev: List(#(String, String)),
  count: Int,
) -> Result(List(#(String, String)), BclTransportError) {
  case lines {
    [] -> Ok(list.reverse(acc_rev))
    [line, ..rest] ->
      case count >= max_header_count {
        True -> Error(ProtocolError("too_many_response_headers"))
        False ->
          case string.starts_with(line, " ") || string.starts_with(line, "\t") {
            True -> Error(ProtocolError("obs_fold_not_allowed"))
            False ->
              case string.split_once(line, ":") {
                Error(Nil) -> Error(ProtocolError("malformed_header_line"))
                Ok(#(raw_name, raw_value)) ->
                  case is_valid_header_name(raw_name) {
                    False ->
                      Error(ProtocolError("invalid_response_header_name"))
                    True ->
                      parse_header_lines(
                        rest,
                        [
                          #(
                            string.lowercase(raw_name),
                            trim_http_ows(raw_value),
                          ),
                          ..acc_rev
                        ],
                        count + 1,
                      )
                  }
              }
          }
      }
  }
}

fn find_delimiter(
  buf: BitArray,
  delim: BitArray,
  offset: Int,
) -> Option(#(BitArray, BitArray)) {
  let buf_len = bit_array.byte_size(buf)
  let delim_len = bit_array.byte_size(delim)
  case offset + delim_len > buf_len {
    True -> None
    False ->
      case bit_array.slice(buf, offset, delim_len) {
        Ok(window) if window == delim ->
          case
            bit_array.slice(buf, 0, offset),
            bit_array.slice(
              buf,
              offset + delim_len,
              buf_len - offset - delim_len,
            )
          {
            Ok(left), Ok(right) -> Some(#(left, right))
            _, _ -> None
          }
        _ -> find_delimiter(buf, delim, offset + 1)
      }
  }
}

fn trim_http_ows(raw: String) -> String {
  raw
  |> drop_leading_ows
  |> string.reverse
  |> drop_leading_ows
  |> string.reverse
}

fn drop_leading_ows(s: String) -> String {
  case s {
    " " <> rest | "\t" <> rest -> drop_leading_ows(rest)
    _ -> s
  }
}

fn is_ascii_digits(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> if b >= 0x30 && b <= 0x39 -> is_ascii_digits(rest)
    _ -> False
  }
}
