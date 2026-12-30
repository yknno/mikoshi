import exception
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import kukuri/port/bcl_client.{
  type BclHttpResponse, type BclTransportError, BclHttpResponse,
  ConnectionFailed, ProtocolError, RedirectBlocked, ResponseTooLarge,
  TlsVerificationFailed, TransportTimeout,
}

const max_header_bytes = 16_384

const max_header_count = 100

const max_chunk_line_bytes = 256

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
    max_response_bytes: Int,
  )
}

@external(erlang, "bcl_https_ffi", "resolve_host")
fn ffi_resolve_host(host: String) -> Result(List(String), String)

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

pub fn resolve_host(host: String) -> Result(List(String), String) {
  ffi_resolve_host(host)
}

pub fn system_cacerts() -> Result(List(BitArray), String) {
  ffi_system_cacerts()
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
pub fn send_raw(
  req: RawPinnedRequest,
  der_cacerts: List(BitArray),
) -> Result(BclHttpResponse, BclTransportError) {
  use _ <- result.try(case req.timeout_ms > 0 && req.max_response_bytes > 0 {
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
  read_http1_response(next_chunk, req.max_response_bytes)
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

/// Pure response-parser entry point sharing the exact reader state machine used
/// by `send_raw`, for deterministic fragmentation and framing tests.
pub fn parse_response_from_chunks(
  chunks: List(BitArray),
  max_response_bytes: Int,
) -> Result(BclHttpResponse, BclTransportError) {
  use _ <- result.try(case max_response_bytes > 0 {
    True -> Ok(Nil)
    False -> Error(ProtocolError("invalid_max_response_bytes"))
  })
  // Use a simple pure buffer-backed reader over the chunk list via `read_head_pure`
  // or feed chunks using a recursive cursor.
  read_http1_response_list(chunks, max_response_bytes)
}

fn read_http1_response_list(
  chunks: List(BitArray),
  max_response_bytes: Int,
) -> Result(BclHttpResponse, BclTransportError) {
  read_headers_from_stream(
    <<>>,
    fn(cur_chunks) {
      case cur_chunks {
        [] -> Ok(#(ChunkClosed, []))
        [h, ..t] -> Ok(#(ChunkData(h), t))
      }
    },
    chunks,
    max_response_bytes,
  )
}

fn read_http1_response(
  next_chunk: fn() -> Result(RecvChunk, BclTransportError),
  max_response_bytes: Int,
) -> Result(BclHttpResponse, BclTransportError) {
  read_headers_from_stream(
    <<>>,
    fn(_state) {
      use chunk <- result.map(next_chunk())
      #(chunk, Nil)
    },
    Nil,
    max_response_bytes,
  )
}

fn read_headers_from_stream(
  buf: BitArray,
  pull: fn(state) -> Result(#(RecvChunk, state), BclTransportError),
  state: state,
  max_response_bytes: Int,
) -> Result(BclHttpResponse, BclTransportError) {
  case split_header_block(buf) {
    Some(#(head_bytes, rest_bytes)) ->
      case bit_array.byte_size(head_bytes) > max_header_bytes {
        True -> Error(ProtocolError("response_headers_too_large"))
        False -> {
          use #(status, headers) <- result.try(parse_head(head_bytes))
          handle_parsed_head(
            status,
            headers,
            rest_bytes,
            pull,
            state,
            max_response_bytes,
          )
        }
      }
    None ->
      case bit_array.byte_size(buf) > max_header_bytes {
        True -> Error(ProtocolError("response_headers_too_large"))
        False -> {
          use #(chunk, next_state) <- result.try(pull(state))
          case chunk {
            ChunkClosed -> Error(ProtocolError("unexpected_eof_in_headers"))
            ChunkData(data) ->
              read_headers_from_stream(
                bit_array.concat([buf, data]),
                pull,
                next_state,
                max_response_bytes,
              )
          }
        }
      }
  }
}

fn handle_parsed_head(
  status: Int,
  headers: List(#(String, String)),
  initial_body: BitArray,
  pull: fn(state) -> Result(#(RecvChunk, state), BclTransportError),
  state: state,
  max_response_bytes: Int,
) -> Result(BclHttpResponse, BclTransportError) {
  case status {
    s if s >= 300 && s <= 399 -> Error(RedirectBlocked(s))
    s if s >= 100 && s <= 199 -> Error(ProtocolError("unexpected_1xx_response"))
    204 -> Ok(BclHttpResponse(status: 204, headers: headers, body_bytes: 0))
    _ -> {
      let te_headers =
        list.filter(headers, fn(h) { h.0 == "transfer-encoding" })
      let cl_headers = list.filter(headers, fn(h) { h.0 == "content-length" })
      case te_headers, cl_headers {
        [_, ..], [_, ..] -> Error(ProtocolError("conflicting_framing_headers"))
        [_, ..], [] ->
          case te_headers {
            [#(_, raw_te)] ->
              case string.lowercase(trim_http_ows(raw_te)) {
                "chunked" -> {
                  use total <- result.try(read_chunked_body(
                    initial_body,
                    0,
                    pull,
                    state,
                    max_response_bytes,
                  ))
                  Ok(BclHttpResponse(
                    status: status,
                    headers: headers,
                    body_bytes: total,
                  ))
                }
                _ -> Error(ProtocolError("unsupported_transfer_encoding"))
              }
            _ -> Error(ProtocolError("duplicate_transfer_encoding"))
          }
        [], [_, ..] ->
          case cl_headers {
            [#(_, raw_cl)] -> {
              let trimmed = trim_http_ows(raw_cl)
              case trimmed != "" && is_ascii_digits(<<trimmed:utf8>>) {
                False -> Error(ProtocolError("invalid_content_length"))
                True ->
                  case int.parse(trimmed) {
                    Ok(expected) if expected > max_response_bytes ->
                      Error(ResponseTooLarge)
                    Ok(expected) -> {
                      use _ <- result.try(read_fixed_body(
                        bit_array.byte_size(initial_body),
                        expected,
                        pull,
                        state,
                      ))
                      Ok(BclHttpResponse(
                        status: status,
                        headers: headers,
                        body_bytes: expected,
                      ))
                    }
                    Error(Nil) -> Error(ProtocolError("invalid_content_length"))
                  }
              }
            }
            _ -> Error(ProtocolError("duplicate_content_length"))
          }
        [], [] -> {
          use total <- result.try(read_eof_body(
            bit_array.byte_size(initial_body),
            pull,
            state,
            max_response_bytes,
          ))
          Ok(BclHttpResponse(
            status: status,
            headers: headers,
            body_bytes: total,
          ))
        }
      }
    }
  }
}

fn read_fixed_body(
  have: Int,
  expected: Int,
  pull: fn(state) -> Result(#(RecvChunk, state), BclTransportError),
  state: state,
) -> Result(Nil, BclTransportError) {
  case have == expected, have > expected {
    True, _ -> Ok(Nil)
    _, True -> Error(ProtocolError("excess_response_body"))
    False, False -> {
      use #(chunk, next_state) <- result.try(pull(state))
      case chunk {
        ChunkClosed -> Error(ProtocolError("truncated_response_body"))
        ChunkData(data) ->
          read_fixed_body(
            have + bit_array.byte_size(data),
            expected,
            pull,
            next_state,
          )
      }
    }
  }
}

fn read_eof_body(
  have: Int,
  pull: fn(state) -> Result(#(RecvChunk, state), BclTransportError),
  state: state,
  max_response_bytes: Int,
) -> Result(Int, BclTransportError) {
  case have > max_response_bytes {
    True -> Error(ResponseTooLarge)
    False -> {
      use #(chunk, next_state) <- result.try(pull(state))
      case chunk {
        ChunkClosed -> Ok(have)
        ChunkData(data) ->
          read_eof_body(
            have + bit_array.byte_size(data),
            pull,
            next_state,
            max_response_bytes,
          )
      }
    }
  }
}

fn read_chunked_body(
  buf: BitArray,
  decoded_total: Int,
  pull: fn(state) -> Result(#(RecvChunk, state), BclTransportError),
  state: state,
  max_response_bytes: Int,
) -> Result(Int, BclTransportError) {
  case split_crlf(buf) {
    Some(#(size_line_bytes, after_line)) ->
      case bit_array.byte_size(size_line_bytes) > max_chunk_line_bytes {
        True -> Error(ProtocolError("chunk_size_line_too_large"))
        False -> {
          use chunk_size <- result.try(parse_chunk_size(size_line_bytes))
          case chunk_size {
            0 -> {
              use _ <- result.try(consume_chunk_trailers(
                after_line,
                pull,
                state,
                0,
              ))
              Ok(decoded_total)
            }
            size ->
              case decoded_total + size > max_response_bytes {
                True -> Error(ResponseTooLarge)
                False -> {
                  use rest_after_chunk <- result.try(consume_chunk_payload(
                    after_line,
                    size,
                    pull,
                    state,
                  ))
                  read_chunked_body(
                    rest_after_chunk.0,
                    decoded_total + size,
                    pull,
                    rest_after_chunk.1,
                    max_response_bytes,
                  )
                }
              }
          }
        }
      }
    None ->
      case bit_array.byte_size(buf) > max_chunk_line_bytes {
        True -> Error(ProtocolError("chunk_size_line_too_large"))
        False -> {
          use #(chunk, next_state) <- result.try(pull(state))
          case chunk {
            ChunkClosed -> Error(ProtocolError("truncated_chunk_size"))
            ChunkData(data) ->
              read_chunked_body(
                bit_array.concat([buf, data]),
                decoded_total,
                pull,
                next_state,
                max_response_bytes,
              )
          }
        }
      }
  }
}

fn consume_chunk_payload(
  buf: BitArray,
  size: Int,
  pull: fn(state) -> Result(#(RecvChunk, state), BclTransportError),
  state: state,
) -> Result(#(BitArray, state), BclTransportError) {
  let needed = size + 2
  case bit_array.byte_size(buf) >= needed {
    True ->
      case
        bit_array.slice(buf, size, 2),
        bit_array.slice(buf, needed, bit_array.byte_size(buf) - needed)
      {
        Ok(<<"\r\n":utf8>>), Ok(rest) -> Ok(#(rest, state))
        _, _ -> Error(ProtocolError("invalid_chunk_terminator"))
      }
    False -> {
      use #(chunk, next_state) <- result.try(pull(state))
      case chunk {
        ChunkClosed -> Error(ProtocolError("truncated_chunk_body"))
        ChunkData(data) ->
          consume_chunk_payload(
            bit_array.concat([buf, data]),
            size,
            pull,
            next_state,
          )
      }
    }
  }
}

fn consume_chunk_trailers(
  buf: BitArray,
  pull: fn(state) -> Result(#(RecvChunk, state), BclTransportError),
  state: state,
  seen_bytes: Int,
) -> Result(Nil, BclTransportError) {
  case split_crlf(buf) {
    Some(#(<<>>, _rest)) -> Ok(Nil)
    Some(#(line, rest)) -> {
      let next_seen = seen_bytes + bit_array.byte_size(line) + 2
      case next_seen > max_header_bytes {
        True -> Error(ProtocolError("response_trailers_too_large"))
        False -> consume_chunk_trailers(rest, pull, state, next_seen)
      }
    }
    None ->
      case seen_bytes + bit_array.byte_size(buf) > max_header_bytes {
        True -> Error(ProtocolError("response_trailers_too_large"))
        False -> {
          use #(chunk, next_state) <- result.try(pull(state))
          case chunk {
            ChunkClosed -> Error(ProtocolError("truncated_chunk_trailers"))
            ChunkData(data) ->
              consume_chunk_trailers(
                bit_array.concat([buf, data]),
                pull,
                next_state,
                seen_bytes,
              )
          }
        }
      }
  }
}

fn parse_chunk_size(line_bytes: BitArray) -> Result(Int, BclTransportError) {
  use line <- result.try(
    bit_array.to_string(line_bytes)
    |> result.replace_error(ProtocolError("invalid_chunk_size")),
  )
  let raw_hex = case string.split_once(line, ";") {
    Ok(#(left, _ext)) -> trim_http_ows(left)
    Error(Nil) -> trim_http_ows(line)
  }
  case raw_hex != "" && is_hex_bytes(<<raw_hex:utf8>>) {
    False -> Error(ProtocolError("invalid_chunk_size"))
    True ->
      int.base_parse(raw_hex, 16)
      |> result.replace_error(ProtocolError("invalid_chunk_size"))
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

fn split_header_block(buf: BitArray) -> Option(#(BitArray, BitArray)) {
  find_delimiter(buf, <<"\r\n\r\n":utf8>>, 0)
}

fn split_crlf(buf: BitArray) -> Option(#(BitArray, BitArray)) {
  find_delimiter(buf, <<"\r\n":utf8>>, 0)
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
