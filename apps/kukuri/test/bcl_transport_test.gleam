import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import kukuri/bcl/transport as bcl_transport
import kukuri/internal/bcl_https
import kukuri/port/bcl_client.{
  BclHttpResponse, ConnectionFailed, ProtocolError, RedirectBlocked,
  ResponseTooLarge, TlsVerificationFailed, TransportTimeout,
}
import mikoshi_kernel

type TlsKeyTuple

@external(erlang, "bcl_tls_test_ffi", "generate_cert_bundle")
fn generate_cert_bundle(
  san: String,
) -> Result(#(BitArray, BitArray, TlsKeyTuple), String)

@external(erlang, "bcl_tls_test_ffi", "unused_loopback_port")
fn unused_loopback_port() -> Int

type RawTlsServer

@external(erlang, "bcl_tls_test_ffi", "start_tls_server")
fn ffi_start_tls_server(
  leaf_der: BitArray,
  key_tuple: TlsKeyTuple,
  response: BitArray,
  delay_ms: Int,
) -> Result(RawTlsServer, String)

@external(erlang, "bcl_tls_test_ffi", "await_request")
fn ffi_await_request(
  server: RawTlsServer,
  timeout_ms: Int,
) -> Result(#(Option(String), BitArray), String)

@external(erlang, "bcl_tls_test_ffi", "stop_tls_server")
fn ffi_stop_tls_server(server: RawTlsServer) -> Nil

fn server_port(server: RawTlsServer) -> Int {
  ffi_tuple_elem_0(server)
}

@external(erlang, "erlang", "element")
fn ffi_element(index: Int, tup: RawTlsServer) -> Int

fn ffi_tuple_elem_0(server: RawTlsServer) -> Int {
  ffi_element(1, server)
}

fn byte_by_byte(raw: String) -> List(BitArray) {
  let bytes = <<raw:utf8>>
  slice_one_by_one(bytes, 0, bit_array.byte_size(bytes), [])
}

fn slice_one_by_one(
  bytes: BitArray,
  idx: Int,
  len: Int,
  acc_rev: List(BitArray),
) -> List(BitArray) {
  case idx >= len {
    True -> list.reverse(acc_rev)
    False -> {
      let assert Ok(b) = bit_array.slice(bytes, idx, 1)
      slice_one_by_one(bytes, idx + 1, len, [b, ..acc_rev])
    }
  }
}

fn bcl_uri(raw: String) -> mikoshi_kernel.BackChannelLogoutUri {
  let assert Ok(u) = mikoshi_kernel.new_backchannel_logout_uri(raw)
  u
}

fn raw_req(
  port: Int,
  tls_server_name: String,
  tls_server_is_dns_name: Bool,
  path_and_query: String,
  timeout_ms: Int,
  max_response_bytes: Int,
) -> bcl_https.RawPinnedRequest {
  bcl_https.RawPinnedRequest(
    ip: "127.0.0.1",
    tls_server_name: tls_server_name,
    tls_server_is_dns_name: tls_server_is_dns_name,
    port: port,
    path_and_query: path_and_query,
    headers: [
      #("host", tls_server_name <> ":" <> int.to_string(port)),
      #("content-type", "application/x-www-form-urlencoded"),
      #("cache-control", "no-store"),
      #("pragma", "no-cache"),
    ],
    body: "logout_token=jwt.a.b",
    timeout_ms: timeout_ms,
    max_response_bytes: max_response_bytes,
  )
}

// ---------------------------------------------------------------------------
// 1. Pure HTTP/1.1 request formatting & injection rejection
// ---------------------------------------------------------------------------

pub fn bcl_https_request_formatting_and_injection_rejection_test() {
  let assert Ok(formatted) =
    bcl_https.format_http1_post_request(
      "/bcl?foo=1",
      [
        #("Host", "rp.example.com"),
        #("Content-Type", "application/x-www-form-urlencoded"),
        #("Content-Length", "999"),
        #("Connection", "keep-alive"),
      ],
      "logout_token=abc",
    )
  let assert Ok(text) = bit_array.to_string(formatted)
  assert string.starts_with(text, "POST /bcl?foo=1 HTTP/1.1\r\n")
  assert string.contains(text, "host: rp.example.com\r\n")
  assert string.contains(text, "content-length: 16\r\n")
  assert !string.contains(text, "content-length: 999")
  assert string.contains(text, "connection: close\r\n")
  assert !string.contains(text, "keep-alive")
  assert string.ends_with(text, "\r\n\r\nlogout_token=abc")

  // Reject invalid targets
  list.each(
    [
      "",
      "bcl",
      "/bcl\r\nX-Injected: 1",
      "/bcl with space",
      "/bcl\u{0000}",
      "/bcl\u{007f}",
    ],
    fn(bad_target) {
      assert bcl_https.format_http1_post_request(bad_target, [], "")
        == Error(ProtocolError("invalid_request_target"))
    },
  )

  // Reject invalid header names / values
  assert bcl_https.format_http1_post_request("/bcl", [#("Bad:Name", "val")], "")
    == Error(ProtocolError("invalid_header_name"))
  assert bcl_https.format_http1_post_request(
      "/bcl",
      [#("X-Ok", "line1\r\nX-Evil: 2")],
      "",
    )
    == Error(ProtocolError("invalid_header_value"))
  assert bcl_https.format_http1_post_request(
      "/bcl",
      [#("X-Ok", "val\u{0000}")],
      "",
    )
    == Error(ProtocolError("invalid_header_value"))
}

// ---------------------------------------------------------------------------
// 2. Pure HTTP/1.1 response parser & framing tests (fragmented chunks)
// ---------------------------------------------------------------------------

pub fn bcl_https_response_parser_framing_and_errors_test() {
  // 200 OK with Content-Length, fed 1 byte at a time
  let r200 =
    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Test:  hello \r\n\r\nworld"
  assert bcl_https.parse_response_from_chunks(byte_by_byte(r200), 100)
    == Ok(BclHttpResponse(
      status: 200,
      headers: [#("content-length", "5"), #("x-test", "hello")],
      body_bytes: 5,
    ))

  // 204 No Content
  let r204 = "HTTP/1.1 204 No Content\r\n\r\n"
  assert bcl_https.parse_response_from_chunks([<<r204:utf8>>], 100)
    == Ok(BclHttpResponse(status: 204, headers: [], body_bytes: 0))

  // 302 Redirect blocked immediately
  let r302 = "HTTP/1.1 302 Found\r\nLocation: https://evil.example/x\r\n\r\n"
  assert bcl_https.parse_response_from_chunks([<<r302:utf8>>], 100)
    == Error(RedirectBlocked(302))

  // 100 Continue rejected
  assert bcl_https.parse_response_from_chunks(
      [<<"HTTP/1.1 100 Continue\r\n\r\n":utf8>>],
      100,
    )
    == Error(ProtocolError("unexpected_1xx_response"))

  // 429 with chunked body, chunk extensions, and trailer
  let r429 =
    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\nTransfer-Encoding: chunked\r\n\r\n"
    <> "3;ext=val\r\nabc\r\n2\r\nde\r\n0\r\nX-Trailer: 1\r\n\r\n"
  assert bcl_https.parse_response_from_chunks(byte_by_byte(r429), 100)
    == Ok(BclHttpResponse(
      status: 429,
      headers: [
        #("retry-after", "45"),
        #("transfer-encoding", "chunked"),
      ],
      body_bytes: 5,
    ))

  // Oversized Content-Length fails fast
  assert bcl_https.parse_response_from_chunks(
      [<<"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n":utf8>>],
      10,
    )
    == Error(ResponseTooLarge)

  // Oversized chunked body fails fast
  let big_chunk =
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n123456\r\n6\r\n123456\r\n0\r\n\r\n"
  assert bcl_https.parse_response_from_chunks([<<big_chunk:utf8>>], 10)
    == Error(ResponseTooLarge)

  // Oversized EOF-delimited body fails fast
  assert bcl_https.parse_response_from_chunks(
      [<<"HTTP/1.0 200 OK\r\n\r\n12345678901":utf8>>],
      10,
    )
    == Error(ResponseTooLarge)

  // Conflicting framing headers
  assert bcl_https.parse_response_from_chunks(
      [
        <<
          "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n":utf8,
        >>,
      ],
      100,
    )
    == Error(ProtocolError("conflicting_framing_headers"))

  // Duplicate Content-Length
  assert bcl_https.parse_response_from_chunks(
      [
        <<
          "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nab":utf8,
        >>,
      ],
      100,
    )
    == Error(ProtocolError("duplicate_content_length"))

  // obs-fold rejected
  assert bcl_https.parse_response_from_chunks(
      [<<"HTTP/1.1 200 OK\r\nX-A: 1\r\n folded\r\n\r\n":utf8>>],
      100,
    )
    == Error(ProtocolError("obs_fold_not_allowed"))

  // Header > 16 KiB rejected
  let huge_hdr =
    "HTTP/1.1 200 OK\r\nX-Huge: " <> string.repeat("a", 16_400) <> "\r\n\r\n"
  assert bcl_https.parse_response_from_chunks([<<huge_hdr:utf8>>], 100)
    == Error(ProtocolError("response_headers_too_large"))

  // Truncated Content-Length body
  assert bcl_https.parse_response_from_chunks(
      [<<"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab":utf8>>],
      100,
    )
    == Error(ProtocolError("truncated_response_body"))

  // Bad chunk CRLF terminator
  assert bcl_https.parse_response_from_chunks(
      [
        <<
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXX0\r\n\r\n":utf8,
        >>,
      ],
      100,
    )
    == Error(ProtocolError("invalid_chunk_terminator"))
}

// ---------------------------------------------------------------------------
// 3. Live local TLS 1.2/1.3 tests over 127.0.0.1:<ephemeral>
// ---------------------------------------------------------------------------

pub fn bcl_https_live_tls_dns_sni_and_ip_san_verification_test() {
  let assert Ok(#(ca_der, leaf_der, key_tuple)) =
    generate_cert_bundle("DNS:rp.example.test,IP:127.0.0.1")

  // 1. DNS SNI + SAN match -> 200 OK and server observes exact SNI + HTTP payload.
  let ok_resp = <<"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok":utf8>>
  let assert Ok(srv1) = ffi_start_tls_server(leaf_der, key_tuple, ok_resp, 0)
  let port1 = server_port(srv1)
  let res1 =
    bcl_https.send_raw(
      raw_req(port1, "rp.example.test", True, "/bcl?x=1", 3000, 4096),
      [ca_der],
    )
  assert res1
    == Ok(BclHttpResponse(
      status: 200,
      headers: [#("content-length", "2")],
      body_bytes: 2,
    ))
  let assert Ok(#(Some("rp.example.test"), received_bytes)) =
    ffi_await_request(srv1, 2000)
  let assert Ok(received_str) = bit_array.to_string(received_bytes)
  assert string.starts_with(received_str, "POST /bcl?x=1 HTTP/1.1\r\n")
  assert string.contains(
    received_str,
    "host: rp.example.test:" <> int.to_string(port1) <> "\r\n",
  )
  assert string.contains(
    received_str,
    "content-type: application/x-www-form-urlencoded\r\n",
  )
  assert string.ends_with(received_str, "\r\n\r\nlogout_token=jwt.a.b")
  ffi_stop_tls_server(srv1)

  // 2. IP literal SAN match -> 204 No Content and SNI is disabled.
  let resp_204 = <<"HTTP/1.1 204 No Content\r\n\r\n":utf8>>
  let assert Ok(srv2) = ffi_start_tls_server(leaf_der, key_tuple, resp_204, 0)
  let port2 = server_port(srv2)
  let res2 =
    bcl_https.send_raw(raw_req(port2, "127.0.0.1", False, "/bcl", 3000, 4096), [
      ca_der,
    ])
  assert res2 == Ok(BclHttpResponse(status: 204, headers: [], body_bytes: 0))
  let assert Ok(#(None, _)) = ffi_await_request(srv2, 2000)
  ffi_stop_tls_server(srv2)

  // 3. DNS SAN mismatch -> TlsVerificationFailed.
  let assert Ok(srv3) = ffi_start_tls_server(leaf_der, key_tuple, ok_resp, 0)
  let port3 = server_port(srv3)
  let assert Error(TlsVerificationFailed(_)) =
    bcl_https.send_raw(
      raw_req(port3, "wrong.example.test", True, "/bcl", 3000, 4096),
      [ca_der],
    )
  let _ = ffi_await_request(srv3, 1000)
  ffi_stop_tls_server(srv3)

  // 4. Untrusted CA -> TlsVerificationFailed.
  let assert Ok(#(other_ca_der, _other_leaf, _other_key)) =
    generate_cert_bundle("DNS:rp.example.test,IP:127.0.0.1")
  let assert Ok(srv4) = ffi_start_tls_server(leaf_der, key_tuple, ok_resp, 0)
  let port4 = server_port(srv4)
  let assert Error(TlsVerificationFailed(_)) =
    bcl_https.send_raw(
      raw_req(port4, "rp.example.test", True, "/bcl", 3000, 4096),
      [other_ca_der],
    )
  let _ = ffi_await_request(srv4, 1000)
  ffi_stop_tls_server(srv4)

  // 5. IP literal SAN mismatch (cert has DNS only, no IP SAN).
  let assert Ok(#(dns_only_ca, dns_only_leaf, dns_only_key)) =
    generate_cert_bundle("DNS:rp.example.test")
  let assert Ok(srv5) =
    ffi_start_tls_server(dns_only_leaf, dns_only_key, ok_resp, 0)
  let port5 = server_port(srv5)
  let assert Error(TlsVerificationFailed(_)) =
    bcl_https.send_raw(raw_req(port5, "127.0.0.1", False, "/bcl", 3000, 4096), [
      dns_only_ca,
    ])
  let _ = ffi_await_request(srv5, 1000)
  ffi_stop_tls_server(srv5)
}

pub fn bcl_https_live_tls_redirect_chunked_limits_timeout_and_refused_test() {
  let assert Ok(#(ca_der, leaf_der, key_tuple)) =
    generate_cert_bundle("DNS:rp.example.test,IP:127.0.0.1")

  // 1. Redirect blocked (302)
  let resp_302 = <<
    "HTTP/1.1 302 Found\r\nLocation: https://other.example/bcl\r\n\r\n":utf8,
  >>
  let assert Ok(srv1) = ffi_start_tls_server(leaf_der, key_tuple, resp_302, 0)
  assert bcl_https.send_raw(
      raw_req(server_port(srv1), "rp.example.test", True, "/bcl", 3000, 4096),
      [ca_der],
    )
    == Error(RedirectBlocked(302))
  let _ = ffi_await_request(srv1, 1000)
  ffi_stop_tls_server(srv1)

  // 2. Chunked 429 + Retry-After
  let resp_429 = <<
    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwait\r\n0\r\n\r\n":utf8,
  >>
  let assert Ok(srv2) = ffi_start_tls_server(leaf_der, key_tuple, resp_429, 0)
  assert bcl_https.send_raw(
      raw_req(server_port(srv2), "rp.example.test", True, "/bcl", 3000, 4096),
      [ca_der],
    )
    == Ok(BclHttpResponse(
      status: 429,
      headers: [
        #("retry-after", "45"),
        #("transfer-encoding", "chunked"),
      ],
      body_bytes: 4,
    ))
  let _ = ffi_await_request(srv2, 1000)
  ffi_stop_tls_server(srv2)

  // 3. Oversized Content-Length response
  let resp_big_cl = <<
    "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n01234567890123456789":utf8,
  >>
  let assert Ok(srv3) =
    ffi_start_tls_server(leaf_der, key_tuple, resp_big_cl, 0)
  assert bcl_https.send_raw(
      raw_req(server_port(srv3), "rp.example.test", True, "/bcl", 3000, 10),
      [ca_der],
    )
    == Error(ResponseTooLarge)
  let _ = ffi_await_request(srv3, 1000)
  ffi_stop_tls_server(srv3)

  // 4. Oversized chunked response
  let resp_big_chunk = <<
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n1234567\r\n7\r\n1234567\r\n0\r\n\r\n":utf8,
  >>
  let assert Ok(srv4) =
    ffi_start_tls_server(leaf_der, key_tuple, resp_big_chunk, 0)
  assert bcl_https.send_raw(
      raw_req(server_port(srv4), "rp.example.test", True, "/bcl", 3000, 10),
      [ca_der],
    )
    == Error(ResponseTooLarge)
  let _ = ffi_await_request(srv4, 1000)
  ffi_stop_tls_server(srv4)

  // 5. Slowloris / read timeout
  let assert Ok(srv5) =
    ffi_start_tls_server(
      leaf_der,
      key_tuple,
      <<"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok":utf8>>,
      600,
    )
  assert bcl_https.send_raw(
      raw_req(server_port(srv5), "rp.example.test", True, "/bcl", 200, 4096),
      [ca_der],
    )
    == Error(TransportTimeout)
  let _ = ffi_await_request(srv5, 1500)
  ffi_stop_tls_server(srv5)

  // 6. Connection refused on unused loopback port
  let closed_port = unused_loopback_port()
  let assert Error(ConnectionFailed(_)) =
    bcl_https.send_raw(
      raw_req(closed_port, "rp.example.test", True, "/bcl", 1000, 4096),
      [ca_der],
    )
}

// ---------------------------------------------------------------------------
// 4. Public facade: erlang_dns_resolver & erlang_https_transport
// ---------------------------------------------------------------------------

pub fn bcl_transport_public_facade_and_ssrf_defense_test() {
  // OS CA bundle loads cleanly on OTP 29 Linux
  let assert Ok(_transport) = bcl_transport.erlang_https_transport()

  // Empty CA bundle fails closed
  let assert Error("empty_ca_bundle") =
    bcl_transport.erlang_https_transport_with_der_cacerts([])

  let dns = bcl_transport.erlang_dns_resolver()
  // Invalid hostnames rejected
  let assert Error(_) = dns.resolve_host("")
  let assert Error(_) = dns.resolve_host("bad host")

  // localhost is already rejected at the kernel BackChannelLogoutUri boundary.
  let assert Error(_) =
    mikoshi_kernel.new_backchannel_logout_uri("https://localhost/bcl")

  // Real DNS resolution of localhost yields loopback IP(s), and any public hostname
  // resolving to those addresses is rejected by bcl_client under R-15!
  let assert Ok(ips) = dns.resolve_host("localhost")
  assert ips != []
  let rebinding_dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_) { Ok(ips) })
  let assert Error(bcl_client.ResolvedNonPublicIp(_)) =
    bcl_client.prepare_pinned_requests(
      logout_uri: bcl_uri("https://rebind.example.com/bcl"),
      logout_token: "tok.a.b",
      timeout_ms: 5000,
      max_response_bytes: 4096,
      dns: rebinding_dns,
    )
}
