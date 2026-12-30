import gleam/bit_array
import gleam/erlang/process
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import kukuri/bcl/transport as bcl_transport
import kukuri/internal/bcl_https
import kukuri/port/bcl_client.{
  BclHttpResponse, ConnectionFailed, ProtocolError, RedirectBlocked,
  TlsVerificationFailed, TransportTimeout,
}
import mikoshi_kernel

type TlsKeyTuple

type RawTlsServer

type RawTcpServer

type RawDnsServer

@external(erlang, "bcl_tls_test_ffi", "generate_cert_bundle")
fn generate_cert_bundle(
  san: String,
) -> Result(#(BitArray, BitArray, TlsKeyTuple), String)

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

@external(erlang, "bcl_tls_test_ffi", "start_tcp_stall_server")
fn ffi_start_tcp_stall_server() -> RawTcpServer

@external(erlang, "bcl_tls_test_ffi", "stop_tcp_server")
fn ffi_stop_tcp_server(server: RawTcpServer) -> Nil

@external(erlang, "bcl_tls_test_ffi", "start_mock_dns_server")
fn ffi_start_mock_dns_server() -> RawDnsServer

@external(erlang, "bcl_tls_test_ffi", "stop_mock_dns_server")
fn ffi_stop_mock_dns_server(server: RawDnsServer) -> Nil

@external(erlang, "bcl_tls_test_ffi", "unused_loopback_port")
fn unused_loopback_port() -> Int

@external(erlang, "erlang", "element")
fn ffi_element(index: Int, tup: a) -> Int

@external(erlang, "bcl_https_ffi", "monotonic_ms")
fn monotonic_ms() -> Int

fn server_port(server: a) -> Int {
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
  )
}

// ---------------------------------------------------------------------------
// 1. Pure HTTP/1.1 request formatting & PinnedBclRequest conversion coverage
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

pub fn bcl_https_from_pinned_request_preserves_all_fields_test() {
  // 1. DNS hostname with custom port & query
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(host, _timeout) {
      assert host == "rp.example.com"
      Ok(["93.184.216.34"])
    })
  let assert Ok([dns_pinned]) =
    bcl_client.prepare_pinned_requests(
      logout_uri: bcl_uri("https://rp.example.com:8443/bcl?k=v"),
      logout_token: "tok.dns.1",
      timeout_ms: 4321,
      dns: dns,
    )
  let dns_raw = bcl_https.from_pinned_request(dns_pinned)
  assert dns_raw.ip == "93.184.216.34"
  assert dns_raw.tls_server_name == "rp.example.com"
  assert dns_raw.tls_server_is_dns_name == True
  assert dns_raw.port == 8443
  assert dns_raw.path_and_query == "/bcl?k=v"
  assert dns_raw.headers
    == [
      #("host", "rp.example.com:8443"),
      #("content-type", "application/x-www-form-urlencoded"),
      #("cache-control", "no-store"),
      #("pragma", "no-cache"),
    ]
  assert dns_raw.body == "logout_token=tok.dns.1"
  assert dns_raw.timeout_ms == 4321

  let panic_dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) {
      panic as "DNS must not be called for IP literal"
    })

  // 2. Public IPv4 literal
  let assert Ok([v4_pinned]) =
    bcl_client.prepare_pinned_requests(
      logout_uri: bcl_uri("https://93.184.216.34/bcl"),
      logout_token: "tok.v4.1",
      timeout_ms: 3000,
      dns: panic_dns,
    )
  let v4_raw = bcl_https.from_pinned_request(v4_pinned)
  assert v4_raw.ip == "93.184.216.34"
  assert v4_raw.tls_server_name == "93.184.216.34"
  assert v4_raw.tls_server_is_dns_name == False
  assert v4_raw.port == 443
  assert v4_raw.path_and_query == "/bcl"
  assert v4_raw.body == "logout_token=tok.v4.1"
  assert v4_raw.timeout_ms == 3000

  // 3. Public IPv6 literal
  let assert Ok([v6_pinned]) =
    bcl_client.prepare_pinned_requests(
      logout_uri: bcl_uri("https://[2606:2800:220:1::1]:8443/logout"),
      logout_token: "tok.v6.1",
      timeout_ms: 2500,
      dns: panic_dns,
    )
  let v6_raw = bcl_https.from_pinned_request(v6_pinned)
  assert v6_raw.ip == "2606:2800:220:1:0:0:0:1"
  assert v6_raw.tls_server_name == "2606:2800:220:1:0:0:0:1"
  assert v6_raw.tls_server_is_dns_name == False
  assert v6_raw.port == 8443
  assert v6_raw.path_and_query == "/logout"
  assert v6_raw.body == "logout_token=tok.v6.1"
  assert v6_raw.timeout_ms == 2500
}

// ---------------------------------------------------------------------------
// 2. Parallel deadline-aware DNS resolution & deliver_with_budget clamping
// ---------------------------------------------------------------------------

pub fn bcl_https_parallel_dns_and_budget_clamping_test() {
  // 1. IPv4 fast + IPv6 hangs 5s -> returns IPv4 within v6_grace_ms (< 400ms).
  let t0 = monotonic_ms()
  let res_v4_wins =
    bcl_https.resolve_dual_stack_with(
      "rp.example.com",
      2000,
      80,
      500,
      fn(_, _) { Ok(["93.184.216.34"]) },
      fn(_, _) {
        process.sleep(5000)
        Error("timeout")
      },
    )
  let elapsed_v4_wins = monotonic_ms() - t0
  assert res_v4_wins == Ok(["93.184.216.34"])
  assert elapsed_v4_wins < 400

  // 2. IPv6 fast + IPv4 arrives at 180ms (> v6_grace_ms=80, < v4_grace_ms=500) -> keeps IPv4 first!
  assert bcl_https.resolve_dual_stack_with(
      "slow-v4.example.com",
      2000,
      80,
      500,
      fn(_, _) {
        process.sleep(180)
        Ok(["93.184.216.34"])
      },
      fn(_, _) { Ok(["2606:2800:220:1::1"]) },
    )
    == Ok(["93.184.216.34", "2606:2800:220:1::1"])

  // 3. IPv4 nxdomain + IPv6 fast -> returns IPv6.
  assert bcl_https.resolve_dual_stack_with(
      "v6only.example.com",
      1000,
      80,
      500,
      fn(_, _) { Error("nxdomain") },
      fn(_, _) { Ok(["2606:2800:220:1::1"]) },
    )
    == Ok(["2606:2800:220:1::1"])

  // 4. Both hang -> returns Error("timeout") within deadline, NOT nxdomain.
  let t1 = monotonic_ms()
  let res_both_hang =
    bcl_https.resolve_dual_stack_with(
      "hang.example.com",
      150,
      50,
      80,
      fn(_, _) {
        process.sleep(5000)
        Error("timeout")
      },
      fn(_, _) {
        process.sleep(5000)
        Error("timeout")
      },
    )
  assert res_both_hang == Error("timeout")
  assert monotonic_ms() - t1 < 500

  // 5. IPv4 nxdomain + IPv6 hangs -> returns Error("timeout"), NOT nxdomain.
  assert bcl_https.resolve_dual_stack_with(
      "v6hang.example.com",
      150,
      50,
      80,
      fn(_, _) { Error("nxdomain") },
      fn(_, _) {
        process.sleep(5000)
        Error("timeout")
      },
    )
    == Error("timeout")

  // 6. Dual-stack both fast -> deduplicated IPv4 then IPv6.
  assert bcl_https.resolve_dual_stack_with(
      "dual.example.com",
      1000,
      100,
      500,
      fn(_, _) { Ok(["93.184.216.34", "93.184.216.34"]) },
      fn(_, _) { Ok(["2606:2800:220:1::1", "2606:2800:220:1::1"]) },
    )
    == Ok(["93.184.216.34", "2606:2800:220:1::1"])

  // 6. deliver_with_budget clamps remaining_ms() when invoking DnsResolverPort.
  let seen_dns_timeout = process.new_subject()
  let clamping_dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_host, timeout_ms) {
      process.send(seen_dns_timeout, timeout_ms)
      Ok(["93.184.216.34"])
    })
  let ok_transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      Ok(BclHttpResponse(status: 200, headers: []))
    })
  assert bcl_client.deliver_with_budget(
      logout_uri: bcl_uri("https://rp.example.com/bcl"),
      logout_token: "tok.clamp.1",
      timeout_ms: 5000,
      dns: clamping_dns,
      transport: ok_transport,
      remaining_ms: fn() { 321 },
      is_cancelled: fn() { False },
      attempt: 1,
      rotation_seed: 0,
    )
    == bcl_client.BclDeliverySucceeded(200)
  assert process.receive(seen_dns_timeout, within: 0) == Ok(321)
}

// ---------------------------------------------------------------------------
// 3. Pure header-only response parser, 1xx skipping, and O(n) scanning
// ---------------------------------------------------------------------------

pub fn bcl_https_response_head_parser_1xx_and_large_bodies_test() {
  // 200 OK with 5000-byte body succeeds immediately without reading body.
  let r200_big =
    "HTTP/1.1 200 OK\r\nContent-Length: 5000\r\nX-Test:  hello \r\n\r\n"
    <> string.repeat("x", 5000)
  assert bcl_https.parse_response_from_chunks(byte_by_byte(r200_big))
    == Ok(
      BclHttpResponse(status: 200, headers: [
        #("content-length", "5000"),
        #("x-test", "hello"),
      ]),
    )

  // 400 with 5000-byte body returns 400 cleanly (never ResponseTooLarge).
  let r400_big =
    "HTTP/1.1 400 Bad Request\r\nContent-Length: 5000\r\n\r\n"
    <> string.repeat("e", 5000)
  assert bcl_https.parse_response_from_chunks([<<r400_big:utf8>>])
    == Ok(BclHttpResponse(status: 400, headers: [#("content-length", "5000")]))

  // 204 No Content
  let r204 = "HTTP/1.1 204 No Content\r\n\r\n"
  assert bcl_https.parse_response_from_chunks([<<r204:utf8>>])
    == Ok(BclHttpResponse(status: 204, headers: []))

  // 302 Redirect blocked immediately
  let r302 = "HTTP/1.1 302 Found\r\nLocation: https://evil.example/x\r\n\r\n"
  assert bcl_https.parse_response_from_chunks([<<r302:utf8>>])
    == Error(RedirectBlocked(302))

  // 100 + 103 Early Hints followed by 200 OK (and fragmented 1 byte at a time)
  let r103_200 =
    "HTTP/1.1 100 Continue\r\n\r\n"
    <> "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"
    <> "HTTP/1.1 200 OK\r\nRetry-After: 0\r\n\r\nignored"
  assert bcl_https.parse_response_from_chunks(byte_by_byte(r103_200))
    == Ok(BclHttpResponse(status: 200, headers: [#("retry-after", "0")]))

  // 101 Switching Protocols rejected
  assert bcl_https.parse_response_from_chunks([
      <<"HTTP/1.1 101 Switching Protocols\r\n\r\n":utf8>>,
    ])
    == Error(ProtocolError("unexpected_101_switching_protocols"))

  // 6 consecutive 103 responses rejected
  let six_103 =
    string.repeat("HTTP/1.1 103 Early Hints\r\n\r\n", 6)
    <> "HTTP/1.1 200 OK\r\n\r\n"
  assert bcl_https.parse_response_from_chunks([<<six_103:utf8>>])
    == Error(ProtocolError("too_many_1xx_responses"))

  // 429 with Retry-After preserved without needing to parse chunked body
  let r429 =
    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\nTransfer-Encoding: chunked\r\n\r\n"
  assert bcl_https.parse_response_from_chunks([<<r429:utf8>>])
    == Ok(
      BclHttpResponse(status: 429, headers: [
        #("retry-after", "45"),
        #("transfer-encoding", "chunked"),
      ]),
    )

  // obs-fold rejected
  assert bcl_https.parse_response_from_chunks([
      <<"HTTP/1.1 200 OK\r\nX-A: 1\r\n folded\r\n\r\n":utf8>>,
    ])
    == Error(ProtocolError("obs_fold_not_allowed"))

  // Header > 16 KiB rejected
  let huge_hdr =
    "HTTP/1.1 200 OK\r\nX-Huge: " <> string.repeat("a", 16_400) <> "\r\n\r\n"
  assert bcl_https.parse_response_from_chunks([<<huge_hdr:utf8>>])
    == Error(ProtocolError("response_headers_too_large"))

  // ~16 KB header fed 1 byte at a time must parse fast in O(n) (< 500ms).
  let big_ok_hdr =
    "HTTP/1.1 200 OK\r\nX-Pad: " <> string.repeat("p", 16_000) <> "\r\n\r\n"
  let t0 = monotonic_ms()
  let assert Ok(BclHttpResponse(status: 200, ..)) =
    bcl_https.parse_response_from_chunks(byte_by_byte(big_ok_hdr))
  assert monotonic_ms() - t0 < 500
}

// ---------------------------------------------------------------------------
// 4. Live local TLS 1.2/1.3 tests over 127.0.0.1:<ephemeral>
// ---------------------------------------------------------------------------

pub fn bcl_https_live_tls_dns_sni_and_ip_san_verification_test() {
  let assert Ok(#(ca_der, leaf_der, key_tuple)) =
    generate_cert_bundle("DNS:rp.example.test,IP:127.0.0.1")

  let ok_resp = <<"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok":utf8>>
  let assert Ok(srv1) = ffi_start_tls_server(leaf_der, key_tuple, ok_resp, 0)
  let port1 = server_port(srv1)
  let res1 =
    bcl_https.send_raw(
      raw_req(port1, "rp.example.test", True, "/bcl?x=1", 3000),
      [ca_der],
    )
  assert res1
    == Ok(BclHttpResponse(status: 200, headers: [#("content-length", "2")]))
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

  // IP literal SAN match -> 204 No Content and SNI disabled.
  let resp_204 = <<"HTTP/1.1 204 No Content\r\n\r\n":utf8>>
  let assert Ok(srv2) = ffi_start_tls_server(leaf_der, key_tuple, resp_204, 0)
  let res2 =
    bcl_https.send_raw(
      raw_req(server_port(srv2), "127.0.0.1", False, "/bcl", 3000),
      [ca_der],
    )
  assert res2 == Ok(BclHttpResponse(status: 204, headers: []))
  let assert Ok(#(None, _)) = ffi_await_request(srv2, 2000)
  ffi_stop_tls_server(srv2)

  // DNS SAN mismatch -> TlsVerificationFailed.
  let assert Ok(srv3) = ffi_start_tls_server(leaf_der, key_tuple, ok_resp, 0)
  let assert Error(TlsVerificationFailed(_)) =
    bcl_https.send_raw(
      raw_req(server_port(srv3), "wrong.example.test", True, "/bcl", 3000),
      [ca_der],
    )
  let _ = ffi_await_request(srv3, 1000)
  ffi_stop_tls_server(srv3)

  // Untrusted CA -> TlsVerificationFailed.
  let assert Ok(#(other_ca_der, _other_leaf, _other_key)) =
    generate_cert_bundle("DNS:rp.example.test,IP:127.0.0.1")
  let assert Ok(srv4) = ffi_start_tls_server(leaf_der, key_tuple, ok_resp, 0)
  let assert Error(TlsVerificationFailed(_)) =
    bcl_https.send_raw(
      raw_req(server_port(srv4), "rp.example.test", True, "/bcl", 3000),
      [other_ca_der],
    )
  let _ = ffi_await_request(srv4, 1000)
  ffi_stop_tls_server(srv4)

  // IP literal SAN mismatch (DNS-only cert).
  let assert Ok(#(dns_only_ca, dns_only_leaf, dns_only_key)) =
    generate_cert_bundle("DNS:rp.example.test")
  let assert Ok(srv5) =
    ffi_start_tls_server(dns_only_leaf, dns_only_key, ok_resp, 0)
  let assert Error(TlsVerificationFailed(_)) =
    bcl_https.send_raw(
      raw_req(server_port(srv5), "127.0.0.1", False, "/bcl", 3000),
      [dns_only_ca],
    )
  let _ = ffi_await_request(srv5, 1000)
  ffi_stop_tls_server(srv5)
}

pub fn bcl_https_live_tls_103_large_bodies_redirect_timeout_and_stall_test() {
  let assert Ok(#(ca_der, leaf_der, key_tuple)) =
    generate_cert_bundle("DNS:rp.example.test,IP:127.0.0.1")

  // 1. 200 with 5000-byte body succeeds (headers only).
  let body5k = string.repeat("b", 5000)
  let resp_200_big =
    bit_array.from_string(
      "HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n" <> body5k,
    )
  let assert Ok(srv1) =
    ffi_start_tls_server(leaf_der, key_tuple, resp_200_big, 0)
  assert bcl_https.send_raw(
      raw_req(server_port(srv1), "rp.example.test", True, "/bcl", 3000),
      [ca_der],
    )
    == Ok(BclHttpResponse(status: 200, headers: [#("content-length", "5000")]))
  let _ = ffi_await_request(srv1, 1000)
  ffi_stop_tls_server(srv1)

  // 2. 400 with 5000-byte body is classified as permanent failure by bcl_client.
  let resp_400_big =
    bit_array.from_string(
      "HTTP/1.1 400 Bad Request\r\nContent-Length: 5000\r\n\r\n" <> body5k,
    )
  let assert Ok(srv2) =
    ffi_start_tls_server(leaf_der, key_tuple, resp_400_big, 0)
  let port2 = server_port(srv2)
  let assert Ok(live_400) =
    bcl_https.send_raw(raw_req(port2, "rp.example.test", True, "/bcl", 3000), [
      ca_der,
    ])
  assert live_400.status == 400
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Ok(["93.184.216.34"]) })
  assert bcl_client.deliver(
      logout_uri: bcl_uri("https://rp.example.test/bcl"),
      logout_token: "tok.400.big",
      timeout_ms: 3000,
      dns: dns,
      transport: bcl_client.BclTransportPort(send_pinned_https: fn(_) {
        Ok(live_400)
      }),
    )
    == bcl_client.BclDeliveryPermanentFailure("http_400")
  let _ = ffi_await_request(srv2, 1000)
  ffi_stop_tls_server(srv2)

  // 3. 103 Early Hints followed by 200 OK over live TLS.
  let resp_103_200 = <<
    "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok":utf8,
  >>
  let assert Ok(srv3) =
    ffi_start_tls_server(leaf_der, key_tuple, resp_103_200, 0)
  assert bcl_https.send_raw(
      raw_req(server_port(srv3), "rp.example.test", True, "/bcl", 3000),
      [ca_der],
    )
    == Ok(BclHttpResponse(status: 200, headers: [#("content-length", "2")]))
  let _ = ffi_await_request(srv3, 1000)
  ffi_stop_tls_server(srv3)

  // 4. Redirect blocked (302)
  let resp_302 = <<
    "HTTP/1.1 302 Found\r\nLocation: https://other.example/bcl\r\n\r\n":utf8,
  >>
  let assert Ok(srv4) = ffi_start_tls_server(leaf_der, key_tuple, resp_302, 0)
  assert bcl_https.send_raw(
      raw_req(server_port(srv4), "rp.example.test", True, "/bcl", 3000),
      [ca_der],
    )
    == Error(RedirectBlocked(302))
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
      raw_req(server_port(srv5), "rp.example.test", True, "/bcl", 200),
      [ca_der],
    )
    == Error(TransportTimeout)
  let _ = ffi_await_request(srv5, 1500)
  ffi_stop_tls_server(srv5)

  // 6. Stalling TCP (no TLS handshake) honors single shared deadline.
  let stall_srv = ffi_start_tcp_stall_server()
  let t0 = monotonic_ms()
  assert bcl_https.send_raw(
      raw_req(server_port(stall_srv), "rp.example.test", True, "/bcl", 200),
      [ca_der],
    )
    == Error(TransportTimeout)
  assert monotonic_ms() - t0 < 450
  ffi_stop_tcp_server(stall_srv)

  // 7. Connection refused on unused loopback port
  let closed_port = unused_loopback_port()
  let assert Error(ConnectionFailed(_)) =
    bcl_https.send_raw(
      raw_req(closed_port, "rp.example.test", True, "/bcl", 1000),
      [ca_der],
    )
}

// ---------------------------------------------------------------------------
// 5. Public facade: erlang_dns_resolver & erlang_https_transport
// ---------------------------------------------------------------------------

pub fn bcl_transport_public_facade_and_ssrf_defense_test() {
  let assert Ok(_transport) = bcl_transport.erlang_https_transport()

  let assert Error("empty_ca_bundle") =
    bcl_transport.erlang_https_transport_with_der_cacerts([])

  let dns = bcl_transport.erlang_dns_resolver()
  let assert Error(_) = dns.resolve_host("", 1000)
  let assert Error(_) = dns.resolve_host("bad host", 1000)
  let assert Error("timeout") = dns.resolve_host("localhost", 0)

  let assert Error(_) =
    mikoshi_kernel.new_backchannel_logout_uri("https://localhost/bcl")

  let assert Ok(ips) = dns.resolve_host("localhost", 1000)
  assert ips != []
  let rebinding_dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Ok(ips) })
  let assert Error(bcl_client.ResolvedNonPublicIp(_)) =
    bcl_client.prepare_pinned_requests(
      logout_uri: bcl_uri("https://rebind.example.com/bcl"),
      logout_token: "tok.a.b",
      timeout_ms: 5000,
      dns: rebinding_dns,
    )
}

pub fn bcl_https_live_udp_dns_no_4_slot_starvation_and_asymmetric_v4_wait_test() {
  let dns_srv = ffi_start_mock_dns_server()
  let ns_port = server_port(dns_srv)

  // 1. Fire 8 concurrent blackhole lookups (> 4-worker inet_gethost_native pool limit).
  list.each([1, 2, 3, 4, 5, 6, 7, 8], fn(i) {
    let host = "blackhole-" <> int.to_string(i) <> ".example.test"
    let _ =
      process.spawn_unlinked(fn() {
        let _ =
          bcl_https.resolve_host_with_nameserver(
            host,
            2000,
            "127.0.0.1",
            ns_port,
          )
        Nil
      })
    Nil
  })
  process.sleep(30)

  // Unrelated healthy RP must still resolve immediately without waiting for blackholes.
  let t0 = monotonic_ms()
  assert bcl_https.resolve_host_with_nameserver(
      "healthy.example.test",
      1000,
      "127.0.0.1",
      ns_port,
    )
    == Ok(["93.184.216.34"])
  assert monotonic_ms() - t0 < 300

  // 2. IPv4 replies immediately while AAAA is dropped -> returns IPv4 within v6 grace window.
  let t1 = monotonic_ms()
  assert bcl_https.resolve_host_with_nameserver(
      "v4only-drop-v6.example.test",
      2000,
      "127.0.0.1",
      ns_port,
    )
    == Ok(["93.184.216.34"])
  assert monotonic_ms() - t1 < 400

  // 3. IPv6 replies immediately while IPv4 replies 220ms later -> keeps IPv4 (ordered first)!
  assert bcl_https.resolve_host_with_nameserver(
      "slow-v4.example.test",
      2000,
      "127.0.0.1",
      ns_port,
    )
    == Ok(["93.184.216.34", "2606:2800:220:1::1"])

  ffi_stop_mock_dns_server(dns_srv)
}

pub fn bcl_https_live_udp_dns_waits_for_answers_slower_than_one_second_test() {
  let dns_srv = ffi_start_mock_dns_server()

  // An uncached recursive lookup can take over a second. It must not fail while
  // most of the delivery deadline is still left.
  assert bcl_https.resolve_host_with_nameserver(
      "slow-recursive.example.test",
      5000,
      "127.0.0.1",
      server_port(dns_srv),
    )
    == Ok(["93.184.216.34"])

  ffi_stop_mock_dns_server(dns_srv)
}
