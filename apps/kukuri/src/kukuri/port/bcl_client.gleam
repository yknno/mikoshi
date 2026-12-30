import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import mikoshi_kernel.{type BackChannelLogoutUri, type PublicIpAddress}

pub const max_resolved_ips = 8

pub const default_timeout_ms = 5000

pub const default_max_response_bytes = 4096

const max_retry_after_seconds = 86_400

/// DNS resolution port injected into outbound Back-Channel Logout delivery.
/// All returned IP strings are validated against `mikoshi_kernel.parse_public_ip`
/// before any network connection is attempted (R-15).
pub type DnsResolverPort {
  DnsResolverPort(resolve_host: fn(String, Int) -> Result(List(String), String))
}

/// An immutable, pre-validated outbound HTTPS request pinned to a single
/// globally routable `PublicIpAddress` with redirects unconditionally disabled.
pub opaque type PinnedBclRequest {
  PinnedBclRequest(
    pinned_ip: PublicIpAddress,
    tls_server_name: String,
    tls_server_is_dns_name: Bool,
    port: Int,
    path_and_query: String,
    host_header: String,
    headers: List(#(String, String)),
    body: String,
    timeout_ms: Int,
    max_response_bytes: Int,
  )
}

pub fn pinned_ip(req: PinnedBclRequest) -> PublicIpAddress {
  req.pinned_ip
}

pub fn tls_server_name(req: PinnedBclRequest) -> String {
  req.tls_server_name
}

pub fn tls_server_is_dns_name(req: PinnedBclRequest) -> Bool {
  req.tls_server_is_dns_name
}

pub fn request_port(req: PinnedBclRequest) -> Int {
  req.port
}

pub fn request_path_and_query(req: PinnedBclRequest) -> String {
  req.path_and_query
}

pub fn request_host_header(req: PinnedBclRequest) -> String {
  req.host_header
}

pub fn request_headers(req: PinnedBclRequest) -> List(#(String, String)) {
  req.headers
}

pub fn request_body(req: PinnedBclRequest) -> String {
  req.body
}

pub fn request_timeout_ms(req: PinnedBclRequest) -> Int {
  req.timeout_ms
}

pub fn request_max_response_bytes(req: PinnedBclRequest) -> Int {
  req.max_response_bytes
}

/// Back-Channel Logout delivery NEVER follows HTTP redirects (R-15).
pub fn request_follow_redirects(_req: PinnedBclRequest) -> Bool {
  False
}

pub type BclHttpResponse {
  BclHttpResponse(
    status: Int,
    headers: List(#(String, String)),
    body_bytes: Int,
  )
}

pub type BclTransportError {
  TransportTimeout
  TlsVerificationFailed(String)
  ConnectionFailed(String)
  ResponseTooLarge
  RedirectBlocked(Int)
  ProtocolError(String)
}

/// Outbound HTTPS transport port that must connect directly to `pinned_ip(req)`
/// while verifying the TLS certificate against `tls_server_name(req)` and never
/// following redirects.
pub type BclTransportPort {
  BclTransportPort(
    send_pinned_https: fn(PinnedBclRequest) ->
      Result(BclHttpResponse, BclTransportError),
  )
}

pub type BclPrepareError {
  InvalidLogoutUri
  InvalidLimits
  EmptyLogoutToken
  DnsResolutionFailed(String)
  EmptyDnsResult
  TooManyDnsAddresses(Int)
  ResolvedInvalidIp(String)
  ResolvedNonPublicIp(String)
}

pub type BclDeliveryOutcome {
  BclDeliverySucceeded(status: Int)
  BclDeliveryCancelled(reason: String)
  BclDeliveryRetryable(reason: String, retry_after_seconds: Option(Int))
  BclDeliveryPermanentFailure(reason: String)
}

/// Resolves `logout_uri`'s host (unless it is already a public IP literal),
/// verifies every single returned address is globally routable (rejecting the
/// entire resolution if any record is invalid or non-public to defeat DNS
/// rebinding / split-horizon SSRF), and returns IP-pinned POST requests.
pub fn prepare_pinned_requests(
  logout_uri logout_uri: BackChannelLogoutUri,
  logout_token logout_token: String,
  timeout_ms timeout_ms: Int,
  max_response_bytes max_response_bytes: Int,
  dns dns: DnsResolverPort,
) -> Result(List(PinnedBclRequest), BclPrepareError) {
  use _ <- result.try(case is_valid_token(logout_token) {
    True -> Ok(Nil)
    False -> Error(EmptyLogoutToken)
  })
  use _ <- result.try(case timeout_ms > 0 && max_response_bytes > 0 {
    True -> Ok(Nil)
    False -> Error(InvalidLimits)
  })
  let raw_uri = mikoshi_kernel.backchannel_logout_uri_to_string(logout_uri)
  use parsed <- result.try(
    uri.parse(raw_uri) |> result.replace_error(InvalidLogoutUri),
  )
  use #(host, port) <- result.try(
    case
      parsed.scheme,
      parsed.userinfo,
      parsed.fragment,
      parsed.host,
      parsed.port
    {
      Some("https"), None, None, Some(h), Some(p)
        if h != "" && p >= 1 && p <= 65_535
      -> Ok(#(h, p))
      Some("https"), None, None, Some(h), None if h != "" -> Ok(#(h, 443))
      _, _, _, _, _ -> Error(InvalidLogoutUri)
    },
  )
  use #(pinned_ips, tls_name, tls_is_dns, host_base) <- result.try(
    resolve_and_validate_target(host, timeout_ms, dns),
  )
  let path_base = case parsed.path {
    "" -> "/"
    other -> other
  }
  let path_and_query = case parsed.query {
    None -> path_base
    Some(q) -> path_base <> "?" <> q
  }
  let host_header = case port {
    443 -> host_base
    p -> host_base <> ":" <> int.to_string(p)
  }
  let body = "logout_token=" <> uri.percent_encode(logout_token)
  let headers = [
    #("host", host_header),
    #("content-type", "application/x-www-form-urlencoded"),
    #("cache-control", "no-store"),
    #("pragma", "no-cache"),
  ]
  Ok(
    list.map(pinned_ips, fn(ip) {
      PinnedBclRequest(
        pinned_ip: ip,
        tls_server_name: tls_name,
        tls_server_is_dns_name: tls_is_dns,
        port: port,
        path_and_query: path_and_query,
        host_header: host_header,
        headers: headers,
        body: body,
        timeout_ms: timeout_ms,
        max_response_bytes: max_response_bytes,
      )
    }),
  )
}

const max_logout_token_bytes = 8192

fn is_valid_token(token: String) -> Bool {
  let bytes = <<token:utf8>>
  let size = bit_array.byte_size(bytes)
  size > 0 && size <= max_logout_token_bytes && is_non_ws_vchar_bytes(bytes)
}

fn is_non_ws_vchar_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> if b >= 0x21 && b <= 0x7E -> is_non_ws_vchar_bytes(rest)
    _ -> False
  }
}

fn resolve_and_validate_target(
  host: String,
  timeout_ms: Int,
  dns: DnsResolverPort,
) -> Result(#(List(PublicIpAddress), String, Bool, String), BclPrepareError) {
  case mikoshi_kernel.parse_public_ip(host) {
    Ok(ip) -> {
      let plain = mikoshi_kernel.public_ip_to_string(ip)
      let uri_host = mikoshi_kernel.public_ip_to_uri_host(ip)
      Ok(#([ip], plain, False, uri_host))
    }
    Error(mikoshi_kernel.NonPublicIpAddress) -> Error(ResolvedNonPublicIp(host))
    Error(mikoshi_kernel.InvalidIpAddress) ->
      case string.starts_with(host, "[") || string.contains(host, ":") {
        True -> Error(InvalidLogoutUri)
        False -> {
          let lower = string.lowercase(host)
          use raw_ips <- result.try(
            dns.resolve_host(lower, timeout_ms)
            |> result.map_error(DnsResolutionFailed),
          )
          use _ <- result.try(case raw_ips {
            [] -> Error(EmptyDnsResult)
            _ -> Ok(Nil)
          })
          let count = list.length(raw_ips)
          use _ <- result.try(case count <= max_resolved_ips {
            True -> Ok(Nil)
            False -> Error(TooManyDnsAddresses(count))
          })
          use validated_rev <- result.try(
            list.try_fold(raw_ips, [], fn(acc, raw_ip) {
              case mikoshi_kernel.parse_public_ip(raw_ip) {
                Ok(ip) ->
                  case list.contains(acc, ip) {
                    True -> Ok(acc)
                    False -> Ok([ip, ..acc])
                  }
                Error(mikoshi_kernel.InvalidIpAddress) ->
                  Error(ResolvedInvalidIp(raw_ip))
                Error(mikoshi_kernel.NonPublicIpAddress) ->
                  Error(ResolvedNonPublicIp(raw_ip))
              }
            }),
          )
          // Resolvers may shuffle answers; a stable order (IPv4 first) is what
          // lets successive attempts walk through every address.
          let #(v6, v4) =
            validated_rev
            |> list.sort(fn(a, b) {
              string.compare(
                mikoshi_kernel.public_ip_to_string(a),
                mikoshi_kernel.public_ip_to_string(b),
              )
            })
            |> list.partition(mikoshi_kernel.public_ip_is_ipv6)
          let ordered = list.append(v4, v6)
          Ok(#(ordered, lower, True, lower))
        }
      }
  }
}

/// Executes an R-15 SSRF-safe Back-Channel Logout delivery attempt, failing
/// over across pre-validated pinned IPs on connection errors without ever
/// re-resolving DNS or following redirects. A timeout ends the attempt.
pub fn deliver(
  logout_uri logout_uri: BackChannelLogoutUri,
  logout_token logout_token: String,
  timeout_ms timeout_ms: Int,
  max_response_bytes max_response_bytes: Int,
  dns dns: DnsResolverPort,
  transport transport: BclTransportPort,
) -> BclDeliveryOutcome {
  deliver_with_budget(
    logout_uri: logout_uri,
    logout_token: logout_token,
    timeout_ms: timeout_ms,
    max_response_bytes: max_response_bytes,
    dns: dns,
    transport: transport,
    remaining_ms: fn() { timeout_ms },
    is_cancelled: fn() { False },
    attempt: 1,
    rotation_seed: 0,
  )
}

/// Budget- and cancellation-aware variant of `deliver` that clamps each
/// pinned-IP request timeout to `remaining_ms()` and stops failover cleanly
/// once cancelled or out of budget.
///
/// `attempt` (1-based) and `rotation_seed` (e.g. `job_id - 1`) pick the IP order.
/// A timeout ends an attempt, so on dual-stack hosts IPv4 goes first: networks
/// that silently drop IPv6 must not cost an attempt. Every third attempt puts
/// IPv6 first instead, so an RP reachable only over IPv6 is still delivered to.
pub fn deliver_with_budget(
  logout_uri logout_uri: BackChannelLogoutUri,
  logout_token logout_token: String,
  timeout_ms timeout_ms: Int,
  max_response_bytes max_response_bytes: Int,
  dns dns: DnsResolverPort,
  transport transport: BclTransportPort,
  remaining_ms remaining_ms: fn() -> Int,
  is_cancelled is_cancelled: fn() -> Bool,
  attempt attempt: Int,
  rotation_seed rotation_seed: Int,
) -> BclDeliveryOutcome {
  let rem = remaining_ms()
  case is_cancelled() || rem <= 0 {
    True -> BclDeliveryCancelled("delivery_cancelled_or_deadline_expired")
    False ->
      case
        prepare_pinned_requests(
          logout_uri: logout_uri,
          logout_token: logout_token,
          timeout_ms: int.min(timeout_ms, rem),
          max_response_bytes: max_response_bytes,
          dns: dns,
        )
      {
        Error(InvalidLogoutUri) ->
          BclDeliveryPermanentFailure("invalid_logout_uri")
        Error(InvalidLimits) ->
          BclDeliveryPermanentFailure("invalid_bcl_limits")
        Error(EmptyLogoutToken) ->
          BclDeliveryPermanentFailure("empty_logout_token")
        Error(DnsResolutionFailed(msg)) ->
          BclDeliveryRetryable(
            "dns_resolution_failed: " <> sanitize_reason_detail(msg),
            None,
          )
        Error(EmptyDnsResult) -> BclDeliveryRetryable("dns_empty_result", None)
        Error(TooManyDnsAddresses(n)) ->
          BclDeliveryRetryable(
            "dns_too_many_addresses_" <> int.to_string(n),
            None,
          )
        Error(ResolvedInvalidIp(raw)) ->
          BclDeliveryRetryable(
            "dns_invalid_ip: " <> sanitize_reason_detail(raw),
            None,
          )
        Error(ResolvedNonPublicIp(raw)) ->
          BclDeliveryRetryable(
            "ssrf_blocked_non_public_ip: " <> sanitize_reason_detail(raw),
            None,
          )
        Ok(requests) ->
          attempt_pinned_requests(
            order_for_attempt(requests, rotation_seed, attempt),
            transport,
            remaining_ms,
            is_cancelled,
          )
      }
  }
}

fn order_for_attempt(
  requests: List(PinnedBclRequest),
  rotation_seed: Int,
  attempt: Int,
) -> List(PinnedBclRequest) {
  let att = int.max(attempt, 1)
  let #(v6, v4) =
    list.partition(requests, fn(req) {
      mikoshi_kernel.public_ip_is_ipv6(req.pinned_ip)
    })
  let v6_leads = att / 3
  case v4, v6 {
    [], only | only, [] -> walk_from_seed(only, rotation_seed, att)
    _, _ if att % 3 == 0 ->
      list.append(
        walk_from_seed(v6, rotation_seed, v6_leads),
        walk_from_seed(v4, rotation_seed, att),
      )
    _, _ ->
      list.append(
        walk_from_seed(v4, rotation_seed, att - v6_leads),
        walk_from_seed(v6, rotation_seed, att),
      )
  }
}

/// Odd attempts walk forward from `seed + k`, even attempts walk backward from
/// `seed - k`, so a fast RST followed by a blackholed IP still reaches a healthy
/// IP on attempt 2 while spreading attempt 1 traffic across all addresses.
fn walk_from_seed(items: List(a), rotation_seed: Int, attempt: Int) -> List(a) {
  let att = int.max(attempt, 1)
  let seed = int.max(rotation_seed, 0)
  case att % 2 == 1 {
    True -> rotate(items, seed + { att - 1 } / 2)
    False -> list.reverse(rotate(items, seed - { att - 2 } / 2))
  }
}

fn rotate(items: List(a), by: Int) -> List(a) {
  let len = list.length(items)
  case len <= 1 {
    True -> items
    False -> {
      let offset = int.modulo(by, len) |> result.unwrap(0)
      let #(front, back) = list.split(items, offset)
      list.append(back, front)
    }
  }
}

fn attempt_pinned_requests(
  requests: List(PinnedBclRequest),
  transport: BclTransportPort,
  remaining_ms: fn() -> Int,
  is_cancelled: fn() -> Bool,
) -> BclDeliveryOutcome {
  case requests {
    [] -> BclDeliveryRetryable("no_pinned_addresses", None)
    [req, ..rest] -> {
      let rem = remaining_ms()
      case is_cancelled() || rem <= 0 {
        True -> BclDeliveryCancelled("delivery_cancelled_or_deadline_expired")
        False -> {
          let bounded_req =
            PinnedBclRequest(..req, timeout_ms: int.min(req.timeout_ms, rem))
          case transport.send_pinned_https(bounded_req) {
            Ok(resp) -> classify_response(resp, bounded_req.max_response_bytes)
            Error(RedirectBlocked(code)) ->
              BclDeliveryPermanentFailure(
                "redirect_blocked_http_" <> int.to_string(code),
              )
            Error(ResponseTooLarge) ->
              BclDeliveryRetryable("response_too_large", None)
            Error(ConnectionFailed(msg)) ->
              case rest {
                [] ->
                  BclDeliveryRetryable(
                    "connection_failed: " <> sanitize_reason_detail(msg),
                    None,
                  )
                _ ->
                  attempt_pinned_requests(
                    rest,
                    transport,
                    remaining_ms,
                    is_cancelled,
                  )
              }
            Error(TransportTimeout) ->
              BclDeliveryRetryable("transport_timeout", None)
            Error(TlsVerificationFailed(msg)) ->
              BclDeliveryRetryable(
                "tls_verification_failed: " <> sanitize_reason_detail(msg),
                None,
              )
            Error(ProtocolError(msg)) ->
              BclDeliveryRetryable(
                "protocol_error: " <> sanitize_reason_detail(msg),
                None,
              )
          }
        }
      }
    }
  }
}

fn classify_response(
  resp: BclHttpResponse,
  max_response_bytes: Int,
) -> BclDeliveryOutcome {
  case resp.body_bytes < 0 || resp.body_bytes > max_response_bytes {
    True -> BclDeliveryRetryable("response_too_large", None)
    False ->
      case resp.status {
        200 | 204 -> BclDeliverySucceeded(resp.status)
        s if s >= 300 && s <= 399 ->
          BclDeliveryPermanentFailure(
            "redirect_not_allowed_http_" <> int.to_string(s),
          )
        408 | 429 | 503 ->
          BclDeliveryRetryable(
            "http_" <> int.to_string(resp.status),
            parse_retry_after_seconds(resp.headers),
          )
        501 -> BclDeliveryPermanentFailure("http_501")
        s if s >= 400 && s <= 499 ->
          BclDeliveryPermanentFailure("http_" <> int.to_string(s))
        s if s >= 500 && s <= 599 ->
          BclDeliveryRetryable("http_" <> int.to_string(s), None)
        s ->
          BclDeliveryPermanentFailure(
            "invalid_http_status_" <> int.to_string(s),
          )
      }
  }
}

fn parse_retry_after_seconds(headers: List(#(String, String))) -> Option(Int) {
  let matches =
    list.filter(headers, fn(h) { string.lowercase(h.0) == "retry-after" })
  case matches {
    [#(_, raw)] -> {
      let trimmed = string.trim(raw)
      case trimmed != "" && is_ascii_digits(<<trimmed:utf8>>) {
        False -> None
        True ->
          case int.parse(trimmed) {
            Ok(seconds) if seconds > 0 ->
              Some(int.min(seconds, max_retry_after_seconds))
            _ -> None
          }
      }
    }
    [] | [_, _, ..] -> None
  }
}

const max_reason_detail_bytes = 256

fn sanitize_reason_detail(raw: String) -> String {
  let cleaned =
    string.to_utf_codepoints(raw)
    |> list.filter_map(fn(cp) {
      let code = string.utf_codepoint_to_int(cp)
      case code {
        0x09 | 0x0A | 0x0D -> Ok(" ")
        c if c <= 0x1F || c == 0x7F || { c >= 0x80 && c <= 0x9F } -> Error(Nil)
        _ -> Ok(string.from_utf_codepoints([cp]))
      }
    })
    |> string.join("")
    |> string.trim
  let truncated =
    string.to_graphemes(cleaned)
    |> take_graphemes_within_bytes(max_reason_detail_bytes, 0, [])
    |> list.reverse
    |> string.join("")
  case truncated {
    "" -> "unknown"
    other -> other
  }
}

fn take_graphemes_within_bytes(
  graphemes: List(String),
  max_bytes: Int,
  used: Int,
  acc: List(String),
) -> List(String) {
  case graphemes {
    [] -> acc
    [g, ..rest] -> {
      let g_bytes = bit_array.byte_size(<<g:utf8>>)
      case used + g_bytes <= max_bytes {
        True ->
          take_graphemes_within_bytes(rest, max_bytes, used + g_bytes, [
            g,
            ..acc
          ])
        False -> acc
      }
    }
  }
}

fn is_ascii_digits(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> if b >= 0x30 && b <= 0x39 -> is_ascii_digits(rest)
    _ -> False
  }
}

pub fn prepare_error_to_string(err: BclPrepareError) -> String {
  case err {
    InvalidLogoutUri -> "invalid_logout_uri"
    InvalidLimits -> "invalid_bcl_limits"
    EmptyLogoutToken -> "empty_logout_token"
    DnsResolutionFailed(msg) ->
      "dns_resolution_failed: " <> sanitize_reason_detail(msg)
    EmptyDnsResult -> "dns_empty_result"
    TooManyDnsAddresses(n) -> "dns_too_many_addresses_" <> int.to_string(n)
    ResolvedInvalidIp(raw) -> "dns_invalid_ip: " <> sanitize_reason_detail(raw)
    ResolvedNonPublicIp(raw) ->
      "ssrf_blocked_non_public_ip: " <> sanitize_reason_detail(raw)
  }
}

pub fn byte_size_utf8(value: String) -> Int {
  bit_array.byte_size(<<value:utf8>>)
}
