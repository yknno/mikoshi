import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/order.{type Order}
import gleam/result
import gleam/string
import gleam/uri.{type Uri}

const sha256_byte_length = 32

const sha256_hex_length = 64

/// Validation errors returned when constructing kernel value objects.
pub type KernelError {
  EmptyIdentifier(field: String)
  InvalidScope(reason: String)
  InvalidIssuerUri(reason: String)
  InvalidResourceUri(reason: String)
  InvalidRedirectUri(reason: String)
  InvalidBackChannelLogoutUri(reason: String)
  NegativeTimestamp(seconds: Int)
  InvalidTokenHashLength(expected_bytes: Int, actual_bytes: Int)
  InvalidTokenHashHex
}

pub opaque type Subject {
  Subject(String)
}

pub opaque type ClientId {
  ClientId(String)
}

pub opaque type AuthFlowId {
  AuthFlowId(String)
}

pub opaque type SessionId {
  SessionId(String)
}

pub opaque type GrantId {
  GrantId(String)
}

pub opaque type RefreshTokenId {
  RefreshTokenId(String)
}

pub opaque type LoginAttemptId {
  LoginAttemptId(String)
}

pub opaque type OnboardingTicketId {
  OnboardingTicketId(String)
}

pub opaque type KeyId {
  KeyId(String)
}

pub opaque type Scope {
  Scope(String)
}

pub opaque type IssuerUri {
  IssuerUri(String)
}

pub opaque type ResourceUri {
  ResourceUri(String)
}

pub opaque type RedirectUri {
  RedirectUri(String)
}

pub opaque type BackChannelLogoutUri {
  BackChannelLogoutUri(String)
}

pub opaque type Timestamp {
  Timestamp(unix_seconds: Int)
}

pub opaque type TokenHash {
  TokenHash(bytes: BitArray)
}

/// A parsed, verified globally routable (public) IPv4 or IPv6 address used to
/// pin outbound Back-Channel Logout connections against DNS rebinding (R-15).
pub opaque type PublicIpAddress {
  PublicIpv4(Int, Int, Int, Int)
  PublicIpv6(Int, Int, Int, Int, Int, Int, Int, Int)
}

pub type PublicIpError {
  InvalidIpAddress
  NonPublicIpAddress
}

pub fn new_subject(value: String) -> Result(Subject, KernelError) {
  validate_identifier("subject", value) |> result.map(Subject)
}

pub fn subject_to_string(subject: Subject) -> String {
  let Subject(value) = subject
  value
}

pub fn new_client_id(value: String) -> Result(ClientId, KernelError) {
  validate_identifier("client_id", value) |> result.map(ClientId)
}

pub fn client_id_to_string(client_id: ClientId) -> String {
  let ClientId(value) = client_id
  value
}

pub fn new_auth_flow_id(value: String) -> Result(AuthFlowId, KernelError) {
  validate_identifier("auth_flow_id", value) |> result.map(AuthFlowId)
}

pub fn auth_flow_id_to_string(auth_flow_id: AuthFlowId) -> String {
  let AuthFlowId(value) = auth_flow_id
  value
}

pub fn new_session_id(value: String) -> Result(SessionId, KernelError) {
  validate_identifier("session_id", value) |> result.map(SessionId)
}

pub fn session_id_to_string(session_id: SessionId) -> String {
  let SessionId(value) = session_id
  value
}

pub fn new_grant_id(value: String) -> Result(GrantId, KernelError) {
  validate_identifier("grant_id", value) |> result.map(GrantId)
}

pub fn grant_id_to_string(grant_id: GrantId) -> String {
  let GrantId(value) = grant_id
  value
}

pub fn new_refresh_token_id(
  value: String,
) -> Result(RefreshTokenId, KernelError) {
  validate_identifier("refresh_token_id", value) |> result.map(RefreshTokenId)
}

pub fn refresh_token_id_to_string(refresh_token_id: RefreshTokenId) -> String {
  let RefreshTokenId(value) = refresh_token_id
  value
}

pub fn new_login_attempt_id(
  value: String,
) -> Result(LoginAttemptId, KernelError) {
  validate_identifier("login_attempt_id", value) |> result.map(LoginAttemptId)
}

pub fn login_attempt_id_to_string(login_attempt_id: LoginAttemptId) -> String {
  let LoginAttemptId(value) = login_attempt_id
  value
}

pub fn new_onboarding_ticket_id(
  value: String,
) -> Result(OnboardingTicketId, KernelError) {
  validate_identifier("onboarding_ticket_id", value)
  |> result.map(OnboardingTicketId)
}

pub fn onboarding_ticket_id_to_string(
  onboarding_ticket_id: OnboardingTicketId,
) -> String {
  let OnboardingTicketId(value) = onboarding_ticket_id
  value
}

pub fn new_key_id(value: String) -> Result(KeyId, KernelError) {
  validate_identifier("key_id", value) |> result.map(KeyId)
}

pub fn key_id_to_string(key_id: KeyId) -> String {
  let KeyId(value) = key_id
  value
}

/// Validates a single RFC 6749 §3.3 scope token (`NQCHAR`):
/// non-empty and every character in `%x21 / %x23-5B / %x5D-7E`
/// (rejects whitespace, `"`, `\`, control chars, and non-ASCII).
pub fn new_scope(value: String) -> Result(Scope, KernelError) {
  case value != "" && is_rfc6749_nqchars(value) {
    True -> Ok(Scope(value))
    False ->
      Error(InvalidScope(
        "must be non-empty RFC 6749 NQCHAR without whitespace, quotes, or backslash",
      ))
  }
}

pub fn scope_to_string(scope: Scope) -> String {
  let Scope(value) = scope
  value
}

pub fn scope_compare(a: Scope, b: Scope) -> Order {
  string.compare(scope_to_string(a), scope_to_string(b))
}

pub fn is_openid_scope(scope: Scope) -> Bool {
  scope_to_string(scope) == "openid"
}

pub fn is_identity_scope(scope: Scope) -> Bool {
  case scope_to_string(scope) {
    "openid" | "profile" | "email" | "address" | "phone" -> True
    _ -> False
  }
}

pub fn is_offline_access_scope(scope: Scope) -> Bool {
  scope_to_string(scope) == "offline_access"
}

pub fn is_api_scope(scope: Scope) -> Bool {
  !is_identity_scope(scope) && !is_offline_access_scope(scope)
}

pub fn has_api_scope(scopes: List(Scope)) -> Bool {
  list.any(scopes, is_api_scope)
}

/// Validates an RFC 8414 §2 issuer identifier URI:
/// - must use `https://`
/// - must have a valid non-empty host authority
/// - must not contain userinfo, query, fragment, whitespace, or control chars
pub fn new_issuer_uri(value: String) -> Result(IssuerUri, KernelError) {
  use parsed <- result.try(parse_clean_uri(value, InvalidIssuerUri))
  case parsed.scheme, parsed.query {
    Some("https"), None -> {
      use _ <- result.try(require_valid_host(parsed.host, InvalidIssuerUri))
      Ok(IssuerUri(value))
    }
    Some("https"), Some(_) ->
      Error(InvalidIssuerUri("must not contain a query component"))
    _, _ -> Error(InvalidIssuerUri("must use https scheme"))
  }
}

pub fn issuer_uri_to_string(issuer_uri: IssuerUri) -> String {
  let IssuerUri(value) = issuer_uri
  value
}

/// Safely views a validated `IssuerUri` as a self-`ResourceUri`.
pub fn issuer_uri_to_resource_uri(issuer_uri: IssuerUri) -> ResourceUri {
  let IssuerUri(value) = issuer_uri
  ResourceUri(value)
}

/// Strictly verifies that an HTTP `Origin` header matches the issuer's HTTPS
/// scheme, lowercased host, and normalized port (defaulting `Some(443)` to `None`).
pub fn issuer_origin_matches(issuer: IssuerUri, origin_header: String) -> Bool {
  case
    origin_header == ""
    || string.trim(origin_header) != origin_header
    || string.ends_with(origin_header, "/")
    || bit_array.byte_size(<<origin_header:utf8>>) > 512
  {
    True -> False
    False ->
      case
        parse_clean_uri(issuer_uri_to_string(issuer), InvalidIssuerUri),
        parse_clean_uri(origin_header, InvalidIssuerUri)
      {
        Ok(iss), Ok(orig) ->
          case
            orig.scheme,
            orig.path,
            orig.query,
            require_valid_host(orig.host, InvalidIssuerUri),
            iss.host,
            orig.host
          {
            Some("https"), "", None, Ok(_), Some(iss_host), Some(orig_host) -> {
              let normalize_port = fn(p) {
                case p {
                  Some(443) -> None
                  other -> other
                }
              }
              string.lowercase(iss_host) == string.lowercase(orig_host)
              && normalize_port(iss.port) == normalize_port(orig.port)
            }
            _, _, _, _, _, _ -> False
          }
        _, _ -> False
      }
  }
}

/// Validates an RFC 8707 §2 resource indicator URI:
/// - must use `https://`
/// - must have a valid non-empty host authority
/// - must not contain userinfo, fragment, whitespace, or control chars
pub fn new_resource_uri(value: String) -> Result(ResourceUri, KernelError) {
  use parsed <- result.try(parse_clean_uri(value, InvalidResourceUri))
  case parsed.scheme {
    Some("https") -> {
      use _ <- result.try(require_valid_host(parsed.host, InvalidResourceUri))
      Ok(ResourceUri(value))
    }
    _ -> Error(InvalidResourceUri("must use https scheme"))
  }
}

pub fn resource_uri_to_string(resource_uri: ResourceUri) -> String {
  let ResourceUri(value) = resource_uri
  value
}

pub fn resource_uri_compare(a: ResourceUri, b: ResourceUri) -> Order {
  string.compare(resource_uri_to_string(a), resource_uri_to_string(b))
}

/// Validates an OAuth 2.0 redirect URI (RFC 6749 §3.1.2 + RFC 8252 §7.1/§7.3):
/// - `https://` with valid non-empty host
/// - `http://` only for loopback hosts (`localhost`, `127.0.0.1`, `::1`, `[::1]`)
/// - reverse-DNS custom schemes for native apps (e.g. `com.example.app:/oauth/cb`)
/// - must not contain userinfo, fragment, whitespace, or control chars
pub fn new_redirect_uri(value: String) -> Result(RedirectUri, KernelError) {
  use parsed <- result.try(parse_clean_uri(value, InvalidRedirectUri))
  case parsed.scheme {
    Some("https") -> {
      use _ <- result.try(require_valid_host(parsed.host, InvalidRedirectUri))
      Ok(RedirectUri(value))
    }
    Some("http") -> {
      use host <- result.try(require_valid_host(parsed.host, InvalidRedirectUri))
      case is_redirect_loopback_host(host) {
        True -> Ok(RedirectUri(value))
        False ->
          Error(InvalidRedirectUri(
            "http scheme is allowed only for loopback hosts",
          ))
      }
    }
    Some(custom) ->
      case is_native_reverse_dns_scheme(custom) {
        False ->
          Error(InvalidRedirectUri(
            "must use https, loopback http, or reverse-DNS custom scheme",
          ))
        True ->
          case parsed.host {
            Some(_) -> {
              use _ <- result.try(require_valid_host(
                parsed.host,
                InvalidRedirectUri,
              ))
              Ok(RedirectUri(value))
            }
            None ->
              case string.starts_with(parsed.path, "/") {
                True -> Ok(RedirectUri(value))
                False ->
                  Error(InvalidRedirectUri(
                    "native redirect URI path must start with /",
                  ))
              }
          }
      }
    None -> Error(InvalidRedirectUri("must include a scheme"))
  }
}

pub fn redirect_uri_to_string(redirect_uri: RedirectUri) -> String {
  let RedirectUri(value) = redirect_uri
  value
}

/// Checks whether a presented redirect URI matches a registered redirect URI.
/// Supports RFC 8252 §7.3 dynamic ports for loopback IP literals (`127.0.0.1`,
/// `::1`/`[::1]`) and for `localhost` when no port was registered.
pub fn redirect_uri_matches_registered(
  registered: RedirectUri,
  presented: RedirectUri,
) -> Bool {
  case registered == presented {
    True -> True
    False ->
      case
        uri.parse(redirect_uri_to_string(registered)),
        uri.parse(redirect_uri_to_string(presented))
      {
        Ok(reg), Ok(pres) ->
          case reg.scheme, pres.scheme, reg.host, pres.host {
            Some("http"), Some("http"), Some(h1), Some(h2) -> {
              let lower_h1 = string.lowercase(h1)
              let lower_h2 = string.lowercase(h2)
              let same_loopback_host =
                is_redirect_loopback_host(lower_h1)
                && {
                  lower_h1 == lower_h2
                  || {
                    is_redirect_loopback_ip(lower_h1)
                    && is_redirect_loopback_ip(lower_h2)
                    && parse_ipv6(lower_h1) == parse_ipv6(lower_h2)
                    && result.is_ok(parse_ipv6(lower_h1))
                  }
                }
              let same_target =
                same_loopback_host
                && reg.path == pres.path
                && reg.query == pres.query
              let port_allowed =
                reg.port == pres.port
                || is_redirect_loopback_ip(lower_h1)
                || { lower_h1 == "localhost" && reg.port == None }
              same_target && port_allowed
            }
            _, _, _, _ -> False
          }
        _, _ -> False
      }
  }
}

/// Validates an OpenID Connect Back-Channel Logout URI:
/// - must use `https://`
/// - must have a valid non-empty public host authority (rejects loopback, private,
///   link-local, metadata, multicast, reserved, and `.localhost`/`.invalid` hosts)
/// - must not contain userinfo, fragment, whitespace, or control chars
pub fn new_backchannel_logout_uri(
  value: String,
) -> Result(BackChannelLogoutUri, KernelError) {
  use parsed <- result.try(parse_clean_uri(value, InvalidBackChannelLogoutUri))
  case parsed.scheme {
    Some("https") -> {
      use host <- result.try(require_valid_host(
        parsed.host,
        InvalidBackChannelLogoutUri,
      ))
      case is_disallowed_bcl_host(host) {
        False -> Ok(BackChannelLogoutUri(value))
        True ->
          Error(InvalidBackChannelLogoutUri("must include a valid public host"))
      }
    }
    _ -> Error(InvalidBackChannelLogoutUri("must use https scheme"))
  }
}

pub fn backchannel_logout_uri_to_string(
  logout_uri: BackChannelLogoutUri,
) -> String {
  let BackChannelLogoutUri(value) = logout_uri
  value
}

pub fn timestamp_from_unix_seconds(
  seconds: Int,
) -> Result(Timestamp, KernelError) {
  case seconds >= 0 {
    True -> Ok(Timestamp(unix_seconds: seconds))
    False -> Error(NegativeTimestamp(seconds))
  }
}

pub fn timestamp_to_unix_seconds(timestamp: Timestamp) -> Int {
  timestamp.unix_seconds
}

pub fn timestamp_add_seconds(
  timestamp: Timestamp,
  delta_seconds: Int,
) -> Result(Timestamp, KernelError) {
  timestamp_from_unix_seconds(timestamp.unix_seconds + delta_seconds)
}

pub fn timestamp_diff_seconds(a: Timestamp, b: Timestamp) -> Int {
  a.unix_seconds - b.unix_seconds
}

pub fn timestamp_compare(a: Timestamp, b: Timestamp) -> Order {
  int.compare(a.unix_seconds, b.unix_seconds)
}

pub fn timestamp_is_before(a: Timestamp, b: Timestamp) -> Bool {
  a.unix_seconds < b.unix_seconds
}

pub fn timestamp_is_after(a: Timestamp, b: Timestamp) -> Bool {
  a.unix_seconds > b.unix_seconds
}

pub fn timestamp_is_at_or_before(a: Timestamp, b: Timestamp) -> Bool {
  a.unix_seconds <= b.unix_seconds
}

pub fn timestamp_is_at_or_after(a: Timestamp, b: Timestamp) -> Bool {
  a.unix_seconds >= b.unix_seconds
}

pub fn timestamp_min(a: Timestamp, b: Timestamp) -> Timestamp {
  case a.unix_seconds <= b.unix_seconds {
    True -> a
    False -> b
  }
}

pub fn timestamp_max(a: Timestamp, b: Timestamp) -> Timestamp {
  case a.unix_seconds >= b.unix_seconds {
    True -> a
    False -> b
  }
}

pub fn token_hash_from_bytes(
  bytes: BitArray,
) -> Result(TokenHash, KernelError) {
  case bit_array.bit_size(bytes) == sha256_byte_length * 8 {
    True -> Ok(TokenHash(bytes: bytes))
    False ->
      Error(InvalidTokenHashLength(
        expected_bytes: sha256_byte_length,
        actual_bytes: bit_array.byte_size(bytes),
      ))
  }
}

pub fn token_hash_from_hex(hex: String) -> Result(TokenHash, KernelError) {
  case string.length(hex) == sha256_hex_length {
    False -> Error(InvalidTokenHashHex)
    True ->
      case bit_array.base16_decode(hex) {
        Ok(bytes) -> token_hash_from_bytes(bytes)
        Error(_) -> Error(InvalidTokenHashHex)
      }
  }
}

pub fn token_hash_to_bytes(token_hash: TokenHash) -> BitArray {
  token_hash.bytes
}

pub fn token_hash_to_hex(token_hash: TokenHash) -> String {
  bit_array.base16_encode(token_hash.bytes) |> string.lowercase
}

fn validate_identifier(
  field: String,
  value: String,
) -> Result(String, KernelError) {
  case value != "" && string.trim(value) == value {
    True -> Ok(value)
    False -> Error(EmptyIdentifier(field))
  }
}

fn require_valid_host(
  host: option.Option(String),
  on_error: fn(String) -> KernelError,
) -> Result(String, KernelError) {
  case host {
    Some(h) ->
      case is_valid_host(h) {
        True -> Ok(h)
        False -> Error(on_error("must include a valid host"))
      }
    None -> Error(on_error("must include a non-empty host"))
  }
}

fn parse_clean_uri(
  value: String,
  on_error: fn(String) -> KernelError,
) -> Result(Uri, KernelError) {
  use _ <- result.try(case value != "" && has_only_allowed_uri_ascii(value) {
    True -> Ok(Nil)
    False ->
      Error(on_error(
        "must be non-empty RFC 3986 ASCII without whitespace, control, or illegal chars",
      ))
  })
  use _ <- result.try(case string.contains(value, "#") {
    True -> Error(on_error("must not contain a fragment"))
    False -> Ok(Nil)
  })
  use _ <- result.try(case has_valid_percent_encoding(value) {
    True -> Ok(Nil)
    False -> Error(on_error("invalid percent-encoding"))
  })
  use parsed <- result.try(
    uri.parse(value)
    |> result.replace_error(on_error("invalid URI syntax")),
  )
  use _ <- result.try(case parsed.userinfo {
    Some(_) -> Error(on_error("must not contain userinfo"))
    None -> Ok(Nil)
  })
  use _ <- result.try(case parsed.port {
    Some(port) if port < 1 || port > 65_535 ->
      Error(on_error("port must be between 1 and 65535"))
    _ -> Ok(Nil)
  })
  use _ <- result.try(case has_empty_authority_port(value, parsed) {
    True -> Error(on_error("must not contain an empty port"))
    False -> Ok(Nil)
  })
  let has_brackets_outside_host =
    contains_brackets(parsed.path)
    || case parsed.query {
      Some(q) -> contains_brackets(q)
      None -> False
    }
  case has_brackets_outside_host {
    True -> Error(on_error("must not contain brackets outside host"))
    False -> Ok(parsed)
  }
}

fn has_empty_authority_port(value: String, parsed: Uri) -> Bool {
  case parsed.port, string.split_once(value, "://") {
    None, Ok(#(_, after_scheme)) -> {
      let authority = case string.split_once(after_scheme, "/") {
        Ok(#(head, _)) -> head
        Error(_) -> after_scheme
      }
      let authority = case string.split_once(authority, "?") {
        Ok(#(head, _)) -> head
        Error(_) -> authority
      }
      string.ends_with(authority, ":")
    }
    _, _ -> False
  }
}

fn contains_brackets(value: String) -> Bool {
  string.contains(value, "[") || string.contains(value, "]")
}

fn has_only_allowed_uri_ascii(value: String) -> Bool {
  string.to_utf_codepoints(value)
  |> list.all(fn(cp) {
    let code = string.utf_codepoint_to_int(cp)
    code >= 0x21
    && code <= 0x7E
    && code != 0x22
    && code != 0x3C
    && code != 0x3E
    && code != 0x5C
    && code != 0x5E
    && code != 0x60
    && code != 0x7B
    && code != 0x7C
    && code != 0x7D
  })
}

fn has_valid_percent_encoding(value: String) -> Bool {
  check_percent_codepoints(string.to_utf_codepoints(value))
}

fn check_percent_codepoints(cps: List(UtfCodepoint)) -> Bool {
  case cps {
    [] -> True
    [first, ..rest] ->
      case string.utf_codepoint_to_int(first) == 0x25 {
        False -> check_percent_codepoints(rest)
        True ->
          case rest {
            [h1, h2, ..tail] ->
              is_hex_digit(string.utf_codepoint_to_int(h1))
              && is_hex_digit(string.utf_codepoint_to_int(h2))
              && check_percent_codepoints(tail)
            _ -> False
          }
      }
  }
}

fn is_rfc6749_nqchars(value: String) -> Bool {
  string.to_utf_codepoints(value)
  |> list.all(fn(cp) {
    let code = string.utf_codepoint_to_int(cp)
    code == 0x21
    || { code >= 0x23 && code <= 0x5B }
    || { code >= 0x5D && code <= 0x7E }
  })
}

fn is_valid_host(host: String) -> Bool {
  case host == "" || string.contains(host, "@") {
    True -> False
    False ->
      case string.starts_with(host, "[") || string.contains(host, ":") {
        True -> result.is_ok(parse_ipv6(host))
        False -> {
          let labels = string.split(host, ".")
          case list.last(labels) {
            Error(_) -> False
            Ok(last_label) ->
              case starts_with_ascii_digit(last_label) {
                True -> result.is_ok(parse_ipv4(host))
                False -> is_valid_dns_host(labels)
              }
          }
        }
      }
  }
}

fn starts_with_ascii_digit(value: String) -> Bool {
  case string.to_utf_codepoints(value) {
    [first, ..] -> is_ascii_digit(string.utf_codepoint_to_int(first))
    [] -> False
  }
}

fn parse_ipv4(host: String) -> Result(#(Int, Int, Int, Int), Nil) {
  case string.split(host, ".") {
    [a, b, c, d] -> {
      use o1 <- result.try(parse_ipv4_octet(a))
      use o2 <- result.try(parse_ipv4_octet(b))
      use o3 <- result.try(parse_ipv4_octet(c))
      use o4 <- result.try(parse_ipv4_octet(d))
      Ok(#(o1, o2, o3, o4))
    }
    _ -> Error(Nil)
  }
}

fn parse_ipv4_octet(octet: String) -> Result(Int, Nil) {
  let len = string.length(octet)
  let valid_chars =
    len >= 1
    && len <= 3
    && !{ len > 1 && string.starts_with(octet, "0") }
    && string.to_utf_codepoints(octet)
    |> list.all(fn(cp) { is_ascii_digit(string.utf_codepoint_to_int(cp)) })
  case valid_chars {
    False -> Error(Nil)
    True ->
      case int.parse(octet) {
        Ok(n) if n >= 0 && n <= 255 -> Ok(n)
        _ -> Error(Nil)
      }
  }
}

fn parse_ipv6(
  host: String,
) -> Result(#(Int, Int, Int, Int, Int, Int, Int, Int), Nil) {
  use inner <- result.try(case string.starts_with(host, "[") {
    True ->
      case string.ends_with(host, "]") {
        True -> Ok(host |> string.drop_start(1) |> string.drop_end(1))
        False -> Error(Nil)
      }
    False ->
      case !string.contains(host, "]") && string.contains(host, ":") {
        True -> Ok(host)
        False -> Error(Nil)
      }
  })
  use _ <- result.try(
    case
      inner != ""
      && !string.contains(inner, ":::")
      && !string.contains(inner, "[")
      && !string.contains(inner, "]")
    {
      True -> Ok(Nil)
      False -> Error(Nil)
    },
  )
  use groups <- result.try(case string.split(inner, "::") {
    [only] -> {
      use parsed <- result.try(parse_ipv6_groups(only, True))
      case list.length(parsed) == 8 {
        True -> Ok(parsed)
        False -> Error(Nil)
      }
    }
    [left, right] -> {
      use left_groups <- result.try(case left {
        "" -> Ok([])
        _ -> parse_ipv6_groups(left, False)
      })
      use right_groups <- result.try(case right {
        "" -> Ok([])
        _ -> parse_ipv6_groups(right, True)
      })
      let total = list.length(left_groups) + list.length(right_groups)
      case total <= 7 {
        False -> Error(Nil)
        True -> {
          let zeros = list.repeat(0, 8 - total)
          Ok(list.flatten([left_groups, zeros, right_groups]))
        }
      }
    }
    _ -> Error(Nil)
  })
  case groups {
    [g1, g2, g3, g4, g5, g6, g7, g8] -> Ok(#(g1, g2, g3, g4, g5, g6, g7, g8))
    _ -> Error(Nil)
  }
}

fn parse_ipv6_groups(
  segment: String,
  allow_ipv4_tail: Bool,
) -> Result(List(Int), Nil) {
  let parts = string.split(segment, ":")
  parse_ipv6_parts(parts, allow_ipv4_tail, [])
}

fn parse_ipv6_parts(
  parts: List(String),
  allow_ipv4_tail: Bool,
  acc: List(Int),
) -> Result(List(Int), Nil) {
  case parts {
    [] -> Ok(list.reverse(acc))
    [last] ->
      case allow_ipv4_tail && string.contains(last, ".") {
        True -> {
          use #(a, b, c, d) <- result.try(parse_ipv4(last))
          let hi = a * 256 + b
          let lo = c * 256 + d
          Ok(list.reverse([lo, hi, ..acc]))
        }
        False -> {
          use g <- result.try(parse_ipv6_hextet(last))
          Ok(list.reverse([g, ..acc]))
        }
      }
    [head, ..tail] -> {
      use g <- result.try(parse_ipv6_hextet(head))
      parse_ipv6_parts(tail, allow_ipv4_tail, [g, ..acc])
    }
  }
}

fn parse_ipv6_hextet(part: String) -> Result(Int, Nil) {
  let len = string.length(part)
  let valid_chars =
    len >= 1
    && len <= 4
    && string.to_utf_codepoints(part)
    |> list.all(fn(cp) { is_hex_digit(string.utf_codepoint_to_int(cp)) })
  case valid_chars {
    False -> Error(Nil)
    True ->
      case int.base_parse(part, 16) {
        Ok(n) if n >= 0 && n <= 0xffff -> Ok(n)
        _ -> Error(Nil)
      }
  }
}

fn is_valid_dns_host(labels: List(String)) -> Bool {
  list.all(labels, fn(label) {
    label != ""
    && !string.starts_with(label, "-")
    && !string.ends_with(label, "-")
    && string.to_utf_codepoints(label)
    |> list.all(fn(cp) {
      let code = string.utf_codepoint_to_int(cp)
      is_ascii_alnum(code) || code == 0x2D
    })
  })
}

fn is_redirect_loopback_ip(host: String) -> Bool {
  parse_ipv4(host) == Ok(#(127, 0, 0, 1))
  || parse_ipv6(host) == Ok(#(0, 0, 0, 0, 0, 0, 0, 1))
}

fn is_redirect_loopback_host(host: String) -> Bool {
  string.lowercase(host) == "localhost" || is_redirect_loopback_ip(host)
}

fn is_disallowed_bcl_host(host: String) -> Bool {
  let lower = string.lowercase(host)
  case
    lower == "localhost"
    || string.ends_with(lower, ".localhost")
    || lower == "invalid"
    || string.ends_with(lower, ".invalid")
  {
    True -> True
    False ->
      case parse_ipv4(host) {
        Ok(#(a, b, c, d)) -> is_non_public_ipv4(a, b, c, d)
        Error(_) ->
          case parse_ipv6(host) {
            Ok(#(g0, g1, g2, g3, g4, g5, g6, g7)) ->
              is_non_public_ipv6(g0, g1, g2, g3, g4, g5, g6, g7)
            Error(_) -> False
          }
      }
  }
}

/// Parses and verifies a globally routable (public) IPv4 or IPv6 literal.
/// Rejects whitespace-padded, malformed, alternative-radix, and non-public
/// addresses (loopback, RFC 1918, CGNAT, link-local, metadata, ULA, multicast,
/// IPv4-mapped/NAT64/6to4 targeting non-public IPv4, Teredo, benchmarking, etc.).
pub fn parse_public_ip(raw: String) -> Result(PublicIpAddress, PublicIpError) {
  case raw == "" || string.trim(raw) != raw {
    True -> Error(InvalidIpAddress)
    False ->
      case parse_ipv4(raw) {
        Ok(#(a, b, c, d)) ->
          case is_non_public_ipv4(a, b, c, d) {
            True -> Error(NonPublicIpAddress)
            False -> Ok(PublicIpv4(a, b, c, d))
          }
        Error(_) ->
          case parse_ipv6(raw) {
            Ok(#(g0, g1, g2, g3, g4, g5, g6, g7)) ->
              case is_non_public_ipv6(g0, g1, g2, g3, g4, g5, g6, g7) {
                True -> Error(NonPublicIpAddress)
                False -> Ok(PublicIpv6(g0, g1, g2, g3, g4, g5, g6, g7))
              }
            Error(_) -> Error(InvalidIpAddress)
          }
      }
  }
}

pub fn public_ip_to_string(ip: PublicIpAddress) -> String {
  case ip {
    PublicIpv4(a, b, c, d) ->
      [a, b, c, d] |> list.map(int.to_string) |> string.join(".")
    PublicIpv6(g0, g1, g2, g3, g4, g5, g6, g7) ->
      [g0, g1, g2, g3, g4, g5, g6, g7]
      |> list.map(fn(g) { int.to_base16(g) |> string.lowercase })
      |> string.join(":")
  }
}

pub fn public_ip_to_uri_host(ip: PublicIpAddress) -> String {
  case ip {
    PublicIpv4(..) -> public_ip_to_string(ip)
    PublicIpv6(..) -> "[" <> public_ip_to_string(ip) <> "]"
  }
}

pub fn public_ip_is_ipv6(ip: PublicIpAddress) -> Bool {
  case ip {
    PublicIpv4(..) -> False
    PublicIpv6(..) -> True
  }
}

fn is_non_public_ipv4(a: Int, b: Int, c: Int, _d: Int) -> Bool {
  // 0.0.0.0/8 (this network)
  a == 0
  // 10.0.0.0/8 (RFC 1918)
  || a == 10
  // 100.64.0.0/10 (RFC 6598 Shared/CGNAT)
  || { a == 100 && b >= 64 && b <= 127 }
  // 127.0.0.0/8 (loopback)
  || a == 127
  // 169.254.0.0/16 (link-local & cloud metadata)
  || { a == 169 && b == 254 }
  // 172.16.0.0/12 (RFC 1918)
  || { a == 172 && b >= 16 && b <= 31 }
  // 192.0.0.0/24 (IETF protocol assignments)
  || { a == 192 && b == 0 && c == 0 }
  // 192.0.2.0/24 (TEST-NET-1)
  || { a == 192 && b == 0 && c == 2 }
  // 192.88.99.0/24 (deprecated 6to4 relay anycast, RFC 7526)
  || { a == 192 && b == 88 && c == 99 }
  // 192.168.0.0/16 (RFC 1918)
  || { a == 192 && b == 168 }
  // 198.18.0.0/15 (benchmarking)
  || { a == 198 && { b == 18 || b == 19 } }
  // 198.51.100.0/24 (TEST-NET-2)
  || { a == 198 && b == 51 && c == 100 }
  // 203.0.113.0/24 (TEST-NET-3)
  || { a == 203 && b == 0 && c == 113 }
  // 224.0.0.0/4 (multicast), 240.0.0.0/4 (reserved), 255.255.255.255 (broadcast)
  || a >= 224
}

fn ipv4_from_hextets_is_non_public(hi: Int, lo: Int) -> Bool {
  let a = int.bitwise_shift_right(hi, 8)
  let b = int.bitwise_and(hi, 0xff)
  let c = int.bitwise_shift_right(lo, 8)
  let d = int.bitwise_and(lo, 0xff)
  is_non_public_ipv4(a, b, c, d)
}

fn is_non_public_ipv6(
  g0: Int,
  g1: Int,
  g2: Int,
  g3: Int,
  g4: Int,
  g5: Int,
  g6: Int,
  g7: Int,
) -> Bool {
  // ::/96 (unspecified ::, loopback ::1, deprecated IPv4-compatible)
  { g0 == 0 && g1 == 0 && g2 == 0 && g3 == 0 && g4 == 0 && g5 == 0 }
  // ::ffff:0:0/96 (IPv4-mapped) targeting non-public IPv4
  || {
    g0 == 0
    && g1 == 0
    && g2 == 0
    && g3 == 0
    && g4 == 0
    && g5 == 0xffff
    && ipv4_from_hextets_is_non_public(g6, g7)
  }
  // ::ffff:0:0:0/96 (RFC 2765 / RFC 6890 SIIT IPv4-translated, not globally reachable)
  || { g0 == 0 && g1 == 0 && g2 == 0 && g3 == 0 && g4 == 0xffff && g5 == 0 }
  // 64:ff9b::/96 (NAT64 Well-Known Prefix) targeting non-public IPv4
  || {
    g0 == 0x0064
    && g1 == 0xff9b
    && g2 == 0
    && g3 == 0
    && g4 == 0
    && g5 == 0
    && ipv4_from_hextets_is_non_public(g6, g7)
  }
  // 64:ff9b:1::/48 (RFC 8215 local-use NAT64)
  || { g0 == 0x0064 && g1 == 0xff9b && g2 == 1 }
  // 100::/64 (discard-only)
  || { g0 == 0x0100 && g1 == 0 && g2 == 0 && g3 == 0 }
  // 2001::/32 (Teredo, RFC 4380)
  || { g0 == 0x2001 && g1 == 0x0000 }
  // 2001:2::/48 (benchmarking, RFC 5180)
  || { g0 == 0x2001 && g1 == 0x0002 && g2 == 0x0000 }
  // 2001:db8::/32 (documentation)
  || { g0 == 0x2001 && g1 == 0x0db8 }
  // 2002::/16 (6to4, RFC 3056) targeting non-public IPv4
  || { g0 == 0x2002 && ipv4_from_hextets_is_non_public(g1, g2) }
  // 3fff::/20 (documentation, RFC 9637)
  || { g0 == 0x3fff && int.bitwise_and(g1, 0xf000) == 0 }
  // fc00::/7 (ULA, including cloud metadata fd00:ec2::254)
  || int.bitwise_and(g0, 0xfe00) == 0xfc00
  // fe80::/10 (link-local)
  || int.bitwise_and(g0, 0xffc0) == 0xfe80
  // fec0::/10 (deprecated site-local)
  || int.bitwise_and(g0, 0xffc0) == 0xfec0
  // ff00::/8 (multicast)
  || int.bitwise_and(g0, 0xff00) == 0xff00
}

fn is_native_reverse_dns_scheme(scheme: String) -> Bool {
  let lower = string.lowercase(scheme)
  let segments = string.split(lower, ".")
  case list.length(segments) >= 2 {
    False -> False
    True ->
      case string.to_utf_codepoints(lower) {
        [] -> False
        [first, ..] ->
          is_ascii_lower_alpha(string.utf_codepoint_to_int(first))
          && list.all(segments, is_valid_lowercase_dns_label)
      }
  }
}

fn is_valid_lowercase_dns_label(label: String) -> Bool {
  label != ""
  && !string.starts_with(label, "-")
  && !string.ends_with(label, "-")
  && string.to_utf_codepoints(label)
  |> list.all(fn(cp) {
    let code = string.utf_codepoint_to_int(cp)
    is_ascii_lower_alpha(code) || is_ascii_digit(code) || code == 0x2D
  })
}

fn is_ascii_lower_alpha(code: Int) -> Bool {
  code >= 0x61 && code <= 0x7A
}

fn is_ascii_upper_alpha(code: Int) -> Bool {
  code >= 0x41 && code <= 0x5A
}

fn is_ascii_digit(code: Int) -> Bool {
  code >= 0x30 && code <= 0x39
}

fn is_ascii_alnum(code: Int) -> Bool {
  is_ascii_lower_alpha(code)
  || is_ascii_upper_alpha(code)
  || is_ascii_digit(code)
}

fn is_hex_digit(code: Int) -> Bool {
  is_ascii_digit(code)
  || { code >= 0x61 && code <= 0x66 }
  || { code >= 0x41 && code <= 0x46 }
}
