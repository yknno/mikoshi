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

/// Validates an RFC 8414 §2 issuer identifier URI:
/// - must use `https://`
/// - must have a valid non-empty host authority
/// - must not contain userinfo, query, fragment, whitespace, or control chars
pub fn new_issuer_uri(value: String) -> Result(IssuerUri, KernelError) {
  use parsed <- result.try(parse_clean_uri(value, InvalidIssuerUri))
  case parsed.scheme, parsed.host, parsed.query {
    Some("https"), Some(host), None ->
      case is_valid_host(host) {
        True -> Ok(IssuerUri(value))
        False -> Error(InvalidIssuerUri("must include a valid host"))
      }
    Some("https"), _, Some(_) ->
      Error(InvalidIssuerUri("must not contain a query component"))
    Some("https"), None, _ ->
      Error(InvalidIssuerUri("must include a non-empty host"))
    _, _, _ -> Error(InvalidIssuerUri("must use https scheme"))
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

/// Validates an RFC 8707 §2 resource indicator URI:
/// - must use `https://`
/// - must have a valid non-empty host authority
/// - must not contain userinfo, fragment, whitespace, or control chars
pub fn new_resource_uri(value: String) -> Result(ResourceUri, KernelError) {
  use parsed <- result.try(parse_clean_uri(value, InvalidResourceUri))
  case parsed.scheme, parsed.host {
    Some("https"), Some(host) ->
      case is_valid_host(host) {
        True -> Ok(ResourceUri(value))
        False -> Error(InvalidResourceUri("must include a valid host"))
      }
    Some("https"), None ->
      Error(InvalidResourceUri("must include a non-empty host"))
    _, _ -> Error(InvalidResourceUri("must use https scheme"))
  }
}

pub fn resource_uri_to_string(resource_uri: ResourceUri) -> String {
  let ResourceUri(value) = resource_uri
  value
}

/// Validates an OAuth 2.0 redirect URI (RFC 6749 §3.1.2 + RFC 8252 §7.1/§7.3):
/// - `https://` with valid non-empty host
/// - `http://` only for loopback hosts (`localhost`, `127.0.0.1`, `::1`, `[::1]`)
/// - reverse-DNS custom schemes for native apps (e.g. `com.example.app:/oauth/cb`)
/// - must not contain userinfo, fragment, whitespace, or control chars
pub fn new_redirect_uri(value: String) -> Result(RedirectUri, KernelError) {
  use parsed <- result.try(parse_clean_uri(value, InvalidRedirectUri))
  case parsed.scheme {
    Some("https") ->
      case parsed.host {
        Some(host) ->
          case is_valid_host(host) {
            True -> Ok(RedirectUri(value))
            False -> Error(InvalidRedirectUri("must include a valid host"))
          }
        None -> Error(InvalidRedirectUri("must include a non-empty host"))
      }
    Some("http") ->
      case parsed.host {
        Some(host) ->
          case is_valid_host(host) && is_loopback_host(host) {
            True -> Ok(RedirectUri(value))
            False ->
              Error(InvalidRedirectUri(
                "http scheme is allowed only for loopback hosts",
              ))
          }
        None -> Error(InvalidRedirectUri("must include a non-empty host"))
      }
    Some(custom) ->
      case is_native_reverse_dns_scheme(custom) {
        False ->
          Error(InvalidRedirectUri(
            "must use https, loopback http, or reverse-DNS custom scheme",
          ))
        True ->
          case parsed.host, parsed.path {
            Some(host), _ ->
              case is_valid_host(host) {
                True -> Ok(RedirectUri(value))
                False -> Error(InvalidRedirectUri("must include a valid host"))
              }
            None, "" ->
              Error(InvalidRedirectUri(
                "native redirect URI must include a non-empty path or host",
              ))
            None, _ -> Ok(RedirectUri(value))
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
              let same_target =
                lower_h1 == lower_h2
                && reg.path == pres.path
                && reg.query == pres.query
              let port_allowed =
                is_loopback_ip_host(lower_h1)
                || { is_loopback_host(lower_h1) && reg.port == None }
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
/// - must have a valid non-empty non-loopback host authority
/// - must not contain userinfo, fragment, whitespace, or control chars
pub fn new_backchannel_logout_uri(
  value: String,
) -> Result(BackChannelLogoutUri, KernelError) {
  use parsed <- result.try(parse_clean_uri(value, InvalidBackChannelLogoutUri))
  case parsed.scheme, parsed.host {
    Some("https"), Some(host) ->
      case is_valid_host(host) && !is_loopback_host(host) {
        True -> Ok(BackChannelLogoutUri(value))
        False ->
          Error(InvalidBackChannelLogoutUri(
            "must include a valid non-loopback host",
          ))
      }
    Some("https"), None ->
      Error(InvalidBackChannelLogoutUri("must include a non-empty host"))
    _, _ -> Error(InvalidBackChannelLogoutUri("must use https scheme"))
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
  let size = bit_array.byte_size(bytes)
  case size == sha256_byte_length {
    True -> Ok(TokenHash(bytes: bytes))
    False ->
      Error(InvalidTokenHashLength(
        expected_bytes: sha256_byte_length,
        actual_bytes: size,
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

fn parse_clean_uri(
  value: String,
  on_error: fn(String) -> KernelError,
) -> Result(Uri, KernelError) {
  case value != "" && has_only_visible_ascii(value) {
    False ->
      Error(on_error(
        "must be non-empty visible ASCII without whitespace or control chars",
      ))
    True ->
      case string.contains(value, "#") {
        True -> Error(on_error("must not contain a fragment"))
        False ->
          case uri.parse(value) {
            Error(_) -> Error(on_error("invalid URI syntax"))
            Ok(parsed) ->
              case parsed.userinfo, parsed.fragment {
                Some(_), _ -> Error(on_error("must not contain userinfo"))
                _, Some(_) -> Error(on_error("must not contain a fragment"))
                None, None -> Ok(parsed)
              }
          }
      }
  }
}

fn has_only_visible_ascii(value: String) -> Bool {
  string.to_utf_codepoints(value)
  |> list.all(fn(cp) {
    let code = string.utf_codepoint_to_int(cp)
    code >= 0x21 && code <= 0x7E
  })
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
        True -> is_valid_ipv6_literal(host)
        False -> is_valid_dns_or_ipv4_host(host)
      }
  }
}

fn is_valid_ipv6_literal(host: String) -> Bool {
  let inner = case string.starts_with(host, "[") {
    True ->
      case string.ends_with(host, "]") {
        True ->
          host
          |> string.drop_start(1)
          |> string.drop_end(1)
        False -> ""
      }
    False -> host
  }
  inner != ""
  && string.contains(inner, ":")
  && string.to_utf_codepoints(inner)
  |> list.all(fn(cp) {
    let code = string.utf_codepoint_to_int(cp)
    is_hex_digit(code) || code == 0x3A || code == 0x2E
  })
}

fn is_valid_dns_or_ipv4_host(host: String) -> Bool {
  let labels = string.split(host, ".")
  labels != []
  && list.all(labels, fn(label) {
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

fn is_loopback_host(host: String) -> Bool {
  case string.lowercase(host) {
    "localhost" | "127.0.0.1" | "::1" | "[::1]" -> True
    _ -> False
  }
}

fn is_loopback_ip_host(host: String) -> Bool {
  case string.lowercase(host) {
    "127.0.0.1" | "::1" | "[::1]" -> True
    _ -> False
  }
}

fn is_native_reverse_dns_scheme(scheme: String) -> Bool {
  let lower = string.lowercase(scheme)
  let segments = string.split(lower, ".")
  case list.length(segments) >= 2 && list.all(segments, fn(s) { s != "" }) {
    False -> False
    True ->
      case string.to_utf_codepoints(lower) {
        [] -> False
        [first, ..rest] ->
          is_ascii_lower_alpha(string.utf_codepoint_to_int(first))
          && list.all(rest, fn(cp) {
            let code = string.utf_codepoint_to_int(cp)
            is_ascii_lower_alpha(code)
            || is_ascii_digit(code)
            || code == 0x2B
            || code == 0x2E
            || code == 0x2D
          })
      }
  }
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
