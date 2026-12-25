import gleam/bit_array
import gleam/int
import gleam/order.{type Order}
import gleam/result
import gleam/string

const sha256_byte_length = 32

const sha256_hex_length = 64

/// Validation errors returned when constructing kernel value objects.
pub type KernelError {
  EmptyIdentifier(field: String)
  InvalidResourceUri(reason: String)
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

pub opaque type ResourceUri {
  ResourceUri(String)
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

/// Validates an RFC 8707 §2 resource indicator URI:
/// - must use `https://` or `http://`
/// - must have a non-empty host authority
/// - must not contain a `#` fragment or whitespace
pub fn new_resource_uri(value: String) -> Result(ResourceUri, KernelError) {
  case contains_whitespace(value) {
    True -> Error(InvalidResourceUri("must not contain whitespace"))
    False ->
      case string.contains(value, "#") {
        True -> Error(InvalidResourceUri("must not contain a fragment"))
        False -> validate_http_uri_authority(value)
      }
  }
}

pub fn resource_uri_to_string(resource_uri: ResourceUri) -> String {
  let ResourceUri(value) = resource_uri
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

fn contains_whitespace(value: String) -> Bool {
  string.contains(value, " ")
  || string.contains(value, "\t")
  || string.contains(value, "\n")
  || string.contains(value, "\r")
}

fn validate_http_uri_authority(
  value: String,
) -> Result(ResourceUri, KernelError) {
  let after_scheme = case value {
    "https://" <> rest -> Ok(rest)
    "http://" <> rest -> Ok(rest)
    _ -> Error(InvalidResourceUri("must use http or https scheme"))
  }

  use rest <- result.try(after_scheme)
  let authority =
    rest
    |> split_first("/")
    |> split_first("?")

  let host = split_first(authority, ":")
  case host != "" && authority != "" {
    True -> Ok(ResourceUri(value))
    False -> Error(InvalidResourceUri("must include a non-empty host"))
  }
}

fn split_first(value: String, delimiter: String) -> String {
  case string.split_once(value, delimiter) {
    Ok(#(head, _)) -> head
    Error(_) -> value
  }
}
