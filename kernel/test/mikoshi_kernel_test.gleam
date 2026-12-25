import gleam/order
import gleam/string
import gleeunit
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

pub fn identifiers_round_trip_test() {
  let assert Ok(subject) = mikoshi_kernel.new_subject("user-123")
  assert mikoshi_kernel.subject_to_string(subject) == "user-123"

  let assert Ok(client_id) = mikoshi_kernel.new_client_id("client-abc")
  assert mikoshi_kernel.client_id_to_string(client_id) == "client-abc"

  let assert Ok(auth_flow_id) = mikoshi_kernel.new_auth_flow_id("flow-1")
  assert mikoshi_kernel.auth_flow_id_to_string(auth_flow_id) == "flow-1"

  let assert Ok(session_id) = mikoshi_kernel.new_session_id("sess-1")
  assert mikoshi_kernel.session_id_to_string(session_id) == "sess-1"

  let assert Ok(grant_id) = mikoshi_kernel.new_grant_id("grant-1")
  assert mikoshi_kernel.grant_id_to_string(grant_id) == "grant-1"

  let assert Ok(rt_id) = mikoshi_kernel.new_refresh_token_id("rt-1")
  assert mikoshi_kernel.refresh_token_id_to_string(rt_id) == "rt-1"

  let assert Ok(key_id) = mikoshi_kernel.new_key_id("key-2026-01")
  assert mikoshi_kernel.key_id_to_string(key_id) == "key-2026-01"
}

pub fn identifiers_reject_empty_and_untrimmed_whitespace_test() {
  assert mikoshi_kernel.new_subject("")
    == Error(mikoshi_kernel.EmptyIdentifier("subject"))
  assert mikoshi_kernel.new_client_id("   ")
    == Error(mikoshi_kernel.EmptyIdentifier("client_id"))
  assert mikoshi_kernel.new_auth_flow_id(" flow-1")
    == Error(mikoshi_kernel.EmptyIdentifier("auth_flow_id"))
  assert mikoshi_kernel.new_session_id("sess-1\n")
    == Error(mikoshi_kernel.EmptyIdentifier("session_id"))
  assert mikoshi_kernel.new_grant_id("")
    == Error(mikoshi_kernel.EmptyIdentifier("grant_id"))
  assert mikoshi_kernel.new_refresh_token_id("\t")
    == Error(mikoshi_kernel.EmptyIdentifier("refresh_token_id"))
  assert mikoshi_kernel.new_key_id(" key-1 ")
    == Error(mikoshi_kernel.EmptyIdentifier("key_id"))
}

pub fn resource_uri_valid_cases_test() {
  let assert Ok(uri1) =
    mikoshi_kernel.new_resource_uri("https://api.example.com")
  assert mikoshi_kernel.resource_uri_to_string(uri1)
    == "https://api.example.com"

  let assert Ok(uri2) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/v1/items?env=prod")
  assert mikoshi_kernel.resource_uri_to_string(uri2)
    == "https://api.example.com/v1/items?env=prod"

  let assert Ok(uri3) =
    mikoshi_kernel.new_resource_uri("http://localhost:8080/api")
  assert mikoshi_kernel.resource_uri_to_string(uri3)
    == "http://localhost:8080/api"
}

pub fn resource_uri_invalid_cases_test() {
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("ftp://api.example.com")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https:///path")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://:8080/path")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com#section")
  let assert Error(mikoshi_kernel.InvalidResourceUri(_)) =
    mikoshi_kernel.new_resource_uri("https://api.example.com/a b")
}

pub fn timestamp_arithmetic_and_comparison_test() {
  assert mikoshi_kernel.timestamp_from_unix_seconds(-1)
    == Error(mikoshi_kernel.NegativeTimestamp(-1))

  let assert Ok(t0) = mikoshi_kernel.timestamp_from_unix_seconds(1_700_000_000)
  let assert Ok(t1) = mikoshi_kernel.timestamp_add_seconds(t0, 10)

  assert mikoshi_kernel.timestamp_to_unix_seconds(t1) == 1_700_000_010
  assert mikoshi_kernel.timestamp_diff_seconds(t1, t0) == 10
  assert mikoshi_kernel.timestamp_diff_seconds(t0, t1) == -10
  assert mikoshi_kernel.timestamp_add_seconds(t0, -1_700_000_001)
    == Error(mikoshi_kernel.NegativeTimestamp(-1))

  assert mikoshi_kernel.timestamp_compare(t0, t1) == order.Lt
  assert mikoshi_kernel.timestamp_compare(t1, t0) == order.Gt
  assert mikoshi_kernel.timestamp_compare(t0, t0) == order.Eq
  assert mikoshi_kernel.timestamp_is_before(t0, t1)
  assert mikoshi_kernel.timestamp_is_after(t1, t0)
  assert mikoshi_kernel.timestamp_is_at_or_after(t0, t0)
  assert mikoshi_kernel.timestamp_is_at_or_after(t1, t0)
  assert mikoshi_kernel.timestamp_min(t0, t1) == t0
  assert mikoshi_kernel.timestamp_min(t1, t0) == t0
  assert mikoshi_kernel.timestamp_max(t0, t1) == t1
  assert mikoshi_kernel.timestamp_max(t1, t0) == t1
}

pub fn token_hash_round_trip_and_validation_test() {
  let bytes = <<
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
    22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
  >>
  let assert Ok(hash) = mikoshi_kernel.token_hash_from_bytes(bytes)
  assert mikoshi_kernel.token_hash_to_bytes(hash) == bytes

  let hex = mikoshi_kernel.token_hash_to_hex(hash)
  assert hex
    == "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

  let assert Ok(from_lower) = mikoshi_kernel.token_hash_from_hex(hex)
  assert from_lower == hash

  let assert Ok(from_upper) =
    mikoshi_kernel.token_hash_from_hex(string.uppercase(hex))
  assert from_upper == hash

  assert mikoshi_kernel.token_hash_from_bytes(<<1, 2, 3>>)
    == Error(mikoshi_kernel.InvalidTokenHashLength(
      expected_bytes: 32,
      actual_bytes: 3,
    ))
  assert mikoshi_kernel.token_hash_from_hex("abcd")
    == Error(mikoshi_kernel.InvalidTokenHashHex)
  assert mikoshi_kernel.token_hash_from_hex(string.repeat("z", 64))
    == Error(mikoshi_kernel.InvalidTokenHashHex)
}
