import gleam/dict
import gleam/option.{None}
import gleeunit
import kukuri
import kukuri_client
import kukuri_flow
import kukuri_grant/claims
import kukuri_keyring
import kukuri_session
import mikoshi_contracts
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

pub fn skeleton_dependency_wiring_test() {
  assert kukuri.package_name() == "kukuri"
  assert claims.is_reserved_claim("iss")

  let assert Ok(challenge) =
    kukuri_flow.new_pkce_s256_challenge("challenge-abc")
  assert kukuri_flow.pkce_challenge_to_string(challenge) == "challenge-abc"

  let assert Ok(key_id) = mikoshi_kernel.new_key_id("kid-1")
  let assert Ok(now) = mikoshi_kernel.timestamp_from_unix_seconds(1_700_000_000)
  let assert Ok(ring) =
    kukuri_keyring.new(key_id, kukuri_keyring.EcP256PublicKey("x", "y"), now)
  assert kukuri_keyring.public_jwks(ring, now) != []

  let assert Ok(client_id) = mikoshi_kernel.new_client_id("client-1")
  let assert Ok(redirect_uri) =
    mikoshi_kernel.new_resource_uri("https://app.example.com/cb")
  let assert Ok(client) =
    kukuri_client.new_client(
      id: client_id,
      redirect_uris: [redirect_uri],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
  assert kukuri_client.requires_pkce_s256(client)

  let assert Ok(oidc_sid) = kukuri_session.new_oidc_sid("oidc-sid-1")
  assert kukuri_session.oidc_sid_to_string(oidc_sid) == "oidc-sid-1"

  let assert Ok(subject) = mikoshi_kernel.new_subject("sub-1")
  assert mikoshi_kernel.subject_to_string(subject) == "sub-1"
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  assert mikoshi_contracts.claim_material_schema_version(material) == 1
}
