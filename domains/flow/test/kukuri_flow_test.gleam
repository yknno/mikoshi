import gleam/dict
import gleam/option.{None}
import gleeunit
import kukuri_client
import kukuri_flow
import kukuri_grant
import kukuri_session
import mikoshi_contracts
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

pub fn skeleton_dependency_wiring_test() {
  assert kukuri_flow.package_name() == "kukuri_flow"
  assert kukuri_grant.package_name() == "kukuri_grant"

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

  let assert Ok(flow_id) = mikoshi_kernel.new_auth_flow_id("flow-1")
  assert mikoshi_kernel.auth_flow_id_to_string(flow_id) == "flow-1"
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  assert mikoshi_contracts.claim_material_schema_version(material) == 1
}
