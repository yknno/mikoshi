import gleam/dict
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
  assert kukuri_client.package_name() == "kukuri_client"
  assert kukuri_session.package_name() == "kukuri_session"
  assert kukuri_grant.package_name() == "kukuri_grant"
  let assert Ok(flow_id) = mikoshi_kernel.new_auth_flow_id("flow-1")
  assert mikoshi_kernel.auth_flow_id_to_string(flow_id) == "flow-1"
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  assert mikoshi_contracts.claim_material_schema_version(material) == 1
}
