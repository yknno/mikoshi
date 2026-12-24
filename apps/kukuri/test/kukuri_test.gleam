import gleam/dict
import gleeunit
import kukuri
import kukuri_client
import kukuri_flow
import kukuri_grant
import kukuri_keyring
import kukuri_session
import mikoshi_contracts
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

pub fn skeleton_dependency_wiring_test() {
  assert kukuri.package_name() == "kukuri"
  assert kukuri_keyring.package_name() == "kukuri_keyring"
  assert kukuri_client.package_name() == "kukuri_client"
  assert kukuri_session.package_name() == "kukuri_session"
  assert kukuri_grant.package_name() == "kukuri_grant"
  assert kukuri_flow.package_name() == "kukuri_flow"
  let assert Ok(subject) = mikoshi_kernel.new_subject("sub-1")
  assert mikoshi_kernel.subject_to_string(subject) == "sub-1"
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  assert mikoshi_contracts.claim_material_schema_version(material) == 1
}
