import gleam/dict
import gleeunit
import kukuri_grant
import mikoshi_contracts
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

pub fn skeleton_dependency_wiring_test() {
  assert kukuri_grant.package_name() == "kukuri_grant"
  let assert Ok(grant_id) = mikoshi_kernel.new_grant_id("grant-1")
  assert mikoshi_kernel.grant_id_to_string(grant_id) == "grant-1"
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  assert mikoshi_contracts.claim_material_schema_version(material) == 1
}
