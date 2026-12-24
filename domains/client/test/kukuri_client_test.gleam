import gleeunit
import kukuri_client
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

pub fn skeleton_dependency_wiring_test() {
  assert kukuri_client.package_name() == "kukuri_client"
  let assert Ok(client_id) = mikoshi_kernel.new_client_id("client-1")
  assert mikoshi_kernel.client_id_to_string(client_id) == "client-1"
}
