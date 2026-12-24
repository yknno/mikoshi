import gleeunit
import kukuri_keyring
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

pub fn skeleton_dependency_wiring_test() {
  assert kukuri_keyring.package_name() == "kukuri_keyring"
  let assert Ok(key_id) = mikoshi_kernel.new_key_id("kid-1")
  assert mikoshi_kernel.key_id_to_string(key_id) == "kid-1"
}
