import gleeunit
import kukuri_session
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

pub fn skeleton_dependency_wiring_test() {
  assert kukuri_session.package_name() == "kukuri_session"
  let assert Ok(session_id) = mikoshi_kernel.new_session_id("session-1")
  assert mikoshi_kernel.session_id_to_string(session_id) == "session-1"
}
