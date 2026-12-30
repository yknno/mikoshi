import gleam/erlang/atom
import gleam/erlang/process.{type Pid}

/// Stops a linked process started by the calling test with an OTP `shutdown`.
///
/// `process.kill` would make trap-exit descendants (`pgo_pool_sup`,
/// `pg_listener`) exit with reason `killed`, which OTP logs as ERROR/CRASH
/// REPORTs that dump their whole state. Must be called from the process that
/// started `pid`: `pgo_pool` only accepts the exit from its parent.
pub fn shutdown(pid: Pid) -> Nil {
  process.unlink(pid)
  process.send_abnormal_exit(pid, atom.create("shutdown"))
}
