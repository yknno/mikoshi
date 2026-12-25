import kukuri/port/clock.{type Clock, Clock}
import mikoshi_kernel.{type Timestamp}

type CellPid

@external(erlang, "kukuri_store_ffi", "cell_new")
fn ffi_cell_new(initial: Timestamp) -> CellPid

@external(erlang, "kukuri_store_ffi", "cell_get")
fn ffi_cell_get(pid: CellPid) -> Timestamp

@external(erlang, "kukuri_store_ffi", "cell_update")
fn ffi_cell_update(
  pid: CellPid,
  updater: fn(Timestamp) -> Timestamp,
) -> Timestamp

/// Mutable test clock backed by a linked Erlang process.
pub opaque type FakeClock {
  FakeClock(pid: CellPid)
}

pub fn new(initial: Timestamp) -> FakeClock {
  FakeClock(pid: ffi_cell_new(initial))
}

pub fn as_clock(fake: FakeClock) -> Clock {
  Clock(now: fn() { ffi_cell_get(fake.pid) })
}

pub fn advance_seconds(fake: FakeClock, seconds: Int) -> Timestamp {
  ffi_cell_update(fake.pid, fn(current) {
    let assert Ok(next) = mikoshi_kernel.timestamp_add_seconds(current, seconds)
    next
  })
}
