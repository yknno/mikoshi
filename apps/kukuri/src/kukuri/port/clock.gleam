import gleam/int
import gleam/time/timestamp
import mikoshi_kernel.{type Timestamp}

pub type Clock {
  Clock(now: fn() -> Timestamp)
}

/// Returns a real wall-clock `Clock` backed by `gleam_time` (zero repo FFI).
pub fn system_clock() -> Clock {
  Clock(now: fn() {
    let #(seconds, _nanos) =
      timestamp.system_time() |> timestamp.to_unix_seconds_and_nanoseconds
    let assert Ok(ts) =
      mikoshi_kernel.timestamp_from_unix_seconds(int.max(seconds, 0))
    ts
  })
}
