import mikoshi_kernel.{type Timestamp}

pub type Clock {
  Clock(now: fn() -> Timestamp)
}
