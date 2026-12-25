import gleam/erlang/process.{type Subject}
import gleam/otp/actor
import kukuri/port/clock.{type Clock, Clock}
import mikoshi_kernel.{type Timestamp}

type Message {
  GetNow(reply: Subject(Timestamp))
  Advance(seconds: Int, reply: Subject(Timestamp))
}

/// Mutable test clock backed by a pure-Gleam OTP actor.
pub opaque type FakeClock {
  FakeClock(subject: Subject(Message))
}

fn handle_message(
  current: Timestamp,
  message: Message,
) -> actor.Next(Timestamp, Message) {
  case message {
    GetNow(reply:) -> {
      process.send(reply, current)
      actor.continue(current)
    }
    Advance(seconds:, reply:) -> {
      let assert Ok(next) =
        mikoshi_kernel.timestamp_add_seconds(current, seconds)
      process.send(reply, next)
      actor.continue(next)
    }
  }
}

pub fn new(initial: Timestamp) -> FakeClock {
  let assert Ok(started) =
    actor.new(initial)
    |> actor.on_message(handle_message)
    |> actor.start
  FakeClock(subject: started.data)
}

pub fn as_clock(fake: FakeClock) -> Clock {
  Clock(now: fn() { actor.call(fake.subject, waiting: 5000, sending: GetNow) })
}

pub fn advance_seconds(fake: FakeClock, seconds: Int) -> Timestamp {
  actor.call(fake.subject, waiting: 5000, sending: Advance(seconds, _))
}
