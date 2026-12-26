import gleam/erlang/process.{type Subject}
import gleam/otp/actor
import kukuri/port/clock.{type Clock, Clock}
import mikoshi_kernel.{type KernelError, type Timestamp}

type Message {
  GetNow(reply: Subject(Timestamp))
  Advance(seconds: Int, reply: Subject(Result(Timestamp, KernelError)))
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
    Advance(seconds:, reply:) ->
      case mikoshi_kernel.timestamp_add_seconds(current, seconds) {
        Ok(next) -> {
          process.send(reply, Ok(next))
          actor.continue(next)
        }
        Error(err) -> {
          process.send(reply, Error(err))
          actor.continue(current)
        }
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

pub fn try_advance_seconds(
  fake: FakeClock,
  seconds: Int,
) -> Result(Timestamp, KernelError) {
  actor.call(fake.subject, waiting: 5000, sending: Advance(seconds, _))
}

pub fn advance_seconds(fake: FakeClock, seconds: Int) -> Timestamp {
  let assert Ok(next) = try_advance_seconds(fake, seconds)
  next
}
