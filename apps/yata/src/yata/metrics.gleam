import gleam/erlang/process.{type Subject}
import gleam/int
import gleam/otp/actor
import gleam/otp/supervision

/// Lightweight label-free Prometheus counter actor for `yata` observability.
pub type MetricsHandle {
  MetricsHandle(subject: Subject(MetricsMsg))
}

pub type MetricsMsg {
  IncLoginAllowed
  IncLoginRejected
  IncGoogleTokenOk
  IncGoogleTokenErr
  IncJwksRefreshOk
  IncJwksRefreshErr
  IncPasskeyRegOk
  IncPasskeyRegErr
  IncPasskeyAssertOk
  IncPasskeyAssertErr
  ObserveGoogleTokenDurationMs(duration_ms: Int)
  Render(reply: Subject(String))
}

pub type MetricsState {
  MetricsState(
    login_allowed: Int,
    login_rejected: Int,
    google_token_ok: Int,
    google_token_err: Int,
    jwks_refresh_ok: Int,
    jwks_refresh_err: Int,
    passkey_reg_ok: Int,
    passkey_reg_err: Int,
    passkey_assert_ok: Int,
    passkey_assert_err: Int,
    google_token_duration_ms_sum: Int,
    google_token_duration_ms_count: Int,
  )
}

pub fn initial_state() -> MetricsState {
  MetricsState(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
}

pub fn start_unsupervised() -> Result(MetricsHandle, actor.StartError) {
  actor.new(initial_state())
  |> actor.on_message(handle_msg)
  |> actor.start
  |> result_map(fn(started) { MetricsHandle(started.data) })
}

pub fn start_named(
  name: process.Name(MetricsMsg),
) -> Result(actor.Started(Subject(MetricsMsg)), actor.StartError) {
  actor.new(initial_state())
  |> actor.on_message(handle_msg)
  |> actor.named(name)
  |> actor.start
}

pub fn child_spec(
  name: process.Name(MetricsMsg),
) -> supervision.ChildSpecification(Subject(MetricsMsg)) {
  supervision.worker(fn() { start_named(name) })
}

pub fn inc_login_allowed(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncLoginAllowed)
}

pub fn inc_login_rejected(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncLoginRejected)
}

pub fn inc_google_token_ok(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncGoogleTokenOk)
}

pub fn inc_google_token_err(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncGoogleTokenErr)
}

pub fn inc_passkey_reg_ok(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncPasskeyRegOk)
}

pub fn inc_passkey_reg_err(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncPasskeyRegErr)
}

pub fn inc_passkey_assert_ok(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncPasskeyAssertOk)
}

pub fn inc_passkey_assert_err(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncPasskeyAssertErr)
}

pub fn observe_google_token_duration_ms(
  h: MetricsHandle,
  duration_ms: Int,
) -> Nil {
  let clamped = case duration_ms < 0 {
    True -> 0
    False -> duration_ms
  }
  process.send(h.subject, ObserveGoogleTokenDurationMs(clamped))
}

pub fn inc_jwks_refresh_ok(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncJwksRefreshOk)
}

pub fn inc_jwks_refresh_err(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncJwksRefreshErr)
}

pub fn render_prometheus(h: MetricsHandle) -> String {
  process.call(h.subject, 1000, Render)
}

fn handle_msg(
  state: MetricsState,
  msg: MetricsMsg,
) -> actor.Next(MetricsState, MetricsMsg) {
  case msg {
    IncLoginAllowed ->
      actor.continue(
        MetricsState(..state, login_allowed: state.login_allowed + 1),
      )
    IncLoginRejected ->
      actor.continue(
        MetricsState(..state, login_rejected: state.login_rejected + 1),
      )
    IncGoogleTokenOk ->
      actor.continue(
        MetricsState(..state, google_token_ok: state.google_token_ok + 1),
      )
    IncGoogleTokenErr ->
      actor.continue(
        MetricsState(..state, google_token_err: state.google_token_err + 1),
      )
    IncJwksRefreshOk ->
      actor.continue(
        MetricsState(..state, jwks_refresh_ok: state.jwks_refresh_ok + 1),
      )
    IncJwksRefreshErr ->
      actor.continue(
        MetricsState(..state, jwks_refresh_err: state.jwks_refresh_err + 1),
      )
    IncPasskeyRegOk ->
      actor.continue(
        MetricsState(..state, passkey_reg_ok: state.passkey_reg_ok + 1),
      )
    IncPasskeyRegErr ->
      actor.continue(
        MetricsState(..state, passkey_reg_err: state.passkey_reg_err + 1),
      )
    IncPasskeyAssertOk ->
      actor.continue(
        MetricsState(..state, passkey_assert_ok: state.passkey_assert_ok + 1),
      )
    IncPasskeyAssertErr ->
      actor.continue(
        MetricsState(..state, passkey_assert_err: state.passkey_assert_err + 1),
      )
    ObserveGoogleTokenDurationMs(ms) -> {
      let clamped = case ms < 0 {
        True -> 0
        False -> ms
      }
      actor.continue(
        MetricsState(
          ..state,
          google_token_duration_ms_sum: state.google_token_duration_ms_sum
            + clamped,
          google_token_duration_ms_count: state.google_token_duration_ms_count
            + 1,
        ),
      )
    }
    Render(reply) -> {
      let body =
        "yata_login_resolution_total{outcome=\"allowed\"} "
        <> int.to_string(state.login_allowed)
        <> "\nyata_login_resolution_total{outcome=\"rejected\"} "
        <> int.to_string(state.login_rejected)
        <> "\nyata_google_token_exchange_total{outcome=\"ok\"} "
        <> int.to_string(state.google_token_ok)
        <> "\nyata_google_token_exchange_total{outcome=\"error\"} "
        <> int.to_string(state.google_token_err)
        <> "\nyata_google_token_exchange_duration_ms_sum "
        <> int.to_string(state.google_token_duration_ms_sum)
        <> "\nyata_google_token_exchange_duration_ms_count "
        <> int.to_string(state.google_token_duration_ms_count)
        <> "\nyata_jwks_refresh_total{outcome=\"ok\"} "
        <> int.to_string(state.jwks_refresh_ok)
        <> "\nyata_jwks_refresh_total{outcome=\"error\"} "
        <> int.to_string(state.jwks_refresh_err)
        <> "\nyata_passkey_registrations_total{outcome=\"ok\"} "
        <> int.to_string(state.passkey_reg_ok)
        <> "\nyata_passkey_registrations_total{outcome=\"error\"} "
        <> int.to_string(state.passkey_reg_err)
        <> "\nyata_passkey_assertions_total{outcome=\"ok\"} "
        <> int.to_string(state.passkey_assert_ok)
        <> "\nyata_passkey_assertions_total{outcome=\"error\"} "
        <> int.to_string(state.passkey_assert_err)
        <> "\n"
      process.send(reply, body)
      actor.continue(state)
    }
  }
}

fn result_map(res: Result(a, e), f: fn(a) -> b) -> Result(b, e) {
  case res {
    Ok(v) -> Ok(f(v))
    Error(e) -> Error(e)
  }
}
