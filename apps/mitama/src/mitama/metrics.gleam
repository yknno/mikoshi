import gleam/erlang/process.{type Subject}
import gleam/int
import gleam/otp/actor
import gleam/otp/supervision

/// Lightweight label-bounded Prometheus counter actor for `mitama` observability.
/// Never records high-cardinality identifiers (`subject`, `org_id`, or `email`).
pub type MetricsHandle {
  MetricsHandle(subject: Subject(MetricsMsg))
}

pub type DeactivationMetricKind {
  MetricAccountSuspend
  MetricAccountReclaim
  MetricIdentityUnlink
  MetricSelfWithdraw
  MetricOrgSuspend
  MetricOrgDissolve
}

pub type MetricsMsg {
  IncLoginAllowed
  IncLoginRejected
  IncDeactivationOk(kind: DeactivationMetricKind)
  IncDeactivationErr(kind: DeactivationMetricKind)
  IncAccessCheckAllowed
  IncAccessCheckDenied
  IncAccessCheckUnauthorizedClient
  IncAccessCheckError
  Render(reply: Subject(String))
}

pub type MetricsState {
  MetricsState(
    login_allowed: Int,
    login_rejected: Int,
    deact_account_suspend_ok: Int,
    deact_account_suspend_err: Int,
    deact_account_reclaim_ok: Int,
    deact_account_reclaim_err: Int,
    deact_identity_unlink_ok: Int,
    deact_identity_unlink_err: Int,
    deact_self_withdraw_ok: Int,
    deact_self_withdraw_err: Int,
    deact_org_suspend_ok: Int,
    deact_org_suspend_err: Int,
    deact_org_dissolve_ok: Int,
    deact_org_dissolve_err: Int,
    access_check_allowed: Int,
    access_check_denied: Int,
    access_check_unauthorized_client: Int,
    access_check_error: Int,
  )
}

pub fn initial_state() -> MetricsState {
  MetricsState(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
}

pub fn start_unsupervised() -> Result(MetricsHandle, actor.StartError) {
  case
    actor.new(initial_state())
    |> actor.on_message(handle_msg)
    |> actor.start
  {
    Ok(started) -> Ok(MetricsHandle(started.data))
    Error(err) -> Error(err)
  }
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

pub fn inc_deactivation_ok(
  h: MetricsHandle,
  kind: DeactivationMetricKind,
) -> Nil {
  process.send(h.subject, IncDeactivationOk(kind))
}

pub fn inc_deactivation_err(
  h: MetricsHandle,
  kind: DeactivationMetricKind,
) -> Nil {
  process.send(h.subject, IncDeactivationErr(kind))
}

pub fn inc_access_check_allowed(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncAccessCheckAllowed)
}

pub fn inc_access_check_denied(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncAccessCheckDenied)
}

pub fn inc_access_check_unauthorized_client(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncAccessCheckUnauthorizedClient)
}

pub fn inc_access_check_error(h: MetricsHandle) -> Nil {
  process.send(h.subject, IncAccessCheckError)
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
    IncDeactivationOk(MetricAccountSuspend) ->
      actor.continue(
        MetricsState(
          ..state,
          deact_account_suspend_ok: state.deact_account_suspend_ok + 1,
        ),
      )
    IncDeactivationErr(MetricAccountSuspend) ->
      actor.continue(
        MetricsState(
          ..state,
          deact_account_suspend_err: state.deact_account_suspend_err + 1,
        ),
      )
    IncDeactivationOk(MetricAccountReclaim) ->
      actor.continue(
        MetricsState(
          ..state,
          deact_account_reclaim_ok: state.deact_account_reclaim_ok + 1,
        ),
      )
    IncDeactivationErr(MetricAccountReclaim) ->
      actor.continue(
        MetricsState(
          ..state,
          deact_account_reclaim_err: state.deact_account_reclaim_err + 1,
        ),
      )
    IncDeactivationOk(MetricIdentityUnlink) ->
      actor.continue(
        MetricsState(
          ..state,
          deact_identity_unlink_ok: state.deact_identity_unlink_ok + 1,
        ),
      )
    IncDeactivationErr(MetricIdentityUnlink) ->
      actor.continue(
        MetricsState(
          ..state,
          deact_identity_unlink_err: state.deact_identity_unlink_err + 1,
        ),
      )
    IncDeactivationOk(MetricSelfWithdraw) ->
      actor.continue(
        MetricsState(
          ..state,
          deact_self_withdraw_ok: state.deact_self_withdraw_ok + 1,
        ),
      )
    IncDeactivationErr(MetricSelfWithdraw) ->
      actor.continue(
        MetricsState(
          ..state,
          deact_self_withdraw_err: state.deact_self_withdraw_err + 1,
        ),
      )
    IncDeactivationOk(MetricOrgSuspend) ->
      actor.continue(
        MetricsState(
          ..state,
          deact_org_suspend_ok: state.deact_org_suspend_ok + 1,
        ),
      )
    IncDeactivationErr(MetricOrgSuspend) ->
      actor.continue(
        MetricsState(
          ..state,
          deact_org_suspend_err: state.deact_org_suspend_err + 1,
        ),
      )
    IncDeactivationOk(MetricOrgDissolve) ->
      actor.continue(
        MetricsState(
          ..state,
          deact_org_dissolve_ok: state.deact_org_dissolve_ok + 1,
        ),
      )
    IncDeactivationErr(MetricOrgDissolve) ->
      actor.continue(
        MetricsState(
          ..state,
          deact_org_dissolve_err: state.deact_org_dissolve_err + 1,
        ),
      )
    IncAccessCheckAllowed ->
      actor.continue(
        MetricsState(
          ..state,
          access_check_allowed: state.access_check_allowed + 1,
        ),
      )
    IncAccessCheckDenied ->
      actor.continue(
        MetricsState(
          ..state,
          access_check_denied: state.access_check_denied + 1,
        ),
      )
    IncAccessCheckUnauthorizedClient ->
      actor.continue(
        MetricsState(
          ..state,
          access_check_unauthorized_client: state.access_check_unauthorized_client
            + 1,
        ),
      )
    IncAccessCheckError ->
      actor.continue(
        MetricsState(..state, access_check_error: state.access_check_error + 1),
      )
    Render(reply) -> {
      let body =
        "# HELP mitama_login_resolutions_total Total external login resolutions.\n"
        <> "# TYPE mitama_login_resolutions_total counter\n"
        <> "mitama_login_resolutions_total{outcome=\"allowed\"} "
        <> int.to_string(state.login_allowed)
        <> "\nmitama_login_resolutions_total{outcome=\"rejected\"} "
        <> int.to_string(state.login_rejected)
        <> "\n# HELP mitama_deactivations_total Total account/org deactivation operations.\n"
        <> "# TYPE mitama_deactivations_total counter\n"
        <> "mitama_deactivations_total{kind=\"account_suspend\",outcome=\"ok\"} "
        <> int.to_string(state.deact_account_suspend_ok)
        <> "\nmitama_deactivations_total{kind=\"account_suspend\",outcome=\"error\"} "
        <> int.to_string(state.deact_account_suspend_err)
        <> "\nmitama_deactivations_total{kind=\"account_reclaim\",outcome=\"ok\"} "
        <> int.to_string(state.deact_account_reclaim_ok)
        <> "\nmitama_deactivations_total{kind=\"account_reclaim\",outcome=\"error\"} "
        <> int.to_string(state.deact_account_reclaim_err)
        <> "\nmitama_deactivations_total{kind=\"identity_unlink\",outcome=\"ok\"} "
        <> int.to_string(state.deact_identity_unlink_ok)
        <> "\nmitama_deactivations_total{kind=\"identity_unlink\",outcome=\"error\"} "
        <> int.to_string(state.deact_identity_unlink_err)
        <> "\nmitama_deactivations_total{kind=\"self_withdraw\",outcome=\"ok\"} "
        <> int.to_string(state.deact_self_withdraw_ok)
        <> "\nmitama_deactivations_total{kind=\"self_withdraw\",outcome=\"error\"} "
        <> int.to_string(state.deact_self_withdraw_err)
        <> "\nmitama_deactivations_total{kind=\"org_suspend\",outcome=\"ok\"} "
        <> int.to_string(state.deact_org_suspend_ok)
        <> "\nmitama_deactivations_total{kind=\"org_suspend\",outcome=\"error\"} "
        <> int.to_string(state.deact_org_suspend_err)
        <> "\nmitama_deactivations_total{kind=\"org_dissolve\",outcome=\"ok\"} "
        <> int.to_string(state.deact_org_dissolve_ok)
        <> "\nmitama_deactivations_total{kind=\"org_dissolve\",outcome=\"error\"} "
        <> int.to_string(state.deact_org_dissolve_err)
        <> "\n# HELP mitama_access_checks_total Total organization access check evaluations.\n"
        <> "# TYPE mitama_access_checks_total counter\n"
        <> "mitama_access_checks_total{outcome=\"allowed\"} "
        <> int.to_string(state.access_check_allowed)
        <> "\nmitama_access_checks_total{outcome=\"denied\"} "
        <> int.to_string(state.access_check_denied)
        <> "\nmitama_access_checks_total{outcome=\"unauthorized_client\"} "
        <> int.to_string(state.access_check_unauthorized_client)
        <> "\nmitama_access_checks_total{outcome=\"error\"} "
        <> int.to_string(state.access_check_error)
        <> "\n"
      process.send(reply, body)
      actor.continue(state)
    }
  }
}
