import gleam/option.{type Option, None, Some}
import gleam/result
import kukuri/port/authn.{type ExternalLoginSubmission}
import kukuri/port/store.{type Repositories}
import kukuri/usecase/types.{
  type AuthStartResult, type Deps, type LoginCompleteResult,
  type LoginReturnResult, type ParResult, type UsecaseError, AuthStartResult,
  LoginCompleteResult, LoginReturnResult, ParResult,
}
import kukuri_flow.{type AuthorizationRequest}
import kukuri_grant/consent
import kukuri_session
import mikoshi_contracts
import mikoshi_kernel.{
  type AuthFlowId, type ClientId, type SessionId, type Subject, type Timestamp,
}

type LoginReturnTxOutcome {
  AcceptedReturn(LoginReturnResult)
  CommittedFlowRejection(kukuri_flow.FlowError)
}

pub fn submit_par(
  deps: Deps,
  auth_flow_id: AuthFlowId,
  request: AuthorizationRequest,
  raw_client_secret: Option(String),
) -> Result(ParResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let raw_request_uri =
    "urn:ietf:params:oauth:request_uri:" <> deps.crypto.random_token()
  let request_uri_hash = deps.crypto.sha256_hash(<<raw_request_uri:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use client <- result.try(types.require_client(repos, request.client_id))
    use _ <- result.try(types.verify_client_authentication(
      deps.crypto,
      client,
      raw_client_secret,
    ))
    use flow <- result.try(
      kukuri_flow.stage_par(
        id: auth_flow_id,
        client: client,
        request: request,
        request_uri_hash: request_uri_hash,
        now: now,
        ttl_seconds: deps.config.par_ttl_seconds,
      )
      |> result.map_error(types.Flow),
    )
    use _ <- result.try(
      repos.save_flow(flow) |> result.map_error(types.Storage),
    )
    Ok(ParResult(auth_flow_id: auth_flow_id, request_uri: raw_request_uri))
  })
}

pub fn start_authorization_from_par(
  deps: Deps,
  auth_flow_id: AuthFlowId,
  client_id: ClientId,
  raw_request_uri: String,
) -> Result(AuthStartResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let presented_uri_hash = deps.crypto.sha256_hash(<<raw_request_uri:utf8>>)
  let raw_cookie = deps.crypto.random_token()
  let cookie_hash = deps.crypto.sha256_hash(<<raw_cookie:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use client <- result.try(types.require_client(repos, client_id))
    use flow <- result.try(types.require_present(
      repos.get_flow(auth_flow_id),
      "auth_flow",
    ))
    use next <- result.try(
      kukuri_flow.start_authorization_from_par(
        flow: flow,
        client: client,
        presented_request_uri_hash: presented_uri_hash,
        browser_cookie_hash: cookie_hash,
        now: now,
        ttl_seconds: deps.config.login_ttl_seconds,
        hash_equal: deps.crypto.hash_equal,
      )
      |> result.map_error(types.Flow),
    )
    use _ <- result.try(
      repos.save_flow(next) |> result.map_error(types.Storage),
    )
    Ok(AuthStartResult(auth_flow_id: auth_flow_id, browser_cookie: raw_cookie))
  })
}

pub fn start_public_authorization(
  deps: Deps,
  auth_flow_id: AuthFlowId,
  request: AuthorizationRequest,
) -> Result(AuthStartResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let raw_cookie = deps.crypto.random_token()
  let cookie_hash = deps.crypto.sha256_hash(<<raw_cookie:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use client <- result.try(types.require_client(repos, request.client_id))
    use flow <- result.try(
      kukuri_flow.start_public_authorization(
        id: auth_flow_id,
        client: client,
        request: request,
        browser_cookie_hash: cookie_hash,
        now: now,
        ttl_seconds: deps.config.login_ttl_seconds,
      )
      |> result.map_error(types.Flow),
    )
    use _ <- result.try(
      repos.save_flow(flow) |> result.map_error(types.Storage),
    )
    Ok(AuthStartResult(auth_flow_id: auth_flow_id, browser_cookie: raw_cookie))
  })
}

pub fn complete_external_login(
  deps: Deps,
  auth_flow_id: AuthFlowId,
  submission: ExternalLoginSubmission,
) -> Result(LoginCompleteResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let precheck_now = deps.clock.now()
  use login_result <- result.try(
    deps.authn.verify_login(auth_flow_id, submission, precheck_now)
    |> result.map_error(types.Authn),
  )
  let claim_material =
    mikoshi_contracts.external_login_claim_material(login_result)
  let raw_verifier = deps.crypto.random_token()
  let verifier_hash = deps.crypto.sha256_hash(<<raw_verifier:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use flow <- result.try(types.require_present(
      repos.get_flow(auth_flow_id),
      "auth_flow",
    ))
    use next <- result.try(
      kukuri_flow.complete_external_login(
        flow: flow,
        login_result: login_result,
        verifier_hash: verifier_hash,
        now: now,
        verifier_ttl_seconds: deps.config.verifier_ttl_seconds,
      )
      |> result.map_error(types.Flow),
    )
    use _ <- result.try(
      deps.id_token_claims.validate_login_claims(claim_material)
      |> result.map_error(fn(err) {
        types.Flow(kukuri_flow.InvalidLoginClaims(err))
      }),
    )
    use _ <- result.try(
      repos.save_flow(next) |> result.map_error(types.Storage),
    )
    Ok(LoginCompleteResult(verifier: raw_verifier))
  })
}

pub fn verify_login_return(
  deps: Deps,
  auth_flow_id: AuthFlowId,
  raw_browser_cookie: String,
  raw_verifier: String,
  existing_session_id: Option(SessionId),
) -> Result(LoginReturnResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let cookie_hash = deps.crypto.sha256_hash(<<raw_browser_cookie:utf8>>)
  let verifier_hash = deps.crypto.sha256_hash(<<raw_verifier:utf8>>)
  use new_sid <- result.try(
    mikoshi_kernel.new_session_id("sess-" <> deps.crypto.random_token())
    |> result.map_error(types.Kernel),
  )
  let tx_result =
    types.with_tx(deps, fn(repos) {
      let now = deps.clock.now()
      use flow <- result.try(types.require_present(
        repos.get_flow(auth_flow_id),
        "auth_flow",
      ))
      use existing_session <- result.try(case existing_session_id {
        None -> Ok(None)
        Some(id) -> repos.get_session(id) |> result.map_error(types.Storage)
      })
      let req = kukuri_flow.flow_request(flow)
      use covered <- result.try(case kukuri_flow.flow_state(flow) {
        kukuri_flow.LoginCompletedPendingReturn(login_result:, ..) -> {
          let subject = mikoshi_contracts.external_login_subject(login_result)
          is_consent_covered(repos, subject, req)
        }
        _ -> Ok(False)
      })
      use outcome <- result.try(
        kukuri_flow.verify_login_return(
          flow: flow,
          presented_cookie_hash: cookie_hash,
          presented_verifier_hash: verifier_hash,
          existing_session: existing_session,
          new_session_id: new_sid,
          consent_already_covered: covered,
          now: now,
          consent_ttl_seconds: deps.config.consent_ttl_seconds,
          hash_equal: deps.crypto.hash_equal,
        )
        |> result.map_error(types.Flow),
      )

      case outcome {
        kukuri_flow.LoginReturnRejectedAndTerminated(flow: terminated, error:) -> {
          use _ <- result.try(
            repos.save_flow(terminated) |> result.map_error(types.Storage),
          )
          Ok(CommittedFlowRejection(error))
        }
        kukuri_flow.LoginReturnAccepted(decision) -> {
          let login_result = case kukuri_flow.flow_state(flow) {
            kukuri_flow.LoginCompletedPendingReturn(login_result:, ..) ->
              Ok(login_result)
            _ -> Error(types.NotFound("login_result"))
          }
          use lr <- result.try(login_result)
          use session_id <- result.try(apply_session_action(
            deps,
            repos,
            decision.session_action,
            new_sid,
            lr,
            now,
          ))
          use _ <- result.try(
            repos.save_flow(decision.flow) |> result.map_error(types.Storage),
          )
          Ok(
            AcceptedReturn(LoginReturnResult(
              session_id: session_id,
              next_step: decision.next_step,
            )),
          )
        }
      }
    })

  case tx_result {
    Ok(AcceptedReturn(res)) -> Ok(res)
    Ok(CommittedFlowRejection(err)) -> Error(types.Flow(err))
    Error(err) -> Error(err)
  }
}

pub fn approve_consent_and_issue_code(
  deps: Deps,
  auth_flow_id: AuthFlowId,
  session_id: SessionId,
) -> Result(String, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let raw_code = deps.crypto.random_token()
  let code_hash = deps.crypto.sha256_hash(<<raw_code:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use flow <- result.try(types.require_present(
      repos.get_flow(auth_flow_id),
      "auth_flow",
    ))
    use login_result <- result.try(require_awaiting_consent(flow))
    let subject = mikoshi_contracts.external_login_subject(login_result)
    let req = kukuri_flow.flow_request(flow)
    use existing_consent <- result.try(
      repos.get_consent(subject, req.client_id)
      |> result.map_error(types.Storage),
    )
    use updated_consent <- result.try(case existing_consent {
      Some(existing) ->
        consent.record_approval(existing, req.scopes, req.resources, now)
        |> result.map_error(types.Consent)
      None ->
        consent.new(
          subject: subject,
          client_id: req.client_id,
          issuer_resource: mikoshi_kernel.issuer_uri_to_resource_uri(
            deps.config.issuer,
          ),
          scopes: req.scopes,
          resources: req.resources,
          granted_at: now,
        )
        |> result.map_error(types.Consent)
    })
    use _ <- result.try(
      repos.save_consent(updated_consent) |> result.map_error(types.Storage),
    )
    use issued <- result.try(
      kukuri_flow.issue_authorization_code(
        flow: flow,
        session_id: session_id,
        code_hash: code_hash,
        now: now,
        code_ttl_seconds: deps.config.code_ttl_seconds,
      )
      |> result.map_error(types.Flow),
    )
    use _ <- result.try(
      repos.save_flow(issued) |> result.map_error(types.Storage),
    )
    Ok(raw_code)
  })
}

pub fn issue_code_with_skipped_consent(
  deps: Deps,
  auth_flow_id: AuthFlowId,
  session_id: SessionId,
) -> Result(String, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let raw_code = deps.crypto.random_token()
  let code_hash = deps.crypto.sha256_hash(<<raw_code:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use flow <- result.try(types.require_present(
      repos.get_flow(auth_flow_id),
      "auth_flow",
    ))
    use login_result <- result.try(require_awaiting_consent(flow))
    let subject = mikoshi_contracts.external_login_subject(login_result)
    let req = kukuri_flow.flow_request(flow)
    use covered <- result.try(is_consent_covered(repos, subject, req))
    use _ <- result.try(case covered {
      True -> Ok(Nil)
      False -> Error(types.ConsentNotCovered)
    })
    use issued <- result.try(
      kukuri_flow.issue_authorization_code(
        flow: flow,
        session_id: session_id,
        code_hash: code_hash,
        now: now,
        code_ttl_seconds: deps.config.code_ttl_seconds,
      )
      |> result.map_error(types.Flow),
    )
    use _ <- result.try(
      repos.save_flow(issued) |> result.map_error(types.Storage),
    )
    Ok(raw_code)
  })
}

fn require_awaiting_consent(
  flow: kukuri_flow.AuthFlow,
) -> Result(mikoshi_contracts.ExternalLoginResult, UsecaseError) {
  case kukuri_flow.flow_state(flow) {
    kukuri_flow.AwaitingExternalConsent(login_result:, ..) -> Ok(login_result)
    state ->
      Error(
        types.Flow(kukuri_flow.InvalidFlowState(
          expected: kukuri_flow.AwaitingExternalConsentState,
          actual: flow_state_kind(state),
        )),
      )
  }
}

fn flow_state_kind(state: kukuri_flow.FlowState) -> kukuri_flow.FlowStateKind {
  case state {
    kukuri_flow.ParStaged(..) -> kukuri_flow.ParStagedState
    kukuri_flow.AwaitingExternalLogin(..) ->
      kukuri_flow.AwaitingExternalLoginState
    kukuri_flow.LoginCompletedPendingReturn(..) ->
      kukuri_flow.LoginCompletedPendingReturnState
    kukuri_flow.AwaitingExternalConsent(..) ->
      kukuri_flow.AwaitingExternalConsentState
    kukuri_flow.AuthorizationCodeIssued(..) ->
      kukuri_flow.AuthorizationCodeIssuedState
    kukuri_flow.FlowTerminated(..) -> kukuri_flow.FlowTerminatedState
  }
}

fn is_consent_covered(
  repos: Repositories,
  subject: Subject,
  req: AuthorizationRequest,
) -> Result(Bool, UsecaseError) {
  use stored_opt <- result.try(
    repos.get_consent(subject, req.client_id) |> result.map_error(types.Storage),
  )
  case stored_opt {
    None -> Ok(False)
    Some(stored) ->
      case consent.should_skip_consent(stored, req.scopes, req.resources) {
        Ok(True) -> Ok(True)
        Ok(False) | Error(_) -> Ok(False)
      }
  }
}

fn apply_session_action(
  deps: Deps,
  repos: Repositories,
  action: kukuri_flow.SessionAction,
  new_sid: SessionId,
  login_result: mikoshi_contracts.ExternalLoginResult,
  now: Timestamp,
) -> Result(SessionId, UsecaseError) {
  case action {
    kukuri_flow.ReuseExistingSession(session_id:) -> {
      use sess <- result.try(types.require_present(
        repos.get_session(session_id),
        "session",
      ))
      use touched <- result.try(
        kukuri_session.touch(sess, now) |> result.map_error(types.Session),
      )
      use _ <- result.try(
        repos.save_session(touched) |> result.map_error(types.Storage),
      )
      Ok(session_id)
    }
    kukuri_flow.CreateNewSession(subject:) -> {
      use sess <- result.try(create_session(
        deps,
        new_sid,
        subject,
        login_result,
        now,
      ))
      use _ <- result.try(
        repos.save_session(sess) |> result.map_error(types.Storage),
      )
      Ok(new_sid)
    }
    kukuri_flow.SwitchAccountTerminateOld(
      old_session_id:,
      new_subject:,
      termination_reason:,
    ) -> {
      use old_sess <- result.try(types.require_present(
        repos.get_session(old_session_id),
        "session",
      ))
      use #(terminated, jobs) <- result.try(
        kukuri_session.terminate(old_sess, now, termination_reason)
        |> result.map_error(types.Session),
      )
      use _ <- result.try(
        repos.save_session(terminated) |> result.map_error(types.Storage),
      )
      use _ <- result.try(
        repos.enqueue_bcl_jobs(jobs) |> result.map_error(types.Storage),
      )
      use new_sess <- result.try(create_session(
        deps,
        new_sid,
        new_subject,
        login_result,
        now,
      ))
      use _ <- result.try(
        repos.save_session(new_sess) |> result.map_error(types.Storage),
      )
      Ok(new_sid)
    }
  }
}

fn create_session(
  deps: Deps,
  session_id: SessionId,
  subject: Subject,
  login_result: mikoshi_contracts.ExternalLoginResult,
  now: Timestamp,
) -> Result(kukuri_session.Session, UsecaseError) {
  use oidc_sid <- result.try(
    kukuri_session.new_oidc_sid("sid-" <> deps.crypto.random_token())
    |> result.map_error(types.Session),
  )
  let cookie_hash = deps.crypto.sha256_hash(<<deps.crypto.random_token():utf8>>)
  let authenticated_at =
    mikoshi_kernel.timestamp_min(
      mikoshi_contracts.external_login_authenticated_at(login_result),
      now,
    )
  kukuri_session.new(
    id: session_id,
    oidc_sid: oidc_sid,
    subject: subject,
    cookie_hash: cookie_hash,
    authenticated_at: authenticated_at,
    amr: mikoshi_contracts.external_login_amr(login_result),
    acr: mikoshi_contracts.external_login_acr(login_result),
    created_at: now,
    idle_timeout_seconds: deps.config.session_idle_ttl_seconds,
    absolute_timeout_seconds: deps.config.session_absolute_ttl_seconds,
  )
  |> result.map_error(types.Session)
}
