import gleam/option.{type Option, None, Some}
import gleam/result
import kukuri/port/authn.{type ExternalLoginSubmission}
import kukuri/port/store.{type Repositories}
import kukuri/usecase/types.{
  type AuthStartResult, type Deps, type LoginCompleteResult,
  type LoginReturnResult, type ParResult, type UsecaseError, AuthStartResult,
  LoginCompleteResult, LoginReturnResult, ParResult, ProceedToExternalLogin,
  ProceedWithActiveSession,
}
import kukuri_flow.{type AuthorizationRequest}
import kukuri_grant/consent
import kukuri_session
import mikoshi_contracts
import mikoshi_kernel.{
  type AuthFlowId, type ClientId, type SessionId, type Subject, type Timestamp,
  type TokenHash,
}
import mikoshi_kernel/credential.{
  type AuthorizationCode, type ConsentCsrfToken, type FlowBrowserCookie,
  type LoginVerifier, type SessionCookie,
}

type LoginReturnTxOutcome {
  AcceptedReturn(LoginReturnResult)
  CommittedFlowRejection(kukuri_flow.FlowError)
}

pub fn submit_par(
  deps: Deps,
  request: AuthorizationRequest,
  raw_client_secret: Option(String),
) -> Result(ParResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  use auth_flow_id <- result.try(
    mikoshi_kernel.new_auth_flow_id("flow-" <> deps.crypto.random_token())
    |> result.map_error(types.Kernel),
  )
  let uri_secret = deps.crypto.random_token()
  use request_uri <- result.try(
    credential.new_par_request_uri(auth_flow_id, uri_secret)
    |> result.map_error(types.Credential),
  )
  let request_uri_hash = deps.crypto.sha256_hash(<<uri_secret:utf8>>)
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
      repos.insert_flow(flow) |> result.map_error(types.Storage),
    )
    Ok(ParResult(auth_flow_id: auth_flow_id, request_uri: request_uri))
  })
}

pub fn start_authorization_from_par(
  deps: Deps,
  client_id: ClientId,
  raw_request_uri: String,
  existing_session_cookie: Option(SessionCookie),
) -> Result(AuthStartResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  use parsed_uri <- result.try(
    case credential.parse_par_request_uri(raw_request_uri) {
      Ok(uri) -> Ok(uri)
      Error(_) -> {
        types.dummy_hash_check(deps, raw_request_uri)
        Error(types.Flow(kukuri_flow.InvalidRequestUri))
      }
    },
  )
  let flow_id = credential.par_request_uri_flow_id(parsed_uri)
  let uri_secret = credential.par_request_uri_secret(parsed_uri)
  let presented_uri_hash = deps.crypto.sha256_hash(<<uri_secret:utf8>>)
  let cookie_secret = deps.crypto.random_token()
  use browser_cookie <- result.try(
    credential.new_flow_browser_cookie(flow_id, cookie_secret)
    |> result.map_error(types.Credential),
  )
  let cookie_hash = deps.crypto.sha256_hash(<<cookie_secret:utf8>>)
  let csrf_secret = deps.crypto.random_token()
  use consent_csrf_token <- result.try(
    credential.new_consent_csrf_token(flow_id, csrf_secret)
    |> result.map_error(types.Credential),
  )
  let consent_csrf_hash = deps.crypto.sha256_hash(<<csrf_secret:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use client <- result.try(types.require_client(repos, client_id))
    use flow <- result.try(case repos.get_flow(flow_id) {
      Ok(Some(f)) ->
        case kukuri_flow.flow_state(f) {
          kukuri_flow.ParStaged(request_uri_hash:, ..) ->
            case deps.crypto.hash_equal(presented_uri_hash, request_uri_hash) {
              True -> Ok(f)
              False -> Error(types.Flow(kukuri_flow.InvalidRequestUri))
            }
          _ -> {
            types.dummy_hash_check(deps, uri_secret)
            Error(types.Flow(kukuri_flow.InvalidRequestUri))
          }
        }
      Ok(None) -> {
        types.dummy_hash_check(deps, uri_secret)
        Error(types.Flow(kukuri_flow.InvalidRequestUri))
      }
      Error(err) -> Error(types.Storage(err))
    })
    use active_session <- result.try(resolve_active_session_by_cookie(
      deps,
      repos,
      existing_session_cookie,
      now,
    ))
    case active_session {
      Some(sess) -> {
        let req = kukuri_flow.flow_request(flow)
        use covered <- result.try(is_consent_covered(
          repos,
          kukuri_session.session_subject(sess),
          req,
        ))
        use #(next, next_step) <- result.try(
          kukuri_flow.start_authorization_from_par_with_session(
            flow: flow,
            client: client,
            presented_request_uri_hash: presented_uri_hash,
            browser_cookie_hash: cookie_hash,
            consent_csrf_hash: consent_csrf_hash,
            session: sess,
            consent_already_covered: covered,
            now: now,
            consent_ttl_seconds: deps.config.consent_ttl_seconds,
            hash_equal: deps.crypto.hash_equal,
          )
          |> result.map_error(types.Flow),
        )
        use touched <- result.try(
          kukuri_session.touch(sess, now) |> result.map_error(types.Session),
        )
        use _ <- result.try(
          repos.update_session(touched) |> result.map_error(types.Storage),
        )
        use _ <- result.try(
          repos.update_flow(next) |> result.map_error(types.Storage),
        )
        Ok(AuthStartResult(
          auth_flow_id: flow_id,
          browser_cookie: browser_cookie,
          step: ProceedWithActiveSession(
            session_id: kukuri_session.session_id(sess),
            next_step: next_step,
            consent_csrf_token: consent_csrf_token,
          ),
        ))
      }
      None -> {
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
          repos.update_flow(next) |> result.map_error(types.Storage),
        )
        Ok(AuthStartResult(
          auth_flow_id: flow_id,
          browser_cookie: browser_cookie,
          step: ProceedToExternalLogin,
        ))
      }
    }
  })
}

pub fn start_public_authorization(
  deps: Deps,
  request: AuthorizationRequest,
  existing_session_cookie: Option(SessionCookie),
) -> Result(AuthStartResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  use auth_flow_id <- result.try(
    mikoshi_kernel.new_auth_flow_id("flow-" <> deps.crypto.random_token())
    |> result.map_error(types.Kernel),
  )
  let cookie_secret = deps.crypto.random_token()
  use browser_cookie <- result.try(
    credential.new_flow_browser_cookie(auth_flow_id, cookie_secret)
    |> result.map_error(types.Credential),
  )
  let cookie_hash = deps.crypto.sha256_hash(<<cookie_secret:utf8>>)
  let csrf_secret = deps.crypto.random_token()
  use consent_csrf_token <- result.try(
    credential.new_consent_csrf_token(auth_flow_id, csrf_secret)
    |> result.map_error(types.Credential),
  )
  let consent_csrf_hash = deps.crypto.sha256_hash(<<csrf_secret:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use client <- result.try(types.require_client(repos, request.client_id))
    use active_session <- result.try(resolve_active_session_by_cookie(
      deps,
      repos,
      existing_session_cookie,
      now,
    ))
    case active_session {
      Some(sess) -> {
        use covered <- result.try(is_consent_covered(
          repos,
          kukuri_session.session_subject(sess),
          request,
        ))
        use #(flow, next_step) <- result.try(
          kukuri_flow.start_public_authorization_with_session(
            id: auth_flow_id,
            client: client,
            request: request,
            browser_cookie_hash: cookie_hash,
            consent_csrf_hash: consent_csrf_hash,
            session: sess,
            consent_already_covered: covered,
            now: now,
            consent_ttl_seconds: deps.config.consent_ttl_seconds,
          )
          |> result.map_error(types.Flow),
        )
        use touched <- result.try(
          kukuri_session.touch(sess, now) |> result.map_error(types.Session),
        )
        use _ <- result.try(
          repos.update_session(touched) |> result.map_error(types.Storage),
        )
        use _ <- result.try(
          repos.insert_flow(flow) |> result.map_error(types.Storage),
        )
        Ok(AuthStartResult(
          auth_flow_id: auth_flow_id,
          browser_cookie: browser_cookie,
          step: ProceedWithActiveSession(
            session_id: kukuri_session.session_id(sess),
            next_step: next_step,
            consent_csrf_token: consent_csrf_token,
          ),
        ))
      }
      None -> {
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
          repos.insert_flow(flow) |> result.map_error(types.Storage),
        )
        Ok(AuthStartResult(
          auth_flow_id: auth_flow_id,
          browser_cookie: browser_cookie,
          step: ProceedToExternalLogin,
        ))
      }
    }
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
  let verifier_secret = deps.crypto.random_token()
  use verifier <- result.try(
    credential.new_login_verifier(auth_flow_id, verifier_secret)
    |> result.map_error(types.Credential),
  )
  let verifier_hash = deps.crypto.sha256_hash(<<verifier_secret:utf8>>)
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
      repos.update_flow(next) |> result.map_error(types.Storage),
    )
    Ok(LoginCompleteResult(verifier: verifier))
  })
}

pub fn verify_login_return(
  deps: Deps,
  browser_cookie: FlowBrowserCookie,
  verifier: LoginVerifier,
  existing_session_cookie: Option(SessionCookie),
) -> Result(LoginReturnResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let auth_flow_id = credential.login_verifier_flow_id(verifier)
  let cookie_secret = credential.flow_browser_cookie_secret(browser_cookie)
  // R-65: reject mismatched flow browser cookies without terminating the target flow.
  use _ <- result.try(
    case
      credential.flow_browser_cookie_flow_id(browser_cookie) == auth_flow_id
    {
      True -> Ok(Nil)
      False -> {
        types.dummy_hash_check(deps, cookie_secret)
        Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
      }
    },
  )
  let cookie_hash = deps.crypto.sha256_hash(<<cookie_secret:utf8>>)
  let verifier_secret = credential.login_verifier_secret(verifier)
  let verifier_hash = deps.crypto.sha256_hash(<<verifier_secret:utf8>>)
  use new_sid <- result.try(
    mikoshi_kernel.new_session_id("sess-" <> deps.crypto.random_token())
    |> result.map_error(types.Kernel),
  )
  let new_session_secret = deps.crypto.random_token()
  use new_session_cookie <- result.try(
    credential.new_session_cookie(new_sid, new_session_secret)
    |> result.map_error(types.Credential),
  )
  let new_cookie_hash = deps.crypto.sha256_hash(<<new_session_secret:utf8>>)
  let consent_csrf_secret = deps.crypto.random_token()
  use consent_csrf_token <- result.try(
    credential.new_consent_csrf_token(auth_flow_id, consent_csrf_secret)
    |> result.map_error(types.Credential),
  )
  let consent_csrf_hash = deps.crypto.sha256_hash(<<consent_csrf_secret:utf8>>)
  let tx_result =
    types.with_tx(deps, fn(repos) {
      let now = deps.clock.now()
      use flow <- result.try(types.require_present(
        repos.get_flow(auth_flow_id),
        "auth_flow",
      ))
      use existing_session <- result.try(resolve_session_by_cookie(
        deps,
        repos,
        existing_session_cookie,
      ))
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
          consent_csrf_hash: consent_csrf_hash,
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
            repos.update_flow(terminated) |> result.map_error(types.Storage),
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
          use #(session_id, session_cookie) <- result.try(apply_session_action(
            deps,
            repos,
            decision.session_action,
            new_sid,
            new_session_cookie,
            new_cookie_hash,
            existing_session_cookie,
            lr,
            now,
          ))
          use _ <- result.try(
            repos.update_flow(decision.flow) |> result.map_error(types.Storage),
          )
          Ok(
            AcceptedReturn(LoginReturnResult(
              session_id: session_id,
              session_cookie: session_cookie,
              next_step: decision.next_step,
              consent_csrf_token: consent_csrf_token,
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
  browser_cookie: FlowBrowserCookie,
  session_cookie: SessionCookie,
  consent_csrf_token: ConsentCsrfToken,
) -> Result(AuthorizationCode, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let auth_flow_id = credential.consent_csrf_token_flow_id(consent_csrf_token)
  let cookie_secret = credential.flow_browser_cookie_secret(browser_cookie)
  use _ <- result.try(
    case
      credential.flow_browser_cookie_flow_id(browser_cookie) == auth_flow_id
    {
      True -> Ok(Nil)
      False -> {
        types.dummy_hash_check(deps, cookie_secret)
        Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
      }
    },
  )
  let cookie_hash = deps.crypto.sha256_hash(<<cookie_secret:utf8>>)
  let csrf_secret = credential.consent_csrf_token_secret(consent_csrf_token)
  let csrf_hash = deps.crypto.sha256_hash(<<csrf_secret:utf8>>)
  let code_secret = deps.crypto.random_token()
  use auth_code <- result.try(
    credential.new_authorization_code(auth_flow_id, code_secret)
    |> result.map_error(types.Credential),
  )
  let code_hash = deps.crypto.sha256_hash(<<code_secret:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use session_opt <- result.try(resolve_session_by_cookie(
      deps,
      repos,
      Some(session_cookie),
    ))
    use session <- result.try(case session_opt {
      Some(s) -> Ok(s)
      None -> Error(types.NotFound("session"))
    })
    use touched <- result.try(
      kukuri_session.touch(session, now) |> result.map_error(types.Session),
    )
    use flow <- result.try(types.require_present(
      repos.get_flow(auth_flow_id),
      "auth_flow",
    ))
    use login_result <- result.try(require_consent_login_result(flow))
    use consented <- result.try(
      kukuri_flow.record_consent_approval(
        flow: flow,
        presented_cookie_hash: cookie_hash,
        presented_csrf_hash: csrf_hash,
        session_id: kukuri_session.session_id(touched),
        now: now,
        hash_equal: deps.crypto.hash_equal,
      )
      |> result.map_error(types.Flow),
    )
    use issued <- result.try(
      kukuri_flow.issue_authorization_code(
        flow: consented,
        presented_cookie_hash: cookie_hash,
        session_id: kukuri_session.session_id(touched),
        code_hash: code_hash,
        now: now,
        code_ttl_seconds: deps.config.code_ttl_seconds,
        hash_equal: deps.crypto.hash_equal,
      )
      |> result.map_error(types.Flow),
    )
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
    use _ <- result.try(
      repos.update_session(touched) |> result.map_error(types.Storage),
    )
    use _ <- result.try(
      repos.update_flow(issued) |> result.map_error(types.Storage),
    )
    Ok(auth_code)
  })
}

pub fn issue_code_with_skipped_consent(
  deps: Deps,
  browser_cookie: FlowBrowserCookie,
  session_cookie: SessionCookie,
) -> Result(AuthorizationCode, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let auth_flow_id = credential.flow_browser_cookie_flow_id(browser_cookie)
  let cookie_secret = credential.flow_browser_cookie_secret(browser_cookie)
  let cookie_hash = deps.crypto.sha256_hash(<<cookie_secret:utf8>>)
  let code_secret = deps.crypto.random_token()
  use auth_code <- result.try(
    credential.new_authorization_code(auth_flow_id, code_secret)
    |> result.map_error(types.Credential),
  )
  let code_hash = deps.crypto.sha256_hash(<<code_secret:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use session_opt <- result.try(resolve_session_by_cookie(
      deps,
      repos,
      Some(session_cookie),
    ))
    use session <- result.try(case session_opt {
      Some(s) -> Ok(s)
      None -> Error(types.NotFound("session"))
    })
    use touched <- result.try(
      kukuri_session.touch(session, now) |> result.map_error(types.Session),
    )
    use flow <- result.try(types.require_present(
      repos.get_flow(auth_flow_id),
      "auth_flow",
    ))
    use login_result <- result.try(require_consent_satisfied_login_result(flow))
    use _ <- result.try(case kukuri_flow.flow_state(flow) {
      kukuri_flow.ConsentSatisfied(
        browser_cookie_hash:,
        session_id: expected_sid,
        ..,
      ) -> {
        use _ <- result.try(
          case deps.crypto.hash_equal(cookie_hash, browser_cookie_hash) {
            True -> Ok(Nil)
            False -> Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
          },
        )
        let actual_sid = kukuri_session.session_id(touched)
        case actual_sid == expected_sid {
          True -> Ok(Nil)
          False ->
            Error(
              types.Flow(kukuri_flow.SessionIdMismatch(
                expected: expected_sid,
                actual: actual_sid,
              )),
            )
        }
      }
      _ -> Ok(Nil)
    })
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
        presented_cookie_hash: cookie_hash,
        session_id: kukuri_session.session_id(touched),
        code_hash: code_hash,
        now: now,
        code_ttl_seconds: deps.config.code_ttl_seconds,
        hash_equal: deps.crypto.hash_equal,
      )
      |> result.map_error(types.Flow),
    )
    use _ <- result.try(
      repos.update_session(touched) |> result.map_error(types.Storage),
    )
    use _ <- result.try(
      repos.update_flow(issued) |> result.map_error(types.Storage),
    )
    Ok(auth_code)
  })
}

fn resolve_session_by_cookie(
  deps: Deps,
  repos: Repositories,
  session_cookie: Option(SessionCookie),
) -> Result(Option(kukuri_session.Session), UsecaseError) {
  case session_cookie {
    None -> Ok(None)
    Some(cookie) -> {
      let sid = credential.session_cookie_session_id(cookie)
      let secret = credential.session_cookie_secret(cookie)
      let presented_hash = deps.crypto.sha256_hash(<<secret:utf8>>)
      use sess_opt <- result.try(
        repos.get_session(sid) |> result.map_error(types.Storage),
      )
      case sess_opt {
        Some(sess) ->
          case
            deps.crypto.hash_equal(
              presented_hash,
              kukuri_session.session_cookie_hash(sess),
            )
          {
            True -> Ok(Some(sess))
            False -> Ok(None)
          }
        None -> {
          types.dummy_hash_check(deps, secret)
          Ok(None)
        }
      }
    }
  }
}

fn resolve_active_session_by_cookie(
  deps: Deps,
  repos: Repositories,
  existing_session_cookie: Option(SessionCookie),
  now: Timestamp,
) -> Result(Option(kukuri_session.Session), UsecaseError) {
  use sess_opt <- result.try(resolve_session_by_cookie(
    deps,
    repos,
    existing_session_cookie,
  ))
  case sess_opt {
    Some(sess) ->
      case kukuri_session.is_active_at(sess, now) {
        True -> Ok(Some(sess))
        False -> Ok(None)
      }
    None -> Ok(None)
  }
}

fn require_consent_login_result(
  flow: kukuri_flow.AuthFlow,
) -> Result(mikoshi_contracts.ExternalLoginResult, UsecaseError) {
  case kukuri_flow.flow_state(flow) {
    kukuri_flow.AwaitingExternalConsent(login_result:, ..)
    | kukuri_flow.ConsentSatisfied(login_result:, ..) -> Ok(login_result)
    state ->
      Error(
        types.Flow(kukuri_flow.InvalidFlowState(
          expected: kukuri_flow.AwaitingExternalConsentState,
          actual: kukuri_flow.flow_state_kind(state),
        )),
      )
  }
}

fn require_consent_satisfied_login_result(
  flow: kukuri_flow.AuthFlow,
) -> Result(mikoshi_contracts.ExternalLoginResult, UsecaseError) {
  case kukuri_flow.flow_state(flow) {
    kukuri_flow.ConsentSatisfied(login_result:, ..) -> Ok(login_result)
    state ->
      Error(
        types.Flow(kukuri_flow.InvalidFlowState(
          expected: kukuri_flow.ConsentSatisfiedState,
          actual: kukuri_flow.flow_state_kind(state),
        )),
      )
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
  new_session_cookie: SessionCookie,
  new_cookie_hash: TokenHash,
  existing_session_cookie: Option(SessionCookie),
  login_result: mikoshi_contracts.ExternalLoginResult,
  now: Timestamp,
) -> Result(#(SessionId, SessionCookie), UsecaseError) {
  case action {
    kukuri_flow.ReuseExistingSession(session_id:) -> {
      use reused_cookie <- result.try(case existing_session_cookie {
        Some(cookie) -> Ok(cookie)
        None -> Error(types.NotFound("session_cookie"))
      })
      use sess <- result.try(types.require_present(
        repos.get_session(session_id),
        "session",
      ))
      use touched <- result.try(
        kukuri_session.touch(sess, now) |> result.map_error(types.Session),
      )
      use _ <- result.try(
        repos.update_session(touched) |> result.map_error(types.Storage),
      )
      Ok(#(session_id, reused_cookie))
    }
    kukuri_flow.CreateNewSession(subject:) -> {
      use sess <- result.try(create_session(
        deps,
        new_sid,
        subject,
        new_cookie_hash,
        login_result,
        now,
      ))
      use _ <- result.try(
        repos.insert_session(sess) |> result.map_error(types.Storage),
      )
      Ok(#(new_sid, new_session_cookie))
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
        repos.update_session(terminated) |> result.map_error(types.Storage),
      )
      use _ <- result.try(types.revoke_session_grants_and_tokens(
        repos,
        old_session_id,
        now,
      ))
      use _ <- result.try(
        repos.enqueue_bcl_jobs(jobs) |> result.map_error(types.Storage),
      )
      use new_sess <- result.try(create_session(
        deps,
        new_sid,
        new_subject,
        new_cookie_hash,
        login_result,
        now,
      ))
      use _ <- result.try(
        repos.insert_session(new_sess) |> result.map_error(types.Storage),
      )
      Ok(#(new_sid, new_session_cookie))
    }
  }
}

fn create_session(
  deps: Deps,
  session_id: SessionId,
  subject: Subject,
  cookie_hash: TokenHash,
  login_result: mikoshi_contracts.ExternalLoginResult,
  now: Timestamp,
) -> Result(kukuri_session.Session, UsecaseError) {
  use oidc_sid <- result.try(
    kukuri_session.new_oidc_sid("sid-" <> deps.crypto.random_token())
    |> result.map_error(types.Session),
  )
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
