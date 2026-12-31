import gleam/bit_array
import gleam/option.{type Option, None, Some}
import gleam/result
import kukuri/port/authn.{type ExternalLoginSubmission}
import kukuri/port/crypto.{type Crypto}
import kukuri/port/store.{type Repositories}
import kukuri/usecase/error_mapping.{
  type AuthorizationRedirectTarget, AuthorizationRedirectTarget,
}
import kukuri/usecase/types.{
  type AuthStartResult, type AuthorizationCodeResult, type ConsentDenialResult,
  type ConsentPromptStatus, type Deps, type FlowExtensionResult,
  type LoginCompleteResult, type LoginReturnResult, type ParResult,
  type UsecaseError, AuthStartResult, AuthorizationCodeResult,
  ClearFlowBrowserCookie, ClearSessionCookie, ConsentAlreadySatisfied,
  ConsentCodeAlreadyIssued, ConsentDenialResult, ConsentPromptContext,
  ConsentPromptExpired, ConsentPromptRequired, CookieDirectives,
  FlowExtensionResult, KeepFlowBrowserCookie, KeepSessionCookie,
  LoginCompleteResult, LoginReturnResult, ParResult, ProceedToExternalLogin,
  ProceedWithActiveSession, RedirectAccessDenied, SetFlowBrowserCookie,
  SetSessionCookie,
}
import kukuri_client
import kukuri_flow.{type AuthorizationRequest}
import kukuri_grant/consent
import kukuri_session
import mikoshi_contracts
import mikoshi_kernel.{
  type AuthFlowId, type ClientId, type SessionId, type Subject, type Timestamp,
  type TokenHash,
}
import mikoshi_kernel/credential.{
  type ConsentCsrfToken, type FlowBrowserCookie, type LoginVerifier,
  type SessionCookie,
}

pub fn submit_par(
  deps: Deps,
  request: AuthorizationRequest,
  raw_client_secret: Option(String),
) -> Result(ParResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let client_secret_hash =
    types.prehash_client_secret(deps, request.client_id, raw_client_secret)
  let dummy_hash = types.precompute_dummy_hash(deps)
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
    use client <- result.try(types.require_client_with_dummy(
      deps.crypto,
      repos,
      request.client_id,
      client_secret_hash,
      dummy_hash,
    ))
    use _ <- result.try(types.verify_client_authentication_with_hash(
      deps.crypto,
      client,
      client_secret_hash,
      now,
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
  let dummy_hash = types.precompute_dummy_hash(deps)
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
  let prehashed_session = prehash_session_cookie(deps, existing_session_cookie)
  let fallback_session_directive = case existing_session_cookie {
    Some(_) -> ClearSessionCookie
    None -> KeepSessionCookie
  }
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
            types.dummy_compare_with(
              deps.crypto,
              presented_uri_hash,
              dummy_hash,
            )
            Error(types.Flow(kukuri_flow.InvalidRequestUri))
          }
        }
      Ok(None) -> {
        types.dummy_compare_with(deps.crypto, presented_uri_hash, dummy_hash)
        Error(types.Flow(kukuri_flow.InvalidRequestUri))
      }
      Error(err) -> Error(types.Storage(err))
    })
    let req = kukuri_flow.flow_request(flow)
    use _ <- result.try(case req.client_id == client_id {
      True -> Ok(Nil)
      False ->
        Error(
          types.Flow(kukuri_flow.ClientMismatch(
            expected: req.client_id,
            actual: client_id,
          )),
        )
    })
    use existing_session <- result.try(resolve_session_by_cookie_hash(
      deps.crypto,
      dummy_hash,
      repos,
      prehashed_session,
    ))
    case existing_session {
      Some(sess) ->
        case kukuri_session.is_active_at(sess, now) {
          True -> {
            use covered <- result.try(is_consent_covered(
              repos,
              kukuri_session.session_subject(sess),
              req,
              now,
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
            // Strict DAG write order: Flow -> Session.
            use _ <- result.try(
              repos.update_flow(next) |> result.map_error(types.Storage),
            )
            use _ <- result.try(
              repos.update_session(touched) |> result.map_error(types.Storage),
            )
            Ok(AuthStartResult(
              auth_flow_id: flow_id,
              browser_cookie: browser_cookie,
              step: ProceedWithActiveSession(
                session_id: kukuri_session.session_id(sess),
                next_step: next_step,
                consent_csrf_token: consent_csrf_for_step(
                  next_step,
                  consent_csrf_token,
                ),
              ),
              cookies: CookieDirectives(
                flow_cookie: SetFlowBrowserCookie(browser_cookie),
                session_cookie: KeepSessionCookie,
              ),
            ))
          }
          False -> {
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
            // Strict DAG write order: Flow -> Session -> Grant -> RefreshToken.
            use _ <- result.try(
              repos.update_flow(next) |> result.map_error(types.Storage),
            )
            use _ <- result.try(expire_session_if_due(repos, sess, now))
            Ok(AuthStartResult(
              auth_flow_id: flow_id,
              browser_cookie: browser_cookie,
              step: ProceedToExternalLogin,
              cookies: CookieDirectives(
                flow_cookie: SetFlowBrowserCookie(browser_cookie),
                session_cookie: ClearSessionCookie,
              ),
            ))
          }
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
          cookies: CookieDirectives(
            flow_cookie: SetFlowBrowserCookie(browser_cookie),
            session_cookie: fallback_session_directive,
          ),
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
  let dummy_hash = types.precompute_dummy_hash(deps)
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
  let prehashed_session = prehash_session_cookie(deps, existing_session_cookie)
  let fallback_session_directive = case existing_session_cookie {
    Some(_) -> ClearSessionCookie
    None -> KeepSessionCookie
  }
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use client <- result.try(types.require_client(repos, request.client_id))
    use existing_session <- result.try(resolve_session_by_cookie_hash(
      deps.crypto,
      dummy_hash,
      repos,
      prehashed_session,
    ))
    case existing_session {
      Some(sess) ->
        case kukuri_session.is_active_at(sess, now) {
          True -> {
            use covered <- result.try(is_consent_covered(
              repos,
              kukuri_session.session_subject(sess),
              request,
              now,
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
            // Strict DAG write order: Flow -> Session.
            use _ <- result.try(
              repos.insert_flow(flow) |> result.map_error(types.Storage),
            )
            use _ <- result.try(
              repos.update_session(touched) |> result.map_error(types.Storage),
            )
            Ok(AuthStartResult(
              auth_flow_id: auth_flow_id,
              browser_cookie: browser_cookie,
              step: ProceedWithActiveSession(
                session_id: kukuri_session.session_id(sess),
                next_step: next_step,
                consent_csrf_token: consent_csrf_for_step(
                  next_step,
                  consent_csrf_token,
                ),
              ),
              cookies: CookieDirectives(
                flow_cookie: SetFlowBrowserCookie(browser_cookie),
                session_cookie: KeepSessionCookie,
              ),
            ))
          }
          False -> {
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
            // Strict DAG write order: Flow -> Session -> Grant -> RefreshToken.
            use _ <- result.try(
              repos.insert_flow(flow) |> result.map_error(types.Storage),
            )
            use _ <- result.try(expire_session_if_due(repos, sess, now))
            Ok(AuthStartResult(
              auth_flow_id: auth_flow_id,
              browser_cookie: browser_cookie,
              step: ProceedToExternalLogin,
              cookies: CookieDirectives(
                flow_cookie: SetFlowBrowserCookie(browser_cookie),
                session_cookie: ClearSessionCookie,
              ),
            ))
          }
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
          cookies: CookieDirectives(
            flow_cookie: SetFlowBrowserCookie(browser_cookie),
            session_cookie: fallback_session_directive,
          ),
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
  let dummy_hash = types.precompute_dummy_hash(deps)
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
  use new_oidc_sid <- result.try(
    kukuri_session.new_oidc_sid("sid-" <> deps.crypto.random_token())
    |> result.map_error(types.Session),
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
  let prehashed_session = prehash_session_cookie(deps, existing_session_cookie)
  types.with_verdict_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use flow_opt <- result.try(
      repos.get_flow(auth_flow_id) |> result.map_error(types.Storage),
    )
    use #(flow, login_result, verifier_valid_and_fresh) <- result.try(
      case flow_opt {
        Some(f) ->
          case kukuri_flow.flow_state(f) {
            kukuri_flow.LoginCompletedPendingReturn(
              browser_cookie_hash:,
              login_result:,
              verifier_hash: expected_vh,
              verifier_expires_at:,
            ) ->
              case deps.crypto.hash_equal(cookie_hash, browser_cookie_hash) {
                True -> {
                  let valid_and_fresh =
                    deps.crypto.hash_equal(verifier_hash, expected_vh)
                    && !mikoshi_kernel.timestamp_is_at_or_after(
                      now,
                      verifier_expires_at,
                    )
                  Ok(#(f, login_result, valid_and_fresh))
                }
                False -> Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
              }
            _ -> {
              types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
              Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
            }
          }
        None -> {
          types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
          Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
        }
      },
    )
    let req = kukuri_flow.flow_request(flow)
    use #(existing_session, covered) <- result.try(
      case verifier_valid_and_fresh {
        True -> {
          use sess <- result.try(resolve_session_by_cookie_hash(
            deps.crypto,
            dummy_hash,
            repos,
            prehashed_session,
          ))
          let subject = mikoshi_contracts.external_login_subject(login_result)
          use is_covered <- result.try(is_consent_covered(
            repos,
            subject,
            req,
            now,
          ))
          Ok(#(sess, is_covered))
        }
        False -> Ok(#(None, False))
      },
    )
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
      kukuri_flow.LoginReturnRejectedAndTerminated(pending) ->
        types.commit_flow_termination_penalty(repos, pending)
      kukuri_flow.LoginReturnAccepted(decision) -> {
        use #(session_id, session_cookie, session_directive) <- result.try(
          apply_session_action(
            deps,
            repos,
            decision.flow,
            decision.session_action,
            existing_session,
            new_sid,
            new_oidc_sid,
            new_session_cookie,
            new_cookie_hash,
            existing_session_cookie,
            login_result,
            now,
          ),
        )
        Ok(
          types.CommitOk(LoginReturnResult(
            session_id: session_id,
            session_cookie: session_cookie,
            next_step: decision.next_step,
            consent_csrf_token: consent_csrf_for_step(
              decision.next_step,
              consent_csrf_token,
            ),
            cookies: CookieDirectives(
              flow_cookie: KeepFlowBrowserCookie,
              session_cookie: session_directive,
            ),
          )),
        )
      }
    }
  })
}

/// Evaluates a browser callback return from external login, supporting both
/// `LoginCompletedPendingReturn` and `LoginCancelledPendingReturn` (so a
/// cross-origin cancel clears `__Host-kukuri_flow_<id>` on the issuer origin).
pub fn verify_login_callback(
  deps: Deps,
  browser_cookie: FlowBrowserCookie,
  verifier: LoginVerifier,
  existing_session_cookie: Option(SessionCookie),
) -> Result(types.LoginCallbackResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let dummy_hash = types.precompute_dummy_hash(deps)
  let auth_flow_id = credential.login_verifier_flow_id(verifier)
  let cookie_secret = credential.flow_browser_cookie_secret(browser_cookie)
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
  use new_oidc_sid <- result.try(
    kukuri_session.new_oidc_sid("sid-" <> deps.crypto.random_token())
    |> result.map_error(types.Session),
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
  let prehashed_session = prehash_session_cookie(deps, existing_session_cookie)
  types.with_verdict_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use flow_opt <- result.try(
      repos.get_flow(auth_flow_id) |> result.map_error(types.Storage),
    )
    case flow_opt {
      Some(flow) ->
        case kukuri_flow.flow_state(flow) {
          kukuri_flow.LoginCancelledPendingReturn(browser_cookie_hash:, ..) ->
            case deps.crypto.hash_equal(cookie_hash, browser_cookie_hash) {
              False -> Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
              True -> {
                use outcome <- result.try(
                  kukuri_flow.verify_login_cancel_return(
                    flow: flow,
                    presented_cookie_hash: cookie_hash,
                    presented_verifier_hash: verifier_hash,
                    now: now,
                    hash_equal: deps.crypto.hash_equal,
                  )
                  |> result.map_error(types.Flow),
                )
                case outcome {
                  kukuri_flow.LoginCancelReturnRejectedAndTerminated(pending) ->
                    types.commit_flow_termination_penalty(repos, pending)
                  kukuri_flow.LoginCancelReturnAccepted(cancelled) -> {
                    use _ <- result.try(
                      repos.update_flow(cancelled)
                      |> result.map_error(types.Storage),
                    )
                    let req = kukuri_flow.flow_request(flow)
                    Ok(
                      types.CommitOk(
                        types.LoginCallbackCancelled(ConsentDenialResult(
                          redirect_uri: req.redirect_uri,
                          state: req.state,
                          issuer: deps.config.issuer,
                          error: RedirectAccessDenied,
                          cookies: CookieDirectives(
                            flow_cookie: ClearFlowBrowserCookie,
                            session_cookie: KeepSessionCookie,
                          ),
                        )),
                      ),
                    )
                  }
                }
              }
            }
          kukuri_flow.LoginCompletedPendingReturn(
            browser_cookie_hash:,
            login_result:,
            verifier_hash: expected_vh,
            verifier_expires_at:,
          ) ->
            case deps.crypto.hash_equal(cookie_hash, browser_cookie_hash) {
              False -> Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
              True -> {
                let valid_and_fresh =
                  deps.crypto.hash_equal(verifier_hash, expected_vh)
                  && !mikoshi_kernel.timestamp_is_at_or_after(
                    now,
                    verifier_expires_at,
                  )
                let req = kukuri_flow.flow_request(flow)
                use #(existing_session, covered) <- result.try(
                  case valid_and_fresh {
                    True -> {
                      use sess <- result.try(resolve_session_by_cookie_hash(
                        deps.crypto,
                        dummy_hash,
                        repos,
                        prehashed_session,
                      ))
                      let subject =
                        mikoshi_contracts.external_login_subject(login_result)
                      use is_covered <- result.try(is_consent_covered(
                        repos,
                        subject,
                        req,
                        now,
                      ))
                      Ok(#(sess, is_covered))
                    }
                    False -> Ok(#(None, False))
                  },
                )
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
                  kukuri_flow.LoginReturnRejectedAndTerminated(pending) ->
                    types.commit_flow_termination_penalty(repos, pending)
                  kukuri_flow.LoginReturnAccepted(decision) -> {
                    use #(session_id, session_cookie, session_directive) <- result.try(
                      apply_session_action(
                        deps,
                        repos,
                        decision.flow,
                        decision.session_action,
                        existing_session,
                        new_sid,
                        new_oidc_sid,
                        new_session_cookie,
                        new_cookie_hash,
                        existing_session_cookie,
                        login_result,
                        now,
                      ),
                    )
                    Ok(
                      types.CommitOk(
                        types.LoginCallbackCompleted(LoginReturnResult(
                          session_id: session_id,
                          session_cookie: session_cookie,
                          next_step: decision.next_step,
                          consent_csrf_token: consent_csrf_for_step(
                            decision.next_step,
                            consent_csrf_token,
                          ),
                          cookies: CookieDirectives(
                            flow_cookie: KeepFlowBrowserCookie,
                            session_cookie: session_directive,
                          ),
                        )),
                      ),
                    )
                  }
                }
              }
            }
          _ -> {
            types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
            Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
          }
        }
      None -> {
        types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
        Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
      }
    }
  })
}

pub fn approve_consent_and_issue_code(
  deps: Deps,
  browser_cookie: FlowBrowserCookie,
  session_cookie: SessionCookie,
  consent_csrf_token: ConsentCsrfToken,
) -> Result(AuthorizationCodeResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let dummy_hash = types.precompute_dummy_hash(deps)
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
  let prehashed_session = prehash_session_cookie(deps, Some(session_cookie))
  let code_secret = deps.crypto.random_token()
  use auth_code <- result.try(
    credential.new_authorization_code(auth_flow_id, code_secret)
    |> result.map_error(types.Credential),
  )
  let code_hash = deps.crypto.sha256_hash(<<code_secret:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use flow_opt <- result.try(
      repos.get_flow(auth_flow_id) |> result.map_error(types.Storage),
    )
    use #(flow, auth_context, expected_sid) <- result.try(case flow_opt {
      Some(f) ->
        case kukuri_flow.flow_state(f) {
          kukuri_flow.AwaitingExternalConsent(
            browser_cookie_hash:,
            consent_csrf_hash:,
            session_id: expected_sid,
            auth_context:,
            ..,
          )
          | kukuri_flow.ConsentSatisfied(
              browser_cookie_hash:,
              consent_csrf_hash:,
              session_id: expected_sid,
              auth_context:,
              ..,
            ) -> {
            use _ <- result.try(
              case deps.crypto.hash_equal(cookie_hash, browser_cookie_hash) {
                True -> Ok(Nil)
                False -> Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
              },
            )
            use _ <- result.try(
              case deps.crypto.hash_equal(csrf_hash, consent_csrf_hash) {
                True -> Ok(Nil)
                False -> Error(types.Flow(kukuri_flow.ConsentCsrfMismatch))
              },
            )
            Ok(#(f, auth_context, expected_sid))
          }
          kukuri_flow.AuthorizationCodeIssued(
            browser_cookie_hash:,
            session_id: expected_sid,
            code_expires_at:,
            ..,
          ) ->
            duplicate_code_rejection(
              deps.crypto,
              repos,
              cookie_hash,
              browser_cookie_hash,
              prehashed_session,
              dummy_hash,
              expected_sid,
              now,
              code_expires_at,
            )
          _ -> {
            types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
            Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
          }
        }
      None -> {
        types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
        Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
      }
    })
    use session_opt <- result.try(resolve_session_by_cookie_hash(
      deps.crypto,
      dummy_hash,
      repos,
      prehashed_session,
    ))
    use session <- result.try(case session_opt {
      Some(s) -> Ok(s)
      None -> Error(types.NotFound("session"))
    })
    use _ <- result.try(ensure_session_id_matches(
      expected_sid,
      kukuri_session.session_id(session),
    ))
    use touched <- result.try(
      kukuri_session.touch(session, now) |> result.map_error(types.Session),
    )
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
    use consent_expires_at <- result.try(compute_consent_expires_at(deps, now))
    let subject = kukuri_flow.flow_auth_subject(auth_context)
    let req = kukuri_flow.flow_request(flow)
    use existing_consent <- result.try(
      repos.get_consent(subject, req.client_id)
      |> result.map_error(types.Storage),
    )
    use updated_consent <- result.try(case existing_consent {
      Some(existing) ->
        consent.record_approval(
          existing,
          req.scopes,
          req.resources,
          now,
          consent_expires_at,
        )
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
          expires_at: consent_expires_at,
        )
        |> result.map_error(types.Consent)
    })
    // Strict DAG write order: Flow -> Session -> Consent.
    use _ <- result.try(
      repos.update_flow(issued) |> result.map_error(types.Storage),
    )
    use _ <- result.try(
      repos.update_session(touched) |> result.map_error(types.Storage),
    )
    use _ <- result.try(
      repos.save_consent(updated_consent) |> result.map_error(types.Storage),
    )
    Ok(AuthorizationCodeResult(
      code: auth_code,
      redirect_uri: req.redirect_uri,
      state: req.state,
      issuer: deps.config.issuer,
      cookies: CookieDirectives(
        flow_cookie: ClearFlowBrowserCookie,
        session_cookie: KeepSessionCookie,
      ),
    ))
  })
}

pub fn issue_code_with_skipped_consent(
  deps: Deps,
  browser_cookie: FlowBrowserCookie,
  session_cookie: SessionCookie,
) -> Result(AuthorizationCodeResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let dummy_hash = types.precompute_dummy_hash(deps)
  let auth_flow_id = credential.flow_browser_cookie_flow_id(browser_cookie)
  let cookie_secret = credential.flow_browser_cookie_secret(browser_cookie)
  let cookie_hash = deps.crypto.sha256_hash(<<cookie_secret:utf8>>)
  let prehashed_session = prehash_session_cookie(deps, Some(session_cookie))
  let code_secret = deps.crypto.random_token()
  use auth_code <- result.try(
    credential.new_authorization_code(auth_flow_id, code_secret)
    |> result.map_error(types.Credential),
  )
  let code_hash = deps.crypto.sha256_hash(<<code_secret:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use flow_opt <- result.try(
      repos.get_flow(auth_flow_id) |> result.map_error(types.Storage),
    )
    use #(flow, expected_sid, expires_at, auth_context_opt) <- result.try(
      case flow_opt {
        Some(f) ->
          case kukuri_flow.flow_state(f) {
            kukuri_flow.ConsentSatisfied(
              browser_cookie_hash:,
              session_id: expected_sid,
              auth_context:,
              expires_at:,
              ..,
            ) ->
              case deps.crypto.hash_equal(cookie_hash, browser_cookie_hash) {
                True -> Ok(#(f, expected_sid, expires_at, Some(auth_context)))
                False -> Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
              }
            kukuri_flow.AwaitingExternalConsent(
              browser_cookie_hash:,
              session_id: expected_sid,
              expires_at:,
              ..,
            ) ->
              case deps.crypto.hash_equal(cookie_hash, browser_cookie_hash) {
                True -> Ok(#(f, expected_sid, expires_at, None))
                False -> Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
              }
            kukuri_flow.AuthorizationCodeIssued(
              browser_cookie_hash:,
              session_id: expected_sid,
              code_expires_at:,
              ..,
            ) ->
              duplicate_code_rejection(
                deps.crypto,
                repos,
                cookie_hash,
                browser_cookie_hash,
                prehashed_session,
                dummy_hash,
                expected_sid,
                now,
                code_expires_at,
              )
            _ -> {
              types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
              Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
            }
          }
        None -> {
          types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
          Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
        }
      },
    )
    use session_opt <- result.try(resolve_session_by_cookie_hash(
      deps.crypto,
      dummy_hash,
      repos,
      prehashed_session,
    ))
    use session <- result.try(case session_opt {
      Some(s) -> Ok(s)
      None -> Error(types.NotFound("session"))
    })
    use _ <- result.try(ensure_session_id_matches(
      expected_sid,
      kukuri_session.session_id(session),
    ))
    use touched <- result.try(
      kukuri_session.touch(session, now) |> result.map_error(types.Session),
    )
    use auth_context <- result.try(case auth_context_opt {
      Some(ctx) -> Ok(ctx)
      None ->
        case mikoshi_kernel.timestamp_is_at_or_after(now, expires_at) {
          True -> Error(types.Flow(kukuri_flow.FlowIsExpired))
          False ->
            Error(
              types.Flow(kukuri_flow.InvalidFlowState(
                expected: kukuri_flow.ConsentSatisfiedState,
                actual: kukuri_flow.AwaitingExternalConsentState,
              )),
            )
        }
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
    let subject = kukuri_flow.flow_auth_subject(auth_context)
    let req = kukuri_flow.flow_request(flow)
    use covered <- result.try(is_consent_covered(repos, subject, req, now))
    use _ <- result.try(case covered {
      True -> Ok(Nil)
      False -> Error(types.ConsentNotCovered)
    })
    use _ <- result.try(
      repos.update_flow(issued) |> result.map_error(types.Storage),
    )
    use _ <- result.try(
      repos.update_session(touched) |> result.map_error(types.Storage),
    )
    Ok(AuthorizationCodeResult(
      code: auth_code,
      redirect_uri: req.redirect_uri,
      state: req.state,
      issuer: deps.config.issuer,
      cookies: CookieDirectives(
        flow_cookie: ClearFlowBrowserCookie,
        session_cookie: KeepSessionCookie,
      ),
    ))
  })
}

/// Returns UI-facing consent screen metadata, missing permissions (R-22),
/// remaining TTL (R-57), and reload status including already-issued codes (R-56).
pub fn get_consent_prompt(
  deps: Deps,
  browser_cookie: FlowBrowserCookie,
  session_cookie: SessionCookie,
) -> Result(ConsentPromptStatus, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let dummy_hash = types.precompute_dummy_hash(deps)
  let auth_flow_id = credential.flow_browser_cookie_flow_id(browser_cookie)
  let cookie_secret = credential.flow_browser_cookie_secret(browser_cookie)
  let cookie_hash = deps.crypto.sha256_hash(<<cookie_secret:utf8>>)
  let prehashed_session = prehash_session_cookie(deps, Some(session_cookie))
  types.with_read_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use flow_opt <- result.try(
      repos.get_flow(auth_flow_id) |> result.map_error(types.Storage),
    )
    use #(flow, expected_sid) <- result.try(case flow_opt {
      Some(f) ->
        case kukuri_flow.flow_state(f) {
          kukuri_flow.AwaitingExternalConsent(
            browser_cookie_hash:,
            session_id: expected_sid,
            ..,
          )
          | kukuri_flow.ConsentSatisfied(
              browser_cookie_hash:,
              session_id: expected_sid,
              ..,
            )
          | kukuri_flow.AuthorizationCodeIssued(
              browser_cookie_hash:,
              session_id: expected_sid,
              ..,
            ) ->
            case deps.crypto.hash_equal(cookie_hash, browser_cookie_hash) {
              True -> Ok(#(f, expected_sid))
              False -> Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
            }
          _ -> {
            types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
            Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
          }
        }
      None -> {
        types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
        Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
      }
    })
    let req = kukuri_flow.flow_request(flow)
    use session_opt <- result.try(resolve_session_by_cookie_hash(
      deps.crypto,
      dummy_hash,
      repos,
      prehashed_session,
    ))
    use session <- result.try(case session_opt {
      Some(s) -> Ok(s)
      None -> Error(types.NotFound("session"))
    })
    let actual_sid = kukuri_session.session_id(session)
    use _ <- result.try(ensure_session_id_matches(expected_sid, actual_sid))
    use _ <- result.try(case kukuri_session.is_active_at(session, now) {
      True -> Ok(Nil)
      False -> Error(types.Flow(kukuri_flow.SessionNotActiveForCodeExchange))
    })
    case kukuri_flow.flow_state(flow) {
      kukuri_flow.AwaitingExternalConsent(auth_context:, expires_at:, ..) -> {
        case mikoshi_kernel.timestamp_is_at_or_after(now, expires_at) {
          True ->
            Ok(ConsentPromptExpired(
              redirect_uri: req.redirect_uri,
              state: req.state,
              issuer: deps.config.issuer,
              cookies: CookieDirectives(
                flow_cookie: ClearFlowBrowserCookie,
                session_cookie: KeepSessionCookie,
              ),
            ))
          False -> {
            let subject = kukuri_flow.flow_auth_subject(auth_context)
            let issuer_res =
              mikoshi_kernel.issuer_uri_to_resource_uri(deps.config.issuer)
            use existing_opt <- result.try(
              repos.get_consent(subject, req.client_id)
              |> result.map_error(types.Storage),
            )
            use requested_permissions <- result.try(
              consent.missing_permissions(
                None,
                issuer_res,
                req.scopes,
                req.resources,
                now,
              )
              |> result.map_error(types.Consent),
            )
            use missing_permissions <- result.try(
              consent.missing_permissions(
                existing_opt,
                issuer_res,
                req.scopes,
                req.resources,
                now,
              )
              |> result.map_error(types.Consent),
            )
            Ok(
              ConsentPromptRequired(ConsentPromptContext(
                auth_flow_id: auth_flow_id,
                client_id: req.client_id,
                redirect_uri: req.redirect_uri,
                state: req.state,
                subject: subject,
                requested_permissions: requested_permissions,
                missing_permissions: missing_permissions,
                expires_at: expires_at,
                remaining_seconds: remaining_seconds(expires_at, now),
              )),
            )
          }
        }
      }
      kukuri_flow.ConsentSatisfied(auth_context:, expires_at:, ..) -> {
        case mikoshi_kernel.timestamp_is_at_or_after(now, expires_at) {
          True ->
            Ok(ConsentPromptExpired(
              redirect_uri: req.redirect_uri,
              state: req.state,
              issuer: deps.config.issuer,
              cookies: CookieDirectives(
                flow_cookie: ClearFlowBrowserCookie,
                session_cookie: KeepSessionCookie,
              ),
            ))
          False -> {
            let subject = kukuri_flow.flow_auth_subject(auth_context)
            use covered <- result.try(is_consent_covered(
              repos,
              subject,
              req,
              now,
            ))
            case covered {
              True ->
                Ok(ConsentAlreadySatisfied(
                  auth_flow_id: auth_flow_id,
                  redirect_uri: req.redirect_uri,
                  state: req.state,
                  expires_at: expires_at,
                  remaining_seconds: remaining_seconds(expires_at, now),
                ))
              False -> Error(types.ConsentNotCovered)
            }
          }
        }
      }
      kukuri_flow.AuthorizationCodeIssued(code_expires_at:, ..) -> {
        case mikoshi_kernel.timestamp_is_at_or_after(now, code_expires_at) {
          True ->
            Ok(ConsentPromptExpired(
              redirect_uri: req.redirect_uri,
              state: req.state,
              issuer: deps.config.issuer,
              cookies: CookieDirectives(
                flow_cookie: ClearFlowBrowserCookie,
                session_cookie: KeepSessionCookie,
              ),
            ))
          False ->
            Ok(ConsentCodeAlreadyIssued(
              redirect_uri: req.redirect_uri,
              state: req.state,
              issuer: deps.config.issuer,
            ))
        }
      }
      _ -> Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
    }
  })
}

/// Denies user consent and terminates the flow with `UserDeniedConsent`,
/// returning OAuth `access_denied` redirect metadata (R-58).
pub fn deny_consent(
  deps: Deps,
  browser_cookie: FlowBrowserCookie,
  session_cookie: SessionCookie,
  consent_csrf_token: ConsentCsrfToken,
) -> Result(ConsentDenialResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let dummy_hash = types.precompute_dummy_hash(deps)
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
  let prehashed_session = prehash_session_cookie(deps, Some(session_cookie))
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use flow_opt <- result.try(
      repos.get_flow(auth_flow_id) |> result.map_error(types.Storage),
    )
    use #(flow, expected_sid) <- result.try(case flow_opt {
      Some(f) ->
        case kukuri_flow.flow_state(f) {
          kukuri_flow.AwaitingExternalConsent(
            browser_cookie_hash:,
            consent_csrf_hash:,
            session_id: expected_sid,
            ..,
          )
          | kukuri_flow.ConsentSatisfied(
              browser_cookie_hash:,
              consent_csrf_hash:,
              session_id: expected_sid,
              ..,
            ) -> {
            use _ <- result.try(
              case deps.crypto.hash_equal(cookie_hash, browser_cookie_hash) {
                True -> Ok(Nil)
                False -> Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
              },
            )
            use _ <- result.try(
              case deps.crypto.hash_equal(csrf_hash, consent_csrf_hash) {
                True -> Ok(Nil)
                False -> Error(types.Flow(kukuri_flow.ConsentCsrfMismatch))
              },
            )
            Ok(#(f, expected_sid))
          }
          kukuri_flow.AuthorizationCodeIssued(
            browser_cookie_hash:,
            session_id: expected_sid,
            code_expires_at:,
            ..,
          ) ->
            duplicate_code_rejection(
              deps.crypto,
              repos,
              cookie_hash,
              browser_cookie_hash,
              prehashed_session,
              dummy_hash,
              expected_sid,
              now,
              code_expires_at,
            )
          _ -> {
            types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
            Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
          }
        }
      None -> {
        types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
        Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
      }
    })
    use session_opt <- result.try(resolve_session_by_cookie_hash(
      deps.crypto,
      dummy_hash,
      repos,
      prehashed_session,
    ))
    use session <- result.try(case session_opt {
      Some(s) -> Ok(s)
      None -> Error(types.NotFound("session"))
    })
    use _ <- result.try(ensure_session_id_matches(
      expected_sid,
      kukuri_session.session_id(session),
    ))
    use touched <- result.try(
      kukuri_session.touch(session, now) |> result.map_error(types.Session),
    )
    use denied <- result.try(
      kukuri_flow.deny_consent(
        flow: flow,
        presented_cookie_hash: cookie_hash,
        presented_csrf_hash: csrf_hash,
        session_id: kukuri_session.session_id(touched),
        now: now,
        hash_equal: deps.crypto.hash_equal,
      )
      |> result.map_error(types.Flow),
    )
    use _ <- result.try(
      repos.update_flow(denied) |> result.map_error(types.Storage),
    )
    use _ <- result.try(
      repos.update_session(touched) |> result.map_error(types.Storage),
    )
    let req = kukuri_flow.flow_request(flow)
    Ok(ConsentDenialResult(
      redirect_uri: req.redirect_uri,
      state: req.state,
      issuer: deps.config.issuer,
      error: RedirectAccessDenied,
      cookies: CookieDirectives(
        flow_cookie: ClearFlowBrowserCookie,
        session_cookie: KeepSessionCookie,
      ),
    ))
  })
}

/// Cancels an active login flow and returns OAuth `access_denied` redirect metadata (R-58).
pub fn cancel_login(
  deps: Deps,
  browser_cookie: FlowBrowserCookie,
) -> Result(ConsentDenialResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let dummy_hash = types.precompute_dummy_hash(deps)
  let auth_flow_id = credential.flow_browser_cookie_flow_id(browser_cookie)
  let cookie_secret = credential.flow_browser_cookie_secret(browser_cookie)
  let cookie_hash = deps.crypto.sha256_hash(<<cookie_secret:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use flow_opt <- result.try(
      repos.get_flow(auth_flow_id) |> result.map_error(types.Storage),
    )
    use flow <- result.try(case flow_opt {
      Some(f) ->
        case kukuri_flow.flow_state(f) {
          kukuri_flow.AwaitingExternalLogin(browser_cookie_hash:, ..) ->
            case deps.crypto.hash_equal(cookie_hash, browser_cookie_hash) {
              True -> Ok(f)
              False -> Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
            }
          _ -> {
            types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
            Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
          }
        }
      None -> {
        types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
        Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
      }
    })
    use cancelled <- result.try(
      kukuri_flow.cancel_flow(
        flow: flow,
        presented_cookie_hash: cookie_hash,
        session_id: None,
        now: now,
        hash_equal: deps.crypto.hash_equal,
      )
      |> result.map_error(types.Flow),
    )
    use _ <- result.try(
      repos.update_flow(cancelled) |> result.map_error(types.Storage),
    )
    let req = kukuri_flow.flow_request(flow)
    Ok(ConsentDenialResult(
      redirect_uri: req.redirect_uri,
      state: req.state,
      issuer: deps.config.issuer,
      error: RedirectAccessDenied,
      cookies: CookieDirectives(
        flow_cookie: ClearFlowBrowserCookie,
        session_cookie: KeepSessionCookie,
      ),
    ))
  })
}

/// Extends an active login flow's deadline up to `max_flow_lifetime_seconds` (R-57).
pub fn extend_login_ttl(
  deps: Deps,
  browser_cookie: FlowBrowserCookie,
) -> Result(FlowExtensionResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let dummy_hash = types.precompute_dummy_hash(deps)
  let auth_flow_id = credential.flow_browser_cookie_flow_id(browser_cookie)
  let cookie_secret = credential.flow_browser_cookie_secret(browser_cookie)
  let cookie_hash = deps.crypto.sha256_hash(<<cookie_secret:utf8>>)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use flow_opt <- result.try(
      repos.get_flow(auth_flow_id) |> result.map_error(types.Storage),
    )
    use flow <- result.try(case flow_opt {
      Some(f) ->
        case kukuri_flow.flow_state(f) {
          kukuri_flow.AwaitingExternalLogin(browser_cookie_hash:, ..) ->
            case deps.crypto.hash_equal(cookie_hash, browser_cookie_hash) {
              True -> Ok(f)
              False -> Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
            }
          _ -> {
            types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
            Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
          }
        }
      None -> {
        types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
        Error(types.Flow(kukuri_flow.LoginCsrfMismatch))
      }
    })
    use #(extended, next_expires_at) <- result.try(
      kukuri_flow.extend_deadline(
        flow: flow,
        presented_cookie_hash: cookie_hash,
        session_id: None,
        now: now,
        extension_seconds: deps.config.login_ttl_seconds,
        max_flow_lifetime_seconds: deps.config.max_flow_lifetime_seconds,
        hash_equal: deps.crypto.hash_equal,
      )
      |> result.map_error(types.Flow),
    )
    use _ <- result.try(
      repos.update_flow(extended) |> result.map_error(types.Storage),
    )
    Ok(FlowExtensionResult(
      expires_at: next_expires_at,
      remaining_seconds: remaining_seconds(next_expires_at, now),
    ))
  })
}

/// Cancels an active external login flow on behalf of a trusted server-to-server
/// login backend (supporting cross-origin `login_ui_url` deployments) by arming
/// a one-time cancel verifier so the browser returns through the issuer origin
/// to clear `__Host-kukuri_flow_<id>` before redirecting to the RP.
/// Intentionally does NOT disclose `redirect_uri` or `state` over S2S.
pub fn cancel_external_login(
  deps: Deps,
  auth_flow_id: AuthFlowId,
) -> Result(LoginCompleteResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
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
      kukuri_flow.cancel_external_login(
        flow: flow,
        verifier_hash: verifier_hash,
        now: now,
        verifier_ttl_seconds: deps.config.verifier_ttl_seconds,
      )
      |> result.map_error(types.Flow),
    )
    use _ <- result.try(
      repos.update_flow(next) |> result.map_error(types.Storage),
    )
    Ok(LoginCompleteResult(verifier: verifier))
  })
}

/// Extends an active external login flow's deadline on behalf of a trusted
/// server-to-server login backend (supporting cross-origin `login_ui_url` deployments).
pub fn extend_external_login_ttl(
  deps: Deps,
  auth_flow_id: AuthFlowId,
) -> Result(FlowExtensionResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use flow <- result.try(types.require_present(
      repos.get_flow(auth_flow_id),
      "auth_flow",
    ))
    use #(extended, next_expires_at) <- result.try(
      kukuri_flow.extend_external_login_deadline(
        flow: flow,
        now: now,
        extension_seconds: deps.config.login_ttl_seconds,
        max_flow_lifetime_seconds: deps.config.max_flow_lifetime_seconds,
      )
      |> result.map_error(types.Flow),
    )
    use _ <- result.try(
      repos.update_flow(extended) |> result.map_error(types.Storage),
    )
    Ok(FlowExtensionResult(
      expires_at: next_expires_at,
      remaining_seconds: remaining_seconds(next_expires_at, now),
    ))
  })
}

/// Extends an active consent flow's deadline up to `max_flow_lifetime_seconds` (R-57).
pub fn extend_consent_ttl(
  deps: Deps,
  browser_cookie: FlowBrowserCookie,
  session_cookie: SessionCookie,
) -> Result(FlowExtensionResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let dummy_hash = types.precompute_dummy_hash(deps)
  let auth_flow_id = credential.flow_browser_cookie_flow_id(browser_cookie)
  let cookie_secret = credential.flow_browser_cookie_secret(browser_cookie)
  let cookie_hash = deps.crypto.sha256_hash(<<cookie_secret:utf8>>)
  let prehashed_session = prehash_session_cookie(deps, Some(session_cookie))
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use flow_opt <- result.try(
      repos.get_flow(auth_flow_id) |> result.map_error(types.Storage),
    )
    use #(flow, expected_sid) <- result.try(case flow_opt {
      Some(f) ->
        case kukuri_flow.flow_state(f) {
          kukuri_flow.AwaitingExternalConsent(
            browser_cookie_hash:,
            session_id: expected_sid,
            ..,
          )
          | kukuri_flow.ConsentSatisfied(
              browser_cookie_hash:,
              session_id: expected_sid,
              ..,
            ) ->
            case deps.crypto.hash_equal(cookie_hash, browser_cookie_hash) {
              True -> Ok(#(f, expected_sid))
              False -> Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
            }
          kukuri_flow.AuthorizationCodeIssued(
            browser_cookie_hash:,
            session_id: expected_sid,
            code_expires_at:,
            ..,
          ) ->
            duplicate_code_rejection(
              deps.crypto,
              repos,
              cookie_hash,
              browser_cookie_hash,
              prehashed_session,
              dummy_hash,
              expected_sid,
              now,
              code_expires_at,
            )
          _ -> {
            types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
            Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
          }
        }
      None -> {
        types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
        Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
      }
    })
    use session_opt <- result.try(resolve_session_by_cookie_hash(
      deps.crypto,
      dummy_hash,
      repos,
      prehashed_session,
    ))
    use session <- result.try(case session_opt {
      Some(s) -> Ok(s)
      None -> Error(types.NotFound("session"))
    })
    use _ <- result.try(ensure_session_id_matches(
      expected_sid,
      kukuri_session.session_id(session),
    ))
    use touched <- result.try(
      kukuri_session.touch(session, now) |> result.map_error(types.Session),
    )
    use #(extended, next_expires_at) <- result.try(
      kukuri_flow.extend_deadline(
        flow: flow,
        presented_cookie_hash: cookie_hash,
        session_id: Some(kukuri_session.session_id(touched)),
        now: now,
        extension_seconds: deps.config.consent_ttl_seconds,
        max_flow_lifetime_seconds: deps.config.max_flow_lifetime_seconds,
        hash_equal: deps.crypto.hash_equal,
      )
      |> result.map_error(types.Flow),
    )
    use _ <- result.try(
      repos.update_flow(extended) |> result.map_error(types.Storage),
    )
    use _ <- result.try(
      repos.update_session(touched) |> result.map_error(types.Storage),
    )
    Ok(FlowExtensionResult(
      expires_at: next_expires_at,
      remaining_seconds: remaining_seconds(next_expires_at, now),
    ))
  })
}

fn duplicate_code_rejection(
  crypto: Crypto,
  repos: Repositories,
  cookie_hash: TokenHash,
  expected_cookie_hash: TokenHash,
  prehashed_session: Option(#(SessionId, TokenHash)),
  dummy_hash: TokenHash,
  expected_sid: SessionId,
  now: Timestamp,
  code_expires_at: Timestamp,
) -> Result(a, UsecaseError) {
  use _ <- result.try(
    case crypto.hash_equal(cookie_hash, expected_cookie_hash) {
      True -> Ok(Nil)
      False -> Error(types.Flow(kukuri_flow.ConsentCookieMismatch))
    },
  )
  use session_opt <- result.try(resolve_session_by_cookie_hash(
    crypto,
    dummy_hash,
    repos,
    prehashed_session,
  ))
  use session <- result.try(case session_opt {
    Some(s) -> Ok(s)
    None -> Error(types.NotFound("session"))
  })
  use _ <- result.try(ensure_session_id_matches(
    expected_sid,
    kukuri_session.session_id(session),
  ))
  use _ <- result.try(case kukuri_session.is_active_at(session, now) {
    True -> Ok(Nil)
    False -> Error(types.Flow(kukuri_flow.SessionNotActiveForCodeExchange))
  })
  case mikoshi_kernel.timestamp_is_at_or_after(now, code_expires_at) {
    True -> Error(types.Flow(kukuri_flow.FlowIsExpired))
    False -> Error(types.Flow(kukuri_flow.AuthorizationCodeAlreadyIssued))
  }
}

fn ensure_session_id_matches(
  expected: SessionId,
  actual: SessionId,
) -> Result(Nil, UsecaseError) {
  case actual == expected {
    True -> Ok(Nil)
    False ->
      Error(
        types.Flow(kukuri_flow.SessionIdMismatch(
          expected: expected,
          actual: actual,
        )),
      )
  }
}

fn compute_consent_expires_at(
  deps: Deps,
  now: Timestamp,
) -> Result(Option(Timestamp), UsecaseError) {
  case deps.config.consent_record_ttl_seconds {
    None -> Ok(None)
    Some(ttl) ->
      mikoshi_kernel.timestamp_add_seconds(now, ttl)
      |> result.map(Some)
      |> result.map_error(types.Kernel)
  }
}

fn remaining_seconds(expires_at: Timestamp, now: Timestamp) -> Int {
  let diff = mikoshi_kernel.timestamp_diff_seconds(expires_at, now)
  case diff > 0 {
    True -> diff
    False -> 0
  }
}

fn consent_csrf_for_step(
  step: kukuri_flow.PostLoginStep,
  token: ConsentCsrfToken,
) -> Option(ConsentCsrfToken) {
  case step {
    kukuri_flow.RequireConsent -> Some(token)
    kukuri_flow.SkipConsentReadyToIssueCode -> None
  }
}

fn prehash_session_cookie(
  deps: Deps,
  session_cookie: Option(SessionCookie),
) -> Option(#(SessionId, TokenHash)) {
  option.map(session_cookie, fn(cookie) {
    let sid = credential.session_cookie_session_id(cookie)
    let secret = credential.session_cookie_secret(cookie)
    #(sid, deps.crypto.sha256_hash(<<secret:utf8>>))
  })
}

fn resolve_session_by_cookie_hash(
  crypto: Crypto,
  dummy_hash: TokenHash,
  repos: Repositories,
  prehashed_session: Option(#(SessionId, TokenHash)),
) -> Result(Option(kukuri_session.Session), UsecaseError) {
  case prehashed_session {
    None -> Ok(None)
    Some(#(sid, presented_hash)) -> {
      use sess_opt <- result.try(
        repos.get_session(sid) |> result.map_error(types.Storage),
      )
      case sess_opt {
        Some(sess) ->
          case
            crypto.hash_equal(
              presented_hash,
              kukuri_session.session_cookie_hash(sess),
            )
          {
            True -> Ok(Some(sess))
            False -> Ok(None)
          }
        None -> {
          types.dummy_compare_with(crypto, presented_hash, dummy_hash)
          Ok(None)
        }
      }
    }
  }
}

fn expire_session_if_due(
  repos: Repositories,
  session: kukuri_session.Session,
  now: Timestamp,
) -> Result(types.OptionalSessionTermination(Nil), UsecaseError) {
  case kukuri_session.expire_if_due(session, now) {
    None -> Ok(types.NoActiveSessionToTerminateTx(Nil))
    Some(pending) -> {
      use #(term_receipt, _jobs, Nil) <- result.try({
        use <- types.with_terminated_session(repos, pending)
        use grant_receipt <- result.try(types.revoke_session_grants_and_tokens(
          repos,
          kukuri_session.pending_termination_session_id(pending),
          now,
        ))
        Ok(#(grant_receipt, Nil))
      })
      Ok(types.SessionTerminatedTx(receipt: term_receipt, value: Nil))
    }
  }
}

fn terminate_switched_account_session(
  repos: Repositories,
  pending: kukuri_session.PendingSessionTermination,
  old_session_id: SessionId,
  now: Timestamp,
) -> Result(store.SessionTerminationReceipt, UsecaseError) {
  use #(term_receipt, _jobs, Nil) <- result.try({
    use <- types.with_terminated_session(repos, pending)
    use grant_receipt <- result.try(types.revoke_session_grants_and_tokens(
      repos,
      old_session_id,
      now,
    ))
    Ok(#(grant_receipt, Nil))
  })
  Ok(term_receipt)
}

fn is_consent_covered(
  repos: Repositories,
  subject: Subject,
  req: AuthorizationRequest,
  now: Timestamp,
) -> Result(Bool, UsecaseError) {
  use stored_opt <- result.try(
    repos.get_consent(subject, req.client_id) |> result.map_error(types.Storage),
  )
  case stored_opt {
    None -> Ok(False)
    Some(stored) ->
      case consent.should_skip_consent(stored, req.scopes, req.resources, now) {
        Ok(True) -> Ok(True)
        Ok(False) | Error(_) -> Ok(False)
      }
  }
}

fn apply_session_action(
  deps: Deps,
  repos: Repositories,
  updated_flow: kukuri_flow.AuthFlow,
  action: kukuri_flow.SessionAction,
  existing_session: Option(kukuri_session.Session),
  new_sid: SessionId,
  new_oidc_sid: kukuri_session.OidcSid,
  new_session_cookie: SessionCookie,
  new_cookie_hash: TokenHash,
  existing_session_cookie: Option(SessionCookie),
  login_result: mikoshi_contracts.ExternalLoginResult,
  now: Timestamp,
) -> Result(
  #(SessionId, SessionCookie, types.SessionCookieDirective),
  UsecaseError,
) {
  case action {
    kukuri_flow.ReuseExistingSession(session_id:) -> {
      use reused_cookie <- result.try(case existing_session_cookie {
        Some(cookie) -> Ok(cookie)
        None -> Error(types.NotFound("session_cookie"))
      })
      use sess <- result.try(case existing_session {
        Some(s) ->
          case kukuri_session.session_id(s) == session_id {
            True -> Ok(s)
            False -> Error(types.NotFound("session"))
          }
        None -> Error(types.NotFound("session"))
      })
      let effective_now =
        mikoshi_kernel.timestamp_max(
          now,
          kukuri_session.session_last_seen_at(sess),
        )
      let authenticated_at =
        mikoshi_kernel.timestamp_min(
          mikoshi_contracts.external_login_authenticated_at(login_result),
          effective_now,
        )
      use reauthenticated <- result.try(
        kukuri_session.record_reauthentication(
          session: sess,
          authenticated_at: authenticated_at,
          amr: mikoshi_contracts.external_login_amr(login_result),
          acr: mikoshi_contracts.external_login_acr(login_result),
          now: now,
        )
        |> result.map_error(types.Session),
      )
      use _ <- result.try(
        repos.update_flow(updated_flow) |> result.map_error(types.Storage),
      )
      use _ <- result.try(
        repos.update_session(reauthenticated) |> result.map_error(types.Storage),
      )
      Ok(#(session_id, reused_cookie, KeepSessionCookie))
    }
    kukuri_flow.CreateNewSession(subject:) -> {
      use sess <- result.try(create_session(
        deps,
        new_sid,
        new_oidc_sid,
        subject,
        new_cookie_hash,
        login_result,
        now,
      ))
      use _ <- result.try(
        repos.insert_session(sess) |> result.map_error(types.Storage),
      )
      use _ <- result.try(
        repos.update_flow(updated_flow) |> result.map_error(types.Storage),
      )
      Ok(#(new_sid, new_session_cookie, SetSessionCookie(new_session_cookie)))
    }
    kukuri_flow.SwitchAccountTerminateOld(
      old_session_id:,
      new_subject:,
      termination_reason:,
    ) -> {
      use old_sess <- result.try(case existing_session {
        Some(s) ->
          case kukuri_session.session_id(s) == old_session_id {
            True -> Ok(s)
            False -> Error(types.NotFound("session"))
          }
        None -> Error(types.NotFound("session"))
      })
      use pending <- result.try(
        kukuri_session.terminate(old_sess, now, termination_reason)
        |> result.map_error(types.Session),
      )
      use new_sess <- result.try(create_session(
        deps,
        new_sid,
        new_oidc_sid,
        new_subject,
        new_cookie_hash,
        login_result,
        now,
      ))
      use _ <- result.try(
        repos.insert_session(new_sess) |> result.map_error(types.Storage),
      )
      use _ <- result.try(
        repos.update_flow(updated_flow) |> result.map_error(types.Storage),
      )
      use _term_receipt <- result.try(terminate_switched_account_session(
        repos,
        pending,
        old_session_id,
        now,
      ))
      Ok(#(new_sid, new_session_cookie, SetSessionCookie(new_session_cookie)))
    }
  }
}

fn create_session(
  deps: Deps,
  session_id: SessionId,
  oidc_sid: kukuri_session.OidcSid,
  subject: Subject,
  cookie_hash: TokenHash,
  login_result: mikoshi_contracts.ExternalLoginResult,
  now: Timestamp,
) -> Result(kukuri_session.Session, UsecaseError) {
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

/// Idempotent browser self-logout (R-42).
/// Pre-hashes the session cookie outside any transaction, verifies the cookie
/// secret in constant time before mutating state, and always instructs the
/// HTTP adapter to clear `__Host-kukuri_session`.
/// Requires a `LogoutOriginProof` proving the HTTP layer verified `POST` with
/// an `Origin` header strictly matching the issuer's HTTPS origin.
pub fn logout_session(
  deps: Deps,
  origin_proof: types.LogoutOriginProof,
  raw_session_cookie: Option(String),
) -> Result(types.LogoutResult, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  use _ <- result.try(types.ensure_logout_origin_proof(deps, origin_proof))
  let dummy_hash = types.precompute_dummy_hash(deps)
  let parsed = case raw_session_cookie {
    None -> {
      types.dummy_hash_check_with(
        deps.crypto,
        "kukuri-dummy-logout",
        dummy_hash,
      )
      None
    }
    Some(raw) ->
      case credential.parse_session_cookie(raw) {
        Error(_) -> {
          types.dummy_hash_check_with(deps.crypto, raw, dummy_hash)
          None
        }
        Ok(cookie) -> {
          let sid = credential.session_cookie_session_id(cookie)
          let secret = credential.session_cookie_secret(cookie)
          let secret_hash = deps.crypto.sha256_hash(<<secret:utf8>>)
          Some(#(sid, secret_hash))
        }
      }
  }
  case parsed {
    None -> Ok(types.LogoutResult(session_cookie: ClearSessionCookie))
    Some(#(sid, secret_hash)) ->
      types.with_optional_session_termination_tx(deps, fn(repos) {
        let now = deps.clock.now()
        use sess_opt <- result.try(
          repos.get_session(sid) |> result.map_error(types.Storage),
        )
        case sess_opt {
          None -> {
            types.dummy_compare_with(deps.crypto, secret_hash, dummy_hash)
            Ok(
              types.NoActiveSessionToTerminateTx(types.LogoutResult(
                session_cookie: ClearSessionCookie,
              )),
            )
          }
          Some(sess) ->
            case
              deps.crypto.hash_equal(
                secret_hash,
                kukuri_session.session_cookie_hash(sess),
              )
            {
              False ->
                Ok(
                  types.NoActiveSessionToTerminateTx(types.LogoutResult(
                    session_cookie: ClearSessionCookie,
                  )),
                )
              True ->
                case kukuri_session.session_status(sess) {
                  kukuri_session.Terminated(..) ->
                    Ok(
                      types.NoActiveSessionToTerminateTx(types.LogoutResult(
                        session_cookie: ClearSessionCookie,
                      )),
                    )
                  kukuri_session.Active -> {
                    let reason =
                      option.unwrap(
                        kukuri_session.expiration_reason_at(sess, now),
                        kukuri_session.UserLogout,
                      )
                    use pending <- result.try(
                      kukuri_session.terminate(sess, now, reason)
                      |> result.map_error(types.Session),
                    )
                    use #(term_receipt, _jobs, Nil) <- result.try({
                      use <- types.with_terminated_session(repos, pending)
                      use grant_receipt <- result.try(
                        types.revoke_session_grants_and_tokens(repos, sid, now),
                      )
                      Ok(#(grant_receipt, Nil))
                    })
                    Ok(types.SessionTerminatedTx(
                      receipt: term_receipt,
                      value: types.LogoutResult(
                        session_cookie: ClearSessionCookie,
                      ),
                    ))
                  }
                }
            }
        }
      })
  }
}

/// Validates an OAuth 2.0 `state` parameter per RFC 6749 Appendix A.5 (`VSCHAR`):
/// non-empty, at most 512 UTF-8 bytes, and strictly printable ASCII `0x20..0x7E`.
pub fn is_valid_oauth_state(raw_state: String) -> Bool {
  let bytes = <<raw_state:utf8>>
  let size = bit_array.byte_size(bytes)
  size > 0 && size <= 512 && is_vschar_bytes(bytes)
}

fn is_vschar_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<byte, rest:bits>> if byte >= 0x20 && byte <= 0x7E -> is_vschar_bytes(rest)
    _ -> False
  }
}

/// Resolves a verified client redirect target for direct public-client
/// `/oauth/authorize` errors (RFC 6749 §4.1.2.1). Returns `None` if `client_id`
/// is unknown/invalid, if the client requires PAR, if `redirect_uri` is not
/// registered for the client, or if `state` fails `VSCHAR` validation.
pub fn resolve_verified_public_redirect_target(
  deps: Deps,
  raw_client_id: Option(String),
  raw_redirect_uri: Option(String),
  raw_state: Option(String),
) -> Option(AuthorizationRedirectTarget) {
  case types.ensure_valid_config(deps), raw_client_id, raw_redirect_uri {
    Ok(Nil), Some(cid_str), Some(redir_str) -> {
      let validated_state = case raw_state {
        None -> Ok(None)
        Some(s) ->
          case is_valid_oauth_state(s) {
            True -> Ok(Some(s))
            False -> Error(Nil)
          }
      }
      let validated_client_id = case is_valid_oauth_state(cid_str) {
        True ->
          mikoshi_kernel.new_client_id(cid_str) |> result.replace_error(Nil)
        False -> Error(Nil)
      }
      case
        validated_client_id,
        mikoshi_kernel.new_redirect_uri(redir_str),
        validated_state
      {
        Ok(client_id), Ok(redirect_uri), Ok(state) ->
          case
            types.with_read_tx(deps, fn(repos) {
              repos.get_client(client_id) |> result.map_error(types.Storage)
            })
          {
            Ok(Some(client)) ->
              case
                !kukuri_client.requires_par(client)
                && kukuri_client.is_allowed_redirect_uri(client, redirect_uri)
              {
                True ->
                  Some(AuthorizationRedirectTarget(
                    redirect_uri: redirect_uri,
                    state: state,
                    issuer: deps.config.issuer,
                  ))
                False -> None
              }
            _ -> None
          }
        _, _, _ -> None
      }
    }
    _, _, _ -> None
  }
}

/// Resolves a verified client redirect target for an existing browser-bound flow,
/// requiring a constant-time match against the stored `FlowBrowserCookie` hash so
/// callers without the matching cookie never learn `redirect_uri` or `state`.
pub fn resolve_verified_flow_redirect_target(
  deps: Deps,
  browser_cookie: FlowBrowserCookie,
) -> Option(AuthorizationRedirectTarget) {
  case types.ensure_valid_config(deps) {
    Error(_) -> None
    Ok(Nil) -> {
      let dummy_hash = types.precompute_dummy_hash(deps)
      let flow_id = credential.flow_browser_cookie_flow_id(browser_cookie)
      let cookie_secret = credential.flow_browser_cookie_secret(browser_cookie)
      let cookie_hash = deps.crypto.sha256_hash(<<cookie_secret:utf8>>)
      case
        types.with_read_tx(deps, fn(repos) {
          repos.get_flow(flow_id) |> result.map_error(types.Storage)
        })
      {
        Ok(Some(flow)) ->
          case kukuri_flow.flow_state(flow) {
            kukuri_flow.AwaitingExternalLogin(browser_cookie_hash:, ..)
            | kukuri_flow.LoginCompletedPendingReturn(browser_cookie_hash:, ..)
            | kukuri_flow.LoginCancelledPendingReturn(browser_cookie_hash:, ..)
            | kukuri_flow.AwaitingExternalConsent(browser_cookie_hash:, ..)
            | kukuri_flow.ConsentSatisfied(browser_cookie_hash:, ..)
            | kukuri_flow.AuthorizationCodeIssued(browser_cookie_hash:, ..) ->
              case deps.crypto.hash_equal(cookie_hash, browser_cookie_hash) {
                True -> {
                  let req = kukuri_flow.flow_request(flow)
                  Some(AuthorizationRedirectTarget(
                    redirect_uri: req.redirect_uri,
                    state: req.state,
                    issuer: deps.config.issuer,
                  ))
                }
                False -> None
              }
            kukuri_flow.ParStaged(..) | kukuri_flow.FlowTerminated(..) -> {
              types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
              None
            }
          }
        Ok(None) | Error(_) -> {
          types.dummy_compare_with(deps.crypto, cookie_hash, dummy_hash)
          None
        }
      }
    }
  }
}

/// Verifies client authentication in a non-locking read transaction without
/// performing any state mutation. Used by HTTP adapters so invalid client
/// credentials return `401 invalid_client` before parameter validation errors.
pub fn authenticate_client_only(
  deps: Deps,
  client_id: ClientId,
  raw_client_secret: Option(String),
) -> Result(Nil, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let client_secret_hash =
    types.prehash_client_secret(deps, client_id, raw_client_secret)
  let dummy_hash = types.precompute_dummy_hash(deps)
  types.with_read_tx(deps, fn(repos) {
    let now = deps.clock.now()
    case repos.get_client(client_id) {
      Ok(None) -> {
        types.dummy_compare_client_secret(
          deps.crypto,
          client_secret_hash,
          dummy_hash,
        )
        Error(types.NotFound("client"))
      }
      Ok(Some(client)) ->
        types.verify_client_authentication_with_hash(
          deps.crypto,
          client,
          client_secret_hash,
          now,
        )
      Error(err) -> Error(types.Storage(err))
    }
  })
}
