import gleam/bit_array
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import kukuri_client.{type Client}
import kukuri_grant/claims.{type ClaimError}
import kukuri_session.{type Session, type TerminationReason}
import mikoshi_contracts.{type ClaimMaterial, type ExternalLoginResult}
import mikoshi_kernel.{
  type AuthFlowId, type ClientId, type GrantId, type RedirectUri,
  type ResourceUri, type Scope, type SessionId, type Subject, type Timestamp,
  type TokenHash,
}

/// Constant-time (in production) token hash comparator injected by the app shell.
pub type HashEqual =
  fn(TokenHash, TokenHash) -> Bool

/// PKCE `S256` verifier callback injected by the app shell.
pub type PkceVerify =
  fn(String, PkceChallenge) -> Bool

/// PKCE `S256` code challenge value (plain method is rejected by construction).
pub opaque type PkceChallenge {
  PkceS256(String)
}

/// Distinguishes a fresh external login (carrying `ClaimMaterial`) from a
/// reused active browser session (SSO, carrying no `ClaimMaterial` so DI can
/// resolve user claims by `Subject` without storing PII on `Session`).
pub type FlowAuthContext {
  FreshExternalLogin(login_result: ExternalLoginResult)
  ReusedActiveSession(
    subject: Subject,
    authenticated_at: Timestamp,
    amr: List(String),
    acr: Option(String),
  )
}

pub fn flow_auth_subject(ctx: FlowAuthContext) -> Subject {
  case ctx {
    FreshExternalLogin(login_result:) ->
      mikoshi_contracts.external_login_subject(login_result)
    ReusedActiveSession(subject:, ..) -> subject
  }
}

pub fn flow_auth_authenticated_at(ctx: FlowAuthContext) -> Timestamp {
  case ctx {
    FreshExternalLogin(login_result:) ->
      mikoshi_contracts.external_login_authenticated_at(login_result)
    ReusedActiveSession(authenticated_at:, ..) -> authenticated_at
  }
}

pub fn flow_auth_amr(ctx: FlowAuthContext) -> List(String) {
  case ctx {
    FreshExternalLogin(login_result:) ->
      mikoshi_contracts.external_login_amr(login_result)
    ReusedActiveSession(amr:, ..) -> amr
  }
}

pub fn flow_auth_acr(ctx: FlowAuthContext) -> Option(String) {
  case ctx {
    FreshExternalLogin(login_result:) ->
      mikoshi_contracts.external_login_acr(login_result)
    ReusedActiveSession(acr:, ..) -> acr
  }
}

pub fn flow_auth_claim_material(ctx: FlowAuthContext) -> Option(ClaimMaterial) {
  case ctx {
    FreshExternalLogin(login_result:) ->
      Some(mikoshi_contracts.external_login_claim_material(login_result))
    ReusedActiveSession(..) -> None
  }
}

pub type AuthorizationRequest {
  AuthorizationRequest(
    client_id: ClientId,
    redirect_uri: RedirectUri,
    scopes: List(Scope),
    resources: List(ResourceUri),
    state: Option(String),
    nonce: Option(String),
    pkce_challenge: PkceChallenge,
  )
}

pub type FlowTerminationReason {
  CodeConsumed(code_hash: TokenHash, grant_id: GrantId)
  FlowExpired
  VerifierExpiredReason
  InvalidVerifierReason
  UserDeniedConsent
  Cancelled
}

pub type FlowState {
  ParStaged(request_uri_hash: TokenHash, expires_at: Timestamp)
  AwaitingExternalLogin(browser_cookie_hash: TokenHash, expires_at: Timestamp)
  LoginCompletedPendingReturn(
    browser_cookie_hash: TokenHash,
    verifier_hash: TokenHash,
    verifier_expires_at: Timestamp,
    login_result: ExternalLoginResult,
  )
  LoginCancelledPendingReturn(
    browser_cookie_hash: TokenHash,
    verifier_hash: TokenHash,
    verifier_expires_at: Timestamp,
  )
  AwaitingExternalConsent(
    browser_cookie_hash: TokenHash,
    consent_csrf_hash: TokenHash,
    session_id: SessionId,
    auth_context: FlowAuthContext,
    expires_at: Timestamp,
  )
  ConsentSatisfied(
    browser_cookie_hash: TokenHash,
    consent_csrf_hash: TokenHash,
    session_id: SessionId,
    auth_context: FlowAuthContext,
    expires_at: Timestamp,
  )
  AuthorizationCodeIssued(
    browser_cookie_hash: TokenHash,
    code_hash: TokenHash,
    code_expires_at: Timestamp,
    session_id: SessionId,
    auth_context: FlowAuthContext,
  )
  FlowTerminated(terminated_at: Timestamp, reason: FlowTerminationReason)
}

pub type FlowStateKind {
  ParStagedState
  AwaitingExternalLoginState
  LoginCompletedPendingReturnState
  LoginCancelledPendingReturnState
  AwaitingExternalConsentState
  ConsentSatisfiedState
  AuthorizationCodeIssuedState
  FlowTerminatedState
}

pub type SessionAction {
  CreateNewSession(subject: Subject)
  ReuseExistingSession(session_id: SessionId)
  SwitchAccountTerminateOld(
    old_session_id: SessionId,
    new_subject: Subject,
    termination_reason: TerminationReason,
  )
}

pub type PostLoginStep {
  RequireConsent
  SkipConsentReadyToIssueCode
}

pub type LoginReturnDecision {
  LoginReturnDecision(
    flow: AuthFlow,
    session_action: SessionAction,
    next_step: PostLoginStep,
  )
}

/// Sealed post-state when `verify_login_return` terminates a flow due to an
/// invalid or expired one-time verifier: callers cannot extract the rejection
/// `FlowError` without persisting the `FlowTerminated` state via
/// `fulfill_flow_termination`.
pub opaque type PendingFlowTermination {
  PendingFlowTermination(flow: AuthFlow, error: FlowError)
}

pub fn pending_flow_termination_id(
  pending: PendingFlowTermination,
) -> AuthFlowId {
  pending.flow.id
}

pub fn fulfill_flow_termination(
  pending: PendingFlowTermination,
  persist_flow persist_flow: fn(AuthFlow) -> Result(Nil, e),
) -> Result(#(AuthFlow, FlowError), e) {
  let PendingFlowTermination(flow:, error:) = pending
  use _ <- result.try(persist_flow(flow))
  Ok(#(flow, error))
}

/// Result of `verify_login_return`. Security rejections return a sealed
/// `PendingFlowTermination` so callers must commit `FlowTerminated` before
/// returning the error instead of leaving the flow retryable.
pub type LoginReturnOutcome {
  LoginReturnAccepted(LoginReturnDecision)
  LoginReturnRejectedAndTerminated(PendingFlowTermination)
}

pub type CodeConsumptionResult {
  CodeConsumptionResult(
    flow: AuthFlow,
    session_id: SessionId,
    auth_context: FlowAuthContext,
    request: AuthorizationRequest,
  )
}

/// Result of `consume_authorization_code`. Re-presenting a previously consumed
/// authorization code returns `AuthorizationCodeReused` with the issued `grant_id`
/// so callers revoke and commit the grant per RFC 6749 §4.1.2.
pub type ConsumeCodeOutcome {
  CodeConsumedAccepted(CodeConsumptionResult)
  AuthorizationCodeReused(grant_id: GrantId)
}

pub type FlowError {
  EmptyPkceChallenge
  InvalidPkceChallenge
  EmptyScope
  EmptyNonce
  OfflineAccessRequiresPrimaryScope
  InvalidTtlSeconds(Int)
  InvalidFlowTimestamps
  ClientMismatch(expected: ClientId, actual: ClientId)
  RedirectUriNotAllowed(RedirectUri)
  ParRequiredForConfidentialClient(ClientId)
  InvalidRequestUri
  ScopePolicyRejected(kukuri_client.ClientError)
  ResourcePolicyRejected(kukuri_client.ClientError)
  ResourceRequiresApiScope
  AuthFlowIdMismatch(expected: AuthFlowId, actual: AuthFlowId)
  SessionIdMismatch(expected: SessionId, actual: SessionId)
  SubjectMismatch(expected: Subject, actual: Subject)
  InvalidFlowState(expected: FlowStateKind, actual: FlowStateKind)
  FlowIsExpired
  LoginCsrfMismatch
  ConsentCookieMismatch
  ConsentCsrfMismatch
  VerifierExpired
  InvalidVerifier
  AuthorizationCodeExpired
  InvalidAuthorizationCode
  InvalidPkceVerifier
  SessionNotActiveForCodeExchange
  FlowAlreadyTerminated
  AuthorizationCodeAlreadyIssued
  InvalidLoginClaims(ClaimError)
  InvalidAuthenticationTime
  FutureAuthenticationTime(authenticated_at: Timestamp, now: Timestamp)
}

/// Maximum allowed future clock skew for external `authenticated_at` timestamps.
pub const max_auth_time_future_skew_seconds = 5

pub opaque type AuthFlow {
  AuthFlow(
    id: AuthFlowId,
    request: AuthorizationRequest,
    created_at: Timestamp,
    state: FlowState,
  )
}

/// Validates a canonical RFC 7636 S256 `code_challenge`: exactly 43 unpadded
/// base64url characters decoding to 32 bytes with zero trailing pad bits.
pub fn new_pkce_s256_challenge(
  challenge: String,
) -> Result(PkceChallenge, FlowError) {
  case string.trim(challenge) == "" {
    True -> Error(EmptyPkceChallenge)
    False -> {
      let bytes = <<challenge:utf8>>
      case bit_array.byte_size(bytes) == 43 && is_base64url_bytes(bytes) {
        False -> Error(InvalidPkceChallenge)
        True ->
          case bit_array.base64_url_decode(challenge) {
            Ok(decoded) ->
              case
                bit_array.byte_size(decoded) == 32
                && bit_array.base64_url_encode(decoded, False) == challenge
              {
                True -> Ok(PkceS256(challenge))
                False -> Error(InvalidPkceChallenge)
              }
            Error(Nil) -> Error(InvalidPkceChallenge)
          }
      }
    }
  }
}

/// Validates an RFC 7636 §4.1 `code_verifier`: 43..128 bytes of unreserved ASCII
/// `[A-Za-z0-9._~-]`.
pub fn is_valid_pkce_verifier(verifier: String) -> Bool {
  let bytes = <<verifier:utf8>>
  let len = bit_array.byte_size(bytes)
  len >= 43 && len <= 128 && is_pkce_verifier_bytes(bytes)
}

fn is_base64url_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<byte, rest:bits>>
      if { byte >= 0x41 && byte <= 0x5A }
      || { byte >= 0x61 && byte <= 0x7A }
      || { byte >= 0x30 && byte <= 0x39 }
      || byte == 0x2D
      || byte == 0x5F
    -> is_base64url_bytes(rest)
    _ -> False
  }
}

fn is_pkce_verifier_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<byte, rest:bits>>
      if { byte >= 0x41 && byte <= 0x5A }
      || { byte >= 0x61 && byte <= 0x7A }
      || { byte >= 0x30 && byte <= 0x39 }
      || byte == 0x2D
      || byte == 0x2E
      || byte == 0x5F
      || byte == 0x7E
    -> is_pkce_verifier_bytes(rest)
    _ -> False
  }
}

pub fn pkce_challenge_to_string(challenge: PkceChallenge) -> String {
  let PkceS256(value) = challenge
  value
}

/// Stages a PAR request for any valid client (required for Confidential clients).
pub fn stage_par(
  id id: AuthFlowId,
  client client: Client,
  request request: AuthorizationRequest,
  request_uri_hash request_uri_hash: TokenHash,
  now now: Timestamp,
  ttl_seconds ttl_seconds: Int,
) -> Result(AuthFlow, FlowError) {
  use _ <- result.try(validate_request(client, request))
  use expires_at <- result.try(add_positive_ttl(now, ttl_seconds))
  Ok(AuthFlow(
    id: id,
    request: request,
    created_at: now,
    state: ParStaged(request_uri_hash: request_uri_hash, expires_at: expires_at),
  ))
}

/// Starts authorization directly for a Public client (without PAR).
/// Confidential clients are rejected with `ParRequiredForConfidentialClient`.
pub fn start_public_authorization(
  id id: AuthFlowId,
  client client: Client,
  request request: AuthorizationRequest,
  browser_cookie_hash browser_cookie_hash: TokenHash,
  now now: Timestamp,
  ttl_seconds ttl_seconds: Int,
) -> Result(AuthFlow, FlowError) {
  use _ <- result.try(case kukuri_client.requires_par(client) {
    True ->
      Error(ParRequiredForConfidentialClient(kukuri_client.client_id(client)))
    False -> Ok(Nil)
  })
  use _ <- result.try(validate_request(client, request))
  use expires_at <- result.try(add_positive_ttl(now, ttl_seconds))
  Ok(AuthFlow(
    id: id,
    request: request,
    created_at: now,
    state: AwaitingExternalLogin(
      browser_cookie_hash: browser_cookie_hash,
      expires_at: expires_at,
    ),
  ))
}

/// Moves a `ParStaged` flow to `AwaitingExternalLogin` after verifying the
/// presented `request_uri_hash` in constant time, client binding, and expiration.
pub fn start_authorization_from_par(
  flow flow: AuthFlow,
  client client: Client,
  presented_request_uri_hash presented_request_uri_hash: TokenHash,
  browser_cookie_hash browser_cookie_hash: TokenHash,
  now now: Timestamp,
  ttl_seconds ttl_seconds: Int,
  hash_equal hash_equal: HashEqual,
) -> Result(AuthFlow, FlowError) {
  case flow.state {
    ParStaged(request_uri_hash:, expires_at:) -> {
      use _ <- result.try(
        case hash_equal(presented_request_uri_hash, request_uri_hash) {
          True -> Ok(Nil)
          False -> Error(InvalidRequestUri)
        },
      )
      use _ <- result.try(ensure_client_matches(flow.request, client))
      use _ <- result.try(ensure_not_expired(expires_at, now, InvalidRequestUri))
      use _ <- result.try(validate_request(client, flow.request))
      let effective_now = mikoshi_kernel.timestamp_max(now, flow.created_at)
      use login_expires_at <- result.try(add_positive_ttl(
        effective_now,
        ttl_seconds,
      ))
      Ok(
        AuthFlow(
          ..flow,
          state: AwaitingExternalLogin(
            browser_cookie_hash: browser_cookie_hash,
            expires_at: login_expires_at,
          ),
        ),
      )
    }
    state ->
      Error(InvalidFlowState(
        expected: ParStagedState,
        actual: flow_state_kind(state),
      ))
  }
}

/// Moves a `ParStaged` flow directly to `AwaitingExternalConsent` or
/// `ConsentSatisfied` using an already-active browser session (SSO), preserving
/// the session's historical `authenticated_at`, `amr`, and `acr` values.
pub fn start_authorization_from_par_with_session(
  flow flow: AuthFlow,
  client client: Client,
  presented_request_uri_hash presented_request_uri_hash: TokenHash,
  browser_cookie_hash browser_cookie_hash: TokenHash,
  consent_csrf_hash consent_csrf_hash: TokenHash,
  session session: Session,
  consent_already_covered consent_already_covered: Bool,
  now now: Timestamp,
  consent_ttl_seconds consent_ttl_seconds: Int,
  hash_equal hash_equal: HashEqual,
) -> Result(#(AuthFlow, PostLoginStep), FlowError) {
  case flow.state {
    ParStaged(request_uri_hash:, expires_at:) -> {
      use _ <- result.try(
        case hash_equal(presented_request_uri_hash, request_uri_hash) {
          True -> Ok(Nil)
          False -> Error(InvalidRequestUri)
        },
      )
      use _ <- result.try(ensure_client_matches(flow.request, client))
      use _ <- result.try(ensure_not_expired(expires_at, now, InvalidRequestUri))
      use _ <- result.try(validate_request(client, flow.request))
      use auth_context <- result.try(auth_context_from_session(session, now))
      let effective_now = mikoshi_kernel.timestamp_max(now, flow.created_at)
      use consent_expires_at <- result.try(add_positive_ttl(
        effective_now,
        consent_ttl_seconds,
      ))
      let #(next_state, next_step) =
        post_login_consent_state(
          browser_cookie_hash,
          consent_csrf_hash,
          kukuri_session.session_id(session),
          auth_context,
          consent_expires_at,
          consent_already_covered,
        )
      Ok(#(AuthFlow(..flow, state: next_state), next_step))
    }
    state ->
      Error(InvalidFlowState(
        expected: ParStagedState,
        actual: flow_state_kind(state),
      ))
  }
}

/// Starts authorization directly for a Public client with an already-active
/// browser session (SSO), transitioning directly to `AwaitingExternalConsent`
/// or `ConsentSatisfied`.
pub fn start_public_authorization_with_session(
  id id: AuthFlowId,
  client client: Client,
  request request: AuthorizationRequest,
  browser_cookie_hash browser_cookie_hash: TokenHash,
  consent_csrf_hash consent_csrf_hash: TokenHash,
  session session: Session,
  consent_already_covered consent_already_covered: Bool,
  now now: Timestamp,
  consent_ttl_seconds consent_ttl_seconds: Int,
) -> Result(#(AuthFlow, PostLoginStep), FlowError) {
  use _ <- result.try(case kukuri_client.requires_par(client) {
    True ->
      Error(ParRequiredForConfidentialClient(kukuri_client.client_id(client)))
    False -> Ok(Nil)
  })
  use _ <- result.try(validate_request(client, request))
  use auth_context <- result.try(auth_context_from_session(session, now))
  use consent_expires_at <- result.try(add_positive_ttl(
    now,
    consent_ttl_seconds,
  ))
  let #(next_state, next_step) =
    post_login_consent_state(
      browser_cookie_hash,
      consent_csrf_hash,
      kukuri_session.session_id(session),
      auth_context,
      consent_expires_at,
      consent_already_covered,
    )
  Ok(#(
    AuthFlow(id: id, request: request, created_at: now, state: next_state),
    next_step,
  ))
}

fn auth_context_from_session(
  session: Session,
  now: Timestamp,
) -> Result(FlowAuthContext, FlowError) {
  use _ <- result.try(case kukuri_session.is_active_at(session, now) {
    True -> Ok(Nil)
    False -> Error(SessionNotActiveForCodeExchange)
  })
  let authenticated_at = kukuri_session.session_authenticated_at(session)
  let amr = kukuri_session.session_amr(session)
  let acr = kukuri_session.session_acr(session)
  use _ <- result.try(validate_reused_session_metadata(
    authenticated_at,
    amr,
    acr,
    now,
  ))
  Ok(ReusedActiveSession(
    subject: kukuri_session.session_subject(session),
    authenticated_at: authenticated_at,
    amr: amr,
    acr: acr,
  ))
}

/// Records completion of external login (e.g., from `vault`) and arms a one-time verifier.
pub fn complete_external_login(
  flow flow: AuthFlow,
  login_result login_result: ExternalLoginResult,
  verifier_hash verifier_hash: TokenHash,
  now now: Timestamp,
  verifier_ttl_seconds verifier_ttl_seconds: Int,
) -> Result(AuthFlow, FlowError) {
  case flow.state {
    AwaitingExternalLogin(browser_cookie_hash:, expires_at:) -> {
      use _ <- result.try(ensure_not_expired(expires_at, now, FlowIsExpired))
      let result_flow_id =
        mikoshi_contracts.external_login_auth_flow_id(login_result)
      use _ <- result.try(case result_flow_id == flow.id {
        True -> Ok(Nil)
        False ->
          Error(AuthFlowIdMismatch(expected: flow.id, actual: result_flow_id))
      })
      use _ <- result.try(
        claims.validate_login_reserved_claims(
          mikoshi_contracts.external_login_claim_material(login_result),
        )
        |> result.map_error(InvalidLoginClaims),
      )
      use _ <- result.try(validate_login_auth_time(login_result, now))
      let effective_now = mikoshi_kernel.timestamp_max(now, flow.created_at)
      use verifier_expires_at <- result.try(add_positive_ttl(
        effective_now,
        verifier_ttl_seconds,
      ))
      Ok(
        AuthFlow(
          ..flow,
          state: LoginCompletedPendingReturn(
            browser_cookie_hash: browser_cookie_hash,
            verifier_hash: verifier_hash,
            verifier_expires_at: verifier_expires_at,
            login_result: login_result,
          ),
        ),
      )
    }
    state ->
      Error(InvalidFlowState(
        expected: AwaitingExternalLoginState,
        actual: flow_state_kind(state),
      ))
  }
}

/// Evaluates the browser return from external login:
/// - checks temporary browser cookie hash (login CSRF protection); on mismatch,
///   returns `Error(LoginCsrfMismatch)` without terminating the flow (R-65)
/// - checks one-time verifier expiration and hash; on verifier expiration or
///   invalid verifier, returns `LoginReturnRejectedAndTerminated` so callers
///   persist the closed flow
/// - rejects (and terminates) a login whose flow was created at or before
///   `subject_withdrawn_at`, so a login already in progress when its subject was
///   withdrawn never yields a session. The comparison uses the flow's creation
///   time, not `authenticated_at`: an external IdP may legitimately report an
///   older authentication for a flow started after the subject was reinstated.
/// - decides session action (new session vs quiet reuse vs switch account + BCL)
/// - transitions to `AwaitingExternalConsent` or `ConsentSatisfied` (R-03) with
///   the resolved `session_id` and `consent_csrf_hash` (R-55)
pub fn verify_login_return(
  flow flow: AuthFlow,
  presented_cookie_hash presented_cookie_hash: TokenHash,
  presented_verifier_hash presented_verifier_hash: TokenHash,
  consent_csrf_hash consent_csrf_hash: TokenHash,
  subject_withdrawn_at subject_withdrawn_at: Option(Timestamp),
  existing_session existing_session: Option(Session),
  new_session_id new_session_id: SessionId,
  consent_already_covered consent_already_covered: Bool,
  now now: Timestamp,
  consent_ttl_seconds consent_ttl_seconds: Int,
  hash_equal hash_equal: HashEqual,
) -> Result(LoginReturnOutcome, FlowError) {
  case flow.state {
    LoginCompletedPendingReturn(
      browser_cookie_hash:,
      verifier_hash:,
      verifier_expires_at:,
      login_result:,
    ) ->
      case hash_equal(presented_cookie_hash, browser_cookie_hash) {
        False -> Error(LoginCsrfMismatch)
        True ->
          case hash_equal(presented_verifier_hash, verifier_hash) {
            False ->
              Ok(
                LoginReturnRejectedAndTerminated(PendingFlowTermination(
                  flow: terminate_unchecked(flow, now, InvalidVerifierReason),
                  error: InvalidVerifier,
                )),
              )
            True ->
              case
                mikoshi_kernel.timestamp_is_at_or_after(
                  now,
                  verifier_expires_at,
                ),
                predates_withdrawal(flow, subject_withdrawn_at)
              {
                True, _ ->
                  Ok(
                    LoginReturnRejectedAndTerminated(PendingFlowTermination(
                      flow: terminate_unchecked(
                        flow,
                        now,
                        VerifierExpiredReason,
                      ),
                      error: VerifierExpired,
                    )),
                  )
                False, True ->
                  Ok(
                    LoginReturnRejectedAndTerminated(PendingFlowTermination(
                      flow: terminate_unchecked(flow, now, Cancelled),
                      error: FlowAlreadyTerminated,
                    )),
                  )
                False, False -> {
                  let effective_now =
                    mikoshi_kernel.timestamp_max(now, flow.created_at)
                  use consent_expires_at <- result.try(add_positive_ttl(
                    effective_now,
                    consent_ttl_seconds,
                  ))
                  use _ <- result.try(validate_login_auth_time(
                    login_result,
                    consent_expires_at,
                  ))
                  let login_subject =
                    mikoshi_contracts.external_login_subject(login_result)
                  let #(session_action, target_session_id) =
                    decide_session_action(
                      existing_session,
                      login_subject,
                      new_session_id,
                      now,
                    )
                  let auth_upper = case session_action, existing_session {
                    ReuseExistingSession(..), Some(s) ->
                      mikoshi_kernel.timestamp_max(
                        now,
                        kukuri_session.session_last_seen_at(s),
                      )
                    _, _ -> now
                  }
                  let raw_auth_at =
                    mikoshi_contracts.external_login_authenticated_at(
                      login_result,
                    )
                  let clamped_auth_at = case
                    mikoshi_kernel.timestamp_to_unix_seconds(auth_upper) == 0
                  {
                    True -> raw_auth_at
                    False ->
                      mikoshi_kernel.timestamp_min(raw_auth_at, auth_upper)
                  }
                  let clamped_login =
                    mikoshi_contracts.with_external_login_authenticated_at(
                      login_result,
                      clamped_auth_at,
                    )
                  let #(next_state, next_step) =
                    post_login_consent_state(
                      browser_cookie_hash,
                      consent_csrf_hash,
                      target_session_id,
                      FreshExternalLogin(clamped_login),
                      consent_expires_at,
                      consent_already_covered,
                    )
                  let next_flow = AuthFlow(..flow, state: next_state)
                  Ok(
                    LoginReturnAccepted(LoginReturnDecision(
                      flow: next_flow,
                      session_action: session_action,
                      next_step: next_step,
                    )),
                  )
                }
              }
          }
      }
    state ->
      Error(InvalidFlowState(
        expected: LoginCompletedPendingReturnState,
        actual: flow_state_kind(state),
      ))
  }
}

fn predates_withdrawal(
  flow: AuthFlow,
  subject_withdrawn_at: Option(Timestamp),
) -> Bool {
  case subject_withdrawn_at {
    None -> False
    // Timestamps have one-second resolution, so a tie is rejected (fail closed).
    Some(withdrawn_at) ->
      mikoshi_kernel.timestamp_is_at_or_before(flow.created_at, withdrawn_at)
  }
}

/// Records explicit user consent approval after verifying expiration, the
/// flow-scoped browser cookie (R-55), the one-time consent CSRF token (R-55),
/// and the bound session ID. Accepting `ConsentSatisfied` makes duplicate
/// valid approvals idempotent.
pub fn record_consent_approval(
  flow flow: AuthFlow,
  presented_cookie_hash presented_cookie_hash: TokenHash,
  presented_csrf_hash presented_csrf_hash: TokenHash,
  session_id session_id: SessionId,
  now now: Timestamp,
  hash_equal hash_equal: HashEqual,
) -> Result(AuthFlow, FlowError) {
  case flow.state {
    AwaitingExternalConsent(
      browser_cookie_hash:,
      consent_csrf_hash:,
      session_id: expected_sid,
      auth_context:,
      expires_at:,
    )
    | ConsentSatisfied(
        browser_cookie_hash:,
        consent_csrf_hash:,
        session_id: expected_sid,
        auth_context:,
        expires_at:,
      ) -> {
      use _ <- result.try(
        case hash_equal(presented_cookie_hash, browser_cookie_hash) {
          True -> Ok(Nil)
          False -> Error(ConsentCookieMismatch)
        },
      )
      use _ <- result.try(
        case hash_equal(presented_csrf_hash, consent_csrf_hash) {
          True -> Ok(Nil)
          False -> Error(ConsentCsrfMismatch)
        },
      )
      use _ <- result.try(case session_id == expected_sid {
        True -> Ok(Nil)
        False ->
          Error(SessionIdMismatch(expected: expected_sid, actual: session_id))
      })
      use _ <- result.try(ensure_not_expired(expires_at, now, FlowIsExpired))
      Ok(
        AuthFlow(
          ..flow,
          state: ConsentSatisfied(
            browser_cookie_hash: browser_cookie_hash,
            consent_csrf_hash: consent_csrf_hash,
            session_id: expected_sid,
            auth_context: auth_context,
            expires_at: expires_at,
          ),
        ),
      )
    }
    state ->
      Error(InvalidFlowState(
        expected: AwaitingExternalConsentState,
        actual: flow_state_kind(state),
      ))
  }
}

/// Issues a one-time authorization code bound to the authenticated session.
/// Only `ConsentSatisfied` flows are accepted (R-03), and the flow-scoped
/// browser cookie must match (R-55).
pub fn issue_authorization_code(
  flow flow: AuthFlow,
  presented_cookie_hash presented_cookie_hash: TokenHash,
  session_id session_id: SessionId,
  code_hash code_hash: TokenHash,
  now now: Timestamp,
  code_ttl_seconds code_ttl_seconds: Int,
  hash_equal hash_equal: HashEqual,
) -> Result(AuthFlow, FlowError) {
  case flow.state {
    ConsentSatisfied(
      browser_cookie_hash:,
      session_id: expected_sid,
      auth_context:,
      expires_at:,
      ..,
    ) -> {
      use _ <- result.try(
        case hash_equal(presented_cookie_hash, browser_cookie_hash) {
          True -> Ok(Nil)
          False -> Error(ConsentCookieMismatch)
        },
      )
      use _ <- result.try(case session_id == expected_sid {
        True -> Ok(Nil)
        False ->
          Error(SessionIdMismatch(expected: expected_sid, actual: session_id))
      })
      use _ <- result.try(ensure_not_expired(expires_at, now, FlowIsExpired))
      let effective_now = mikoshi_kernel.timestamp_max(now, flow.created_at)
      use code_expires_at <- result.try(add_positive_ttl(
        effective_now,
        code_ttl_seconds,
      ))
      use _ <- result.try(validate_auth_time(
        flow_auth_authenticated_at(auth_context),
        code_expires_at,
      ))
      Ok(
        AuthFlow(
          ..flow,
          state: AuthorizationCodeIssued(
            browser_cookie_hash: browser_cookie_hash,
            code_hash: code_hash,
            code_expires_at: code_expires_at,
            session_id: expected_sid,
            auth_context: auth_context,
          ),
        ),
      )
    }
    state ->
      Error(InvalidFlowState(
        expected: ConsentSatisfiedState,
        actual: flow_state_kind(state),
      ))
  }
}

/// Records explicit user consent denial on an `AwaitingExternalConsent` flow (R-58).
/// Checks secrets before session and expiry (anti-oracle).
pub fn deny_consent(
  flow flow: AuthFlow,
  presented_cookie_hash presented_cookie_hash: TokenHash,
  presented_csrf_hash presented_csrf_hash: TokenHash,
  session_id session_id: SessionId,
  now now: Timestamp,
  hash_equal hash_equal: HashEqual,
) -> Result(AuthFlow, FlowError) {
  case flow.state {
    AwaitingExternalConsent(
      browser_cookie_hash:,
      consent_csrf_hash:,
      session_id: expected_sid,
      expires_at:,
      ..,
    ) -> {
      use _ <- result.try(
        case hash_equal(presented_cookie_hash, browser_cookie_hash) {
          True -> Ok(Nil)
          False -> Error(ConsentCookieMismatch)
        },
      )
      use _ <- result.try(
        case hash_equal(presented_csrf_hash, consent_csrf_hash) {
          True -> Ok(Nil)
          False -> Error(ConsentCsrfMismatch)
        },
      )
      use _ <- result.try(case session_id == expected_sid {
        True -> Ok(Nil)
        False ->
          Error(SessionIdMismatch(expected: expected_sid, actual: session_id))
      })
      use _ <- result.try(ensure_not_expired(expires_at, now, FlowIsExpired))
      Ok(terminate_unchecked(flow, now, UserDeniedConsent))
    }
    state ->
      Error(InvalidFlowState(
        expected: AwaitingExternalConsentState,
        actual: flow_state_kind(state),
      ))
  }
}

/// Cancels an active login or consent flow after verifying the flow-scoped
/// browser cookie and (for consent states) the bound session ID (R-58).
/// Checks secrets before session and expiry (anti-oracle).
pub fn cancel_flow(
  flow flow: AuthFlow,
  presented_cookie_hash presented_cookie_hash: TokenHash,
  session_id session_id: Option(SessionId),
  now now: Timestamp,
  hash_equal hash_equal: HashEqual,
) -> Result(AuthFlow, FlowError) {
  case flow.state {
    AwaitingExternalLogin(browser_cookie_hash:, expires_at:) -> {
      use _ <- result.try(
        case hash_equal(presented_cookie_hash, browser_cookie_hash) {
          True -> Ok(Nil)
          False -> Error(LoginCsrfMismatch)
        },
      )
      use _ <- result.try(ensure_not_expired(expires_at, now, FlowIsExpired))
      Ok(terminate_unchecked(flow, now, Cancelled))
    }
    AwaitingExternalConsent(
      browser_cookie_hash:,
      session_id: expected_sid,
      expires_at:,
      ..,
    )
    | ConsentSatisfied(
        browser_cookie_hash:,
        session_id: expected_sid,
        expires_at:,
        ..,
      ) -> {
      use _ <- result.try(
        case hash_equal(presented_cookie_hash, browser_cookie_hash) {
          True -> Ok(Nil)
          False -> Error(ConsentCookieMismatch)
        },
      )
      use _ <- result.try(ensure_matching_session_opt(expected_sid, session_id))
      use _ <- result.try(ensure_not_expired(expires_at, now, FlowIsExpired))
      Ok(terminate_unchecked(flow, now, Cancelled))
    }
    state ->
      Error(InvalidFlowState(
        expected: AwaitingExternalConsentState,
        actual: flow_state_kind(state),
      ))
  }
}

/// Cancels an active `AwaitingExternalLogin` flow without a browser cookie for
/// trusted server-to-server external login backends and arms a one-time cancel
/// verifier so the browser returns through the issuer origin to clear its flow cookie.
pub fn cancel_external_login(
  flow flow: AuthFlow,
  verifier_hash verifier_hash: TokenHash,
  now now: Timestamp,
  verifier_ttl_seconds verifier_ttl_seconds: Int,
) -> Result(AuthFlow, FlowError) {
  case flow.state {
    AwaitingExternalLogin(browser_cookie_hash:, expires_at:) -> {
      use _ <- result.try(ensure_not_expired(expires_at, now, FlowIsExpired))
      let effective_now = mikoshi_kernel.timestamp_max(now, flow.created_at)
      use verifier_expires_at <- result.try(add_positive_ttl(
        effective_now,
        verifier_ttl_seconds,
      ))
      Ok(
        AuthFlow(
          ..flow,
          state: LoginCancelledPendingReturn(
            browser_cookie_hash: browser_cookie_hash,
            verifier_hash: verifier_hash,
            verifier_expires_at: verifier_expires_at,
          ),
        ),
      )
    }
    state ->
      Error(InvalidFlowState(
        expected: AwaitingExternalLoginState,
        actual: flow_state_kind(state),
      ))
  }
}

pub type LoginCancelReturnOutcome {
  LoginCancelReturnAccepted(flow: AuthFlow)
  LoginCancelReturnRejectedAndTerminated(pending: PendingFlowTermination)
}

/// Evaluates the browser return from a cancelled external login:
/// - checks temporary browser cookie hash (R-65: mismatch returns `LoginCsrfMismatch` without terminating)
/// - checks one-time verifier hash & expiration; invalid/expired returns `LoginCancelReturnRejectedAndTerminated`
/// - on success transitions to `FlowTerminated(now, Cancelled)`
pub fn verify_login_cancel_return(
  flow flow: AuthFlow,
  presented_cookie_hash presented_cookie_hash: TokenHash,
  presented_verifier_hash presented_verifier_hash: TokenHash,
  now now: Timestamp,
  hash_equal hash_equal: HashEqual,
) -> Result(LoginCancelReturnOutcome, FlowError) {
  case flow.state {
    LoginCancelledPendingReturn(
      browser_cookie_hash:,
      verifier_hash:,
      verifier_expires_at:,
    ) ->
      case hash_equal(presented_cookie_hash, browser_cookie_hash) {
        False -> Error(LoginCsrfMismatch)
        True ->
          case hash_equal(presented_verifier_hash, verifier_hash) {
            False ->
              Ok(
                LoginCancelReturnRejectedAndTerminated(PendingFlowTermination(
                  flow: terminate_unchecked(flow, now, InvalidVerifierReason),
                  error: InvalidVerifier,
                )),
              )
            True ->
              case
                mikoshi_kernel.timestamp_is_at_or_after(
                  now,
                  verifier_expires_at,
                )
              {
                True ->
                  Ok(
                    LoginCancelReturnRejectedAndTerminated(
                      PendingFlowTermination(
                        flow: terminate_unchecked(
                          flow,
                          now,
                          VerifierExpiredReason,
                        ),
                        error: VerifierExpired,
                      ),
                    ),
                  )
                False ->
                  Ok(
                    LoginCancelReturnAccepted(flow: terminate_unchecked(
                      flow,
                      now,
                      Cancelled,
                    )),
                  )
              }
          }
      }
    state ->
      Error(InvalidFlowState(
        expected: LoginCancelledPendingReturnState,
        actual: flow_state_kind(state),
      ))
  }
}

/// Extends an active `AwaitingExternalLogin` flow's deadline without a browser
/// cookie for trusted server-to-server external login backends, capped at
/// `flow.created_at + max_flow_lifetime_seconds` and never moving backwards.
pub fn extend_external_login_deadline(
  flow flow: AuthFlow,
  now now: Timestamp,
  extension_seconds extension_seconds: Int,
  max_flow_lifetime_seconds max_flow_lifetime_seconds: Int,
) -> Result(#(AuthFlow, Timestamp), FlowError) {
  use _ <- result.try(case extension_seconds > 0 {
    True -> Ok(Nil)
    False -> Error(InvalidTtlSeconds(extension_seconds))
  })
  use max_cap <- result.try(add_positive_ttl(
    flow.created_at,
    max_flow_lifetime_seconds,
  ))
  case flow.state {
    AwaitingExternalLogin(browser_cookie_hash:, expires_at:) -> {
      use _ <- result.try(ensure_not_expired(expires_at, now, FlowIsExpired))
      use next_expires_at <- result.try(compute_extended_deadline(
        flow.created_at,
        expires_at,
        now,
        extension_seconds,
        max_cap,
      ))
      Ok(#(
        AuthFlow(
          ..flow,
          state: AwaitingExternalLogin(
            browser_cookie_hash: browser_cookie_hash,
            expires_at: next_expires_at,
          ),
        ),
        next_expires_at,
      ))
    }
    state ->
      Error(InvalidFlowState(
        expected: AwaitingExternalLoginState,
        actual: flow_state_kind(state),
      ))
  }
}

/// Extends the expiration deadline of an active login or consent flow, capped at
/// `flow.created_at + max_flow_lifetime_seconds` and never moving backwards (R-57).
/// Checks secrets before session and expiry (anti-oracle).
pub fn extend_deadline(
  flow flow: AuthFlow,
  presented_cookie_hash presented_cookie_hash: TokenHash,
  session_id session_id: Option(SessionId),
  now now: Timestamp,
  extension_seconds extension_seconds: Int,
  max_flow_lifetime_seconds max_flow_lifetime_seconds: Int,
  hash_equal hash_equal: HashEqual,
) -> Result(#(AuthFlow, Timestamp), FlowError) {
  use _ <- result.try(case extension_seconds > 0 {
    True -> Ok(Nil)
    False -> Error(InvalidTtlSeconds(extension_seconds))
  })
  use max_cap <- result.try(add_positive_ttl(
    flow.created_at,
    max_flow_lifetime_seconds,
  ))
  case flow.state {
    AwaitingExternalLogin(browser_cookie_hash:, expires_at:) -> {
      use _ <- result.try(
        case hash_equal(presented_cookie_hash, browser_cookie_hash) {
          True -> Ok(Nil)
          False -> Error(LoginCsrfMismatch)
        },
      )
      use _ <- result.try(ensure_not_expired(expires_at, now, FlowIsExpired))
      use next_expires_at <- result.try(compute_extended_deadline(
        flow.created_at,
        expires_at,
        now,
        extension_seconds,
        max_cap,
      ))
      Ok(#(
        AuthFlow(
          ..flow,
          state: AwaitingExternalLogin(
            browser_cookie_hash: browser_cookie_hash,
            expires_at: next_expires_at,
          ),
        ),
        next_expires_at,
      ))
    }
    AwaitingExternalConsent(
      browser_cookie_hash:,
      consent_csrf_hash:,
      session_id: expected_sid,
      auth_context:,
      expires_at:,
    ) -> {
      use _ <- result.try(
        case hash_equal(presented_cookie_hash, browser_cookie_hash) {
          True -> Ok(Nil)
          False -> Error(ConsentCookieMismatch)
        },
      )
      use _ <- result.try(ensure_matching_session_opt(expected_sid, session_id))
      use _ <- result.try(ensure_not_expired(expires_at, now, FlowIsExpired))
      use next_expires_at <- result.try(compute_extended_deadline(
        flow.created_at,
        expires_at,
        now,
        extension_seconds,
        max_cap,
      ))
      use _ <- result.try(validate_auth_time(
        flow_auth_authenticated_at(auth_context),
        next_expires_at,
      ))
      Ok(#(
        AuthFlow(
          ..flow,
          state: AwaitingExternalConsent(
            browser_cookie_hash: browser_cookie_hash,
            consent_csrf_hash: consent_csrf_hash,
            session_id: expected_sid,
            auth_context: auth_context,
            expires_at: next_expires_at,
          ),
        ),
        next_expires_at,
      ))
    }
    ConsentSatisfied(
      browser_cookie_hash:,
      consent_csrf_hash:,
      session_id: expected_sid,
      auth_context:,
      expires_at:,
    ) -> {
      use _ <- result.try(
        case hash_equal(presented_cookie_hash, browser_cookie_hash) {
          True -> Ok(Nil)
          False -> Error(ConsentCookieMismatch)
        },
      )
      use _ <- result.try(ensure_matching_session_opt(expected_sid, session_id))
      use _ <- result.try(ensure_not_expired(expires_at, now, FlowIsExpired))
      use next_expires_at <- result.try(compute_extended_deadline(
        flow.created_at,
        expires_at,
        now,
        extension_seconds,
        max_cap,
      ))
      use _ <- result.try(validate_auth_time(
        flow_auth_authenticated_at(auth_context),
        next_expires_at,
      ))
      Ok(#(
        AuthFlow(
          ..flow,
          state: ConsentSatisfied(
            browser_cookie_hash: browser_cookie_hash,
            consent_csrf_hash: consent_csrf_hash,
            session_id: expected_sid,
            auth_context: auth_context,
            expires_at: next_expires_at,
          ),
        ),
        next_expires_at,
      ))
    }
    state ->
      Error(InvalidFlowState(
        expected: AwaitingExternalConsentState,
        actual: flow_state_kind(state),
      ))
  }
}

fn ensure_matching_session_opt(
  expected: SessionId,
  actual: Option(SessionId),
) -> Result(Nil, FlowError) {
  case actual {
    None -> Error(SessionNotActiveForCodeExchange)
    Some(sid) ->
      case sid == expected {
        True -> Ok(Nil)
        False -> Error(SessionIdMismatch(expected: expected, actual: sid))
      }
  }
}

fn compute_extended_deadline(
  created_at: Timestamp,
  current_expires_at: Timestamp,
  now: Timestamp,
  extension_seconds: Int,
  max_cap: Timestamp,
) -> Result(Timestamp, FlowError) {
  let effective_now = mikoshi_kernel.timestamp_max(now, created_at)
  use candidate <- result.try(add_positive_ttl(effective_now, extension_seconds))
  let capped = mikoshi_kernel.timestamp_min(candidate, max_cap)
  Ok(mikoshi_kernel.timestamp_max(current_expires_at, capped))
}

/// Consumes an unused authorization code after enforcing ALL invariants inside
/// the domain (checking `code_hash` first so callers without the real secret
/// cannot probe flow state, owning client, redirect URI, or expiration):
/// 1. constant-time `code_hash` verification
/// 2. client binding & redirect URI
/// 3. code expiration
/// 4. bound session ID, session active status, and subject match
/// 5. PKCE `S256` verification via injected `pkce_verify`
///
/// On `FlowTerminated(reason: CodeConsumed(..))`, verifies `code_hash` first
/// (returning `InvalidAuthorizationCode` on mismatch) and `client_id` second
/// (returning `ClientMismatch` on cross-client presentation of a real consumed
/// code without revoking the victim's grant — BUG-41), and returns
/// `AuthorizationCodeReused(grant_id:)` when the owning client re-presents
/// the matching `code_hash`.
pub fn consume_authorization_code(
  flow flow: AuthFlow,
  presented_code_hash presented_code_hash: TokenHash,
  pkce_verifier pkce_verifier: String,
  session session: Option(Session),
  client_id client_id: ClientId,
  redirect_uri redirect_uri: RedirectUri,
  grant_id grant_id: GrantId,
  now now: Timestamp,
  hash_equal hash_equal: HashEqual,
  pkce_verify pkce_verify: PkceVerify,
) -> Result(ConsumeCodeOutcome, FlowError) {
  case flow.state {
    AuthorizationCodeIssued(
      browser_cookie_hash: _,
      code_hash:,
      code_expires_at:,
      session_id: expected_sid,
      auth_context:,
    ) -> {
      use _ <- result.try(case hash_equal(presented_code_hash, code_hash) {
        True -> Ok(Nil)
        False -> Error(InvalidAuthorizationCode)
      })
      use _ <- result.try(case client_id == flow.request.client_id {
        True -> Ok(Nil)
        False ->
          Error(ClientMismatch(
            expected: flow.request.client_id,
            actual: client_id,
          ))
      })
      use _ <- result.try(case redirect_uri == flow.request.redirect_uri {
        True -> Ok(Nil)
        False -> Error(RedirectUriNotAllowed(redirect_uri))
      })
      use _ <- result.try(ensure_not_expired(
        code_expires_at,
        now,
        AuthorizationCodeExpired,
      ))
      use sess <- result.try(case session {
        Some(s) -> Ok(s)
        None -> Error(SessionNotActiveForCodeExchange)
      })
      let actual_sid = kukuri_session.session_id(sess)
      use _ <- result.try(case actual_sid == expected_sid {
        True -> Ok(Nil)
        False ->
          Error(SessionIdMismatch(expected: expected_sid, actual: actual_sid))
      })
      let auth_subject = flow_auth_subject(auth_context)
      let session_subject = kukuri_session.session_subject(sess)
      use _ <- result.try(case session_subject == auth_subject {
        True -> Ok(Nil)
        False ->
          Error(SubjectMismatch(expected: auth_subject, actual: session_subject))
      })
      use _ <- result.try(case kukuri_session.is_active_at(sess, now) {
        True -> Ok(Nil)
        False -> Error(SessionNotActiveForCodeExchange)
      })
      let verified = pkce_verify(pkce_verifier, flow.request.pkce_challenge)
      use _ <- result.try(
        case is_valid_pkce_verifier(pkce_verifier) && verified {
          True -> Ok(Nil)
          False -> Error(InvalidPkceVerifier)
        },
      )
      let terminated =
        terminate_unchecked(
          flow,
          now,
          CodeConsumed(code_hash: code_hash, grant_id: grant_id),
        )
      Ok(
        CodeConsumedAccepted(CodeConsumptionResult(
          flow: terminated,
          session_id: expected_sid,
          auth_context: auth_context,
          request: flow.request,
        )),
      )
    }
    FlowTerminated(reason: CodeConsumed(code_hash:, grant_id:), ..) -> {
      use _ <- result.try(case hash_equal(presented_code_hash, code_hash) {
        True -> Ok(Nil)
        False -> Error(InvalidAuthorizationCode)
      })
      use _ <- result.try(case client_id == flow.request.client_id {
        True -> Ok(Nil)
        False ->
          Error(ClientMismatch(
            expected: flow.request.client_id,
            actual: client_id,
          ))
      })
      Ok(AuthorizationCodeReused(grant_id: grant_id))
    }
    state ->
      Error(InvalidFlowState(
        expected: AuthorizationCodeIssuedState,
        actual: flow_state_kind(state),
      ))
  }
}

/// Explicitly terminates a non-terminated flow.
pub fn terminate(
  flow: AuthFlow,
  now: Timestamp,
  reason: FlowTerminationReason,
) -> Result(AuthFlow, FlowError) {
  case flow.state {
    FlowTerminated(..) -> Error(FlowAlreadyTerminated)
    _ -> Ok(terminate_unchecked(flow, now, reason))
  }
}

/// Hydrates an `AuthFlow` from persistence while checking basic invariants.
pub fn from_stored(
  id id: AuthFlowId,
  request request: AuthorizationRequest,
  created_at created_at: Timestamp,
  state state: FlowState,
) -> Result(AuthFlow, FlowError) {
  use _ <- result.try(validate_scopes(request.scopes))
  use _ <- result.try(validate_nonce(request.nonce))
  use _ <- result.try(validate_resource_scope_binding(
    request.scopes,
    request.resources,
  ))
  use _ <- result.try(case state {
    ParStaged(expires_at:, ..) | AwaitingExternalLogin(expires_at:, ..) ->
      ensure_not_before(expires_at, created_at)
    LoginCompletedPendingReturn(verifier_expires_at:, login_result:, ..) -> {
      use _ <- result.try(ensure_login_flow_id(id, login_result))
      use _ <- result.try(ensure_login_claims(login_result))
      use _ <- result.try(validate_login_auth_time(
        login_result,
        verifier_expires_at,
      ))
      ensure_not_before(verifier_expires_at, created_at)
    }
    LoginCancelledPendingReturn(verifier_expires_at:, ..) ->
      ensure_not_before(verifier_expires_at, created_at)
    AwaitingExternalConsent(expires_at:, auth_context:, ..)
    | ConsentSatisfied(expires_at:, auth_context:, ..) -> {
      use _ <- result.try(validate_stored_auth_context(
        id,
        auth_context,
        expires_at,
      ))
      ensure_not_before(expires_at, created_at)
    }
    AuthorizationCodeIssued(code_expires_at:, auth_context:, ..) -> {
      use _ <- result.try(validate_stored_auth_context(
        id,
        auth_context,
        code_expires_at,
      ))
      ensure_not_before(code_expires_at, created_at)
    }
    FlowTerminated(terminated_at:, ..) ->
      ensure_not_before(terminated_at, created_at)
  })
  Ok(AuthFlow(id: id, request: request, created_at: created_at, state: state))
}

pub fn flow_id(flow: AuthFlow) -> AuthFlowId {
  flow.id
}

pub fn flow_request(flow: AuthFlow) -> AuthorizationRequest {
  flow.request
}

pub fn flow_created_at(flow: AuthFlow) -> Timestamp {
  flow.created_at
}

pub fn flow_state(flow: AuthFlow) -> FlowState {
  flow.state
}

fn terminate_unchecked(
  flow: AuthFlow,
  now: Timestamp,
  reason: FlowTerminationReason,
) -> AuthFlow {
  let effective_terminated_at =
    mikoshi_kernel.timestamp_max(now, flow.created_at)
  AuthFlow(
    ..flow,
    state: FlowTerminated(
      terminated_at: effective_terminated_at,
      reason: reason,
    ),
  )
}

fn decide_session_action(
  existing_session: Option(Session),
  login_subject: Subject,
  new_session_id: SessionId,
  now: Timestamp,
) -> #(SessionAction, SessionId) {
  case existing_session {
    None -> #(CreateNewSession(subject: login_subject), new_session_id)
    Some(session) ->
      case kukuri_session.expiration_reason_at(session, now) {
        Some(expired_reason) -> #(
          SwitchAccountTerminateOld(
            old_session_id: kukuri_session.session_id(session),
            new_subject: login_subject,
            termination_reason: expired_reason,
          ),
          new_session_id,
        )
        None ->
          case kukuri_session.is_active_at(session, now) {
            False -> #(CreateNewSession(subject: login_subject), new_session_id)
            True -> {
              let existing_id = kukuri_session.session_id(session)
              case kukuri_session.session_subject(session) == login_subject {
                True -> #(
                  ReuseExistingSession(session_id: existing_id),
                  existing_id,
                )
                False -> #(
                  SwitchAccountTerminateOld(
                    old_session_id: existing_id,
                    new_subject: login_subject,
                    termination_reason: kukuri_session.SwitchedAccount,
                  ),
                  new_session_id,
                )
              }
            }
          }
      }
  }
}

fn validate_request(
  client: Client,
  request: AuthorizationRequest,
) -> Result(Nil, FlowError) {
  use _ <- result.try(ensure_client_matches(request, client))
  use _ <- result.try(
    case kukuri_client.is_allowed_redirect_uri(client, request.redirect_uri) {
      True -> Ok(Nil)
      False -> Error(RedirectUriNotAllowed(request.redirect_uri))
    },
  )
  use _ <- result.try(validate_scopes(request.scopes))
  use _ <- result.try(validate_nonce(request.nonce))
  use _ <- result.try(
    kukuri_client.validate_requested_scopes(client, request.scopes)
    |> result.map_error(ScopePolicyRejected),
  )
  use _ <- result.try(
    kukuri_client.validate_requested_resources(client, request.resources)
    |> result.map_error(ResourcePolicyRejected),
  )
  validate_resource_scope_binding(request.scopes, request.resources)
}

fn validate_scopes(scopes: List(Scope)) -> Result(Nil, FlowError) {
  case scopes {
    [] -> Error(EmptyScope)
    _ ->
      case
        list.any(scopes, fn(s) { !mikoshi_kernel.is_offline_access_scope(s) })
      {
        True -> Ok(Nil)
        False -> Error(OfflineAccessRequiresPrimaryScope)
      }
  }
}

fn validate_nonce(nonce: Option(String)) -> Result(Nil, FlowError) {
  case nonce {
    None -> Ok(Nil)
    Some(value) ->
      case string.trim(value) != "" {
        True -> Ok(Nil)
        False -> Error(EmptyNonce)
      }
  }
}

fn validate_resource_scope_binding(
  scopes: List(Scope),
  resources: List(ResourceUri),
) -> Result(Nil, FlowError) {
  case resources {
    [] -> Ok(Nil)
    _ ->
      case mikoshi_kernel.has_api_scope(scopes) {
        True -> Ok(Nil)
        False -> Error(ResourceRequiresApiScope)
      }
  }
}

fn ensure_client_matches(
  request: AuthorizationRequest,
  client: Client,
) -> Result(Nil, FlowError) {
  let actual = kukuri_client.client_id(client)
  case request.client_id == actual {
    True -> Ok(Nil)
    False -> Error(ClientMismatch(expected: request.client_id, actual: actual))
  }
}

fn ensure_login_flow_id(
  expected: AuthFlowId,
  login_result: ExternalLoginResult,
) -> Result(Nil, FlowError) {
  let actual = mikoshi_contracts.external_login_auth_flow_id(login_result)
  case actual == expected {
    True -> Ok(Nil)
    False -> Error(AuthFlowIdMismatch(expected: expected, actual: actual))
  }
}

fn ensure_login_claims(
  login_result: ExternalLoginResult,
) -> Result(Nil, FlowError) {
  claims.validate_login_reserved_claims(
    mikoshi_contracts.external_login_claim_material(login_result),
  )
  |> result.map_error(InvalidLoginClaims)
}

fn validate_stored_auth_context(
  flow_id: AuthFlowId,
  auth_context: FlowAuthContext,
  reference_upper: Timestamp,
) -> Result(Nil, FlowError) {
  case auth_context {
    FreshExternalLogin(login_result:) -> {
      use _ <- result.try(ensure_login_flow_id(flow_id, login_result))
      use _ <- result.try(ensure_login_claims(login_result))
      validate_login_auth_time(login_result, reference_upper)
    }
    ReusedActiveSession(subject: _, authenticated_at:, amr:, acr:) ->
      validate_reused_session_metadata(
        authenticated_at,
        amr,
        acr,
        reference_upper,
      )
  }
}

fn validate_reused_session_metadata(
  authenticated_at: Timestamp,
  amr: List(String),
  acr: Option(String),
  reference_upper: Timestamp,
) -> Result(Nil, FlowError) {
  use _ <- result.try(validate_auth_time(authenticated_at, reference_upper))
  let amr_valid =
    list.all(amr, fn(entry) { entry != "" && string.trim(entry) == entry })
  use _ <- result.try(case amr_valid {
    True -> Ok(Nil)
    False ->
      Error(
        InvalidLoginClaims(claims.InvalidUserClaimValue(
          key: "amr",
          expected: "non_empty_trimmed_strings",
        )),
      )
  })
  case acr {
    None -> Ok(Nil)
    Some(value) ->
      case value != "" && string.trim(value) == value {
        True -> Ok(Nil)
        False ->
          Error(
            InvalidLoginClaims(claims.InvalidUserClaimValue(
              key: "acr",
              expected: "non_empty_trimmed_string",
            )),
          )
      }
  }
}

fn validate_login_auth_time(
  login_result: ExternalLoginResult,
  reference_upper: Timestamp,
) -> Result(Nil, FlowError) {
  validate_auth_time(
    mikoshi_contracts.external_login_authenticated_at(login_result),
    reference_upper,
  )
}

fn validate_auth_time(
  auth_at: Timestamp,
  reference_upper: Timestamp,
) -> Result(Nil, FlowError) {
  case mikoshi_kernel.timestamp_to_unix_seconds(auth_at) {
    0 -> Error(InvalidAuthenticationTime)
    _ ->
      case
        mikoshi_kernel.timestamp_diff_seconds(auth_at, reference_upper)
        > max_auth_time_future_skew_seconds
      {
        True ->
          Error(FutureAuthenticationTime(
            authenticated_at: auth_at,
            now: reference_upper,
          ))
        False -> Ok(Nil)
      }
  }
}

fn ensure_not_expired(
  expires_at: Timestamp,
  now: Timestamp,
  error: FlowError,
) -> Result(Nil, FlowError) {
  case mikoshi_kernel.timestamp_is_at_or_after(now, expires_at) {
    True -> Error(error)
    False -> Ok(Nil)
  }
}

fn ensure_not_before(
  timestamp: Timestamp,
  reference: Timestamp,
) -> Result(Nil, FlowError) {
  case mikoshi_kernel.timestamp_is_before(timestamp, reference) {
    True -> Error(InvalidFlowTimestamps)
    False -> Ok(Nil)
  }
}

fn add_positive_ttl(
  now: Timestamp,
  ttl_seconds: Int,
) -> Result(Timestamp, FlowError) {
  case ttl_seconds > 0 {
    False -> Error(InvalidTtlSeconds(ttl_seconds))
    True ->
      mikoshi_kernel.timestamp_add_seconds(now, ttl_seconds)
      |> result.replace_error(InvalidTtlSeconds(ttl_seconds))
  }
}

fn post_login_consent_state(
  browser_cookie_hash: TokenHash,
  consent_csrf_hash: TokenHash,
  session_id: SessionId,
  auth_context: FlowAuthContext,
  expires_at: Timestamp,
  consent_already_covered: Bool,
) -> #(FlowState, PostLoginStep) {
  case consent_already_covered {
    True -> #(
      ConsentSatisfied(
        browser_cookie_hash: browser_cookie_hash,
        consent_csrf_hash: consent_csrf_hash,
        session_id: session_id,
        auth_context: auth_context,
        expires_at: expires_at,
      ),
      SkipConsentReadyToIssueCode,
    )
    False -> #(
      AwaitingExternalConsent(
        browser_cookie_hash: browser_cookie_hash,
        consent_csrf_hash: consent_csrf_hash,
        session_id: session_id,
        auth_context: auth_context,
        expires_at: expires_at,
      ),
      RequireConsent,
    )
  }
}

pub fn flow_state_kind(state: FlowState) -> FlowStateKind {
  case state {
    ParStaged(..) -> ParStagedState
    AwaitingExternalLogin(..) -> AwaitingExternalLoginState
    LoginCompletedPendingReturn(..) -> LoginCompletedPendingReturnState
    LoginCancelledPendingReturn(..) -> LoginCancelledPendingReturnState
    AwaitingExternalConsent(..) -> AwaitingExternalConsentState
    ConsentSatisfied(..) -> ConsentSatisfiedState
    AuthorizationCodeIssued(..) -> AuthorizationCodeIssuedState
    FlowTerminated(..) -> FlowTerminatedState
  }
}
