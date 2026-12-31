import gleam/bit_array
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import mikoshi_kernel.{
  type AuthFlowId, type GrantId, type LoginAttemptId, type OnboardingTicketId,
  type RefreshTokenId, type SessionId,
}

const max_segment_bytes = 128

const max_raw_bytes = 512

const par_uri_prefix = "urn:ietf:params:oauth:request_uri:kpr1"

pub const session_cookie_name = "__Host-kukuri_session"

pub const invite_staging_cookie_name = "__Host-yata_invite"

/// Validation errors for Selector+Validator composite credentials.
pub type CredentialError {
  InvalidCredentialSegment(field: String)
  InvalidCredentialFormat(expected_kind: String)
}

/// Short-lived per-flow browser binding cookie (`kfc1.<flow_id>.<secret>`).
/// Distinct from `SessionCookie` at both the type level and wire prefix level.
pub opaque type FlowBrowserCookie {
  FlowBrowserCookie(auth_flow_id: AuthFlowId, secret: String)
}

/// Long-lived IdP SSO session cookie (`ksc1.<session_id>.<secret>`).
/// Distinct from `FlowBrowserCookie` at both the type level and wire prefix level.
pub opaque type SessionCookie {
  SessionCookie(session_id: SessionId, secret: String)
}

/// Pushed Authorization Request URI (`urn:ietf:params:oauth:request_uri:kpr1.<flow_id>.<secret>`).
pub opaque type ParRequestUri {
  ParRequestUri(auth_flow_id: AuthFlowId, secret: String)
}

/// One-time external-login return verifier (`klv1.<flow_id>.<secret>`).
pub opaque type LoginVerifier {
  LoginVerifier(auth_flow_id: AuthFlowId, secret: String)
}

/// One-time consent screen CSRF token (`kcc1.<flow_id>.<secret>`).
pub opaque type ConsentCsrfToken {
  ConsentCsrfToken(auth_flow_id: AuthFlowId, secret: String)
}

/// One-time OAuth 2.0 authorization code (`kac1.<flow_id>.<secret>`).
pub opaque type AuthorizationCode {
  AuthorizationCode(auth_flow_id: AuthFlowId, secret: String)
}

/// OAuth 2.0 refresh token carrying both `grant_id` and `refresh_token_id`
/// (`krt1.<grant_id>.<refresh_token_id>.<secret>`) so PostgreSQL adapters can
/// always lock top-down (`grant -> refresh_token`) before hashing/comparing.
pub opaque type RefreshToken {
  RefreshToken(
    grant_id: GrantId,
    refresh_token_id: RefreshTokenId,
    secret: String,
  )
}

/// Short-lived per-attempt browser binding cookie (`yac1.<attempt_id>.<secret>`).
pub opaque type LoginAttemptCookie {
  LoginAttemptCookie(attempt_id: LoginAttemptId, secret: String)
}

/// OAuth `state` token bound to a specific login attempt (`yas1.<attempt_id>.<secret>`).
pub opaque type LoginStateToken {
  LoginStateToken(attempt_id: LoginAttemptId, secret: String)
}

/// Opaque invitation/onboarding ticket (`mit1.<ticket_id>.<secret>`).
pub opaque type OnboardingTicket {
  OnboardingTicket(ticket_id: OnboardingTicketId, secret: String)
}

/// Per-attempt `__Host-` cookie name (`__Host-yata_login_<attempt_id>`)
/// preventing concurrent login tabs from clobbering each other's binding cookie.
pub fn login_attempt_cookie_name(
  attempt_id: LoginAttemptId,
) -> Result(String, CredentialError) {
  let raw_id = mikoshi_kernel.login_attempt_id_to_string(attempt_id)
  use _ <- result.try(validate_segment("attempt_id", raw_id))
  Ok("__Host-yata_login_" <> raw_id)
}

/// Per-flow `__Host-` cookie name (`__Host-kukuri_flow_<flow_id>`) preventing
/// concurrent browser tabs from overwriting each other's flow-binding cookie (R-65).
pub fn flow_browser_cookie_name(
  auth_flow_id: AuthFlowId,
) -> Result(String, CredentialError) {
  let raw_id = mikoshi_kernel.auth_flow_id_to_string(auth_flow_id)
  use _ <- result.try(validate_segment("auth_flow_id", raw_id))
  Ok("__Host-kukuri_flow_" <> raw_id)
}

pub fn new_flow_browser_cookie(
  auth_flow_id: AuthFlowId,
  secret: String,
) -> Result(FlowBrowserCookie, CredentialError) {
  use _ <- result.try(validate_segment(
    "auth_flow_id",
    mikoshi_kernel.auth_flow_id_to_string(auth_flow_id),
  ))
  use _ <- result.try(validate_segment("secret", secret))
  Ok(FlowBrowserCookie(auth_flow_id: auth_flow_id, secret: secret))
}

pub fn parse_flow_browser_cookie(
  raw: String,
) -> Result(FlowBrowserCookie, CredentialError) {
  use #(flow_id, secret) <- result.try(parse_flow_credential(
    raw,
    "kfc1",
    "flow_browser_cookie",
  ))
  Ok(FlowBrowserCookie(auth_flow_id: flow_id, secret: secret))
}

pub fn flow_browser_cookie_flow_id(cookie: FlowBrowserCookie) -> AuthFlowId {
  cookie.auth_flow_id
}

pub fn flow_browser_cookie_secret(cookie: FlowBrowserCookie) -> String {
  cookie.secret
}

pub fn flow_browser_cookie_to_string(cookie: FlowBrowserCookie) -> String {
  "kfc1."
  <> mikoshi_kernel.auth_flow_id_to_string(cookie.auth_flow_id)
  <> "."
  <> cookie.secret
}

pub fn new_session_cookie(
  session_id: SessionId,
  secret: String,
) -> Result(SessionCookie, CredentialError) {
  use _ <- result.try(validate_segment(
    "session_id",
    mikoshi_kernel.session_id_to_string(session_id),
  ))
  use _ <- result.try(validate_segment("secret", secret))
  Ok(SessionCookie(session_id: session_id, secret: secret))
}

pub fn parse_session_cookie(
  raw: String,
) -> Result(SessionCookie, CredentialError) {
  use _ <- result.try(ensure_raw_length(raw, "session_cookie"))
  case string.split(raw, ".") {
    ["ksc1", raw_sid, secret] -> {
      use _ <- result.try(validate_segment("session_id", raw_sid))
      use _ <- result.try(validate_segment("secret", secret))
      use sid <- result.try(
        mikoshi_kernel.new_session_id(raw_sid)
        |> result.replace_error(InvalidCredentialFormat("session_cookie")),
      )
      Ok(SessionCookie(session_id: sid, secret: secret))
    }
    _ -> Error(InvalidCredentialFormat("session_cookie"))
  }
}

/// Leniently parses an optional raw session cookie header, treating missing or
/// malformed values as `None` (no session).
pub fn parse_optional_session_cookie(
  raw: Option(String),
) -> Option(SessionCookie) {
  case raw {
    None -> None
    Some(value) -> option.from_result(parse_session_cookie(value))
  }
}

pub fn session_cookie_session_id(cookie: SessionCookie) -> SessionId {
  cookie.session_id
}

pub fn session_cookie_secret(cookie: SessionCookie) -> String {
  cookie.secret
}

pub fn session_cookie_to_string(cookie: SessionCookie) -> String {
  "ksc1."
  <> mikoshi_kernel.session_id_to_string(cookie.session_id)
  <> "."
  <> cookie.secret
}

pub fn new_par_request_uri(
  auth_flow_id: AuthFlowId,
  secret: String,
) -> Result(ParRequestUri, CredentialError) {
  use _ <- result.try(validate_segment(
    "auth_flow_id",
    mikoshi_kernel.auth_flow_id_to_string(auth_flow_id),
  ))
  use _ <- result.try(validate_segment("secret", secret))
  Ok(ParRequestUri(auth_flow_id: auth_flow_id, secret: secret))
}

pub fn parse_par_request_uri(
  raw: String,
) -> Result(ParRequestUri, CredentialError) {
  use #(flow_id, secret) <- result.try(parse_flow_credential(
    raw,
    par_uri_prefix,
    "par_request_uri",
  ))
  Ok(ParRequestUri(auth_flow_id: flow_id, secret: secret))
}

pub fn par_request_uri_flow_id(uri: ParRequestUri) -> AuthFlowId {
  uri.auth_flow_id
}

pub fn par_request_uri_secret(uri: ParRequestUri) -> String {
  uri.secret
}

pub fn par_request_uri_to_string(uri: ParRequestUri) -> String {
  par_uri_prefix
  <> "."
  <> mikoshi_kernel.auth_flow_id_to_string(uri.auth_flow_id)
  <> "."
  <> uri.secret
}

pub fn new_login_verifier(
  auth_flow_id: AuthFlowId,
  secret: String,
) -> Result(LoginVerifier, CredentialError) {
  use _ <- result.try(validate_segment(
    "auth_flow_id",
    mikoshi_kernel.auth_flow_id_to_string(auth_flow_id),
  ))
  use _ <- result.try(validate_segment("secret", secret))
  Ok(LoginVerifier(auth_flow_id: auth_flow_id, secret: secret))
}

pub fn parse_login_verifier(
  raw: String,
) -> Result(LoginVerifier, CredentialError) {
  use #(flow_id, secret) <- result.try(parse_flow_credential(
    raw,
    "klv1",
    "login_verifier",
  ))
  Ok(LoginVerifier(auth_flow_id: flow_id, secret: secret))
}

pub fn login_verifier_flow_id(verifier: LoginVerifier) -> AuthFlowId {
  verifier.auth_flow_id
}

pub fn login_verifier_secret(verifier: LoginVerifier) -> String {
  verifier.secret
}

pub fn login_verifier_to_string(verifier: LoginVerifier) -> String {
  "klv1."
  <> mikoshi_kernel.auth_flow_id_to_string(verifier.auth_flow_id)
  <> "."
  <> verifier.secret
}

pub fn new_consent_csrf_token(
  auth_flow_id: AuthFlowId,
  secret: String,
) -> Result(ConsentCsrfToken, CredentialError) {
  use _ <- result.try(validate_segment(
    "auth_flow_id",
    mikoshi_kernel.auth_flow_id_to_string(auth_flow_id),
  ))
  use _ <- result.try(validate_segment("secret", secret))
  Ok(ConsentCsrfToken(auth_flow_id: auth_flow_id, secret: secret))
}

pub fn parse_consent_csrf_token(
  raw: String,
) -> Result(ConsentCsrfToken, CredentialError) {
  use #(flow_id, secret) <- result.try(parse_flow_credential(
    raw,
    "kcc1",
    "consent_csrf_token",
  ))
  Ok(ConsentCsrfToken(auth_flow_id: flow_id, secret: secret))
}

pub fn consent_csrf_token_flow_id(token: ConsentCsrfToken) -> AuthFlowId {
  token.auth_flow_id
}

pub fn consent_csrf_token_secret(token: ConsentCsrfToken) -> String {
  token.secret
}

pub fn consent_csrf_token_to_string(token: ConsentCsrfToken) -> String {
  "kcc1."
  <> mikoshi_kernel.auth_flow_id_to_string(token.auth_flow_id)
  <> "."
  <> token.secret
}

pub fn new_authorization_code(
  auth_flow_id: AuthFlowId,
  secret: String,
) -> Result(AuthorizationCode, CredentialError) {
  use _ <- result.try(validate_segment(
    "auth_flow_id",
    mikoshi_kernel.auth_flow_id_to_string(auth_flow_id),
  ))
  use _ <- result.try(validate_segment("secret", secret))
  Ok(AuthorizationCode(auth_flow_id: auth_flow_id, secret: secret))
}

pub fn parse_authorization_code(
  raw: String,
) -> Result(AuthorizationCode, CredentialError) {
  use #(flow_id, secret) <- result.try(parse_flow_credential(
    raw,
    "kac1",
    "authorization_code",
  ))
  Ok(AuthorizationCode(auth_flow_id: flow_id, secret: secret))
}

pub fn authorization_code_flow_id(code: AuthorizationCode) -> AuthFlowId {
  code.auth_flow_id
}

pub fn authorization_code_secret(code: AuthorizationCode) -> String {
  code.secret
}

pub fn authorization_code_to_string(code: AuthorizationCode) -> String {
  "kac1."
  <> mikoshi_kernel.auth_flow_id_to_string(code.auth_flow_id)
  <> "."
  <> code.secret
}

pub fn new_refresh_token(
  grant_id: GrantId,
  refresh_token_id: RefreshTokenId,
  secret: String,
) -> Result(RefreshToken, CredentialError) {
  use _ <- result.try(validate_segment(
    "grant_id",
    mikoshi_kernel.grant_id_to_string(grant_id),
  ))
  use _ <- result.try(validate_segment(
    "refresh_token_id",
    mikoshi_kernel.refresh_token_id_to_string(refresh_token_id),
  ))
  use _ <- result.try(validate_segment("secret", secret))
  Ok(RefreshToken(
    grant_id: grant_id,
    refresh_token_id: refresh_token_id,
    secret: secret,
  ))
}

pub fn parse_refresh_token(
  raw: String,
) -> Result(RefreshToken, CredentialError) {
  use _ <- result.try(ensure_raw_length(raw, "refresh_token"))
  case string.split(raw, ".") {
    ["krt1", raw_gid, raw_rtid, secret] -> {
      use _ <- result.try(validate_segment("grant_id", raw_gid))
      use _ <- result.try(validate_segment("refresh_token_id", raw_rtid))
      use _ <- result.try(validate_segment("secret", secret))
      use gid <- result.try(
        mikoshi_kernel.new_grant_id(raw_gid)
        |> result.replace_error(InvalidCredentialFormat("refresh_token")),
      )
      use rtid <- result.try(
        mikoshi_kernel.new_refresh_token_id(raw_rtid)
        |> result.replace_error(InvalidCredentialFormat("refresh_token")),
      )
      Ok(RefreshToken(grant_id: gid, refresh_token_id: rtid, secret: secret))
    }
    _ -> Error(InvalidCredentialFormat("refresh_token"))
  }
}

pub fn refresh_token_grant_id(token: RefreshToken) -> GrantId {
  token.grant_id
}

pub fn refresh_token_id(token: RefreshToken) -> RefreshTokenId {
  token.refresh_token_id
}

pub fn refresh_token_secret(token: RefreshToken) -> String {
  token.secret
}

pub fn refresh_token_to_string(token: RefreshToken) -> String {
  "krt1."
  <> mikoshi_kernel.grant_id_to_string(token.grant_id)
  <> "."
  <> mikoshi_kernel.refresh_token_id_to_string(token.refresh_token_id)
  <> "."
  <> token.secret
}

pub fn new_login_attempt_cookie(
  attempt_id: LoginAttemptId,
  secret: String,
) -> Result(LoginAttemptCookie, CredentialError) {
  use _ <- result.try(validate_segment(
    "attempt_id",
    mikoshi_kernel.login_attempt_id_to_string(attempt_id),
  ))
  use _ <- result.try(validate_segment("secret", secret))
  Ok(LoginAttemptCookie(attempt_id: attempt_id, secret: secret))
}

pub fn parse_login_attempt_cookie(
  raw: String,
) -> Result(LoginAttemptCookie, CredentialError) {
  use #(attempt_id, secret) <- result.try(parse_attempt_credential(
    raw,
    "yac1",
    "login_attempt_cookie",
  ))
  Ok(LoginAttemptCookie(attempt_id: attempt_id, secret: secret))
}

pub fn login_attempt_cookie_attempt_id(
  cookie: LoginAttemptCookie,
) -> LoginAttemptId {
  cookie.attempt_id
}

pub fn login_attempt_cookie_secret(cookie: LoginAttemptCookie) -> String {
  cookie.secret
}

pub fn login_attempt_cookie_to_string(cookie: LoginAttemptCookie) -> String {
  "yac1."
  <> mikoshi_kernel.login_attempt_id_to_string(cookie.attempt_id)
  <> "."
  <> cookie.secret
}

pub fn new_login_state_token(
  attempt_id: LoginAttemptId,
  secret: String,
) -> Result(LoginStateToken, CredentialError) {
  use _ <- result.try(validate_segment(
    "attempt_id",
    mikoshi_kernel.login_attempt_id_to_string(attempt_id),
  ))
  use _ <- result.try(validate_segment("secret", secret))
  Ok(LoginStateToken(attempt_id: attempt_id, secret: secret))
}

pub fn parse_login_state_token(
  raw: String,
) -> Result(LoginStateToken, CredentialError) {
  use #(attempt_id, secret) <- result.try(parse_attempt_credential(
    raw,
    "yas1",
    "login_state_token",
  ))
  Ok(LoginStateToken(attempt_id: attempt_id, secret: secret))
}

pub fn login_state_token_attempt_id(token: LoginStateToken) -> LoginAttemptId {
  token.attempt_id
}

pub fn login_state_token_secret(token: LoginStateToken) -> String {
  token.secret
}

pub fn login_state_token_to_string(token: LoginStateToken) -> String {
  "yas1."
  <> mikoshi_kernel.login_attempt_id_to_string(token.attempt_id)
  <> "."
  <> token.secret
}

pub fn new_onboarding_ticket(
  ticket_id: OnboardingTicketId,
  secret: String,
) -> Result(OnboardingTicket, CredentialError) {
  use _ <- result.try(validate_segment(
    "ticket_id",
    mikoshi_kernel.onboarding_ticket_id_to_string(ticket_id),
  ))
  use _ <- result.try(validate_segment("secret", secret))
  Ok(OnboardingTicket(ticket_id: ticket_id, secret: secret))
}

pub fn parse_onboarding_ticket(
  raw: String,
) -> Result(OnboardingTicket, CredentialError) {
  use _ <- result.try(ensure_raw_length(raw, "onboarding_ticket"))
  case string.split(raw, ".") {
    ["mit1", raw_tid, secret] -> {
      use _ <- result.try(validate_segment("ticket_id", raw_tid))
      use _ <- result.try(validate_segment("secret", secret))
      use tid <- result.try(
        mikoshi_kernel.new_onboarding_ticket_id(raw_tid)
        |> result.replace_error(InvalidCredentialFormat("onboarding_ticket")),
      )
      Ok(OnboardingTicket(ticket_id: tid, secret: secret))
    }
    _ -> Error(InvalidCredentialFormat("onboarding_ticket"))
  }
}

pub fn onboarding_ticket_id(ticket: OnboardingTicket) -> OnboardingTicketId {
  ticket.ticket_id
}

pub fn onboarding_ticket_secret(ticket: OnboardingTicket) -> String {
  ticket.secret
}

pub fn onboarding_ticket_to_string(ticket: OnboardingTicket) -> String {
  "mit1."
  <> mikoshi_kernel.onboarding_ticket_id_to_string(ticket.ticket_id)
  <> "."
  <> ticket.secret
}

fn parse_attempt_credential(
  raw: String,
  expected_prefix: String,
  expected_kind: String,
) -> Result(#(LoginAttemptId, String), CredentialError) {
  use _ <- result.try(ensure_raw_length(raw, expected_kind))
  case string.split(raw, ".") {
    [prefix, raw_attempt_id, secret] if prefix == expected_prefix -> {
      use _ <- result.try(validate_segment("attempt_id", raw_attempt_id))
      use _ <- result.try(validate_segment("secret", secret))
      use attempt_id <- result.try(
        mikoshi_kernel.new_login_attempt_id(raw_attempt_id)
        |> result.replace_error(InvalidCredentialFormat(expected_kind)),
      )
      Ok(#(attempt_id, secret))
    }
    _ -> Error(InvalidCredentialFormat(expected_kind))
  }
}

fn parse_flow_credential(
  raw: String,
  expected_prefix: String,
  expected_kind: String,
) -> Result(#(AuthFlowId, String), CredentialError) {
  use _ <- result.try(ensure_raw_length(raw, expected_kind))
  case string.split(raw, ".") {
    [prefix, raw_flow_id, secret] if prefix == expected_prefix -> {
      use _ <- result.try(validate_segment("auth_flow_id", raw_flow_id))
      use _ <- result.try(validate_segment("secret", secret))
      use flow_id <- result.try(
        mikoshi_kernel.new_auth_flow_id(raw_flow_id)
        |> result.replace_error(InvalidCredentialFormat(expected_kind)),
      )
      Ok(#(flow_id, secret))
    }
    _ -> Error(InvalidCredentialFormat(expected_kind))
  }
}

fn ensure_raw_length(
  raw: String,
  expected_kind: String,
) -> Result(Nil, CredentialError) {
  case bit_array.byte_size(<<raw:utf8>>) <= max_raw_bytes {
    True -> Ok(Nil)
    False -> Error(InvalidCredentialFormat(expected_kind))
  }
}

fn validate_segment(
  field: String,
  value: String,
) -> Result(Nil, CredentialError) {
  case is_token_segment(value) {
    True -> Ok(Nil)
    False -> Error(InvalidCredentialSegment(field))
  }
}

fn is_token_segment(value: String) -> Bool {
  let bytes = <<value:utf8>>
  value != ""
  && bit_array.byte_size(bytes) <= max_segment_bytes
  && all_token_segment_bytes(bytes)
}

fn all_token_segment_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> ->
      is_token_segment_byte(b) && all_token_segment_bytes(rest)
    _ -> False
  }
}

fn is_token_segment_byte(byte: Int) -> Bool {
  { byte >= 0x30 && byte <= 0x39 }
  || { byte >= 0x41 && byte <= 0x5A }
  || { byte >= 0x61 && byte <= 0x7A }
  || byte == 0x2D
  || byte == 0x5F
}
