import gleam/bit_array
import gleam/int
import gleam/option.{type Option, None, Some}
import gleam/result
import mikoshi_kernel.{
  type AuthFlowId, type LoginAttemptId, type OnboardingTicketId, type Timestamp,
  type TokenHash,
}
import mikoshi_kernel/credential.{
  type LoginAttemptCookie, type LoginStateToken, type OnboardingTicket,
}

const max_masked_secret_bytes = 128

const block_size_bytes = 32

/// Pure cryptographic callbacks injected by callers so `domains/authn` stays
/// strictly pure Gleam with zero Erlang FFI.
pub type AttemptCrypto {
  AttemptCrypto(
    sha256: fn(BitArray) -> BitArray,
    hmac_sha256: fn(BitArray, BitArray) -> BitArray,
    base64url_encode: fn(BitArray) -> String,
    hash_equal: fn(TokenHash, TokenHash) -> Bool,
  )
}

/// Lifecycle state of an `OidcAttempt` persisted in `yata_login_attempts`.
pub type AttemptState {
  AttemptPending
  AttemptConsumed(consumed_at: Timestamp)
}

/// Ticket secret protected by a keystream derived from the browser's
/// `__Host-yata_login_<attempt_id>` cookie secret so a database dump alone
/// cannot recover an in-flight invitation token.
pub opaque type MaskedOnboardingTicket {
  MaskedOnboardingTicket(
    ticket_id: OnboardingTicketId,
    ciphertext: BitArray,
    ticket_hash: TokenHash,
  )
}

/// Pure representation of a single external OIDC login attempt.
pub opaque type OidcAttempt {
  OidcAttempt(
    id: LoginAttemptId,
    auth_flow_id: AuthFlowId,
    state_hash: TokenHash,
    cookie_hash: TokenHash,
    bound_ticket: Option(MaskedOnboardingTicket),
    created_at: Timestamp,
    expires_at: Timestamp,
    state: AttemptState,
  )
}

/// Output returned after atomically verifying and consuming a pending attempt.
pub type ConsumedAttempt {
  ConsumedAttempt(
    attempt: OidcAttempt,
    pkce_verifier: String,
    expected_nonce: String,
    onboarding_ticket: Option(OnboardingTicket),
  )
}

pub type AttemptError {
  InvalidAttemptTimestamps
  InvalidHashOutputLength(expected_bytes: Int, actual_bytes: Int)
  InvalidTicketMaskInput(String)
  AttemptCsrfMismatch
  AttemptAlreadyConsumed
  AttemptExpired
  TicketUnmaskFailed
}

pub fn new_attempt(
  id id: LoginAttemptId,
  auth_flow_id auth_flow_id: AuthFlowId,
  cookie cookie: LoginAttemptCookie,
  state_token state_token: LoginStateToken,
  onboarding_ticket onboarding_ticket: Option(OnboardingTicket),
  created_at created_at: Timestamp,
  expires_at expires_at: Timestamp,
  crypto crypto: AttemptCrypto,
) -> Result(OidcAttempt, AttemptError) {
  use _ <- result.try(
    case
      credential.login_attempt_cookie_attempt_id(cookie) == id
      && credential.login_state_token_attempt_id(state_token) == id
    {
      True -> Ok(Nil)
      False -> Error(AttemptCsrfMismatch)
    },
  )
  use _ <- result.try(
    case mikoshi_kernel.timestamp_is_after(expires_at, created_at) {
      True -> Ok(Nil)
      False -> Error(InvalidAttemptTimestamps)
    },
  )
  use cookie_hash <- result.try(derive_cookie_hash(crypto, cookie))
  use state_hash <- result.try(derive_state_hash(crypto, state_token))
  use bound_ticket <- result.try(case onboarding_ticket {
    None -> Ok(None)
    Some(ticket) ->
      mask_onboarding_ticket(crypto, cookie, ticket) |> result.map(Some)
  })
  Ok(OidcAttempt(
    id: id,
    auth_flow_id: auth_flow_id,
    state_hash: state_hash,
    cookie_hash: cookie_hash,
    bound_ticket: bound_ticket,
    created_at: created_at,
    expires_at: expires_at,
    state: AttemptPending,
  ))
}

/// Rehydrates an `OidcAttempt` from persistent storage.
pub fn from_stored(
  id id: LoginAttemptId,
  auth_flow_id auth_flow_id: AuthFlowId,
  state_hash state_hash: TokenHash,
  cookie_hash cookie_hash: TokenHash,
  bound_ticket bound_ticket: Option(MaskedOnboardingTicket),
  created_at created_at: Timestamp,
  expires_at expires_at: Timestamp,
  state state: AttemptState,
) -> Result(OidcAttempt, AttemptError) {
  case mikoshi_kernel.timestamp_is_after(expires_at, created_at) {
    False -> Error(InvalidAttemptTimestamps)
    True ->
      Ok(OidcAttempt(
        id: id,
        auth_flow_id: auth_flow_id,
        state_hash: state_hash,
        cookie_hash: cookie_hash,
        bound_ticket: bound_ticket,
        created_at: created_at,
        expires_at: expires_at,
        state: state,
      ))
  }
}

pub fn attempt_id(attempt: OidcAttempt) -> LoginAttemptId {
  attempt.id
}

pub fn attempt_auth_flow_id(attempt: OidcAttempt) -> AuthFlowId {
  attempt.auth_flow_id
}

pub fn attempt_state_hash(attempt: OidcAttempt) -> TokenHash {
  attempt.state_hash
}

pub fn attempt_cookie_hash(attempt: OidcAttempt) -> TokenHash {
  attempt.cookie_hash
}

pub fn attempt_bound_ticket(
  attempt: OidcAttempt,
) -> Option(MaskedOnboardingTicket) {
  attempt.bound_ticket
}

pub fn attempt_created_at(attempt: OidcAttempt) -> Timestamp {
  attempt.created_at
}

pub fn attempt_expires_at(attempt: OidcAttempt) -> Timestamp {
  attempt.expires_at
}

pub fn attempt_state(attempt: OidcAttempt) -> AttemptState {
  attempt.state
}

pub fn new_masked_onboarding_ticket(
  ticket_id ticket_id: OnboardingTicketId,
  ciphertext ciphertext: BitArray,
  ticket_hash ticket_hash: TokenHash,
) -> Result(MaskedOnboardingTicket, AttemptError) {
  let size = bit_array.byte_size(ciphertext)
  case size >= 1 && size <= max_masked_secret_bytes {
    True ->
      Ok(MaskedOnboardingTicket(
        ticket_id: ticket_id,
        ciphertext: ciphertext,
        ticket_hash: ticket_hash,
      ))
    False ->
      Error(InvalidTicketMaskInput(
        "masked ticket ciphertext must be 1..128 bytes",
      ))
  }
}

pub fn masked_ticket_id(ticket: MaskedOnboardingTicket) -> OnboardingTicketId {
  ticket.ticket_id
}

pub fn masked_ticket_ciphertext(ticket: MaskedOnboardingTicket) -> BitArray {
  ticket.ciphertext
}

pub fn masked_ticket_hash(ticket: MaskedOnboardingTicket) -> TokenHash {
  ticket.ticket_hash
}

pub fn derive_cookie_hash(
  crypto: AttemptCrypto,
  cookie: LoginAttemptCookie,
) -> Result(TokenHash, AttemptError) {
  let aid =
    mikoshi_kernel.login_attempt_id_to_string(
      credential.login_attempt_cookie_attempt_id(cookie),
    )
  let secret = credential.login_attempt_cookie_secret(cookie)
  let msg = <<"yata:cookie-hash:v1:", aid:utf8, ":", secret:utf8>>
  to_token_hash(crypto.sha256(msg))
}

pub fn derive_state_hash(
  crypto: AttemptCrypto,
  state_token: LoginStateToken,
) -> Result(TokenHash, AttemptError) {
  let aid =
    mikoshi_kernel.login_attempt_id_to_string(
      credential.login_state_token_attempt_id(state_token),
    )
  let secret = credential.login_state_token_secret(state_token)
  let msg = <<"yata:state-hash:v1:", aid:utf8, ":", secret:utf8>>
  to_token_hash(crypto.sha256(msg))
}

pub fn derive_pkce_verifier(
  crypto: AttemptCrypto,
  cookie: LoginAttemptCookie,
) -> String {
  let aid =
    mikoshi_kernel.login_attempt_id_to_string(
      credential.login_attempt_cookie_attempt_id(cookie),
    )
  let key = <<credential.login_attempt_cookie_secret(cookie):utf8>>
  let msg = <<"yata:pkce-verifier:v1:", aid:utf8>>
  crypto.base64url_encode(crypto.hmac_sha256(key, msg))
}

pub fn derive_pkce_s256_challenge(
  crypto: AttemptCrypto,
  verifier: String,
) -> String {
  crypto.base64url_encode(crypto.sha256(<<verifier:utf8>>))
}

pub fn derive_oidc_nonce(
  crypto: AttemptCrypto,
  cookie: LoginAttemptCookie,
) -> String {
  let aid =
    mikoshi_kernel.login_attempt_id_to_string(
      credential.login_attempt_cookie_attempt_id(cookie),
    )
  let key = <<credential.login_attempt_cookie_secret(cookie):utf8>>
  let msg = <<"yata:oidc-nonce:v1:", aid:utf8>>
  crypto.base64url_encode(crypto.hmac_sha256(key, msg))
}

pub fn mask_onboarding_ticket(
  crypto: AttemptCrypto,
  cookie: LoginAttemptCookie,
  ticket: OnboardingTicket,
) -> Result(MaskedOnboardingTicket, AttemptError) {
  let secret_bytes = <<credential.onboarding_ticket_secret(ticket):utf8>>
  let size = bit_array.byte_size(secret_bytes)
  use _ <- result.try(case size >= 1 && size <= max_masked_secret_bytes {
    True -> Ok(Nil)
    False ->
      Error(InvalidTicketMaskInput(
        "onboarding ticket secret must be 1..128 bytes",
      ))
  })
  let aid =
    mikoshi_kernel.login_attempt_id_to_string(
      credential.login_attempt_cookie_attempt_id(cookie),
    )
  let key = <<credential.login_attempt_cookie_secret(cookie):utf8>>
  use keystream <- result.try(derive_keystream(crypto, key, aid, size))
  let ciphertext = xor_bytes(secret_bytes, keystream, <<>>)
  let full_ticket = credential.onboarding_ticket_to_string(ticket)
  use ticket_hash <- result.try(
    to_token_hash(crypto.sha256(<<"yata:ticket-verify:v1:", full_ticket:utf8>>)),
  )
  Ok(MaskedOnboardingTicket(
    ticket_id: credential.onboarding_ticket_id(ticket),
    ciphertext: ciphertext,
    ticket_hash: ticket_hash,
  ))
}

pub fn unmask_onboarding_ticket(
  crypto: AttemptCrypto,
  cookie: LoginAttemptCookie,
  masked: MaskedOnboardingTicket,
) -> Result(OnboardingTicket, AttemptError) {
  let size = bit_array.byte_size(masked.ciphertext)
  use _ <- result.try(case size >= 1 && size <= max_masked_secret_bytes {
    True -> Ok(Nil)
    False -> Error(TicketUnmaskFailed)
  })
  let aid =
    mikoshi_kernel.login_attempt_id_to_string(
      credential.login_attempt_cookie_attempt_id(cookie),
    )
  let key = <<credential.login_attempt_cookie_secret(cookie):utf8>>
  use keystream <- result.try(derive_keystream(crypto, key, aid, size))
  let plain_bytes = xor_bytes(masked.ciphertext, keystream, <<>>)
  use secret <- result.try(
    bit_array.to_string(plain_bytes) |> result.replace_error(TicketUnmaskFailed),
  )
  use ticket <- result.try(
    credential.new_onboarding_ticket(masked.ticket_id, secret)
    |> result.replace_error(TicketUnmaskFailed),
  )
  let full_ticket = credential.onboarding_ticket_to_string(ticket)
  use computed_hash <- result.try(
    to_token_hash(crypto.sha256(<<"yata:ticket-verify:v1:", full_ticket:utf8>>)),
  )
  case crypto.hash_equal(computed_hash, masked.ticket_hash) {
    True -> Ok(ticket)
    False -> Error(TicketUnmaskFailed)
  }
}

/// Verifies browser cookie and OAuth `state` against a stored `OidcAttempt`
/// and transitions it to `AttemptConsumed(now)`.
///
/// Security invariant: on cookie mismatch or state mismatch, returns
/// `Error(AttemptCsrfMismatch)` without returning a mutated attempt so an
/// attacker probing callback URLs cannot burn a legitimate user's attempt.
pub fn consume_attempt(
  attempt attempt: OidcAttempt,
  presented_cookie presented_cookie: LoginAttemptCookie,
  presented_state presented_state: LoginStateToken,
  now now: Timestamp,
  crypto crypto: AttemptCrypto,
) -> Result(ConsumedAttempt, AttemptError) {
  use _ <- result.try(
    case
      credential.login_attempt_cookie_attempt_id(presented_cookie) == attempt.id
      && credential.login_state_token_attempt_id(presented_state) == attempt.id
    {
      True -> Ok(Nil)
      False -> Error(AttemptCsrfMismatch)
    },
  )
  use cookie_hash <- result.try(derive_cookie_hash(crypto, presented_cookie))
  use state_hash <- result.try(derive_state_hash(crypto, presented_state))
  use _ <- result.try(
    case
      crypto.hash_equal(cookie_hash, attempt.cookie_hash)
      && crypto.hash_equal(state_hash, attempt.state_hash)
    {
      True -> Ok(Nil)
      False -> Error(AttemptCsrfMismatch)
    },
  )
  use _ <- result.try(case attempt.state {
    AttemptPending -> Ok(Nil)
    AttemptConsumed(..) -> Error(AttemptAlreadyConsumed)
  })
  use _ <- result.try(
    case mikoshi_kernel.timestamp_is_before(now, attempt.expires_at) {
      True -> Ok(Nil)
      False -> Error(AttemptExpired)
    },
  )
  use ticket_opt <- result.try(case attempt.bound_ticket {
    None -> Ok(None)
    Some(masked) ->
      unmask_onboarding_ticket(crypto, presented_cookie, masked)
      |> result.map(Some)
  })
  let consumed =
    OidcAttempt(..attempt, state: AttemptConsumed(consumed_at: now))
  Ok(ConsumedAttempt(
    attempt: consumed,
    pkce_verifier: derive_pkce_verifier(crypto, presented_cookie),
    expected_nonce: derive_oidc_nonce(crypto, presented_cookie),
    onboarding_ticket: ticket_opt,
  ))
}

fn to_token_hash(bytes: BitArray) -> Result(TokenHash, AttemptError) {
  mikoshi_kernel.token_hash_from_bytes(bytes)
  |> result.map_error(fn(_) {
    InvalidHashOutputLength(
      expected_bytes: block_size_bytes,
      actual_bytes: bit_array.byte_size(bytes),
    )
  })
}

fn derive_keystream(
  crypto: AttemptCrypto,
  key: BitArray,
  attempt_id: String,
  needed_bytes: Int,
) -> Result(BitArray, AttemptError) {
  derive_keystream_blocks(crypto, key, attempt_id, needed_bytes, 0, <<>>)
}

fn derive_keystream_blocks(
  crypto: AttemptCrypto,
  key: BitArray,
  attempt_id: String,
  needed_bytes: Int,
  block_idx: Int,
  acc: BitArray,
) -> Result(BitArray, AttemptError) {
  case bit_array.byte_size(acc) >= needed_bytes {
    True ->
      bit_array.slice(acc, 0, needed_bytes)
      |> result.replace_error(InvalidTicketMaskInput(
        "failed to slice ticket keystream",
      ))
    False -> {
      let msg = <<
        "yata:ticket-mask:v1:",
        attempt_id:utf8,
        ":",
        block_idx:32-big,
      >>
      let block = crypto.hmac_sha256(key, msg)
      case bit_array.byte_size(block) == block_size_bytes {
        False ->
          Error(InvalidHashOutputLength(
            expected_bytes: block_size_bytes,
            actual_bytes: bit_array.byte_size(block),
          ))
        True ->
          derive_keystream_blocks(
            crypto,
            key,
            attempt_id,
            needed_bytes,
            block_idx + 1,
            <<acc:bits, block:bits>>,
          )
      }
    }
  }
}

fn xor_bytes(a: BitArray, b: BitArray, acc: BitArray) -> BitArray {
  case a, b {
    <<x, rest_a:bits>>, <<y, rest_b:bits>> -> {
      let xored = int.bitwise_exclusive_or(x, y)
      xor_bytes(rest_a, rest_b, <<acc:bits, xored>>)
    }
    _, _ -> acc
  }
}
