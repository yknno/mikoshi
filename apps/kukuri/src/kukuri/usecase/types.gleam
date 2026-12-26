import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import kukuri/port/authn.{type AuthnError, type AuthnPort}
import kukuri/port/clock.{type Clock}
import kukuri/port/crypto.{type Crypto}
import kukuri/port/id_token_claims.{type IdTokenClaimsPort}
import kukuri/port/key_protector.{type KeyProtectorPort}
import kukuri/port/store.{type Repositories, type Store, type StoreError}
import kukuri_client.{type Client, type ClientError}
import kukuri_flow.{type FlowError, type PostLoginStep}
import kukuri_grant/claims.{type ClaimError}
import kukuri_grant/consent.{type ConsentError}
import kukuri_grant/grant.{type GrantError}
import kukuri_grant/refresh.{type RefreshError}
import kukuri_grant/scope.{type ScopeGrant}
import kukuri_keyring.{type KeyringError}
import kukuri_session.{type SessionError}
import mikoshi_contracts.{type ContractError}
import mikoshi_kernel.{
  type AuthFlowId, type ClientId, type GrantId, type IssuerUri, type KernelError,
  type RedirectUri, type ResourceUri, type SessionId, type Subject,
  type Timestamp, type TokenHash,
}
import mikoshi_kernel/credential.{
  type AuthorizationCode, type ConsentCsrfToken, type CredentialError,
  type FlowBrowserCookie, type LoginVerifier, type ParRequestUri,
  type RefreshToken, type SessionCookie,
}

pub type Config {
  Config(
    issuer: IssuerUri,
    par_ttl_seconds: Int,
    login_ttl_seconds: Int,
    verifier_ttl_seconds: Int,
    consent_ttl_seconds: Int,
    max_flow_lifetime_seconds: Int,
    consent_record_ttl_seconds: Option(Int),
    code_ttl_seconds: Int,
    session_idle_ttl_seconds: Int,
    session_absolute_ttl_seconds: Int,
    access_token_ttl_seconds: Int,
    id_token_ttl_seconds: Int,
    refresh_idle_ttl_seconds: Int,
    refresh_absolute_ttl_seconds: Int,
    refresh_grace_seconds: Int,
    client_secret_rotation_ttl_seconds: Int,
    min_key_publish_seconds: Int,
    min_key_retain_seconds: Int,
    logout_token_ttl_seconds: Int,
  )
}

pub fn default_config(issuer: IssuerUri) -> Config {
  Config(
    issuer: issuer,
    par_ttl_seconds: 60,
    login_ttl_seconds: 900,
    verifier_ttl_seconds: 60,
    consent_ttl_seconds: 900,
    max_flow_lifetime_seconds: 1800,
    consent_record_ttl_seconds: None,
    code_ttl_seconds: 60,
    session_idle_ttl_seconds: 1800,
    session_absolute_ttl_seconds: 86_400,
    access_token_ttl_seconds: 300,
    id_token_ttl_seconds: 300,
    refresh_idle_ttl_seconds: 3600,
    refresh_absolute_ttl_seconds: 86_400,
    refresh_grace_seconds: refresh.default_grace_period_seconds,
    client_secret_rotation_ttl_seconds: kukuri_client.default_secret_rotation_ttl_seconds,
    min_key_publish_seconds: 10,
    min_key_retain_seconds: 300,
    logout_token_ttl_seconds: 120,
  )
}

pub type ConfigError {
  NonPositiveTtl(field: String, seconds: Int)
  IdleExceedsAbsoluteTtl(kind: String, idle_seconds: Int, absolute_seconds: Int)
  FlowTtlExceedsMaxLifetime(
    field: String,
    ttl_seconds: Int,
    max_lifetime_seconds: Int,
  )
  InvalidRefreshGraceSeconds(seconds: Int, max_seconds: Int)
  KeyRetainBelowTokenTtl(min_retain_seconds: Int, required_seconds: Int)
}

pub fn validate_config(config: Config) -> Result(Config, ConfigError) {
  use _ <- result.try(require_positive_ttl(
    "par_ttl_seconds",
    config.par_ttl_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "login_ttl_seconds",
    config.login_ttl_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "verifier_ttl_seconds",
    config.verifier_ttl_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "consent_ttl_seconds",
    config.consent_ttl_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "max_flow_lifetime_seconds",
    config.max_flow_lifetime_seconds,
  ))
  use _ <- result.try(case config.consent_record_ttl_seconds {
    None -> Ok(Nil)
    Some(seconds) -> require_positive_ttl("consent_record_ttl_seconds", seconds)
  })
  use _ <- result.try(require_positive_ttl(
    "code_ttl_seconds",
    config.code_ttl_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "session_idle_ttl_seconds",
    config.session_idle_ttl_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "session_absolute_ttl_seconds",
    config.session_absolute_ttl_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "access_token_ttl_seconds",
    config.access_token_ttl_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "id_token_ttl_seconds",
    config.id_token_ttl_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "refresh_idle_ttl_seconds",
    config.refresh_idle_ttl_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "refresh_absolute_ttl_seconds",
    config.refresh_absolute_ttl_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "client_secret_rotation_ttl_seconds",
    config.client_secret_rotation_ttl_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "min_key_publish_seconds",
    config.min_key_publish_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "min_key_retain_seconds",
    config.min_key_retain_seconds,
  ))
  use _ <- result.try(require_positive_ttl(
    "logout_token_ttl_seconds",
    config.logout_token_ttl_seconds,
  ))
  use _ <- result.try(
    case
      config.refresh_grace_seconds >= 0
      && config.refresh_grace_seconds <= refresh.max_grace_period_seconds
    {
      True -> Ok(Nil)
      False ->
        Error(InvalidRefreshGraceSeconds(
          seconds: config.refresh_grace_seconds,
          max_seconds: refresh.max_grace_period_seconds,
        ))
    },
  )
  let required_key_retain =
    int.max(
      config.access_token_ttl_seconds,
      int.max(config.id_token_ttl_seconds, config.logout_token_ttl_seconds),
    )
  use _ <- result.try(
    case config.min_key_retain_seconds >= required_key_retain {
      True -> Ok(Nil)
      False ->
        Error(KeyRetainBelowTokenTtl(
          min_retain_seconds: config.min_key_retain_seconds,
          required_seconds: required_key_retain,
        ))
    },
  )
  use _ <- result.try(
    case config.login_ttl_seconds <= config.max_flow_lifetime_seconds {
      True -> Ok(Nil)
      False ->
        Error(FlowTtlExceedsMaxLifetime(
          field: "login_ttl_seconds",
          ttl_seconds: config.login_ttl_seconds,
          max_lifetime_seconds: config.max_flow_lifetime_seconds,
        ))
    },
  )
  use _ <- result.try(
    case config.consent_ttl_seconds <= config.max_flow_lifetime_seconds {
      True -> Ok(Nil)
      False ->
        Error(FlowTtlExceedsMaxLifetime(
          field: "consent_ttl_seconds",
          ttl_seconds: config.consent_ttl_seconds,
          max_lifetime_seconds: config.max_flow_lifetime_seconds,
        ))
    },
  )
  use _ <- result.try(
    case
      config.session_idle_ttl_seconds <= config.session_absolute_ttl_seconds
    {
      True -> Ok(Nil)
      False ->
        Error(IdleExceedsAbsoluteTtl(
          kind: "session",
          idle_seconds: config.session_idle_ttl_seconds,
          absolute_seconds: config.session_absolute_ttl_seconds,
        ))
    },
  )
  use _ <- result.try(
    case
      config.refresh_idle_ttl_seconds <= config.refresh_absolute_ttl_seconds
    {
      True -> Ok(Nil)
      False ->
        Error(IdleExceedsAbsoluteTtl(
          kind: "refresh",
          idle_seconds: config.refresh_idle_ttl_seconds,
          absolute_seconds: config.refresh_absolute_ttl_seconds,
        ))
    },
  )
  Ok(config)
}

fn require_positive_ttl(
  field: String,
  seconds: Int,
) -> Result(Nil, ConfigError) {
  case seconds > 0 {
    True -> Ok(Nil)
    False -> Error(NonPositiveTtl(field: field, seconds: seconds))
  }
}

pub type Deps {
  Deps(
    config: Config,
    store: Store,
    clock: Clock,
    crypto: Crypto,
    id_token_claims: IdTokenClaimsPort,
    authn: AuthnPort,
    key_protector: KeyProtectorPort,
  )
}

pub fn new_deps(
  config config: Config,
  store store: Store,
  clock clock: Clock,
  crypto crypto: Crypto,
  key_protector key_protector: KeyProtectorPort,
) -> Result(Deps, UsecaseError) {
  new_deps_with_ports(
    config: config,
    store: store,
    clock: clock,
    crypto: crypto,
    id_token_claims: id_token_claims.default_oidc_id_token_claims(),
    authn: authn.default_direct_authn(),
    key_protector: key_protector,
  )
}

pub fn new_deps_with_id_token_claims(
  config config: Config,
  store store: Store,
  clock clock: Clock,
  crypto crypto: Crypto,
  id_token_claims id_token_claims: IdTokenClaimsPort,
  key_protector key_protector: KeyProtectorPort,
) -> Result(Deps, UsecaseError) {
  new_deps_with_ports(
    config: config,
    store: store,
    clock: clock,
    crypto: crypto,
    id_token_claims: id_token_claims,
    authn: authn.default_direct_authn(),
    key_protector: key_protector,
  )
}

pub fn new_deps_with_ports(
  config config: Config,
  store store: Store,
  clock clock: Clock,
  crypto crypto: Crypto,
  id_token_claims id_token_claims: IdTokenClaimsPort,
  authn authn: AuthnPort,
  key_protector key_protector: KeyProtectorPort,
) -> Result(Deps, UsecaseError) {
  use valid_config <- result.try(
    validate_config(config) |> result.map_error(InvalidConfig),
  )
  Ok(Deps(
    config: valid_config,
    store: store,
    clock: clock,
    crypto: crypto,
    id_token_claims: id_token_claims,
    authn: authn,
    key_protector: key_protector,
  ))
}

pub fn new_deps_with_all_ports(
  config config: Config,
  store store: Store,
  clock clock: Clock,
  crypto crypto: Crypto,
  id_token_claims id_token_claims: IdTokenClaimsPort,
  authn authn: AuthnPort,
  key_protector key_protector: KeyProtectorPort,
) -> Result(Deps, UsecaseError) {
  new_deps_with_ports(
    config: config,
    store: store,
    clock: clock,
    crypto: crypto,
    id_token_claims: id_token_claims,
    authn: authn,
    key_protector: key_protector,
  )
}

pub fn ensure_valid_config(deps: Deps) -> Result(Nil, UsecaseError) {
  validate_config(deps.config)
  |> result.replace(Nil)
  |> result.map_error(InvalidConfig)
}

pub type UsecaseError {
  InvalidConfig(ConfigError)
  Storage(StoreError)
  Authn(AuthnError)
  NotFound(String)
  InvalidClientSecret(ClientId)
  ClientSecretRequired(ClientId)
  GrantClientMismatch(expected: ClientId, actual: ClientId)
  ConsentNotCovered
  GrantRevoked(GrantId)
  RefreshTokenRevoked
  RefreshTokenExpired
  GraceParameterMismatch
  GraceClockSkew
  ReplayDetected(grant_id: GrantId, reason: String)
  AuthorizationCodeReused(grant_id: GrantId)
  CryptoFailure(String)
  Kernel(KernelError)
  Contract(ContractError)
  Keyring(KeyringError)
  ClientPolicy(ClientError)
  Session(SessionError)
  Consent(ConsentError)
  Grant(GrantError)
  Refresh(RefreshError)
  Claim(ClaimError)
  Flow(FlowError)
  Credential(CredentialError)
  LogoutCsrfRejected
}

/// Proof constructed only after verifying that a logout request used HTTP `POST`
/// and carried an `Origin` header strictly matching the issuer's HTTPS origin.
pub opaque type LogoutOriginProof {
  VerifiedSameOriginPost(issuer: IssuerUri)
}

pub fn verify_same_origin_logout_post(
  deps: Deps,
  http_method: String,
  origin_header: Option(String),
) -> Result(LogoutOriginProof, UsecaseError) {
  case http_method == "POST", origin_header {
    True, Some(origin) ->
      case mikoshi_kernel.issuer_origin_matches(deps.config.issuer, origin) {
        True -> Ok(VerifiedSameOriginPost(issuer: deps.config.issuer))
        False -> Error(LogoutCsrfRejected)
      }
    _, _ -> Error(LogoutCsrfRejected)
  }
}

pub fn ensure_logout_origin_proof(
  deps: Deps,
  proof: LogoutOriginProof,
) -> Result(Nil, UsecaseError) {
  case proof.issuer == deps.config.issuer {
    True -> Ok(Nil)
    False -> Error(LogoutCsrfRejected)
  }
}

pub type ParResult {
  ParResult(auth_flow_id: AuthFlowId, request_uri: ParRequestUri)
}

pub type AuthStartStep {
  ProceedToExternalLogin
  ProceedWithActiveSession(
    session_id: SessionId,
    next_step: PostLoginStep,
    consent_csrf_token: Option(ConsentCsrfToken),
  )
}

pub type FlowCookieDirective {
  SetFlowBrowserCookie(FlowBrowserCookie)
  KeepFlowBrowserCookie
  ClearFlowBrowserCookie
}

pub type SessionCookieDirective {
  SetSessionCookie(SessionCookie)
  KeepSessionCookie
  ClearSessionCookie
}

pub type CookieDirectives {
  CookieDirectives(
    flow_cookie: FlowCookieDirective,
    session_cookie: SessionCookieDirective,
  )
}

pub type AuthorizationRedirectErrorCode {
  RedirectAccessDenied
  RedirectLoginRequired
  RedirectInvalidRequest
  RedirectInvalidScope
  RedirectUnsupportedResponseType
  RedirectTemporarilyUnavailable
  RedirectServerError
}

pub fn redirect_error_code_to_string(
  code: AuthorizationRedirectErrorCode,
) -> String {
  case code {
    RedirectAccessDenied -> "access_denied"
    RedirectLoginRequired -> "login_required"
    RedirectInvalidRequest -> "invalid_request"
    RedirectInvalidScope -> "invalid_scope"
    RedirectUnsupportedResponseType -> "unsupported_response_type"
    RedirectTemporarilyUnavailable -> "temporarily_unavailable"
    RedirectServerError -> "server_error"
  }
}

pub type AuthStartResult {
  AuthStartResult(
    auth_flow_id: AuthFlowId,
    browser_cookie: FlowBrowserCookie,
    step: AuthStartStep,
    cookies: CookieDirectives,
  )
}

pub type LoginCompleteResult {
  LoginCompleteResult(verifier: LoginVerifier)
}

pub type LoginReturnResult {
  LoginReturnResult(
    session_id: SessionId,
    session_cookie: SessionCookie,
    next_step: PostLoginStep,
    consent_csrf_token: Option(ConsentCsrfToken),
    cookies: CookieDirectives,
  )
}

pub type LogoutResult {
  LogoutResult(session_cookie: SessionCookieDirective)
}

pub type IssuedClientSecret {
  IssuedClientSecret(secret_id: String, raw_secret: String)
}

pub type AuthorizationCodeResult {
  AuthorizationCodeResult(
    code: AuthorizationCode,
    redirect_uri: RedirectUri,
    state: Option(String),
    issuer: IssuerUri,
    cookies: CookieDirectives,
  )
}

pub type ConsentDenialResult {
  ConsentDenialResult(
    redirect_uri: RedirectUri,
    state: Option(String),
    issuer: IssuerUri,
    error: AuthorizationRedirectErrorCode,
    cookies: CookieDirectives,
  )
}

pub type ConsentPromptContext {
  ConsentPromptContext(
    auth_flow_id: AuthFlowId,
    client_id: ClientId,
    redirect_uri: RedirectUri,
    state: Option(String),
    subject: Subject,
    requested_permissions: List(ScopeGrant),
    missing_permissions: List(ScopeGrant),
    expires_at: Timestamp,
    remaining_seconds: Int,
  )
}

pub type ConsentPromptStatus {
  ConsentPromptRequired(ConsentPromptContext)
  ConsentAlreadySatisfied(
    auth_flow_id: AuthFlowId,
    redirect_uri: RedirectUri,
    state: Option(String),
    expires_at: Timestamp,
    remaining_seconds: Int,
  )
  ConsentCodeAlreadyIssued(
    redirect_uri: RedirectUri,
    state: Option(String),
    issuer: IssuerUri,
  )
  ConsentPromptExpired(
    redirect_uri: RedirectUri,
    state: Option(String),
    issuer: IssuerUri,
    cookies: CookieDirectives,
  )
}

pub type FlowExtensionResult {
  FlowExtensionResult(expires_at: Timestamp, remaining_seconds: Int)
}

pub type SubjectWithdrawalStats {
  SubjectWithdrawalStats(
    consents_deleted: Int,
    grants_revoked: Int,
    sessions_terminated: Int,
    bcl_jobs_enqueued: Int,
  )
}

pub type ExpiredSessionSweepStats {
  ExpiredSessionSweepStats(
    sessions_expired: Int,
    grants_revoked: Int,
    bcl_jobs_enqueued: Int,
  )
}

pub type TokenResponse {
  TokenResponse(
    access_token: String,
    id_token: Option(String),
    refresh_token: Option(RefreshToken),
    token_type: String,
    expires_in: Int,
    aud: ResourceUri,
  )
}

/// Computes the fixed dummy digest outside any DB transaction so constant-time
/// anti-oracle comparisons inside transactions perform zero hashing.
pub fn precompute_dummy_hash(deps: Deps) -> TokenHash {
  deps.crypto.sha256_hash(<<"kukuri:dummy:v1":utf8>>)
}

/// Performs a constant-time compare against a precomputed dummy digest.
pub fn dummy_compare_with(
  crypto: Crypto,
  presented_hash: TokenHash,
  dummy_hash: TokenHash,
) -> Nil {
  let _ = crypto.hash_equal(presented_hash, dummy_hash)
  Nil
}

pub const client_secret_entropy_bytes = 32

pub const canonical_client_secret_bytes = 48

const max_dummy_hash_input_bytes = 128

const dummy_client_secret_payload =
  "kcs1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

/// Verifies that `raw` matches the canonical 32-byte server-generated format:
/// `"kcs1."` followed by 43 unpadded base64url characters decoding to exactly
/// 256 bits with canonical trailing zero padding bits.
pub fn is_canonical_client_secret(raw: String) -> Bool {
  case bit_array.byte_size(<<raw:utf8>>) == canonical_client_secret_bytes {
    False -> False
    True ->
      case raw {
        "kcs1." <> body ->
          case bit_array.base64_url_decode(body) {
            Ok(decoded) ->
              bit_array.bit_size(decoded) == 256
              && bit_array.base64_url_encode(decoded, False) == body
            Error(_) -> False
          }
        _ -> False
      }
  }
}

/// Opaque pre-hashed client secret preventing unbounded hashing, enforcing
/// canonical 32-byte `kcs1.` formatting, binding digests to `ClientId`, and
/// supporting zero-downtime pepper-ring rotation.
pub opaque type PrehashedClientSecret {
  NoClientSecret
  ClientSecretDigest(client_id: ClientId, candidate_hashes: List(TokenHash))
  MalformedClientSecret(candidate_hashes: List(TokenHash))
}

fn compute_candidate_client_secret_hashes(
  crypto: Crypto,
  client_id: ClientId,
  bytes: BitArray,
) -> List(TokenHash) {
  [
    crypto.client_secret_hash(client_id, bytes),
    ..crypto.client_secret_previous_hashes(client_id, bytes)
  ]
}

fn cap_bytes(bytes: BitArray, max_bytes: Int) -> BitArray {
  case bit_array.byte_size(bytes) <= max_bytes {
    True -> bytes
    False -> {
      let assert Ok(prefix) = bit_array.slice(bytes, 0, max_bytes)
      prefix
    }
  }
}

/// Performs a bounded dummy SHA-256 + constant-time compare to avoid timing
/// oracles when credential parsing fails before the secret is hashed.
pub fn dummy_hash_check(deps: Deps, raw_input: String) -> Nil {
  dummy_hash_check_with(deps.crypto, raw_input, precompute_dummy_hash(deps))
}

/// Bounded dummy SHA-256 + constant-time compare reusing a precomputed dummy digest.
pub fn dummy_hash_check_with(
  crypto: Crypto,
  raw_input: String,
  dummy_hash: TokenHash,
) -> Nil {
  let capped = cap_bytes(<<raw_input:utf8>>, max_dummy_hash_input_bytes)
  let presented = crypto.sha256_hash(capped)
  dummy_compare_with(crypto, presented, dummy_hash)
}

/// Performs a constant-time dummy `HMAC-SHA256` client secret check + compare
/// across the active pepper ring when HTTP Basic/POST credential parsing fails
/// before reaching a usecase.
pub fn dummy_client_secret_check(deps: Deps) -> Nil {
  let assert Ok(dummy_cid) = mikoshi_kernel.new_client_id("kukuri-dummy-client")
  let dummy_hash = precompute_dummy_hash(deps)
  compute_candidate_client_secret_hashes(deps.crypto, dummy_cid, <<
    dummy_client_secret_payload:utf8,
  >>)
  |> list.each(fn(presented) {
    dummy_compare_with(deps.crypto, presented, dummy_hash)
  })
}

/// Performs a constant-time compare against a fixed dummy digest when the
/// caller has already computed `presented_hash` (avoids double-hashing misses).
pub fn dummy_compare_hash(deps: Deps, presented_hash: TokenHash) -> Nil {
  let dummy = precompute_dummy_hash(deps)
  dummy_compare_with(deps.crypto, presented_hash, dummy)
}

pub fn dummy_compare_client_secret(
  crypto: Crypto,
  secret: PrehashedClientSecret,
  dummy_hash: TokenHash,
) -> Nil {
  case secret {
    NoClientSecret -> dummy_compare_with(crypto, dummy_hash, dummy_hash)
    ClientSecretDigest(candidate_hashes:, ..)
    | MalformedClientSecret(candidate_hashes:) ->
      list.each(candidate_hashes, fn(h) {
        dummy_compare_with(crypto, h, dummy_hash)
      })
  }
}

/// Hashes an optional raw client secret outside any DB transaction with
/// `ClientId`-bound peppered `HMAC-SHA256` (including any previous peppers in
/// the ring), capping malformed inputs to prevent CPU/memory amplification DoS.
pub fn prehash_client_secret(
  deps: Deps,
  client_id: ClientId,
  raw_client_secret: Option(String),
) -> PrehashedClientSecret {
  prehash_client_secret_with_crypto(deps.crypto, client_id, raw_client_secret)
}

fn prehash_client_secret_with_crypto(
  crypto: Crypto,
  client_id: ClientId,
  raw_client_secret: Option(String),
) -> PrehashedClientSecret {
  case raw_client_secret {
    None -> NoClientSecret
    Some(raw) ->
      case is_canonical_client_secret(raw) {
        True ->
          ClientSecretDigest(
            client_id: client_id,
            candidate_hashes: compute_candidate_client_secret_hashes(
              crypto,
              client_id,
              <<raw:utf8>>,
            ),
          )
        False ->
          MalformedClientSecret(
            candidate_hashes: compute_candidate_client_secret_hashes(
              crypto,
              client_id,
              cap_bytes(<<raw:utf8>>, max_dummy_hash_input_bytes),
            ),
          )
      }
  }
}

/// Verifies client authentication using a pre-hashed secret (zero hashing in tx).
/// Public clients MUST NOT authenticate with a `client_secret` (RFC 6749 §2.3.1).
pub fn verify_client_authentication_with_hash(
  crypto: Crypto,
  client: Client,
  presented_secret: PrehashedClientSecret,
  now: Timestamp,
) -> Result(Nil, UsecaseError) {
  let expected_client_id = kukuri_client.client_id(client)
  case kukuri_client.client_profile(client) {
    kukuri_client.PublicClient ->
      case presented_secret {
        NoClientSecret -> Ok(Nil)
        ClientSecretDigest(candidate_hashes:, ..)
        | MalformedClientSecret(candidate_hashes:) -> {
          list.each(candidate_hashes, fn(h) { dummy_compare_with(crypto, h, h) })
          Error(InvalidClientSecret(expected_client_id))
        }
      }
    kukuri_client.ConfidentialClient(secrets:) -> {
      let active = kukuri_client.active_secret_hashes(secrets, now)
      case presented_secret {
        NoClientSecret -> {
          list.each(active, fn(expected: TokenHash) {
            dummy_compare_with(crypto, expected, expected)
          })
          Error(ClientSecretRequired(expected_client_id))
        }
        MalformedClientSecret(candidate_hashes:) -> {
          list.each(candidate_hashes, fn(h) {
            list.each(active, fn(expected: TokenHash) {
              dummy_compare_with(crypto, h, expected)
            })
          })
          Error(InvalidClientSecret(expected_client_id))
        }
        ClientSecretDigest(client_id: digest_cid, candidate_hashes:) -> {
          let matched =
            list.fold(candidate_hashes, False, fn(acc_outer, presented) {
              let row_match =
                list.fold(active, False, fn(acc_inner, expected: TokenHash) {
                  let eq = crypto.hash_equal(presented, expected)
                  acc_inner || eq
                })
              acc_outer || row_match
            })
          case matched && digest_cid == expected_client_id {
            True -> Ok(Nil)
            False -> Error(InvalidClientSecret(expected_client_id))
          }
        }
      }
    }
  }
}

pub fn verify_client_authentication(
  crypto: Crypto,
  client: Client,
  raw_client_secret: Option(String),
  now: Timestamp,
) -> Result(Nil, UsecaseError) {
  let presented_secret =
    prehash_client_secret_with_crypto(
      crypto,
      kukuri_client.client_id(client),
      raw_client_secret,
    )
  verify_client_authentication_with_hash(crypto, client, presented_secret, now)
}

pub fn with_tx(
  deps: Deps,
  body: fn(Repositories) -> Result(a, UsecaseError),
) -> Result(a, UsecaseError) {
  store.with_transaction(deps.store, Storage, body)
}

pub fn with_read_tx(
  deps: Deps,
  body: fn(Repositories) -> Result(a, UsecaseError),
) -> Result(a, UsecaseError) {
  store.with_read_transaction(deps.store, Storage, body)
}

pub fn require_present(
  res: Result(Option(a), StoreError),
  label: String,
) -> Result(a, UsecaseError) {
  case res {
    Ok(Some(value)) -> Ok(value)
    Ok(None) -> Error(NotFound(label))
    Error(err) -> Error(Storage(err))
  }
}

pub fn require_client(
  repos: Repositories,
  client_id: ClientId,
) -> Result(Client, UsecaseError) {
  require_present(repos.get_client(client_id), "client")
}

/// Looks up a client and performs constant-time dummy comparisons when absent
/// so missing-client errors match the comparison work of credential checks.
pub fn require_client_with_dummy(
  crypto: Crypto,
  repos: Repositories,
  client_id: ClientId,
  presented_secret: PrehashedClientSecret,
  dummy_hash: TokenHash,
) -> Result(Client, UsecaseError) {
  case repos.get_client(client_id) {
    Ok(Some(client)) -> Ok(client)
    Ok(None) -> {
      dummy_compare_client_secret(crypto, presented_secret, dummy_hash)
      Error(NotFound("client"))
    }
    Error(err) -> Error(Storage(err))
  }
}

pub fn require_client_for_update(
  repos: Repositories,
  client_id: ClientId,
) -> Result(Client, UsecaseError) {
  require_present(repos.get_client_for_update(client_id), "client")
}

/// Revokes all active grants bound to `session_id` and all non-revoked refresh
/// tokens belonging to those grants (R-21) in two monotonic DAG passes:
/// Pass 1 updates all `Grant` rows (rank 5), Pass 2 updates all `RefreshToken` rows (rank 6).
pub fn revoke_session_grants_and_tokens(
  repos: Repositories,
  session_id: SessionId,
  now: Timestamp,
) -> Result(Nil, UsecaseError) {
  use grants <- result.try(
    repos.list_grants_by_session(session_id) |> result.map_error(Storage),
  )
  use _ <- result.try(
    list.try_each(grants, fn(g) {
      case grant.is_active(g) {
        False -> Ok(Nil)
        True -> {
          use revoked <- result.try(
            grant.revoke(g, now, grant.SessionTerminated)
            |> result.map_error(Grant),
          )
          repos.update_grant(revoked) |> result.map_error(Storage)
        }
      }
    }),
  )
  let grant_ids = list.map(grants, grant.grant_id)
  use tokens <- result.try(
    repos.list_refresh_tokens_by_grants(grant_ids) |> result.map_error(Storage),
  )
  list.try_each(tokens, fn(rt) {
    case refresh.refresh_token_state(rt) {
      refresh.Revoked(..) -> Ok(Nil)
      refresh.Unused | refresh.Rotated(..) ->
        repos.update_refresh_token(refresh.mark_revoked(
          rt,
          now,
          refresh.RevokedBySessionTermination,
        ))
        |> result.map_error(Storage)
    }
  })
}

/// Revokes all non-revoked refresh tokens belonging to `grant_id`.
pub fn revoke_grant_refresh_tokens(
  repos: Repositories,
  grant_id: GrantId,
  now: Timestamp,
  reason: refresh.RefreshRevocationReason,
) -> Result(Nil, UsecaseError) {
  use tokens <- result.try(
    repos.list_refresh_tokens_by_grant(grant_id) |> result.map_error(Storage),
  )
  list.try_each(tokens, fn(rt) {
    case refresh.refresh_token_state(rt) {
      refresh.Revoked(..) -> Ok(Nil)
      refresh.Unused | refresh.Rotated(..) ->
        repos.update_refresh_token(refresh.mark_revoked(rt, now, reason))
        |> result.map_error(Storage)
    }
  })
}
