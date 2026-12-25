import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import kukuri/crypto/adapter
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
import kukuri_keyring.{type KeyringError}
import kukuri_session.{type SessionError}
import mikoshi_contracts.{type ContractError}
import mikoshi_kernel.{
  type AuthFlowId, type ClientId, type GrantId, type IssuerUri, type KernelError,
  type ResourceUri, type SessionId, type TokenHash,
}

pub type Config {
  Config(
    issuer: IssuerUri,
    par_ttl_seconds: Int,
    login_ttl_seconds: Int,
    verifier_ttl_seconds: Int,
    consent_ttl_seconds: Int,
    code_ttl_seconds: Int,
    session_idle_ttl_seconds: Int,
    session_absolute_ttl_seconds: Int,
    access_token_ttl_seconds: Int,
    id_token_ttl_seconds: Int,
    refresh_idle_ttl_seconds: Int,
    refresh_absolute_ttl_seconds: Int,
  )
}

pub fn default_config(issuer: IssuerUri) -> Config {
  Config(
    issuer: issuer,
    par_ttl_seconds: 60,
    login_ttl_seconds: 300,
    verifier_ttl_seconds: 60,
    consent_ttl_seconds: 300,
    code_ttl_seconds: 60,
    session_idle_ttl_seconds: 1800,
    session_absolute_ttl_seconds: 86_400,
    access_token_ttl_seconds: 300,
    id_token_ttl_seconds: 300,
    refresh_idle_ttl_seconds: 3600,
    refresh_absolute_ttl_seconds: 86_400,
  )
}

pub type ConfigError {
  NonPositiveTtl(field: String, seconds: Int)
  IdleExceedsAbsoluteTtl(kind: String, idle_seconds: Int, absolute_seconds: Int)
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
) -> Result(Deps, UsecaseError) {
  new_deps_with_ports(
    config: config,
    store: store,
    clock: clock,
    crypto: crypto,
    id_token_claims: id_token_claims.default_oidc_id_token_claims(),
    authn: authn.default_direct_authn(),
  )
}

pub fn new_deps_with_id_token_claims(
  config config: Config,
  store store: Store,
  clock clock: Clock,
  crypto crypto: Crypto,
  id_token_claims id_token_claims: IdTokenClaimsPort,
) -> Result(Deps, UsecaseError) {
  new_deps_with_ports(
    config: config,
    store: store,
    clock: clock,
    crypto: crypto,
    id_token_claims: id_token_claims,
    authn: authn.default_direct_authn(),
  )
}

pub fn new_deps_with_ports(
  config config: Config,
  store store: Store,
  clock clock: Clock,
  crypto crypto: Crypto,
  id_token_claims id_token_claims: IdTokenClaimsPort,
  authn authn: AuthnPort,
) -> Result(Deps, UsecaseError) {
  use key_protector <- result.try(
    adapter.jwe_aes256_gcm_key_protector(crypto.random_bytes(32))
    |> result.map_error(CryptoFailure),
  )
  new_deps_with_all_ports(
    config: config,
    store: store,
    clock: clock,
    crypto: crypto,
    id_token_claims: id_token_claims,
    authn: authn,
    key_protector: key_protector,
  )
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
}

pub type ParResult {
  ParResult(auth_flow_id: AuthFlowId, request_uri: String)
}

pub type AuthStartResult {
  AuthStartResult(auth_flow_id: AuthFlowId, browser_cookie: String)
}

pub type LoginCompleteResult {
  LoginCompleteResult(verifier: String)
}

pub type LoginReturnResult {
  LoginReturnResult(session_id: SessionId, next_step: PostLoginStep)
}

pub type TokenResponse {
  TokenResponse(
    access_token: String,
    id_token: Option(String),
    refresh_token: Option(String),
    token_type: String,
    expires_in: Int,
    aud: ResourceUri,
  )
}

pub fn verify_client_authentication(
  crypto: Crypto,
  client: Client,
  raw_client_secret: Option(String),
) -> Result(Nil, UsecaseError) {
  case kukuri_client.client_profile(client) {
    kukuri_client.PublicClient -> Ok(Nil)
    kukuri_client.ConfidentialClient(secrets:) ->
      case raw_client_secret {
        None -> Error(ClientSecretRequired(kukuri_client.client_id(client)))
        Some(raw) -> {
          let presented_hash = crypto.sha256_hash(<<raw:utf8>>)
          let matched =
            kukuri_client.secret_hashes(secrets)
            |> list.any(fn(expected: TokenHash) {
              crypto.hash_equal(presented_hash, expected)
            })
          case matched {
            True -> Ok(Nil)
            False -> Error(InvalidClientSecret(kukuri_client.client_id(client)))
          }
        }
      }
  }
}

pub fn with_tx(
  deps: Deps,
  body: fn(Repositories) -> Result(a, UsecaseError),
) -> Result(a, UsecaseError) {
  store.with_transaction(deps.store, Storage, body)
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
