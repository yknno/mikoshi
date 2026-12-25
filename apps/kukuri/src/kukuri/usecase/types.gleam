import gleam/list
import gleam/option.{type Option, None, Some}
import kukuri/port/clock.{type Clock}
import kukuri/port/crypto.{type Crypto}
import kukuri/port/store.{type Repositories, type Store}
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
  type AuthFlowId, type ClientId, type GrantId, type KernelError,
  type ResourceUri, type SessionId, type TokenHash,
}

pub type Config {
  Config(
    issuer_resource: ResourceUri,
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

pub fn default_config(issuer_resource: ResourceUri) -> Config {
  Config(
    issuer_resource: issuer_resource,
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

pub type Deps {
  Deps(config: Config, store: Store, clock: Clock, crypto: Crypto)
}

pub type UsecaseError {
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

pub fn require_client(
  repos: Repositories,
  client_id: ClientId,
) -> Result(Client, UsecaseError) {
  case repos.get_client(client_id) {
    Ok(client) -> Ok(client)
    Error(_) -> Error(NotFound("client"))
  }
}
