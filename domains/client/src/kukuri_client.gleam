import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import mikoshi_kernel.{
  type BackChannelLogoutUri, type ClientId, type RedirectUri, type ResourceUri,
  type Scope, type Timestamp, type TokenHash,
}

pub type ClientSecret {
  ClientSecret(id: String, hash: TokenHash, created_at: Timestamp)
}

/// Enforces either 1 active secret or exactly 2 during rotation (never 0, never 3).
pub opaque type ClientSecrets {
  SingleSecret(current: ClientSecret)
  RotatingSecrets(
    current: ClientSecret,
    previous: ClientSecret,
    started_at: Timestamp,
  )
}

pub type ClientProfile {
  PublicClient
  ConfidentialClient(secrets: ClientSecrets)
}

pub type ClientError {
  EmptyRedirectUris
  EmptyAllowedScopes
  EmptySecretId
  DuplicateSecretId(String)
  SecretRotationAlreadyInProgress
  SecretRotationNotInProgress
  CannotRemoveLastSecret
  InvalidSecretCount(Int)
  OfflineAccessNotAllowedForPublicClient
  ScopeNotAllowed(Scope)
  ResourceNotAllowed(ResourceUri)
  ClientIsNotConfidential(ClientId)
}

pub opaque type Client {
  Client(
    id: ClientId,
    redirect_uris: List(RedirectUri),
    allowed_scopes: List(Scope),
    allowed_resources: List(ResourceUri),
    profile: ClientProfile,
    backchannel_logout_uri: Option(BackChannelLogoutUri),
  )
}

pub fn new_client_secret(
  id: String,
  hash: TokenHash,
  created_at: Timestamp,
) -> Result(ClientSecret, ClientError) {
  case id != "" && string.trim(id) == id {
    True -> Ok(ClientSecret(id: id, hash: hash, created_at: created_at))
    False -> Error(EmptySecretId)
  }
}

pub fn new_single_secret(secret: ClientSecret) -> ClientSecrets {
  SingleSecret(current: secret)
}

/// Hydrates `ClientSecrets` from persisted secret rows (expects 1 or 2 with unique IDs).
pub fn client_secrets_from_stored(
  current: ClientSecret,
  previous: Option(ClientSecret),
  rotation_started_at: Option(Timestamp),
) -> Result(ClientSecrets, ClientError) {
  case previous, rotation_started_at {
    None, None -> Ok(SingleSecret(current: current))
    Some(prev), Some(started_at) ->
      case prev.id == current.id {
        True -> Error(DuplicateSecretId(current.id))
        False ->
          Ok(RotatingSecrets(
            current: current,
            previous: prev,
            started_at: started_at,
          ))
      }
    Some(_), None -> Error(InvalidSecretCount(2))
    None, Some(_) -> Error(SecretRotationNotInProgress)
  }
}

/// Begins a 2-generation secret rotation by promoting `new_secret` to current
/// and keeping the old current secret as previous.
pub fn begin_secret_rotation(
  secrets: ClientSecrets,
  new_secret: ClientSecret,
  started_at: Timestamp,
) -> Result(ClientSecrets, ClientError) {
  case secrets {
    RotatingSecrets(..) -> Error(SecretRotationAlreadyInProgress)
    SingleSecret(current:) ->
      case current.id == new_secret.id {
        True -> Error(DuplicateSecretId(new_secret.id))
        False ->
          Ok(RotatingSecrets(
            current: new_secret,
            previous: current,
            started_at: started_at,
          ))
      }
  }
}

/// Completes rotation by dropping the previous secret and returning to `SingleSecret`.
pub fn complete_secret_rotation(
  secrets: ClientSecrets,
) -> Result(ClientSecrets, ClientError) {
  case secrets {
    SingleSecret(..) -> Error(SecretRotationNotInProgress)
    RotatingSecrets(current:, ..) -> Ok(SingleSecret(current: current))
  }
}

/// Rejects removing the sole secret so a confidential client never reaches 0 secrets.
pub fn remove_previous_secret(
  secrets: ClientSecrets,
) -> Result(ClientSecrets, ClientError) {
  case secrets {
    SingleSecret(..) -> Error(CannotRemoveLastSecret)
    RotatingSecrets(current:, ..) -> Ok(SingleSecret(current: current))
  }
}

pub fn is_secret_rotation_warning(secrets: ClientSecrets) -> Bool {
  case secrets {
    SingleSecret(..) -> False
    RotatingSecrets(..) -> True
  }
}

pub fn current_secret(secrets: ClientSecrets) -> ClientSecret {
  case secrets {
    SingleSecret(current:) | RotatingSecrets(current:, ..) -> current
  }
}

pub fn previous_secret(secrets: ClientSecrets) -> Option(ClientSecret) {
  case secrets {
    SingleSecret(..) -> None
    RotatingSecrets(previous:, ..) -> Some(previous)
  }
}

pub fn secret_hashes(secrets: ClientSecrets) -> List(TokenHash) {
  case secrets {
    SingleSecret(current:) -> [current.hash]
    RotatingSecrets(current:, previous:, ..) -> [current.hash, previous.hash]
  }
}

pub fn new_client(
  id id: ClientId,
  redirect_uris redirect_uris: List(RedirectUri),
  allowed_scopes allowed_scopes: List(Scope),
  allowed_resources allowed_resources: List(ResourceUri),
  profile profile: ClientProfile,
  backchannel_logout_uri backchannel_logout_uri: Option(BackChannelLogoutUri),
) -> Result(Client, ClientError) {
  use _ <- result.try(case redirect_uris {
    [] -> Error(EmptyRedirectUris)
    _ -> Ok(Nil)
  })
  use _ <- result.try(case allowed_scopes {
    [] -> Error(EmptyAllowedScopes)
    _ -> Ok(Nil)
  })
  let clean_scopes =
    allowed_scopes
    |> list.unique
    |> list.sort(mikoshi_kernel.scope_compare)
  let clean_resources =
    allowed_resources
    |> list.unique
    |> list.sort(fn(a, b) {
      string.compare(
        mikoshi_kernel.resource_uri_to_string(a),
        mikoshi_kernel.resource_uri_to_string(b),
      )
    })
  use _ <- result.try(case profile {
    ConfidentialClient(..) -> Ok(Nil)
    PublicClient ->
      case list.any(clean_scopes, is_offline_access_scope) {
        True -> Error(OfflineAccessNotAllowedForPublicClient)
        False -> Ok(Nil)
      }
  })
  Ok(Client(
    id: id,
    redirect_uris: list.unique(redirect_uris),
    allowed_scopes: clean_scopes,
    allowed_resources: clean_resources,
    profile: profile,
    backchannel_logout_uri: backchannel_logout_uri,
  ))
}

pub fn client_from_stored(
  id id: ClientId,
  redirect_uris redirect_uris: List(RedirectUri),
  allowed_scopes allowed_scopes: List(Scope),
  allowed_resources allowed_resources: List(ResourceUri),
  profile profile: ClientProfile,
  backchannel_logout_uri backchannel_logout_uri: Option(BackChannelLogoutUri),
) -> Result(Client, ClientError) {
  new_client(
    id: id,
    redirect_uris: redirect_uris,
    allowed_scopes: allowed_scopes,
    allowed_resources: allowed_resources,
    profile: profile,
    backchannel_logout_uri: backchannel_logout_uri,
  )
}

pub fn client_id(client: Client) -> ClientId {
  client.id
}

pub fn client_redirect_uris(client: Client) -> List(RedirectUri) {
  client.redirect_uris
}

pub fn client_allowed_scopes(client: Client) -> List(Scope) {
  client.allowed_scopes
}

pub fn client_allowed_resources(client: Client) -> List(ResourceUri) {
  client.allowed_resources
}

pub fn client_profile(client: Client) -> ClientProfile {
  client.profile
}

pub fn client_backchannel_logout_uri(
  client: Client,
) -> Option(BackChannelLogoutUri) {
  client.backchannel_logout_uri
}

pub fn is_allowed_redirect_uri(client: Client, uri: RedirectUri) -> Bool {
  list.any(client.redirect_uris, fn(reg) {
    mikoshi_kernel.redirect_uri_matches_registered(reg, uri)
  })
}

pub fn is_confidential(client: Client) -> Bool {
  case client.profile {
    ConfidentialClient(..) -> True
    PublicClient -> False
  }
}

/// Confidential clients must initiate authorization via PAR.
pub fn requires_par(client: Client) -> Bool {
  is_confidential(client)
}

/// All clients in Phase 0 must use PKCE `S256`.
pub fn requires_pkce_s256(_client: Client) -> Bool {
  True
}

pub fn has_rotation_warning(client: Client) -> Bool {
  case client.profile {
    PublicClient -> False
    ConfidentialClient(secrets:) -> is_secret_rotation_warning(secrets)
  }
}

/// Rejects plain `offline_access` for public clients and any scope not in `allowed_scopes`.
pub fn validate_requested_scopes(
  client: Client,
  scopes: List(Scope),
) -> Result(Nil, ClientError) {
  use _ <- result.try(case client.profile {
    ConfidentialClient(..) -> Ok(Nil)
    PublicClient ->
      case list.any(scopes, is_offline_access_scope) {
        True -> Error(OfflineAccessNotAllowedForPublicClient)
        False -> Ok(Nil)
      }
  })
  list.try_each(scopes, fn(scope) {
    case list.contains(client.allowed_scopes, scope) {
      True -> Ok(Nil)
      False -> Error(ScopeNotAllowed(scope))
    }
  })
}

/// Rejects any requested resource not in `allowed_resources`.
pub fn validate_requested_resources(
  client: Client,
  resources: List(ResourceUri),
) -> Result(Nil, ClientError) {
  list.try_each(resources, fn(resource) {
    case list.contains(client.allowed_resources, resource) {
      True -> Ok(Nil)
      False -> Error(ResourceNotAllowed(resource))
    }
  })
}

fn is_offline_access_scope(scope: Scope) -> Bool {
  mikoshi_kernel.scope_to_string(scope) == "offline_access"
}

pub fn start_client_secret_rotation(
  client: Client,
  new_secret: ClientSecret,
  started_at: Timestamp,
) -> Result(Client, ClientError) {
  case client.profile {
    PublicClient -> Error(ClientIsNotConfidential(client.id))
    ConfidentialClient(secrets:) -> {
      use updated <- result.try(begin_secret_rotation(
        secrets,
        new_secret,
        started_at,
      ))
      Ok(Client(..client, profile: ConfidentialClient(secrets: updated)))
    }
  }
}

pub fn finish_client_secret_rotation(
  client: Client,
) -> Result(Client, ClientError) {
  case client.profile {
    PublicClient -> Error(ClientIsNotConfidential(client.id))
    ConfidentialClient(secrets:) -> {
      use updated <- result.try(complete_secret_rotation(secrets))
      Ok(Client(..client, profile: ConfidentialClient(secrets: updated)))
    }
  }
}
