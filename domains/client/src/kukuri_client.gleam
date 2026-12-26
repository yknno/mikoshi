import gleam/bit_array
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import mikoshi_kernel.{
  type BackChannelLogoutUri, type ClientId, type RedirectUri, type ResourceUri,
  type Scope, type Timestamp, type TokenHash,
}

pub const max_secret_id_bytes = 128

pub opaque type ClientSecret {
  ClientSecret(id: String, hash: TokenHash, created_at: Timestamp)
}

pub const default_secret_rotation_ttl_seconds = 86_400

/// Enforces either 1 active secret or exactly 2 during rotation (never 0, never 3).
pub opaque type ClientSecrets {
  SingleSecret(current: ClientSecret)
  RotatingSecrets(
    current: ClientSecret,
    previous: ClientSecret,
    started_at: Timestamp,
    previous_expires_at: Timestamp,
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
  InvalidSecretId
  DuplicateSecretId(String)
  DuplicateSecretHash
  InvalidRotationWindow
  PreviousSecretExpired
  SecretRotationAlreadyInProgress
  SecretRotationNotInProgress
  CannotRemoveLastSecret
  InvalidSecretCount(Int)
  OfflineAccessNotAllowedForPublicClient
  ScopeNotAllowed(Scope)
  ResourceNotAllowed(ResourceUri)
  ClientIsNotConfidential(ClientId)
  ClientProfileMismatch(ClientId)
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
  case string.trim(id) == "" {
    True -> Error(EmptySecretId)
    False -> {
      let bytes = <<id:utf8>>
      case
        string.trim(id) == id
        && bit_array.byte_size(bytes) <= max_secret_id_bytes
        && is_vchar_ascii_bytes(bytes)
      {
        True -> Ok(ClientSecret(id: id, hash: hash, created_at: created_at))
        False -> Error(InvalidSecretId)
      }
    }
  }
}

fn is_vchar_ascii_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<byte, rest:bits>> if byte >= 0x21 && byte <= 0x7E ->
      is_vchar_ascii_bytes(rest)
    _ -> False
  }
}

pub fn client_secret_id(secret: ClientSecret) -> String {
  secret.id
}

pub fn client_secret_hash(secret: ClientSecret) -> TokenHash {
  secret.hash
}

pub fn client_secret_created_at(secret: ClientSecret) -> Timestamp {
  secret.created_at
}

pub fn new_single_secret(secret: ClientSecret) -> ClientSecrets {
  SingleSecret(current: secret)
}

/// Hydrates `ClientSecrets` from persisted secret rows (expects 1 or 2 with unique IDs and hashes).
pub fn client_secrets_from_stored(
  current: ClientSecret,
  previous: Option(ClientSecret),
  rotation_started_at: Option(Timestamp),
  previous_expires_at: Option(Timestamp),
) -> Result(ClientSecrets, ClientError) {
  case previous, rotation_started_at, previous_expires_at {
    None, None, None -> Ok(SingleSecret(current: current))
    Some(prev), Some(started_at), Some(expires_at) ->
      case prev.id == current.id {
        True -> Error(DuplicateSecretId(current.id))
        False ->
          case prev.hash == current.hash {
            True -> Error(DuplicateSecretHash)
            False ->
              case mikoshi_kernel.timestamp_is_after(expires_at, started_at) {
                False -> Error(InvalidRotationWindow)
                True ->
                  Ok(RotatingSecrets(
                    current: current,
                    previous: prev,
                    started_at: started_at,
                    previous_expires_at: expires_at,
                  ))
              }
          }
      }
    None, Some(_), _ | None, _, Some(_) -> Error(SecretRotationNotInProgress)
    Some(_), None, None -> Error(InvalidSecretCount(2))
    Some(_), Some(_), None | Some(_), None, Some(_) ->
      Error(InvalidRotationWindow)
  }
}

/// Begins a 2-generation secret rotation by promoting `new_secret` to current
/// and keeping the old current secret as previous until `started_at + previous_ttl_seconds`.
pub fn begin_secret_rotation(
  secrets: ClientSecrets,
  new_secret: ClientSecret,
  started_at: Timestamp,
  previous_ttl_seconds: Int,
) -> Result(ClientSecrets, ClientError) {
  use _ <- result.try(case previous_ttl_seconds > 0 {
    True -> Ok(Nil)
    False -> Error(InvalidRotationWindow)
  })
  use expires_at <- result.try(
    mikoshi_kernel.timestamp_add_seconds(started_at, previous_ttl_seconds)
    |> result.replace_error(InvalidRotationWindow),
  )
  case secrets {
    RotatingSecrets(..) -> Error(SecretRotationAlreadyInProgress)
    SingleSecret(current:) ->
      case current.id == new_secret.id {
        True -> Error(DuplicateSecretId(new_secret.id))
        False ->
          case current.hash == new_secret.hash {
            True -> Error(DuplicateSecretHash)
            False ->
              Ok(RotatingSecrets(
                current: new_secret,
                previous: current,
                started_at: started_at,
                previous_expires_at: expires_at,
              ))
          }
      }
  }
}

/// Immediately replaces the active secret(s) with `new_secret`, dropping any
/// previous secret so old credentials stop working at once.
pub fn replace_secret_immediately(
  secrets: ClientSecrets,
  new_secret: ClientSecret,
) -> Result(ClientSecrets, ClientError) {
  let existing = case secrets {
    SingleSecret(current:) -> [current]
    RotatingSecrets(current:, previous:, ..) -> [current, previous]
  }
  use _ <- result.try(case list.any(existing, fn(s) { s.id == new_secret.id }) {
    True -> Error(DuplicateSecretId(new_secret.id))
    False -> Ok(Nil)
  })
  use _ <- result.try(
    case list.any(existing, fn(s) { s.hash == new_secret.hash }) {
      True -> Error(DuplicateSecretHash)
      False -> Ok(Nil)
    },
  )
  Ok(SingleSecret(current: new_secret))
}

/// Cancels an in-progress rotation while the previous secret has not yet expired,
/// restoring the previous secret as the sole active secret.
pub fn cancel_secret_rotation(
  secrets: ClientSecrets,
  now: Timestamp,
) -> Result(ClientSecrets, ClientError) {
  case secrets {
    SingleSecret(..) -> Error(SecretRotationNotInProgress)
    RotatingSecrets(previous:, previous_expires_at:, ..) ->
      case mikoshi_kernel.timestamp_is_before(now, previous_expires_at) {
        True -> Ok(SingleSecret(current: previous))
        False -> Error(PreviousSecretExpired)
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

pub fn secret_rotation_started_at(secrets: ClientSecrets) -> Option(Timestamp) {
  case secrets {
    SingleSecret(..) -> None
    RotatingSecrets(started_at:, ..) -> Some(started_at)
  }
}

pub fn secret_rotation_expires_at(secrets: ClientSecrets) -> Option(Timestamp) {
  case secrets {
    SingleSecret(..) -> None
    RotatingSecrets(previous_expires_at:, ..) -> Some(previous_expires_at)
  }
}

pub fn active_secret_hashes(
  secrets: ClientSecrets,
  now: Timestamp,
) -> List(TokenHash) {
  case secrets {
    SingleSecret(current:) -> [current.hash]
    RotatingSecrets(current:, previous:, previous_expires_at:, ..) ->
      case mikoshi_kernel.timestamp_is_before(now, previous_expires_at) {
        True -> [current.hash, previous.hash]
        False -> [current.hash]
      }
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
    |> list.sort(mikoshi_kernel.resource_uri_compare)
  use _ <- result.try(case profile {
    ConfidentialClient(..) -> Ok(Nil)
    PublicClient ->
      case list.any(clean_scopes, mikoshi_kernel.is_offline_access_scope) {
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
      case list.any(scopes, mikoshi_kernel.is_offline_access_scope) {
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

pub fn start_client_secret_rotation(
  client: Client,
  new_secret: ClientSecret,
  started_at: Timestamp,
  previous_ttl_seconds: Int,
) -> Result(Client, ClientError) {
  case client.profile {
    PublicClient -> Error(ClientIsNotConfidential(client.id))
    ConfidentialClient(secrets:) -> {
      use updated <- result.try(begin_secret_rotation(
        secrets,
        new_secret,
        started_at,
        previous_ttl_seconds,
      ))
      Ok(Client(..client, profile: ConfidentialClient(secrets: updated)))
    }
  }
}

pub fn replace_client_secret_immediately(
  client: Client,
  new_secret: ClientSecret,
) -> Result(Client, ClientError) {
  case client.profile {
    PublicClient -> Error(ClientIsNotConfidential(client.id))
    ConfidentialClient(secrets:) -> {
      use updated <- result.try(replace_secret_immediately(secrets, new_secret))
      Ok(Client(..client, profile: ConfidentialClient(secrets: updated)))
    }
  }
}

pub fn cancel_client_secret_rotation(
  client: Client,
  now: Timestamp,
) -> Result(Client, ClientError) {
  case client.profile {
    PublicClient -> Error(ClientIsNotConfidential(client.id))
    ConfidentialClient(secrets:) -> {
      use updated <- result.try(cancel_secret_rotation(secrets, now))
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
