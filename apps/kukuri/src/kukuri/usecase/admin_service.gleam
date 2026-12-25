import gleam/result
import kukuri/crypto/adapter
import kukuri/port/store
import kukuri/usecase/types.{type Deps, type UsecaseError}
import kukuri_client.{type Client}
import kukuri_keyring.{type JwkEntry}
import kukuri_session.{type BackChannelLogoutJob, type TerminationReason}
import mikoshi_kernel.{type ClientId, type KeyId, type SessionId, type Timestamp}

pub fn init_signing_key(
  deps: Deps,
  key_id: KeyId,
) -> Result(Nil, UsecaseError) {
  let pair = deps.crypto.generate_es256_keypair()
  let pub_jwk =
    kukuri_keyring.EcP256PublicKey(
      x: adapter.base64url_encode(pair.public_key_x),
      y: adapter.base64url_encode(pair.public_key_y),
    )
  store.with_transaction(deps.store, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(
      kukuri_keyring.new(key_id, pub_jwk, now)
      |> result.map_error(types.Keyring),
    )
    repos.save_private_key(key_id, pair.private_key)
    repos.save_keyring(ring)
    Ok(Nil)
  })
}

pub fn add_publish_only_key(
  deps: Deps,
  key_id: KeyId,
) -> Result(Nil, UsecaseError) {
  let pair = deps.crypto.generate_es256_keypair()
  let pub_jwk =
    kukuri_keyring.EcP256PublicKey(
      x: adapter.base64url_encode(pair.public_key_x),
      y: adapter.base64url_encode(pair.public_key_y),
    )
  store.with_transaction(deps.store, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(
      repos.get_keyring()
      |> result.replace_error(types.NotFound("keyring")),
    )
    use next <- result.try(
      kukuri_keyring.add_publish_only(ring, key_id, pub_jwk, now)
      |> result.map_error(types.Keyring),
    )
    repos.save_private_key(key_id, pair.private_key)
    repos.save_keyring(next)
    Ok(Nil)
  })
}

pub fn promote_key(deps: Deps, key_id: KeyId) -> Result(Nil, UsecaseError) {
  store.with_transaction(deps.store, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(
      repos.get_keyring()
      |> result.replace_error(types.NotFound("keyring")),
    )
    use next <- result.try(
      kukuri_keyring.promote(ring, key_id, now)
      |> result.map_error(types.Keyring),
    )
    repos.save_keyring(next)
    Ok(Nil)
  })
}

pub fn retire_key(
  deps: Deps,
  key_id: KeyId,
  retain_until: Timestamp,
) -> Result(Nil, UsecaseError) {
  store.with_transaction(deps.store, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(
      repos.get_keyring()
      |> result.replace_error(types.NotFound("keyring")),
    )
    use next <- result.try(
      kukuri_keyring.retire(ring, key_id, now, retain_until)
      |> result.map_error(types.Keyring),
    )
    repos.save_keyring(next)
    Ok(Nil)
  })
}

pub fn revoke_key_compromised(
  deps: Deps,
  key_id: KeyId,
  reason: String,
) -> Result(Nil, UsecaseError) {
  store.with_transaction(deps.store, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(
      repos.get_keyring()
      |> result.replace_error(types.NotFound("keyring")),
    )
    use next <- result.try(
      kukuri_keyring.revoke_compromised(ring, key_id, now, reason)
      |> result.map_error(types.Keyring),
    )
    repos.save_keyring(next)
    Ok(Nil)
  })
}

pub fn public_jwks(deps: Deps) -> Result(List(JwkEntry), UsecaseError) {
  store.with_transaction(deps.store, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(
      repos.get_keyring()
      |> result.replace_error(types.NotFound("keyring")),
    )
    Ok(kukuri_keyring.public_jwks(ring, now))
  })
}

pub fn active_signing_key_id(deps: Deps) -> Result(KeyId, UsecaseError) {
  store.with_transaction(deps.store, fn(repos) {
    use ring <- result.try(
      repos.get_keyring()
      |> result.replace_error(types.NotFound("keyring")),
    )
    use active <- result.try(
      kukuri_keyring.signing_key(ring)
      |> result.map_error(types.Keyring),
    )
    Ok(active.id)
  })
}

pub fn register_client(
  deps: Deps,
  client: Client,
) -> Result(Nil, UsecaseError) {
  store.with_transaction(deps.store, fn(repos) {
    repos.save_client(client)
    Ok(Nil)
  })
}

pub fn start_client_secret_rotation(
  deps: Deps,
  client_id: ClientId,
  new_secret_id: String,
  raw_new_secret: String,
) -> Result(Nil, UsecaseError) {
  let secret_hash = deps.crypto.sha256_hash(<<raw_new_secret:utf8>>)
  store.with_transaction(deps.store, fn(repos) {
    let now = deps.clock.now()
    use client <- result.try(types.require_client(repos, client_id))
    use secret <- result.try(
      kukuri_client.new_client_secret(new_secret_id, secret_hash, now)
      |> result.map_error(types.ClientPolicy),
    )
    use updated <- result.try(
      kukuri_client.start_client_secret_rotation(client, secret, now)
      |> result.map_error(types.ClientPolicy),
    )
    repos.save_client(updated)
    Ok(Nil)
  })
}

pub fn complete_client_secret_rotation(
  deps: Deps,
  client_id: ClientId,
) -> Result(Nil, UsecaseError) {
  store.with_transaction(deps.store, fn(repos) {
    use client <- result.try(types.require_client(repos, client_id))
    use updated <- result.try(
      kukuri_client.finish_client_secret_rotation(client)
      |> result.map_error(types.ClientPolicy),
    )
    repos.save_client(updated)
    Ok(Nil)
  })
}

/// Atomically terminates a session and enqueues all Back-Channel Logout jobs.
pub fn force_terminate_session(
  deps: Deps,
  session_id: SessionId,
  reason: TerminationReason,
) -> Result(List(BackChannelLogoutJob), UsecaseError) {
  store.with_transaction(deps.store, fn(repos) {
    let now = deps.clock.now()
    use session <- result.try(
      repos.get_session(session_id)
      |> result.replace_error(types.NotFound("session")),
    )
    use #(terminated, jobs) <- result.try(
      kukuri_session.terminate(session, now, reason)
      |> result.map_error(types.Session),
    )
    repos.save_session(terminated)
    repos.enqueue_bcl_jobs(jobs)
    Ok(jobs)
  })
}

pub fn list_bcl_jobs(
  deps: Deps,
) -> Result(List(BackChannelLogoutJob), UsecaseError) {
  store.with_transaction(deps.store, fn(repos) { Ok(repos.list_bcl_jobs()) })
}
