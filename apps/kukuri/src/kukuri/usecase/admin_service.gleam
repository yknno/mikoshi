import gleam/list
import gleam/option.{None, Some}
import gleam/result
import kukuri/port/store.{type BclOutboxRecord, type PurgeStats}
import kukuri/usecase/types.{type Deps, type UsecaseError}
import kukuri_client.{type Client}
import kukuri_keyring.{type JwkEntry}
import kukuri_session.{type BackChannelLogoutJob, type TerminationReason}
import mikoshi_kernel.{type ClientId, type KeyId, type SessionId, type Timestamp}

pub fn init_signing_key(
  deps: Deps,
  key_id: KeyId,
) -> Result(Nil, UsecaseError) {
  use pair <- result.try(
    deps.crypto.generate_rsa_keypair() |> result.map_error(types.CryptoFailure),
  )
  let pub_jwk =
    kukuri_keyring.RsaPublicKey(n: pair.public_key_n, e: pair.public_key_e)
  types.with_tx(deps, fn(repos) {
    use existing <- result.try(
      repos.get_keyring() |> result.map_error(types.Storage),
    )
    use _ <- result.try(case existing {
      Some(_) ->
        Error(types.Storage(store.Conflict("keyring_already_initialized")))
      None -> Ok(Nil)
    })
    let now = deps.clock.now()
    use ring <- result.try(
      kukuri_keyring.new(key_id, pub_jwk, now)
      |> result.map_error(types.Keyring),
    )
    use wrapped <- result.try(
      deps.key_protector.wrap_private_key(key_id, pair.private_key_der)
      |> result.map_error(types.CryptoFailure),
    )
    use _ <- result.try(
      repos.save_private_key(key_id, wrapped)
      |> result.map_error(types.Storage),
    )
    repos.init_keyring(ring) |> result.map_error(types.Storage)
  })
}

pub fn add_publish_only_key(
  deps: Deps,
  key_id: KeyId,
) -> Result(Nil, UsecaseError) {
  use pair <- result.try(
    deps.crypto.generate_rsa_keypair() |> result.map_error(types.CryptoFailure),
  )
  let pub_jwk =
    kukuri_keyring.RsaPublicKey(n: pair.public_key_n, e: pair.public_key_e)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(types.require_present(repos.get_keyring(), "keyring"))
    use next <- result.try(
      kukuri_keyring.add_publish_only(ring, key_id, pub_jwk, now)
      |> result.map_error(types.Keyring),
    )
    use wrapped <- result.try(
      deps.key_protector.wrap_private_key(key_id, pair.private_key_der)
      |> result.map_error(types.CryptoFailure),
    )
    use _ <- result.try(
      repos.save_private_key(key_id, wrapped)
      |> result.map_error(types.Storage),
    )
    repos.update_keyring(next) |> result.map_error(types.Storage)
  })
}

pub fn promote_key(deps: Deps, key_id: KeyId) -> Result(Nil, UsecaseError) {
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(types.require_present(repos.get_keyring(), "keyring"))
    use next <- result.try(
      kukuri_keyring.promote(ring, key_id, now)
      |> result.map_error(types.Keyring),
    )
    repos.update_keyring(next) |> result.map_error(types.Storage)
  })
}

pub fn retire_key(
  deps: Deps,
  key_id: KeyId,
  retain_until: Timestamp,
) -> Result(Nil, UsecaseError) {
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(types.require_present(repos.get_keyring(), "keyring"))
    use next <- result.try(
      kukuri_keyring.retire(ring, key_id, now, retain_until)
      |> result.map_error(types.Keyring),
    )
    use _ <- result.try(
      repos.update_keyring(next) |> result.map_error(types.Storage),
    )
    repos.delete_private_key(key_id) |> result.map_error(types.Storage)
  })
}

pub fn revoke_key_compromised(
  deps: Deps,
  key_id: KeyId,
  reason: String,
) -> Result(Nil, UsecaseError) {
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(types.require_present(repos.get_keyring(), "keyring"))
    use next <- result.try(
      kukuri_keyring.revoke_compromised(ring, key_id, now, reason)
      |> result.map_error(types.Keyring),
    )
    use _ <- result.try(
      repos.update_keyring(next) |> result.map_error(types.Storage),
    )
    repos.delete_private_key(key_id) |> result.map_error(types.Storage)
  })
}

pub fn public_jwks(deps: Deps) -> Result(List(JwkEntry), UsecaseError) {
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(types.require_present(repos.get_keyring(), "keyring"))
    Ok(kukuri_keyring.public_jwks(ring, now))
  })
}

pub fn active_signing_key_id(deps: Deps) -> Result(KeyId, UsecaseError) {
  types.with_tx(deps, fn(repos) {
    use ring <- result.try(types.require_present(repos.get_keyring(), "keyring"))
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
  types.with_tx(deps, fn(repos) {
    repos.insert_client(client) |> result.map_error(types.Storage)
  })
}

pub fn update_client(deps: Deps, client: Client) -> Result(Nil, UsecaseError) {
  types.with_tx(deps, fn(repos) {
    repos.update_client(client) |> result.map_error(types.Storage)
  })
}

pub fn start_client_secret_rotation(
  deps: Deps,
  client_id: ClientId,
  new_secret_id: String,
  raw_new_secret: String,
) -> Result(Nil, UsecaseError) {
  let secret_hash = deps.crypto.sha256_hash(<<raw_new_secret:utf8>>)
  types.with_tx(deps, fn(repos) {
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
    repos.update_client(updated) |> result.map_error(types.Storage)
  })
}

pub fn complete_client_secret_rotation(
  deps: Deps,
  client_id: ClientId,
) -> Result(Nil, UsecaseError) {
  types.with_tx(deps, fn(repos) {
    use client <- result.try(types.require_client(repos, client_id))
    use updated <- result.try(
      kukuri_client.finish_client_secret_rotation(client)
      |> result.map_error(types.ClientPolicy),
    )
    repos.update_client(updated) |> result.map_error(types.Storage)
  })
}

/// Atomically terminates a session, revokes all grants and refresh tokens bound
/// to that session (R-21), and enqueues all Back-Channel Logout jobs.
pub fn force_terminate_session(
  deps: Deps,
  session_id: SessionId,
  reason: TerminationReason,
) -> Result(List(BackChannelLogoutJob), UsecaseError) {
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use session <- result.try(types.require_present(
      repos.get_session(session_id),
      "session",
    ))
    use #(terminated, jobs) <- result.try(
      kukuri_session.terminate(session, now, reason)
      |> result.map_error(types.Session),
    )
    use _ <- result.try(
      repos.update_session(terminated) |> result.map_error(types.Storage),
    )
    use _ <- result.try(types.revoke_session_grants_and_tokens(
      repos,
      session_id,
      now,
    ))
    use _ <- result.try(
      repos.enqueue_bcl_jobs(jobs) |> result.map_error(types.Storage),
    )
    Ok(jobs)
  })
}

pub fn list_bcl_jobs(
  deps: Deps,
) -> Result(List(BackChannelLogoutJob), UsecaseError) {
  types.with_tx(deps, fn(repos) {
    repos.list_bcl_jobs()
    |> result.map(fn(records) { list.map(records, fn(r) { r.job }) })
    |> result.map_error(types.Storage)
  })
}

pub fn list_bcl_outbox(
  deps: Deps,
) -> Result(List(BclOutboxRecord), UsecaseError) {
  types.with_tx(deps, fn(repos) {
    repos.list_bcl_jobs() |> result.map_error(types.Storage)
  })
}

pub fn list_due_bcl_jobs(
  deps: Deps,
  limit: Int,
) -> Result(List(BclOutboxRecord), UsecaseError) {
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    repos.list_due_bcl_jobs(now, limit) |> result.map_error(types.Storage)
  })
}

pub fn complete_bcl_job(
  deps: Deps,
  session_id: SessionId,
  client_id: ClientId,
) -> Result(Nil, UsecaseError) {
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    repos.complete_bcl_job(session_id, client_id, now)
    |> result.map_error(types.Storage)
  })
}

pub fn retry_bcl_job(
  deps: Deps,
  session_id: SessionId,
  client_id: ClientId,
  backoff_seconds: Int,
  error_message: String,
) -> Result(Nil, UsecaseError) {
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    let effective_backoff = case backoff_seconds < 0 {
      True -> 0
      False -> backoff_seconds
    }
    use retry_at <- result.try(
      mikoshi_kernel.timestamp_add_seconds(now, effective_backoff)
      |> result.map_error(types.Kernel),
    )
    repos.retry_bcl_job(session_id, client_id, retry_at, error_message)
    |> result.map_error(types.Storage)
  })
}

pub fn purge_expired(
  deps: Deps,
  cutoff: Timestamp,
) -> Result(PurgeStats, UsecaseError) {
  types.with_tx(deps, fn(repos) {
    repos.purge_expired(cutoff) |> result.map_error(types.Storage)
  })
}
