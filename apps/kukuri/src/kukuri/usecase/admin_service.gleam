import gleam/bit_array
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import kukuri/port/store.{type BclOutboxRecord, type PurgeStats}
import kukuri/usecase/types.{
  type Deps, type ExpiredSessionSweepStats, type SubjectWithdrawalStats,
  type UsecaseError, ExpiredSessionSweepStats, SubjectWithdrawalStats,
}
import kukuri_client.{type Client}
import kukuri_grant/claims
import kukuri_grant/grant
import kukuri_keyring.{type JwkEntry}
import kukuri_session.{type BackChannelLogoutJob, type TerminationReason}
import mikoshi_kernel.{
  type BackChannelLogoutUri, type ClientId, type KeyId, type RedirectUri,
  type ResourceUri, type Scope, type SessionId, type Subject, type Timestamp,
  type TokenHash,
}

pub fn init_signing_key(
  deps: Deps,
  key_id: KeyId,
) -> Result(Nil, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  use pair <- result.try(
    deps.crypto.generate_rsa_keypair() |> result.map_error(types.CryptoFailure),
  )
  let pub_jwk =
    kukuri_keyring.RsaPublicKey(n: pair.public_key_n, e: pair.public_key_e)
  use wrapped <- result.try(
    deps.key_protector.wrap_private_key(key_id, pair.private_key_der)
    |> result.map_error(types.CryptoFailure),
  )
  types.with_tx(deps, fn(repos) {
    use existing <- result.try(
      repos.get_keyring_for_update() |> result.map_error(types.Storage),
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
    use _ <- result.try(
      repos.init_keyring(ring) |> result.map_error(types.Storage),
    )
    repos.insert_private_key(key_id, wrapped)
    |> result.map_error(types.Storage)
  })
}

pub fn add_publish_only_key(
  deps: Deps,
  key_id: KeyId,
) -> Result(Nil, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  use pair <- result.try(
    deps.crypto.generate_rsa_keypair() |> result.map_error(types.CryptoFailure),
  )
  let pub_jwk =
    kukuri_keyring.RsaPublicKey(n: pair.public_key_n, e: pair.public_key_e)
  use wrapped <- result.try(
    deps.key_protector.wrap_private_key(key_id, pair.private_key_der)
    |> result.map_error(types.CryptoFailure),
  )
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(types.require_present(
      repos.get_keyring_for_update(),
      "keyring",
    ))
    use next <- result.try(
      kukuri_keyring.add_publish_only(ring, key_id, pub_jwk, now)
      |> result.map_error(types.Keyring),
    )
    use _ <- result.try(
      repos.update_keyring(next) |> result.map_error(types.Storage),
    )
    repos.insert_private_key(key_id, wrapped)
    |> result.map_error(types.Storage)
  })
}

pub fn promote_key(deps: Deps, key_id: KeyId) -> Result(Nil, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(types.require_present(
      repos.get_keyring_for_update(),
      "keyring",
    ))
    use next <- result.try(
      kukuri_keyring.promote(
        ring,
        key_id,
        now,
        deps.config.min_key_publish_seconds,
      )
      |> result.map_error(types.Keyring),
    )
    repos.update_keyring(next) |> result.map_error(types.Storage)
  })
}

fn with_keyring_deactivation_tx(
  deps: Deps,
  op: fn(kukuri_keyring.Keyring, Timestamp) ->
    Result(kukuri_keyring.PendingKeyDeactivation, UsecaseError),
) -> Result(Nil, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  types.with_key_deactivation_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(types.require_present(
      repos.get_keyring_for_update(),
      "keyring",
    ))
    use pending <- result.try(op(ring, now))
    use receipt <- result.try(types.persist_deactivated_keyring(repos, pending))
    Ok(#(receipt, Nil))
  })
}

pub fn retire_key(
  deps: Deps,
  key_id: KeyId,
  retain_until: Timestamp,
) -> Result(Nil, UsecaseError) {
  with_keyring_deactivation_tx(deps, fn(ring, now) {
    kukuri_keyring.retire(
      ring,
      key_id,
      now,
      retain_until,
      deps.config.min_key_retain_seconds,
    )
    |> result.map_error(types.Keyring)
  })
}

pub fn revoke_key_compromised(
  deps: Deps,
  key_id: KeyId,
  reason: String,
) -> Result(Nil, UsecaseError) {
  with_keyring_deactivation_tx(deps, fn(ring, now) {
    kukuri_keyring.revoke_compromised(ring, key_id, now, reason)
    |> result.map_error(types.Keyring)
  })
}

pub fn public_jwks(deps: Deps) -> Result(List(JwkEntry), UsecaseError) {
  types.with_read_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use ring <- result.try(types.require_present(repos.get_keyring(), "keyring"))
    Ok(kukuri_keyring.public_jwks(ring, now))
  })
}

pub fn active_signing_key_id(deps: Deps) -> Result(KeyId, UsecaseError) {
  types.with_read_tx(deps, fn(repos) {
    use ring <- result.try(types.require_present(repos.get_keyring(), "keyring"))
    use active <- result.try(
      kukuri_keyring.signing_key(ring)
      |> result.map_error(types.Keyring),
    )
    Ok(active.id)
  })
}

/// Returns the active signing key ID together with all key records in the keyring.
pub fn keyring_status(
  deps: Deps,
) -> Result(#(KeyId, List(kukuri_keyring.KeyRecord)), UsecaseError) {
  types.with_read_tx(deps, fn(repos) {
    use ring <- result.try(types.require_present(repos.get_keyring(), "keyring"))
    use active <- result.try(
      kukuri_keyring.signing_key(ring)
      |> result.map_error(types.Keyring),
    )
    Ok(#(active.id, kukuri_keyring.to_records(ring)))
  })
}

/// Reads client metadata by `ClientId` in a read transaction.
pub fn get_client(
  deps: Deps,
  client_id: ClientId,
) -> Result(Client, UsecaseError) {
  types.with_read_tx(deps, fn(repos) { types.require_client(repos, client_id) })
}

pub fn register_public_client(
  deps deps: Deps,
  id id: ClientId,
  redirect_uris redirect_uris: List(RedirectUri),
  allowed_scopes allowed_scopes: List(Scope),
  allowed_resources allowed_resources: List(ResourceUri),
  backchannel_logout_uri backchannel_logout_uri: Option(BackChannelLogoutUri),
) -> Result(Client, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  use client <- result.try(
    kukuri_client.new_client(
      id: id,
      redirect_uris: redirect_uris,
      allowed_scopes: allowed_scopes,
      allowed_resources: allowed_resources,
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: backchannel_logout_uri,
    )
    |> result.map_error(types.ClientPolicy),
  )
  types.with_tx(deps, fn(repos) {
    use _ <- result.try(
      repos.insert_client(client) |> result.map_error(types.Storage),
    )
    Ok(client)
  })
}

/// Updates non-secret client metadata under a `FOR NO KEY UPDATE` row lock,
/// preserving the existing `ClientProfile` / `ClientSecrets` verbatim so
/// concurrent secret rotations are never overwritten.
pub fn update_client_metadata(
  deps deps: Deps,
  id id: ClientId,
  redirect_uris redirect_uris: List(RedirectUri),
  allowed_scopes allowed_scopes: List(Scope),
  allowed_resources allowed_resources: List(ResourceUri),
  backchannel_logout_uri backchannel_logout_uri: Option(BackChannelLogoutUri),
) -> Result(Client, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  types.with_tx(deps, fn(repos) {
    use existing <- result.try(types.require_client_for_update(repos, id))
    use updated <- result.try(
      kukuri_client.new_client(
        id: id,
        redirect_uris: redirect_uris,
        allowed_scopes: allowed_scopes,
        allowed_resources: allowed_resources,
        profile: kukuri_client.client_profile(existing),
        backchannel_logout_uri: backchannel_logout_uri,
      )
      |> result.map_error(types.ClientPolicy),
    )
    use _ <- result.try(
      repos.update_client(updated) |> result.map_error(types.Storage),
    )
    Ok(updated)
  })
}

/// Generates a confidential client secret server-side (outside any tx) with
/// the `kcs1.` prefix and exactly 32 random bytes (256 bits, 43 canonical
/// unpadded base64url chars), hashed with `ClientId`-bound peppered
/// `HMAC-SHA256`, returning both the newly registered client and the one-time
/// raw secret.
pub fn register_confidential_client(
  deps deps: Deps,
  id id: ClientId,
  redirect_uris redirect_uris: List(RedirectUri),
  allowed_scopes allowed_scopes: List(Scope),
  allowed_resources allowed_resources: List(ResourceUri),
  backchannel_logout_uri backchannel_logout_uri: Option(BackChannelLogoutUri),
  initial_secret_id initial_secret_id: String,
) -> Result(#(Client, types.IssuedClientSecret), UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  use #(raw_secret, secret_hash, _candidate_hashes) <- result.try(
    generate_client_secret_material(deps, id),
  )
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use secret <- result.try(
      kukuri_client.new_client_secret(initial_secret_id, secret_hash, now)
      |> result.map_error(types.ClientPolicy),
    )
    use client <- result.try(
      kukuri_client.new_client(
        id: id,
        redirect_uris: redirect_uris,
        allowed_scopes: allowed_scopes,
        allowed_resources: allowed_resources,
        profile: kukuri_client.ConfidentialClient(
          kukuri_client.new_single_secret(secret),
        ),
        backchannel_logout_uri: backchannel_logout_uri,
      )
      |> result.map_error(types.ClientPolicy),
    )
    use _ <- result.try(
      repos.insert_client(client) |> result.map_error(types.Storage),
    )
    Ok(#(
      client,
      types.IssuedClientSecret(
        secret_id: initial_secret_id,
        raw_secret: raw_secret,
      ),
    ))
  })
}

pub fn start_client_secret_rotation(
  deps: Deps,
  client_id: ClientId,
  new_secret_id: String,
) -> Result(types.IssuedClientSecret, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  use #(raw_new_secret, secret_hash, candidate_hashes) <- result.try(
    generate_client_secret_material(deps, client_id),
  )
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use client <- result.try(types.require_client_for_update(repos, client_id))
    use _ <- result.try(reject_duplicate_secret_hashes(
      deps,
      client,
      candidate_hashes,
    ))
    use secret <- result.try(
      kukuri_client.new_client_secret(new_secret_id, secret_hash, now)
      |> result.map_error(types.ClientPolicy),
    )
    use updated <- result.try(
      kukuri_client.start_client_secret_rotation(
        client,
        secret,
        now,
        deps.config.client_secret_rotation_ttl_seconds,
      )
      |> result.map_error(types.ClientPolicy),
    )
    use _ <- result.try(
      repos.update_client(updated) |> result.map_error(types.Storage),
    )
    Ok(types.IssuedClientSecret(
      secret_id: new_secret_id,
      raw_secret: raw_new_secret,
    ))
  })
}

/// Immediately replaces a confidential client's secret(s), invalidating old secret(s) at once (R-17).
pub fn replace_client_secret_immediately(
  deps: Deps,
  client_id: ClientId,
  new_secret_id: String,
) -> Result(types.IssuedClientSecret, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  use #(raw_new_secret, secret_hash, candidate_hashes) <- result.try(
    generate_client_secret_material(deps, client_id),
  )
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use client <- result.try(types.require_client_for_update(repos, client_id))
    use _ <- result.try(reject_duplicate_secret_hashes(
      deps,
      client,
      candidate_hashes,
    ))
    use secret <- result.try(
      kukuri_client.new_client_secret(new_secret_id, secret_hash, now)
      |> result.map_error(types.ClientPolicy),
    )
    use updated <- result.try(
      kukuri_client.replace_client_secret_immediately(client, secret)
      |> result.map_error(types.ClientPolicy),
    )
    use _ <- result.try(
      repos.update_client(updated) |> result.map_error(types.Storage),
    )
    Ok(types.IssuedClientSecret(
      secret_id: new_secret_id,
      raw_secret: raw_new_secret,
    ))
  })
}

fn generate_client_secret_material(
  deps: Deps,
  client_id: ClientId,
) -> Result(#(String, TokenHash, List(TokenHash)), UsecaseError) {
  let secret_bytes = deps.crypto.random_bytes(types.client_secret_entropy_bytes)
  case bit_array.bit_size(secret_bytes) == 256 {
    False -> Error(types.CryptoFailure("insufficient_client_secret_entropy"))
    True -> {
      let raw_secret =
        "kcs1." <> bit_array.base64_url_encode(secret_bytes, False)
      let raw_bytes = <<raw_secret:utf8>>
      let primary_hash = deps.crypto.client_secret_hash(client_id, raw_bytes)
      let previous_hashes =
        deps.crypto.client_secret_previous_hashes(client_id, raw_bytes)
      Ok(#(raw_secret, primary_hash, [primary_hash, ..previous_hashes]))
    }
  }
}

/// Cancels an in-progress client secret rotation while the previous secret is still valid (R-17).
pub fn cancel_client_secret_rotation(
  deps: Deps,
  client_id: ClientId,
) -> Result(Nil, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use client <- result.try(types.require_client_for_update(repos, client_id))
    use updated <- result.try(
      kukuri_client.cancel_client_secret_rotation(client, now)
      |> result.map_error(types.ClientPolicy),
    )
    repos.update_client(updated) |> result.map_error(types.Storage)
  })
}

pub fn complete_client_secret_rotation(
  deps: Deps,
  client_id: ClientId,
) -> Result(Nil, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  types.with_tx(deps, fn(repos) {
    use client <- result.try(types.require_client_for_update(repos, client_id))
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
  types.with_session_termination_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use session <- result.try(types.require_present(
      repos.get_session(session_id),
      "session",
    ))
    use pending <- result.try(
      kukuri_session.terminate(session, now, reason)
      |> result.map_error(types.Session),
    )
    use #(term_receipt, jobs, Nil) <- result.try({
      use <- types.with_terminated_session(repos, pending)
      use grant_receipt <- result.try(types.revoke_session_grants_and_tokens(
        repos,
        session_id,
        now,
      ))
      Ok(#(grant_receipt, Nil))
    })
    Ok(#(term_receipt, jobs))
  })
}

/// Sweeps expired `Active` sessions (R-20): terminates them with `IdleExpired` or
/// `AbsoluteExpired`, cascades revocation to session-bound grants and refresh
/// tokens, and enqueues Back-Channel Logout jobs in deterministic DAG order.
pub fn sweep_expired_sessions(
  deps: Deps,
  limit: Int,
) -> Result(ExpiredSessionSweepStats, UsecaseError) {
  case limit <= 0 {
    True ->
      Ok(ExpiredSessionSweepStats(
        sessions_expired: 0,
        grants_revoked: 0,
        bcl_jobs_enqueued: 0,
      ))
    False -> sweep_expired_sessions_loop(deps, limit, 0, 0, 0)
  }
}

fn sweep_expired_sessions_loop(
  deps: Deps,
  remaining: Int,
  acc_sessions: Int,
  acc_grants: Int,
  acc_bcl: Int,
) -> Result(ExpiredSessionSweepStats, UsecaseError) {
  case remaining <= 0 {
    True ->
      Ok(ExpiredSessionSweepStats(
        sessions_expired: acc_sessions,
        grants_revoked: acc_grants,
        bcl_jobs_enqueued: acc_bcl,
      ))
    False -> {
      use step <- result.try(
        types.with_optional_session_termination_tx(deps, fn(repos) {
          let now = deps.clock.now()
          use candidates <- result.try(
            repos.list_expired_active_sessions(now, 1)
            |> result.map_error(types.Storage),
          )
          case candidates {
            [] -> Ok(types.NoActiveSessionToTerminateTx(None))
            [sess, ..] ->
              case kukuri_session.expire_if_due(sess, now) {
                None -> Ok(types.NoActiveSessionToTerminateTx(None))
                Some(pending) -> {
                  let sid =
                    kukuri_session.pending_termination_session_id(pending)
                  use #(term_receipt, jobs, grants_revoked) <- result.try({
                    use <- types.with_terminated_session(repos, pending)
                    use grants <- result.try(
                      repos.list_grants_by_session(sid)
                      |> result.map_error(types.Storage),
                    )
                    types.revoke_grants_and_tokens(
                      repos,
                      grants,
                      now,
                      grant.SessionTerminated,
                    )
                  })
                  Ok(types.SessionTerminatedTx(
                    receipt: term_receipt,
                    value: Some(#(grants_revoked, list.length(jobs))),
                  ))
                }
              }
          }
        }),
      )
      case step {
        None ->
          Ok(ExpiredSessionSweepStats(
            sessions_expired: acc_sessions,
            grants_revoked: acc_grants,
            bcl_jobs_enqueued: acc_bcl,
          ))
        Some(#(grants_revoked, bcl_count)) ->
          sweep_expired_sessions_loop(
            deps,
            remaining - 1,
            acc_sessions + 1,
            acc_grants + grants_revoked,
            acc_bcl + bcl_count,
          )
      }
    }
  }
}

pub fn list_bcl_jobs(
  deps: Deps,
) -> Result(List(BackChannelLogoutJob), UsecaseError) {
  types.with_read_tx(deps, fn(repos) {
    repos.list_bcl_jobs()
    |> result.map(fn(records) { list.map(records, fn(r) { r.job }) })
    |> result.map_error(types.Storage)
  })
}

pub fn list_bcl_outbox(
  deps: Deps,
) -> Result(List(BclOutboxRecord), UsecaseError) {
  types.with_read_tx(deps, fn(repos) {
    repos.list_bcl_jobs() |> result.map_error(types.Storage)
  })
}

pub fn list_due_bcl_jobs(
  deps: Deps,
  limit: Int,
) -> Result(List(BclOutboxRecord), UsecaseError) {
  case limit <= 0 {
    True -> Ok([])
    False ->
      types.with_read_tx(deps, fn(repos) {
        let now = deps.clock.now()
        repos.list_due_bcl_jobs(now, limit) |> result.map_error(types.Storage)
      })
  }
}

/// Atomically leases up to `limit` due Back-Channel Logout jobs for `lease_seconds`.
pub fn claim_due_bcl_jobs(
  deps: Deps,
  lease_seconds: Int,
  limit: Int,
) -> Result(List(BclOutboxRecord), UsecaseError) {
  use _ <- result.try(case lease_seconds > 0 {
    True -> Ok(Nil)
    False ->
      Error(
        types.InvalidConfig(types.NonPositiveTtl(
          "bcl_lease_seconds",
          lease_seconds,
        )),
      )
  })
  case limit <= 0 {
    True -> Ok([])
    False ->
      types.with_tx(deps, fn(repos) {
        let now = deps.clock.now()
        use lease_until <- result.try(
          mikoshi_kernel.timestamp_add_seconds(now, lease_seconds)
          |> result.map_error(types.Kernel),
        )
        repos.claim_due_bcl_jobs(now, lease_until, limit)
        |> result.map_error(types.Storage)
      })
  }
}

/// Mints a signed OIDC Back-Channel Logout 1.0 Token (`typ: "logout+jwt"`) for `job`.
pub fn mint_backchannel_logout_token(
  deps: Deps,
  job: BackChannelLogoutJob,
) -> Result(String, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let jti = "jti-" <> deps.crypto.random_token()
  use #(now, active_id, active_public_key, wrapped) <- result.try(
    types.with_read_tx(deps, fn(repos) {
      let now = deps.clock.now()
      use ring <- result.try(types.require_present(
        repos.get_keyring(),
        "keyring",
      ))
      use active <- result.try(
        kukuri_keyring.signing_key(ring) |> result.map_error(types.Keyring),
      )
      use wrapped <- result.try(types.require_present(
        repos.get_private_key(active.id),
        "private_key",
      ))
      Ok(#(now, active.id, active.public_key, wrapped))
    }),
  )
  use priv <- result.try(
    deps.key_protector.unwrap_private_key(active_id, wrapped)
    |> result.map_error(types.CryptoFailure),
  )
  use exp <- result.try(
    mikoshi_kernel.timestamp_add_seconds(
      now,
      deps.config.logout_token_ttl_seconds,
    )
    |> result.map_error(types.Kernel),
  )
  let logout_claims =
    claims.LogoutTokenClaims(
      iss: deps.config.issuer,
      sub: Some(job.subject),
      aud: job.client_id,
      iat: now,
      exp: exp,
      jti: jti,
      sid: Some(kukuri_session.oidc_sid_to_string(job.oidc_sid)),
    )
  use claim_map <- result.try(
    claims.build_logout_token_claims(logout_claims)
    |> result.map_error(types.Claim),
  )
  deps.crypto.sign_rs256_jws(
    active_id,
    active_public_key,
    claims.LogoutTokenJwt,
    priv,
    claim_map,
  )
  |> result.map_error(types.CryptoFailure)
}

pub fn complete_bcl_job(
  deps: Deps,
  session_id: SessionId,
  client_id: ClientId,
) -> Result(Nil, UsecaseError) {
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    repos.complete_bcl_job(session_id, client_id, None, now)
    |> result.map_error(types.Storage)
  })
}

/// Completes a leased Back-Channel Logout job using its monotonic fencing `lease_token`.
pub fn complete_leased_bcl_job(
  deps: Deps,
  session_id: SessionId,
  client_id: ClientId,
  lease_token: Int,
) -> Result(Nil, UsecaseError) {
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    repos.complete_bcl_job(session_id, client_id, Some(lease_token), now)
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
  do_retry_bcl_job(
    deps,
    session_id,
    client_id,
    None,
    backoff_seconds,
    error_message,
  )
}

/// Schedules a retry for a leased Back-Channel Logout job using its monotonic fencing `lease_token`.
pub fn retry_leased_bcl_job(
  deps: Deps,
  session_id: SessionId,
  client_id: ClientId,
  lease_token: Int,
  backoff_seconds: Int,
  error_message: String,
) -> Result(Nil, UsecaseError) {
  do_retry_bcl_job(
    deps,
    session_id,
    client_id,
    Some(lease_token),
    backoff_seconds,
    error_message,
  )
}

const max_bcl_error_bytes = 512

fn sanitize_bcl_error(raw: String) -> String {
  let cleaned =
    string.to_utf_codepoints(raw)
    |> list.filter_map(fn(cp) {
      let code = string.utf_codepoint_to_int(cp)
      case code {
        0x09 | 0x0A | 0x0D -> Ok(" ")
        c if c <= 0x1F || c == 0x7F || { c >= 0x80 && c <= 0x9F } -> Error(Nil)
        _ -> Ok(string.from_utf_codepoints([cp]))
      }
    })
    |> string.join("")
    |> string.trim
  let truncated = truncate_utf8_bytes(cleaned, max_bcl_error_bytes)
  case truncated {
    "" -> "bcl_delivery_failed"
    other -> other
  }
}

fn truncate_utf8_bytes(value: String, max_bytes: Int) -> String {
  case bit_array.byte_size(<<value:utf8>>) <= max_bytes {
    True -> value
    False ->
      string.to_graphemes(value)
      |> take_graphemes_within_bytes(max_bytes, 0, [])
      |> list.reverse
      |> string.join("")
  }
}

fn take_graphemes_within_bytes(
  graphemes: List(String),
  max_bytes: Int,
  used: Int,
  acc: List(String),
) -> List(String) {
  case graphemes {
    [] -> acc
    [g, ..rest] -> {
      let g_bytes = bit_array.byte_size(<<g:utf8>>)
      case used + g_bytes <= max_bytes {
        True ->
          take_graphemes_within_bytes(rest, max_bytes, used + g_bytes, [
            g,
            ..acc
          ])
        False -> acc
      }
    }
  }
}

fn do_retry_bcl_job(
  deps: Deps,
  session_id: SessionId,
  client_id: ClientId,
  expected_lease_token: Option(Int),
  backoff_seconds: Int,
  error_message: String,
) -> Result(Nil, UsecaseError) {
  let safe_error = sanitize_bcl_error(error_message)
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
    repos.retry_bcl_job(
      session_id,
      client_id,
      expected_lease_token,
      retry_at,
      safe_error,
    )
    |> result.map_error(types.Storage)
  })
}

/// Marks a pending Back-Channel Logout job as terminally failed (dead-letter).
pub fn fail_bcl_job(
  deps: Deps,
  session_id: SessionId,
  client_id: ClientId,
  error_message: String,
) -> Result(Nil, UsecaseError) {
  do_fail_bcl_job(deps, session_id, client_id, None, error_message, True)
}

/// Marks a leased Back-Channel Logout job as terminally failed using its
/// monotonic fencing `lease_token`, incrementing `attempts` for the failed try.
pub fn fail_leased_bcl_job(
  deps: Deps,
  session_id: SessionId,
  client_id: ClientId,
  lease_token: Int,
  error_message: String,
) -> Result(Nil, UsecaseError) {
  do_fail_bcl_job(
    deps,
    session_id,
    client_id,
    Some(lease_token),
    error_message,
    True,
  )
}

/// Dead-letters an already-exhausted leased Back-Channel Logout job without
/// incrementing `attempts` (used after a crashed lease was already counted on reclaim).
pub fn abandon_leased_bcl_job(
  deps: Deps,
  session_id: SessionId,
  client_id: ClientId,
  lease_token: Int,
  error_message: String,
) -> Result(Nil, UsecaseError) {
  do_fail_bcl_job(
    deps,
    session_id,
    client_id,
    Some(lease_token),
    error_message,
    False,
  )
}

fn do_fail_bcl_job(
  deps: Deps,
  session_id: SessionId,
  client_id: ClientId,
  expected_lease_token: Option(Int),
  error_message: String,
  count_attempt: Bool,
) -> Result(Nil, UsecaseError) {
  let safe_error = sanitize_bcl_error(error_message)
  types.with_tx(deps, fn(repos) {
    let now = deps.clock.now()
    repos.fail_bcl_job(
      session_id,
      client_id,
      expected_lease_token,
      now,
      safe_error,
      count_attempt,
    )
    |> result.map_error(types.Storage)
  })
}

/// Verifies operational readiness in a single read-only transaction: config is
/// valid, storage is reachable, keyring has an active signing key, and its
/// wrapped private key is present.
pub fn check_readiness(deps: Deps) -> Result(KeyId, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  types.with_read_tx(deps, fn(repos) {
    use ring <- result.try(types.require_present(repos.get_keyring(), "keyring"))
    use active <- result.try(
      kukuri_keyring.signing_key(ring) |> result.map_error(types.Keyring),
    )
    use _wrapped <- result.try(types.require_present(
      repos.get_private_key(active.id),
      "private_key",
    ))
    Ok(active.id)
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

fn reject_duplicate_secret_hashes(
  deps: Deps,
  client: Client,
  candidate_hashes: List(TokenHash),
) -> Result(Nil, UsecaseError) {
  case kukuri_client.client_profile(client) {
    kukuri_client.PublicClient -> Ok(Nil)
    kukuri_client.ConfidentialClient(secrets:) -> {
      let existing_hashes = kukuri_client.secret_hashes(secrets)
      let duplicated =
        list.fold(candidate_hashes, False, fn(acc_outer, candidate) {
          let row_match =
            list.fold(existing_hashes, False, fn(acc_inner, existing) {
              let eq = deps.crypto.hash_equal(existing, candidate)
              acc_inner || eq
            })
          acc_outer || row_match
        })
      case duplicated {
        True -> Error(types.ClientPolicy(kukuri_client.DuplicateSecretHash))
        False -> Ok(Nil)
      }
    }
  }
}

/// Deletes stored consent for `(subject, client_id)` and revokes all active
/// grants and their refresh tokens for that pair (R-22).
/// DAG order: `Consent -> Grant -> RefreshToken`.
pub fn revoke_consent(
  deps: Deps,
  subject: Subject,
  client_id: ClientId,
  reason: grant.GrantRevocationReason,
) -> Result(Int, UsecaseError) {
  types.with_grant_revocation_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use _ <- result.try(
      repos.delete_consent(subject, client_id)
      |> result.map_error(types.Storage),
    )
    use grants <- result.try(
      repos.list_grants_by_subject_and_client(subject, client_id)
      |> result.map_error(types.Storage),
    )
    types.revoke_grants_and_tokens(repos, grants, now, reason)
  })
}

/// Withdraws a subject by terminating all active sessions, deleting all stored
/// consents, revoking all active grants and refresh tokens, and enqueueing BCL
/// jobs atomically (R-22).
/// DAG order: `Session -> Consent -> Grant -> RefreshToken -> BclOutbox`.
pub fn withdraw_subject(
  deps: Deps,
  subject: Subject,
  session_reason: TerminationReason,
  grant_reason: grant.GrantRevocationReason,
) -> Result(SubjectWithdrawalStats, UsecaseError) {
  types.with_session_termination_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use sessions <- result.try(
      repos.list_sessions_by_subject(subject) |> result.map_error(types.Storage),
    )
    use pendings_rev <- result.try(
      list.try_fold(sessions, [], fn(acc, sess) {
        case kukuri_session.session_status(sess) {
          kukuri_session.Terminated(..) -> Ok(acc)
          kukuri_session.Active -> {
            use pending <- result.try(
              kukuri_session.terminate(sess, now, session_reason)
              |> result.map_error(types.Session),
            )
            Ok([pending, ..acc])
          }
        }
      }),
    )
    let pendings = list.reverse(pendings_rev)
    use #(term_receipt, all_jobs, #(consents_deleted, grants_revoked)) <- result.try(
      {
        use <- types.with_terminated_sessions(repos, pendings)
        use consents_deleted <- result.try(
          repos.delete_consents_by_subject(subject)
          |> result.map_error(types.Storage),
        )
        use grants <- result.try(
          repos.list_grants_by_subject(subject)
          |> result.map_error(types.Storage),
        )
        use #(grant_receipt, grants_revoked) <- result.try(
          types.revoke_grants_and_tokens(repos, grants, now, grant_reason),
        )
        Ok(#(grant_receipt, #(consents_deleted, grants_revoked)))
      },
    )
    Ok(#(
      term_receipt,
      SubjectWithdrawalStats(
        consents_deleted: consents_deleted,
        grants_revoked: grants_revoked,
        sessions_terminated: list.length(pendings),
        bcl_jobs_enqueued: list.length(all_jobs),
      ),
    ))
  })
}
