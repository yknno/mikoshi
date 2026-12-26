import gleam/option.{None, Some}
import gleeunit
import kukuri_client
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

fn client_id(raw: String) -> mikoshi_kernel.ClientId {
  let assert Ok(id) = mikoshi_kernel.new_client_id(raw)
  id
}

fn cb_uri(raw: String) -> mikoshi_kernel.RedirectUri {
  let assert Ok(u) = mikoshi_kernel.new_redirect_uri(raw)
  u
}

fn res_uri(raw: String) -> mikoshi_kernel.ResourceUri {
  let assert Ok(u) = mikoshi_kernel.new_resource_uri(raw)
  u
}

fn bcl_uri(raw: String) -> mikoshi_kernel.BackChannelLogoutUri {
  let assert Ok(u) = mikoshi_kernel.new_backchannel_logout_uri(raw)
  u
}

fn scope(raw: String) -> mikoshi_kernel.Scope {
  let assert Ok(s) = mikoshi_kernel.new_scope(raw)
  s
}

fn ts(seconds: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(seconds)
  t
}

fn hash(byte: Int) -> mikoshi_kernel.TokenHash {
  let assert Ok(h) =
    mikoshi_kernel.token_hash_from_bytes(<<
      byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte,
      byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte, byte,
      byte, byte, byte, byte, byte, byte, byte, byte,
    >>)
  h
}

pub fn confidential_and_public_client_policies_test() {
  let assert Ok(s1) = kukuri_client.new_client_secret("s1", hash(1), ts(100))
  let cb = cb_uri("https://app.example.com/callback")
  let native_cb = cb_uri("com.example.app:/oauth/cb")
  let loopback_reg = cb_uri("http://127.0.0.1/cb")
  let loopback_dyn = cb_uri("http://127.0.0.1:49152/cb")
  let bcl = bcl_uri("https://app.example.com/backchannel-logout")
  let api_a = res_uri("https://api-a.example.com")
  let api_b = res_uri("https://api-b.example.com")

  let assert Ok(conf) =
    kukuri_client.new_client(
      id: client_id("conf-1"),
      redirect_uris: [cb, native_cb, loopback_reg],
      allowed_scopes: [
        scope("openid"),
        scope("offline_access"),
        scope("api"),
        scope("openid"),
      ],
      allowed_resources: [res_uri("https://z.example.com"), api_a, api_a],
      profile: kukuri_client.ConfidentialClient(kukuri_client.new_single_secret(
        s1,
      )),
      backchannel_logout_uri: Some(bcl),
    )

  assert kukuri_client.requires_par(conf)
  assert kukuri_client.requires_pkce_s256(conf)
  assert kukuri_client.is_allowed_redirect_uri(conf, cb)
  assert kukuri_client.is_allowed_redirect_uri(conf, native_cb)
  assert kukuri_client.is_allowed_redirect_uri(conf, loopback_dyn)
  assert !kukuri_client.is_allowed_redirect_uri(
    conf,
    cb_uri("https://evil.example.com/cb"),
  )
  assert kukuri_client.client_allowed_scopes(conf)
    == [scope("api"), scope("offline_access"), scope("openid")]
  assert kukuri_client.client_allowed_resources(conf)
    == [api_a, res_uri("https://z.example.com")]
  assert kukuri_client.validate_requested_scopes(conf, [
      scope("openid"),
      scope("offline_access"),
    ])
    == Ok(Nil)
  assert kukuri_client.validate_requested_scopes(conf, [
      scope("openid"),
      scope("admin:all"),
    ])
    == Error(kukuri_client.ScopeNotAllowed(scope("admin:all")))
  assert kukuri_client.validate_requested_resources(conf, [api_a]) == Ok(Nil)
  assert kukuri_client.validate_requested_resources(conf, [api_b])
    == Error(kukuri_client.ResourceNotAllowed(api_b))
  assert kukuri_client.client_backchannel_logout_uri(conf) == Some(bcl)

  // Public client cannot register offline_access in allowed_scopes.
  assert kukuri_client.new_client(
      id: client_id("pub-offline"),
      redirect_uris: [cb],
      allowed_scopes: [scope("openid"), scope("offline_access")],
      allowed_resources: [],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
    == Error(kukuri_client.OfflineAccessNotAllowedForPublicClient)

  let assert Ok(pub_client) =
    kukuri_client.new_client(
      id: client_id("pub-1"),
      redirect_uris: [cb],
      allowed_scopes: [scope("openid"), scope("api")],
      allowed_resources: [api_a],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )

  assert !kukuri_client.requires_par(pub_client)
  assert kukuri_client.requires_pkce_s256(pub_client)
  assert kukuri_client.validate_requested_scopes(pub_client, [
      scope("openid"),
      scope("api"),
    ])
    == Ok(Nil)
  assert kukuri_client.validate_requested_scopes(pub_client, [
      scope("openid"),
      scope("offline_access"),
    ])
    == Error(kukuri_client.OfflineAccessNotAllowedForPublicClient)
  assert kukuri_client.validate_requested_scopes(pub_client, [scope("other")])
    == Error(kukuri_client.ScopeNotAllowed(scope("other")))
  assert kukuri_client.validate_requested_resources(pub_client, [api_b])
    == Error(kukuri_client.ResourceNotAllowed(api_b))
}

pub fn secret_rotation_prevents_zero_and_three_secrets_test() {
  let assert Ok(s1) = kukuri_client.new_client_secret("s1", hash(1), ts(100))
  let assert Ok(s2) = kukuri_client.new_client_secret("s2", hash(2), ts(200))
  let assert Ok(s3) = kukuri_client.new_client_secret("s3", hash(3), ts(300))

  let secrets = kukuri_client.new_single_secret(s1)
  assert !kukuri_client.is_secret_rotation_warning(secrets)
  assert kukuri_client.secret_hashes(secrets) == [hash(1)]
  assert kukuri_client.remove_previous_secret(secrets)
    == Error(kukuri_client.CannotRemoveLastSecret)
  assert kukuri_client.complete_secret_rotation(secrets)
    == Error(kukuri_client.SecretRotationNotInProgress)
  assert kukuri_client.begin_secret_rotation(secrets, s1, ts(150), 3600)
    == Error(kukuri_client.DuplicateSecretId("s1"))
  let assert Ok(s_dup_hash) =
    kukuri_client.new_client_secret("s-dup-hash", hash(1), ts(150))
  assert kukuri_client.begin_secret_rotation(secrets, s_dup_hash, ts(150), 3600)
    == Error(kukuri_client.DuplicateSecretHash)
  assert kukuri_client.begin_secret_rotation(secrets, s2, ts(250), 0)
    == Error(kukuri_client.InvalidRotationWindow)

  // Transition to RotatingSecrets (2 secrets, warning flag on, bounded expiry).
  let assert Ok(rotating) =
    kukuri_client.begin_secret_rotation(secrets, s2, ts(250), 3600)
  assert kukuri_client.is_secret_rotation_warning(rotating)
  assert kukuri_client.secret_hashes(rotating) == [hash(2), hash(1)]
  assert kukuri_client.active_secret_hashes(rotating, ts(3849))
    == [hash(2), hash(1)]
  assert kukuri_client.active_secret_hashes(rotating, ts(3850)) == [hash(2)]
  assert kukuri_client.secret_rotation_expires_at(rotating) == Some(ts(3850))
  assert kukuri_client.current_secret(rotating) == s2
  assert kukuri_client.previous_secret(rotating) == Some(s1)

  // Adding a 3rd secret while already rotating is rejected.
  assert kukuri_client.begin_secret_rotation(rotating, s3, ts(350), 3600)
    == Error(kukuri_client.SecretRotationAlreadyInProgress)

  // Cancel rotation before expiry restores previous secret; after expiry it fails.
  assert kukuri_client.cancel_secret_rotation(rotating, ts(3850))
    == Error(kukuri_client.PreviousSecretExpired)
  let assert Ok(cancelled) =
    kukuri_client.cancel_secret_rotation(rotating, ts(3849))
  assert kukuri_client.current_secret(cancelled) == s1
  assert !kukuri_client.is_secret_rotation_warning(cancelled)

  // Complete rotation drops previous secret and clears warning.
  let assert Ok(after) = kukuri_client.complete_secret_rotation(rotating)
  assert !kukuri_client.is_secret_rotation_warning(after)
  assert kukuri_client.secret_hashes(after) == [hash(2)]
  assert kukuri_client.previous_secret(after) == None
  assert kukuri_client.secret_rotation_expires_at(after) == None
}

pub fn client_rotation_helpers_and_validation_test() {
  let assert Ok(s1) = kukuri_client.new_client_secret("s1", hash(1), ts(100))
  let assert Ok(s2) = kukuri_client.new_client_secret("s2", hash(2), ts(200))
  let assert Ok(s3) = kukuri_client.new_client_secret("s3", hash(3), ts(300))
  let cb = cb_uri("https://app.example.com/callback")

  assert kukuri_client.new_client_secret("  ", hash(1), ts(100))
    == Error(kukuri_client.EmptySecretId)
  assert kukuri_client.new_client(
      id: client_id("c1"),
      redirect_uris: [],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
    == Error(kukuri_client.EmptyRedirectUris)
  assert kukuri_client.new_client(
      id: client_id("c1"),
      redirect_uris: [cb],
      allowed_scopes: [],
      allowed_resources: [],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
    == Error(kukuri_client.EmptyAllowedScopes)

  let assert Ok(conf) =
    kukuri_client.new_client(
      id: client_id("conf-1"),
      redirect_uris: [cb],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      profile: kukuri_client.ConfidentialClient(kukuri_client.new_single_secret(
        s1,
      )),
      backchannel_logout_uri: None,
    )
  assert !kukuri_client.has_rotation_warning(conf)
  let assert Ok(conf_rot) =
    kukuri_client.start_client_secret_rotation(conf, s2, ts(210), 600)
  assert kukuri_client.has_rotation_warning(conf_rot)
  let assert Ok(conf_cancelled) =
    kukuri_client.cancel_client_secret_rotation(conf_rot, ts(809))
  assert !kukuri_client.has_rotation_warning(conf_cancelled)
  let assert Ok(conf_immediate) =
    kukuri_client.replace_client_secret_immediately(conf_rot, s3)
  assert !kukuri_client.has_rotation_warning(conf_immediate)
  let assert Ok(s3_dup_hash) =
    kukuri_client.new_client_secret("s4", hash(3), ts(310))
  assert kukuri_client.replace_client_secret_immediately(
      conf_immediate,
      s3_dup_hash,
    )
    == Error(kukuri_client.DuplicateSecretHash)
  let assert Ok(conf_done) =
    kukuri_client.finish_client_secret_rotation(conf_rot)
  assert !kukuri_client.has_rotation_warning(conf_done)

  let assert Ok(pub_client) =
    kukuri_client.new_client(
      id: client_id("pub-1"),
      redirect_uris: [cb],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
  assert kukuri_client.start_client_secret_rotation(
      pub_client,
      s2,
      ts(210),
      600,
    )
    == Error(kukuri_client.ClientIsNotConfidential(client_id("pub-1")))

  // Hydration validation.
  assert kukuri_client.client_secrets_from_stored(
      s1,
      Some(s1),
      Some(ts(200)),
      Some(ts(800)),
    )
    == Error(kukuri_client.DuplicateSecretId("s1"))
  let assert Ok(s_same_hash) =
    kukuri_client.new_client_secret("s-same", hash(1), ts(200))
  assert kukuri_client.client_secrets_from_stored(
      s1,
      Some(s_same_hash),
      Some(ts(200)),
      Some(ts(800)),
    )
    == Error(kukuri_client.DuplicateSecretHash)
  assert kukuri_client.client_secrets_from_stored(
      s1,
      Some(s2),
      Some(ts(200)),
      Some(ts(200)),
    )
    == Error(kukuri_client.InvalidRotationWindow)
  assert kukuri_client.client_secrets_from_stored(s1, Some(s2), None, None)
    == Error(kukuri_client.InvalidSecretCount(2))
  assert kukuri_client.client_secrets_from_stored(
      s1,
      Some(s2),
      Some(ts(200)),
      None,
    )
    == Error(kukuri_client.InvalidRotationWindow)
  assert kukuri_client.client_secrets_from_stored(
      s1,
      Some(s2),
      None,
      Some(ts(800)),
    )
    == Error(kukuri_client.InvalidRotationWindow)
  assert kukuri_client.client_secrets_from_stored(s1, None, Some(ts(200)), None)
    == Error(kukuri_client.SecretRotationNotInProgress)
  assert kukuri_client.cancel_secret_rotation(
      kukuri_client.new_single_secret(s1),
      ts(200),
    )
    == Error(kukuri_client.SecretRotationNotInProgress)
  assert kukuri_client.cancel_client_secret_rotation(conf, ts(200))
    == Error(kukuri_client.SecretRotationNotInProgress)
  let assert Ok(hydrated) =
    kukuri_client.client_secrets_from_stored(
      s2,
      Some(s1),
      Some(ts(200)),
      Some(ts(800)),
    )
  assert kukuri_client.is_secret_rotation_warning(hydrated)
  assert kukuri_client.secret_rotation_started_at(hydrated) == Some(ts(200))
  assert kukuri_client.secret_rotation_expires_at(hydrated) == Some(ts(800))
  assert kukuri_client.secret_rotation_started_at(
      kukuri_client.new_single_secret(s1),
    )
    == None

  // Full Client round-trip hydration for PublicClient, SingleSecret, and RotatingSecrets.
  let assert Ok(pub_hydrated) =
    kukuri_client.client_from_stored(
      id: kukuri_client.client_id(pub_client),
      redirect_uris: kukuri_client.client_redirect_uris(pub_client),
      allowed_scopes: kukuri_client.client_allowed_scopes(pub_client),
      allowed_resources: kukuri_client.client_allowed_resources(pub_client),
      profile: kukuri_client.client_profile(pub_client),
      backchannel_logout_uri: kukuri_client.client_backchannel_logout_uri(
        pub_client,
      ),
    )
  assert pub_hydrated == pub_client

  let assert Ok(conf_single_hydrated) =
    kukuri_client.client_from_stored(
      id: kukuri_client.client_id(conf),
      redirect_uris: kukuri_client.client_redirect_uris(conf),
      allowed_scopes: kukuri_client.client_allowed_scopes(conf),
      allowed_resources: kukuri_client.client_allowed_resources(conf),
      profile: kukuri_client.client_profile(conf),
      backchannel_logout_uri: kukuri_client.client_backchannel_logout_uri(conf),
    )
  assert conf_single_hydrated == conf

  let assert kukuri_client.ConfidentialClient(rot_secrets) =
    kukuri_client.client_profile(conf_rot)
  let assert Ok(rot_secrets_hydrated) =
    kukuri_client.client_secrets_from_stored(
      kukuri_client.current_secret(rot_secrets),
      kukuri_client.previous_secret(rot_secrets),
      kukuri_client.secret_rotation_started_at(rot_secrets),
      kukuri_client.secret_rotation_expires_at(rot_secrets),
    )
  let assert Ok(conf_rot_hydrated) =
    kukuri_client.client_from_stored(
      id: kukuri_client.client_id(conf_rot),
      redirect_uris: kukuri_client.client_redirect_uris(conf_rot),
      allowed_scopes: kukuri_client.client_allowed_scopes(conf_rot),
      allowed_resources: kukuri_client.client_allowed_resources(conf_rot),
      profile: kukuri_client.ConfidentialClient(rot_secrets_hydrated),
      backchannel_logout_uri: kukuri_client.client_backchannel_logout_uri(
        conf_rot,
      ),
    )
  assert conf_rot_hydrated == conf_rot
}

pub fn client_secret_opaque_accessors_and_validation_test() {
  let assert Ok(secret) =
    kukuri_client.new_client_secret("sec-1", hash(9), ts(500))
  assert kukuri_client.client_secret_id(secret) == "sec-1"
  assert kukuri_client.client_secret_hash(secret) == hash(9)
  assert kukuri_client.client_secret_created_at(secret) == ts(500)
  assert kukuri_client.new_client_secret("   ", hash(9), ts(500))
    == Error(kukuri_client.EmptySecretId)
  assert kukuri_client.new_client_secret("sec\n1", hash(9), ts(500))
    == Error(kukuri_client.InvalidSecretId)
  assert kukuri_client.new_client_secret("sec\t1", hash(9), ts(500))
    == Error(kukuri_client.InvalidSecretId)
  assert kukuri_client.new_client_secret("sec\u{7f}1", hash(9), ts(500))
    == Error(kukuri_client.InvalidSecretId)
  assert kukuri_client.new_client_secret("sec 1", hash(9), ts(500))
    == Error(kukuri_client.InvalidSecretId)
  let id_128 =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    <> "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  let assert Ok(_) = kukuri_client.new_client_secret(id_128, hash(9), ts(500))
  assert kukuri_client.new_client_secret(id_128 <> "c", hash(9), ts(500))
    == Error(kukuri_client.InvalidSecretId)
}
