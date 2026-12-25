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

fn bcl_uri(raw: String) -> mikoshi_kernel.BackChannelLogoutUri {
  let assert Ok(u) = mikoshi_kernel.new_backchannel_logout_uri(raw)
  u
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

  let assert Ok(conf) =
    kukuri_client.new_client(
      id: client_id("conf-1"),
      redirect_uris: [cb, native_cb, loopback_reg],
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
  assert kukuri_client.validate_requested_scopes(conf, [
      "openid",
      "offline_access",
    ])
    == Ok(Nil)
  assert kukuri_client.client_backchannel_logout_uri(conf) == Some(bcl)

  let assert Ok(pub_client) =
    kukuri_client.new_client(
      id: client_id("pub-1"),
      redirect_uris: [cb],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )

  assert !kukuri_client.requires_par(pub_client)
  assert kukuri_client.requires_pkce_s256(pub_client)
  assert kukuri_client.validate_requested_scopes(pub_client, ["openid", "api"])
    == Ok(Nil)
  assert kukuri_client.validate_requested_scopes(pub_client, [
      "openid",
      "offline_access",
    ])
    == Error(kukuri_client.OfflineAccessNotAllowedForPublicClient)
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
  assert kukuri_client.begin_secret_rotation(secrets, s1, ts(150))
    == Error(kukuri_client.DuplicateSecretId("s1"))

  // Transition to RotatingSecrets (2 secrets, warning flag on).
  let assert Ok(rotating) =
    kukuri_client.begin_secret_rotation(secrets, s2, ts(250))
  assert kukuri_client.is_secret_rotation_warning(rotating)
  assert kukuri_client.secret_hashes(rotating) == [hash(2), hash(1)]
  assert kukuri_client.current_secret(rotating) == s2
  assert kukuri_client.previous_secret(rotating) == Some(s1)

  // Adding a 3rd secret while already rotating is rejected.
  assert kukuri_client.begin_secret_rotation(rotating, s3, ts(350))
    == Error(kukuri_client.SecretRotationAlreadyInProgress)

  // Complete rotation drops previous secret and clears warning.
  let assert Ok(after) = kukuri_client.complete_secret_rotation(rotating)
  assert !kukuri_client.is_secret_rotation_warning(after)
  assert kukuri_client.secret_hashes(after) == [hash(2)]
  assert kukuri_client.previous_secret(after) == None
}

pub fn client_rotation_helpers_and_validation_test() {
  let assert Ok(s1) = kukuri_client.new_client_secret("s1", hash(1), ts(100))
  let assert Ok(s2) = kukuri_client.new_client_secret("s2", hash(2), ts(200))
  let cb = cb_uri("https://app.example.com/callback")

  assert kukuri_client.new_client_secret("  ", hash(1), ts(100))
    == Error(kukuri_client.EmptySecretId)
  assert kukuri_client.new_client(
      id: client_id("c1"),
      redirect_uris: [],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
    == Error(kukuri_client.EmptyRedirectUris)

  let assert Ok(conf) =
    kukuri_client.new_client(
      id: client_id("conf-1"),
      redirect_uris: [cb],
      profile: kukuri_client.ConfidentialClient(kukuri_client.new_single_secret(
        s1,
      )),
      backchannel_logout_uri: None,
    )
  assert !kukuri_client.has_rotation_warning(conf)
  let assert Ok(conf_rot) =
    kukuri_client.start_client_secret_rotation(conf, s2, ts(210))
  assert kukuri_client.has_rotation_warning(conf_rot)
  let assert Ok(conf_done) =
    kukuri_client.finish_client_secret_rotation(conf_rot)
  assert !kukuri_client.has_rotation_warning(conf_done)

  let assert Ok(pub_client) =
    kukuri_client.new_client(
      id: client_id("pub-1"),
      redirect_uris: [cb],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
  assert kukuri_client.start_client_secret_rotation(pub_client, s2, ts(210))
    == Error(kukuri_client.ClientIsNotConfidential(client_id("pub-1")))

  // Hydration validation.
  assert kukuri_client.client_secrets_from_stored(s1, Some(s1), Some(ts(200)))
    == Error(kukuri_client.DuplicateSecretId("s1"))
  assert kukuri_client.client_secrets_from_stored(s1, Some(s2), None)
    == Error(kukuri_client.InvalidSecretCount(2))
  assert kukuri_client.client_secrets_from_stored(s1, None, Some(ts(200)))
    == Error(kukuri_client.SecretRotationNotInProgress)
  let assert Ok(hydrated) =
    kukuri_client.client_secrets_from_stored(s2, Some(s1), Some(ts(200)))
  assert kukuri_client.is_secret_rotation_warning(hydrated)
}
