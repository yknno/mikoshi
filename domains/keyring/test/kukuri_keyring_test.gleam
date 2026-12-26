import gleam/bit_array
import gleam/list
import gleam/option.{None, Some}
import gleeunit
import kukuri_keyring
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
}

fn unseal_deactivation(
  pending: kukuri_keyring.PendingKeyDeactivation,
  expected_kid: mikoshi_kernel.KeyId,
) -> kukuri_keyring.Keyring {
  assert kukuri_keyring.pending_deactivation_key_id(pending) == expected_kid
  let assert Ok(updated) =
    kukuri_keyring.fulfill_deactivation(
      pending,
      persist_keyring: fn(_) { Ok(Nil) },
      scrub_private_key: fn(scrubbed_id) {
        assert scrubbed_id == expected_kid
        Ok(Nil)
      },
    )
  updated
}

fn kid(raw: String) -> mikoshi_kernel.KeyId {
  let assert Ok(id) = mikoshi_kernel.new_key_id(raw)
  id
}

fn ts(seconds: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(seconds)
  t
}

fn jwk(suffix: String) -> kukuri_keyring.PublicKeyJwk {
  let suffix_bytes = <<suffix:utf8>>
  let pad_bits = { 255 - bit_array.byte_size(suffix_bytes) } * 8
  let mod_bytes = <<0x80, suffix_bytes:bits, 0:size(pad_bits)>>
  kukuri_keyring.RsaPublicKey(
    n: bit_array.base64_url_encode(mod_bytes, False),
    e: "AQAB",
  )
}

pub fn full_zero_downtime_rotation_and_jwks_expiry_test() {
  let k1 = kid("key-1")
  let k2 = kid("key-2")
  let t0 = ts(1000)
  let t1 = ts(1100)
  let t2 = ts(1200)
  let t3 = ts(1300)
  let retain_until = ts(2300)

  let assert Ok(ring) = kukuri_keyring.new(k1, jwk("1"), t0)
  let assert Ok(ring) = kukuri_keyring.add_publish_only(ring, k2, jwk("2"), t1)

  // PublishOnly key appears in JWKS, but k1 remains the signing key.
  let jwks_t1 = kukuri_keyring.public_jwks(ring, t1)
  assert list.map(jwks_t1, fn(e) { e.kid }) == [k1, k2]
  assert list.all(jwks_t1, fn(e) {
    e.kty == "RSA" && e.use_ == "sig" && e.alg == "RS256" && e.e == "AQAB"
  })
  let assert Ok(active) = kukuri_keyring.signing_key(ring)
  assert active.id == k1

  // Once promoted after warm-up, both are ActiveSigning and newest activated_at wins.
  assert kukuri_keyring.promote(ring, k2, ts(1109), 10)
    == Error(kukuri_keyring.KeyWarmupNotElapsed(
      key_id: k2,
      published_at: t1,
      earliest_activation_at: ts(1110),
      attempted_at: ts(1109),
    ))
  assert kukuri_keyring.promote(ring, k2, t2, 0)
    == Error(kukuri_keyring.InvalidKeyPolicySeconds(0))
  let assert Ok(ring) = kukuri_keyring.promote(ring, k2, t2, 10)
  let assert Ok(active) = kukuri_keyring.signing_key(ring)
  assert active.id == k2

  // Retire k1; retention below min_retain_seconds is rejected.
  assert kukuri_keyring.retire(ring, k1, t3, t3, 300)
    == Error(kukuri_keyring.InsufficientRetainWindow(
      retired_at: t3,
      retain_until: t3,
      min_retain_until: ts(1600),
    ))
  assert kukuri_keyring.retire(ring, k1, t3, ts(1599), 300)
    == Error(kukuri_keyring.InsufficientRetainWindow(
      retired_at: t3,
      retain_until: ts(1599),
      min_retain_until: ts(1600),
    ))
  assert kukuri_keyring.retire(ring, k1, t3, retain_until, 0)
    == Error(kukuri_keyring.InvalidKeyPolicySeconds(0))
  let assert Ok(retire_k1_pending) =
    kukuri_keyring.retire(ring, k1, t3, retain_until, 300)
  let ring = unseal_deactivation(retire_k1_pending, k1)
  assert list.map(kukuri_keyring.public_jwks(ring, ts(2299)), fn(e) { e.kid })
    == [k1, k2]
  assert list.map(kukuri_keyring.public_jwks(ring, retain_until), fn(e) {
      e.kid
    })
    == [k2]
}

pub fn signing_key_tie_breaks_by_key_id_when_activated_at_matches_test() {
  let ka = kid("key-a")
  let kb = kid("key-b")
  let t0 = ts(1000)

  let assert Ok(ring) = kukuri_keyring.new(ka, jwk("a"), t0)
  let assert Ok(ring) =
    kukuri_keyring.add_publish_only(ring, kb, jwk("b"), ts(990))
  let assert Ok(ring) = kukuri_keyring.promote(ring, kb, t0, 10)

  let assert Ok(active) = kukuri_keyring.signing_key(ring)
  assert active.id == kb
}

pub fn last_active_signing_key_cannot_be_retired_or_revoked_test() {
  let k1 = kid("key-1")
  let k2 = kid("key-2")
  let t0 = ts(1000)

  let assert Ok(ring) = kukuri_keyring.new(k1, jwk("1"), t0)
  assert kukuri_keyring.retire(ring, k1, ts(1100), ts(2000), 300)
    == Error(kukuri_keyring.LastActiveSigningKeyCannotBeRemoved(k1))
  assert kukuri_keyring.revoke_compromised(ring, k1, ts(1100), "leaked")
    == Error(kukuri_keyring.LastActiveSigningKeyCannotBeRemoved(k1))

  // Promote replacement first, then emergency revocation succeeds and drops k1 from JWKS immediately.
  let assert Ok(ring) = kukuri_keyring.add_publish_only(ring, k2, jwk("2"), t0)
  let assert Ok(ring) = kukuri_keyring.promote(ring, k2, ts(1050), 10)
  let assert Ok(revoke_k1_pending) =
    kukuri_keyring.revoke_compromised(ring, k1, ts(1100), "leaked")
  let ring = unseal_deactivation(revoke_k1_pending, k1)

  assert list.map(kukuri_keyring.public_jwks(ring, ts(1100)), fn(e) { e.kid })
    == [k2]
  let assert Ok(active) = kukuri_keyring.signing_key(ring)
  assert active.id == k2
  let assert Ok(k1_revoked) = kukuri_keyring.get_key(ring, k1)
  assert k1_revoked.status
    == kukuri_keyring.RevokedCompromised(
      published_at: t0,
      activated_at: Some(t0),
      retired_at: None,
      retain_until: None,
      revoked_at: ts(1100),
      reason: "leaked",
    )

  // Double revocation is rejected.
  assert kukuri_keyring.revoke_compromised(ring, k1, ts(1101), "again")
    == Error(kukuri_keyring.InvalidKeyTransition(
      key_id: k1,
      from: kukuri_keyring.RevokedCompromisedState,
      to: kukuri_keyring.RevokedCompromisedState,
    ))

  // Revoking PublishOnly and Retired keys succeeds, preserves prior timestamps, and hides them from JWKS immediately.
  let k3 = kid("key-3")
  let k4 = kid("key-4")
  let assert Ok(ring) =
    kukuri_keyring.add_publish_only(ring, k3, jwk("3"), ts(1100))
  let assert Ok(revoke_k3_pending) =
    kukuri_keyring.revoke_compromised(ring, k3, ts(1105), "compromised-pre")
  let ring = unseal_deactivation(revoke_k3_pending, k3)
  assert list.map(kukuri_keyring.public_jwks(ring, ts(1105)), fn(e) { e.kid })
    == [k2]
  let assert Ok(k3_revoked) = kukuri_keyring.get_key(ring, k3)
  assert k3_revoked.status
    == kukuri_keyring.RevokedCompromised(
      published_at: ts(1100),
      activated_at: None,
      retired_at: None,
      retain_until: None,
      revoked_at: ts(1105),
      reason: "compromised-pre",
    )

  let assert Ok(ring) =
    kukuri_keyring.add_publish_only(ring, k4, jwk("4"), ts(1110))
  let assert Ok(ring) = kukuri_keyring.promote(ring, k4, ts(1120), 10)
  let assert Ok(retire_k2_pending) =
    kukuri_keyring.retire(ring, k2, ts(1130), ts(2000), 300)
  let ring = unseal_deactivation(retire_k2_pending, k2)
  let assert Ok(revoke_k2_pending) =
    kukuri_keyring.revoke_compromised(ring, k2, ts(1140), "compromised-retired")
  let ring = unseal_deactivation(revoke_k2_pending, k2)
  assert list.map(kukuri_keyring.public_jwks(ring, ts(1140)), fn(e) { e.kid })
    == [k4]
  let assert Ok(k2_revoked) = kukuri_keyring.get_key(ring, k2)
  assert k2_revoked.status
    == kukuri_keyring.RevokedCompromised(
      published_at: t0,
      activated_at: Some(ts(1050)),
      retired_at: Some(ts(1130)),
      retain_until: Some(ts(2000)),
      revoked_at: ts(1140),
      reason: "compromised-retired",
    )

  // Round-trip hydration preserves all lifecycle history.
  let assert Ok(hydrated) =
    kukuri_keyring.from_stored(kukuri_keyring.to_records(ring))
  assert kukuri_keyring.to_records(hydrated) == kukuri_keyring.to_records(ring)

  // Invalid mixed/inverted timestamps rejected on hydration.
  assert kukuri_keyring.from_stored([
      kukuri_keyring.KeyRecord(
        k4,
        jwk("4"),
        kukuri_keyring.ActiveSigning(ts(1110), ts(1120)),
      ),
      kukuri_keyring.KeyRecord(
        k2,
        jwk("2"),
        kukuri_keyring.RevokedCompromised(
          published_at: t0,
          activated_at: None,
          retired_at: Some(ts(1130)),
          retain_until: Some(ts(2000)),
          revoked_at: ts(1140),
          reason: "bad-history",
        ),
      ),
    ])
    == Error(kukuri_keyring.InvalidKeyTimestamps(k2))
  assert kukuri_keyring.from_stored([
      kukuri_keyring.KeyRecord(
        k4,
        jwk("4"),
        kukuri_keyring.ActiveSigning(ts(1120), ts(1110)),
      ),
    ])
    == Error(kukuri_keyring.InvalidKeyTimestamps(k4))
}

pub fn invalid_transitions_and_hydration_checks_test() {
  let k1 = kid("key-1")
  let k2 = kid("key-2")
  let t0 = ts(1000)

  let assert Ok(ring) = kukuri_keyring.new(k1, jwk("1"), t0)
  assert kukuri_keyring.add_publish_only(ring, k1, jwk("dup"), t0)
    == Error(kukuri_keyring.DuplicateKeyId(k1))
  let assert Ok(ring) = kukuri_keyring.add_publish_only(ring, k2, jwk("2"), t0)

  assert kukuri_keyring.retire(ring, k2, ts(1100), ts(2000), 300)
    == Error(kukuri_keyring.InvalidKeyTransition(
      key_id: k2,
      from: kukuri_keyring.PublishOnlyState,
      to: kukuri_keyring.RetiredState,
    ))
  assert kukuri_keyring.promote(ring, k1, ts(1100), 10)
    == Error(kukuri_keyring.InvalidKeyTransition(
      key_id: k1,
      from: kukuri_keyring.ActiveSigningState,
      to: kukuri_keyring.ActiveSigningState,
    ))
  assert kukuri_keyring.retire(ring, k1, ts(1100), ts(1099), 300)
    == Error(kukuri_keyring.InvalidRetainUntil(
      retired_at: ts(1100),
      retain_until: ts(1099),
    ))
  assert kukuri_keyring.revoke_compromised(ring, k2, ts(1100), "   ")
    == Error(kukuri_keyring.EmptyRevocationReason)
  assert kukuri_keyring.new(k1, kukuri_keyring.RsaPublicKey("", "AQAB"), t0)
    == Error(kukuri_keyring.EmptyKeyMaterial)

  // Hydration invariants.
  assert kukuri_keyring.from_stored([])
    == Error(kukuri_keyring.NoActiveSigningKey)
  assert kukuri_keyring.from_stored([
      kukuri_keyring.KeyRecord(k1, jwk("1"), kukuri_keyring.PublishOnly(t0)),
    ])
    == Error(kukuri_keyring.NoActiveSigningKey)
  assert kukuri_keyring.from_stored([
      kukuri_keyring.KeyRecord(
        k1,
        jwk("1"),
        kukuri_keyring.ActiveSigning(t0, t0),
      ),
      kukuri_keyring.KeyRecord(k1, jwk("1"), kukuri_keyring.PublishOnly(t0)),
    ])
    == Error(kukuri_keyring.DuplicateKeyId(k1))

  let assert Ok(hydrated) =
    kukuri_keyring.from_stored(kukuri_keyring.to_records(ring))
  assert kukuri_keyring.to_records(hydrated) == kukuri_keyring.to_records(ring)

  // RFC 7518 RSA public key validation (empty, whitespace, non-canonical base64url, <2048-bit, invalid e).
  let valid_jwk = jwk("valid")
  let kukuri_keyring.RsaPublicKey(n: valid_n, e: valid_e) = valid_jwk
  assert kukuri_keyring.new(k1, kukuri_keyring.RsaPublicKey(valid_n, ""), t0)
    == Error(kukuri_keyring.EmptyKeyMaterial)
  assert kukuri_keyring.new(
      k1,
      kukuri_keyring.RsaPublicKey(" " <> valid_n, valid_e),
      t0,
    )
    == Error(kukuri_keyring.EmptyKeyMaterial)
  assert kukuri_keyring.new(
      k1,
      kukuri_keyring.RsaPublicKey(valid_n, valid_e <> " "),
      t0,
    )
    == Error(kukuri_keyring.EmptyKeyMaterial)
  let assert Error(kukuri_keyring.InvalidRsaPublicKey(_)) =
    kukuri_keyring.new(k1, kukuri_keyring.RsaPublicKey("not!b64", valid_e), t0)
  let assert Error(kukuri_keyring.InvalidRsaPublicKey(_)) =
    kukuri_keyring.add_publish_only(
      ring,
      kid("key-bad-pad"),
      kukuri_keyring.RsaPublicKey(valid_n <> "=", valid_e),
      t0,
    )
  let leading_zero_n = bit_array.base64_url_encode(<<0, 0x80, 0:2040>>, False)
  let assert Error(kukuri_keyring.InvalidRsaPublicKey(_)) =
    kukuri_keyring.from_stored([
      kukuri_keyring.KeyRecord(
        k1,
        kukuri_keyring.RsaPublicKey(leading_zero_n, valid_e),
        kukuri_keyring.ActiveSigning(t0, t0),
      ),
    ])
  let small_1024_n = bit_array.base64_url_encode(<<0x80, 0:1016>>, False)
  let assert Error(kukuri_keyring.InvalidRsaPublicKey(_)) =
    kukuri_keyring.validate_public_key(kukuri_keyring.RsaPublicKey(
      small_1024_n,
      valid_e,
    ))
  let mod_2047_n = bit_array.base64_url_encode(<<0x7f, 0:2040>>, False)
  let assert Error(kukuri_keyring.InvalidRsaPublicKey(_)) =
    kukuri_keyring.validate_public_key(kukuri_keyring.RsaPublicKey(
      mod_2047_n,
      valid_e,
    ))
  let even_e = bit_array.base64_url_encode(<<1, 0, 2>>, False)
  let assert Error(kukuri_keyring.InvalidRsaPublicKey(_)) =
    kukuri_keyring.validate_public_key(kukuri_keyring.RsaPublicKey(
      valid_n,
      even_e,
    ))
  let small_e3 = bit_array.base64_url_encode(<<3>>, False)
  let assert Error(kukuri_keyring.InvalidRsaPublicKey(_)) =
    kukuri_keyring.validate_public_key(kukuri_keyring.RsaPublicKey(
      valid_n,
      small_e3,
    ))
}

pub fn fulfill_deactivation_short_circuits_scrub_when_persist_fails_test() {
  let k1 = kid("key-1")
  let k2 = kid("key-2")
  let t0 = ts(1000)

  let assert Ok(ring) = kukuri_keyring.new(k1, jwk("1"), t0)
  let assert Ok(ring) = kukuri_keyring.add_publish_only(ring, k2, jwk("2"), t0)
  let assert Ok(ring) = kukuri_keyring.promote(ring, k2, ts(1020), 10)
  let assert Ok(pending) =
    kukuri_keyring.revoke_compromised(ring, k1, ts(1030), "leaked")

  assert kukuri_keyring.pending_deactivation_key_id(pending) == k1
  assert kukuri_keyring.fulfill_deactivation(
      pending,
      persist_keyring: fn(_) { Error("persist_failed") },
      scrub_private_key: fn(_) { Error("scrub_should_not_run") },
    )
    == Error("persist_failed")
  assert kukuri_keyring.fulfill_deactivation(
      pending,
      persist_keyring: fn(_) { Ok(Nil) },
      scrub_private_key: fn(scrubbed) {
        assert scrubbed == k1
        Error("scrub_failed")
      },
    )
    == Error("scrub_failed")
}
