import gleam/list
import gleeunit
import kukuri_keyring
import mikoshi_kernel

pub fn main() -> Nil {
  gleeunit.main()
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
  kukuri_keyring.RsaPublicKey(n: "n-" <> suffix, e: "AQAB")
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

  // Once promoted, both are ActiveSigning and newest activated_at wins.
  let assert Ok(ring) = kukuri_keyring.promote(ring, k2, t2)
  let assert Ok(active) = kukuri_keyring.signing_key(ring)
  assert active.id == k2

  // Retire k1; it remains in JWKS until retain_until.
  let assert Ok(ring) = kukuri_keyring.retire(ring, k1, t3, retain_until)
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
  let assert Ok(ring) = kukuri_keyring.add_publish_only(ring, kb, jwk("b"), t0)
  let assert Ok(ring) = kukuri_keyring.promote(ring, kb, t0)

  let assert Ok(active) = kukuri_keyring.signing_key(ring)
  assert active.id == kb
}

pub fn last_active_signing_key_cannot_be_retired_or_revoked_test() {
  let k1 = kid("key-1")
  let k2 = kid("key-2")
  let t0 = ts(1000)

  let assert Ok(ring) = kukuri_keyring.new(k1, jwk("1"), t0)
  assert kukuri_keyring.retire(ring, k1, ts(1100), ts(2000))
    == Error(kukuri_keyring.LastActiveSigningKeyCannotBeRemoved(k1))
  assert kukuri_keyring.revoke_compromised(ring, k1, ts(1100), "leaked")
    == Error(kukuri_keyring.LastActiveSigningKeyCannotBeRemoved(k1))

  // Promote replacement first, then emergency revocation succeeds and drops k1 from JWKS immediately.
  let assert Ok(ring) = kukuri_keyring.add_publish_only(ring, k2, jwk("2"), t0)
  let assert Ok(ring) = kukuri_keyring.promote(ring, k2, ts(1050))
  let assert Ok(ring) =
    kukuri_keyring.revoke_compromised(ring, k1, ts(1100), "leaked")

  assert list.map(kukuri_keyring.public_jwks(ring, ts(1100)), fn(e) { e.kid })
    == [k2]
  let assert Ok(active) = kukuri_keyring.signing_key(ring)
  assert active.id == k2

  // Double revocation is rejected.
  assert kukuri_keyring.revoke_compromised(ring, k1, ts(1101), "again")
    == Error(kukuri_keyring.InvalidKeyTransition(
      key_id: k1,
      from: kukuri_keyring.RevokedCompromisedState,
      to: kukuri_keyring.RevokedCompromisedState,
    ))

  // Revoking PublishOnly and Retired keys succeeds and hides them from JWKS immediately.
  let k3 = kid("key-3")
  let k4 = kid("key-4")
  let assert Ok(ring) =
    kukuri_keyring.add_publish_only(ring, k3, jwk("3"), ts(1100))
  let assert Ok(ring) =
    kukuri_keyring.revoke_compromised(ring, k3, ts(1105), "compromised-pre")
  assert list.map(kukuri_keyring.public_jwks(ring, ts(1105)), fn(e) { e.kid })
    == [k2]

  let assert Ok(ring) =
    kukuri_keyring.add_publish_only(ring, k4, jwk("4"), ts(1110))
  let assert Ok(ring) = kukuri_keyring.promote(ring, k4, ts(1120))
  let assert Ok(ring) = kukuri_keyring.retire(ring, k2, ts(1130), ts(2000))
  let assert Ok(ring) =
    kukuri_keyring.revoke_compromised(ring, k2, ts(1140), "compromised-retired")
  assert list.map(kukuri_keyring.public_jwks(ring, ts(1140)), fn(e) { e.kid })
    == [k4]
}

pub fn invalid_transitions_and_hydration_checks_test() {
  let k1 = kid("key-1")
  let k2 = kid("key-2")
  let t0 = ts(1000)

  let assert Ok(ring) = kukuri_keyring.new(k1, jwk("1"), t0)
  assert kukuri_keyring.add_publish_only(ring, k1, jwk("dup"), t0)
    == Error(kukuri_keyring.DuplicateKeyId(k1))
  let assert Ok(ring) = kukuri_keyring.add_publish_only(ring, k2, jwk("2"), t0)

  assert kukuri_keyring.retire(ring, k2, ts(1100), ts(2000))
    == Error(kukuri_keyring.InvalidKeyTransition(
      key_id: k2,
      from: kukuri_keyring.PublishOnlyState,
      to: kukuri_keyring.RetiredState,
    ))
  assert kukuri_keyring.promote(ring, k1, ts(1100))
    == Error(kukuri_keyring.InvalidKeyTransition(
      key_id: k1,
      from: kukuri_keyring.ActiveSigningState,
      to: kukuri_keyring.ActiveSigningState,
    ))
  assert kukuri_keyring.retire(ring, k1, ts(1100), ts(1099))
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
}
