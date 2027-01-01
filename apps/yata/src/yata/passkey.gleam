//// WebAuthn Passkey registration, storage, metadata lookup, and assertion
//// verification for `yata`, delegating pure CBOR/WebAuthn rules to
//// `yata_authn/webauthn` and ES256/RS256 cryptography to `gose` + `kryptos`.

import gleam/bit_array
import gleam/crypto
import gleam/dict.{type Dict}
import gleam/dynamic/decode
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gose
import gose/cose
import kryptos/ec
import kryptos/ecdsa
import kryptos/hash
import kryptos/rsa
import mikoshi_contracts.{type VerifiedExternalIdentity}
import mikoshi_kernel.{
  type AuthFlowId, type LoginAttemptId, type Subject, type Timestamp,
  type TokenHash,
}
import mikoshi_kernel/credential.{type LoginAttemptCookie}
import pog
import yata/metrics
import yata/port.{type ClockPort}
import yata_authn/attempt
import yata_authn/webauthn

pub const challenge_ttl_seconds = 300

pub const orphan_grace_seconds = 900

const max_label_bytes = 128

const max_spki_bytes = 2048

const max_raw_sig_bytes = 1024

pub type PasskeyDeps {
  PasskeyDeps(
    conn: pog.Connection,
    issuer_origin: String,
    clock: ClockPort,
    crypto: attempt.AttemptCrypto,
    metrics: Option(metrics.MetricsHandle),
  )
}

pub type PasskeyMeta {
  PasskeyMeta(
    credential_id: String,
    cose_alg: Int,
    label: String,
    sign_count: Int,
    created_at: Timestamp,
    last_used_at: Timestamp,
  )
}

pub type StoredPasskey {
  StoredPasskey(
    credential_id: String,
    cose_alg: Int,
    public_key_spki: BitArray,
    sign_count: Int,
    aaguid: BitArray,
    label: String,
    created_at: Timestamp,
    last_used_at: Timestamp,
  )
}

pub type PasskeyError {
  PasskeyNotSupported
  PasskeyBadRequest(String)
  PasskeyCsrfRejected
  PasskeyChallengeInvalid
  PasskeyCredentialNotFound
  PasskeyVerificationFailed(String)
  PasskeyConflict(String)
  PasskeyStorageError(String)
}

pub fn is_supported(issuer_origin: String) -> Bool {
  result.is_ok(webauthn.derive_rp_id(issuer_origin))
}

pub fn start_registration(
  deps: PasskeyDeps,
  subject: Subject,
  user_name: String,
  display_name: String,
  exclude_credential_ids: List(String),
) -> Result(json.Json, PasskeyError) {
  use rp_id <- result.try(
    webauthn.derive_rp_id(deps.issuer_origin)
    |> result.replace_error(PasskeyNotSupported),
  )
  let challenge_id = random_challenge_id()
  let challenge_raw = crypto.strong_random_bytes(32)
  let challenge_b64 = b64url_encode(challenge_raw)
  let challenge_hash = crypto.hash(crypto.Sha256, <<challenge_b64:utf8>>)
  let user_handle_b64 = b64url_encode(crypto.strong_random_bytes(32))
  let now_sec = mikoshi_kernel.timestamp_to_unix_seconds(deps.clock.now())
  let exp_sec = now_sec + challenge_ttl_seconds
  let sub_str = mikoshi_kernel.subject_to_string(subject)
  use _ <- result.try(
    pog.query(
      "INSERT INTO yata_passkey_challenges (id, purpose, flow_id, cookie_hash, subject, challenge_hash, created_at, expires_at, consumed_at) VALUES ($1, 'register', NULL, NULL, $2, $3::bytea, $4::bigint, $5::bigint, NULL)",
    )
    |> pog.parameter(pog.text(challenge_id))
    |> pog.parameter(pog.text(sub_str))
    |> pog.parameter(pog.bytea(challenge_hash))
    |> pog.parameter(pog.int(now_sec))
    |> pog.parameter(pog.int(exp_sec))
    |> pog.execute(deps.conn)
    |> result.replace_error(PasskeyStorageError("insert_reg_challenge_failed")),
  )
  let exclude =
    list.map(exclude_credential_ids, fn(cid) {
      json.object([
        #("type", json.string("public-key")),
        #("id", json.string(cid)),
      ])
    })
  let safe_user_name = case string.trim(user_name) {
    "" -> "user"
    u -> u
  }
  let safe_display_name = case string.trim(display_name) {
    "" -> safe_user_name
    d -> d
  }
  Ok(
    json.object([
      #("challenge_id", json.string(challenge_id)),
      #(
        "public_key",
        json.object([
          #(
            "rp",
            json.object([
              #("name", json.string("mikoshi")),
              #("id", json.string(rp_id)),
            ]),
          ),
          #(
            "user",
            json.object([
              #("id", json.string(user_handle_b64)),
              #("name", json.string(safe_user_name)),
              #("displayName", json.string(safe_display_name)),
            ]),
          ),
          #("challenge", json.string(challenge_b64)),
          #(
            "pubKeyCredParams",
            json.preprocessed_array([
              json.object([
                #("type", json.string("public-key")),
                #("alg", json.int(webauthn.cose_alg_es256)),
              ]),
              json.object([
                #("type", json.string("public-key")),
                #("alg", json.int(webauthn.cose_alg_rs256)),
              ]),
            ]),
          ),
          #("timeout", json.int(challenge_ttl_seconds * 1000)),
          #("attestation", json.string("none")),
          #(
            "authenticatorSelection",
            json.object([
              #("residentKey", json.string("required")),
              #("requireResidentKey", json.bool(True)),
              #("userVerification", json.string("required")),
            ]),
          ),
          #("excludeCredentials", json.preprocessed_array(exclude)),
        ]),
      ),
    ]),
  )
}

pub fn finish_registration(
  deps: PasskeyDeps,
  subject: Subject,
  raw_body: String,
) -> Result(#(StoredPasskey, VerifiedExternalIdentity), PasskeyError) {
  let res = do_finish_registration(deps, subject, raw_body)
  case deps.metrics, res {
    Some(h), Ok(_) -> metrics.inc_passkey_reg_ok(h)
    Some(h), Error(_) -> metrics.inc_passkey_reg_err(h)
    None, _ -> Nil
  }
  res
}

fn do_finish_registration(
  deps: PasskeyDeps,
  subject: Subject,
  raw_body: String,
) -> Result(#(StoredPasskey, VerifiedExternalIdentity), PasskeyError) {
  use rp_id <- result.try(
    webauthn.derive_rp_id(deps.issuer_origin)
    |> result.replace_error(PasskeyNotSupported),
  )
  let decoder = {
    use challenge_id <- decode.field("challenge_id", decode.string)
    use label_opt <- decode.optional_field(
      "label",
      None,
      decode.optional(decode.string),
    )
    use cred_id <- decode.subfield(["credential", "id"], decode.string)
    use raw_id <- decode.subfield(["credential", "rawId"], decode.string)
    use cred_type <- decode.subfield(["credential", "type"], decode.string)
    use att_obj_b64 <- decode.subfield(
      ["credential", "response", "attestationObject"],
      decode.string,
    )
    use cd_b64 <- decode.subfield(
      ["credential", "response", "clientDataJSON"],
      decode.string,
    )
    decode.success(#(
      challenge_id,
      label_opt,
      cred_id,
      raw_id,
      cred_type,
      att_obj_b64,
      cd_b64,
    ))
  }
  use
    #(challenge_id, label_opt, cred_id, raw_id, cred_type, att_obj_b64, cd_b64)
  <- result.try(
    json.parse(from: raw_body, using: decoder)
    |> result.replace_error(PasskeyBadRequest("invalid_registration_payload")),
  )
  use _ <- result.try(case cred_type == "public-key" && cred_id == raw_id {
    True -> Ok(Nil)
    False -> Error(PasskeyBadRequest("invalid_credential_type_or_id"))
  })
  use label <- result.try(sanitize_label(label_opt))
  use att_obj <- result.try(
    b64url_decode(att_obj_b64)
    |> result.replace_error(PasskeyBadRequest("invalid_attestation_encoding")),
  )
  use cd_bytes <- result.try(
    b64url_decode(cd_b64)
    |> result.replace_error(PasskeyBadRequest("invalid_client_data_encoding")),
  )
  use client_data <- result.try(parse_client_data(cd_bytes))

  let now = deps.clock.now()
  let now_sec = mikoshi_kernel.timestamp_to_unix_seconds(now)
  let sub_str = mikoshi_kernel.subject_to_string(subject)
  use challenge_hash <- result.try(consume_register_challenge(
    deps.conn,
    challenge_id,
    sub_str,
    now_sec,
  ))
  use reg <- result.try(
    webauthn.validate_registration(
      client_data: client_data,
      attestation_object: att_obj,
      expected_raw_id_b64url: raw_id,
      expected_origin: deps.issuer_origin,
      expected_rp_id: rp_id,
      expected_challenge_hash: challenge_hash,
      require_user_verification: True,
      now: now,
      sha256: deps.crypto.sha256,
      base64url_encode: deps.crypto.base64url_encode,
      hash_equal: deps.crypto.hash_equal,
    )
    |> result.map_error(fn(e) {
      PasskeyVerificationFailed(webauthn_error_code(e))
    }),
  )
  use spki <- result.try(cose_key_to_validated_spki(
    reg.cose_key_bytes,
    reg.cose_alg,
  ))
  use insert_res <- result.try(
    pog.query(
      "INSERT INTO yata_passkey_credentials (credential_id, cose_alg, public_key_spki, sign_count, aaguid, label, created_at, last_used_at) VALUES ($1, $2::integer, $3::bytea, $4::bigint, $5::bytea, $6, $7::bigint, $7::bigint) ON CONFLICT (credential_id) DO NOTHING",
    )
    |> pog.parameter(pog.text(reg.credential_id_b64url))
    |> pog.parameter(pog.int(reg.cose_alg))
    |> pog.parameter(pog.bytea(spki))
    |> pog.parameter(pog.int(reg.sign_count))
    |> pog.parameter(pog.bytea(reg.aaguid))
    |> pog.parameter(pog.text(label))
    |> pog.parameter(pog.int(now_sec))
    |> pog.execute(deps.conn)
    |> result.replace_error(PasskeyStorageError("insert_credential_failed")),
  )
  case insert_res.count == 1 {
    False -> Error(PasskeyConflict("credential_already_registered"))
    True ->
      Ok(#(
        StoredPasskey(
          credential_id: reg.credential_id_b64url,
          cose_alg: reg.cose_alg,
          public_key_spki: spki,
          sign_count: reg.sign_count,
          aaguid: reg.aaguid,
          label: label,
          created_at: now,
          last_used_at: now,
        ),
        reg.verified_identity,
      ))
  }
}

pub fn delete_credential(
  deps: PasskeyDeps,
  credential_id: String,
) -> Result(Nil, PasskeyError) {
  pog.query("DELETE FROM yata_passkey_credentials WHERE credential_id = $1")
  |> pog.parameter(pog.text(credential_id))
  |> pog.execute(deps.conn)
  |> result.map(fn(_) { Nil })
  |> result.replace_error(PasskeyStorageError("delete_credential_failed"))
}

/// Lists passkey `(credential_id, created_at)` pairs created at or before
/// `max_created_at`, ordered by `(created_at, credential_id)` with optional
/// keyset cursor so maintenance sweeps do not starve behind active rows.
pub fn list_credentials_created_before(
  conn: pog.Connection,
  max_created_at: Timestamp,
  after: Option(#(Int, String)),
  limit: Int,
) -> Result(List(#(String, Int)), PasskeyError) {
  let clamped = int.max(1, int.min(500, limit))
  let cutoff_sec = mikoshi_kernel.timestamp_to_unix_seconds(max_created_at)
  let decoder = {
    use cid <- decode.field(0, decode.string)
    use created_at <- decode.field(1, decode.int)
    decode.success(#(cid, created_at))
  }
  let query = case after {
    None ->
      pog.query(
        "SELECT credential_id, created_at FROM yata_passkey_credentials WHERE created_at <= $1::bigint ORDER BY created_at ASC, credential_id ASC LIMIT $2::bigint",
      )
      |> pog.parameter(pog.int(cutoff_sec))
      |> pog.parameter(pog.int(clamped))
    Some(#(after_sec, after_id)) ->
      pog.query(
        "SELECT credential_id, created_at FROM yata_passkey_credentials WHERE created_at <= $1::bigint AND (created_at, credential_id) > ($2::bigint, $3) ORDER BY created_at ASC, credential_id ASC LIMIT $4::bigint",
      )
      |> pog.parameter(pog.int(cutoff_sec))
      |> pog.parameter(pog.int(after_sec))
      |> pog.parameter(pog.text(after_id))
      |> pog.parameter(pog.int(clamped))
  }
  query
  |> pog.returning(decoder)
  |> pog.execute(conn)
  |> result.map(fn(r) { r.rows })
  |> result.replace_error(PasskeyStorageError("list_orphan_candidates_failed"))
}

pub fn delete_credentials_created_before(
  conn: pog.Connection,
  credential_ids: List(String),
  max_created_at: Timestamp,
) -> Result(Int, PasskeyError) {
  case credential_ids {
    [] -> Ok(0)
    ids -> {
      let cutoff_sec = mikoshi_kernel.timestamp_to_unix_seconds(max_created_at)
      pog.query(
        "DELETE FROM yata_passkey_credentials WHERE credential_id = ANY($1::text[]) AND created_at <= $2::bigint",
      )
      |> pog.parameter(pog.array(pog.text, ids))
      |> pog.parameter(pog.int(cutoff_sec))
      |> pog.execute(conn)
      |> result.map(fn(r) { r.count })
      |> result.replace_error(PasskeyStorageError(
        "delete_orphan_credentials_failed",
      ))
    }
  }
}

pub fn get_credentials_metadata(
  deps: PasskeyDeps,
  credential_ids: List(String),
) -> Result(Dict(String, PasskeyMeta), PasskeyError) {
  case credential_ids {
    [] -> Ok(dict.new())
    ids -> {
      let decoder = {
        use cid <- decode.field(0, decode.string)
        use alg <- decode.field(1, decode.int)
        use label <- decode.field(2, decode.string)
        use sign_count <- decode.field(3, decode.int)
        use created_sec <- decode.field(4, decode.int)
        use last_used_sec <- decode.field(5, decode.int)
        decode.success(#(
          cid,
          alg,
          label,
          sign_count,
          created_sec,
          last_used_sec,
        ))
      }
      use res <- result.try(
        pog.query(
          "SELECT credential_id, cose_alg, label, sign_count, created_at, last_used_at FROM yata_passkey_credentials WHERE credential_id = ANY($1::text[])",
        )
        |> pog.parameter(pog.array(pog.text, ids))
        |> pog.returning(decoder)
        |> pog.execute(deps.conn)
        |> result.replace_error(PasskeyStorageError("list_metadata_failed")),
      )
      list.try_fold(res.rows, dict.new(), fn(acc, row) {
        let #(cid, alg, label, sc, cr_sec, lu_sec) = row
        use created_at <- result.try(
          mikoshi_kernel.timestamp_from_unix_seconds(cr_sec)
          |> result.replace_error(PasskeyStorageError("invalid_created_at")),
        )
        use last_used_at <- result.try(
          mikoshi_kernel.timestamp_from_unix_seconds(lu_sec)
          |> result.replace_error(PasskeyStorageError("invalid_last_used_at")),
        )
        Ok(dict.insert(
          acc,
          cid,
          PasskeyMeta(
            credential_id: cid,
            cose_alg: alg,
            label: label,
            sign_count: sc,
            created_at: created_at,
            last_used_at: last_used_at,
          ),
        ))
      })
    }
  }
}

pub fn start_login(
  deps: PasskeyDeps,
  flow_id: AuthFlowId,
  max_ttl_seconds: Int,
) -> Result(#(String, LoginAttemptCookie, Int, json.Json), PasskeyError) {
  use rp_id <- result.try(
    webauthn.derive_rp_id(deps.issuer_origin)
    |> result.replace_error(PasskeyNotSupported),
  )
  let ttl = int.max(1, int.min(challenge_ttl_seconds, max_ttl_seconds))
  let raw_attempt_id = port.random_attempt_id()
  use attempt_id <- result.try(
    mikoshi_kernel.new_login_attempt_id(raw_attempt_id)
    |> result.replace_error(PasskeyStorageError("invalid_generated_attempt_id")),
  )
  use cookie <- result.try(
    credential.new_login_attempt_cookie(attempt_id, port.random_token_secret())
    |> result.replace_error(PasskeyStorageError("invalid_generated_cookie")),
  )
  let cookie_raw = credential.login_attempt_cookie_to_string(cookie)
  let cookie_hash = crypto.hash(crypto.Sha256, <<cookie_raw:utf8>>)
  let challenge_b64 = b64url_encode(crypto.strong_random_bytes(32))
  let challenge_hash = crypto.hash(crypto.Sha256, <<challenge_b64:utf8>>)
  let now_sec = mikoshi_kernel.timestamp_to_unix_seconds(deps.clock.now())
  let exp_sec = now_sec + ttl
  let flow_id_str = mikoshi_kernel.auth_flow_id_to_string(flow_id)
  use _ <- result.try(
    pog.query(
      "INSERT INTO yata_passkey_challenges (id, purpose, flow_id, cookie_hash, subject, challenge_hash, created_at, expires_at, consumed_at) VALUES ($1, 'login', $2, $3::bytea, NULL, $4::bytea, $5::bigint, $6::bigint, NULL)",
    )
    |> pog.parameter(pog.text(raw_attempt_id))
    |> pog.parameter(pog.text(flow_id_str))
    |> pog.parameter(pog.bytea(cookie_hash))
    |> pog.parameter(pog.bytea(challenge_hash))
    |> pog.parameter(pog.int(now_sec))
    |> pog.parameter(pog.int(exp_sec))
    |> pog.execute(deps.conn)
    |> result.replace_error(PasskeyStorageError("insert_login_challenge_failed")),
  )
  let payload =
    json.object([
      #("attempt_id", json.string(raw_attempt_id)),
      #(
        "public_key",
        json.object([
          #("challenge", json.string(challenge_b64)),
          #("rpId", json.string(rp_id)),
          #("timeout", json.int(ttl * 1000)),
          #("userVerification", json.string("required")),
        ]),
      ),
    ])
  Ok(#(raw_attempt_id, cookie, ttl, payload))
}

pub fn verify_login_assertion(
  deps: PasskeyDeps,
  flow_id: AuthFlowId,
  attempt_id: LoginAttemptId,
  presented_cookie: LoginAttemptCookie,
  raw_body: String,
) -> Result(VerifiedExternalIdentity, PasskeyError) {
  let res =
    do_verify_login_assertion(
      deps,
      flow_id,
      attempt_id,
      presented_cookie,
      raw_body,
    )
  case deps.metrics, res {
    Some(h), Ok(_) -> metrics.inc_passkey_assert_ok(h)
    Some(h), Error(_) -> metrics.inc_passkey_assert_err(h)
    None, _ -> Nil
  }
  res
}

fn do_verify_login_assertion(
  deps: PasskeyDeps,
  flow_id: AuthFlowId,
  attempt_id: LoginAttemptId,
  presented_cookie: LoginAttemptCookie,
  raw_body: String,
) -> Result(VerifiedExternalIdentity, PasskeyError) {
  use rp_id <- result.try(
    webauthn.derive_rp_id(deps.issuer_origin)
    |> result.replace_error(PasskeyNotSupported),
  )
  use _ <- result.try(
    case
      credential.login_attempt_cookie_attempt_id(presented_cookie) == attempt_id
    {
      True -> Ok(Nil)
      False -> Error(PasskeyCsrfRejected)
    },
  )
  let now = deps.clock.now()
  let now_sec = mikoshi_kernel.timestamp_to_unix_seconds(now)
  let raw_attempt_id = mikoshi_kernel.login_attempt_id_to_string(attempt_id)
  let flow_id_str = mikoshi_kernel.auth_flow_id_to_string(flow_id)
  let cookie_raw = credential.login_attempt_cookie_to_string(presented_cookie)
  use presented_cookie_hash <- result.try(
    mikoshi_kernel.token_hash_from_bytes(
      deps.crypto.sha256(<<cookie_raw:utf8>>),
    )
    |> result.replace_error(PasskeyStorageError("hash_failed")),
  )
  let decoder = {
    use cred_id <- decode.subfield(["credential", "id"], decode.string)
    use raw_id <- decode.subfield(["credential", "rawId"], decode.string)
    use cred_type <- decode.subfield(["credential", "type"], decode.string)
    use auth_data_b64 <- decode.subfield(
      ["credential", "response", "authenticatorData"],
      decode.string,
    )
    use cd_b64 <- decode.subfield(
      ["credential", "response", "clientDataJSON"],
      decode.string,
    )
    use sig_b64 <- decode.subfield(
      ["credential", "response", "signature"],
      decode.string,
    )
    decode.success(#(cred_id, raw_id, cred_type, auth_data_b64, cd_b64, sig_b64))
  }
  use #(cred_id, raw_id, cred_type, auth_data_b64, cd_b64, sig_b64) <- result.try(
    json.parse(from: raw_body, using: decoder)
    |> result.replace_error(PasskeyBadRequest("invalid_assertion_payload")),
  )
  use _ <- result.try(case cred_type == "public-key" && cred_id == raw_id {
    True -> Ok(Nil)
    False -> Error(PasskeyBadRequest("invalid_credential_type_or_id"))
  })
  use auth_data <- result.try(
    b64url_decode(auth_data_b64)
    |> result.replace_error(PasskeyBadRequest("invalid_auth_data_encoding")),
  )
  use cd_bytes <- result.try(
    b64url_decode(cd_b64)
    |> result.replace_error(PasskeyBadRequest("invalid_client_data_encoding")),
  )
  use sig_bytes <- result.try(
    b64url_decode(sig_b64)
    |> result.replace_error(PasskeyBadRequest("invalid_signature_encoding")),
  )
  use _ <- result.try(
    case
      bit_array.byte_size(sig_bytes) >= 1
      && bit_array.byte_size(sig_bytes) <= max_raw_sig_bytes
    {
      True -> Ok(Nil)
      False -> Error(PasskeyBadRequest("invalid_signature_size"))
    },
  )
  use client_data <- result.try(parse_client_data(cd_bytes))
  let tx_res =
    pog.transaction(deps.conn, fn(tx) {
      // 1. Lock challenge row and verify state + cookie hash before consuming.
      let ch_decoder = {
        use cookie_h <- decode.field(0, decode.bit_array)
        use ch_h <- decode.field(1, decode.bit_array)
        use expires_at <- decode.field(2, decode.int)
        use consumed_at <- decode.field(3, decode.optional(decode.int))
        decode.success(#(cookie_h, ch_h, expires_at, consumed_at))
      }
      use ch_res <- result.try(
        pog.query(
          "SELECT cookie_hash, challenge_hash, expires_at, consumed_at FROM yata_passkey_challenges WHERE id = $1 AND purpose = 'login' AND flow_id = $2 FOR UPDATE",
        )
        |> pog.parameter(pog.text(raw_attempt_id))
        |> pog.parameter(pog.text(flow_id_str))
        |> pog.returning(ch_decoder)
        |> pog.execute(tx)
        |> result.replace_error(PasskeyStorageError(
          "select_login_challenge_failed",
        )),
      )
      use #(cb, chb, expires_at, consumed_at) <- result.try(case ch_res.rows {
        [row] -> Ok(row)
        _ -> Error(PasskeyChallengeInvalid)
      })
      use _ <- result.try(case consumed_at {
        None -> Ok(Nil)
        Some(_) -> Error(PasskeyChallengeInvalid)
      })
      use _ <- result.try(case expires_at > now_sec {
        True -> Ok(Nil)
        False -> Error(PasskeyChallengeInvalid)
      })
      use stored_cookie_hash <- result.try(
        mikoshi_kernel.token_hash_from_bytes(cb)
        |> result.replace_error(PasskeyStorageError("invalid_cookie_hash")),
      )
      use _ <- result.try(
        case deps.crypto.hash_equal(presented_cookie_hash, stored_cookie_hash) {
          True -> Ok(Nil)
          False -> Error(PasskeyCsrfRejected)
        },
      )
      use challenge_hash <- result.try(
        mikoshi_kernel.token_hash_from_bytes(chb)
        |> result.replace_error(PasskeyStorageError("invalid_challenge_hash")),
      )
      use updated_ch <- result.try(
        pog.query(
          "UPDATE yata_passkey_challenges SET consumed_at = $2::bigint WHERE id = $1 AND consumed_at IS NULL",
        )
        |> pog.parameter(pog.text(raw_attempt_id))
        |> pog.parameter(pog.int(now_sec))
        |> pog.execute(tx)
        |> result.replace_error(PasskeyStorageError(
          "consume_login_challenge_failed",
        )),
      )
      use _ <- result.try(case updated_ch.count == 1 {
        True -> Ok(Nil)
        False -> Error(PasskeyChallengeInvalid)
      })

      // 2. Lock credential row in the same TX so transient DB errors roll back
      // consumed_at while domain assertion failures commit single-use consumption.
      let row_decoder = {
        use alg <- decode.field(0, decode.int)
        use spki <- decode.field(1, decode.bit_array)
        use sc <- decode.field(2, decode.int)
        decode.success(#(alg, spki, sc))
      }
      use qres <- result.try(
        pog.query(
          "SELECT cose_alg, public_key_spki, sign_count FROM yata_passkey_credentials WHERE credential_id = $1 FOR UPDATE",
        )
        |> pog.parameter(pog.text(cred_id))
        |> pog.returning(row_decoder)
        |> pog.execute(tx)
        |> result.replace_error(PasskeyStorageError("load_credential_failed")),
      )
      case qres.rows {
        [] -> Ok(Error(PasskeyCredentialNotFound))
        [#(cose_alg, spki, stored_sign_count)] ->
          case build_signature_verifier(cose_alg, spki) {
            Error(err) -> Ok(Error(err))
            Ok(verifier) ->
              case
                webauthn.validate_assertion(
                  credential_id_b64url: cred_id,
                  client_data: client_data,
                  authenticator_data: auth_data,
                  signature_bytes: sig_bytes,
                  stored_sign_count: stored_sign_count,
                  expected_origin: deps.issuer_origin,
                  expected_rp_id: rp_id,
                  expected_challenge_hash: challenge_hash,
                  require_user_verification: True,
                  now: now,
                  sha256: deps.crypto.sha256,
                  hash_equal: deps.crypto.hash_equal,
                  verify_signature: verifier,
                )
              {
                Error(e) ->
                  Ok(Error(PasskeyVerificationFailed(webauthn_error_code(e))))
                Ok(verified) -> {
                  use _ <- result.try(
                    pog.query(
                      "UPDATE yata_passkey_credentials SET sign_count = $2::bigint, last_used_at = $3::bigint WHERE credential_id = $1",
                    )
                    |> pog.parameter(pog.text(cred_id))
                    |> pog.parameter(pog.int(verified.next_sign_count))
                    |> pog.parameter(pog.int(now_sec))
                    |> pog.execute(tx)
                    |> result.replace_error(PasskeyStorageError(
                      "update_credential_failed",
                    )),
                  )
                  Ok(Ok(verified.verified_identity))
                }
              }
          }
        _ -> Error(PasskeyStorageError("duplicate_credential_row"))
      }
    })
  case tx_res {
    Ok(Ok(id)) -> Ok(id)
    Ok(Error(domain_err)) -> Error(domain_err)
    Error(pog.TransactionRolledBack(err)) -> Error(err)
    Error(pog.TransactionQueryError(_)) ->
      Error(PasskeyStorageError("assertion_tx_failed"))
  }
}

fn consume_register_challenge(
  conn: pog.Connection,
  challenge_id: String,
  subject: String,
  now_sec: Int,
) -> Result(TokenHash, PasskeyError) {
  let decoder = {
    use ch <- decode.field(0, decode.bit_array)
    decode.success(ch)
  }
  use res <- result.try(
    pog.query(
      "UPDATE yata_passkey_challenges SET consumed_at = $3::bigint WHERE id = $1 AND purpose = 'register' AND subject = $2 AND consumed_at IS NULL AND expires_at > $3::bigint RETURNING challenge_hash",
    )
    |> pog.parameter(pog.text(challenge_id))
    |> pog.parameter(pog.text(subject))
    |> pog.parameter(pog.int(now_sec))
    |> pog.returning(decoder)
    |> pog.execute(conn)
    |> result.replace_error(PasskeyStorageError("consume_reg_challenge_failed")),
  )
  case res.rows {
    [bytes] ->
      mikoshi_kernel.token_hash_from_bytes(bytes)
      |> result.replace_error(PasskeyStorageError("invalid_challenge_hash"))
    _ -> Error(PasskeyChallengeInvalid)
  }
}

fn cose_key_to_validated_spki(
  cose_key_bytes: BitArray,
  cose_alg: Int,
) -> Result(BitArray, PasskeyError) {
  use key <- result.try(
    cose.key_from_cbor(cose_key_bytes)
    |> result.replace_error(PasskeyVerificationFailed("invalid_cose_key_cbor")),
  )
  use pub_key <- result.try(
    gose.public_key(key)
    |> result.replace_error(PasskeyVerificationFailed("cose_public_key_failed")),
  )
  use spki <- result.try(
    gose.to_der(pub_key)
    |> result.replace_error(PasskeyVerificationFailed("cose_to_spki_failed")),
  )
  let size = bit_array.byte_size(spki)
  use _ <- result.try(case size >= 32 && size <= max_spki_bytes {
    True -> Ok(Nil)
    False -> Error(PasskeyVerificationFailed("invalid_spki_size"))
  })
  use _ <- result.try(build_signature_verifier(cose_alg, spki))
  Ok(spki)
}

fn build_signature_verifier(
  cose_alg: Int,
  spki: BitArray,
) -> Result(fn(BitArray, BitArray) -> Bool, PasskeyError) {
  case cose_alg {
    alg if alg == webauthn.cose_alg_es256 ->
      case ec.public_key_from_der(spki) {
        Ok(ec_pub) ->
          case ec.public_key_curve(ec_pub) == ec.P256 {
            True ->
              Ok(fn(msg, sig) {
                // WebAuthn ECDSA assertion signatures are ASN.1 DER encoded (NOT R||S).
                ecdsa.verify(ec_pub, msg, signature: sig, hash: hash.Sha256)
              })
            False -> Error(PasskeyVerificationFailed("unsupported_ec_curve"))
          }
        Error(Nil) -> Error(PasskeyVerificationFailed("invalid_es256_spki"))
      }
    alg if alg == webauthn.cose_alg_rs256 ->
      case rsa.public_key_from_der(spki, rsa.Spki) {
        Ok(rsa_pub) ->
          case rsa.public_key_modulus_bits(rsa_pub) >= 2048 {
            True ->
              Ok(fn(msg, sig) {
                rsa.verify(
                  rsa_pub,
                  message: msg,
                  signature: sig,
                  hash: hash.Sha256,
                  padding: rsa.Pkcs1v15,
                )
              })
            False -> Error(PasskeyVerificationFailed("rsa_key_too_small"))
          }
        Error(Nil) -> Error(PasskeyVerificationFailed("invalid_rs256_spki"))
      }
    _ -> Error(PasskeyVerificationFailed("unsupported_cose_alg"))
  }
}

fn parse_client_data(
  cd_bytes: BitArray,
) -> Result(webauthn.ClientDataInput, PasskeyError) {
  use _ <- result.try(
    case bit_array.byte_size(cd_bytes) <= webauthn.max_client_data_bytes {
      True -> Ok(Nil)
      False -> Error(PasskeyBadRequest("client_data_too_large"))
    },
  )
  use cd_str <- result.try(
    bit_array.to_string(cd_bytes)
    |> result.replace_error(PasskeyBadRequest("client_data_invalid_utf8")),
  )
  let decoder = {
    use ceremony_type <- decode.field("type", decode.string)
    use challenge <- decode.field("challenge", decode.string)
    use origin <- decode.field("origin", decode.string)
    use cross_origin <- decode.optional_field(
      "crossOrigin",
      None,
      decode.optional(decode.bool),
    )
    decode.success(webauthn.ClientDataInput(
      raw_bytes: cd_bytes,
      ceremony_type: ceremony_type,
      challenge_b64url: challenge,
      origin: origin,
      cross_origin: cross_origin,
    ))
  }
  json.parse(from: cd_str, using: decoder)
  |> result.replace_error(PasskeyBadRequest("client_data_invalid_json"))
}

fn sanitize_label(label_opt: Option(String)) -> Result(String, PasskeyError) {
  case label_opt {
    None -> Ok("Passkey")
    Some(raw) -> {
      let trimmed = string.trim(raw)
      case trimmed {
        "" -> Ok("Passkey")
        _ -> {
          let bytes = <<trimmed:utf8>>
          let size = bit_array.byte_size(bytes)
          case size <= max_label_bytes && has_no_control_bytes(bytes) {
            True -> Ok(trimmed)
            False -> Error(PasskeyBadRequest("invalid_passkey_label"))
          }
        }
      }
    }
  }
}

fn has_no_control_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b:unsigned-size(8), rest:bits>> if b >= 0x20 && b != 0x7F ->
      has_no_control_bytes(rest)
    _ -> False
  }
}

fn random_challenge_id() -> String {
  let suffix =
    crypto.strong_random_bytes(16)
    |> bit_array.base16_encode
    |> string.lowercase
  "pkc_" <> suffix
}

fn b64url_encode(bytes: BitArray) -> String {
  bit_array.base64_url_encode(bytes, False)
}

fn b64url_decode(raw: String) -> Result(BitArray, Nil) {
  let bytes = <<raw:utf8>>
  case bit_array.byte_size(bytes) > 0 && is_strict_base64url(bytes) {
    False -> Error(Nil)
    True ->
      case bit_array.base64_url_decode(raw) {
        Error(Nil) -> Error(Nil)
        Ok(decoded) ->
          case bit_array.base64_url_encode(decoded, False) == raw {
            True -> Ok(decoded)
            False -> Error(Nil)
          }
      }
  }
}

fn is_strict_base64url(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b:unsigned-size(8), rest:bits>>
      if { b >= 0x41 && b <= 0x5A }
      || { b >= 0x61 && b <= 0x7A }
      || { b >= 0x30 && b <= 0x39 }
      || b == 0x2D
      || b == 0x5F
    -> is_strict_base64url(rest)
    _ -> False
  }
}

fn webauthn_error_code(err: webauthn.WebAuthnError) -> String {
  case err {
    webauthn.InvalidIssuerOrigin -> "invalid_issuer_origin"
    webauthn.IpHostNotSupportedForWebAuthn -> "ip_host_not_supported"
    webauthn.ClientDataTooLarge -> "client_data_too_large"
    webauthn.InvalidCeremonyType -> "invalid_ceremony_type"
    webauthn.ChallengeMismatch -> "challenge_mismatch"
    webauthn.OriginMismatch -> "origin_mismatch"
    webauthn.CrossOriginNotAllowed -> "cross_origin_not_allowed"
    webauthn.InvalidAttestationCbor(_) -> "invalid_attestation_cbor"
    webauthn.InvalidAttestationObject -> "invalid_attestation_object"
    webauthn.UnsupportedAttestationFormat(_) -> "unsupported_attestation_format"
    webauthn.InvalidAuthenticatorData -> "invalid_authenticator_data"
    webauthn.RpIdHashMismatch -> "rp_id_hash_mismatch"
    webauthn.UserNotPresent -> "user_not_present"
    webauthn.UserNotVerified -> "user_not_verified"
    webauthn.InvalidBackupFlags -> "invalid_backup_flags"
    webauthn.MissingAttestedCredentialData -> "missing_attested_credential_data"
    webauthn.UnexpectedAttestedDataInAssertion ->
      "unexpected_attested_data_in_assertion"
    webauthn.InvalidCredentialIdLength -> "invalid_credential_id_length"
    webauthn.CredentialIdMismatch -> "credential_id_mismatch"
    webauthn.InvalidCoseKey -> "invalid_cose_key"
    webauthn.UnsupportedCoseAlgorithm -> "unsupported_cose_algorithm"
    webauthn.InvalidExtensionData -> "invalid_extension_data"
    webauthn.InvalidAssertionSignature -> "invalid_assertion_signature"
    webauthn.ClonedCredentialSuspected(..) -> "cloned_credential_suspected"
    webauthn.InvalidCryptoOutput -> "invalid_crypto_output"
    webauthn.IdentityRejected(_) -> "identity_rejected"
  }
}
