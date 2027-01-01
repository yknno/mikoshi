import gleam/dynamic/decode
import gleam/option.{type Option, None, Some}
import gleam/result
import mikoshi_kernel.{type LoginAttemptId, type Timestamp}
import mikoshi_kernel/credential.{type LoginAttemptCookie, type LoginStateToken}
import pog
import yata/postgres/schema
import yata_authn/attempt

pub type AttemptStoreError {
  AttemptNotFound
  AttemptCsrfRejected
  AttemptExpiredError
  AttemptAlreadyConsumedError
  AttemptStorageFailure(String)
}

pub fn insert_attempt(
  conn: pog.Connection,
  att: attempt.OidcAttempt,
) -> Result(Nil, AttemptStoreError) {
  let #(tid, tct, thash) = case attempt.attempt_bound_ticket(att) {
    None -> #(None, None, None)
    Some(masked) -> #(
      Some(
        mikoshi_kernel.onboarding_ticket_id_to_string(attempt.masked_ticket_id(
          masked,
        )),
      ),
      Some(attempt.masked_ticket_ciphertext(masked)),
      Some(
        mikoshi_kernel.token_hash_to_bytes(attempt.masked_ticket_hash(masked)),
      ),
    )
  }
  pog.query(
    "INSERT INTO yata_login_attempts (id, flow_id, state_hash, cookie_hash, onboarding_ticket_id, onboarding_ticket_ciphertext, onboarding_ticket_hash, created_at, expires_at, consumed_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL)",
  )
  |> pog.parameter(
    pog.text(mikoshi_kernel.login_attempt_id_to_string(attempt.attempt_id(att))),
  )
  |> pog.parameter(
    pog.text(
      mikoshi_kernel.auth_flow_id_to_string(attempt.attempt_auth_flow_id(att)),
    ),
  )
  |> pog.parameter(
    pog.bytea(
      mikoshi_kernel.token_hash_to_bytes(attempt.attempt_state_hash(att)),
    ),
  )
  |> pog.parameter(
    pog.bytea(
      mikoshi_kernel.token_hash_to_bytes(attempt.attempt_cookie_hash(att)),
    ),
  )
  |> pog.parameter(pog.nullable(pog.text, tid))
  |> pog.parameter(pog.nullable(pog.bytea, tct))
  |> pog.parameter(pog.nullable(pog.bytea, thash))
  |> pog.parameter(
    pog.int(
      mikoshi_kernel.timestamp_to_unix_seconds(attempt.attempt_created_at(att)),
    ),
  )
  |> pog.parameter(
    pog.int(
      mikoshi_kernel.timestamp_to_unix_seconds(attempt.attempt_expires_at(att)),
    ),
  )
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.replace_error(AttemptStorageFailure("insert_attempt_failed"))
}

/// Atomically verifies and consumes a pending login attempt under `FOR UPDATE`.
/// Security rule (Spec v3 §4.2): on `AttemptCsrfMismatch`, `consumed_at` is NOT
/// modified so a forged cookie/state cannot destroy a legitimate user's tab.
pub fn consume_attempt_tx(
  conn: pog.Connection,
  attempt_id: LoginAttemptId,
  cookie: LoginAttemptCookie,
  state_token: LoginStateToken,
  now: Timestamp,
  crypto: attempt.AttemptCrypto,
) -> Result(attempt.ConsumedAttempt, AttemptStoreError) {
  let tx_res =
    pog.transaction(conn, fn(tx) {
      use row_opt <- result.try(
        pog.query(
          "SELECT id, flow_id, state_hash, cookie_hash, onboarding_ticket_id, onboarding_ticket_ciphertext, onboarding_ticket_hash, created_at, expires_at, consumed_at FROM yata_login_attempts WHERE id = $1 FOR UPDATE",
        )
        |> pog.parameter(
          pog.text(mikoshi_kernel.login_attempt_id_to_string(attempt_id)),
        )
        |> pog.returning(attempt_decoder())
        |> pog.execute(tx)
        |> result.replace_error(AttemptStorageFailure("select_attempt_failed"))
        |> result.map(fn(r) {
          case r.rows {
            [] -> None
            [row, ..] -> Some(row)
          }
        }),
      )
      use row <- result.try(case row_opt {
        None -> Error(AttemptNotFound)
        Some(r) -> Ok(r)
      })
      use att <- result.try(decode_attempt_row(row))
      case attempt.consume_attempt(att, cookie, state_token, now, crypto) {
        Error(attempt.AttemptCsrfMismatch) -> Error(AttemptCsrfRejected)
        Error(attempt.AttemptExpired) -> Error(AttemptExpiredError)
        Error(attempt.AttemptAlreadyConsumed) ->
          Error(AttemptAlreadyConsumedError)
        Error(_) -> Error(AttemptStorageFailure("attempt_consume_failed"))
        Ok(consumed) -> {
          use updated <- result.try(
            pog.query(
              "UPDATE yata_login_attempts SET consumed_at = $2 WHERE id = $1 AND consumed_at IS NULL",
            )
            |> pog.parameter(
              pog.text(mikoshi_kernel.login_attempt_id_to_string(attempt_id)),
            )
            |> pog.parameter(
              pog.int(mikoshi_kernel.timestamp_to_unix_seconds(now)),
            )
            |> pog.execute(tx)
            |> result.replace_error(AttemptStorageFailure(
              "update_attempt_failed",
            )),
          )
          case updated.count == 1 {
            True -> Ok(consumed)
            False -> Error(AttemptAlreadyConsumedError)
          }
        }
      }
    })
  case tx_res {
    Ok(consumed) -> Ok(consumed)
    Error(pog.TransactionRolledBack(err)) -> Error(err)
    Error(pog.TransactionQueryError(_)) ->
      Error(AttemptStorageFailure("consume_tx_failed"))
  }
}

pub fn purge_expired(
  conn: pog.Connection,
  now: Timestamp,
) -> Result(Int, AttemptStoreError) {
  let #(lock_class, lock_obj) = schema.purge_advisory_lock_key()
  let tx_res =
    pog.transaction(conn, fn(tx) {
      use locked <- result.try(
        pog.query("SELECT pg_try_advisory_xact_lock($1, $2)")
        |> pog.parameter(pog.int(lock_class))
        |> pog.parameter(pog.int(lock_obj))
        |> pog.returning({
          use ok <- decode.field(0, decode.bool)
          decode.success(ok)
        })
        |> pog.execute(tx)
        |> result.replace_error(AttemptStorageFailure("purge_lock_failed"))
        |> result.map(fn(r) {
          case r.rows {
            [True] -> True
            _ -> False
          }
        }),
      )
      case locked {
        False -> Ok(0)
        True -> {
          let now_sec = mikoshi_kernel.timestamp_to_unix_seconds(now)
          use attempts_purged <- result.try(
            pog.query("DELETE FROM yata_login_attempts WHERE expires_at <= $1")
            |> pog.parameter(pog.int(now_sec))
            |> pog.execute(tx)
            |> result.map(fn(r) { r.count })
            |> result.replace_error(AttemptStorageFailure("purge_delete_failed")),
          )
          use challenges_purged <- result.try(
            pog.query(
              "DELETE FROM yata_passkey_challenges WHERE expires_at <= $1",
            )
            |> pog.parameter(pog.int(now_sec))
            |> pog.execute(tx)
            |> result.map(fn(r) { r.count })
            |> result.replace_error(AttemptStorageFailure(
              "purge_passkey_delete_failed",
            )),
          )
          Ok(attempts_purged + challenges_purged)
        }
      }
    })
  case tx_res {
    Ok(n) -> Ok(n)
    Error(pog.TransactionRolledBack(err)) -> Error(err)
    Error(pog.TransactionQueryError(_)) ->
      Error(AttemptStorageFailure("purge_tx_failed"))
  }
}

type AttemptRow {
  AttemptRow(
    id: String,
    flow_id: String,
    state_hash: BitArray,
    cookie_hash: BitArray,
    ticket_id: Option(String),
    ticket_ciphertext: Option(BitArray),
    ticket_hash: Option(BitArray),
    created_at: Int,
    expires_at: Int,
    consumed_at: Option(Int),
  )
}

fn attempt_decoder() -> decode.Decoder(AttemptRow) {
  use id <- decode.field(0, decode.string)
  use flow_id <- decode.field(1, decode.string)
  use state_hash <- decode.field(2, decode.bit_array)
  use cookie_hash <- decode.field(3, decode.bit_array)
  use ticket_id <- decode.field(4, decode.optional(decode.string))
  use ticket_ciphertext <- decode.field(5, decode.optional(decode.bit_array))
  use ticket_hash <- decode.field(6, decode.optional(decode.bit_array))
  use created_at <- decode.field(7, decode.int)
  use expires_at <- decode.field(8, decode.int)
  use consumed_at <- decode.field(9, decode.optional(decode.int))
  decode.success(AttemptRow(
    id:,
    flow_id:,
    state_hash:,
    cookie_hash:,
    ticket_id:,
    ticket_ciphertext:,
    ticket_hash:,
    created_at:,
    expires_at:,
    consumed_at:,
  ))
}

fn decode_attempt_row(
  row: AttemptRow,
) -> Result(attempt.OidcAttempt, AttemptStoreError) {
  use id <- result.try(
    mikoshi_kernel.new_login_attempt_id(row.id)
    |> result.replace_error(AttemptStorageFailure("invalid_attempt_id")),
  )
  use flow_id <- result.try(
    mikoshi_kernel.new_auth_flow_id(row.flow_id)
    |> result.replace_error(AttemptStorageFailure("invalid_flow_id")),
  )
  use state_hash <- result.try(
    mikoshi_kernel.token_hash_from_bytes(row.state_hash)
    |> result.replace_error(AttemptStorageFailure("invalid_state_hash")),
  )
  use cookie_hash <- result.try(
    mikoshi_kernel.token_hash_from_bytes(row.cookie_hash)
    |> result.replace_error(AttemptStorageFailure("invalid_cookie_hash")),
  )
  use created_at <- result.try(
    mikoshi_kernel.timestamp_from_unix_seconds(row.created_at)
    |> result.replace_error(AttemptStorageFailure("invalid_created_at")),
  )
  use expires_at <- result.try(
    mikoshi_kernel.timestamp_from_unix_seconds(row.expires_at)
    |> result.replace_error(AttemptStorageFailure("invalid_expires_at")),
  )
  use state <- result.try(case row.consumed_at {
    None -> Ok(attempt.AttemptPending)
    Some(sec) ->
      mikoshi_kernel.timestamp_from_unix_seconds(sec)
      |> result.map(attempt.AttemptConsumed)
      |> result.replace_error(AttemptStorageFailure("invalid_consumed_at"))
  })
  use bound_ticket <- result.try(
    case row.ticket_id, row.ticket_ciphertext, row.ticket_hash {
      None, None, None -> Ok(None)
      Some(tid_raw), Some(ct), Some(th_bytes) -> {
        use tid <- result.try(
          mikoshi_kernel.new_onboarding_ticket_id(tid_raw)
          |> result.replace_error(AttemptStorageFailure("invalid_ticket_id")),
        )
        use th <- result.try(
          mikoshi_kernel.token_hash_from_bytes(th_bytes)
          |> result.replace_error(AttemptStorageFailure("invalid_ticket_hash")),
        )
        attempt.new_masked_onboarding_ticket(tid, ct, th)
        |> result.map(Some)
        |> result.replace_error(AttemptStorageFailure("invalid_masked_ticket"))
      }
      _, _, _ ->
        Error(AttemptStorageFailure("inconsistent_bound_ticket_columns"))
    },
  )
  attempt.from_stored(
    id: id,
    auth_flow_id: flow_id,
    state_hash: state_hash,
    cookie_hash: cookie_hash,
    bound_ticket: bound_ticket,
    created_at: created_at,
    expires_at: expires_at,
    state: state,
  )
  |> result.replace_error(AttemptStorageFailure("invalid_attempt_row"))
}
