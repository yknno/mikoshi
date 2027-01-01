import gleam/bit_array
import gleam/crypto
import gleam/erlang/process
import gleam/int
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/time/timestamp
import mikoshi_kernel.{type Timestamp, type TokenHash}
import mitama_account/account.{
  type PendingAccountDeactivation, type SubjectRevocationReceipt,
}
import pog

/// Storage-level error surfaced by `mitama` repositories and injected `TxRunner`.
pub type StoreError {
  NotFound(String)
  Conflict(String)
  Retryable(String)
  StorageFailure(String)
}

pub type TxAbort {
  AbortTransaction
}

pub type TxError {
  AbortedByCallback
  TransactionStoreError(StoreError)
}

/// Callback-scoped error returned inside `with_write_tx` / `with_read_tx`.
pub type ScopedAbort(e) {
  AbortDomain(e)
  AbortStorage(StoreError)
}

/// Final outcome returned by `with_write_tx` / `with_read_tx`.
pub type ScopedTxError(e) {
  TxAborted(e)
  TxStorageError(StoreError)
}

/// Callback context provided inside a single PostgreSQL write transaction.
/// In production (`apps/mikoshi`), `revoke_subject` executes
/// `kukuri.withdraw_subject_with_repos` on the SAME `tx_conn` and SAME timestamp
/// (`pending_deactivation_timestamp(pending)`) and returns the unforgeable receipt.
pub type WriteTxContext {
  WriteTxContext(
    conn: pog.Connection,
    revoke_subject: fn(PendingAccountDeactivation) ->
      Result(SubjectRevocationReceipt, StoreError),
    classify_error: fn(pog.QueryError) -> StoreError,
  )
}

pub type ReadTxContext {
  ReadTxContext(
    conn: pog.Connection,
    classify_error: fn(pog.QueryError) -> StoreError,
  )
}

pub type TxRunner {
  TxRunner(
    run_write: fn(fn(WriteTxContext) -> Result(Nil, TxAbort)) ->
      Result(Nil, TxError),
    run_read: fn(fn(ReadTxContext) -> Result(Nil, TxAbort)) ->
      Result(Nil, TxError),
  )
}

type AttemptEvent(a) {
  AttemptStarted
  AttemptFinished(a)
}

/// Retry-safe write transaction helper using `AttemptStarted`/`AttemptFinished`
/// fencing (mirrors `kukuri/port/store.with_transaction`).
/// Also retries application-level `AbortStorage(Retryable(_))` aborts (such as
/// lock-set expansion retries) up to 3 times on both standalone and composed runners.
pub fn with_write_tx(
  runner: TxRunner,
  body: fn(WriteTxContext) -> Result(a, ScopedAbort(e)),
) -> Result(a, ScopedTxError(e)) {
  run_write_with_app_retry(runner.run_write, body, 1, 3)
}

fn run_write_with_app_retry(
  exec: fn(fn(WriteTxContext) -> Result(Nil, TxAbort)) -> Result(Nil, TxError),
  body: fn(WriteTxContext) -> Result(a, ScopedAbort(e)),
  attempt: Int,
  retries_left: Int,
) -> Result(a, ScopedTxError(e)) {
  case run_scoped(exec, body) {
    #(Error(TxStorageError(Retryable(_))) as err, True) ->
      case retries_left > 0 {
        True -> {
          process.sleep(attempt * 5)
          run_write_with_app_retry(exec, body, attempt + 1, retries_left - 1)
        }
        False -> err
      }
    #(result, _) -> result
  }
}

/// Retry-safe read transaction helper.
pub fn with_read_tx(
  runner: TxRunner,
  body: fn(ReadTxContext) -> Result(a, ScopedAbort(e)),
) -> Result(a, ScopedTxError(e)) {
  run_scoped(runner.run_read, body).0
}

fn run_scoped(
  exec: fn(fn(ctx) -> Result(Nil, TxAbort)) -> Result(Nil, TxError),
  body: fn(ctx) -> Result(a, ScopedAbort(e)),
) -> #(Result(a, ScopedTxError(e)), Bool) {
  let outcome_box = process.new_subject()
  let tx_res =
    exec(fn(ctx) {
      process.send(outcome_box, AttemptStarted)
      let outcome = body(ctx)
      process.send(outcome_box, AttemptFinished(outcome))
      case outcome {
        Ok(_) -> Ok(Nil)
        Error(_) -> Error(AbortTransaction)
      }
    })
  let last_outcome = drain_last_outcome(outcome_box, None)
  case tx_res, last_outcome {
    Ok(Nil), Some(Ok(val)) -> #(Ok(val), False)
    Ok(Nil), Some(Error(_)) -> #(
      Error(TxStorageError(StorageFailure("tx_committed_despite_abort"))),
      False,
    )
    Ok(Nil), None -> #(
      Error(TxStorageError(StorageFailure("tx_missing_callback_outcome"))),
      False,
    )
    Error(AbortedByCallback), Some(Error(AbortDomain(e))) -> #(
      Error(TxAborted(e)),
      False,
    )
    Error(AbortedByCallback), Some(Error(AbortStorage(Retryable(_) as se))) -> #(
      Error(TxStorageError(se)),
      True,
    )
    Error(AbortedByCallback), Some(Error(AbortStorage(se))) -> #(
      Error(TxStorageError(se)),
      False,
    )
    Error(AbortedByCallback), _ -> #(
      Error(TxStorageError(StorageFailure("tx_aborted_unexpectedly"))),
      False,
    )
    Error(TransactionStoreError(se)), _ -> #(Error(TxStorageError(se)), False)
  }
}

fn drain_last_outcome(
  box: process.Subject(AttemptEvent(a)),
  last: Option(a),
) -> Option(a) {
  case process.receive(box, within: 0) {
    Ok(AttemptStarted) -> drain_last_outcome(box, None)
    Ok(AttemptFinished(next)) -> drain_last_outcome(box, Some(next))
    Error(Nil) -> last
  }
}

pub type ClockPort {
  ClockPort(now: fn() -> Timestamp)
}

pub fn system_clock() -> ClockPort {
  ClockPort(now: fn() {
    let #(sec, _ns) =
      timestamp.system_time() |> timestamp.to_unix_seconds_and_nanoseconds
    let assert Ok(ts) = mikoshi_kernel.timestamp_from_unix_seconds(sec)
    ts
  })
}

pub fn fixed_clock(ts: Timestamp) -> ClockPort {
  ClockPort(now: fn() { ts })
}

pub type CryptoPort {
  CryptoPort(
    hash_onboarding_secret: fn(String) -> TokenHash,
    hash_equal: fn(TokenHash, TokenHash) -> Bool,
    random_secret: fn() -> String,
    random_id: fn(String) -> String,
  )
}

pub fn default_crypto() -> CryptoPort {
  CryptoPort(
    hash_onboarding_secret: hash_onboarding_secret,
    hash_equal: fn(a, b) {
      crypto.secure_compare(
        mikoshi_kernel.token_hash_to_bytes(a),
        mikoshi_kernel.token_hash_to_bytes(b),
      )
    },
    random_secret: fn() {
      crypto.strong_random_bytes(32)
      |> bit_array.base64_url_encode(False)
    },
    random_id: fn(prefix) {
      let suffix =
        crypto.strong_random_bytes(16)
        |> bit_array.base16_encode
        |> lower_ascii
      prefix <> "_" <> suffix
    },
  )
}

pub fn hash_onboarding_secret(secret: String) -> TokenHash {
  let digest =
    crypto.hash(crypto.Sha256, <<
      "mitama:onboarding-ticket:v1:":utf8,
      secret:utf8,
    >>)
  let assert Ok(h) = mikoshi_kernel.token_hash_from_bytes(digest)
  h
}

pub fn classify_pg_error(err: pog.QueryError) -> StoreError {
  case err {
    pog.ConstraintViolated(message:, constraint:, detail:) ->
      case constraint {
        "mitama_identities_active_uniq" ->
          Retryable("concurrent_identity_bind:" <> constraint)
        _ -> Conflict(message <> " (" <> constraint <> ": " <> detail <> ")")
      }
    pog.PostgresqlError(code:, name:, message:) ->
      case code {
        "40001" | "40P01" | "55P03" -> Retryable("pg_" <> code <> ":" <> name)
        "23505" -> Conflict(name <> ":" <> message)
        _ -> StorageFailure("pg_" <> code <> ":" <> name <> ":" <> message)
      }
    pog.ConnectionUnavailable -> Retryable("connection_unavailable")
    pog.QueryTimeout -> Retryable("query_timeout")
    pog.UnexpectedArgumentCount(expected:, got:) ->
      StorageFailure(
        "unexpected_arg_count:"
        <> int.to_string(expected)
        <> ":"
        <> int.to_string(got),
      )
    pog.UnexpectedArgumentType(expected:, got:) ->
      StorageFailure("unexpected_arg_type:" <> expected <> ":" <> got)
    pog.UnexpectedResultType(_) -> StorageFailure("unexpected_result_type")
  }
}

pub fn is_retryable_store_error(err: StoreError) -> Bool {
  case err {
    Retryable(_) -> True
    NotFound(_) | Conflict(_) | StorageFailure(_) -> False
  }
}

fn lower_ascii(s: String) -> String {
  lower_bits(<<s:utf8>>, <<>>)
}

fn lower_bits(in: BitArray, acc: BitArray) -> String {
  case in {
    <<>> -> bit_array.to_string(acc) |> result.unwrap("")
    <<b, rest:bits>> if b >= 0x41 && b <= 0x5A -> {
      let lo = b + 32
      lower_bits(rest, <<acc:bits, lo>>)
    }
    <<b, rest:bits>> -> lower_bits(rest, <<acc:bits, b>>)
    _ -> bit_array.to_string(acc) |> result.unwrap("")
  }
}
