import gleam/erlang/process
import gleam/option.{type Option, None, Some}
import kukuri_client.{type Client}
import kukuri_flow.{type AuthFlow}
import kukuri_grant/consent.{type Consent}
import kukuri_grant/grant.{type Grant}
import kukuri_grant/refresh.{type RefreshTokenRecord}
import kukuri_keyring.{type Keyring}
import kukuri_session.{type BackChannelLogoutJob, type Session}
import mikoshi_kernel.{
  type AuthFlowId, type ClientId, type GrantId, type KeyId, type RefreshTokenId,
  type SessionId, type Subject, type TokenHash,
}

pub type StoreError {
  Conflict(String)
  StorageFailure(String)
}

pub type TxAbort {
  AbortTransaction
}

pub type TxError {
  AbortedByCallback
  TransactionStoreError(StoreError)
}

/// Repository operations scoped to a single transaction boundary.
/// In Phase 1 PostgreSQL, `run_transaction` maps directly to `pog.transaction`
/// (callback-scoped commit/rollback with no FFI inside the port).
pub type Repositories {
  Repositories(
    get_client: fn(ClientId) -> Result(Option(Client), StoreError),
    save_client: fn(Client) -> Result(Nil, StoreError),
    get_keyring: fn() -> Result(Option(Keyring), StoreError),
    init_keyring: fn(Keyring) -> Result(Nil, StoreError),
    update_keyring: fn(Keyring) -> Result(Nil, StoreError),
    get_private_key: fn(KeyId) -> Result(Option(BitArray), StoreError),
    save_private_key: fn(KeyId, BitArray) -> Result(Nil, StoreError),
    delete_private_key: fn(KeyId) -> Result(Nil, StoreError),
    get_flow: fn(AuthFlowId) -> Result(Option(AuthFlow), StoreError),
    save_flow: fn(AuthFlow) -> Result(Nil, StoreError),
    get_session: fn(SessionId) -> Result(Option(Session), StoreError),
    save_session: fn(Session) -> Result(Nil, StoreError),
    get_consent: fn(Subject, ClientId) -> Result(Option(Consent), StoreError),
    save_consent: fn(Consent) -> Result(Nil, StoreError),
    get_grant: fn(GrantId) -> Result(Option(Grant), StoreError),
    save_grant: fn(Grant) -> Result(Nil, StoreError),
    get_refresh_token: fn(RefreshTokenId) ->
      Result(Option(RefreshTokenRecord), StoreError),
    get_refresh_token_by_hash: fn(TokenHash) ->
      Result(Option(RefreshTokenRecord), StoreError),
    save_refresh_token: fn(RefreshTokenRecord) -> Result(Nil, StoreError),
    enqueue_bcl_jobs: fn(List(BackChannelLogoutJob)) -> Result(Nil, StoreError),
    list_bcl_jobs: fn() -> Result(List(BackChannelLogoutJob), StoreError),
  )
}

pub type Store {
  Store(
    run_transaction: fn(fn(Repositories) -> Result(Nil, TxAbort)) ->
      Result(Nil, TxError),
  )
}

/// Executes `body` inside a callback-scoped transaction, committing on `Ok`
/// and rolling back on `Error` or raised exceptions (handled by the adapter).
/// Retry-safe: drains all callback outcomes and keeps only the final attempt,
/// failing closed if an adapter commits despite an abort signal.
pub fn with_transaction(
  store: Store,
  map_store_error: fn(StoreError) -> e,
  body: fn(Repositories) -> Result(a, e),
) -> Result(a, e) {
  let outcome_subject = process.new_subject()
  let tx_result =
    store.run_transaction(fn(repos) {
      let outcome = body(repos)
      process.send(outcome_subject, outcome)
      case outcome {
        Ok(_) -> Ok(Nil)
        Error(_) -> Error(AbortTransaction)
      }
    })
  let last_outcome = drain_last_outcome(outcome_subject, None)
  case tx_result, last_outcome {
    Ok(Nil), Some(Ok(value)) -> Ok(value)
    Ok(Nil), Some(Error(_)) ->
      Error(
        map_store_error(StorageFailure(
          "transaction committed despite callback abort",
        )),
      )
    Ok(Nil), None ->
      Error(
        map_store_error(StorageFailure("transaction missing callback outcome")),
      )
    Error(AbortedByCallback), Some(Error(err)) -> Error(err)
    Error(AbortedByCallback), Some(Ok(_)) | Error(AbortedByCallback), None ->
      Error(map_store_error(StorageFailure("transaction aborted unexpectedly")))
    Error(TransactionStoreError(store_err)), _ ->
      Error(map_store_error(store_err))
  }
}

fn drain_last_outcome(
  subject: process.Subject(a),
  last: Option(a),
) -> Option(a) {
  case process.receive(subject, within: 0) {
    Ok(next) -> drain_last_outcome(subject, Some(next))
    Error(Nil) -> last
  }
}
