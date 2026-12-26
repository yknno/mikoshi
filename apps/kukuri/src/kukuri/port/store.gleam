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
  type SessionId, type Subject, type Timestamp,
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

pub type BclDeliveryState {
  BclPending(next_attempt_at: Timestamp)
  BclDelivered(delivered_at: Timestamp)
}

pub type BclOutboxRecord {
  BclOutboxRecord(
    job: BackChannelLogoutJob,
    attempts: Int,
    last_error: Option(String),
    state: BclDeliveryState,
  )
}

pub type PurgeStats {
  PurgeStats(
    flows_deleted: Int,
    sessions_deleted: Int,
    grants_deleted: Int,
    refresh_tokens_deleted: Int,
    bcl_jobs_deleted: Int,
    consents_deleted: Int,
  )
}

/// Repository operations scoped to a single transaction boundary.
/// In Phase 1 PostgreSQL, `run_transaction` maps directly to `pog.transaction`
/// (callback-scoped commit/rollback with no FFI inside the port).
///
/// PostgreSQL locking & FK contract:
/// - Live transactions lock existing rows strictly along the DAG:
///   `Client -> Flow -> Session -> Consent -> Grant -> RefreshToken -> Keyring -> PrivateKey`
///   (inserts of brand-new rows such as `insert_session` / `insert_grant` run
///   before FK-referencing updates and lock no pre-existing rows).
/// - `get_flow`, `get_session`, `get_consent`, `get_grant`, and `get_refresh_token`
///   acquire row locks (`SELECT ... FOR UPDATE`) inside write transactions.
/// - `list_grants_by_session`, `list_grants_by_subject_and_client`,
///   `list_grants_by_subject`, `list_sessions_by_subject`, and
///   `list_refresh_tokens_by_grant` lock rows in deterministic
///   `ORDER BY id COLLATE "C"` order; `delete_consents_by_subject` locks
///   matching consent rows in deterministic `ORDER BY client_id COLLATE "C"`
///   order before deleting.
/// - `purge_expired` deletes child-to-parent and should use `FOR UPDATE SKIP LOCKED`
///   (or `40P01` deadlock retry) in PostgreSQL to avoid contending with live traffic.
pub type Repositories {
  Repositories(
    get_client: fn(ClientId) -> Result(Option(Client), StoreError),
    insert_client: fn(Client) -> Result(Nil, StoreError),
    update_client: fn(Client) -> Result(Nil, StoreError),
    get_keyring: fn() -> Result(Option(Keyring), StoreError),
    init_keyring: fn(Keyring) -> Result(Nil, StoreError),
    update_keyring: fn(Keyring) -> Result(Nil, StoreError),
    get_private_key: fn(KeyId) -> Result(Option(BitArray), StoreError),
    insert_private_key: fn(KeyId, BitArray) -> Result(Nil, StoreError),
    delete_private_key: fn(KeyId) -> Result(Nil, StoreError),
    get_flow: fn(AuthFlowId) -> Result(Option(AuthFlow), StoreError),
    insert_flow: fn(AuthFlow) -> Result(Nil, StoreError),
    update_flow: fn(AuthFlow) -> Result(Nil, StoreError),
    get_session: fn(SessionId) -> Result(Option(Session), StoreError),
    list_sessions_by_subject: fn(Subject) -> Result(List(Session), StoreError),
    insert_session: fn(Session) -> Result(Nil, StoreError),
    update_session: fn(Session) -> Result(Nil, StoreError),
    get_consent: fn(Subject, ClientId) -> Result(Option(Consent), StoreError),
    save_consent: fn(Consent) -> Result(Nil, StoreError),
    delete_consent: fn(Subject, ClientId) -> Result(Nil, StoreError),
    delete_consents_by_subject: fn(Subject) -> Result(Int, StoreError),
    get_grant: fn(GrantId) -> Result(Option(Grant), StoreError),
    list_grants_by_session: fn(SessionId) -> Result(List(Grant), StoreError),
    list_grants_by_subject_and_client: fn(Subject, ClientId) ->
      Result(List(Grant), StoreError),
    list_grants_by_subject: fn(Subject) -> Result(List(Grant), StoreError),
    insert_grant: fn(Grant) -> Result(Nil, StoreError),
    update_grant: fn(Grant) -> Result(Nil, StoreError),
    get_refresh_token: fn(RefreshTokenId) ->
      Result(Option(RefreshTokenRecord), StoreError),
    list_refresh_tokens_by_grant: fn(GrantId) ->
      Result(List(RefreshTokenRecord), StoreError),
    insert_refresh_token: fn(RefreshTokenRecord) -> Result(Nil, StoreError),
    update_refresh_token: fn(RefreshTokenRecord) -> Result(Nil, StoreError),
    enqueue_bcl_jobs: fn(List(BackChannelLogoutJob)) -> Result(Nil, StoreError),
    list_bcl_jobs: fn() -> Result(List(BclOutboxRecord), StoreError),
    list_due_bcl_jobs: fn(Timestamp, Int) ->
      Result(List(BclOutboxRecord), StoreError),
    complete_bcl_job: fn(SessionId, ClientId, Timestamp) ->
      Result(Nil, StoreError),
    retry_bcl_job: fn(SessionId, ClientId, Timestamp, String) ->
      Result(Nil, StoreError),
    /// Deletes expired rows in FK-safe order (`bcl_outbox`, `refresh_tokens`,
    /// `flows`, `grants`, `sessions`, `consents`) while preserving active grants'
    /// `CodeConsumed` tombstones (R-29) and any referenced parent rows.
    /// Note: `Revoked.prior_successor_id` is historical audit metadata and must
    /// NOT carry `ON DELETE RESTRICT` in PostgreSQL.
    purge_expired: fn(Timestamp) -> Result(PurgeStats, StoreError),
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
