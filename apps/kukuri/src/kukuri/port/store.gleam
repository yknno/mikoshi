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

pub type BclDeliveryState {
  BclPending(next_attempt_at: Timestamp)
  BclLeased(lease_until: Timestamp, lease_token: Int)
  BclDelivered(delivered_at: Timestamp)
}

pub type BclOutboxRecord {
  BclOutboxRecord(
    job: BackChannelLogoutJob,
    attempts: Int,
    lease_token: Int,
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
/// In Phase 1 PostgreSQL, `run_transaction` maps to a read-write `pog.transaction`
/// and `run_read_transaction` maps to `SET TRANSACTION READ ONLY` (no `FOR UPDATE`
/// locks; used for `public_jwks`, `get_consent_prompt`, `mint_backchannel_logout_token`,
/// and outbox inspection).
///
/// PostgreSQL locking & FK contract:
/// - Live write transactions lock existing rows strictly along the 9-node DAG:
///   `Client (1) -> Flow (2) -> Session (3) -> Consent (4) -> Grant (5) -> RefreshToken (6) -> BclOutbox (7) -> Keyring (8) -> PrivateKey (9)`
/// - `get_client` uses a plain `SELECT` (no `FOR UPDATE`) in OAuth/OIDC request
///   flows to avoid serializing all traffic per client; `get_client_for_update`
///   locks `Client` (rank 1) with `FOR NO KEY UPDATE` in single-table admin
///   mutations (never blocking concurrent child FK `FOR KEY SHARE` inserts).
/// - `get_flow` (2), `get_session` (3), `get_consent` (4), `get_grant` (5), and
///   `get_refresh_token` (6) acquire row locks (`SELECT ... FOR UPDATE`) inside
///   write transactions (plain `SELECT` in `run_read_transaction`).
/// - Brand-new row inserts (`insert_client`, `insert_flow`, `insert_session`,
///   `insert_grant`, `insert_refresh_token`) lock no pre-existing row of the
///   target table and may run before FK-referencing updates on already-locked
///   rows (for example, `insert_grant` immediately before `update_flow(CodeConsumed)`).
///   Note: in PostgreSQL, foreign key checks on `insert_grant`, `save_consent`,
///   `enqueue_bcl_jobs`, `insert_refresh_token`, and `update_flow(CodeConsumed)`
///   acquire implicit `FOR KEY SHARE` locks on referenced parent rows (`clients`,
///   `sessions`, `grants`). Therefore, any transaction that locks `Client (1)`
///   `FOR UPDATE` must stay single-table and never acquire locks on ranks 2-7.
/// - Updating an already-locked row (locked earlier in the same write
///   transaction at its DAG rank, or inserted in the same transaction) does not
///   acquire a new lock out of order.
/// - `get_keyring` uses a plain `SELECT` in `run_read_transaction` and
///   `SELECT ... FROM keyring_meta WHERE id = TRUE FOR SHARE` inside write
///   transactions that verify the active signing key (preventing
///   `READ COMMITTED` skew against concurrent `revoke_key_compromised`).
///   `get_keyring_for_update` uses `FOR UPDATE` inside keyring admin mutations
///   (rank 8, before `PrivateKey` rank 9) to avoid `FOR SHARE -> FOR UPDATE`
///   deadlocks.
/// - `list_grants_by_session`, `list_grants_by_subject_and_client`,
///   `list_grants_by_subject`, `list_sessions_by_subject`,
///   `list_refresh_tokens_by_grant`, and `list_refresh_tokens_by_grants` lock
///   rows in deterministic `ORDER BY id COLLATE "C"` order;
///   `delete_consents_by_subject` locks matching consent rows in deterministic
///   `ORDER BY client_id COLLATE "C"` order before deleting.
/// - `list_refresh_tokens_by_grants(grant_ids)` returns `Ok([])` when
///   `grant_ids == []`; otherwise it locks all matching refresh tokens across
///   all given grants in a single global `ORDER BY id COLLATE "C" FOR UPDATE`
///   query (used by multi-grant cascade revocations).
/// - Intra-table `Grant` (rank 5) and `RefreshToken` (rank 6) point locks must
///   be acquired in deterministic `ORDER BY id COLLATE "C"` order (token refresh
///   uses a single `list_refresh_tokens_by_grant` call rather than separate
///   point `get_refresh_token` calls for the presented token and its successor).
/// - `list_expired_active_sessions(now, limit)` returns `Ok([])` when `limit <= 0`
///   (never passes a negative `LIMIT` to SQL); otherwise it selects active sessions
///   with `effective_expires_at <= now` in deterministic `ORDER BY id COLLATE "C"`
///   order using `FOR UPDATE SKIP LOCKED`.
/// - `list_due_bcl_jobs(now, limit)` and `claim_due_bcl_jobs(now, lease_until, limit)`
///   return `Ok([])` when `limit <= 0` (never passes a negative `LIMIT` to SQL) and
///   order deterministically by
///   `(due_at ASC, triggered_at ASC, session_id COLLATE "C" ASC, client_id COLLATE "C" ASC)`.
/// - `claim_due_bcl_jobs(now, lease_until, limit)` atomically claims rows where
///   `(state = 'pending' AND next_attempt_at <= now) OR (state = 'leased' AND lease_until <= now)`
///   using `FOR UPDATE SKIP LOCKED`, increments `lease_token = lease_token + 1` on every
///   claim, increments `attempts = attempts + 1` when reclaiming an expired `BclLeased` row,
///   and transitions them to `BclLeased(lease_until, lease_token)`.
/// - `complete_bcl_job(session_id, client_id, expected_lease_token, delivered_at)` and
///   `retry_bcl_job(session_id, client_id, expected_lease_token, retry_at, error_message)`
///   enforce `expected_lease_token` fencing (returning `Conflict("bcl_lease_mismatch")` on
///   stale, mismatched, or missing lease tokens against an active `BclLeased` row).
/// - `purge_expired` deletes child-to-parent (using `FOR UPDATE SKIP LOCKED` or
///   `40P01` deadlock retry in PostgreSQL) and scrubs `Rotated.rotation_salt`
///   to `None` on surviving rotated refresh tokens once `rotated_at + 60s < cutoff`
///   (`cutoff - rotated_at > 60`).
pub type Repositories {
  Repositories(
    get_client: fn(ClientId) -> Result(Option(Client), StoreError),
    get_client_for_update: fn(ClientId) -> Result(Option(Client), StoreError),
    insert_client: fn(Client) -> Result(Nil, StoreError),
    update_client: fn(Client) -> Result(Nil, StoreError),
    get_keyring: fn() -> Result(Option(Keyring), StoreError),
    get_keyring_for_update: fn() -> Result(Option(Keyring), StoreError),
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
    list_expired_active_sessions: fn(Timestamp, Int) ->
      Result(List(Session), StoreError),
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
    list_refresh_tokens_by_grants: fn(List(GrantId)) ->
      Result(List(RefreshTokenRecord), StoreError),
    insert_refresh_token: fn(RefreshTokenRecord) -> Result(Nil, StoreError),
    update_refresh_token: fn(RefreshTokenRecord) -> Result(Nil, StoreError),
    enqueue_bcl_jobs: fn(List(BackChannelLogoutJob)) -> Result(Nil, StoreError),
    list_bcl_jobs: fn() -> Result(List(BclOutboxRecord), StoreError),
    list_due_bcl_jobs: fn(Timestamp, Int) ->
      Result(List(BclOutboxRecord), StoreError),
    claim_due_bcl_jobs: fn(Timestamp, Timestamp, Int) ->
      Result(List(BclOutboxRecord), StoreError),
    complete_bcl_job: fn(SessionId, ClientId, Option(Int), Timestamp) ->
      Result(Nil, StoreError),
    retry_bcl_job: fn(SessionId, ClientId, Option(Int), Timestamp, String) ->
      Result(Nil, StoreError),
    /// Deletes expired rows in FK-safe order (`bcl_outbox`, `refresh_tokens`,
    /// `flows`, `grants`, `sessions`, `consents`) while preserving active grants'
    /// `CodeConsumed` tombstones (R-29) and any referenced parent rows. Also scrubs
    /// `Rotated.rotation_salt` on surviving rotated tokens past max grace.
    /// Note: `Revoked.prior_successor_id` is historical audit metadata and must
    /// NOT carry `ON DELETE RESTRICT` in PostgreSQL.
    purge_expired: fn(Timestamp) -> Result(PurgeStats, StoreError),
  )
}

pub type Store {
  Store(
    run_transaction: fn(fn(Repositories) -> Result(Nil, TxAbort)) ->
      Result(Nil, TxError),
    run_read_transaction: fn(fn(Repositories) -> Result(Nil, TxAbort)) ->
      Result(Nil, TxError),
  )
}

/// Constructs a `Store` backed by a single transaction runner for both read and
/// write transactions (useful for simple test stubs).
pub fn new_unified_store(
  run_transaction: fn(fn(Repositories) -> Result(Nil, TxAbort)) ->
    Result(Nil, TxError),
) -> Store {
  Store(run_transaction: run_transaction, run_read_transaction: run_transaction)
}

/// Executes `body` inside a callback-scoped read-write transaction, committing on
/// `Ok` and rolling back on `Error` or raised exceptions (handled by the adapter).
pub fn with_transaction(
  store: Store,
  map_store_error: fn(StoreError) -> e,
  body: fn(Repositories) -> Result(a, e),
) -> Result(a, e) {
  run_scoped_transaction(store.run_transaction, map_store_error, body)
}

/// Executes `body` inside a callback-scoped read-only transaction.
pub fn with_read_transaction(
  store: Store,
  map_store_error: fn(StoreError) -> e,
  body: fn(Repositories) -> Result(a, e),
) -> Result(a, e) {
  run_scoped_transaction(store.run_read_transaction, map_store_error, body)
}

/// Retry-safe runner: drains all callback outcomes and keeps only the final attempt,
/// failing closed if an adapter commits despite an abort signal.
fn run_scoped_transaction(
  runner: fn(fn(Repositories) -> Result(Nil, TxAbort)) -> Result(Nil, TxError),
  map_store_error: fn(StoreError) -> e,
  body: fn(Repositories) -> Result(a, e),
) -> Result(a, e) {
  let outcome_subject = process.new_subject()
  let tx_result =
    runner(fn(repos) {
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
