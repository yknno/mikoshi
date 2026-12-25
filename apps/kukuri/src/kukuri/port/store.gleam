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

/// Repository operations scoped to a single transaction boundary.
/// In Phase 1 PostgreSQL, `with_transaction` maps directly to a DB transaction
/// supporting `SELECT ... FOR UPDATE` and atomic session + BCL outbox writes.
pub type Repositories {
  Repositories(
    get_client: fn(ClientId) -> Result(Client, Nil),
    save_client: fn(Client) -> Nil,
    get_keyring: fn() -> Result(Keyring, Nil),
    save_keyring: fn(Keyring) -> Nil,
    get_private_key: fn(KeyId) -> Result(BitArray, Nil),
    save_private_key: fn(KeyId, BitArray) -> Nil,
    get_flow: fn(AuthFlowId) -> Result(AuthFlow, Nil),
    save_flow: fn(AuthFlow) -> Nil,
    get_session: fn(SessionId) -> Result(Session, Nil),
    save_session: fn(Session) -> Nil,
    get_consent: fn(Subject, ClientId) -> Result(Consent, Nil),
    save_consent: fn(Consent) -> Nil,
    get_grant: fn(GrantId) -> Result(Grant, Nil),
    save_grant: fn(Grant) -> Nil,
    get_refresh_token: fn(RefreshTokenId) -> Result(RefreshTokenRecord, Nil),
    get_refresh_token_by_hash: fn(TokenHash) -> Result(RefreshTokenRecord, Nil),
    save_refresh_token: fn(RefreshTokenRecord) -> Nil,
    enqueue_bcl_jobs: fn(List(BackChannelLogoutJob)) -> Nil,
    list_bcl_jobs: fn() -> List(BackChannelLogoutJob),
  )
}

pub type Transaction {
  Transaction(repos: Repositories, commit: fn() -> Nil, rollback: fn() -> Nil)
}

pub type Store {
  Store(begin_transaction: fn() -> Transaction)
}

@external(erlang, "kukuri_store_ffi", "run_with_rollback")
fn run_with_rollback(
  body: fn() -> Result(a, e),
  on_commit: fn() -> Nil,
  on_rollback: fn() -> Nil,
) -> Result(a, e)

/// Executes `body` inside a serialized transaction, committing on `Ok` and
/// rolling back all mutations on `Error` or raised exceptions.
pub fn with_transaction(
  store: Store,
  body: fn(Repositories) -> Result(a, e),
) -> Result(a, e) {
  let tx = store.begin_transaction()
  run_with_rollback(fn() { body(tx.repos) }, tx.commit, tx.rollback)
}
