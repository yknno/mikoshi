import gleam/dict.{type Dict}
import gleam/list
import gleam/option.{type Option, None, Some}
import kukuri/port/store.{type Store, Repositories, Store, Transaction}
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

type StatePid

type TxRef

pub type MemoryDb {
  MemoryDb(
    clients: Dict(ClientId, Client),
    keyring: Option(Keyring),
    private_keys: Dict(KeyId, BitArray),
    flows: Dict(AuthFlowId, AuthFlow),
    sessions: Dict(SessionId, Session),
    consents: Dict(#(Subject, ClientId), Consent),
    grants: Dict(GrantId, Grant),
    refresh_tokens: Dict(RefreshTokenId, RefreshTokenRecord),
    refresh_token_ids_by_hash: Dict(TokenHash, RefreshTokenId),
    bcl_jobs: List(BackChannelLogoutJob),
  )
}

@external(erlang, "kukuri_store_ffi", "start_state")
fn ffi_start_state(initial: MemoryDb) -> StatePid

@external(erlang, "kukuri_store_ffi", "begin_tx")
fn ffi_begin_tx(pid: StatePid) -> TxRef

@external(erlang, "kukuri_store_ffi", "tx_get")
fn ffi_tx_get(pid: StatePid, ref: TxRef) -> MemoryDb

@external(erlang, "kukuri_store_ffi", "tx_set")
fn ffi_tx_set(pid: StatePid, ref: TxRef, state: MemoryDb) -> Nil

@external(erlang, "kukuri_store_ffi", "tx_commit")
fn ffi_tx_commit(pid: StatePid, ref: TxRef) -> Nil

@external(erlang, "kukuri_store_ffi", "tx_rollback")
fn ffi_tx_rollback(pid: StatePid, ref: TxRef) -> Nil

fn empty_db() -> MemoryDb {
  MemoryDb(
    clients: dict.new(),
    keyring: None,
    private_keys: dict.new(),
    flows: dict.new(),
    sessions: dict.new(),
    consents: dict.new(),
    grants: dict.new(),
    refresh_tokens: dict.new(),
    refresh_token_ids_by_hash: dict.new(),
    bcl_jobs: [],
  )
}

/// Starts an isolated per-test in-memory store backed by a serialized Erlang process.
pub fn new_store() -> Store {
  let pid = ffi_start_state(empty_db())
  Store(begin_transaction: fn() {
    let ref = ffi_begin_tx(pid)
    let read = fn() { ffi_tx_get(pid, ref) }
    let write = fn(updater: fn(MemoryDb) -> MemoryDb) {
      let current = ffi_tx_get(pid, ref)
      ffi_tx_set(pid, ref, updater(current))
    }
    let repos =
      Repositories(
        get_client: fn(id) { dict.get(read().clients, id) },
        save_client: fn(client) {
          write(fn(db) {
            MemoryDb(
              ..db,
              clients: dict.insert(
                db.clients,
                kukuri_client.client_id(client),
                client,
              ),
            )
          })
        },
        get_keyring: fn() {
          case read().keyring {
            Some(ring) -> Ok(ring)
            None -> Error(Nil)
          }
        },
        save_keyring: fn(ring) {
          write(fn(db) { MemoryDb(..db, keyring: Some(ring)) })
        },
        get_private_key: fn(kid) { dict.get(read().private_keys, kid) },
        save_private_key: fn(kid, priv) {
          write(fn(db) {
            MemoryDb(
              ..db,
              private_keys: dict.insert(db.private_keys, kid, priv),
            )
          })
        },
        get_flow: fn(id) { dict.get(read().flows, id) },
        save_flow: fn(flow) {
          write(fn(db) {
            MemoryDb(
              ..db,
              flows: dict.insert(db.flows, kukuri_flow.flow_id(flow), flow),
            )
          })
        },
        get_session: fn(id) { dict.get(read().sessions, id) },
        save_session: fn(session) {
          write(fn(db) {
            MemoryDb(
              ..db,
              sessions: dict.insert(
                db.sessions,
                kukuri_session.session_id(session),
                session,
              ),
            )
          })
        },
        get_consent: fn(subject, client_id) {
          dict.get(read().consents, #(subject, client_id))
        },
        save_consent: fn(c) {
          write(fn(db) {
            let key = #(
              consent.consent_subject(c),
              consent.consent_client_id(c),
            )
            MemoryDb(..db, consents: dict.insert(db.consents, key, c))
          })
        },
        get_grant: fn(id) { dict.get(read().grants, id) },
        save_grant: fn(g) {
          write(fn(db) {
            MemoryDb(..db, grants: dict.insert(db.grants, grant.grant_id(g), g))
          })
        },
        get_refresh_token: fn(id) { dict.get(read().refresh_tokens, id) },
        get_refresh_token_by_hash: fn(token_hash) {
          let db = read()
          case dict.get(db.refresh_token_ids_by_hash, token_hash) {
            Ok(id) -> dict.get(db.refresh_tokens, id)
            Error(_) -> Error(Nil)
          }
        },
        save_refresh_token: fn(rt) {
          write(fn(db) {
            let id = refresh.refresh_token_id(rt)
            let token_hash = refresh.refresh_token_hash(rt)
            MemoryDb(
              ..db,
              refresh_tokens: dict.insert(db.refresh_tokens, id, rt),
              refresh_token_ids_by_hash: dict.insert(
                db.refresh_token_ids_by_hash,
                token_hash,
                id,
              ),
            )
          })
        },
        enqueue_bcl_jobs: fn(jobs) {
          write(fn(db) {
            MemoryDb(..db, bcl_jobs: list.append(db.bcl_jobs, jobs))
          })
        },
        list_bcl_jobs: fn() { read().bcl_jobs },
      )
    Transaction(
      repos: repos,
      commit: fn() { ffi_tx_commit(pid, ref) },
      rollback: fn() { ffi_tx_rollback(pid, ref) },
    )
  })
}
