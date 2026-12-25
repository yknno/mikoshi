import gleam/dict.{type Dict}
import gleam/erlang/process.{type Pid, type Subject}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import kukuri/port/store.{
  type Store, type StoreError, AbortedByCallback, Conflict, Repositories,
  StorageFailure, Store, TransactionStoreError,
}
import kukuri_client.{type Client}
import kukuri_flow.{type AuthFlow}
import kukuri_grant/consent.{type Consent}
import kukuri_grant/grant.{type Grant}
import kukuri_grant/refresh.{type RefreshTokenRecord}
import kukuri_keyring.{type Keyring}
import kukuri_session.{type BackChannelLogoutJob, type Session}
import mikoshi_kernel.{
  type AuthFlowId, type ClientId, type GrantId, type KeyId, type RefreshTokenId,
  type SessionId, type Subject as UserSubject, type TokenHash,
}

const actor_timeout_ms = 5000

pub type MemoryDb {
  MemoryDb(
    clients: Dict(ClientId, Client),
    keyring: Option(Keyring),
    private_keys: Dict(KeyId, BitArray),
    flows: Dict(AuthFlowId, AuthFlow),
    sessions: Dict(SessionId, Session),
    consents: Dict(#(UserSubject, ClientId), Consent),
    grants: Dict(GrantId, Grant),
    refresh_tokens: Dict(RefreshTokenId, RefreshTokenRecord),
    refresh_token_ids_by_hash: Dict(TokenHash, RefreshTokenId),
    bcl_jobs: List(BackChannelLogoutJob),
  )
}

type StoreMessage {
  BeginSnapshot(
    owner: Pid,
    reply: Subject(Result(#(Int, MemoryDb), StoreError)),
  )
  ReleaseOwner(owner: Pid)
  CommitSnapshot(
    owner: Pid,
    expected_version: Int,
    next_db: MemoryDb,
    reply: Subject(Result(Nil, StoreError)),
  )
}

type WorkingMessage {
  ReadWorking(reply: Subject(MemoryDb))
  WriteWorking(
    updater: fn(MemoryDb) -> Result(MemoryDb, StoreError),
    reply: Subject(Result(Nil, StoreError)),
  )
  FinishWorking(reply: Subject(#(Bool, MemoryDb)))
  StopWorking
}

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

fn handle_store_message(
  state: #(Int, MemoryDb, List(Pid)),
  message: StoreMessage,
) -> actor.Next(#(Int, MemoryDb, List(Pid)), StoreMessage) {
  let #(version, db, owners) = state
  case message {
    BeginSnapshot(owner:, reply:) -> {
      let live_owners = list.filter(owners, process.is_alive)
      case list.contains(live_owners, owner) {
        True -> {
          process.send(
            reply,
            Error(StorageFailure("reentrant_transaction_not_supported")),
          )
          actor.continue(#(version, db, live_owners))
        }
        False -> {
          process.send(reply, Ok(#(version, db)))
          actor.continue(#(version, db, [owner, ..live_owners]))
        }
      }
    }
    ReleaseOwner(owner:) -> {
      let next_owners = list.filter(owners, fn(pid) { pid != owner })
      actor.continue(#(version, db, next_owners))
    }
    CommitSnapshot(owner:, expected_version:, next_db:, reply:) -> {
      let next_owners = list.filter(owners, fn(pid) { pid != owner })
      case expected_version == version {
        True -> {
          process.send(reply, Ok(Nil))
          actor.continue(#(version + 1, next_db, next_owners))
        }
        False -> {
          process.send(
            reply,
            Error(Conflict("concurrent_transaction_conflict")),
          )
          actor.continue(#(version, db, next_owners))
        }
      }
    }
  }
}

fn handle_working_message(
  state: #(Bool, MemoryDb),
  message: WorkingMessage,
) -> actor.Next(#(Bool, MemoryDb), WorkingMessage) {
  let #(_dirty, db) = state
  case message {
    ReadWorking(reply:) -> {
      process.send(reply, db)
      actor.continue(state)
    }
    WriteWorking(updater:, reply:) ->
      case updater(db) {
        Ok(next_db) -> {
          process.send(reply, Ok(Nil))
          actor.continue(#(True, next_db))
        }
        Error(err) -> {
          process.send(reply, Error(err))
          actor.continue(state)
        }
      }
    FinishWorking(reply:) -> {
      process.send(reply, state)
      actor.stop()
    }
    StopWorking -> actor.stop()
  }
}

fn lookup(dict_val: Dict(k, v), key: k) -> Result(Option(v), StoreError) {
  Ok(option.from_result(dict.get(dict_val, key)))
}

/// Starts an isolated in-memory store backed by pure-Gleam OTP actors (zero FFI).
/// Intended as a lightweight unit-test fake implementing the callback `Store` port;
/// real row-level locking and concurrency guarantees are tested against PostgreSQL.
pub fn new_store() -> Store {
  let assert Ok(started) =
    actor.new(#(0, empty_db(), []))
    |> actor.on_message(handle_store_message)
    |> actor.start
  let store_subject = started.data
  Store(run_transaction: fn(callback) {
    let caller_pid = process.self()
    case
      actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
        BeginSnapshot(owner: caller_pid, reply: r)
      })
    {
      Error(err) -> Error(TransactionStoreError(err))
      Ok(#(version, snapshot)) -> {
        let assert Ok(working_started) =
          actor.new(#(False, snapshot))
          |> actor.on_message(handle_working_message)
          |> actor.start
        let working_subject = working_started.data
        let read = fn() {
          actor.call(
            working_subject,
            waiting: actor_timeout_ms,
            sending: ReadWorking,
          )
        }
        let write = fn(updater: fn(MemoryDb) -> MemoryDb) {
          actor.call(
            working_subject,
            waiting: actor_timeout_ms,
            sending: WriteWorking(fn(db) { Ok(updater(db)) }, _),
          )
        }
        let try_write = fn(
          updater: fn(MemoryDb) -> Result(MemoryDb, StoreError),
        ) {
          actor.call(
            working_subject,
            waiting: actor_timeout_ms,
            sending: WriteWorking(updater, _),
          )
        }
        let repos =
          Repositories(
            get_client: fn(id) { lookup(read().clients, id) },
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
            get_keyring: fn() { Ok(read().keyring) },
            init_keyring: fn(ring) {
              try_write(fn(db) {
                case db.keyring {
                  Some(_) -> Error(Conflict("keyring_already_initialized"))
                  None -> Ok(MemoryDb(..db, keyring: Some(ring)))
                }
              })
            },
            update_keyring: fn(ring) {
              try_write(fn(db) {
                case db.keyring {
                  None -> Error(StorageFailure("keyring_not_initialized"))
                  Some(_) -> Ok(MemoryDb(..db, keyring: Some(ring)))
                }
              })
            },
            get_private_key: fn(kid) { lookup(read().private_keys, kid) },
            save_private_key: fn(kid, priv) {
              write(fn(db) {
                MemoryDb(
                  ..db,
                  private_keys: dict.insert(db.private_keys, kid, priv),
                )
              })
            },
            delete_private_key: fn(kid) {
              write(fn(db) {
                MemoryDb(..db, private_keys: dict.delete(db.private_keys, kid))
              })
            },
            get_flow: fn(id) { lookup(read().flows, id) },
            save_flow: fn(flow) {
              write(fn(db) {
                MemoryDb(
                  ..db,
                  flows: dict.insert(db.flows, kukuri_flow.flow_id(flow), flow),
                )
              })
            },
            get_session: fn(id) { lookup(read().sessions, id) },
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
              lookup(read().consents, #(subject, client_id))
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
            get_grant: fn(id) { lookup(read().grants, id) },
            save_grant: fn(g) {
              write(fn(db) {
                MemoryDb(
                  ..db,
                  grants: dict.insert(db.grants, grant.grant_id(g), g),
                )
              })
            },
            get_refresh_token: fn(id) { lookup(read().refresh_tokens, id) },
            get_refresh_token_by_hash: fn(token_hash) {
              let db = read()
              case dict.get(db.refresh_token_ids_by_hash, token_hash) {
                Ok(id) -> lookup(db.refresh_tokens, id)
                Error(_) -> Ok(None)
              }
            },
            save_refresh_token: fn(rt) {
              try_write(fn(db) {
                let id = refresh.refresh_token_id(rt)
                let token_hash = refresh.refresh_token_hash(rt)
                case dict.get(db.refresh_token_ids_by_hash, token_hash) {
                  Ok(existing_id) if existing_id != id ->
                    Error(Conflict("duplicate_refresh_token_hash"))
                  _ -> {
                    let index_without_old = case
                      dict.get(db.refresh_tokens, id)
                    {
                      Ok(prev) -> {
                        let prev_hash = refresh.refresh_token_hash(prev)
                        case prev_hash == token_hash {
                          True -> db.refresh_token_ids_by_hash
                          False ->
                            dict.delete(db.refresh_token_ids_by_hash, prev_hash)
                        }
                      }
                      Error(_) -> db.refresh_token_ids_by_hash
                    }
                    Ok(
                      MemoryDb(
                        ..db,
                        refresh_tokens: dict.insert(db.refresh_tokens, id, rt),
                        refresh_token_ids_by_hash: dict.insert(
                          index_without_old,
                          token_hash,
                          id,
                        ),
                      ),
                    )
                  }
                }
              })
            },
            enqueue_bcl_jobs: fn(jobs) {
              write(fn(db) {
                MemoryDb(..db, bcl_jobs: list.append(db.bcl_jobs, jobs))
              })
            },
            list_bcl_jobs: fn() { Ok(read().bcl_jobs) },
          )
        // If `callback` panics, the linked working actor exits and `CommitSnapshot`
        // is never sent, preserving the store actor's committed state untouched.
        case callback(repos) {
          Ok(Nil) -> {
            // Unlink before stopping so `trap_exits(True)` callers never receive
            // a leaked `{'EXIT', Pid, normal}` message.
            process.unlink(working_started.pid)
            let #(dirty, final_db) =
              actor.call(
                working_subject,
                waiting: actor_timeout_ms,
                sending: FinishWorking,
              )
            case dirty {
              False -> {
                process.send(store_subject, ReleaseOwner(caller_pid))
                Ok(Nil)
              }
              True ->
                case
                  actor.call(
                    store_subject,
                    waiting: actor_timeout_ms,
                    sending: fn(r) {
                      CommitSnapshot(
                        owner: caller_pid,
                        expected_version: version,
                        next_db: final_db,
                        reply: r,
                      )
                    },
                  )
                {
                  Ok(Nil) -> Ok(Nil)
                  Error(err) -> Error(TransactionStoreError(err))
                }
            }
          }
          Error(_) -> {
            process.unlink(working_started.pid)
            process.send(working_subject, StopWorking)
            process.send(store_subject, ReleaseOwner(caller_pid))
            Error(AbortedByCallback)
          }
        }
      }
    }
  })
}
