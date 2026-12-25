import gleam/dict.{type Dict}
import gleam/erlang/process.{type Pid, type Subject}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/result
import gleam/set
import kukuri/port/store.{
  type BclOutboxRecord, type PurgeStats, type Store, type StoreError,
  AbortedByCallback, BclDelivered, BclOutboxRecord, BclPending, Conflict,
  PurgeStats, Repositories, StorageFailure, Store, TransactionStoreError,
}
import kukuri_client.{type Client}
import kukuri_flow.{type AuthFlow}
import kukuri_grant/consent.{type Consent}
import kukuri_grant/grant.{type Grant}
import kukuri_grant/refresh.{type RefreshTokenRecord}
import kukuri_keyring.{type Keyring}
import kukuri_session.{type Session}
import mikoshi_kernel.{
  type AuthFlowId, type ClientId, type GrantId, type KeyId, type RefreshTokenId,
  type SessionId, type Subject as UserSubject, type Timestamp, type TokenHash,
}

const actor_timeout_ms = 5000

pub type MemoryDb {
  MemoryDb(
    clients: Dict(ClientId, Client),
    keyring: Option(Keyring),
    private_keys: Dict(KeyId, BitArray),
    flows: Dict(AuthFlowId, AuthFlow),
    flow_ids_by_request_uri_hash: Dict(TokenHash, AuthFlowId),
    flow_ids_by_code_hash: Dict(TokenHash, AuthFlowId),
    sessions: Dict(SessionId, Session),
    session_ids_by_cookie_hash: Dict(TokenHash, SessionId),
    consents: Dict(#(UserSubject, ClientId), Consent),
    grants: Dict(GrantId, Grant),
    refresh_tokens: Dict(RefreshTokenId, RefreshTokenRecord),
    refresh_token_ids_by_hash: Dict(TokenHash, RefreshTokenId),
    bcl_outbox: Dict(#(SessionId, ClientId), BclOutboxRecord),
    bcl_order: List(#(SessionId, ClientId)),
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
    flow_ids_by_request_uri_hash: dict.new(),
    flow_ids_by_code_hash: dict.new(),
    sessions: dict.new(),
    session_ids_by_cookie_hash: dict.new(),
    consents: dict.new(),
    grants: dict.new(),
    refresh_tokens: dict.new(),
    refresh_token_ids_by_hash: dict.new(),
    bcl_outbox: dict.new(),
    bcl_order: [],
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

fn flow_request_uri_hash(flow: AuthFlow) -> Option(TokenHash) {
  case kukuri_flow.flow_state(flow) {
    kukuri_flow.ParStaged(request_uri_hash:, ..) -> Some(request_uri_hash)
    _ -> None
  }
}

fn flow_code_hash(flow: AuthFlow) -> Option(TokenHash) {
  case kukuri_flow.flow_state(flow) {
    kukuri_flow.AuthorizationCodeIssued(code_hash:, ..) -> Some(code_hash)
    kukuri_flow.FlowTerminated(
      reason: kukuri_flow.CodeConsumed(code_hash:, ..),
      ..,
    ) -> Some(code_hash)
    _ -> None
  }
}

fn put_flow_indexes(
  db: MemoryDb,
  id: AuthFlowId,
  prev: Option(AuthFlow),
  next: AuthFlow,
) -> Result(
  #(Dict(TokenHash, AuthFlowId), Dict(TokenHash, AuthFlowId)),
  StoreError,
) {
  let uri_idx = case prev {
    Some(p) ->
      case flow_request_uri_hash(p) {
        Some(h) -> dict.delete(db.flow_ids_by_request_uri_hash, h)
        None -> db.flow_ids_by_request_uri_hash
      }
    None -> db.flow_ids_by_request_uri_hash
  }
  let code_idx = case prev {
    Some(p) ->
      case flow_code_hash(p) {
        Some(h) -> dict.delete(db.flow_ids_by_code_hash, h)
        None -> db.flow_ids_by_code_hash
      }
    None -> db.flow_ids_by_code_hash
  }
  use next_uri_idx <- result.try(case flow_request_uri_hash(next) {
    None -> Ok(uri_idx)
    Some(h) ->
      case dict.get(uri_idx, h) {
        Ok(existing_id) if existing_id != id ->
          Error(Conflict("duplicate_flow_request_uri_hash"))
        _ -> Ok(dict.insert(uri_idx, h, id))
      }
  })
  use next_code_idx <- result.try(case flow_code_hash(next) {
    None -> Ok(code_idx)
    Some(h) ->
      case dict.get(code_idx, h) {
        Ok(existing_id) if existing_id != id ->
          Error(Conflict("duplicate_flow_code_hash"))
        _ -> Ok(dict.insert(code_idx, h, id))
      }
  })
  Ok(#(next_uri_idx, next_code_idx))
}

fn ordered_bcl_records(db: MemoryDb) -> List(BclOutboxRecord) {
  list.filter_map(db.bcl_order, fn(key) { dict.get(db.bcl_outbox, key) })
}

fn close_rotated_successors(
  tokens: Dict(RefreshTokenId, RefreshTokenRecord),
  kept: set.Set(RefreshTokenId),
  frontier: List(RefreshTokenId),
) -> set.Set(RefreshTokenId) {
  case frontier {
    [] -> kept
    [rt_id, ..rest] ->
      case dict.get(tokens, rt_id) {
        Ok(rt) ->
          case refresh.refresh_token_state(rt) {
            refresh.Rotated(successor_id:, ..) ->
              case set.contains(kept, successor_id) {
                True -> close_rotated_successors(tokens, kept, rest)
                False ->
                  close_rotated_successors(
                    tokens,
                    set.insert(kept, successor_id),
                    [successor_id, ..rest],
                  )
              }
            refresh.Unused | refresh.Revoked(..) ->
              close_rotated_successors(tokens, kept, rest)
          }
        Error(_) -> close_rotated_successors(tokens, kept, rest)
      }
  }
}

fn do_purge_expired(
  db: MemoryDb,
  cutoff: Timestamp,
) -> #(MemoryDb, PurgeStats) {
  // 1. Purge delivered BCL outbox jobs whose delivered_at <= cutoff.
  let #(kept_bcl_entries, purged_bcl_count) =
    list.fold(dict.to_list(db.bcl_outbox), #([], 0), fn(acc, entry) {
      let #(kept, count) = acc
      let #(_key, rec) = entry
      let should_purge = case rec.state {
        BclDelivered(delivered_at:) ->
          mikoshi_kernel.timestamp_is_at_or_before(delivered_at, cutoff)
        BclPending(..) -> False
      }
      case should_purge {
        True -> #(kept, count + 1)
        False -> #([entry, ..kept], count)
      }
    })
  let next_bcl_outbox = dict.from_list(kept_bcl_entries)
  let next_bcl_order =
    list.filter(db.bcl_order, fn(k) { dict.has_key(next_bcl_outbox, k) })

  // 2. Compute per-token base eligibility, then keep any token transitively
  //    referenced via `Rotated(successor_id:)` from a kept token.
  //    (`Revoked(prior_successor_id:)` is audit history and never dereferenced.)
  let rt_entries = dict.to_list(db.refresh_tokens)
  let base_kept_ids =
    list.fold(rt_entries, set.new(), fn(acc, entry) {
      let #(rt_id, rt) = entry
      let parent_revoked_and_old = case
        dict.get(db.grants, refresh.refresh_token_grant_id(rt))
      {
        Error(_) -> True
        Ok(g) ->
          case grant.grant_status(g) {
            grant.GrantActive -> False
            grant.GrantRevoked(revoked_at:, ..) ->
              mikoshi_kernel.timestamp_is_at_or_before(revoked_at, cutoff)
          }
      }
      let eligible =
        mikoshi_kernel.timestamp_is_at_or_before(
          refresh.refresh_token_absolute_expires_at(rt),
          cutoff,
        )
        || case refresh.refresh_token_state(rt) {
          refresh.Revoked(revoked_at:, ..) ->
            mikoshi_kernel.timestamp_is_at_or_before(revoked_at, cutoff)
            && parent_revoked_and_old
          refresh.Unused | refresh.Rotated(..) -> False
        }
      case eligible {
        True -> acc
        False -> set.insert(acc, rt_id)
      }
    })
  let kept_rt_ids =
    close_rotated_successors(
      db.refresh_tokens,
      base_kept_ids,
      set.to_list(base_kept_ids),
    )
  let #(kept_rts, purged_rt_hashes, purged_rt_count) =
    list.fold(rt_entries, #([], [], 0), fn(acc, entry) {
      let #(kept, hashes, count) = acc
      let #(rt_id, rt) = entry
      case set.contains(kept_rt_ids, rt_id) {
        False -> #(kept, [refresh.refresh_token_hash(rt), ..hashes], count + 1)
        True -> #([entry, ..kept], hashes, count)
      }
    })
  let next_refresh_tokens = dict.from_list(kept_rts)
  let next_rt_hash_idx =
    list.fold(purged_rt_hashes, db.refresh_token_ids_by_hash, dict.delete)

  // 3. Purge expired/terminated flows while keeping CodeConsumed tombstones for active grants (R-29).
  let #(kept_flows, purged_uri_hashes, purged_code_hashes, purged_flow_count) =
    list.fold(dict.to_list(db.flows), #([], [], [], 0), fn(acc, entry) {
      let #(kept, uri_hashes, code_hashes, count) = acc
      let #(_fid, flow) = entry
      let eligible = case kukuri_flow.flow_state(flow) {
        kukuri_flow.ParStaged(expires_at:, ..)
        | kukuri_flow.AwaitingExternalLogin(expires_at:, ..)
        | kukuri_flow.AwaitingExternalConsent(expires_at:, ..) ->
          mikoshi_kernel.timestamp_is_at_or_before(expires_at, cutoff)
        kukuri_flow.LoginCompletedPendingReturn(verifier_expires_at:, ..) ->
          mikoshi_kernel.timestamp_is_at_or_before(verifier_expires_at, cutoff)
        kukuri_flow.AuthorizationCodeIssued(code_expires_at:, ..) ->
          mikoshi_kernel.timestamp_is_at_or_before(code_expires_at, cutoff)
        kukuri_flow.FlowTerminated(
          terminated_at:,
          reason: kukuri_flow.CodeConsumed(grant_id:, ..),
        ) -> {
          let grant_active = case dict.get(db.grants, grant_id) {
            Ok(g) -> grant.is_active(g)
            Error(_) -> False
          }
          !grant_active
          && mikoshi_kernel.timestamp_is_at_or_before(terminated_at, cutoff)
        }
        kukuri_flow.FlowTerminated(terminated_at:, ..) ->
          mikoshi_kernel.timestamp_is_at_or_before(terminated_at, cutoff)
      }
      case eligible {
        False -> #([entry, ..kept], uri_hashes, code_hashes, count)
        True -> {
          let next_uris = case flow_request_uri_hash(flow) {
            Some(h) -> [h, ..uri_hashes]
            None -> uri_hashes
          }
          let next_codes = case flow_code_hash(flow) {
            Some(h) -> [h, ..code_hashes]
            None -> code_hashes
          }
          #(kept, next_uris, next_codes, count + 1)
        }
      }
    })
  let next_flows = dict.from_list(kept_flows)
  let next_flow_uri_idx =
    list.fold(purged_uri_hashes, db.flow_ids_by_request_uri_hash, dict.delete)
  let next_flow_code_idx =
    list.fold(purged_code_hashes, db.flow_ids_by_code_hash, dict.delete)

  // 4. Purge revoked grants at or before cutoff that have zero surviving refresh tokens or flows.
  let surviving_rt_grant_ids =
    dict.values(next_refresh_tokens)
    |> list.fold(set.new(), fn(acc, rt) {
      set.insert(acc, refresh.refresh_token_grant_id(rt))
    })
  let surviving_flow_grant_ids =
    dict.values(next_flows)
    |> list.fold(set.new(), fn(acc, flow) {
      case kukuri_flow.flow_state(flow) {
        kukuri_flow.FlowTerminated(
          reason: kukuri_flow.CodeConsumed(grant_id:, ..),
          ..,
        ) -> set.insert(acc, grant_id)
        _ -> acc
      }
    })
  let #(kept_grants, purged_grant_count) =
    list.fold(dict.to_list(db.grants), #([], 0), fn(acc, entry) {
      let #(kept, count) = acc
      let #(gid, g) = entry
      let eligible = case grant.grant_status(g) {
        grant.GrantActive -> False
        grant.GrantRevoked(revoked_at:, ..) ->
          mikoshi_kernel.timestamp_is_at_or_before(revoked_at, cutoff)
          && !set.contains(surviving_rt_grant_ids, gid)
          && !set.contains(surviving_flow_grant_ids, gid)
      }
      case eligible {
        True -> #(kept, count + 1)
        False -> #([entry, ..kept], count)
      }
    })
  let next_grants = dict.from_list(kept_grants)

  // 5. Purge terminated or targetless expired sessions unreferenced by surviving BCL jobs, grants, or flows.
  let surviving_bcl_session_ids =
    dict.values(next_bcl_outbox)
    |> list.fold(set.new(), fn(acc, rec) { set.insert(acc, rec.job.session_id) })
  let surviving_grant_session_ids =
    dict.values(next_grants)
    |> list.fold(set.new(), fn(acc, g) {
      set.insert(acc, grant.grant_session_id(g))
    })
  let surviving_flow_session_ids =
    dict.values(next_flows)
    |> list.fold(set.new(), fn(acc, flow) {
      case kukuri_flow.flow_state(flow) {
        kukuri_flow.AwaitingExternalConsent(session_id:, ..)
        | kukuri_flow.AuthorizationCodeIssued(session_id:, ..) ->
          set.insert(acc, session_id)
        _ -> acc
      }
    })
  let #(kept_sessions, purged_cookie_hashes, purged_session_count) =
    list.fold(dict.to_list(db.sessions), #([], [], 0), fn(acc, entry) {
      let #(kept, hashes, count) = acc
      let #(sid, sess) = entry
      let status_eligible = case kukuri_session.session_status(sess) {
        kukuri_session.Terminated(terminated_at:, ..) ->
          mikoshi_kernel.timestamp_is_at_or_before(terminated_at, cutoff)
        kukuri_session.Active ->
          mikoshi_kernel.timestamp_is_at_or_before(
            kukuri_session.effective_expires_at(sess),
            cutoff,
          )
          && kukuri_session.session_bcl_targets(sess) == []
      }
      let eligible =
        status_eligible
        && !set.contains(surviving_bcl_session_ids, sid)
        && !set.contains(surviving_grant_session_ids, sid)
        && !set.contains(surviving_flow_session_ids, sid)
      case eligible {
        True -> #(
          kept,
          [kukuri_session.session_cookie_hash(sess), ..hashes],
          count + 1,
        )
        False -> #([entry, ..kept], hashes, count)
      }
    })
  let next_sessions = dict.from_list(kept_sessions)
  let next_session_cookie_idx =
    list.fold(purged_cookie_hashes, db.session_ids_by_cookie_hash, dict.delete)

  #(
    MemoryDb(
      ..db,
      flows: next_flows,
      flow_ids_by_request_uri_hash: next_flow_uri_idx,
      flow_ids_by_code_hash: next_flow_code_idx,
      sessions: next_sessions,
      session_ids_by_cookie_hash: next_session_cookie_idx,
      grants: next_grants,
      refresh_tokens: next_refresh_tokens,
      refresh_token_ids_by_hash: next_rt_hash_idx,
      bcl_outbox: next_bcl_outbox,
      bcl_order: next_bcl_order,
    ),
    PurgeStats(
      flows_deleted: purged_flow_count,
      sessions_deleted: purged_session_count,
      grants_deleted: purged_grant_count,
      refresh_tokens_deleted: purged_rt_count,
      bcl_jobs_deleted: purged_bcl_count,
    ),
  )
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
            insert_client: fn(client) {
              try_write(fn(db) {
                let id = kukuri_client.client_id(client)
                case dict.has_key(db.clients, id) {
                  True -> Error(Conflict("duplicate_client_id"))
                  False ->
                    Ok(
                      MemoryDb(
                        ..db,
                        clients: dict.insert(db.clients, id, client),
                      ),
                    )
                }
              })
            },
            update_client: fn(client) {
              try_write(fn(db) {
                let id = kukuri_client.client_id(client)
                case dict.has_key(db.clients, id) {
                  False -> Error(StorageFailure("client_not_found"))
                  True ->
                    Ok(
                      MemoryDb(
                        ..db,
                        clients: dict.insert(db.clients, id, client),
                      ),
                    )
                }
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
            insert_private_key: fn(kid, priv) {
              try_write(fn(db) {
                case dict.has_key(db.private_keys, kid) {
                  True -> Error(Conflict("duplicate_private_key_id"))
                  False ->
                    Ok(
                      MemoryDb(
                        ..db,
                        private_keys: dict.insert(db.private_keys, kid, priv),
                      ),
                    )
                }
              })
            },
            delete_private_key: fn(kid) {
              write(fn(db) {
                MemoryDb(..db, private_keys: dict.delete(db.private_keys, kid))
              })
            },
            get_flow: fn(id) { lookup(read().flows, id) },
            get_flow_by_request_uri_hash: fn(request_uri_hash) {
              let db = read()
              case dict.get(db.flow_ids_by_request_uri_hash, request_uri_hash) {
                Ok(id) -> lookup(db.flows, id)
                Error(_) -> Ok(None)
              }
            },
            get_flow_by_code_hash: fn(code_hash) {
              let db = read()
              case dict.get(db.flow_ids_by_code_hash, code_hash) {
                Ok(id) -> lookup(db.flows, id)
                Error(_) -> Ok(None)
              }
            },
            insert_flow: fn(flow) {
              try_write(fn(db) {
                let id = kukuri_flow.flow_id(flow)
                case dict.has_key(db.flows, id) {
                  True -> Error(Conflict("duplicate_flow_id"))
                  False -> {
                    use #(uri_idx, code_idx) <- result.try(put_flow_indexes(
                      db,
                      id,
                      None,
                      flow,
                    ))
                    Ok(
                      MemoryDb(
                        ..db,
                        flows: dict.insert(db.flows, id, flow),
                        flow_ids_by_request_uri_hash: uri_idx,
                        flow_ids_by_code_hash: code_idx,
                      ),
                    )
                  }
                }
              })
            },
            update_flow: fn(flow) {
              try_write(fn(db) {
                let id = kukuri_flow.flow_id(flow)
                case dict.get(db.flows, id) {
                  Error(_) -> Error(StorageFailure("flow_not_found"))
                  Ok(prev) -> {
                    use #(uri_idx, code_idx) <- result.try(put_flow_indexes(
                      db,
                      id,
                      Some(prev),
                      flow,
                    ))
                    Ok(
                      MemoryDb(
                        ..db,
                        flows: dict.insert(db.flows, id, flow),
                        flow_ids_by_request_uri_hash: uri_idx,
                        flow_ids_by_code_hash: code_idx,
                      ),
                    )
                  }
                }
              })
            },
            get_session: fn(id) { lookup(read().sessions, id) },
            get_session_by_cookie_hash: fn(cookie_hash) {
              let db = read()
              case dict.get(db.session_ids_by_cookie_hash, cookie_hash) {
                Ok(id) -> lookup(db.sessions, id)
                Error(_) -> Ok(None)
              }
            },
            insert_session: fn(session) {
              try_write(fn(db) {
                let id = kukuri_session.session_id(session)
                let cookie_hash = kukuri_session.session_cookie_hash(session)
                case
                  dict.has_key(db.sessions, id),
                  dict.has_key(db.session_ids_by_cookie_hash, cookie_hash)
                {
                  True, _ -> Error(Conflict("duplicate_session_id"))
                  _, True -> Error(Conflict("duplicate_session_cookie_hash"))
                  False, False ->
                    Ok(
                      MemoryDb(
                        ..db,
                        sessions: dict.insert(db.sessions, id, session),
                        session_ids_by_cookie_hash: dict.insert(
                          db.session_ids_by_cookie_hash,
                          cookie_hash,
                          id,
                        ),
                      ),
                    )
                }
              })
            },
            update_session: fn(session) {
              try_write(fn(db) {
                let id = kukuri_session.session_id(session)
                let cookie_hash = kukuri_session.session_cookie_hash(session)
                case dict.get(db.sessions, id) {
                  Error(_) -> Error(StorageFailure("session_not_found"))
                  Ok(prev) ->
                    case dict.get(db.session_ids_by_cookie_hash, cookie_hash) {
                      Ok(existing_id) if existing_id != id ->
                        Error(Conflict("duplicate_session_cookie_hash"))
                      _ -> {
                        let prev_hash = kukuri_session.session_cookie_hash(prev)
                        let idx_without_old = case prev_hash == cookie_hash {
                          True -> db.session_ids_by_cookie_hash
                          False ->
                            dict.delete(
                              db.session_ids_by_cookie_hash,
                              prev_hash,
                            )
                        }
                        Ok(
                          MemoryDb(
                            ..db,
                            sessions: dict.insert(db.sessions, id, session),
                            session_ids_by_cookie_hash: dict.insert(
                              idx_without_old,
                              cookie_hash,
                              id,
                            ),
                          ),
                        )
                      }
                    }
                }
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
            list_grants_by_session: fn(session_id) {
              Ok(
                dict.values(read().grants)
                |> list.filter(fn(g) { grant.grant_session_id(g) == session_id }),
              )
            },
            insert_grant: fn(g) {
              try_write(fn(db) {
                let id = grant.grant_id(g)
                case dict.has_key(db.grants, id) {
                  True -> Error(Conflict("duplicate_grant_id"))
                  False ->
                    Ok(MemoryDb(..db, grants: dict.insert(db.grants, id, g)))
                }
              })
            },
            update_grant: fn(g) {
              try_write(fn(db) {
                let id = grant.grant_id(g)
                case dict.has_key(db.grants, id) {
                  False -> Error(StorageFailure("grant_not_found"))
                  True ->
                    Ok(MemoryDb(..db, grants: dict.insert(db.grants, id, g)))
                }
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
            list_refresh_tokens_by_grant: fn(grant_id) {
              Ok(
                dict.values(read().refresh_tokens)
                |> list.filter(fn(rt) {
                  refresh.refresh_token_grant_id(rt) == grant_id
                }),
              )
            },
            insert_refresh_token: fn(rt) {
              try_write(fn(db) {
                let id = refresh.refresh_token_id(rt)
                let token_hash = refresh.refresh_token_hash(rt)
                case
                  dict.has_key(db.refresh_tokens, id),
                  dict.has_key(db.refresh_token_ids_by_hash, token_hash)
                {
                  True, _ -> Error(Conflict("duplicate_refresh_token_id"))
                  _, True -> Error(Conflict("duplicate_refresh_token_hash"))
                  False, False ->
                    Ok(
                      MemoryDb(
                        ..db,
                        refresh_tokens: dict.insert(db.refresh_tokens, id, rt),
                        refresh_token_ids_by_hash: dict.insert(
                          db.refresh_token_ids_by_hash,
                          token_hash,
                          id,
                        ),
                      ),
                    )
                }
              })
            },
            update_refresh_token: fn(rt) {
              try_write(fn(db) {
                let id = refresh.refresh_token_id(rt)
                let token_hash = refresh.refresh_token_hash(rt)
                case dict.get(db.refresh_tokens, id) {
                  Error(_) -> Error(StorageFailure("refresh_token_not_found"))
                  Ok(prev) ->
                    case dict.get(db.refresh_token_ids_by_hash, token_hash) {
                      Ok(existing_id) if existing_id != id ->
                        Error(Conflict("duplicate_refresh_token_hash"))
                      _ -> {
                        let prev_hash = refresh.refresh_token_hash(prev)
                        let index_without_old = case prev_hash == token_hash {
                          True -> db.refresh_token_ids_by_hash
                          False ->
                            dict.delete(db.refresh_token_ids_by_hash, prev_hash)
                        }
                        Ok(
                          MemoryDb(
                            ..db,
                            refresh_tokens: dict.insert(
                              db.refresh_tokens,
                              id,
                              rt,
                            ),
                            refresh_token_ids_by_hash: dict.insert(
                              index_without_old,
                              token_hash,
                              id,
                            ),
                          ),
                        )
                      }
                    }
                }
              })
            },
            enqueue_bcl_jobs: fn(jobs) {
              try_write(fn(db) {
                list.try_fold(jobs, db, fn(acc, job) {
                  let key = #(job.session_id, job.client_id)
                  case dict.has_key(acc.bcl_outbox, key) {
                    True -> Error(Conflict("duplicate_bcl_job"))
                    False -> {
                      let rec =
                        BclOutboxRecord(
                          job: job,
                          attempts: 0,
                          last_error: None,
                          state: BclPending(next_attempt_at: job.triggered_at),
                        )
                      Ok(
                        MemoryDb(
                          ..acc,
                          bcl_outbox: dict.insert(acc.bcl_outbox, key, rec),
                          bcl_order: list.append(acc.bcl_order, [key]),
                        ),
                      )
                    }
                  }
                })
              })
            },
            list_bcl_jobs: fn() { Ok(ordered_bcl_records(read())) },
            list_due_bcl_jobs: fn(now, limit) {
              case limit <= 0 {
                True -> Ok([])
                False ->
                  Ok(
                    ordered_bcl_records(read())
                    |> list.filter(fn(rec) {
                      case rec.state {
                        BclPending(next_attempt_at:) ->
                          mikoshi_kernel.timestamp_is_at_or_before(
                            next_attempt_at,
                            now,
                          )
                        BclDelivered(..) -> False
                      }
                    })
                    |> list.sort(fn(a, b) {
                      case a.state, b.state {
                        BclPending(next_attempt_at: ta),
                          BclPending(next_attempt_at: tb)
                        -> mikoshi_kernel.timestamp_compare(ta, tb)
                        _, _ ->
                          mikoshi_kernel.timestamp_compare(
                            a.job.triggered_at,
                            b.job.triggered_at,
                          )
                      }
                    })
                    |> list.take(limit),
                  )
              }
            },
            complete_bcl_job: fn(session_id, client_id, delivered_at) {
              try_write(fn(db) {
                let key = #(session_id, client_id)
                case dict.get(db.bcl_outbox, key) {
                  Error(_) -> Error(StorageFailure("bcl_job_not_found"))
                  Ok(rec) ->
                    case rec.state {
                      BclDelivered(..) -> Ok(db)
                      BclPending(..) -> {
                        let updated =
                          BclOutboxRecord(
                            ..rec,
                            state: BclDelivered(delivered_at: delivered_at),
                          )
                        Ok(
                          MemoryDb(
                            ..db,
                            bcl_outbox: dict.insert(db.bcl_outbox, key, updated),
                          ),
                        )
                      }
                    }
                }
              })
            },
            retry_bcl_job: fn(session_id, client_id, retry_at, error_message) {
              try_write(fn(db) {
                let key = #(session_id, client_id)
                case dict.get(db.bcl_outbox, key) {
                  Error(_) -> Error(StorageFailure("bcl_job_not_found"))
                  Ok(rec) ->
                    case rec.state {
                      BclDelivered(..) ->
                        Error(Conflict("bcl_job_already_delivered"))
                      BclPending(..) -> {
                        let updated =
                          BclOutboxRecord(
                            ..rec,
                            attempts: rec.attempts + 1,
                            last_error: Some(error_message),
                            state: BclPending(next_attempt_at: retry_at),
                          )
                        Ok(
                          MemoryDb(
                            ..db,
                            bcl_outbox: dict.insert(db.bcl_outbox, key, updated),
                          ),
                        )
                      }
                    }
                }
              })
            },
            purge_expired: fn(cutoff) {
              let result_box = process.new_subject()
              let res =
                try_write(fn(db) {
                  let #(next_db, stats) = do_purge_expired(db, cutoff)
                  process.send(result_box, stats)
                  Ok(next_db)
                })
              case res, process.receive(result_box, within: 0) {
                Ok(Nil), Ok(stats) -> Ok(stats)
                Error(err), _ -> Error(err)
                Ok(Nil), Error(Nil) ->
                  Error(StorageFailure("missing_purge_stats"))
              }
            },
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
