import exception
import gleam/dict.{type Dict}
import gleam/erlang/process.{type Pid, type Subject}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/order
import gleam/otp/actor
import gleam/result
import gleam/set
import gleam/string
import kagura.{
  type ErrorReason, type JobId, type KaguraError, type NodeId,
  type PositiveLimit, type StagedSignal, type TaskKey, type TopicName,
  BackendFailure, BackendRetryable, TxPort,
}
import kagura/backend.{
  type BackendDriver, type ClaimQuery, type FailedCursor, type FailedJobSummary,
  type KaguraBackend, type LeaderPurgeOutcome, type QueueHealthStats,
  type RawClaimedRow, type ReapStats, type ResolveOutcome, BackendDriver,
}
import kagura/memory as kagura_memory
import kagura/notifier.{type NotifierPort}
import kukuri/port/store.{
  type PurgeStats, type Repositories, type Store, type StoreError,
  AbortedByCallback, Conflict, NotFound, PurgeStats, Repositories, Retryable,
  StorageFailure, Store, TransactionStoreError,
}
import kukuri/worker/bcl_topic
import kukuri_client.{type Client}
import kukuri_flow.{type AuthFlow}
import kukuri_grant/consent.{type Consent}
import kukuri_grant/grant.{type Grant}
import kukuri_grant/refresh.{type RefreshTokenRecord}
import kukuri_keyring.{type Keyring}
import kukuri_session.{type Session}
import mikoshi_kernel.{
  type AuthFlowId, type ClientId, type GrantId, type KeyId, type RefreshTokenId,
  type SessionId, type Subject as UserSubject, type Timestamp,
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
    kagura: kagura_memory.MemoryState,
  )
}

type StoreMessage {
  ReadSnapshot(owner: Pid, reply: Subject(Result(MemoryDb, StoreError)))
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
  KaguraReap(
    topic: TopicName,
    now: Timestamp,
    requeue_run_at: Timestamp,
    limit: PositiveLimit,
    reply: Subject(ReapStats),
  )
  KaguraClaim(query: ClaimQuery, reply: Subject(List(RawClaimedRow)))
  KaguraComplete(
    job_id: JobId,
    lease_token: Int,
    finished_at: Timestamp,
    reply: Subject(ResolveOutcome),
  )
  KaguraRelease(
    job_id: JobId,
    lease_token: Int,
    run_at: Timestamp,
    reason: ErrorReason,
    reply: Subject(ResolveOutcome),
  )
  KaguraRetry(
    job_id: JobId,
    lease_token: Int,
    run_at: Timestamp,
    reason: ErrorReason,
    reply: Subject(ResolveOutcome),
  )
  KaguraFail(
    job_id: JobId,
    lease_token: Int,
    failed_at: Timestamp,
    reason: ErrorReason,
    reply: Subject(ResolveOutcome),
  )
  KaguraListFailed(
    topic: Option(TopicName),
    limit: PositiveLimit,
    cursor: Option(FailedCursor),
    reply: Subject(List(FailedJobSummary)),
  )
  KaguraReplay(
    job_ids: List(JobId),
    run_at: Timestamp,
    reply: Subject(#(Int, List(TopicName))),
  )
  KaguraDiscard(job_ids: List(JobId), reply: Subject(Int))
  KaguraClaimSlot(
    task_key: TaskKey,
    slot_ts: Timestamp,
    node_id: NodeId,
    now: Timestamp,
    reply: Subject(Bool),
  )
  KaguraPurge(
    topic: TopicName,
    finished_cutoff: Timestamp,
    failed_cutoff: Timestamp,
    limit: PositiveLimit,
    reply: Subject(LeaderPurgeOutcome),
  )
  KaguraPurgeSlots(cutoff: Timestamp, limit: PositiveLimit, reply: Subject(Int))
  KaguraInspect(
    topic: Option(TopicName),
    now: Timestamp,
    reply: Subject(QueueHealthStats),
  )
}

const rank_client = 1

const rank_flow = 2

const rank_session = 3

const rank_consent = 4

const rank_grant = 5

const rank_refresh_token = 6

const rank_bcl_outbox = 7

const rank_keyring = 8

const rank_private_key = 9

const rank_purge = 99

type LockTracker {
  LockTracker(
    max_rank: Int,
    locked_clients: set.Set(ClientId),
    last_client_id: Option(String),
    locked_flows: set.Set(AuthFlowId),
    last_flow_id: Option(String),
    locked_sessions: set.Set(SessionId),
    last_session_id: Option(String),
    locked_consents: set.Set(#(UserSubject, ClientId)),
    last_consent_key: Option(String),
    locked_grants: set.Set(GrantId),
    last_grant_id: Option(String),
    locked_rts: set.Set(RefreshTokenId),
    last_rt_id: Option(String),
  )
}

fn empty_lock_tracker() -> LockTracker {
  LockTracker(
    max_rank: 0,
    locked_clients: set.new(),
    last_client_id: None,
    locked_flows: set.new(),
    last_flow_id: None,
    locked_sessions: set.new(),
    last_session_id: None,
    locked_consents: set.new(),
    last_consent_key: None,
    locked_grants: set.new(),
    last_grant_id: None,
    locked_rts: set.new(),
    last_rt_id: None,
  )
}

fn advance_rank(
  tracker: LockTracker,
  rank: Int,
) -> Result(LockTracker, StoreError) {
  case rank < tracker.max_rank {
    True ->
      Error(StorageFailure(
        "lock_dag_violation: rank "
        <> int.to_string(rank)
        <> " after rank "
        <> int.to_string(tracker.max_rank),
      ))
    False -> Ok(LockTracker(..tracker, max_rank: rank))
  }
}

fn lock_ordered_keys(
  table: String,
  keys: List(k),
  locked: set.Set(k),
  last: Option(String),
  to_key_str: fn(k) -> String,
) -> Result(#(set.Set(k), Option(String)), StoreError) {
  list.try_fold(keys, #(locked, last), fn(acc, key) {
    let #(acc_locked, acc_last) = acc
    case set.contains(acc_locked, key) {
      True -> Ok(acc)
      False -> {
        let key_str = to_key_str(key)
        use _ <- result.try(case acc_last {
          Some(prev) ->
            case string.compare(key_str, prev) {
              order.Lt ->
                Error(StorageFailure(
                  "lock_dag_violation: "
                  <> table
                  <> " intra-table order "
                  <> key_str
                  <> " after "
                  <> prev,
                ))
              order.Eq | order.Gt -> Ok(Nil)
            }
          None -> Ok(Nil)
        })
        Ok(#(set.insert(acc_locked, key), Some(key_str)))
      }
    }
  })
}

fn consent_order_key(key: #(UserSubject, ClientId)) -> String {
  let #(sub, cid) = key
  mikoshi_kernel.subject_to_string(sub)
  <> "\u{0000}"
  <> mikoshi_kernel.client_id_to_string(cid)
}

type WorkingMessage {
  ReadWorking(reply: Subject(MemoryDb))
  LockWorking(
    updater: fn(LockTracker) -> Result(LockTracker, StoreError),
    reply: Subject(Result(Nil, StoreError)),
  )
  WriteWorking(
    updater: fn(MemoryDb) -> Result(MemoryDb, StoreError),
    reply: Subject(Result(Nil, StoreError)),
  )
  StageSignal(signal: StagedSignal, reply: Subject(Nil))
  FinishWorking(reply: Subject(#(Bool, MemoryDb, StagedSignal)))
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
    kagura: kagura_memory.empty_state(),
  )
}

fn handle_store_message(
  state: #(Int, MemoryDb, List(Pid)),
  message: StoreMessage,
) -> actor.Next(#(Int, MemoryDb, List(Pid)), StoreMessage) {
  let #(version, db, owners) = state
  case message {
    ReadSnapshot(owner:, reply:) -> {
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
          process.send(reply, Ok(db))
          actor.continue(#(version, db, [owner, ..live_owners]))
        }
      }
    }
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
            Error(Retryable("concurrent_transaction_conflict")),
          )
          actor.continue(#(version, db, next_owners))
        }
      }
    }
    KaguraReap(topic:, now:, requeue_run_at:, limit:, reply:) -> {
      let #(next_k, stats) =
        kagura_memory.reap_expired_leases_in_state(
          db.kagura,
          topic,
          now,
          requeue_run_at,
          limit,
        )
      process.send(reply, stats)
      actor.continue(#(version + 1, MemoryDb(..db, kagura: next_k), owners))
    }
    KaguraClaim(query:, reply:) -> {
      let #(next_k, rows) = kagura_memory.claim_due_in_state(db.kagura, query)
      process.send(reply, rows)
      actor.continue(#(version + 1, MemoryDb(..db, kagura: next_k), owners))
    }
    KaguraComplete(job_id:, lease_token:, finished_at:, reply:) -> {
      let #(next_k, out) =
        kagura_memory.complete_leased_in_state(
          db.kagura,
          job_id,
          lease_token,
          finished_at,
        )
      process.send(reply, out)
      actor.continue(#(version + 1, MemoryDb(..db, kagura: next_k), owners))
    }
    KaguraRelease(job_id:, lease_token:, run_at:, reason:, reply:) -> {
      let #(next_k, out) =
        kagura_memory.release_leased_in_state(
          db.kagura,
          job_id,
          lease_token,
          run_at,
          reason,
        )
      process.send(reply, out)
      actor.continue(#(version + 1, MemoryDb(..db, kagura: next_k), owners))
    }
    KaguraRetry(job_id:, lease_token:, run_at:, reason:, reply:) -> {
      let #(next_k, out) =
        kagura_memory.retry_leased_in_state(
          db.kagura,
          job_id,
          lease_token,
          run_at,
          reason,
        )
      process.send(reply, out)
      actor.continue(#(version + 1, MemoryDb(..db, kagura: next_k), owners))
    }
    KaguraFail(job_id:, lease_token:, failed_at:, reason:, reply:) -> {
      let #(next_k, out) =
        kagura_memory.fail_leased_in_state(
          db.kagura,
          job_id,
          lease_token,
          failed_at,
          reason,
        )
      process.send(reply, out)
      actor.continue(#(version + 1, MemoryDb(..db, kagura: next_k), owners))
    }
    KaguraListFailed(topic:, limit:, cursor:, reply:) -> {
      process.send(
        reply,
        kagura_memory.list_failed_in_state(db.kagura, topic, limit, cursor),
      )
      actor.continue(state)
    }
    KaguraReplay(job_ids:, run_at:, reply:) -> {
      let #(next_k, out) =
        kagura_memory.replay_failed_in_state(db.kagura, job_ids, run_at)
      process.send(reply, out)
      actor.continue(#(version + 1, MemoryDb(..db, kagura: next_k), owners))
    }
    KaguraDiscard(job_ids:, reply:) -> {
      let #(next_k, count) =
        kagura_memory.discard_failed_in_state(db.kagura, job_ids)
      process.send(reply, count)
      actor.continue(#(version + 1, MemoryDb(..db, kagura: next_k), owners))
    }
    KaguraClaimSlot(task_key:, slot_ts:, node_id:, now:, reply:) -> {
      let #(next_k, claimed) =
        kagura_memory.try_claim_recurring_slot_in_state(
          db.kagura,
          task_key,
          slot_ts,
          node_id,
          now,
        )
      process.send(reply, claimed)
      actor.continue(#(version + 1, MemoryDb(..db, kagura: next_k), owners))
    }
    KaguraPurge(topic:, finished_cutoff:, failed_cutoff:, limit:, reply:) -> {
      let #(next_k, outcome) =
        kagura_memory.purge_chunk_in_state(
          db.kagura,
          topic,
          finished_cutoff,
          failed_cutoff,
          limit,
        )
      process.send(reply, outcome)
      actor.continue(#(version + 1, MemoryDb(..db, kagura: next_k), owners))
    }
    KaguraPurgeSlots(cutoff:, limit:, reply:) -> {
      let #(next_k, count) =
        kagura_memory.purge_recurring_slots_in_state(db.kagura, cutoff, limit)
      process.send(reply, count)
      actor.continue(#(version + 1, MemoryDb(..db, kagura: next_k), owners))
    }
    KaguraInspect(topic:, now:, reply:) -> {
      process.send(
        reply,
        kagura_memory.inspect_health_in_state(db.kagura, topic, now),
      )
      actor.continue(state)
    }
  }
}

fn handle_working_message(
  state: #(Bool, MemoryDb, LockTracker, StagedSignal),
  message: WorkingMessage,
) -> actor.Next(#(Bool, MemoryDb, LockTracker, StagedSignal), WorkingMessage) {
  let #(dirty, db, tracker, staged) = state
  case message {
    ReadWorking(reply:) -> {
      process.send(reply, db)
      actor.continue(state)
    }
    LockWorking(updater:, reply:) ->
      case updater(tracker) {
        Ok(next_tracker) -> {
          process.send(reply, Ok(Nil))
          actor.continue(#(dirty, db, next_tracker, staged))
        }
        Error(err) -> {
          process.send(reply, Error(err))
          actor.continue(state)
        }
      }
    WriteWorking(updater:, reply:) ->
      case updater(db) {
        Ok(next_db) -> {
          process.send(reply, Ok(Nil))
          actor.continue(#(True, next_db, tracker, staged))
        }
        Error(err) -> {
          process.send(reply, Error(err))
          actor.continue(state)
        }
      }
    StageSignal(signal:, reply:) -> {
      process.send(reply, Nil)
      actor.continue(#(
        dirty,
        db,
        tracker,
        kagura.merge_staged_signals(staged, signal),
      ))
    }
    FinishWorking(reply:) -> {
      process.send(reply, #(dirty, db, staged))
      actor.stop()
    }
    StopWorking -> actor.stop()
  }
}

fn lookup(dict_val: Dict(k, v), key: k) -> Result(Option(v), StoreError) {
  Ok(option.from_result(dict.get(dict_val, key)))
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
  // 1. Compute per-token base eligibility, then keep any token transitively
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
  let #(kept_rts, purged_rt_count) =
    list.fold(rt_entries, #([], 0), fn(acc, entry) {
      let #(kept, count) = acc
      let #(rt_id, _rt) = entry
      case set.contains(kept_rt_ids, rt_id) {
        False -> #(kept, count + 1)
        True -> #([entry, ..kept], count)
      }
    })
  let scrubbed_rts =
    list.map(kept_rts, fn(entry) {
      let #(rt_id, rt) = entry
      case refresh.refresh_token_state(rt) {
        refresh.Rotated(rotated_at:, rotation_salt: Some(_), ..) ->
          case
            mikoshi_kernel.timestamp_diff_seconds(cutoff, rotated_at)
            > refresh.max_grace_period_seconds
          {
            True -> #(rt_id, refresh.clear_rotation_salt(rt))
            False -> entry
          }
        _ -> entry
      }
    })
  let next_refresh_tokens = dict.from_list(scrubbed_rts)

  // 3. Purge expired/terminated flows while keeping CodeConsumed tombstones for active grants (R-29).
  let #(kept_flows, purged_flow_count) =
    list.fold(dict.to_list(db.flows), #([], 0), fn(acc, entry) {
      let #(kept, count) = acc
      let #(_fid, flow) = entry
      let eligible = case kukuri_flow.flow_state(flow) {
        kukuri_flow.ParStaged(expires_at:, ..)
        | kukuri_flow.AwaitingExternalLogin(expires_at:, ..)
        | kukuri_flow.AwaitingExternalConsent(expires_at:, ..)
        | kukuri_flow.ConsentSatisfied(expires_at:, ..) ->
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
        False -> #([entry, ..kept], count)
        True -> #(kept, count + 1)
      }
    })
  let next_flows = dict.from_list(kept_flows)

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

  // 5. Purge terminated or targetless expired sessions unreferenced by surviving grants or flows.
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
        | kukuri_flow.ConsentSatisfied(session_id:, ..)
        | kukuri_flow.AuthorizationCodeIssued(session_id:, ..) ->
          set.insert(acc, session_id)
        _ -> acc
      }
    })
  let #(kept_sessions, purged_session_count) =
    list.fold(dict.to_list(db.sessions), #([], 0), fn(acc, entry) {
      let #(kept, count) = acc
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
        && !set.contains(surviving_grant_session_ids, sid)
        && !set.contains(surviving_flow_session_ids, sid)
      case eligible {
        True -> #(kept, count + 1)
        False -> #([entry, ..kept], count)
      }
    })
  let next_sessions = dict.from_list(kept_sessions)

  // 6. Purge expired consent records whose expires_at <= cutoff (R-22).
  let #(kept_consents, purged_consent_count) =
    list.fold(dict.to_list(db.consents), #([], 0), fn(acc, entry) {
      let #(kept, count) = acc
      let #(_key, c) = entry
      let eligible = case consent.consent_expires_at(c) {
        None -> False
        Some(exp) -> mikoshi_kernel.timestamp_is_at_or_before(exp, cutoff)
      }
      case eligible {
        True -> #(kept, count + 1)
        False -> #([entry, ..kept], count)
      }
    })
  let next_consents = dict.from_list(kept_consents)

  #(
    MemoryDb(
      ..db,
      flows: next_flows,
      sessions: next_sessions,
      consents: next_consents,
      grants: next_grants,
      refresh_tokens: next_refresh_tokens,
    ),
    PurgeStats(
      flows_deleted: purged_flow_count,
      sessions_deleted: purged_session_count,
      grants_deleted: purged_grant_count,
      refresh_tokens_deleted: purged_rt_count,
      bcl_jobs_deleted: 0,
      consents_deleted: purged_consent_count,
    ),
  )
}

/// Starts an isolated in-memory store backed by pure-Gleam OTP actors (zero FFI).
/// Intended as a lightweight unit-test fake implementing the callback `Store` port;
/// real row-level locking and concurrency guarantees are tested against PostgreSQL.
pub fn new_store() -> Store {
  new_store_with_kagura(notifier.noop_notifier()).0
}

/// Starts an isolated in-memory store whose `kagura` queue state lives inside the
/// same OTP actor snapshot as `kukuri` domain tables so rollbacks and optimistic
/// conflicts remain atomic, emitting `CommittedSignal` only after `CommitSnapshot`.
pub fn new_store_with_kagura(
  notifier_port: NotifierPort,
) -> #(Store, KaguraBackend) {
  let assert Ok(started) =
    actor.new(#(0, empty_db(), []))
    |> actor.on_message(handle_store_message)
    |> actor.start
  let store_subject = started.data
  let store =
    Store(
      run_transaction: fn(callback) {
        kagura.run_transactional(
          execute_tx: fn(body) {
            let caller_pid = process.self()
            case
              actor.call(
                store_subject,
                waiting: actor_timeout_ms,
                sending: fn(r) { BeginSnapshot(owner: caller_pid, reply: r) },
              )
            {
              Error(err) -> Error(TransactionStoreError(err))
              Ok(#(version, snapshot)) -> {
                let assert Ok(working_started) =
                  actor.new(#(
                    False,
                    snapshot,
                    empty_lock_tracker(),
                    kagura.no_signal(),
                  ))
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
                let lock = fn(
                  updater: fn(LockTracker) -> Result(LockTracker, StoreError),
                ) {
                  actor.call(
                    working_subject,
                    waiting: actor_timeout_ms,
                    sending: LockWorking(updater, _),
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
                let stage_signal = fn(signal: StagedSignal) {
                  actor.call(
                    working_subject,
                    waiting: actor_timeout_ms,
                    sending: StageSignal(signal, _),
                  )
                }
                let assert_writable = fn() { Ok(Nil) }
                let repos =
                  build_repos(
                    read,
                    lock,
                    write,
                    try_write,
                    stage_signal,
                    assert_writable,
                  )
                exception.defer(
                  fn() {
                    process.unlink(working_started.pid)
                    process.send(working_subject, StopWorking)
                    process.send(store_subject, ReleaseOwner(caller_pid))
                  },
                  fn() {
                    // Unlink before stopping so `trap_exits(True)` callers never
                    // receive a leaked `{'EXIT', Pid, normal}` message.
                    case body(fn() { callback(repos) }) {
                      Ok(#(Nil, _)) -> {
                        process.unlink(working_started.pid)
                        let #(dirty, final_db, staged) =
                          actor.call(
                            working_subject,
                            waiting: actor_timeout_ms,
                            sending: FinishWorking,
                          )
                        case dirty {
                          False -> Ok(#(Nil, kagura.no_signal()))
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
                              Ok(Nil) -> Ok(#(Nil, staged))
                              Error(err) -> Error(TransactionStoreError(err))
                            }
                        }
                      }
                      Error(err) -> Error(err)
                    }
                  },
                )
              }
            }
          },
          notify_committed: notifier_port.notify,
          body: fn(run_cb) {
            case run_cb() {
              Ok(Nil) -> Ok(#(Nil, kagura.no_signal()))
              Error(_) -> Error(AbortedByCallback)
            }
          },
        )
      },
      run_read_transaction: fn(callback) {
        let caller_pid = process.self()
        case
          actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
            ReadSnapshot(owner: caller_pid, reply: r)
          })
        {
          Error(err) -> Error(TransactionStoreError(err))
          Ok(snapshot) -> {
            let read = fn() { snapshot }
            let no_lock = fn(
              _updater: fn(LockTracker) -> Result(LockTracker, StoreError),
            ) {
              Ok(Nil)
            }
            let reject_write = fn(_updater: fn(MemoryDb) -> MemoryDb) {
              Error(StorageFailure("write_not_allowed_in_read_transaction"))
            }
            let reject_try_write = fn(
              _updater: fn(MemoryDb) -> Result(MemoryDb, StoreError),
            ) {
              Error(StorageFailure("write_not_allowed_in_read_transaction"))
            }
            let noop_stage = fn(_signal: StagedSignal) { Nil }
            let assert_writable = fn() {
              Error(StorageFailure("write_not_allowed_in_read_transaction"))
            }
            let repos =
              build_repos(
                read,
                no_lock,
                reject_write,
                reject_try_write,
                noop_stage,
                assert_writable,
              )
            let result =
              exception.defer(
                fn() { process.send(store_subject, ReleaseOwner(caller_pid)) },
                fn() { callback(repos) },
              )
            case result {
              Ok(Nil) -> Ok(Nil)
              Error(_) -> Error(AbortedByCallback)
            }
          }
        }
      },
    )
  let kagura_backend = backend.from_driver(build_kagura_driver(store_subject))
  #(store, kagura_backend)
}

fn build_kagura_driver(store_subject: Subject(StoreMessage)) -> BackendDriver {
  BackendDriver(
    reap_expired_leases: fn(topic, now, requeue_run_at, limit) {
      Ok(
        actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
          KaguraReap(topic, now, requeue_run_at, limit, r)
        }),
      )
    },
    claim_due: fn(query) {
      Ok(
        actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
          KaguraClaim(query, r)
        }),
      )
    },
    complete_leased: fn(job_id, lease_token, finished_at) {
      Ok(
        actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
          KaguraComplete(job_id, lease_token, finished_at, r)
        }),
      )
    },
    release_leased: fn(job_id, lease_token, run_at, reason) {
      Ok(
        actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
          KaguraRelease(job_id, lease_token, run_at, reason, r)
        }),
      )
    },
    retry_leased: fn(job_id, lease_token, run_at, reason) {
      Ok(
        actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
          KaguraRetry(job_id, lease_token, run_at, reason, r)
        }),
      )
    },
    fail_leased: fn(job_id, lease_token, failed_at, reason) {
      Ok(
        actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
          KaguraFail(job_id, lease_token, failed_at, reason, r)
        }),
      )
    },
    list_failed: fn(topic, limit, cursor) {
      Ok(
        actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
          KaguraListFailed(topic, limit, cursor, r)
        }),
      )
    },
    replay_failed: fn(job_ids, run_at) {
      Ok(
        actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
          KaguraReplay(job_ids, run_at, r)
        }),
      )
    },
    discard_failed: fn(job_ids) {
      Ok(
        actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
          KaguraDiscard(job_ids, r)
        }),
      )
    },
    try_claim_recurring_slot: fn(task_key, slot_ts, node_id, now) {
      Ok(
        actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
          KaguraClaimSlot(task_key, slot_ts, node_id, now, r)
        }),
      )
    },
    run_tx: fn(body) { kagura_run_tx(store_subject, body) },
    purge_chunk: fn(topic, fin, fail, limit) {
      Ok(
        actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
          KaguraPurge(topic, fin, fail, limit, r)
        }),
      )
    },
    purge_recurring_slots: fn(cutoff, limit) {
      Ok(
        actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
          KaguraPurgeSlots(cutoff, limit, r)
        }),
      )
    },
    inspect_health: fn(topic, now) {
      Ok(
        actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
          KaguraInspect(topic, now, r)
        }),
      )
    },
  )
}

fn kagura_run_tx(
  store_subject: Subject(StoreMessage),
  body: fn(kagura.TxPort) -> Result(#(Int, StagedSignal), KaguraError),
) -> Result(#(Int, StagedSignal), KaguraError) {
  let caller_pid = process.self()
  case
    actor.call(store_subject, waiting: actor_timeout_ms, sending: fn(r) {
      BeginSnapshot(owner: caller_pid, reply: r)
    })
  {
    Error(Retryable(msg)) -> Error(BackendRetryable(msg))
    Error(err) -> Error(BackendFailure(format_store_error(err)))
    Ok(#(version, snapshot)) -> {
      let assert Ok(tx_actor) =
        actor.new(#(False, snapshot.kagura))
        |> actor.on_message(fn(st, msg) {
          let #(dirty, kstate) = st
          case msg {
            KaguraTxInsert(batch, now, reply) ->
              case kagura_memory.insert_batch_in_state(kstate, batch, now) {
                Ok(#(next_k, cnt)) -> {
                  process.send(reply, Ok(cnt))
                  actor.continue(#(True, next_k))
                }
                Error(err) -> {
                  process.send(reply, Error(err))
                  actor.continue(st)
                }
              }
            KaguraTxClaimSlot(tk, slot_ts, nid, now, reply) -> {
              let #(next_k, claimed) =
                kagura_memory.try_claim_recurring_slot_in_state(
                  kstate,
                  tk,
                  slot_ts,
                  nid,
                  now,
                )
              process.send(reply, Ok(claimed))
              actor.continue(#(True, next_k))
            }
            KaguraTxFinish(reply) -> {
              process.send(reply, #(dirty, kstate))
              actor.stop()
            }
            KaguraTxAbort -> actor.stop()
          }
        })
        |> actor.start
      let tx_sub = tx_actor.data
      let tx =
        TxPort(
          insert_batch: fn(batch, now) {
            actor.call(tx_sub, waiting: actor_timeout_ms, sending: fn(r) {
              KaguraTxInsert(batch, now, r)
            })
          },
          try_claim_recurring_slot: fn(tk, slot_ts, nid, now) {
            actor.call(tx_sub, waiting: actor_timeout_ms, sending: fn(r) {
              KaguraTxClaimSlot(tk, slot_ts, nid, now, r)
            })
          },
        )
      exception.defer(
        fn() {
          process.unlink(tx_actor.pid)
          process.send(tx_sub, KaguraTxAbort)
          process.send(store_subject, ReleaseOwner(caller_pid))
        },
        fn() {
          let res = body(tx)
          process.unlink(tx_actor.pid)
          let #(dirty, final_k) =
            actor.call(
              tx_sub,
              waiting: actor_timeout_ms,
              sending: KaguraTxFinish,
            )
          case res, dirty {
            Error(err), _ -> Error(err)
            Ok(val), False -> Ok(val)
            Ok(val), True ->
              case
                actor.call(
                  store_subject,
                  waiting: actor_timeout_ms,
                  sending: fn(r) {
                    CommitSnapshot(
                      owner: caller_pid,
                      expected_version: version,
                      next_db: MemoryDb(..snapshot, kagura: final_k),
                      reply: r,
                    )
                  },
                )
              {
                Ok(Nil) -> Ok(val)
                Error(Retryable(msg)) -> Error(BackendRetryable(msg))
                Error(err) -> Error(BackendFailure(format_store_error(err)))
              }
          }
        },
      )
    }
  }
}

type KaguraTxMsg {
  KaguraTxInsert(
    batch: kagura.ValidatedBatch,
    now: Timestamp,
    reply: Subject(Result(Int, KaguraError)),
  )
  KaguraTxClaimSlot(
    task_key: TaskKey,
    slot_ts: Timestamp,
    node_id: NodeId,
    now: Timestamp,
    reply: Subject(Result(Bool, KaguraError)),
  )
  KaguraTxFinish(reply: Subject(#(Bool, kagura_memory.MemoryState)))
  KaguraTxAbort
}

fn format_store_error(err: StoreError) -> String {
  case err {
    NotFound(msg) | Conflict(msg) | Retryable(msg) | StorageFailure(msg) -> msg
  }
}

fn format_kagura_error(err: KaguraError) -> StoreError {
  case err {
    kagura.BackendRetryable(msg) -> Retryable(msg)
    kagura.BackendFailure(msg) -> StorageFailure(msg)
    kagura.CorruptPayload(msg) -> StorageFailure(msg)
    kagura.InvalidKey(_) -> StorageFailure("invalid_bcl_key")
    kagura.UnsupportedFutureSchemaVersion(..) ->
      StorageFailure("unsupported_bcl_schema_version")
  }
}

fn build_repos(
  read: fn() -> MemoryDb,
  lock: fn(fn(LockTracker) -> Result(LockTracker, StoreError)) ->
    Result(Nil, StoreError),
  write: fn(fn(MemoryDb) -> MemoryDb) -> Result(Nil, StoreError),
  try_write: fn(fn(MemoryDb) -> Result(MemoryDb, StoreError)) ->
    Result(Nil, StoreError),
  stage_signal: fn(StagedSignal) -> Nil,
  assert_writable: fn() -> Result(Nil, StoreError),
) -> Repositories {
  let lock_rank = fn(rank: Int) { lock(fn(t) { advance_rank(t, rank) }) }
  let lock_client = fn(id: ClientId) {
    lock(fn(t) {
      case set.contains(t.locked_clients, id) {
        True -> Ok(t)
        False -> {
          use t2 <- result.try(advance_rank(t, rank_client))
          use #(locked, last) <- result.try(lock_ordered_keys(
            "client",
            [id],
            t2.locked_clients,
            t2.last_client_id,
            mikoshi_kernel.client_id_to_string,
          ))
          Ok(LockTracker(..t2, locked_clients: locked, last_client_id: last))
        }
      }
    })
  }
  let lock_flow = fn(id: AuthFlowId) {
    lock(fn(t) {
      case set.contains(t.locked_flows, id) {
        True -> Ok(t)
        False -> {
          use t2 <- result.try(advance_rank(t, rank_flow))
          use #(locked, last) <- result.try(lock_ordered_keys(
            "flow",
            [id],
            t2.locked_flows,
            t2.last_flow_id,
            mikoshi_kernel.auth_flow_id_to_string,
          ))
          Ok(LockTracker(..t2, locked_flows: locked, last_flow_id: last))
        }
      }
    })
  }
  let lock_sessions = fn(ids: List(SessionId)) {
    lock(fn(t) {
      case ids != [] && list.all(ids, set.contains(t.locked_sessions, _)) {
        True -> Ok(t)
        False -> {
          use t2 <- result.try(advance_rank(t, rank_session))
          use #(locked, last) <- result.try(lock_ordered_keys(
            "session",
            ids,
            t2.locked_sessions,
            t2.last_session_id,
            mikoshi_kernel.session_id_to_string,
          ))
          Ok(LockTracker(..t2, locked_sessions: locked, last_session_id: last))
        }
      }
    })
  }
  let lock_session = fn(id: SessionId) { lock_sessions([id]) }
  let lock_consents = fn(keys: List(#(UserSubject, ClientId))) {
    lock(fn(t) {
      case keys != [] && list.all(keys, set.contains(t.locked_consents, _)) {
        True -> Ok(t)
        False -> {
          use t2 <- result.try(advance_rank(t, rank_consent))
          use #(locked, last) <- result.try(lock_ordered_keys(
            "consent",
            keys,
            t2.locked_consents,
            t2.last_consent_key,
            consent_order_key,
          ))
          Ok(LockTracker(..t2, locked_consents: locked, last_consent_key: last))
        }
      }
    })
  }
  let lock_consent = fn(key: #(UserSubject, ClientId)) { lock_consents([key]) }
  let lock_grants = fn(ids: List(GrantId)) {
    lock(fn(t) {
      case ids != [] && list.all(ids, set.contains(t.locked_grants, _)) {
        True -> Ok(t)
        False -> {
          use t2 <- result.try(advance_rank(t, rank_grant))
          use #(locked, last) <- result.try(lock_ordered_keys(
            "grant",
            ids,
            t2.locked_grants,
            t2.last_grant_id,
            mikoshi_kernel.grant_id_to_string,
          ))
          Ok(LockTracker(..t2, locked_grants: locked, last_grant_id: last))
        }
      }
    })
  }
  let lock_grant = fn(id: GrantId) { lock_grants([id]) }
  let lock_rts = fn(ids: List(RefreshTokenId)) {
    lock(fn(t) {
      case ids != [] && list.all(ids, set.contains(t.locked_rts, _)) {
        True -> Ok(t)
        False -> {
          use t2 <- result.try(advance_rank(t, rank_refresh_token))
          use #(locked, last) <- result.try(lock_ordered_keys(
            "refresh_token",
            ids,
            t2.locked_rts,
            t2.last_rt_id,
            mikoshi_kernel.refresh_token_id_to_string,
          ))
          Ok(LockTracker(..t2, locked_rts: locked, last_rt_id: last))
        }
      }
    })
  }
  let lock_rt = fn(id: RefreshTokenId) { lock_rts([id]) }
  Repositories(
    get_client: fn(id) { lookup(read().clients, id) },
    get_client_for_update: fn(id) {
      use _ <- result.try(lock_client(id))
      lookup(read().clients, id)
    },
    insert_client: fn(client) {
      let id = kukuri_client.client_id(client)
      use _ <- result.try(
        try_write(fn(db) {
          case dict.has_key(db.clients, id) {
            True -> Error(Conflict("duplicate_client_id"))
            False ->
              Ok(MemoryDb(..db, clients: dict.insert(db.clients, id, client)))
          }
        }),
      )
      lock(fn(t) {
        Ok(LockTracker(..t, locked_clients: set.insert(t.locked_clients, id)))
      })
    },
    update_client: fn(client) {
      let id = kukuri_client.client_id(client)
      use _ <- result.try(lock_client(id))
      try_write(fn(db) {
        case dict.has_key(db.clients, id) {
          False -> Error(NotFound("client_not_found"))
          True ->
            Ok(MemoryDb(..db, clients: dict.insert(db.clients, id, client)))
        }
      })
    },
    get_keyring: fn() {
      use _ <- result.try(lock_rank(rank_keyring))
      Ok(read().keyring)
    },
    get_keyring_for_update: fn() {
      use _ <- result.try(lock_rank(rank_keyring))
      Ok(read().keyring)
    },
    init_keyring: fn(ring) {
      use _ <- result.try(lock_rank(rank_keyring))
      try_write(fn(db) {
        case db.keyring {
          Some(_) -> Error(Conflict("keyring_already_initialized"))
          None -> Ok(MemoryDb(..db, keyring: Some(ring)))
        }
      })
    },
    update_keyring: fn(ring) {
      use _ <- result.try(lock_rank(rank_keyring))
      try_write(fn(db) {
        case db.keyring {
          None -> Error(NotFound("keyring_not_initialized"))
          Some(_) -> Ok(MemoryDb(..db, keyring: Some(ring)))
        }
      })
    },
    get_private_key: fn(kid) {
      use _ <- result.try(lock_rank(rank_private_key))
      lookup(read().private_keys, kid)
    },
    insert_private_key: fn(kid, priv) {
      use _ <- result.try(lock_rank(rank_private_key))
      case priv {
        <<>> -> Error(StorageFailure("empty_wrapped_private_key"))
        _ ->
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
      }
    },
    delete_private_key: fn(kid) {
      use _ <- result.try(lock_rank(rank_private_key))
      write(fn(db) {
        MemoryDb(..db, private_keys: dict.delete(db.private_keys, kid))
      })
    },
    get_flow: fn(id) {
      use _ <- result.try(lock_flow(id))
      lookup(read().flows, id)
    },
    insert_flow: fn(flow) {
      let id = kukuri_flow.flow_id(flow)
      use _ <- result.try(
        try_write(fn(db) {
          case dict.has_key(db.flows, id) {
            True -> Error(Conflict("duplicate_flow_id"))
            False -> Ok(MemoryDb(..db, flows: dict.insert(db.flows, id, flow)))
          }
        }),
      )
      lock(fn(t) {
        Ok(LockTracker(..t, locked_flows: set.insert(t.locked_flows, id)))
      })
    },
    update_flow: fn(flow) {
      let id = kukuri_flow.flow_id(flow)
      use _ <- result.try(lock_flow(id))
      try_write(fn(db) {
        case dict.has_key(db.flows, id) {
          False -> Error(NotFound("flow_not_found"))
          True -> Ok(MemoryDb(..db, flows: dict.insert(db.flows, id, flow)))
        }
      })
    },
    get_session: fn(id) {
      use _ <- result.try(lock_session(id))
      lookup(read().sessions, id)
    },
    list_sessions_by_subject: fn(subject) {
      let rows =
        dict.values(read().sessions)
        |> list.filter(fn(s) { kukuri_session.session_subject(s) == subject })
        |> list.sort(fn(a, b) {
          string.compare(
            mikoshi_kernel.session_id_to_string(kukuri_session.session_id(a)),
            mikoshi_kernel.session_id_to_string(kukuri_session.session_id(b)),
          )
        })
      use _ <- result.try(
        lock_sessions(list.map(rows, kukuri_session.session_id)),
      )
      Ok(rows)
    },
    list_expired_active_sessions: fn(now, limit) {
      use _ <- result.try(assert_writable())
      case limit <= 0 {
        True -> Ok([])
        False -> {
          let rows =
            dict.values(read().sessions)
            |> list.filter(fn(s) {
              kukuri_session.session_status(s) == kukuri_session.Active
              && !kukuri_session.is_active_at(s, now)
            })
            |> list.sort(fn(a, b) {
              string.compare(
                mikoshi_kernel.session_id_to_string(kukuri_session.session_id(a)),
                mikoshi_kernel.session_id_to_string(kukuri_session.session_id(b)),
              )
            })
            |> list.take(limit)
          use _ <- result.try(
            lock_sessions(list.map(rows, kukuri_session.session_id)),
          )
          Ok(rows)
        }
      }
    },
    insert_session: fn(session) {
      let id = kukuri_session.session_id(session)
      use _ <- result.try(
        try_write(fn(db) {
          case dict.has_key(db.sessions, id) {
            True -> Error(Conflict("duplicate_session_id"))
            False ->
              Ok(
                MemoryDb(..db, sessions: dict.insert(db.sessions, id, session)),
              )
          }
        }),
      )
      lock(fn(t) {
        Ok(LockTracker(..t, locked_sessions: set.insert(t.locked_sessions, id)))
      })
    },
    update_session: fn(session) {
      let id = kukuri_session.session_id(session)
      use _ <- result.try(lock_session(id))
      try_write(fn(db) {
        case dict.has_key(db.sessions, id) {
          False -> Error(NotFound("session_not_found"))
          True ->
            Ok(MemoryDb(..db, sessions: dict.insert(db.sessions, id, session)))
        }
      })
    },
    get_consent: fn(subject, client_id) {
      use _ <- result.try(lock_consent(#(subject, client_id)))
      lookup(read().consents, #(subject, client_id))
    },
    save_consent: fn(c) {
      let key = #(consent.consent_subject(c), consent.consent_client_id(c))
      use _ <- result.try(lock_consent(key))
      write(fn(db) {
        MemoryDb(..db, consents: dict.insert(db.consents, key, c))
      })
    },
    delete_consent: fn(subject, client_id) {
      use _ <- result.try(lock_consent(#(subject, client_id)))
      write(fn(db) {
        MemoryDb(
          ..db,
          consents: dict.delete(db.consents, #(subject, client_id)),
        )
      })
    },
    delete_consents_by_subject: fn(subject) {
      use _ <- result.try(assert_writable())
      let snapshot = read()
      let #(kept, deleted_keys_rev) =
        list.fold(dict.to_list(snapshot.consents), #([], []), fn(acc, entry) {
          let #(acc_kept, acc_deleted) = acc
          let #(key, _c) = entry
          let #(entry_sub, _cid) = key
          case entry_sub == subject {
            True -> #(acc_kept, [key, ..acc_deleted])
            False -> #([entry, ..acc_kept], acc_deleted)
          }
        })
      let deleted_keys =
        list.sort(deleted_keys_rev, fn(a, b) {
          string.compare(consent_order_key(a), consent_order_key(b))
        })
      use _ <- result.try(lock_consents(deleted_keys))
      let deleted = list.length(deleted_keys)
      case deleted == 0 {
        True -> Ok(0)
        False -> {
          let next_consents = dict.from_list(kept)
          case write(fn(db) { MemoryDb(..db, consents: next_consents) }) {
            Ok(Nil) -> Ok(deleted)
            Error(err) -> Error(err)
          }
        }
      }
    },
    get_grant: fn(id) {
      use _ <- result.try(lock_grant(id))
      lookup(read().grants, id)
    },
    list_grants_by_session: fn(session_id) {
      let rows =
        dict.values(read().grants)
        |> list.filter(fn(g) { grant.grant_session_id(g) == session_id })
        |> list.sort(fn(a, b) {
          string.compare(
            mikoshi_kernel.grant_id_to_string(grant.grant_id(a)),
            mikoshi_kernel.grant_id_to_string(grant.grant_id(b)),
          )
        })
      use _ <- result.try(lock_grants(list.map(rows, grant.grant_id)))
      Ok(rows)
    },
    list_grants_by_subject_and_client: fn(subject, client_id) {
      let rows =
        dict.values(read().grants)
        |> list.filter(fn(g) {
          grant.grant_subject(g) == subject
          && grant.grant_client_id(g) == client_id
        })
        |> list.sort(fn(a, b) {
          string.compare(
            mikoshi_kernel.grant_id_to_string(grant.grant_id(a)),
            mikoshi_kernel.grant_id_to_string(grant.grant_id(b)),
          )
        })
      use _ <- result.try(lock_grants(list.map(rows, grant.grant_id)))
      Ok(rows)
    },
    list_grants_by_subject: fn(subject) {
      let rows =
        dict.values(read().grants)
        |> list.filter(fn(g) { grant.grant_subject(g) == subject })
        |> list.sort(fn(a, b) {
          string.compare(
            mikoshi_kernel.grant_id_to_string(grant.grant_id(a)),
            mikoshi_kernel.grant_id_to_string(grant.grant_id(b)),
          )
        })
      use _ <- result.try(lock_grants(list.map(rows, grant.grant_id)))
      Ok(rows)
    },
    insert_grant: fn(g) {
      let id = grant.grant_id(g)
      use _ <- result.try(
        try_write(fn(db) {
          case dict.has_key(db.grants, id) {
            True -> Error(Conflict("duplicate_grant_id"))
            False -> Ok(MemoryDb(..db, grants: dict.insert(db.grants, id, g)))
          }
        }),
      )
      lock(fn(t) {
        Ok(LockTracker(..t, locked_grants: set.insert(t.locked_grants, id)))
      })
    },
    update_grant: fn(g) {
      let id = grant.grant_id(g)
      use _ <- result.try(lock_grant(id))
      try_write(fn(db) {
        case dict.has_key(db.grants, id) {
          False -> Error(NotFound("grant_not_found"))
          True -> Ok(MemoryDb(..db, grants: dict.insert(db.grants, id, g)))
        }
      })
    },
    get_refresh_token: fn(id) {
      use _ <- result.try(lock_rt(id))
      lookup(read().refresh_tokens, id)
    },
    list_refresh_tokens_by_grant: fn(grant_id) {
      let rows =
        dict.values(read().refresh_tokens)
        |> list.filter(fn(rt) { refresh.refresh_token_grant_id(rt) == grant_id })
        |> list.sort(fn(a, b) {
          string.compare(
            mikoshi_kernel.refresh_token_id_to_string(refresh.refresh_token_id(
              a,
            )),
            mikoshi_kernel.refresh_token_id_to_string(refresh.refresh_token_id(
              b,
            )),
          )
        })
      use _ <- result.try(lock_rts(list.map(rows, refresh.refresh_token_id)))
      Ok(rows)
    },
    list_refresh_tokens_by_grants: fn(grant_ids) {
      case grant_ids {
        [] -> Ok([])
        _ -> {
          let rows =
            dict.values(read().refresh_tokens)
            |> list.filter(fn(rt) {
              list.contains(grant_ids, refresh.refresh_token_grant_id(rt))
            })
            |> list.sort(fn(a, b) {
              string.compare(
                mikoshi_kernel.refresh_token_id_to_string(
                  refresh.refresh_token_id(a),
                ),
                mikoshi_kernel.refresh_token_id_to_string(
                  refresh.refresh_token_id(b),
                ),
              )
            })
          use _ <- result.try(
            lock_rts(list.map(rows, refresh.refresh_token_id)),
          )
          Ok(rows)
        }
      }
    },
    insert_refresh_token: fn(rt) {
      let id = refresh.refresh_token_id(rt)
      use _ <- result.try(
        try_write(fn(db) {
          case dict.has_key(db.refresh_tokens, id) {
            True -> Error(Conflict("duplicate_refresh_token_id"))
            False ->
              Ok(
                MemoryDb(
                  ..db,
                  refresh_tokens: dict.insert(db.refresh_tokens, id, rt),
                ),
              )
          }
        }),
      )
      lock(fn(t) {
        Ok(LockTracker(..t, locked_rts: set.insert(t.locked_rts, id)))
      })
    },
    update_refresh_token: fn(rt) {
      let id = refresh.refresh_token_id(rt)
      use _ <- result.try(lock_rt(id))
      try_write(fn(db) {
        case dict.has_key(db.refresh_tokens, id) {
          False -> Error(NotFound("refresh_token_not_found"))
          True ->
            Ok(
              MemoryDb(
                ..db,
                refresh_tokens: dict.insert(db.refresh_tokens, id, rt),
              ),
            )
        }
      })
    },
    enqueue_bcl_jobs: fn(jobs) {
      case jobs {
        [] -> Ok(Nil)
        [first, ..] -> {
          use _ <- result.try(assert_writable())
          use _ <- result.try(lock_rank(rank_bcl_outbox))
          let kagura_tx =
            TxPort(
              insert_batch: fn(batch, now) {
                let inserted_box = process.new_subject()
                let res =
                  try_write(fn(db) {
                    case
                      kagura_memory.insert_batch_in_state(db.kagura, batch, now)
                    {
                      Error(err) -> Error(format_kagura_error(err))
                      Ok(#(next_k, inserted)) -> {
                        process.send(inserted_box, inserted)
                        Ok(MemoryDb(..db, kagura: next_k))
                      }
                    }
                  })
                case res, process.receive(inserted_box, within: 0) {
                  Ok(Nil), Ok(inserted) -> Ok(inserted)
                  Error(Retryable(msg)), _ -> Error(BackendRetryable(msg))
                  Error(err), _ ->
                    Error(BackendFailure(format_store_error(err)))
                  Ok(Nil), Error(Nil) ->
                    Error(BackendFailure("missing_inserted_count"))
                }
              },
              try_claim_recurring_slot: fn(_tk, _slot_ts, _nid, _now) {
                Error(BackendFailure("recurring_slot_not_supported_in_enqueue"))
              },
            )
          case
            kagura.enqueue_all(
              kagura_tx,
              bcl_topic.topic(),
              jobs,
              first.triggered_at,
            )
          {
            Ok(#(_receipt, staged)) -> {
              stage_signal(staged)
              Ok(Nil)
            }
            Error(err) -> Error(format_kagura_error(err))
          }
        }
      }
    },
    purge_expired: fn(cutoff) {
      use _ <- result.try(
        lock(fn(t) {
          case t.max_rank == 0 {
            True -> Ok(LockTracker(..t, max_rank: rank_purge))
            False ->
              Error(StorageFailure(
                "lock_dag_violation: purge_expired after rank "
                <> int.to_string(t.max_rank),
              ))
          }
        }),
      )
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
        Ok(Nil), Error(Nil) -> Error(StorageFailure("missing_purge_stats"))
      }
    },
  )
}
