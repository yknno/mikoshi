# `kagura` General-Purpose Async Foundation Design Specification (v5.1)

Revised from `mikoshi_outbox_design_(3).md` (v5) after three-perspective audit
(PostgreSQL 18 / SQL concurrency, Gleam type system / BEAM/OTP, and `mikoshi`
codebase integration / pragmatism).

## 1. Goals & Scope

`kagura` (`kagura/`) is a general-purpose, persistent job queue, dispatcher, and
recurring-task library for the entire `mikoshi` monorepo (depending only on
`mikoshi_kernel`, never on `kukuri`).

### Module boundaries
- `kagura` knows nothing about its applications. An application only declares a
  `Topic` and a handler.
- A `Topic` owns its queue policy: `RetryBudget` and `Retention`. Applications do
  not re-check attempts in handlers or purge `kagura` tables themselves; each
  Dispatcher deletes its own topic's settled jobs past retention.
- `kukuri` maintenance deletes only `kukuri` data.
- `kukuri/port/bcl_topic` is the contract between the stores that enqueue and the
  worker that delivers; stores never import `kukuri/worker`.
- `kagura/memory` keeps its state private. `kukuri/memory/store` drives it only
  through `KaguraBackend`.

### Kept from v5 (with review fixes applied)
- **3-table PostgreSQL 18 schema**:
  - `kagura_jobs`: immutable payload & audit history with partial unique index
    `UNIQUE (topic, dedup_key) WHERE dedup_key IS NOT NULL` (avoids `NULL`
    index bloat) and autovacuum tuning.
  - `kagura_executions`: lean hot execution state (deleted on completion,
    `state = 'failed'` for DLQ) with autovacuum tuning and aligned indexes
    including `kagura_executions_failed_idx (topic, failed_at DESC, job_id DESC)
    WHERE state = 'failed'`.
  - `kagura_recurring_slots`: leaderless recurring task slot deduplication.
- **Type-driven contracts (single-file `pub opaque type` boundaries)**:
  - `kagura.gleam`: `Clock`, `JobId` (with validated `new_job_id`), `TopicName`,
    `DedupKey` (including length-prefixed `composite_dedup_key`), `PartitionKey`,
    `JobIdentity`, `Priority`, `RetryBudget`, `Delay` (bounded to
    `0..315_360_000` seconds), `ErrorReason` (`1..4096` UTF-8 bytes, no NUL),
    `PositiveLimit`, `TaskKey`, `NodeId`, `PayloadCodec` (`codec_v1` +
    `evolve_codec`), `Topic`, `ValidatedBatch` (carries `Delay`, deduplicated &
    sorted in UTF-8 byte order), `EnqueueReceipt`, `StagedSignal` /
    `CommittedSignal`, `TxPort` (includes `try_claim_recurring_slot`), `JobContext`,
    `ClaimedJob`, `HandlerOutcome`.
  - `kagura/backend.gleam`: `ExecutionLease` (no public `lease_token` getter),
    `BackoffPolicy`, `ResolutionPlan` (embeds `ExecutionLease` in every
    variant to make cross-lease mismatch unrepresentable), pure total planners
    (`plan_handler_resolution`, `plan_pre_handler_release`,
    `plan_corrupt_payload_failure`, `plan_abnormal_exit_resolution`), and
    explicit `BackendDriver` -> `from_driver` -> `KaguraBackend` conversion.
  - `CommittedSignal` construction remains strictly inside `kagura.gleam` via
    `run_transactional` (post-`COMMIT`) and `run_autocommit_notify` (for
    autocommit operations such as `replay_failed` and `reap_expired_leases`).
- **Starvation-free Fair-Share Claim SQL**:
  - Replaces the v5 `WindowAgg` CTE (which starved concurrent pods under
    `NOTIFY` thundering herd and still scanned past `part_rn` rows) with:
    - Simple index-scan `FOR UPDATE SKIP LOCKED` when
      `per_node_partition_cap = None`.
    - Per-partition `LATERAL (... LIMIT remaining_cap FOR UPDATE OF e SKIP LOCKED)`
      with outer priority ordering and EPQ re-validation when
      `per_node_partition_cap = Some(cap)`.
    - Partitions to claim from are picked without reading the whole backlog,
      since every completed job triggers a claim: first from the oldest due
      jobs, then by hopping over partitions on the partition index. Only when
      more than 1000 partitions wait behind saturated ones does it fall back to
      aggregating the backlog.
- **Robust OTP actors**:
  - `kagura/dispatcher`: `process.trap_exits(True)` with `parent_pid` detection
    so `static_supervisor` shutdown triggers graceful 2-phase drain;
    `supervision.Transient` with drain-aware shutdown timeout;
    `spawn_link` workers; worker-side parallel `backend.resolve` with bounded
    retries on `BackendRetryable` and explicit `WorkerFinalizeFailed` message
    (never misclassifying a `Delivered` job as failed); hard-kill timer at
    `job_deadline_ms + kill_grace_ms + finalize_budget_ms`; `active_partitions`
    derived from `in_flight`; separate `LifelineTick`; DB error backoff.
  - `kagura/recurring`: transactional mode runs `tx.try_claim_recurring_slot`
    and the first `enqueue_all` atomically in the same transaction; adaptive
    drain loop runs inside the already-claimed slot up to `max_drain_iterations`.
- **Full `NotifierPort` suite (Option 2)**:
  - `noop_notifier`
  - `local_notifier` (with owner PID monitoring to avoid dead-subject leaks)
  - `erlang_pg_notifier` (dedicated `:pg` scope with per-node bridge actor
    translating raw PIDs to local Gleam `Subject`s)
  - `postgres_notifier` (non-blocking coalescing `pg_notify` sender per
    `TopicName` + custom TLS-safe Erlang `gen_statem` `pg_listener.erl` over
    `pgo_handler`, replacing broken `pgo_notifications.erl` in `pgo 0.20.0`,
    emitting `CatchUpAll` on reconnect).
- **Deterministic `kagura/memory`**:
  - Pure `MemoryState` transitions mirroring PostgreSQL constraints, indexes,
    fair-share claiming, Lifeline, DLQ pagination, and chunked purge, owned by a
    standalone OTP actor (`MemoryStore`).
- **First consumer — direct `kukuri` BCL cutover & store hygiene**:
  - Replace `kukuri/postgres/store.gleam` unsupervised `guard` actor with
    process-dictionary reentrancy guard keyed by per-`Store` unique Erlang
    `Reference` + `exception.defer`.
  - Chunk `do_purge_expired` under distinct advisory lock `(1801545586, 2)`.
  - Wire `kagura/postgres.tx_port_with_transient_hook` into `transient_box` so
    `40001`/`40P01` triggers outer transaction retries.
  - Make `bcl_client.deliver_with_budget` deadline/cancel-aware per IP attempt.
    A timeout ends the attempt; the queue's next attempt starts at the next IP.
  - Rebuild `bcl_worker` as a thin `kagura/dispatcher` adapter; fix
    `maintenance_worker` `spawn_unlinked` -> `trap_exits` + `spawn_link`.
  - Add `/readyz` drain hook in `http/ops.gleam`.
  - Add `AdminControlScope` queue endpoints in `http/internal.gleam`:
    `GET /internal/queue/health`, `GET /internal/queue/dlq`,
    `POST /internal/queue/dlq/replay`, `POST /internal/queue/dlq/discard`.
  - Wire `RuntimeRoles` with separate `KaguraBackend` + `NotifierPort` support
    for API/Worker 2-pool separation.

### Intentionally Deferred / Removed from v5
- **6-phase zero-downtime `bcl_outbox` drain bridge (§6.2)**: removed — there is
  no live production `bcl_outbox` data; `kukuri` performs a direct cutover.
- **`extend_lease`**: deferred — no caller or heartbeat loop exists yet; v1
  uses the strict `lease_seconds` headroom invariant.
- **OTP `29.2.1` bump**: kept at `erlang = "29.2"` to match `mise.toml` and
  strict CI (`erlef/setup-beam@v1`).

## 2. Key Review Fixes Applied

| Issue | Resolution |
| :--- | :--- |
| `JobId` / `CommittedSignal` opaque construction | Added `new_job_id`; kept `CommittedSignal` exclusively in `kagura.gleam` (`run_transactional` + `run_autocommit_notify`). |
| Unspecified `BackendDriver` / `ResolutionPlan` cross-lease risk | Defined `BackendDriver` + `from_driver` in `backend.gleam`; embedded `ExecutionLease` inside `ResolutionPlan`. |
| `pgo_notifications` broken TLS & missing reconnect hook | Replaced with custom Erlang `gen_statem` `pg_listener.erl` using `pgo_handler:setopts/3`, proper `ssl_closed`/`ssl_error` handling, re-bound `Conn1`, and `{kagura_pg_reconnected}` -> `CatchUpAll`. |
| `claim_due` `WindowAgg` starvation & scan cost | Replaced with `LATERAL (... LIMIT remaining_cap FOR UPDATE OF e SKIP LOCKED)` when capped, simple `SKIP LOCKED` when uncapped. |
| `try_claim_recurring_slot` same-Tx contradiction | Added `try_claim_recurring_slot` to `TxPort` and `run_tx` to `BackendDriver`/`KaguraBackend`. |
| `trap_exits(True)` blocks supervisor shutdown | Captured parent PID via `$ancestors` and drained on parent exit; set `supervision.Transient` and drain-aware timeout. |
| Worker `resolve` failure overwrites `Delivered` | Retries `BackendRetryable` within `finalize_budget_ms`, then emits `WorkerFinalizeFailed` (leaving recovery to Lifeline). |
| `JobTimedOut` kills during finalize | Hard-kill scheduled at `job_deadline_ms + kill_grace_ms + finalize_budget_ms`. |
| `replay_failed` stale `last_error` / `Lifeline` `COALESCE` | `replay_failed` sets `last_error = NULL`; `Lifeline` overwrites `last_error` with lease-expiry reason and uses `requeue_run_at`. |
| `dlq_target` missing index / `NULL` dedup bloat | Covered by `kagura_executions_failed_idx` (purge is per topic) and partial unique index `WHERE dedup_key IS NOT NULL`; tuned autovacuum on both tables. |
| `Delay` / `Clock` / `\u0000` / `BIGINT` bounds | Added `Clock` port, `Delay` on `ValidatedBatch` capped at 10 years, NUL rejection before `::jsonb`. |
| `kukuri` `40001`/`40P01` retry & `MemoryStore` rollback | Forwarded `kagura` transient hook into `transient_box`; `kukuri/memory/store` stages enqueues and hands them to `kagura`'s own memory backend at commit. |
| `bcl_client` multi-IP timeout overrun | Added `deliver_with_budget` clamping each IP attempt to `remaining_ms` and checking cancellation. |
| `mikoshi_kernel` unbounded IDs | `bcl_topic.gleam` applies deterministic SHA-256 fallback if `partition_key > 512` or `dedup_key > 1024` UTF-8 bytes. |
| Advisory lock key separation | `kagura` uses per-topic 64-bit `hashtextextended('kagura:purge:' || topic, 0)`; `kukuri` `do_purge_expired` uses 2-arg `(1801545586, 2)`. |

## 3. Package Layout

```text
kagura/
├── gleam.toml
├── src/
│   ├── kagura.gleam
│   └── kagura/
│       ├── backend.gleam
│       ├── notifier.gleam
│       ├── dispatcher.gleam
│       ├── recurring.gleam
│       ├── memory.gleam
│       ├── postgres.gleam
│       ├── postgres/
│       │   └── schema.gleam
│       └── internal/
│           ├── backoff.gleam
│           ├── clock_ffi.erl
│           ├── codec.gleam
│           ├── pg_bridge_ffi.erl
│           └── pg_listener.erl
└── test/
    ├── kagura_contract_test.gleam
    ├── kagura_notifier_test.gleam
    ├── kagura_dispatcher_test.gleam
    ├── kagura_recurring_test.gleam
    └── kagura_postgres_test.gleam
```
