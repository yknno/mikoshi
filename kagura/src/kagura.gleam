import exception
import gleam/bit_array
import gleam/dynamic/decode.{type Decoder}
import gleam/int
import gleam/json.{type Json}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/order
import gleam/result
import gleam/set.{type Set}
import gleam/string
import gleam/time/timestamp
import kagura/internal/codec
import mikoshi_kernel.{type Timestamp}

pub const max_topic_name_bytes = 128

pub const max_dedup_key_bytes = 1024

pub const max_partition_key_bytes = 512

pub const max_error_reason_bytes = 4096

pub const min_priority = -1000

pub const max_priority = 1000

pub const max_allowed_attempts = 100

pub const max_allowed_releases = 1000

pub const max_delay_seconds = 315_360_000

pub const max_positive_limit = 1000

pub const max_task_key_bytes = 128

pub const max_node_id_bytes = 256

/// Injectable wall-clock returning non-negative Unix-second `Timestamp`s.
pub type Clock {
  Clock(now: fn() -> Timestamp)
}

/// Real wall-clock backed by `gleam/time/timestamp`.
pub fn system_clock() -> Clock {
  Clock(now: fn() {
    let #(secs, _nanos) =
      timestamp.to_unix_seconds_and_nanoseconds(timestamp.system_time())
    let safe_secs = int.max(secs, 0)
    let assert Ok(ts) = mikoshi_kernel.timestamp_from_unix_seconds(safe_secs)
    ts
  })
}

pub type KaguraConfigError {
  InvalidTopicName(String)
  InvalidPriority(Int)
  InvalidMaxAttempts(Int)
  InvalidMaxReleases(Int)
  InvalidPositiveLimit(Int)
  InvalidTaskKey(String)
  InvalidNodeId(String)
  InvalidBackoffRange(base_seconds: Int, max_seconds: Int)
  InvalidRetention(finished_seconds: Int, failed_seconds: Int)
}

pub type KaguraKeyError {
  InvalidJobId(Int)
  EmptyOrOversizedDedupKey(byte_size: Int)
  EmptyOrOversizedPartitionKey(byte_size: Int)
  InvalidDelaySeconds(Int)
}

pub type KaguraError {
  InvalidKey(KaguraKeyError)
  CorruptPayload(String)
  UnsupportedFutureSchemaVersion(found: Int, max_supported: Int)
  BackendRetryable(String)
  BackendFailure(String)
}

// ---------------------------------------------------------------------------
// 1. Opaque value objects aligned 1:1 with PostgreSQL DDL CHECK constraints
// ---------------------------------------------------------------------------

/// Positive 64-bit job identifier matching `BIGINT GENERATED ALWAYS AS IDENTITY`.
pub opaque type JobId {
  JobId(Int)
}

const pg_bigint_max = 9_223_372_036_854_775_807

pub fn new_job_id(id: Int) -> Result(JobId, KaguraKeyError) {
  case id >= 1 && id <= pg_bigint_max {
    True -> Ok(JobId(id))
    False -> Error(InvalidJobId(id))
  }
}

pub fn job_id_to_int(id: JobId) -> Int {
  let JobId(raw) = id
  raw
}

/// 1..128 byte ASCII topic identifier (`[a-z0-9._-]`).
pub opaque type TopicName {
  TopicName(String)
}

pub fn new_topic_name(raw: String) -> Result(TopicName, KaguraConfigError) {
  case is_valid_ascii_ident(raw, max_topic_name_bytes) {
    True -> Ok(TopicName(raw))
    False -> Error(InvalidTopicName(raw))
  }
}

pub fn topic_name_to_string(name: TopicName) -> String {
  let TopicName(raw) = name
  raw
}

/// 1..1024 byte non-empty UTF-8 deduplication key without NUL bytes.
pub opaque type DedupKey {
  DedupKey(String)
}

pub fn new_dedup_key(raw: String) -> Result(DedupKey, KaguraKeyError) {
  let size = codec.utf8_byte_size(raw)
  case size >= 1 && size <= max_dedup_key_bytes && !codec.contains_nul(raw) {
    True -> Ok(DedupKey(raw))
    False -> Error(EmptyOrOversizedDedupKey(byte_size: size))
  }
}

/// Length-prefixed concatenation of `(first, rest)` (e.g. `"6:sess_1|8:client_a"`),
/// avoiding delimiter collision while enforcing `1..1024` UTF-8 bytes and no NUL.
pub fn composite_dedup_key(
  first: String,
  rest: List(String),
) -> Result(DedupKey, KaguraKeyError) {
  let parts = [first, ..rest]
  let joined =
    list.map(parts, fn(p) { int.to_string(codec.utf8_byte_size(p)) <> ":" <> p })
    |> string.join("|")
  new_dedup_key(joined)
}

pub fn dedup_key_to_string(key: DedupKey) -> String {
  let DedupKey(raw) = key
  raw
}

/// 1..512 byte non-empty UTF-8 partition key without NUL bytes.
pub opaque type PartitionKey {
  PartitionKey(String)
}

pub fn new_partition_key(raw: String) -> Result(PartitionKey, KaguraKeyError) {
  let size = codec.utf8_byte_size(raw)
  case
    size >= 1 && size <= max_partition_key_bytes && !codec.contains_nul(raw)
  {
    True -> Ok(PartitionKey(raw))
    False -> Error(EmptyOrOversizedPartitionKey(byte_size: size))
  }
}

pub fn partition_key_to_string(key: PartitionKey) -> String {
  let PartitionKey(raw) = key
  raw
}

/// Validated routing & deduplication identity extracted from a domain payload.
pub opaque type JobIdentity {
  JobIdentity(partition_key: PartitionKey, dedup_key: Option(DedupKey))
}

pub fn job_identity(
  partition_key partition_key: PartitionKey,
  dedup_key dedup_key: Option(DedupKey),
) -> JobIdentity {
  JobIdentity(partition_key: partition_key, dedup_key: dedup_key)
}

pub fn job_identity_partition_key(identity: JobIdentity) -> PartitionKey {
  identity.partition_key
}

pub fn job_identity_dedup_key(identity: JobIdentity) -> Option(DedupKey) {
  identity.dedup_key
}

/// Job priority in `-1000..1000` (smaller values run first; default `0`).
pub opaque type Priority {
  Priority(Int)
}

pub fn default_priority() -> Priority {
  Priority(0)
}

pub fn new_priority(value: Int) -> Result(Priority, KaguraConfigError) {
  case value >= min_priority && value <= max_priority {
    True -> Ok(Priority(value))
    False -> Error(InvalidPriority(value))
  }
}

pub fn priority_to_int(p: Priority) -> Int {
  let Priority(raw) = p
  raw
}

/// Validated retry budget (`max_attempts` in `1..100`, `max_releases` in `0..1000`).
pub opaque type RetryBudget {
  RetryBudget(max_attempts: Int, max_releases: Int)
}

pub fn new_retry_budget(
  max_attempts max_attempts: Int,
  max_releases max_releases: Int,
) -> Result(RetryBudget, KaguraConfigError) {
  use _ <- result.try(
    case max_attempts >= 1 && max_attempts <= max_allowed_attempts {
      True -> Ok(Nil)
      False -> Error(InvalidMaxAttempts(max_attempts))
    },
  )
  use _ <- result.try(
    case max_releases >= 0 && max_releases <= max_allowed_releases {
      True -> Ok(Nil)
      False -> Error(InvalidMaxReleases(max_releases))
    },
  )
  Ok(RetryBudget(max_attempts: max_attempts, max_releases: max_releases))
}

pub fn budget_max_attempts(b: RetryBudget) -> Int {
  b.max_attempts
}

pub fn budget_max_releases(b: RetryBudget) -> Int {
  b.max_releases
}

/// How long a topic's settled jobs are kept before its dispatcher deletes them.
///
/// `finished_seconds` is also the deduplication window after delivery: once a
/// finished job is deleted, its `DedupKey` may be enqueued again.
/// `failed_seconds` bounds how long a dead-lettered job stays replayable.
pub opaque type Retention {
  Retention(finished_seconds: Int, failed_seconds: Int)
}

pub fn new_retention(
  finished_seconds finished_seconds: Int,
  failed_seconds failed_seconds: Int,
) -> Result(Retention, KaguraConfigError) {
  let valid = fn(s) { s >= 0 && s <= max_delay_seconds }
  case valid(finished_seconds) && valid(failed_seconds) {
    True ->
      Ok(Retention(
        finished_seconds: finished_seconds,
        failed_seconds: failed_seconds,
      ))
    False ->
      Error(InvalidRetention(
        finished_seconds: finished_seconds,
        failed_seconds: failed_seconds,
      ))
  }
}

pub fn retention_finished_seconds(r: Retention) -> Int {
  r.finished_seconds
}

pub fn retention_failed_seconds(r: Retention) -> Int {
  r.failed_seconds
}

/// Non-negative delay bounded to `0..315_360_000` seconds (10 years) so
/// PostgreSQL `BIGINT` arithmetic cannot overflow.
pub opaque type Delay {
  Delay(seconds: Int)
}

pub fn zero_delay() -> Delay {
  Delay(0)
}

pub fn delay_seconds(seconds: Int) -> Result(Delay, KaguraKeyError) {
  case seconds >= 0 && seconds <= max_delay_seconds {
    True -> Ok(Delay(seconds))
    False -> Error(InvalidDelaySeconds(seconds))
  }
}

pub fn delay_to_seconds(d: Delay) -> Int {
  d.seconds
}

/// Error reason guaranteed to occupy `1..4096` UTF-8 bytes with no NUL bytes.
pub opaque type ErrorReason {
  ErrorReason(String)
}

pub fn error_reason(raw: String) -> ErrorReason {
  ErrorReason(codec.sanitize_error_reason(raw, max_error_reason_bytes))
}

pub fn error_reason_to_string(r: ErrorReason) -> String {
  let ErrorReason(raw) = r
  raw
}

/// Positive count limit in `1..1000`.
pub opaque type PositiveLimit {
  PositiveLimit(Int)
}

pub fn new_positive_limit(n: Int) -> Result(PositiveLimit, KaguraConfigError) {
  case n >= 1 && n <= max_positive_limit {
    True -> Ok(PositiveLimit(n))
    False -> Error(InvalidPositiveLimit(n))
  }
}

pub fn positive_limit_to_int(l: PositiveLimit) -> Int {
  let PositiveLimit(raw) = l
  raw
}

/// 1..128 byte ASCII recurring task identifier (`[a-z0-9._-]`).
pub opaque type TaskKey {
  TaskKey(String)
}

pub fn new_task_key(raw: String) -> Result(TaskKey, KaguraConfigError) {
  case is_valid_ascii_ident(raw, max_task_key_bytes) {
    True -> Ok(TaskKey(raw))
    False -> Error(InvalidTaskKey(raw))
  }
}

pub fn task_key_to_string(k: TaskKey) -> String {
  let TaskKey(raw) = k
  raw
}

/// 1..256 byte non-empty UTF-8 node identifier without NUL bytes.
pub opaque type NodeId {
  NodeId(String)
}

pub fn new_node_id(raw: String) -> Result(NodeId, KaguraConfigError) {
  let size = codec.utf8_byte_size(raw)
  case size >= 1 && size <= max_node_id_bytes && !codec.contains_nul(raw) {
    True -> Ok(NodeId(raw))
    False -> Error(InvalidNodeId(raw))
  }
}

pub fn node_id_to_string(n: NodeId) -> String {
  let NodeId(raw) = n
  raw
}

fn is_valid_ascii_ident(raw: String, max_bytes: Int) -> Bool {
  let bytes = <<raw:utf8>>
  let size = bit_array.byte_size(bytes)
  size >= 1 && size <= max_bytes && all_ident_bytes(bytes)
}

fn all_ident_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> ->
      case
        { b >= 0x61 && b <= 0x7A }
        || { b >= 0x30 && b <= 0x39 }
        || b == 0x2E
        || b == 0x5F
        || b == 0x2D
      {
        True -> all_ident_bytes(rest)
        False -> False
      }
    _ -> False
  }
}

// ---------------------------------------------------------------------------
// 2. Gap-free schema evolution PayloadCodec & Topic
// ---------------------------------------------------------------------------

/// Built starting from `codec_v1` and evolved strictly by +1 via `evolve_codec`,
/// making `schema_version <= 0` and missing intermediate decoders unrepresentable.
pub opaque type PayloadCodec(payload) {
  PayloadCodec(
    current_version: Int,
    encode_current: fn(payload) -> Json,
    decoders_by_version: List(#(Int, Decoder(payload))),
  )
}

pub fn codec_v1(
  encode encode: fn(payload) -> Json,
  decode decode_v1: Decoder(payload),
) -> PayloadCodec(payload) {
  PayloadCodec(current_version: 1, encode_current: encode, decoders_by_version: [
    #(1, decode_v1),
  ])
}

pub fn evolve_codec(
  prior: PayloadCodec(payload),
  encode encode_next: fn(payload) -> Json,
  decode decode_next: Decoder(payload),
) -> PayloadCodec(payload) {
  let next_version = prior.current_version + 1
  PayloadCodec(
    current_version: next_version,
    encode_current: encode_next,
    decoders_by_version: [
      #(next_version, decode_next),
      ..prior.decoders_by_version
    ],
  )
}

pub opaque type Topic(payload) {
  Topic(
    name: TopicName,
    codec: PayloadCodec(payload),
    budget: RetryBudget,
    retention: Retention,
    priority: Priority,
    identify: fn(payload) -> Result(JobIdentity, KaguraKeyError),
  )
}

pub fn new_topic(
  name name: TopicName,
  codec codec: PayloadCodec(payload),
  budget budget: RetryBudget,
  retention retention: Retention,
  priority priority: Priority,
  identify identify: fn(payload) -> Result(JobIdentity, KaguraKeyError),
) -> Topic(payload) {
  Topic(
    name: name,
    codec: codec,
    budget: budget,
    retention: retention,
    priority: priority,
    identify: identify,
  )
}

pub fn topic_name(topic: Topic(a)) -> TopicName {
  topic.name
}

pub fn topic_current_schema_version(topic: Topic(a)) -> Int {
  topic.codec.current_version
}

pub fn topic_retry_budget(topic: Topic(a)) -> RetryBudget {
  topic.budget
}

pub fn topic_retention(topic: Topic(a)) -> Retention {
  topic.retention
}

pub fn topic_priority(topic: Topic(a)) -> Priority {
  topic.priority
}

pub fn decode_topic_payload(
  topic: Topic(a),
  schema_version: Int,
  raw_json: String,
) -> Result(a, KaguraError) {
  case schema_version > topic.codec.current_version {
    True ->
      Error(UnsupportedFutureSchemaVersion(
        found: schema_version,
        max_supported: topic.codec.current_version,
      ))
    False ->
      case list.key_find(topic.codec.decoders_by_version, schema_version) {
        Error(Nil) ->
          Error(CorruptPayload(
            "missing_decoder_for_schema_version_"
            <> int.to_string(schema_version),
          ))
        Ok(decoder) ->
          json.parse(raw_json, decoder)
          |> result.map_error(fn(_) {
            CorruptPayload(
              "invalid_json_payload_for_schema_version_"
              <> int.to_string(schema_version),
            )
          })
      }
  }
}

// ---------------------------------------------------------------------------
// 3. ValidatedBatch, TxPort, EnqueueReceipt, StagedSignal / CommittedSignal
// ---------------------------------------------------------------------------

pub type ValidatedJobRow {
  ValidatedJobRow(
    dedup_key: Option(DedupKey),
    partition_key: PartitionKey,
    payload_json: String,
  )
}

/// Non-empty, in-batch deduplicated, UTF-8 byte-ordered (`COLLATE "C"`) batch
/// constructed exclusively by `enqueue_all` / `enqueue_all_delayed`.
pub opaque type ValidatedBatch {
  ValidatedBatch(
    topic: TopicName,
    schema_version: Int,
    priority: Priority,
    budget: RetryBudget,
    delay: Delay,
    rows: List(ValidatedJobRow),
  )
}

pub fn batch_topic(b: ValidatedBatch) -> TopicName {
  b.topic
}

pub fn batch_schema_version(b: ValidatedBatch) -> Int {
  b.schema_version
}

pub fn batch_priority(b: ValidatedBatch) -> Priority {
  b.priority
}

pub fn batch_retry_budget(b: ValidatedBatch) -> RetryBudget {
  b.budget
}

pub fn batch_delay(b: ValidatedBatch) -> Delay {
  b.delay
}

pub fn batch_rows(b: ValidatedBatch) -> List(ValidatedJobRow) {
  b.rows
}

/// Transaction-scoped port supporting atomic enqueue and recurring-slot claims.
pub type TxPort {
  TxPort(
    insert_batch: fn(ValidatedBatch, Timestamp) -> Result(Int, KaguraError),
    try_claim_recurring_slot: fn(TaskKey, Timestamp, NodeId, Timestamp) ->
      Result(Bool, KaguraError),
  )
}

pub opaque type EnqueueReceipt {
  EnqueueReceipt(requested_count: Int, inserted_count: Int)
}

pub fn receipt_requested_count(r: EnqueueReceipt) -> Int {
  r.requested_count
}

pub fn receipt_inserted_count(r: EnqueueReceipt) -> Int {
  r.inserted_count
}

pub fn receipt_deduped_count(r: EnqueueReceipt) -> Int {
  r.requested_count - r.inserted_count
}

/// Uncommitted wakeup signal accumulated inside a database transaction.
/// Cannot be passed to `NotifierPort.notify` directly.
pub opaque type StagedSignal {
  StagedSignal(topics: Set(TopicName))
}

/// Non-empty post-commit wakeup signal minted solely by `run_transactional`
/// or `run_autocommit_notify`.
pub opaque type CommittedSignal {
  CommittedSignal(topics: List(TopicName))
}

pub fn no_signal() -> StagedSignal {
  StagedSignal(topics: set.new())
}

pub fn merge_staged_signals(a: StagedSignal, b: StagedSignal) -> StagedSignal {
  StagedSignal(topics: set.union(a.topics, b.topics))
}

pub fn committed_signal_topics(signal: CommittedSignal) -> List(TopicName) {
  signal.topics
}

fn promote_topics(topics: List(TopicName)) -> Option(CommittedSignal) {
  let deduped =
    list.unique(topics)
    |> list.sort(fn(a, b) {
      codec.compare_utf8_bytes(topic_name_to_string(a), topic_name_to_string(b))
    })
  case deduped {
    [] -> None
    non_empty -> Some(CommittedSignal(topics: non_empty))
  }
}

fn safe_notify(
  notify_committed: fn(CommittedSignal) -> Nil,
  signal: CommittedSignal,
) -> Nil {
  let _ = exception.rescue(fn() { notify_committed(signal) })
  Nil
}

/// Wraps a transaction runner so `CommittedSignal` is minted and emitted only
/// after `execute_tx` returns `Ok` (and at least one row was newly inserted).
/// Any exception raised by `notify_committed` is swallowed so a committed
/// transaction never fails post-COMMIT.
pub fn run_transactional(
  execute_tx execute_tx: fn(fn(tx) -> Result(#(a, StagedSignal), err)) ->
    Result(#(a, StagedSignal), err),
  notify_committed notify_committed: fn(CommittedSignal) -> Nil,
  body body: fn(tx) -> Result(#(a, StagedSignal), err),
) -> Result(a, err) {
  use #(value, staged) <- result.try(execute_tx(body))
  case promote_topics(set.to_list(staged.topics)) {
    Some(committed) -> safe_notify(notify_committed, committed)
    None -> Nil
  }
  Ok(value)
}

/// Promotes topics returned by an autocommit backend operation (such as
/// `replay_failed` or `reap_expired_leases`) into a `CommittedSignal` strictly
/// after `execute` succeeds.
pub fn run_autocommit_notify(
  execute execute: fn() -> Result(#(a, List(TopicName)), err),
  notify_committed notify_committed: fn(CommittedSignal) -> Nil,
) -> Result(a, err) {
  use #(value, topics) <- result.try(execute())
  case promote_topics(topics) {
    Some(committed) -> safe_notify(notify_committed, committed)
    None -> Nil
  }
  Ok(value)
}

pub fn enqueue(
  tx: TxPort,
  topic: Topic(payload),
  item: payload,
  now: Timestamp,
) -> Result(#(EnqueueReceipt, StagedSignal), KaguraError) {
  enqueue_all_delayed(tx, topic, [item], now, zero_delay())
}

pub fn enqueue_delayed(
  tx: TxPort,
  topic: Topic(payload),
  item: payload,
  now: Timestamp,
  delay: Delay,
) -> Result(#(EnqueueReceipt, StagedSignal), KaguraError) {
  enqueue_all_delayed(tx, topic, [item], now, delay)
}

pub fn enqueue_all(
  tx: TxPort,
  topic: Topic(payload),
  items: List(payload),
  now: Timestamp,
) -> Result(#(EnqueueReceipt, StagedSignal), KaguraError) {
  enqueue_all_delayed(tx, topic, items, now, zero_delay())
}

pub fn enqueue_all_delayed(
  tx: TxPort,
  topic: Topic(payload),
  items: List(payload),
  now: Timestamp,
  delay: Delay,
) -> Result(#(EnqueueReceipt, StagedSignal), KaguraError) {
  case items {
    [] ->
      Ok(#(EnqueueReceipt(requested_count: 0, inserted_count: 0), no_signal()))
    _ -> {
      let requested_count = list.length(items)
      use prepared_rows <- result.try(prepare_rows(topic, items))
      let batch_len = list.length(prepared_rows)
      let batch =
        ValidatedBatch(
          topic: topic.name,
          schema_version: topic.codec.current_version,
          priority: topic.priority,
          budget: topic.budget,
          delay: delay,
          rows: prepared_rows,
        )
      use inserted_count <- result.try(tx.insert_batch(batch, now))
      use _ <- result.try(
        case inserted_count >= 0 && inserted_count <= batch_len {
          True -> Ok(Nil)
          False ->
            Error(BackendFailure(
              "invalid_inserted_count:" <> int.to_string(inserted_count),
            ))
        },
      )
      let receipt =
        EnqueueReceipt(
          requested_count: requested_count,
          inserted_count: inserted_count,
        )
      let signal = case inserted_count > 0 {
        True -> StagedSignal(topics: set.from_list([topic.name]))
        False -> no_signal()
      }
      Ok(#(receipt, signal))
    }
  }
}

fn prepare_rows(
  topic: Topic(payload),
  items: List(payload),
) -> Result(List(ValidatedJobRow), KaguraError) {
  use raw_rows <- result.try(
    list.try_map(items, fn(item) {
      use ident <- result.try(
        topic.identify(item) |> result.map_error(InvalidKey),
      )
      let payload_json = json.to_string(topic.codec.encode_current(item))
      // PostgreSQL jsonb rejects \u0000 escapes with SQLSTATE 22P05.
      use _ <- result.try(case has_json_nul_escape(payload_json) {
        True -> Error(CorruptPayload("payload_contains_nul_character"))
        False -> Ok(Nil)
      })
      Ok(ValidatedJobRow(
        dedup_key: ident.dedup_key,
        partition_key: ident.partition_key,
        payload_json: payload_json,
      ))
    }),
  )
  let #(_seen, deduped_rev) =
    list.fold(raw_rows, #(set.new(), []), fn(acc, row) {
      let #(seen, out) = acc
      case row.dedup_key {
        None -> #(seen, [row, ..out])
        Some(dk) ->
          case set.contains(seen, dk) {
            True -> #(seen, out)
            False -> #(set.insert(seen, dk), [row, ..out])
          }
      }
    })
  let deduped = list.reverse(deduped_rev)
  Ok(sort_rows_by_dedup_key(deduped))
}

fn sort_rows_by_dedup_key(
  rows: List(ValidatedJobRow),
) -> List(ValidatedJobRow) {
  list.sort(rows, fn(a, b) {
    case a.dedup_key, b.dedup_key {
      Some(ka), Some(kb) ->
        codec.compare_utf8_bytes(
          dedup_key_to_string(ka),
          dedup_key_to_string(kb),
        )
      Some(_), None -> order.Lt
      None, Some(_) -> order.Gt
      None, None -> order.Eq
    }
  })
}

fn has_json_nul_escape(raw_json: String) -> Bool {
  string.contains(raw_json, "\u{0000}")
  || has_unescaped_u0000(<<raw_json:utf8>>, False)
}

fn has_unescaped_u0000(bytes: BitArray, escaped: Bool) -> Bool {
  case bytes {
    <<>> -> False
    <<0x5C, rest:bits>> ->
      case escaped {
        True -> has_unescaped_u0000(rest, False)
        False ->
          case rest {
            <<"u0000", _:bits>> -> True
            <<"U0000", _:bits>> -> True
            _ -> has_unescaped_u0000(rest, True)
          }
      }
    <<_, rest:bits>> -> has_unescaped_u0000(rest, False)
    _ -> False
  }
}

// ---------------------------------------------------------------------------
// 4. JobContext (cooperative deadline + O(1) drain cancel flag) & HandlerOutcome
// ---------------------------------------------------------------------------

pub type CancelReason {
  PodDraining
  DeadlineExpired
}

pub opaque type JobContext {
  JobContext(
    expires_at_mono_ms: Int,
    now_mono_ms: fn() -> Int,
    is_draining: fn() -> Bool,
  )
}

@external(erlang, "clock_ffi", "monotonic_ms")
fn erlang_monotonic_ms() -> Int

@external(erlang, "clock_ffi", "new_atomic_flag")
fn ffi_new_atomic_flag() -> DrainFlag

@external(erlang, "clock_ffi", "set_atomic_flag")
fn ffi_set_atomic_flag(flag: DrainFlag) -> Nil

@external(erlang, "clock_ffi", "get_atomic_flag")
fn ffi_get_atomic_flag(flag: DrainFlag) -> Bool

/// Lock-free monotonic drain flag shared across readiness probes (`/readyz`)
/// and `kagura/dispatcher` workers so shutdown immediately stops new claims.
pub type DrainFlag

pub fn new_drain_flag() -> DrainFlag {
  ffi_new_atomic_flag()
}

pub fn mark_draining(flag: DrainFlag) -> Nil {
  ffi_set_atomic_flag(flag)
}

pub fn is_draining(flag: DrainFlag) -> Bool {
  ffi_get_atomic_flag(flag)
}

pub fn new_job_context(
  timeout_ms timeout_ms: Int,
  is_draining is_draining: fn() -> Bool,
) -> JobContext {
  new_job_context_with_clock(
    timeout_ms: timeout_ms,
    now_mono_ms: erlang_monotonic_ms,
    is_draining: is_draining,
  )
}

pub fn new_job_context_with_clock(
  timeout_ms timeout_ms: Int,
  now_mono_ms now_mono_ms: fn() -> Int,
  is_draining is_draining: fn() -> Bool,
) -> JobContext {
  let clamped_timeout = int.max(timeout_ms, 0)
  let expires_at = now_mono_ms() + clamped_timeout
  JobContext(
    expires_at_mono_ms: expires_at,
    now_mono_ms: now_mono_ms,
    is_draining: is_draining,
  )
}

pub fn remaining_ms(ctx: JobContext) -> Int {
  int.max(0, ctx.expires_at_mono_ms - ctx.now_mono_ms())
}

/// Returns why the handler should stop, if it should. The reasons need different
/// outcomes: `PodDraining` is not the job's fault and may be `Released`, while
/// `DeadlineExpired` is a failed attempt and must be `RetryableFailure`.
pub fn check_active(ctx: JobContext) -> Result(Nil, CancelReason) {
  case ctx.is_draining() {
    True -> Error(PodDraining)
    False ->
      case remaining_ms(ctx) <= 0 {
        True -> Error(DeadlineExpired)
        False -> Ok(Nil)
      }
  }
}

pub type ClaimedJob(payload) {
  ClaimedJob(
    job_id: JobId,
    dedup_key: Option(DedupKey),
    partition_key: PartitionKey,
    schema_version: Int,
    payload: payload,
    created_at: Timestamp,
    attempt: Int,
    max_attempts: Int,
    releases: Int,
    max_releases: Int,
  )
}

pub type HandlerOutcome {
  Delivered
  Released(delay: Delay, reason: ErrorReason)
  RetryableFailure(reason: ErrorReason, retry_after: Option(Delay))
  PermanentFailure(reason: ErrorReason)
}

/// Secret-safe exception metadata containing only whitelisted class/kind tags
/// and argument-free stack frames (`module:function/arity (basename:line)`).
pub type CrashInfo {
  CrashInfo(
    exception_class: String,
    exception_kind: String,
    stacktrace: List(String),
  )
}

@external(erlang, "clock_ffi", "rescue_safe")
fn rescue_safe_ffi(
  thunk: fn() -> a,
) -> Result(a, #(String, String, List(String)))

/// Runs `thunk` catching any Erlang exception without ever capturing exception
/// messages, thrown values, tuple payloads, or stack-frame call arguments.
pub fn rescue_safe(thunk: fn() -> a) -> Result(a, CrashInfo) {
  case rescue_safe_ffi(thunk) {
    Ok(value) -> Ok(value)
    Error(#(exception_class, exception_kind, stacktrace)) ->
      Error(CrashInfo(
        exception_class: exception_class,
        exception_kind: exception_kind,
        stacktrace: stacktrace,
      ))
  }
}
