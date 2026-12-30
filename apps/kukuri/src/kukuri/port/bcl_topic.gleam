import gleam/bit_array
import gleam/crypto
import gleam/dynamic/decode
import gleam/json
import gleam/option.{Some}
import gleam/result
import gleam/string
import kagura
import kukuri_session.{type BackChannelLogoutJob, BackChannelLogoutJob}
import mikoshi_kernel

pub const topic_name_str = "oidc.backchannel_logout"

/// Builds the canonical `kagura.Topic` for OIDC Back-Channel Logout delivery.
/// Because `mikoshi_kernel` identifiers do not enforce a byte cap, keys that
/// exceed `kagura`'s `partition_key` (512B) or `dedup_key` (1024B) bounds fall
/// back deterministically to SHA-256 hex digests.
pub fn topic() -> kagura.Topic(BackChannelLogoutJob) {
  let assert Ok(name) = kagura.new_topic_name(topic_name_str)
  // With the default 5s..300s backoff (half jitter), 12 attempts keep retrying
  // for at least 15 minutes, so an RP restart or short outage loses no logout.
  let assert Ok(budget) =
    kagura.new_retry_budget(max_attempts: 12, max_releases: 10)
  // Payloads carry `subject` and session ids, so delivered jobs go quickly;
  // failed ones stay long enough for an operator to replay them.
  let assert Ok(retention) =
    kagura.new_retention(finished_seconds: 300, failed_seconds: 604_800)
  let codec = kagura.codec_v1(encode: encode_payload, decode: decode_payload())
  kagura.new_topic(
    name: name,
    codec: codec,
    budget: budget,
    retention: retention,
    priority: kagura.default_priority(),
    identify: identify_job,
  )
}

pub fn topic_name() -> kagura.TopicName {
  kagura.topic_name(topic())
}

fn identify_job(
  job: BackChannelLogoutJob,
) -> Result(kagura.JobIdentity, kagura.KaguraKeyError) {
  let sid_str = mikoshi_kernel.session_id_to_string(job.session_id)
  let cid_str = mikoshi_kernel.client_id_to_string(job.client_id)
  use _ <- result.try(case string.contains(cid_str, "\u{0000}") {
    True ->
      Error(
        kagura.EmptyOrOversizedPartitionKey(
          byte_size: bit_array.byte_size(<<cid_str:utf8>>),
        ),
      )
    False -> Ok(Nil)
  })
  use _ <- result.try(case string.contains(sid_str, "\u{0000}") {
    True ->
      Error(
        kagura.EmptyOrOversizedDedupKey(
          byte_size: bit_array.byte_size(<<sid_str:utf8>>),
        ),
      )
    False -> Ok(Nil)
  })
  use pk <- result.try(case kagura.new_partition_key(cid_str) {
    Ok(k) -> Ok(k)
    Error(_) -> kagura.new_partition_key("sha256:" <> sha256_hex(cid_str))
  })
  use dk <- result.try(case kagura.composite_dedup_key(sid_str, [cid_str]) {
    Ok(k) -> Ok(k)
    Error(_) ->
      kagura.new_dedup_key(
        "sha256:"
        <> sha256_hex(
          bit_array.byte_size(<<sid_str:utf8>>)
          |> prefix_length_hex(":" <> sid_str <> "|" <> cid_str),
        ),
      )
  })
  Ok(kagura.job_identity(partition_key: pk, dedup_key: Some(dk)))
}

fn prefix_length_hex(n: Int, rest: String) -> String {
  bit_array.base16_encode(<<n:64>>) <> rest
}

fn sha256_hex(input: String) -> String {
  crypto.hash(crypto.Sha256, <<input:utf8>>)
  |> bit_array.base16_encode
  |> string.lowercase
}

fn encode_payload(job: BackChannelLogoutJob) -> json.Json {
  json.object([
    #(
      "session_id",
      json.string(mikoshi_kernel.session_id_to_string(job.session_id)),
    ),
    #(
      "client_id",
      json.string(mikoshi_kernel.client_id_to_string(job.client_id)),
    ),
    #("oidc_sid", json.string(kukuri_session.oidc_sid_to_string(job.oidc_sid))),
    #("subject", json.string(mikoshi_kernel.subject_to_string(job.subject))),
    #(
      "logout_uri",
      json.string(mikoshi_kernel.backchannel_logout_uri_to_string(
        job.logout_uri,
      )),
    ),
    #(
      "triggered_at",
      json.int(mikoshi_kernel.timestamp_to_unix_seconds(job.triggered_at)),
    ),
    #("reason", json.string(termination_reason_to_string(job.reason))),
  ])
}

fn decode_payload() -> decode.Decoder(BackChannelLogoutJob) {
  use raw_sid <- decode.field("session_id", decode.string)
  use raw_cid <- decode.field("client_id", decode.string)
  use raw_oidc_sid <- decode.field("oidc_sid", decode.string)
  use raw_sub <- decode.field("subject", decode.string)
  use raw_uri <- decode.field("logout_uri", decode.string)
  use raw_ts <- decode.field("triggered_at", decode.int)
  use raw_reason <- decode.field("reason", decode.string)
  case
    mikoshi_kernel.new_session_id(raw_sid),
    mikoshi_kernel.new_client_id(raw_cid),
    kukuri_session.new_oidc_sid(raw_oidc_sid),
    mikoshi_kernel.new_subject(raw_sub),
    mikoshi_kernel.new_backchannel_logout_uri(raw_uri),
    mikoshi_kernel.timestamp_from_unix_seconds(raw_ts),
    termination_reason_from_string(raw_reason)
  {
    Ok(session_id),
      Ok(client_id),
      Ok(oidc_sid),
      Ok(subject),
      Ok(logout_uri),
      Ok(triggered_at),
      Ok(reason)
    ->
      decode.success(BackChannelLogoutJob(
        session_id: session_id,
        oidc_sid: oidc_sid,
        subject: subject,
        client_id: client_id,
        logout_uri: logout_uri,
        triggered_at: triggered_at,
        reason: reason,
      ))
    _, _, _, _, _, _, _ ->
      decode.failure(panic_placeholder(), "valid BackChannelLogoutJob payload")
  }
}

fn panic_placeholder() -> BackChannelLogoutJob {
  let assert Ok(sid) = mikoshi_kernel.new_session_id("x")
  let assert Ok(cid) = mikoshi_kernel.new_client_id("x")
  let assert Ok(osid) = kukuri_session.new_oidc_sid("x")
  let assert Ok(sub) = mikoshi_kernel.new_subject("x")
  let assert Ok(uri) =
    mikoshi_kernel.new_backchannel_logout_uri("https://example.invalid/logout")
  let assert Ok(ts) = mikoshi_kernel.timestamp_from_unix_seconds(0)
  BackChannelLogoutJob(
    session_id: sid,
    oidc_sid: osid,
    subject: sub,
    client_id: cid,
    logout_uri: uri,
    triggered_at: ts,
    reason: kukuri_session.UserLogout,
  )
}

fn termination_reason_to_string(
  reason: kukuri_session.TerminationReason,
) -> String {
  case reason {
    kukuri_session.UserLogout -> "user_logout"
    kukuri_session.SwitchedAccount -> "switched_account"
    kukuri_session.AdminRevoked -> "admin_revoked"
    kukuri_session.IdleExpired -> "idle_expired"
    kukuri_session.AbsoluteExpired -> "absolute_expired"
  }
}

fn termination_reason_from_string(
  raw: String,
) -> Result(kukuri_session.TerminationReason, Nil) {
  case raw {
    "user_logout" -> Ok(kukuri_session.UserLogout)
    "switched_account" -> Ok(kukuri_session.SwitchedAccount)
    "admin_revoked" -> Ok(kukuri_session.AdminRevoked)
    "idle_expired" -> Ok(kukuri_session.IdleExpired)
    "absolute_expired" -> Ok(kukuri_session.AbsoluteExpired)
    _ -> Error(Nil)
  }
}
