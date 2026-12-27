import gleam/dict.{type Dict}
import gleam/dynamic/decode.{type Decoder}
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import kukuri/port/store.{
  type BclDeliveryState, type BclOutboxRecord, type StoreError, BclDelivered,
  BclFailed, BclLeased, BclOutboxRecord, BclPending, Conflict, StorageFailure,
}
import kukuri_client.{type Client}
import kukuri_flow.{type AuthFlow}
import kukuri_grant/consent.{type Consent}
import kukuri_grant/grant.{type Grant}
import kukuri_grant/refresh.{type RefreshTokenRecord}
import kukuri_grant/scope.{type ScopeGrant, ScopeGrant}
import kukuri_keyring.{type KeyRecord, type KeyStatus, type Keyring}
import kukuri_session.{
  type BackChannelLogoutTarget, type Session, type TerminationReason,
}
import mikoshi_contracts.{type ClaimMaterial, type ClaimValue}
import mikoshi_kernel.{
  type AuthFlowId, type BackChannelLogoutUri, type ClientId, type GrantId,
  type KeyId, type RedirectUri, type RefreshTokenId, type ResourceUri,
  type Scope, type SessionId, type Subject, type Timestamp, type TokenHash,
}
import pog

/// Formats a `pog.QueryError` without embedding raw parameter values (`got`)
/// or raw PostgreSQL `message`/`detail` text that may contain secrets or PII.
pub fn format_query_error(err: pog.QueryError) -> String {
  case err {
    pog.ConstraintViolated(constraint:, ..) ->
      "constraint_violated:" <> constraint
    pog.PostgresqlError(code:, name:, ..) -> "pg_error:" <> code <> ":" <> name
    pog.UnexpectedArgumentCount(..) -> "unexpected_argument_count"
    pog.UnexpectedArgumentType(expected:, ..) ->
      "unexpected_argument_type:" <> expected
    pog.UnexpectedResultType(_) -> "unexpected_result_type"
    pog.QueryTimeout -> "query_timeout"
    pog.ConnectionUnavailable -> "connection_unavailable"
  }
}

/// Classifies PostgreSQL constraint violations by constraint name suffix
/// because `pog` discards SQLSTATE codes on `ConstraintViolated`.
pub fn classify_constraint_violation(constraint: String) -> StoreError {
  case
    string.ends_with(constraint, "_pkey")
    || string.ends_with(constraint, "_key")
  {
    True -> Conflict("unique_constraint_violated:" <> constraint)
    False ->
      case string.ends_with(constraint, "_fkey") {
        True -> Conflict("foreign_key_violated:" <> constraint)
        False -> StorageFailure("check_constraint_violated:" <> constraint)
      }
  }
}

pub fn ts_to_int(ts: Timestamp) -> Int {
  mikoshi_kernel.timestamp_to_unix_seconds(ts)
}

pub fn ts_from_int(label: String, value: Int) -> Result(Timestamp, StoreError) {
  mikoshi_kernel.timestamp_from_unix_seconds(value)
  |> result.replace_error(corrupt(label))
}

pub fn optional_ts_from_int(
  label: String,
  value: Option(Int),
) -> Result(Option(Timestamp), StoreError) {
  case value {
    None -> Ok(None)
    Some(v) -> ts_from_int(label, v) |> result.map(Some)
  }
}

pub fn hash_to_bytes(hash: TokenHash) -> BitArray {
  mikoshi_kernel.token_hash_to_bytes(hash)
}

pub fn hash_from_bytes(
  label: String,
  bytes: BitArray,
) -> Result(TokenHash, StoreError) {
  mikoshi_kernel.token_hash_from_bytes(bytes)
  |> result.replace_error(corrupt(label))
}

pub fn optional_hash_from_bytes(
  label: String,
  bytes: Option(BitArray),
) -> Result(Option(TokenHash), StoreError) {
  case bytes {
    None -> Ok(None)
    Some(b) -> hash_from_bytes(label, b) |> result.map(Some)
  }
}

pub fn corrupt(label: String) -> StoreError {
  StorageFailure("corrupt_stored_" <> label)
}

fn decode_required(res: Result(a, e), label: String) -> Result(a, StoreError) {
  result.replace_error(res, corrupt(label))
}

fn decode_optional(
  opt: Option(a),
  parser: fn(a) -> Result(b, e),
  label: String,
) -> Result(Option(b), StoreError) {
  case opt {
    None -> Ok(None)
    Some(raw) ->
      parser(raw) |> result.map(Some) |> result.replace_error(corrupt(label))
  }
}

fn require_some(opt: Option(a), label: String) -> Result(a, StoreError) {
  case opt {
    Some(v) -> Ok(v)
    None -> Error(corrupt(label))
  }
}

fn require_none(opt: Option(a), label: String) -> Result(Nil, StoreError) {
  case opt {
    None -> Ok(Nil)
    Some(_) -> Error(corrupt(label))
  }
}

// ---------------------------------------------------------------------------
// JSON codecs (ClaimMaterial, ScopeGrant, BackChannelLogoutTarget)
// ---------------------------------------------------------------------------

pub fn claim_value_to_json(value: ClaimValue) -> json.Json {
  case value {
    mikoshi_contracts.StringClaim(s) -> json.string(s)
    mikoshi_contracts.IntClaim(i) -> json.int(i)
    mikoshi_contracts.FloatClaim(f) -> json.float(f)
    mikoshi_contracts.BoolClaim(b) -> json.bool(b)
    mikoshi_contracts.ListClaim(items) -> json.array(items, claim_value_to_json)
    mikoshi_contracts.ObjectClaim(obj) ->
      json.dict(obj, fn(k) { k }, claim_value_to_json)
    mikoshi_contracts.NullClaim -> json.null()
  }
}

/// Decodes JSON values back to `ClaimValue`, checking `decode.int` before
/// `decode.float` so integer and floating-point claims preserve exact variants.
fn claim_value_decoder() -> Decoder(ClaimValue) {
  use <- decode.recursive
  let inner =
    decode.one_of(decode.map(decode.bool, mikoshi_contracts.BoolClaim), [
      decode.map(decode.int, mikoshi_contracts.IntClaim),
      decode.map(decode.float, mikoshi_contracts.FloatClaim),
      decode.map(decode.string, mikoshi_contracts.StringClaim),
      decode.map(
        decode.list(claim_value_decoder()),
        mikoshi_contracts.ListClaim,
      ),
      decode.map(
        decode.dict(decode.string, claim_value_decoder()),
        mikoshi_contracts.ObjectClaim,
      ),
    ])
  decode.optional(inner)
  |> decode.map(option.unwrap(_, mikoshi_contracts.NullClaim))
}

pub fn encode_claim_material_json(material: ClaimMaterial) -> String {
  json.dict(
    mikoshi_contracts.claim_material_claims(material),
    fn(k) { k },
    claim_value_to_json,
  )
  |> json.to_string
}

pub fn decode_claim_material(
  schema_version: Int,
  claims_json: String,
) -> Result(ClaimMaterial, StoreError) {
  let decoder: Decoder(Dict(String, ClaimValue)) =
    decode.dict(decode.string, claim_value_decoder())
  use claims_dict <- result.try(
    json.parse(from: claims_json, using: decoder)
    |> result.replace_error(corrupt("claim_material_json")),
  )
  mikoshi_contracts.claim_material_from_stored(schema_version, claims_dict)
  |> result.replace_error(corrupt("claim_material"))
}

pub fn encode_scope_grants_json(permissions: List(ScopeGrant)) -> String {
  json.array(permissions, fn(sg) {
    json.object([
      #("scope", json.string(mikoshi_kernel.scope_to_string(sg.scope))),
      #(
        "resource",
        json.string(mikoshi_kernel.resource_uri_to_string(sg.resource)),
      ),
    ])
  })
  |> json.to_string
}

pub fn decode_scope_grants_json(
  raw: String,
) -> Result(List(ScopeGrant), StoreError) {
  let item_decoder = {
    use scope_raw <- decode.field("scope", decode.string)
    use resource_raw <- decode.field("resource", decode.string)
    decode.success(#(scope_raw, resource_raw))
  }
  use pairs <- result.try(
    json.parse(from: raw, using: decode.list(item_decoder))
    |> result.replace_error(corrupt("permissions_json")),
  )
  list.try_map(pairs, fn(pair) {
    let #(s_raw, r_raw) = pair
    use s <- result.try(decode_required(
      mikoshi_kernel.new_scope(s_raw),
      "permission_scope",
    ))
    use r <- result.try(decode_required(
      mikoshi_kernel.new_resource_uri(r_raw),
      "permission_resource",
    ))
    Ok(ScopeGrant(scope: s, resource: r))
  })
}

pub fn encode_bcl_targets_json(
  targets: List(BackChannelLogoutTarget),
) -> String {
  json.array(targets, fn(t) {
    json.object([
      #(
        "client_id",
        json.string(mikoshi_kernel.client_id_to_string(t.client_id)),
      ),
      #(
        "logout_uri",
        json.string(mikoshi_kernel.backchannel_logout_uri_to_string(
          t.logout_uri,
        )),
      ),
    ])
  })
  |> json.to_string
}

pub fn decode_bcl_targets_json(
  raw: String,
) -> Result(List(BackChannelLogoutTarget), StoreError) {
  let item_decoder = {
    use client_raw <- decode.field("client_id", decode.string)
    use uri_raw <- decode.field("logout_uri", decode.string)
    decode.success(#(client_raw, uri_raw))
  }
  use pairs <- result.try(
    json.parse(from: raw, using: decode.list(item_decoder))
    |> result.replace_error(corrupt("bcl_targets_json")),
  )
  list.try_map(pairs, fn(pair) {
    let #(c_raw, u_raw) = pair
    use cid <- result.try(decode_required(
      mikoshi_kernel.new_client_id(c_raw),
      "bcl_target_client_id",
    ))
    use uri <- result.try(decode_required(
      mikoshi_kernel.new_backchannel_logout_uri(u_raw),
      "bcl_target_logout_uri",
    ))
    Ok(kukuri_session.BackChannelLogoutTarget(client_id: cid, logout_uri: uri))
  })
}

// ---------------------------------------------------------------------------
// Enum codecs
// ---------------------------------------------------------------------------

pub fn termination_reason_to_string(reason: TerminationReason) -> String {
  case reason {
    kukuri_session.UserLogout -> "user_logout"
    kukuri_session.SwitchedAccount -> "switched_account"
    kukuri_session.AdminRevoked -> "admin_revoked"
    kukuri_session.IdleExpired -> "idle_expired"
    kukuri_session.AbsoluteExpired -> "absolute_expired"
  }
}

pub fn termination_reason_from_string(
  raw: String,
) -> Result(TerminationReason, StoreError) {
  case raw {
    "user_logout" -> Ok(kukuri_session.UserLogout)
    "switched_account" -> Ok(kukuri_session.SwitchedAccount)
    "admin_revoked" -> Ok(kukuri_session.AdminRevoked)
    "idle_expired" -> Ok(kukuri_session.IdleExpired)
    "absolute_expired" -> Ok(kukuri_session.AbsoluteExpired)
    _ -> Error(corrupt("termination_reason"))
  }
}

pub fn grant_revocation_reason_to_string(
  reason: grant.GrantRevocationReason,
) -> String {
  case reason {
    grant.UserRevoked -> "user_revoked"
    grant.ReplayDetected -> "replay_detected"
    grant.CodeReuseDetected -> "code_reuse_detected"
    grant.AdminRevoked -> "admin_revoked"
    grant.SessionTerminated -> "session_terminated"
  }
}

pub fn grant_revocation_reason_from_string(
  raw: String,
) -> Result(grant.GrantRevocationReason, StoreError) {
  case raw {
    "user_revoked" -> Ok(grant.UserRevoked)
    "replay_detected" -> Ok(grant.ReplayDetected)
    "code_reuse_detected" -> Ok(grant.CodeReuseDetected)
    "admin_revoked" -> Ok(grant.AdminRevoked)
    "session_terminated" -> Ok(grant.SessionTerminated)
    _ -> Error(corrupt("grant_revocation_reason"))
  }
}

pub fn refresh_revocation_reason_to_string(
  reason: refresh.RefreshRevocationReason,
) -> String {
  case reason {
    refresh.RevokedByReplayDetection -> "replay_detected"
    refresh.RevokedByGrantRevocation -> "grant_revocation"
    refresh.RevokedBySessionTermination -> "session_termination"
    refresh.RevokedByAdmin -> "admin"
    refresh.RevokedByUser -> "user"
  }
}

pub fn refresh_revocation_reason_from_string(
  raw: String,
) -> Result(refresh.RefreshRevocationReason, StoreError) {
  case raw {
    "replay_detected" -> Ok(refresh.RevokedByReplayDetection)
    "grant_revocation" -> Ok(refresh.RevokedByGrantRevocation)
    "session_termination" -> Ok(refresh.RevokedBySessionTermination)
    "admin" -> Ok(refresh.RevokedByAdmin)
    "user" -> Ok(refresh.RevokedByUser)
    _ -> Error(corrupt("refresh_revocation_reason"))
  }
}

pub fn flow_termination_reason_to_string(
  reason: kukuri_flow.FlowTerminationReason,
) -> String {
  case reason {
    kukuri_flow.CodeConsumed(..) -> "code_consumed"
    kukuri_flow.FlowExpired -> "flow_expired"
    kukuri_flow.VerifierExpiredReason -> "verifier_expired"
    kukuri_flow.InvalidVerifierReason -> "invalid_verifier"
    kukuri_flow.UserDeniedConsent -> "user_denied_consent"
    kukuri_flow.Cancelled -> "cancelled"
  }
}

// ---------------------------------------------------------------------------
// List parsers
// ---------------------------------------------------------------------------

pub fn parse_scopes(raws: List(String)) -> Result(List(Scope), StoreError) {
  list.try_map(raws, fn(r) {
    decode_required(mikoshi_kernel.new_scope(r), "scope")
  })
}

pub fn parse_resources(
  raws: List(String),
) -> Result(List(ResourceUri), StoreError) {
  list.try_map(raws, fn(r) {
    decode_required(mikoshi_kernel.new_resource_uri(r), "resource_uri")
  })
}

pub fn parse_redirect_uris(
  raws: List(String),
) -> Result(List(RedirectUri), StoreError) {
  list.try_map(raws, fn(r) {
    decode_required(mikoshi_kernel.new_redirect_uri(r), "redirect_uri")
  })
}

// ---------------------------------------------------------------------------
// Row decoders / hydrators
// ---------------------------------------------------------------------------

pub type ClientRow {
  ClientRow(
    id: String,
    redirect_uris: List(String),
    allowed_scopes: List(String),
    allowed_resources: List(String),
    backchannel_logout_uri: Option(String),
    client_kind: String,
    current_secret_id: Option(String),
    current_secret_hash: Option(BitArray),
    current_secret_created_at: Option(Int),
    previous_secret_id: Option(String),
    previous_secret_hash: Option(BitArray),
    previous_secret_created_at: Option(Int),
    rotation_started_at: Option(Int),
    previous_secret_expires_at: Option(Int),
  )
}

pub fn client_row_decoder() -> Decoder(ClientRow) {
  use id <- decode.field(0, decode.string)
  use redirect_uris <- decode.field(1, decode.list(decode.string))
  use allowed_scopes <- decode.field(2, decode.list(decode.string))
  use allowed_resources <- decode.field(3, decode.list(decode.string))
  use backchannel_logout_uri <- decode.field(4, decode.optional(decode.string))
  use client_kind <- decode.field(5, decode.string)
  use current_secret_id <- decode.field(6, decode.optional(decode.string))
  use current_secret_hash <- decode.field(7, decode.optional(decode.bit_array))
  use current_secret_created_at <- decode.field(8, decode.optional(decode.int))
  use previous_secret_id <- decode.field(9, decode.optional(decode.string))
  use previous_secret_hash <- decode.field(
    10,
    decode.optional(decode.bit_array),
  )
  use previous_secret_created_at <- decode.field(
    11,
    decode.optional(decode.int),
  )
  use rotation_started_at <- decode.field(12, decode.optional(decode.int))
  use previous_secret_expires_at <- decode.field(
    13,
    decode.optional(decode.int),
  )
  decode.success(ClientRow(
    id:,
    redirect_uris:,
    allowed_scopes:,
    allowed_resources:,
    backchannel_logout_uri:,
    client_kind:,
    current_secret_id:,
    current_secret_hash:,
    current_secret_created_at:,
    previous_secret_id:,
    previous_secret_hash:,
    previous_secret_created_at:,
    rotation_started_at:,
    previous_secret_expires_at:,
  ))
}

pub fn hydrate_client(row: ClientRow) -> Result(Client, StoreError) {
  use id: ClientId <- result.try(decode_required(
    mikoshi_kernel.new_client_id(row.id),
    "client_id",
  ))
  use redirect_uris <- result.try(parse_redirect_uris(row.redirect_uris))
  use allowed_scopes <- result.try(parse_scopes(row.allowed_scopes))
  use allowed_resources <- result.try(parse_resources(row.allowed_resources))
  use bcl_uri: Option(BackChannelLogoutUri) <- result.try(decode_optional(
    row.backchannel_logout_uri,
    mikoshi_kernel.new_backchannel_logout_uri,
    "client_backchannel_logout_uri",
  ))
  use profile <- result.try(case row.client_kind {
    "public" -> Ok(kukuri_client.PublicClient)
    "confidential" -> {
      use cur_id <- result.try(require_some(
        row.current_secret_id,
        "client_current_secret_id",
      ))
      use cur_hash_bytes <- result.try(require_some(
        row.current_secret_hash,
        "client_current_secret_hash",
      ))
      use cur_created_int <- result.try(require_some(
        row.current_secret_created_at,
        "client_current_secret_created_at",
      ))
      use cur_hash <- result.try(hash_from_bytes(
        "client_current_secret_hash",
        cur_hash_bytes,
      ))
      use cur_created <- result.try(ts_from_int(
        "client_current_secret_created_at",
        cur_created_int,
      ))
      use current <- result.try(decode_required(
        kukuri_client.new_client_secret(cur_id, cur_hash, cur_created),
        "client_current_secret",
      ))
      use previous <- result.try(
        case
          row.previous_secret_id,
          row.previous_secret_hash,
          row.previous_secret_created_at
        {
          None, None, None -> Ok(None)
          Some(prev_id), Some(prev_hash_bytes), Some(prev_created_int) -> {
            use prev_hash <- result.try(hash_from_bytes(
              "client_previous_secret_hash",
              prev_hash_bytes,
            ))
            use prev_created <- result.try(ts_from_int(
              "client_previous_secret_created_at",
              prev_created_int,
            ))
            use prev <- result.try(decode_required(
              kukuri_client.new_client_secret(prev_id, prev_hash, prev_created),
              "client_previous_secret",
            ))
            Ok(Some(prev))
          }
          _, _, _ -> Error(corrupt("client_previous_secret"))
        },
      )
      use started_at <- result.try(optional_ts_from_int(
        "client_rotation_started_at",
        row.rotation_started_at,
      ))
      use prev_exp <- result.try(optional_ts_from_int(
        "client_previous_secret_expires_at",
        row.previous_secret_expires_at,
      ))
      use secrets <- result.try(decode_required(
        kukuri_client.client_secrets_from_stored(
          current,
          previous,
          started_at,
          prev_exp,
        ),
        "client_secrets",
      ))
      Ok(kukuri_client.ConfidentialClient(secrets))
    }
    _ -> Error(corrupt("client_kind"))
  })
  decode_required(
    kukuri_client.client_from_stored(
      id: id,
      redirect_uris: redirect_uris,
      allowed_scopes: allowed_scopes,
      allowed_resources: allowed_resources,
      profile: profile,
      backchannel_logout_uri: bcl_uri,
    ),
    "client",
  )
}

pub type KeyRecordRow {
  KeyRecordRow(
    id: String,
    public_key_n: String,
    public_key_e: String,
    status: String,
    published_at: Int,
    activated_at: Option(Int),
    retired_at: Option(Int),
    retain_until: Option(Int),
    revoked_at: Option(Int),
    revocation_reason: Option(String),
  )
}

pub fn key_record_row_decoder() -> Decoder(KeyRecordRow) {
  use id <- decode.field(0, decode.string)
  use public_key_n <- decode.field(1, decode.string)
  use public_key_e <- decode.field(2, decode.string)
  use status <- decode.field(3, decode.string)
  use published_at <- decode.field(4, decode.int)
  use activated_at <- decode.field(5, decode.optional(decode.int))
  use retired_at <- decode.field(6, decode.optional(decode.int))
  use retain_until <- decode.field(7, decode.optional(decode.int))
  use revoked_at <- decode.field(8, decode.optional(decode.int))
  use revocation_reason <- decode.field(9, decode.optional(decode.string))
  decode.success(KeyRecordRow(
    id:,
    public_key_n:,
    public_key_e:,
    status:,
    published_at:,
    activated_at:,
    retired_at:,
    retain_until:,
    revoked_at:,
    revocation_reason:,
  ))
}

pub fn hydrate_keyring(
  rows: List(KeyRecordRow),
) -> Result(Keyring, StoreError) {
  use records: List(KeyRecord) <- result.try(
    list.try_map(rows, fn(row) {
      use id: KeyId <- result.try(decode_required(
        mikoshi_kernel.new_key_id(row.id),
        "key_id",
      ))
      use published_at <- result.try(ts_from_int(
        "key_published_at",
        row.published_at,
      ))
      use activated_at <- result.try(optional_ts_from_int(
        "key_activated_at",
        row.activated_at,
      ))
      use retired_at <- result.try(optional_ts_from_int(
        "key_retired_at",
        row.retired_at,
      ))
      use retain_until <- result.try(optional_ts_from_int(
        "key_retain_until",
        row.retain_until,
      ))
      use revoked_at <- result.try(optional_ts_from_int(
        "key_revoked_at",
        row.revoked_at,
      ))
      use status: KeyStatus <- result.try(case row.status {
        "publish_only" -> Ok(kukuri_keyring.PublishOnly(published_at:))
        "active_signing" -> {
          use act <- result.try(require_some(activated_at, "key_activated_at"))
          Ok(kukuri_keyring.ActiveSigning(published_at:, activated_at: act))
        }
        "retired" -> {
          use act <- result.try(require_some(activated_at, "key_activated_at"))
          use ret <- result.try(require_some(retired_at, "key_retired_at"))
          use keep <- result.try(require_some(retain_until, "key_retain_until"))
          Ok(kukuri_keyring.Retired(
            published_at:,
            activated_at: act,
            retired_at: ret,
            retain_until: keep,
          ))
        }
        "revoked_compromised" -> {
          use rev <- result.try(require_some(revoked_at, "key_revoked_at"))
          use reason <- result.try(require_some(
            row.revocation_reason,
            "key_revocation_reason",
          ))
          Ok(kukuri_keyring.RevokedCompromised(
            published_at:,
            activated_at:,
            retired_at:,
            retain_until:,
            revoked_at: rev,
            reason:,
          ))
        }
        _ -> Error(corrupt("key_status"))
      })
      Ok(kukuri_keyring.KeyRecord(
        id: id,
        public_key: kukuri_keyring.RsaPublicKey(
          n: row.public_key_n,
          e: row.public_key_e,
        ),
        status: status,
      ))
    }),
  )
  decode_required(kukuri_keyring.from_stored(records), "keyring")
}

pub type SessionRow {
  SessionRow(
    id: String,
    oidc_sid: String,
    subject: String,
    cookie_hash: BitArray,
    authenticated_at: Int,
    amr: List(String),
    acr: Option(String),
    created_at: Int,
    last_seen_at: Int,
    idle_timeout_seconds: Int,
    absolute_timeout_seconds: Int,
    status: String,
    terminated_at: Option(Int),
    termination_reason: Option(String),
    bcl_targets_json: String,
  )
}

pub fn session_row_decoder() -> Decoder(SessionRow) {
  use id <- decode.field(0, decode.string)
  use oidc_sid <- decode.field(1, decode.string)
  use subject <- decode.field(2, decode.string)
  use cookie_hash <- decode.field(3, decode.bit_array)
  use authenticated_at <- decode.field(4, decode.int)
  use amr <- decode.field(5, decode.list(decode.string))
  use acr <- decode.field(6, decode.optional(decode.string))
  use created_at <- decode.field(7, decode.int)
  use last_seen_at <- decode.field(8, decode.int)
  use idle_timeout_seconds <- decode.field(9, decode.int)
  use absolute_timeout_seconds <- decode.field(10, decode.int)
  use status <- decode.field(11, decode.string)
  use terminated_at <- decode.field(12, decode.optional(decode.int))
  use termination_reason <- decode.field(13, decode.optional(decode.string))
  use bcl_targets_json <- decode.field(14, decode.string)
  decode.success(SessionRow(
    id:,
    oidc_sid:,
    subject:,
    cookie_hash:,
    authenticated_at:,
    amr:,
    acr:,
    created_at:,
    last_seen_at:,
    idle_timeout_seconds:,
    absolute_timeout_seconds:,
    status:,
    terminated_at:,
    termination_reason:,
    bcl_targets_json:,
  ))
}

pub fn hydrate_session(row: SessionRow) -> Result(Session, StoreError) {
  use id: SessionId <- result.try(decode_required(
    mikoshi_kernel.new_session_id(row.id),
    "session_id",
  ))
  use oidc_sid <- result.try(decode_required(
    kukuri_session.new_oidc_sid(row.oidc_sid),
    "session_oidc_sid",
  ))
  use subject: Subject <- result.try(decode_required(
    mikoshi_kernel.new_subject(row.subject),
    "session_subject",
  ))
  use cookie_hash <- result.try(hash_from_bytes(
    "session_cookie_hash",
    row.cookie_hash,
  ))
  use authenticated_at <- result.try(ts_from_int(
    "session_authenticated_at",
    row.authenticated_at,
  ))
  use created_at <- result.try(ts_from_int("session_created_at", row.created_at))
  use last_seen_at <- result.try(ts_from_int(
    "session_last_seen_at",
    row.last_seen_at,
  ))
  use status <- result.try(case row.status {
    "active" -> {
      use _ <- result.try(require_none(
        row.terminated_at,
        "session_terminated_at",
      ))
      use _ <- result.try(require_none(
        row.termination_reason,
        "session_termination_reason",
      ))
      Ok(kukuri_session.Active)
    }
    "terminated" -> {
      use t_int <- result.try(require_some(
        row.terminated_at,
        "session_terminated_at",
      ))
      use r_raw <- result.try(require_some(
        row.termination_reason,
        "session_termination_reason",
      ))
      use terminated_at <- result.try(ts_from_int(
        "session_terminated_at",
        t_int,
      ))
      use reason <- result.try(termination_reason_from_string(r_raw))
      Ok(kukuri_session.Terminated(terminated_at:, reason:))
    }
    _ -> Error(corrupt("session_status"))
  })
  use bcl_targets <- result.try(decode_bcl_targets_json(row.bcl_targets_json))
  decode_required(
    kukuri_session.from_stored(
      id: id,
      oidc_sid: oidc_sid,
      subject: subject,
      cookie_hash: cookie_hash,
      authenticated_at: authenticated_at,
      amr: row.amr,
      acr: row.acr,
      created_at: created_at,
      last_seen_at: last_seen_at,
      idle_timeout_seconds: row.idle_timeout_seconds,
      absolute_timeout_seconds: row.absolute_timeout_seconds,
      status: status,
      bcl_targets: bcl_targets,
    ),
    "session",
  )
}

pub type ConsentRow {
  ConsentRow(
    subject: String,
    client_id: String,
    issuer_resource: String,
    permissions_json: String,
    granted_at: Int,
    updated_at: Int,
    expires_at: Option(Int),
  )
}

pub fn consent_row_decoder() -> Decoder(ConsentRow) {
  use subject <- decode.field(0, decode.string)
  use client_id <- decode.field(1, decode.string)
  use issuer_resource <- decode.field(2, decode.string)
  use permissions_json <- decode.field(3, decode.string)
  use granted_at <- decode.field(4, decode.int)
  use updated_at <- decode.field(5, decode.int)
  use expires_at <- decode.field(6, decode.optional(decode.int))
  decode.success(ConsentRow(
    subject:,
    client_id:,
    issuer_resource:,
    permissions_json:,
    granted_at:,
    updated_at:,
    expires_at:,
  ))
}

pub fn hydrate_consent(row: ConsentRow) -> Result(Consent, StoreError) {
  use subject <- result.try(decode_required(
    mikoshi_kernel.new_subject(row.subject),
    "consent_subject",
  ))
  use client_id <- result.try(decode_required(
    mikoshi_kernel.new_client_id(row.client_id),
    "consent_client_id",
  ))
  use issuer_resource <- result.try(decode_required(
    mikoshi_kernel.new_resource_uri(row.issuer_resource),
    "consent_issuer_resource",
  ))
  use permissions <- result.try(decode_scope_grants_json(row.permissions_json))
  use granted_at <- result.try(ts_from_int("consent_granted_at", row.granted_at))
  use updated_at <- result.try(ts_from_int("consent_updated_at", row.updated_at))
  use expires_at <- result.try(optional_ts_from_int(
    "consent_expires_at",
    row.expires_at,
  ))
  decode_required(
    consent.from_stored(
      subject:,
      client_id:,
      issuer_resource:,
      permissions:,
      granted_at:,
      updated_at:,
      expires_at:,
    ),
    "consent",
  )
}

pub type GrantRow {
  GrantRow(
    id: String,
    subject: String,
    client_id: String,
    session_id: String,
    issuer_resource: String,
    permissions_json: String,
    auth_sid: String,
    auth_time: Int,
    auth_amr: List(String),
    auth_acr: Option(String),
    created_at: Int,
    status: String,
    revoked_at: Option(Int),
    revocation_reason: Option(String),
  )
}

pub fn grant_row_decoder() -> Decoder(GrantRow) {
  use id <- decode.field(0, decode.string)
  use subject <- decode.field(1, decode.string)
  use client_id <- decode.field(2, decode.string)
  use session_id <- decode.field(3, decode.string)
  use issuer_resource <- decode.field(4, decode.string)
  use permissions_json <- decode.field(5, decode.string)
  use auth_sid <- decode.field(6, decode.string)
  use auth_time <- decode.field(7, decode.int)
  use auth_amr <- decode.field(8, decode.list(decode.string))
  use auth_acr <- decode.field(9, decode.optional(decode.string))
  use created_at <- decode.field(10, decode.int)
  use status <- decode.field(11, decode.string)
  use revoked_at <- decode.field(12, decode.optional(decode.int))
  use revocation_reason <- decode.field(13, decode.optional(decode.string))
  decode.success(GrantRow(
    id:,
    subject:,
    client_id:,
    session_id:,
    issuer_resource:,
    permissions_json:,
    auth_sid:,
    auth_time:,
    auth_amr:,
    auth_acr:,
    created_at:,
    status:,
    revoked_at:,
    revocation_reason:,
  ))
}

pub fn hydrate_grant(row: GrantRow) -> Result(Grant, StoreError) {
  use id: GrantId <- result.try(decode_required(
    mikoshi_kernel.new_grant_id(row.id),
    "grant_id",
  ))
  use subject <- result.try(decode_required(
    mikoshi_kernel.new_subject(row.subject),
    "grant_subject",
  ))
  use client_id <- result.try(decode_required(
    mikoshi_kernel.new_client_id(row.client_id),
    "grant_client_id",
  ))
  use session_id <- result.try(decode_required(
    mikoshi_kernel.new_session_id(row.session_id),
    "grant_session_id",
  ))
  use issuer_resource <- result.try(decode_required(
    mikoshi_kernel.new_resource_uri(row.issuer_resource),
    "grant_issuer_resource",
  ))
  use permissions <- result.try(decode_scope_grants_json(row.permissions_json))
  use auth_time <- result.try(ts_from_int("grant_auth_time", row.auth_time))
  use auth_context <- result.try(decode_required(
    grant.new_auth_context(
      sid: row.auth_sid,
      auth_time: auth_time,
      amr: row.auth_amr,
      acr: row.auth_acr,
    ),
    "grant_auth_context",
  ))
  use created_at <- result.try(ts_from_int("grant_created_at", row.created_at))
  use status <- result.try(case row.status {
    "active" -> {
      use _ <- result.try(require_none(row.revoked_at, "grant_revoked_at"))
      use _ <- result.try(require_none(
        row.revocation_reason,
        "grant_revocation_reason",
      ))
      Ok(grant.GrantActive)
    }
    "revoked" -> {
      use r_int <- result.try(require_some(row.revoked_at, "grant_revoked_at"))
      use reason_raw <- result.try(require_some(
        row.revocation_reason,
        "grant_revocation_reason",
      ))
      use revoked_at <- result.try(ts_from_int("grant_revoked_at", r_int))
      use reason <- result.try(grant_revocation_reason_from_string(reason_raw))
      Ok(grant.GrantRevoked(revoked_at:, reason:))
    }
    _ -> Error(corrupt("grant_status"))
  })
  decode_required(
    grant.from_stored(
      id:,
      subject:,
      client_id:,
      session_id:,
      issuer_resource:,
      permissions:,
      auth_context:,
      created_at:,
      status:,
    ),
    "grant",
  )
}

pub type FlowRow {
  FlowRow(
    id: String,
    client_id: String,
    redirect_uri: String,
    scopes: List(String),
    resources: List(String),
    state_param: Option(String),
    nonce: Option(String),
    pkce_challenge: String,
    created_at: Int,
    flow_state: String,
    request_uri_hash: Option(BitArray),
    browser_cookie_hash: Option(BitArray),
    verifier_hash: Option(BitArray),
    consent_csrf_hash: Option(BitArray),
    code_hash: Option(BitArray),
    expires_at: Option(Int),
    session_id: Option(String),
    auth_context_kind: Option(String),
    auth_subject: Option(String),
    authenticated_at: Option(Int),
    amr: Option(List(String)),
    acr: Option(String),
    claim_schema_version: Option(Int),
    claim_material_json: Option(String),
    terminated_at: Option(Int),
    termination_reason: Option(String),
    consumed_grant_id: Option(String),
  )
}

pub fn flow_row_decoder() -> Decoder(FlowRow) {
  use id <- decode.field(0, decode.string)
  use client_id <- decode.field(1, decode.string)
  use redirect_uri <- decode.field(2, decode.string)
  use scopes <- decode.field(3, decode.list(decode.string))
  use resources <- decode.field(4, decode.list(decode.string))
  use state_param <- decode.field(5, decode.optional(decode.string))
  use nonce <- decode.field(6, decode.optional(decode.string))
  use pkce_challenge <- decode.field(7, decode.string)
  use created_at <- decode.field(8, decode.int)
  use flow_state <- decode.field(9, decode.string)
  use request_uri_hash <- decode.field(10, decode.optional(decode.bit_array))
  use browser_cookie_hash <- decode.field(11, decode.optional(decode.bit_array))
  use verifier_hash <- decode.field(12, decode.optional(decode.bit_array))
  use consent_csrf_hash <- decode.field(13, decode.optional(decode.bit_array))
  use code_hash <- decode.field(14, decode.optional(decode.bit_array))
  use expires_at <- decode.field(15, decode.optional(decode.int))
  use session_id <- decode.field(16, decode.optional(decode.string))
  use auth_context_kind <- decode.field(17, decode.optional(decode.string))
  use auth_subject <- decode.field(18, decode.optional(decode.string))
  use authenticated_at <- decode.field(19, decode.optional(decode.int))
  use amr <- decode.field(20, decode.optional(decode.list(decode.string)))
  use acr <- decode.field(21, decode.optional(decode.string))
  use claim_schema_version <- decode.field(22, decode.optional(decode.int))
  use claim_material_json <- decode.field(23, decode.optional(decode.string))
  use terminated_at <- decode.field(24, decode.optional(decode.int))
  use termination_reason <- decode.field(25, decode.optional(decode.string))
  use consumed_grant_id <- decode.field(26, decode.optional(decode.string))
  decode.success(FlowRow(
    id:,
    client_id:,
    redirect_uri:,
    scopes:,
    resources:,
    state_param:,
    nonce:,
    pkce_challenge:,
    created_at:,
    flow_state:,
    request_uri_hash:,
    browser_cookie_hash:,
    verifier_hash:,
    consent_csrf_hash:,
    code_hash:,
    expires_at:,
    session_id:,
    auth_context_kind:,
    auth_subject:,
    authenticated_at:,
    amr:,
    acr:,
    claim_schema_version:,
    claim_material_json:,
    terminated_at:,
    termination_reason:,
    consumed_grant_id:,
  ))
}

pub fn hydrate_flow(row: FlowRow) -> Result(AuthFlow, StoreError) {
  use id: AuthFlowId <- result.try(decode_required(
    mikoshi_kernel.new_auth_flow_id(row.id),
    "flow_id",
  ))
  use client_id <- result.try(decode_required(
    mikoshi_kernel.new_client_id(row.client_id),
    "flow_client_id",
  ))
  use redirect_uri <- result.try(decode_required(
    mikoshi_kernel.new_redirect_uri(row.redirect_uri),
    "flow_redirect_uri",
  ))
  use scopes <- result.try(parse_scopes(row.scopes))
  use resources <- result.try(parse_resources(row.resources))
  use pkce_challenge <- result.try(decode_required(
    kukuri_flow.new_pkce_s256_challenge(row.pkce_challenge),
    "flow_pkce_challenge",
  ))
  use created_at <- result.try(ts_from_int("flow_created_at", row.created_at))
  let request =
    kukuri_flow.AuthorizationRequest(
      client_id: client_id,
      redirect_uri: redirect_uri,
      scopes: scopes,
      resources: resources,
      state: row.state_param,
      nonce: row.nonce,
      pkce_challenge: pkce_challenge,
    )
  use state <- result.try(case row.flow_state {
    "par_staged" -> {
      use h_raw <- result.try(require_some(
        row.request_uri_hash,
        "flow_request_uri_hash",
      ))
      use exp_raw <- result.try(require_some(row.expires_at, "flow_expires_at"))
      use request_uri_hash <- result.try(hash_from_bytes(
        "flow_request_uri_hash",
        h_raw,
      ))
      use expires_at <- result.try(ts_from_int("flow_expires_at", exp_raw))
      Ok(kukuri_flow.ParStaged(request_uri_hash:, expires_at:))
    }
    "awaiting_external_login" -> {
      use h_raw <- result.try(require_some(
        row.browser_cookie_hash,
        "flow_browser_cookie_hash",
      ))
      use exp_raw <- result.try(require_some(row.expires_at, "flow_expires_at"))
      use browser_cookie_hash <- result.try(hash_from_bytes(
        "flow_browser_cookie_hash",
        h_raw,
      ))
      use expires_at <- result.try(ts_from_int("flow_expires_at", exp_raw))
      Ok(kukuri_flow.AwaitingExternalLogin(browser_cookie_hash:, expires_at:))
    }
    "login_completed_pending_return" -> {
      use bc_raw <- result.try(require_some(
        row.browser_cookie_hash,
        "flow_browser_cookie_hash",
      ))
      use vh_raw <- result.try(require_some(
        row.verifier_hash,
        "flow_verifier_hash",
      ))
      use exp_raw <- result.try(require_some(row.expires_at, "flow_expires_at"))
      use browser_cookie_hash <- result.try(hash_from_bytes(
        "flow_browser_cookie_hash",
        bc_raw,
      ))
      use verifier_hash <- result.try(hash_from_bytes(
        "flow_verifier_hash",
        vh_raw,
      ))
      use verifier_expires_at <- result.try(ts_from_int(
        "flow_expires_at",
        exp_raw,
      ))
      use login_result <- result.try(hydrate_external_login(id, row))
      Ok(kukuri_flow.LoginCompletedPendingReturn(
        browser_cookie_hash:,
        verifier_hash:,
        verifier_expires_at:,
        login_result:,
      ))
    }
    "awaiting_external_consent" -> {
      use bc_raw <- result.try(require_some(
        row.browser_cookie_hash,
        "flow_browser_cookie_hash",
      ))
      use csrf_raw <- result.try(require_some(
        row.consent_csrf_hash,
        "flow_consent_csrf_hash",
      ))
      use sid_raw <- result.try(require_some(row.session_id, "flow_session_id"))
      use exp_raw <- result.try(require_some(row.expires_at, "flow_expires_at"))
      use browser_cookie_hash <- result.try(hash_from_bytes(
        "flow_browser_cookie_hash",
        bc_raw,
      ))
      use consent_csrf_hash <- result.try(hash_from_bytes(
        "flow_consent_csrf_hash",
        csrf_raw,
      ))
      use session_id <- result.try(decode_required(
        mikoshi_kernel.new_session_id(sid_raw),
        "flow_session_id",
      ))
      use auth_context <- result.try(hydrate_flow_auth_context(id, row))
      use expires_at <- result.try(ts_from_int("flow_expires_at", exp_raw))
      Ok(kukuri_flow.AwaitingExternalConsent(
        browser_cookie_hash:,
        consent_csrf_hash:,
        session_id:,
        auth_context:,
        expires_at:,
      ))
    }
    "consent_satisfied" -> {
      use bc_raw <- result.try(require_some(
        row.browser_cookie_hash,
        "flow_browser_cookie_hash",
      ))
      use csrf_raw <- result.try(require_some(
        row.consent_csrf_hash,
        "flow_consent_csrf_hash",
      ))
      use sid_raw <- result.try(require_some(row.session_id, "flow_session_id"))
      use exp_raw <- result.try(require_some(row.expires_at, "flow_expires_at"))
      use browser_cookie_hash <- result.try(hash_from_bytes(
        "flow_browser_cookie_hash",
        bc_raw,
      ))
      use consent_csrf_hash <- result.try(hash_from_bytes(
        "flow_consent_csrf_hash",
        csrf_raw,
      ))
      use session_id <- result.try(decode_required(
        mikoshi_kernel.new_session_id(sid_raw),
        "flow_session_id",
      ))
      use auth_context <- result.try(hydrate_flow_auth_context(id, row))
      use expires_at <- result.try(ts_from_int("flow_expires_at", exp_raw))
      Ok(kukuri_flow.ConsentSatisfied(
        browser_cookie_hash:,
        consent_csrf_hash:,
        session_id:,
        auth_context:,
        expires_at:,
      ))
    }
    "authorization_code_issued" -> {
      use bc_raw <- result.try(require_some(
        row.browser_cookie_hash,
        "flow_browser_cookie_hash",
      ))
      use ch_raw <- result.try(require_some(row.code_hash, "flow_code_hash"))
      use sid_raw <- result.try(require_some(row.session_id, "flow_session_id"))
      use exp_raw <- result.try(require_some(row.expires_at, "flow_expires_at"))
      use browser_cookie_hash <- result.try(hash_from_bytes(
        "flow_browser_cookie_hash",
        bc_raw,
      ))
      use code_hash <- result.try(hash_from_bytes("flow_code_hash", ch_raw))
      use session_id <- result.try(decode_required(
        mikoshi_kernel.new_session_id(sid_raw),
        "flow_session_id",
      ))
      use auth_context <- result.try(hydrate_flow_auth_context(id, row))
      use code_expires_at <- result.try(ts_from_int("flow_expires_at", exp_raw))
      Ok(kukuri_flow.AuthorizationCodeIssued(
        browser_cookie_hash:,
        code_hash:,
        code_expires_at:,
        session_id:,
        auth_context:,
      ))
    }
    "flow_terminated" -> {
      use term_raw <- result.try(require_some(
        row.terminated_at,
        "flow_terminated_at",
      ))
      use reason_raw <- result.try(require_some(
        row.termination_reason,
        "flow_termination_reason",
      ))
      use terminated_at <- result.try(ts_from_int(
        "flow_terminated_at",
        term_raw,
      ))
      use reason <- result.try(case reason_raw {
        "code_consumed" -> {
          use ch_raw <- result.try(require_some(row.code_hash, "flow_code_hash"))
          use gid_raw <- result.try(require_some(
            row.consumed_grant_id,
            "flow_consumed_grant_id",
          ))
          use code_hash <- result.try(hash_from_bytes("flow_code_hash", ch_raw))
          use grant_id <- result.try(decode_required(
            mikoshi_kernel.new_grant_id(gid_raw),
            "flow_consumed_grant_id",
          ))
          Ok(kukuri_flow.CodeConsumed(code_hash:, grant_id:))
        }
        "flow_expired" -> Ok(kukuri_flow.FlowExpired)
        "verifier_expired" -> Ok(kukuri_flow.VerifierExpiredReason)
        "invalid_verifier" -> Ok(kukuri_flow.InvalidVerifierReason)
        "user_denied_consent" -> Ok(kukuri_flow.UserDeniedConsent)
        "cancelled" -> Ok(kukuri_flow.Cancelled)
        _ -> Error(corrupt("flow_termination_reason"))
      })
      Ok(kukuri_flow.FlowTerminated(terminated_at:, reason:))
    }
    _ -> Error(corrupt("flow_state"))
  })
  decode_required(
    kukuri_flow.from_stored(
      id: id,
      request: request,
      created_at: created_at,
      state: state,
    ),
    "flow",
  )
}

fn hydrate_external_login(
  flow_id: AuthFlowId,
  row: FlowRow,
) -> Result(mikoshi_contracts.ExternalLoginResult, StoreError) {
  use sub_raw <- result.try(require_some(row.auth_subject, "flow_auth_subject"))
  use auth_time_raw <- result.try(require_some(
    row.authenticated_at,
    "flow_authenticated_at",
  ))
  use amr <- result.try(require_some(row.amr, "flow_amr"))
  use ver <- result.try(require_some(
    row.claim_schema_version,
    "flow_claim_schema_version",
  ))
  use claims_json <- result.try(require_some(
    row.claim_material_json,
    "flow_claim_material_json",
  ))
  use subject <- result.try(decode_required(
    mikoshi_kernel.new_subject(sub_raw),
    "flow_auth_subject",
  ))
  use authenticated_at <- result.try(ts_from_int(
    "flow_authenticated_at",
    auth_time_raw,
  ))
  use claim_material <- result.try(decode_claim_material(ver, claims_json))
  decode_required(
    mikoshi_contracts.new_external_login_result(
      auth_flow_id: flow_id,
      subject: subject,
      authenticated_at: authenticated_at,
      amr: amr,
      acr: row.acr,
      claim_material: claim_material,
    ),
    "flow_external_login_result",
  )
}

fn hydrate_flow_auth_context(
  flow_id: AuthFlowId,
  row: FlowRow,
) -> Result(kukuri_flow.FlowAuthContext, StoreError) {
  use kind <- result.try(require_some(
    row.auth_context_kind,
    "flow_auth_context_kind",
  ))
  case kind {
    "fresh_external_login" ->
      hydrate_external_login(flow_id, row)
      |> result.map(kukuri_flow.FreshExternalLogin)
    "reused_active_session" -> {
      use sub_raw <- result.try(require_some(
        row.auth_subject,
        "flow_auth_subject",
      ))
      use auth_time_raw <- result.try(require_some(
        row.authenticated_at,
        "flow_authenticated_at",
      ))
      use amr <- result.try(require_some(row.amr, "flow_amr"))
      use _ <- result.try(require_none(
        row.claim_schema_version,
        "flow_claim_schema_version",
      ))
      use _ <- result.try(require_none(
        row.claim_material_json,
        "flow_claim_material_json",
      ))
      use subject <- result.try(decode_required(
        mikoshi_kernel.new_subject(sub_raw),
        "flow_auth_subject",
      ))
      use authenticated_at <- result.try(ts_from_int(
        "flow_authenticated_at",
        auth_time_raw,
      ))
      Ok(kukuri_flow.ReusedActiveSession(
        subject:,
        authenticated_at:,
        amr:,
        acr: row.acr,
      ))
    }
    _ -> Error(corrupt("flow_auth_context_kind"))
  }
}

pub type RefreshTokenRow {
  RefreshTokenRow(
    id: String,
    grant_id: String,
    token_hash: BitArray,
    issued_at: Int,
    idle_expires_at: Int,
    absolute_expires_at: Int,
    state: String,
    rotated_at: Option(Int),
    successor_id: Option(String),
    rotation_salt: Option(BitArray),
    requested_scopes: Option(List(String)),
    requested_resources: Option(List(String)),
    resolved_aud: Option(String),
    revoked_at: Option(Int),
    revocation_reason: Option(String),
    prior_rotated_at: Option(Int),
    prior_successor_id: Option(String),
  )
}

pub fn refresh_token_row_decoder() -> Decoder(RefreshTokenRow) {
  use id <- decode.field(0, decode.string)
  use grant_id <- decode.field(1, decode.string)
  use token_hash <- decode.field(2, decode.bit_array)
  use issued_at <- decode.field(3, decode.int)
  use idle_expires_at <- decode.field(4, decode.int)
  use absolute_expires_at <- decode.field(5, decode.int)
  use state <- decode.field(6, decode.string)
  use rotated_at <- decode.field(7, decode.optional(decode.int))
  use successor_id <- decode.field(8, decode.optional(decode.string))
  use rotation_salt <- decode.field(9, decode.optional(decode.bit_array))
  use requested_scopes <- decode.field(
    10,
    decode.optional(decode.list(decode.string)),
  )
  use requested_resources <- decode.field(
    11,
    decode.optional(decode.list(decode.string)),
  )
  use resolved_aud <- decode.field(12, decode.optional(decode.string))
  use revoked_at <- decode.field(13, decode.optional(decode.int))
  use revocation_reason <- decode.field(14, decode.optional(decode.string))
  use prior_rotated_at <- decode.field(15, decode.optional(decode.int))
  use prior_successor_id <- decode.field(16, decode.optional(decode.string))
  decode.success(RefreshTokenRow(
    id:,
    grant_id:,
    token_hash:,
    issued_at:,
    idle_expires_at:,
    absolute_expires_at:,
    state:,
    rotated_at:,
    successor_id:,
    rotation_salt:,
    requested_scopes:,
    requested_resources:,
    resolved_aud:,
    revoked_at:,
    revocation_reason:,
    prior_rotated_at:,
    prior_successor_id:,
  ))
}

pub fn hydrate_refresh_token(
  row: RefreshTokenRow,
) -> Result(RefreshTokenRecord, StoreError) {
  use id: RefreshTokenId <- result.try(decode_required(
    mikoshi_kernel.new_refresh_token_id(row.id),
    "refresh_token_id",
  ))
  use grant_id: GrantId <- result.try(decode_required(
    mikoshi_kernel.new_grant_id(row.grant_id),
    "refresh_token_grant_id",
  ))
  use token_hash <- result.try(hash_from_bytes(
    "refresh_token_hash",
    row.token_hash,
  ))
  use issued_at <- result.try(ts_from_int(
    "refresh_token_issued_at",
    row.issued_at,
  ))
  use idle_expires_at <- result.try(ts_from_int(
    "refresh_token_idle_expires_at",
    row.idle_expires_at,
  ))
  use absolute_expires_at <- result.try(ts_from_int(
    "refresh_token_absolute_expires_at",
    row.absolute_expires_at,
  ))
  use state <- result.try(case row.state {
    "unused" -> Ok(refresh.Unused)
    "rotated" -> {
      use rot_raw <- result.try(require_some(
        row.rotated_at,
        "refresh_token_rotated_at",
      ))
      use succ_raw <- result.try(require_some(
        row.successor_id,
        "refresh_token_successor_id",
      ))
      use scopes_raw <- result.try(require_some(
        row.requested_scopes,
        "refresh_token_requested_scopes",
      ))
      use resources_raw <- result.try(require_some(
        row.requested_resources,
        "refresh_token_requested_resources",
      ))
      use aud_raw <- result.try(require_some(
        row.resolved_aud,
        "refresh_token_resolved_aud",
      ))
      use rotated_at <- result.try(ts_from_int(
        "refresh_token_rotated_at",
        rot_raw,
      ))
      use successor_id <- result.try(decode_required(
        mikoshi_kernel.new_refresh_token_id(succ_raw),
        "refresh_token_successor_id",
      ))
      use requested_scopes <- result.try(parse_scopes(scopes_raw))
      use requested_resources <- result.try(parse_resources(resources_raw))
      use resolved_aud <- result.try(decode_required(
        mikoshi_kernel.new_resource_uri(aud_raw),
        "refresh_token_resolved_aud",
      ))
      Ok(refresh.Rotated(
        rotated_at:,
        successor_id:,
        rotation_salt: row.rotation_salt,
        requested_scopes:,
        requested_resources:,
        resolved_aud:,
      ))
    }
    "revoked" -> {
      use rev_raw <- result.try(require_some(
        row.revoked_at,
        "refresh_token_revoked_at",
      ))
      use reason_raw <- result.try(require_some(
        row.revocation_reason,
        "refresh_token_revocation_reason",
      ))
      use revoked_at <- result.try(ts_from_int(
        "refresh_token_revoked_at",
        rev_raw,
      ))
      use reason <- result.try(refresh_revocation_reason_from_string(reason_raw))
      use prior_rotated_at <- result.try(optional_ts_from_int(
        "refresh_token_prior_rotated_at",
        row.prior_rotated_at,
      ))
      use prior_successor_id <- result.try(decode_optional(
        row.prior_successor_id,
        mikoshi_kernel.new_refresh_token_id,
        "refresh_token_prior_successor_id",
      ))
      Ok(refresh.Revoked(
        revoked_at:,
        reason:,
        prior_rotated_at:,
        prior_successor_id:,
      ))
    }
    _ -> Error(corrupt("refresh_token_state"))
  })
  decode_required(
    refresh.from_stored(
      id:,
      grant_id:,
      token_hash:,
      issued_at:,
      idle_expires_at:,
      absolute_expires_at:,
      state:,
    ),
    "refresh_token",
  )
}

pub type BclOutboxRow {
  BclOutboxRow(
    session_id: String,
    oidc_sid: String,
    subject: String,
    client_id: String,
    logout_uri: String,
    triggered_at: Int,
    reason: String,
    attempts: Int,
    lease_token: Int,
    last_error: Option(String),
    state: String,
    next_attempt_at: Option(Int),
    lease_until: Option(Int),
    delivered_at: Option(Int),
    failed_at: Option(Int),
  )
}

pub fn bcl_outbox_row_decoder() -> Decoder(BclOutboxRow) {
  use session_id <- decode.field(0, decode.string)
  use oidc_sid <- decode.field(1, decode.string)
  use subject <- decode.field(2, decode.string)
  use client_id <- decode.field(3, decode.string)
  use logout_uri <- decode.field(4, decode.string)
  use triggered_at <- decode.field(5, decode.int)
  use reason <- decode.field(6, decode.string)
  use attempts <- decode.field(7, decode.int)
  use lease_token <- decode.field(8, decode.int)
  use last_error <- decode.field(9, decode.optional(decode.string))
  use state <- decode.field(10, decode.string)
  use next_attempt_at <- decode.field(11, decode.optional(decode.int))
  use lease_until <- decode.field(12, decode.optional(decode.int))
  use delivered_at <- decode.field(13, decode.optional(decode.int))
  use failed_at <- decode.field(14, decode.optional(decode.int))
  decode.success(BclOutboxRow(
    session_id:,
    oidc_sid:,
    subject:,
    client_id:,
    logout_uri:,
    triggered_at:,
    reason:,
    attempts:,
    lease_token:,
    last_error:,
    state:,
    next_attempt_at:,
    lease_until:,
    delivered_at:,
    failed_at:,
  ))
}

pub fn hydrate_bcl_outbox(
  row: BclOutboxRow,
) -> Result(BclOutboxRecord, StoreError) {
  use session_id <- result.try(decode_required(
    mikoshi_kernel.new_session_id(row.session_id),
    "bcl_session_id",
  ))
  use oidc_sid <- result.try(decode_required(
    kukuri_session.new_oidc_sid(row.oidc_sid),
    "bcl_oidc_sid",
  ))
  use subject <- result.try(decode_required(
    mikoshi_kernel.new_subject(row.subject),
    "bcl_subject",
  ))
  use client_id <- result.try(decode_required(
    mikoshi_kernel.new_client_id(row.client_id),
    "bcl_client_id",
  ))
  use logout_uri <- result.try(decode_required(
    mikoshi_kernel.new_backchannel_logout_uri(row.logout_uri),
    "bcl_logout_uri",
  ))
  use triggered_at <- result.try(ts_from_int(
    "bcl_triggered_at",
    row.triggered_at,
  ))
  use reason <- result.try(termination_reason_from_string(row.reason))
  use state: BclDeliveryState <- result.try(case row.state {
    "pending" -> {
      use next_raw <- result.try(require_some(
        row.next_attempt_at,
        "bcl_next_attempt_at",
      ))
      use next_attempt_at <- result.try(ts_from_int(
        "bcl_next_attempt_at",
        next_raw,
      ))
      Ok(BclPending(next_attempt_at:))
    }
    "leased" -> {
      use until_raw <- result.try(require_some(
        row.lease_until,
        "bcl_lease_until",
      ))
      use lease_until <- result.try(ts_from_int("bcl_lease_until", until_raw))
      Ok(BclLeased(lease_until:, lease_token: row.lease_token))
    }
    "delivered" -> {
      use del_raw <- result.try(require_some(
        row.delivered_at,
        "bcl_delivered_at",
      ))
      use delivered_at <- result.try(ts_from_int("bcl_delivered_at", del_raw))
      Ok(BclDelivered(delivered_at:))
    }
    "failed" -> {
      use _ <- result.try(require_some(row.last_error, "bcl_last_error"))
      use fail_raw <- result.try(require_some(row.failed_at, "bcl_failed_at"))
      use failed_at <- result.try(ts_from_int("bcl_failed_at", fail_raw))
      Ok(BclFailed(failed_at:))
    }
    _ -> Error(corrupt("bcl_state"))
  })
  Ok(BclOutboxRecord(
    job: kukuri_session.BackChannelLogoutJob(
      session_id:,
      oidc_sid:,
      subject:,
      client_id:,
      logout_uri:,
      triggered_at:,
      reason:,
    ),
    attempts: row.attempts,
    lease_token: row.lease_token,
    last_error: row.last_error,
    state: state,
  ))
}
