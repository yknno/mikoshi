import envoy
import exception
import gleam/bit_array
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/httpc
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/otp/actor
import gleam/otp/static_supervisor
import gleam/otp/supervision
import gleam/result
import gleam/string
import gleam/uri
import kagura
import kagura/backend.{type KaguraBackend}
import kagura/notifier
import kagura/postgres as kagura_pg
import kukuri/app
import kukuri/config
import kukuri/crypto/adapter
import kukuri/http/internal as http_internal
import kukuri/http/ops as http_ops
import kukuri/http/public as http_public
import kukuri/http/server as http_server
import kukuri/internal/postgres/codec
import kukuri/memory/fake_clock
import kukuri/memory/store as memory_store
import kukuri/observability
import kukuri/port/authn
import kukuri/port/bcl_client
import kukuri/port/bcl_topic
import kukuri/port/crypto as port_crypto
import kukuri/port/id_token_claims
import kukuri/port/key_protector
import kukuri/port/store
import kukuri/port/userinfo_claims
import kukuri/postgres/schema as pg_schema
import kukuri/postgres/store as pg_store
import kukuri/runtime
import kukuri/usecase/admin_service
import kukuri/usecase/authorize_service
import kukuri/usecase/token_service
import kukuri/usecase/types
import kukuri/worker/bcl_worker
import kukuri/worker/maintenance_worker
import kukuri_client
import kukuri_flow
import kukuri_grant/claims
import kukuri_grant/consent as kukuri_grant_consent
import kukuri_grant/grant
import kukuri_grant/refresh
import kukuri_keyring
import kukuri_session
import mikoshi_contracts
import mikoshi_kernel
import mikoshi_kernel/credential
import pog

// ---------------------------------------------------------------------------
// Pool & fixture helpers (zero-CRASH REPORT lifecycle)
// ---------------------------------------------------------------------------

fn claim_pg_bcl_envelopes(
  kb: KaguraBackend,
  now: mikoshi_kernel.Timestamp,
  lease_seconds: Int,
  limit: Int,
) -> List(backend.ClaimedEnvelope) {
  let topic = bcl_topic.topic()
  let assert Ok(lease_until) =
    mikoshi_kernel.timestamp_add_seconds(now, lease_seconds)
  let assert Ok(lim) = kagura.new_positive_limit(limit)
  let assert Ok(envs) =
    kb.claim_due(backend.ClaimQuery(
      topic: kagura.topic_name(topic),
      now: now,
      lease_until: lease_until,
      limit: lim,
      active_partitions: dict.new(),
      per_node_partition_cap: None,
      max_supported_schema_version: kagura.topic_current_schema_version(topic),
    ))
  envs
}

fn decode_pg_bcl_job(
  env: backend.ClaimedEnvelope,
) -> kukuri_session.BackChannelLogoutJob {
  let assert Ok(job) =
    kagura.decode_topic_payload(
      bcl_topic.topic(),
      env.schema_version,
      env.raw_payload_json,
    )
  job
}

fn test_database_url() -> String {
  envoy.get("KUKURI_TEST_DATABASE_URL")
  |> result.lazy_or(fn() { envoy.get("DATABASE_URL") })
  |> result.unwrap(pg_store.default_database_url)
}

/// Starts an isolated `pog` pool inside an unlinked supervisor process that
/// sleeps forever until the BEAM test runner exits. Avoids sending `EXIT` to
/// `pgo_pool` (which traps exits without a `handle_info({'EXIT', ...}, _)`
/// clause and would otherwise emit a `=CRASH REPORT====`).
fn start_pg_pool(label: String, pool_size: Int) -> pog.Connection {
  let pool_name = process.new_name("mikoshi_pg_test_" <> label)
  let assert Ok(cfg) =
    pg_store.config_from_url(pool_name, test_database_url(), pool_size)
  let ready_box = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let started = pog.start(cfg)
      process.send(ready_box, started)
      process.sleep_forever()
    })
  let assert Ok(Ok(started)) = process.receive(ready_box, within: 5000)
  let conn = started.data
  let assert Ok(Nil) = pg_store.wait_until_ready(conn, 5000)
  let assert Ok(Nil) = pg_schema.migrate(conn)
  let assert Ok(Nil) = pg_schema.truncate_all(conn)
  conn
}

fn ts(seconds: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(seconds)
  t
}

fn cid(raw: String) -> mikoshi_kernel.ClientId {
  let assert Ok(c) = mikoshi_kernel.new_client_id(raw)
  c
}

fn sub(raw: String) -> mikoshi_kernel.Subject {
  let assert Ok(s) = mikoshi_kernel.new_subject(raw)
  s
}

fn kid(raw: String) -> mikoshi_kernel.KeyId {
  let assert Ok(k) = mikoshi_kernel.new_key_id(raw)
  k
}

fn sid(raw: String) -> mikoshi_kernel.SessionId {
  let assert Ok(s) = mikoshi_kernel.new_session_id(raw)
  s
}

fn fid(raw: String) -> mikoshi_kernel.AuthFlowId {
  let assert Ok(f) = mikoshi_kernel.new_auth_flow_id(raw)
  f
}

fn gid(raw: String) -> mikoshi_kernel.GrantId {
  let assert Ok(g) = mikoshi_kernel.new_grant_id(raw)
  g
}

fn rtid(raw: String) -> mikoshi_kernel.RefreshTokenId {
  let assert Ok(r) = mikoshi_kernel.new_refresh_token_id(raw)
  r
}

fn scope(raw: String) -> mikoshi_kernel.Scope {
  let assert Ok(s) = mikoshi_kernel.new_scope(raw)
  s
}

fn res_uri(raw: String) -> mikoshi_kernel.ResourceUri {
  let assert Ok(u) = mikoshi_kernel.new_resource_uri(raw)
  u
}

fn iss_uri(raw: String) -> mikoshi_kernel.IssuerUri {
  let assert Ok(u) = mikoshi_kernel.new_issuer_uri(raw)
  u
}

fn cb_uri(raw: String) -> mikoshi_kernel.RedirectUri {
  let assert Ok(u) = mikoshi_kernel.new_redirect_uri(raw)
  u
}

fn bcl_uri(raw: String) -> mikoshi_kernel.BackChannelLogoutUri {
  let assert Ok(u) = mikoshi_kernel.new_backchannel_logout_uri(raw)
  u
}

fn make_auth_request(
  client_id: mikoshi_kernel.ClientId,
  cb: mikoshi_kernel.RedirectUri,
  scopes: List(mikoshi_kernel.Scope),
  resources: List(mikoshi_kernel.ResourceUri),
  verifier: String,
) -> kukuri_flow.AuthorizationRequest {
  let challenge_str =
    adapter.base64url_encode(adapter.sha256_bytes(<<verifier:utf8>>))
  let assert Ok(challenge) = kukuri_flow.new_pkce_s256_challenge(challenge_str)
  kukuri_flow.AuthorizationRequest(
    client_id: client_id,
    redirect_uri: cb,
    scopes: scopes,
    resources: resources,
    state: Some("state-pg"),
    nonce: Some("nonce-pg"),
    pkce_challenge: challenge,
  )
}

fn test_key_protector(c: port_crypto.Crypto) -> key_protector.KeyProtectorPort {
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  kp
}

fn decode_jws_string_claim(
  jwt: String,
  field: String,
) -> Result(option.Option(String), json.DecodeError) {
  let assert [_, payload_b64, _] = string.split(jwt, ".")
  let assert Ok(payload_bytes) = adapter.base64url_decode(payload_b64)
  let decoder = {
    use value <- decode.optional_field(
      field,
      None,
      decode.optional(decode.string),
    )
    decode.success(value)
  }
  json.parse_bits(payload_bytes, decoder)
}

fn decode_jws_string_list_claim(
  jwt: String,
  field: String,
) -> Result(option.Option(List(String)), json.DecodeError) {
  let assert [_, payload_b64, _] = string.split(jwt, ".")
  let assert Ok(payload_bytes) = adapter.base64url_decode(payload_b64)
  let decoder = {
    use value <- decode.optional_field(
      field,
      None,
      decode.optional(decode.list(decode.string)),
    )
    decode.success(value)
  }
  json.parse_bits(payload_bytes, decoder)
}

fn decode_jws_int_claim(
  jwt: String,
  field: String,
) -> Result(option.Option(Int), json.DecodeError) {
  let assert [_, payload_b64, _] = string.split(jwt, ".")
  let assert Ok(payload_bytes) = adapter.base64url_decode(payload_b64)
  let decoder = {
    use value <- decode.optional_field(field, None, decode.optional(decode.int))
    decode.success(value)
  }
  json.parse_bits(payload_bytes, decoder)
}

fn make_pg_deps(
  conn: pog.Connection,
  start_ts: Int,
  claims_port: id_token_claims.IdTokenClaimsPort,
) -> #(types.Deps, fake_clock.FakeClock, port_crypto.Crypto) {
  let issuer = iss_uri("https://id.example.com")
  let clock = fake_clock.new(ts(start_ts))
  let c = adapter.default_crypto()
  let kp = test_key_protector(c)
  let s = pg_store.new_store(conn)
  let assert Ok(deps) =
    types.new_deps_with_id_token_claims(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      id_token_claims: claims_port,
      key_protector: kp,
    )
  #(deps, clock, c)
}

fn insert_minimal_client_and_session(
  s: store.Store,
  c: port_crypto.Crypto,
  client_id_raw: String,
  session_id_raw: String,
  subject_raw: String,
  created_at: Int,
  bcl_targets: List(kukuri_session.BackChannelLogoutTarget),
) -> Nil {
  let assert Ok(client) =
    kukuri_client.new_client(
      id: cid(client_id_raw),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [scope("openid"), scope("items:read")],
      allowed_resources: [res_uri("https://api.example.com")],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
  let assert Ok(oidc_sid) =
    kukuri_session.new_oidc_sid("oidc-" <> session_id_raw)
  let assert Ok(sess) =
    kukuri_session.from_stored(
      id: sid(session_id_raw),
      oidc_sid: oidc_sid,
      subject: sub(subject_raw),
      cookie_hash: c.sha256_hash(<<"cookie-":utf8, session_id_raw:utf8>>),
      authenticated_at: ts(created_at),
      amr: ["pwd"],
      acr: None,
      created_at: ts(created_at),
      last_seen_at: ts(created_at),
      idle_timeout_seconds: 3600,
      absolute_timeout_seconds: 86_400,
      status: kukuri_session.Active,
      bcl_targets: bcl_targets,
    )
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      let _ = repos.insert_client(client)
      let assert Ok(Nil) = repos.insert_session(sess)
      Ok(Nil)
    })
  Nil
}

fn make_grant(
  grant_id_raw: String,
  subject_raw: String,
  client_id_raw: String,
  session_id_raw: String,
  created_at: Int,
) -> grant.Grant {
  let issuer_res = res_uri("https://id.example.com")
  let api = res_uri("https://api.example.com")
  let assert Ok(auth_ctx) =
    grant.new_auth_context(
      sid: "oidc-" <> session_id_raw,
      auth_time: ts(created_at),
      amr: ["pwd"],
      acr: None,
    )
  let assert Ok(g) =
    grant.new(
      id: gid(grant_id_raw),
      subject: sub(subject_raw),
      client_id: cid(client_id_raw),
      session_id: sid(session_id_raw),
      issuer_resource: issuer_res,
      scopes: [scope("openid"), scope("items:read"), scope("offline_access")],
      resources: [api],
      auth_context: auth_ctx,
      created_at: ts(created_at),
    )
  g
}

// ---------------------------------------------------------------------------
// Test 0: Pure unit tests for config_from_url, error sanitization & codec
// ---------------------------------------------------------------------------

pub fn pg_config_from_url_and_error_sanitization_unit_test() {
  let pool_name = process.new_name("mikoshi_pg_unit")

  // Loopback IPv4 & IPv6 default to SslDisabled; pool_size <= 0 clamped to 1.
  let assert Ok(cfg_v4) =
    pg_store.config_from_url(
      pool_name,
      "postgres://mikoshi:mikoshi@127.0.0.1:5432/mikoshi",
      0,
    )
  assert cfg_v4.host == "127.0.0.1"
  assert cfg_v4.port == 5432
  assert cfg_v4.ssl == pog.SslDisabled
  assert cfg_v4.ip_version == pog.Ipv4
  assert cfg_v4.pool_size == 1
  assert cfg_v4.rows_as_map == False
  assert list.contains(cfg_v4.connection_parameters, #("timezone", "UTC"))

  let assert Ok(cfg_v6) =
    pg_store.config_from_url(
      pool_name,
      "postgresql://mikoshi:mikoshi@[::1]:5433/mikoshi",
      2,
    )
  assert cfg_v6.host == "::1"
  assert cfg_v6.port == 5433
  assert cfg_v6.ssl == pog.SslDisabled
  assert cfg_v6.ip_version == pog.Ipv6
  assert cfg_v6.pool_size == 2

  // Remote hosts default to SslVerified; unencoded ':' in password, percent-decoding & application_name work.
  let assert Ok(cfg_remote) =
    pg_store.config_from_url(
      pool_name,
      "postgres://app%40user:pa:ss%3A%2Dword@db.example.com/mikoshi%2Dprod?application_name=kukuri",
      4,
    )
  assert cfg_remote.host == "db.example.com"
  assert cfg_remote.port == 5432
  assert cfg_remote.ssl == pog.SslVerified
  assert cfg_remote.ip_version == pog.Ipv4
  assert cfg_remote.user == "app@user"
  assert cfg_remote.password == Some("pa:ss:-word")
  assert cfg_remote.database == "mikoshi-prod"
  assert list.contains(cfg_remote.connection_parameters, #(
    "application_name",
    "kukuri",
  ))

  let assert Ok(cfg_remote_v6) =
    pg_store.config_from_url(
      pool_name,
      "postgres://u:p@[2001:db8::1]/mikoshi",
      2,
    )
  assert cfg_remote_v6.host == "2001:db8::1"
  assert cfg_remote_v6.ssl == pog.SslVerified
  assert cfg_remote_v6.ip_version == pog.Ipv6

  // Rejections: unverified sslmode, remote disable, bad ports, unknown/duplicate params, fragments, bad scheme/empty parts.
  assert pg_store.config_from_url(
      pool_name,
      "postgres://u:p@127.0.0.1/mikoshi?sslmode=require",
      1,
    )
    == Error("unverified_sslmode_not_supported")
  assert pg_store.config_from_url(
      pool_name,
      "postgres://u:p@db.example.com/mikoshi?sslmode=require",
      1,
    )
    == Error("unverified_sslmode_not_supported")
  assert pg_store.config_from_url(
      pool_name,
      "postgres://u:p@db.example.com/mikoshi?sslmode=disable",
      1,
    )
    == Error("insecure_sslmode_for_remote_host")
  assert pg_store.config_from_url(
      pool_name,
      "postgres://u:p@127.0.0.1:0/mikoshi",
      1,
    )
    == Error("invalid_database_url")
  assert pg_store.config_from_url(
      pool_name,
      "postgres://u:p@127.0.0.1:70000/mikoshi",
      1,
    )
    == Error("invalid_database_url")
  assert pg_store.config_from_url(
      pool_name,
      "postgres://u:p@127.0.0.1/mikoshi?foo=bar",
      1,
    )
    == Error("unsupported_database_url_parameter")
  assert pg_store.config_from_url(
      pool_name,
      "postgres://u:p@127.0.0.1/mikoshi?sslmode=verify-full&sslmode=verify-full",
      1,
    )
    == Error("invalid_database_url")
  assert pg_store.config_from_url(
      pool_name,
      "postgres://u:p@127.0.0.1/mikoshi#frag",
      1,
    )
    == Error("invalid_database_url")
  assert pg_store.config_from_url(
      pool_name,
      "postgres://:p@127.0.0.1/mikoshi",
      1,
    )
    == Error("invalid_database_url")
  assert pg_store.config_from_url(pool_name, "postgres://u:p@127.0.0.1/", 1)
    == Error("invalid_database_url")
  assert pg_store.config_from_url(pool_name, "http://u:p@127.0.0.1/mikoshi", 1)
    == Error("invalid_database_url")

  // Sanitized error formatting never embeds raw parameter values or PG message text.
  let arg_err =
    codec.format_query_error(pog.UnexpectedArgumentType(
      expected: "bytea",
      got: "SUPER_SECRET_KEY",
    ))
  assert arg_err == "unexpected_argument_type:bytea"
  assert !string.contains(arg_err, "SUPER_SECRET_KEY")

  let pg_err =
    codec.format_query_error(pog.PostgresqlError(
      code: "22P02",
      name: "invalid_text_representation",
      message: "SECRET_INPUT",
    ))
  assert pg_err == "pg_error:22P02:invalid_text_representation"
  assert !string.contains(pg_err, "SECRET_INPUT")

  // Constraint classification by suffix.
  assert codec.classify_constraint_violation("clients_pkey")
    == store.Conflict("unique_constraint_violated:clients_pkey")
  assert codec.classify_constraint_violation("grants_client_id_fkey")
    == store.Conflict("foreign_key_violated:grants_client_id_fkey")
  assert codec.classify_constraint_violation("flows_state_chk")
    == store.StorageFailure("check_constraint_violated:flows_state_chk")

  // Codec corruption paths return StorageFailure.
  let assert Error(store.StorageFailure(_)) =
    codec.decode_claim_material(1, "{not-json")
  let assert Error(store.StorageFailure(_)) =
    codec.hydrate_session(codec.SessionRow(
      id: "s-bad",
      oidc_sid: "oidc-s-bad",
      subject: "sub-bad",
      cookie_hash: <<1:256>>,
      authenticated_at: 1000,
      amr: ["pwd"],
      acr: None,
      created_at: 1000,
      last_seen_at: 1000,
      idle_timeout_seconds: 3600,
      absolute_timeout_seconds: 86_400,
      status: "active",
      terminated_at: Some(1010),
      termination_reason: None,
      bcl_targets_json: "[]",
    ))
}

// ---------------------------------------------------------------------------
// Test 1: Full end-to-end OAuth/OIDC/SSO/Refresh/Keyring/BCL on real PG 18
// ---------------------------------------------------------------------------

pub fn pg_full_e2e_oauth_oidc_sso_refresh_keyring_and_bcl_test() {
  let conn = start_pg_pool("e2e", 2)
  let alice = sub("alice-pg")
  let assert Ok(alice_claims) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("email", mikoshi_contracts.StringClaim("alice@example.com")),
        #("name", mikoshi_contracts.StringClaim("Alice PG")),
        #("email_verified", mikoshi_contracts.BoolClaim(True)),
        #("updated_at", mikoshi_contracts.IntClaim(1_700_000_000)),
        #(
          "address",
          mikoshi_contracts.ObjectClaim(
            dict.from_list([
              #("country", mikoshi_contracts.StringClaim("JP")),
            ]),
          ),
        ),
      ]),
    )
  let di_claims =
    id_token_claims.oidc_id_token_claims_with_user_loader(fn(subject) {
      case subject == alice {
        True -> Ok(alice_claims)
        False -> {
          let assert Ok(empty) =
            mikoshi_contracts.new_claim_material(1, dict.new())
          Ok(empty)
        }
      }
    })
  let #(deps, clock, _c) = make_pg_deps(conn, 1_700_000_000, di_claims)

  // Keyring lifecycle: init -> publish k2 -> promote -> retire k1 -> revoke k1.
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("k-pg-1"))
  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("k-pg-2"))
  let _ = fake_clock.advance_seconds(clock, deps.config.min_key_publish_seconds)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("k-pg-2"))
  let assert Ok(jwks2) = admin_service.public_jwks(deps)
  assert list.length(jwks2) == 2
  let assert Ok(Nil) =
    admin_service.retire_key(
      deps,
      kid("k-pg-1"),
      ts(
        mikoshi_kernel.timestamp_to_unix_seconds(deps.clock.now())
        + deps.config.min_key_retain_seconds,
      ),
    )
  let assert Ok(Nil) =
    admin_service.revoke_key_compromised(deps, kid("k-pg-1"), "drill")
  let assert Ok(active_kid) = admin_service.active_signing_key_id(deps)
  assert active_kid == kid("k-pg-2")
  let assert Ok(jwks_after_revoke) = admin_service.public_jwks(deps)
  assert list.length(jwks_after_revoke) == 1
  let assert Ok(None) =
    store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.get_private_key(kid("k-pg-1"))
    })

  // Register confidential client (with BCL) & public client (allowed_resources: []).
  let api = res_uri("https://api.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let cb_pub = cb_uri("https://spa.example.com/cb")
  let scopes = [
    scope("openid"),
    scope("profile"),
    scope("email"),
    scope("items:read"),
    scope("offline_access"),
  ]
  let assert Ok(#(_conf_client, issued_s1)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("pg-conf"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: Some(bcl_uri("https://app.example.com/bcl")),
      initial_secret_id: "s1",
    )
  let raw_secret = issued_s1.raw_secret
  let assert Ok(_pub_client) =
    admin_service.register_public_client(
      deps: deps,
      id: cid("pg-spa"),
      redirect_uris: [cb_pub],
      allowed_scopes: [scope("openid"), scope("profile"), scope("email")],
      allowed_resources: [],
      backchannel_logout_uri: None,
    )
  // 2-generation secret rotation round-trips through PostgreSQL (verify previous secret works mid-rotation).
  let assert Ok(issued_s2) =
    admin_service.start_client_secret_rotation(deps, cid("pg-conf"), "s2")
  let mid_rot_req =
    make_auth_request(
      cid("pg-conf"),
      cb,
      scopes,
      [api],
      "pkce-mid-rot-0123456789abcdefghij-012345678",
    )
  let assert Ok(_) =
    authorize_service.submit_par(deps, mid_rot_req, Some(raw_secret))
  let assert Ok(Nil) =
    admin_service.complete_client_secret_rotation(deps, cid("pg-conf"))
  let active_secret = issued_s2.raw_secret

  // Full PAR -> login (with complex nested ClaimMaterial & Int vs Float) -> consent prompt/extend/approve -> code exchange.
  let pkce = "pkce-pg-e2e-0123456789abcdefghij-0123456789"
  let req = make_auth_request(cid("pg-conf"), cb, scopes, [api], pkce)
  let assert Ok(par1) =
    authorize_service.submit_par(deps, req, Some(active_secret))
  let assert Ok(start1) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("pg-conf"),
      credential.par_request_uri_to_string(par1.request_uri),
      None,
    )
  let assert Ok(login1) =
    authorize_service.complete_external_login(
      deps,
      start1.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: alice,
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: alice_claims,
      ),
    )
  // Verify standard OIDC claims round-trip cleanly from PostgreSQL JSONB.
  let assert Ok(Some(loaded_flow)) =
    store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.get_flow(start1.auth_flow_id)
    })
  let assert kukuri_flow.LoginCompletedPendingReturn(login_result:, ..) =
    kukuri_flow.flow_state(loaded_flow)
  let loaded_claims =
    mikoshi_contracts.claim_material_claims(
      mikoshi_contracts.external_login_claim_material(login_result),
    )
  assert dict.get(loaded_claims, "email_verified")
    == Ok(mikoshi_contracts.BoolClaim(True))
  assert dict.get(loaded_claims, "updated_at")
    == Ok(mikoshi_contracts.IntClaim(1_700_000_000))
  assert dict.get(loaded_claims, "address")
    == Ok(
      mikoshi_contracts.ObjectClaim(
        dict.from_list([
          #("country", mikoshi_contracts.StringClaim("JP")),
        ]),
      ),
    )

  let assert Ok(types.LoginCallbackCompleted(ret1)) =
    authorize_service.verify_login_callback(
      deps,
      start1.browser_cookie,
      login1.verifier,
      None,
    )
  let assert Ok(types.ConsentPromptRequired(_)) =
    authorize_service.get_consent_prompt(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
    )
  let assert Ok(_) =
    authorize_service.extend_consent_ttl(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
    )
  let assert Ok(code1) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
      case ret1.consent_csrf_token {
        Some(t) -> t
        None -> panic as "expected csrf token"
      },
    )
  let assert Ok(tok1) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code1.code),
      pkce_verifier: pkce,
      client_id: cid("pg-conf"),
      redirect_uri: cb,
      raw_client_secret: Some(active_secret),
      requested_resource: Some(api),
    )
  let assert Some(id1) = tok1.id_token
  assert decode_jws_string_claim(id1, "email") == Ok(Some("alice@example.com"))
  assert decode_jws_string_claim(id1, "name") == Ok(Some("Alice PG"))
  let assert Some(rt1) = tok1.refresh_token

  // Refresh rotation -> grace replay -> forward-secrecy salt scrub -> post-grace replay revocation.
  let assert Ok(rot1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("pg-conf"),
      raw_client_secret: Some(active_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  let assert Some(rt2) = rot1.refresh_token
  let _ = fake_clock.advance_seconds(clock, 3)
  let assert Ok(grace1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("pg-conf"),
      raw_client_secret: Some(active_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  assert grace1.refresh_token == Some(rt2)
  let assert Ok(_rot2) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("pg-conf"),
      raw_client_secret: Some(active_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  // Using rt2 scrubbed rt1.rotation_salt.
  let assert Ok(Some(rt1_rec)) =
    store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.get_refresh_token(credential.refresh_token_id(rt1))
    })
  let assert refresh.Rotated(rotation_salt: None, ..) =
    refresh.refresh_token_state(rt1_rec)
  let _ = fake_clock.advance_seconds(clock, 20)
  let assert Error(types.ReplayDetected(..)) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("pg-conf"),
      raw_client_secret: Some(active_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )

  // Public SSO (allowed_resources: [], DI user claims) & AuthorizationCodeReused (R-29).
  let pkce_spa = "pkce-pg-spa-0123456789abcdefghij-0123456789"
  let req_spa =
    make_auth_request(
      cid("pg-spa"),
      cb_pub,
      [scope("openid"), scope("profile"), scope("email")],
      [],
      pkce_spa,
    )
  let assert Ok(start_spa) =
    authorize_service.start_public_authorization(
      deps,
      req_spa,
      Some(ret1.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.RequireConsent,
    consent_csrf_token: Some(csrf_spa),
    ..,
  ) = start_spa.step
  let assert Ok(code_spa) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start_spa.browser_cookie,
      ret1.session_cookie,
      csrf_spa,
    )
  let assert Ok(tok_spa) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_spa.code),
      pkce_verifier: pkce_spa,
      client_id: cid("pg-spa"),
      redirect_uri: cb_pub,
      raw_client_secret: None,
      requested_resource: None,
    )
  let assert Some(id_spa) = tok_spa.id_token
  assert decode_jws_string_claim(id_spa, "email")
    == Ok(Some("alice@example.com"))
  assert decode_jws_string_claim(id_spa, "name") == Ok(Some("Alice PG"))
  let assert Error(types.AuthorizationCodeReused(..)) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_spa.code),
      pkce_verifier: pkce_spa,
      client_id: cid("pg-spa"),
      redirect_uri: cb_pub,
      raw_client_secret: None,
      requested_resource: None,
    )

  // amr: [] fresh login persists and hydrates cleanly through PostgreSQL.
  let pkce_amr = "pkce-pg-amr-0123456789abcdefghij-0123456789"
  let req_amr =
    make_auth_request(cid("pg-spa"), cb_pub, [scope("openid")], [], pkce_amr)
  let assert Ok(start_amr) =
    authorize_service.start_public_authorization(deps, req_amr, None)
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login_amr) =
    authorize_service.complete_external_login(
      deps,
      start_amr.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("bob-pg"),
        authenticated_at: deps.clock.now(),
        amr: [],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret_amr)) =
    authorize_service.verify_login_callback(
      deps,
      start_amr.browser_cookie,
      login_amr.verifier,
      Some(ret1.session_cookie),
    )
  let assert kukuri_flow.RequireConsent = ret_amr.next_step
  let assert Some(csrf_amr) = ret_amr.consent_csrf_token
  let assert Ok(code_amr) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start_amr.browser_cookie,
      ret_amr.session_cookie,
      csrf_amr,
    )
  let assert Ok(tok_amr) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_amr.code),
      pkce_verifier: pkce_amr,
      client_id: cid("pg-spa"),
      redirect_uri: cb_pub,
      raw_client_secret: None,
      requested_resource: None,
    )
  let assert Some(id_amr) = tok_amr.id_token
  assert decode_jws_string_list_claim(id_amr, "amr") == Ok(None)

  // SwitchedAccount generated a BCL job for alice's session. Test kagura health, leasing, fencing, retry, reap, logout JWT, complete.
  let kb = kagura_pg.new_backend(conn)
  let assert Ok(h_init) =
    kb.inspect_health(Some(bcl_topic.topic_name()), deps.clock.now())
  assert h_init.ready_due == 1
  let assert [leased1] = claim_pg_bcl_envelopes(kb, deps.clock.now(), 10, 10)
  assert backend.lease_attempt(leased1.lease) == 1
  let assert Ok(d5) = kagura.delay_seconds(5)
  let assert Ok(backend.Applied) =
    kb.resolve(backend.plan_handler_resolution(
      leased1.lease,
      kagura.RetryableFailure(kagura.error_reason("502"), Some(d5)),
      backend.default_backoff_policy(),
      deps.clock.now(),
      0,
    ))
  assert claim_pg_bcl_envelopes(kb, deps.clock.now(), 10, 10) == []
  let _ = fake_clock.advance_seconds(clock, 5)
  let assert [leased2] = claim_pg_bcl_envelopes(kb, deps.clock.now(), 10, 10)
  assert backend.lease_attempt(leased2.lease) == 2
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(reap_lim) = kagura.new_positive_limit(10)
  let assert Ok(backend.ReapStats(requeued: 1, failed: 0)) =
    kb.reap_expired_leases(
      bcl_topic.topic_name(),
      deps.clock.now(),
      deps.clock.now(),
      reap_lim,
    )
  let assert [leased3] = claim_pg_bcl_envelopes(kb, deps.clock.now(), 10, 10)
  assert backend.lease_attempt(leased3.lease) == 3
  let assert Ok(logout_jwt) =
    admin_service.mint_backchannel_logout_token(
      deps,
      decode_pg_bcl_job(leased3),
    )
  assert decode_jws_string_claim(logout_jwt, "sub") == Ok(Some("alice-pg"))
  let complete_plan =
    backend.plan_handler_resolution(
      leased3.lease,
      kagura.Delivered,
      backend.default_backoff_policy(),
      deps.clock.now(),
      0,
    )
  let assert Ok(backend.Applied) = kb.resolve(complete_plan)
  assert kb.resolve(complete_plan) == Ok(backend.StaleLeaseIgnored)

  // revoke_consent, withdraw_subject, and sweep_expired_sessions.
  let assert Ok(_) =
    admin_service.revoke_consent(deps, alice, cid("pg-spa"), grant.UserRevoked)
  let assert Ok(_) =
    admin_service.withdraw_subject(
      deps,
      sub("bob-pg"),
      kukuri_session.UserLogout,
      grant.UserRevoked,
    )
  let _ = fake_clock.advance_seconds(clock, 100_000)
  let assert Ok(_) = admin_service.sweep_expired_sessions(deps, 10)
}

// ---------------------------------------------------------------------------
// Test 2: Read-only tx, reentrancy, duplicates, rollback & FK constraints
// ---------------------------------------------------------------------------

pub fn pg_read_only_tx_reentrancy_duplicates_rollback_and_fk_test() {
  let conn = start_pg_pool("contracts", 1)
  let s = pg_store.new_store(conn)
  let c = adapter.default_crypto()
  let assert Ok(client) =
    kukuri_client.new_client(
      id: cid("c-contract"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [scope("openid"), scope("items:read")],
      allowed_resources: [res_uri("https://api.example.com")],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )

  // 1. Read-only transaction blocks writes and SKIP LOCKED ops.
  assert store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.insert_client(client)
    })
    == Error(store.StorageFailure("write_not_allowed_in_read_transaction"))
  assert store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.list_expired_active_sessions(ts(1_700_000_000), 10)
      |> result.replace(Nil)
    })
    == Error(store.StorageFailure("write_not_allowed_in_read_transaction"))
  assert store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.enqueue_bcl_jobs([])
    })
    == Error(store.StorageFailure("write_not_allowed_in_read_transaction"))

  // 2. Reentrancy rejected even with pool_size: 1 (no deadlock).
  assert store.with_transaction(s, fn(e) { e }, fn(_repos) {
      store.with_transaction(s, fn(e) { e }, fn(_) { Ok(Nil) })
    })
    == Error(store.StorageFailure("reentrant_transaction_not_supported"))
  assert store.with_transaction(s, fn(e) { e }, fn(_repos) {
      store.with_read_transaction(s, fn(e) { e }, fn(_) { Ok(Nil) })
    })
    == Error(store.StorageFailure("reentrant_transaction_not_supported"))
  assert store.with_read_transaction(s, fn(e) { e }, fn(_repos) {
      store.with_transaction(s, fn(e) { e }, fn(_) { Ok(Nil) })
    })
    == Error(store.StorageFailure("reentrant_transaction_not_supported"))

  // 3. Duplicate inserts return Conflict without poisoning the PostgreSQL transaction (no 25P02).
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.insert_client(client)
      assert repos.insert_client(client)
        == Error(store.Conflict("duplicate_client_id"))
      let assert Ok(Some(found)) = repos.get_client(cid("c-contract"))
      assert kukuri_client.client_id(found) == cid("c-contract")
      Ok(Nil)
    })

  // 4. NotFound on missing updates.
  let assert Ok(missing_client) =
    kukuri_client.new_client(
      id: cid("c-missing"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
  assert store.with_transaction(s, fn(e) { e }, fn(repos) {
      repos.update_client(missing_client)
    })
    == Error(store.NotFound("client_not_found"))

  // 5. Atomic enqueue_bcl_jobs rolls back entire batch via SAVEPOINT when 2nd item duplicates.
  insert_minimal_client_and_session(
    s,
    c,
    "c-bcl-1",
    "s-bcl-1",
    "sub-bcl",
    1_700_000_000,
    [],
  )
  let assert Ok(client_bcl2) =
    kukuri_client.new_client(
      id: cid("c-bcl-2"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [scope("openid"), scope("items:read")],
      allowed_resources: [res_uri("https://api.example.com")],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      repos.insert_client(client_bcl2)
    })
  let assert Ok(oidc_sid) = kukuri_session.new_oidc_sid("oidc-s-bcl-1")
  let job1 =
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("s-bcl-1"),
      oidc_sid: oidc_sid,
      subject: sub("sub-bcl"),
      client_id: cid("c-bcl-1"),
      logout_uri: bcl_uri("https://app1.example.com/bcl"),
      triggered_at: ts(1_700_000_000),
      reason: kukuri_session.AdminRevoked,
    )
  let job2 =
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("s-bcl-1"),
      oidc_sid: oidc_sid,
      subject: sub("sub-bcl"),
      client_id: cid("c-bcl-2"),
      logout_uri: bcl_uri("https://app2.example.com/bcl"),
      triggered_at: ts(1_700_000_000),
      reason: kukuri_session.AdminRevoked,
    )
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.enqueue_bcl_jobs([job1])
      let assert Ok(Nil) = repos.enqueue_bcl_jobs([job2, job1])
      Ok(Nil)
    })
  let kb_contract = kagura_pg.new_backend(conn)
  let assert Ok(h_contract) =
    kb_contract.inspect_health(Some(bcl_topic.topic_name()), ts(1_700_000_000))
  assert h_contract.ready_total == 2

  // 6. Error rollback and panic rollback preserve committed state and release OwnerGuard.
  let assert Ok(rb_client) =
    kukuri_client.new_client(
      id: cid("c-rb"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      profile: kukuri_client.PublicClient,
      backchannel_logout_uri: None,
    )
  assert store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.insert_client(rb_client)
      Error(store.StorageFailure("abort_me"))
    })
    == Error(store.StorageFailure("abort_me"))
  let _ =
    exception.rescue(fn() {
      store.with_transaction(s, fn(e) { e }, fn(repos) {
        let assert Ok(Nil) = repos.insert_client(rb_client)
        panic as "boom"
      })
    })
  assert store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.get_client(cid("c-rb"))
    })
    == Ok(None)

  // 7. FK ON DELETE RESTRICT rejects orphan grant insertion; prior_successor_id has NO FK.
  let orphan_grant =
    make_grant("g-orphan", "sub-o", "c-nonexistent", "s-bcl-1", 1_700_000_000)
  let assert Error(store.Conflict(msg)) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      repos.insert_grant(orphan_grant)
    })
  assert string.contains(msg, "grants_client_id_fkey")

  let real_grant =
    make_grant("g-rev-audit", "sub-bcl", "c-bcl-1", "s-bcl-1", 1_700_000_000)
  let assert Ok(rev_rt) =
    refresh.from_stored(
      id: rtid("rt-audit-1"),
      grant_id: gid("g-rev-audit"),
      token_hash: c.refresh_token_hash("audit-secret"),
      issued_at: ts(1_700_000_000),
      idle_expires_at: ts(1_700_003_600),
      absolute_expires_at: ts(1_700_086_400),
      state: refresh.Revoked(
        revoked_at: ts(1_700_000_010),
        reason: refresh.RevokedByAdmin,
        prior_rotated_at: Some(ts(1_700_000_005)),
        prior_successor_id: Some(rtid("rt-deleted-long-ago")),
      ),
    )
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.insert_grant(real_grant)
      repos.insert_refresh_token(rev_rt)
    })

  // 8. All 7 ClaimValue variants round-trip exactly through PostgreSQL JSONB (Int vs Float & Null).
  let assert Ok(all_variants_mat) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("str_v", mikoshi_contracts.StringClaim("hello")),
        #("bool_v", mikoshi_contracts.BoolClaim(True)),
        #("int_v", mikoshi_contracts.IntClaim(42)),
        #("float_v", mikoshi_contracts.FloatClaim(42.0)),
        #("null_v", mikoshi_contracts.NullClaim),
        #(
          "list_v",
          mikoshi_contracts.ListClaim([
            mikoshi_contracts.StringClaim("member"),
            mikoshi_contracts.IntClaim(7),
          ]),
        ),
        #(
          "obj_v",
          mikoshi_contracts.ObjectClaim(
            dict.from_list([#("ratio", mikoshi_contracts.FloatClaim(3.14))]),
          ),
        ),
      ]),
    )
  let claim_flow_id = fid("f-claim-variants")
  let assert Ok(login_res) =
    mikoshi_contracts.new_external_login_result(
      auth_flow_id: claim_flow_id,
      subject: sub("sub-bcl"),
      authenticated_at: ts(1_700_000_000),
      amr: ["pwd"],
      acr: None,
      claim_material: all_variants_mat,
    )
  let claim_req =
    make_auth_request(
      cid("c-bcl-1"),
      cb_uri("https://app.example.com/cb"),
      [scope("openid")],
      [],
      "pkce-variants-0123456789abcdefghij-01234567",
    )
  let assert Ok(claim_flow) =
    kukuri_flow.from_stored(
      id: claim_flow_id,
      request: claim_req,
      created_at: ts(1_700_000_000),
      state: kukuri_flow.LoginCompletedPendingReturn(
        browser_cookie_hash: c.sha256_hash(<<"bc-variants":utf8>>),
        verifier_hash: c.sha256_hash(<<"ver-variants":utf8>>),
        verifier_expires_at: ts(1_700_000_300),
        login_result: login_res,
      ),
    )
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      repos.insert_flow(claim_flow)
    })
  let assert Ok(Some(loaded_claim_flow)) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.get_flow(claim_flow_id)
    })
  let assert kukuri_flow.LoginCompletedPendingReturn(
    login_result: loaded_login,
    ..,
  ) = kukuri_flow.flow_state(loaded_claim_flow)
  let loaded_claims =
    mikoshi_contracts.claim_material_claims(
      mikoshi_contracts.external_login_claim_material(loaded_login),
    )
  assert dict.get(loaded_claims, "str_v")
    == Ok(mikoshi_contracts.StringClaim("hello"))
  assert dict.get(loaded_claims, "bool_v")
    == Ok(mikoshi_contracts.BoolClaim(True))
  assert dict.get(loaded_claims, "int_v") == Ok(mikoshi_contracts.IntClaim(42))
  assert dict.get(loaded_claims, "float_v")
    == Ok(mikoshi_contracts.FloatClaim(42.0))
  assert dict.get(loaded_claims, "null_v") == Ok(mikoshi_contracts.NullClaim)
  assert dict.get(loaded_claims, "list_v")
    == Ok(
      mikoshi_contracts.ListClaim([
        mikoshi_contracts.StringClaim("member"),
        mikoshi_contracts.IntClaim(7),
      ]),
    )
  assert dict.get(loaded_claims, "obj_v")
    == Ok(
      mikoshi_contracts.ObjectClaim(
        dict.from_list([#("ratio", mikoshi_contracts.FloatClaim(3.14))]),
      ),
    )

  // 9. Repository contract edges, parity checks & COLLATE "C" ordering.
  // 9a. Schema migrate is idempotent.
  let assert Ok(Nil) = pg_schema.migrate(conn)

  // 9b. Previously committed client survived rollbacks & rev_rt round-trips prior_successor_id.
  let assert Ok(Nil) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Some(c_kept)) = repos.get_client(cid("c-contract"))
      assert kukuri_client.client_id(c_kept) == cid("c-contract")
      let assert Ok(Some(rt_loaded)) =
        repos.get_refresh_token(rtid("rt-audit-1"))
      let assert refresh.Revoked(prior_successor_id: Some(ps), ..) =
        refresh.refresh_token_state(rt_loaded)
      assert ps == rtid("rt-deleted-long-ago")
      Ok(Nil)
    })

  // 9c. save_consent upsert overwrites existing (subject, client_id) row.
  let assert Ok(consent1) =
    kukuri_grant_consent.new(
      subject: sub("sub-bcl"),
      client_id: cid("c-bcl-1"),
      issuer_resource: res_uri("https://id.example.com"),
      scopes: [scope("openid")],
      resources: [],
      granted_at: ts(1_700_000_000),
      expires_at: None,
    )
  let assert Ok(consent2) =
    kukuri_grant_consent.new(
      subject: sub("sub-bcl"),
      client_id: cid("c-bcl-1"),
      issuer_resource: res_uri("https://id.example.com"),
      scopes: [scope("openid"), scope("items:read")],
      resources: [res_uri("https://api.example.com")],
      granted_at: ts(1_700_000_000),
      expires_at: None,
    )
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.save_consent(consent1)
      let assert Ok(Nil) = repos.save_consent(consent2)
      let assert Ok(Some(loaded_consent)) =
        repos.get_consent(sub("sub-bcl"), cid("c-bcl-1"))
      assert list.length(kukuri_grant_consent.consent_permissions(
          loaded_consent,
        ))
        == 2
      Ok(Nil)
    })

  // 9d. init_keyring duplicate rejected & update_keyring deletes stale keys.
  let assert Ok(kp1) = c.generate_rsa_keypair()
  let assert Ok(kp2) = c.generate_rsa_keypair()
  let pub1 =
    kukuri_keyring.RsaPublicKey(n: kp1.public_key_n, e: kp1.public_key_e)
  let pub2 =
    kukuri_keyring.RsaPublicKey(n: kp2.public_key_n, e: kp2.public_key_e)
  let assert Ok(ring1) =
    kukuri_keyring.new(kid("kr-a"), pub1, ts(1_700_000_000))
  let assert Ok(ring2) =
    kukuri_keyring.new(kid("kr-b"), pub2, ts(1_700_000_010))
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.init_keyring(ring1)
      assert repos.init_keyring(ring1)
        == Error(store.Conflict("keyring_already_initialized"))
      let assert Ok(Nil) = repos.update_keyring(ring2)
      let assert Ok(Some(loaded_ring)) = repos.get_keyring()
      assert list.map(kukuri_keyring.to_records(loaded_ring), fn(r) { r.id })
        == [kid("kr-b")]
      Ok(Nil)
    })

  // 9e. Empty wrapped private key rejected identically in Postgres & memory stores; missing delete is Ok(Nil).
  let mem_s = memory_store.new_store()
  assert store.with_transaction(mem_s, fn(e) { e }, fn(repos) {
      repos.insert_private_key(kid("k-empty"), <<>>)
    })
    == Error(store.StorageFailure("empty_wrapped_private_key"))
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      assert repos.insert_private_key(kid("k-empty"), <<>>)
        == Error(store.StorageFailure("empty_wrapped_private_key"))
      repos.delete_private_key(kid("k-never-existed"))
    })

  // 9f. Empty list and in-batch dedup guards.
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.enqueue_bcl_jobs([])
      let assert Ok(Nil) = repos.enqueue_bcl_jobs([job2, job2])
      assert repos.list_refresh_tokens_by_grants([]) == Ok([])
      assert repos.list_expired_active_sessions(ts(1_700_000_000), 0) == Ok([])
      Ok(Nil)
    })
  assert kagura.new_positive_limit(0) == Error(kagura.InvalidPositiveLimit(0))

  // 9g. Deterministic COLLATE "C" ordering ("s-B" precedes "s-a").
  insert_minimal_client_and_session(
    s,
    c,
    "c-bcl-1",
    "s-a",
    "sub-order",
    1_700_000_000,
    [],
  )
  insert_minimal_client_and_session(
    s,
    c,
    "c-bcl-1",
    "s-B",
    "sub-order",
    1_700_000_000,
    [],
  )
  let assert Ok(ordered_sessions) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.list_sessions_by_subject(sub("sub-order"))
    })
  assert list.map(ordered_sessions, fn(sess) {
      mikoshi_kernel.session_id_to_string(kukuri_session.session_id(sess))
    })
    == ["s-B", "s-a"]
}

// ---------------------------------------------------------------------------
// Test 3: Concurrent refresh rotation + FOR UPDATE SKIP LOCKED workers
// ---------------------------------------------------------------------------

pub fn pg_concurrent_refresh_and_skip_locked_workers_test() {
  let conn = start_pg_pool("concurrency", 6)
  let #(deps, _clock, c) =
    make_pg_deps(
      conn,
      1_700_000_000,
      id_token_claims.default_oidc_id_token_claims(),
    )

  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("k-conc"))
  let api = res_uri("https://api.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let assert Ok(#(_client, issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("conc-app"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let raw_secret = issued.raw_secret

  let pkce = "pkce-conc-0123456789abcdefghijkl-0123456789"
  let req = make_auth_request(cid("conc-app"), cb, scopes, [api], pkce)
  let assert Ok(par) = authorize_service.submit_par(deps, req, Some(raw_secret))
  let assert Ok(start) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("conc-app"),
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      start.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("user-conc"),
        authenticated_at: deps.clock.now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret)) =
    authorize_service.verify_login_callback(
      deps,
      start.browser_cookie,
      login.verifier,
      None,
    )
  let assert Ok(code) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start.browser_cookie,
      ret.session_cookie,
      case ret.consent_csrf_token {
        Some(t) -> t
        None -> panic as "expected csrf"
      },
    )
  let assert Ok(tok) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code.code),
      pkce_verifier: pkce,
      client_id: cid("conc-app"),
      redirect_uri: cb,
      raw_client_secret: Some(raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt1) = tok.refresh_token
  let raw_rt1 = credential.refresh_token_to_string(rt1)

  // 1. Six concurrent refresh calls on rt1: all succeed and return the exact same successor rt2.
  let refresh_ready = process.new_subject()
  let results_box = process.new_subject()
  list.each([1, 2, 3, 4, 5, 6], fn(_) {
    let _ =
      process.spawn(fn() {
        let my_go = process.new_subject()
        process.send(refresh_ready, my_go)
        let assert Ok(Nil) = process.receive(my_go, within: 5000)
        let res =
          token_service.exchange_refresh_token(
            deps: deps,
            raw_refresh_token: raw_rt1,
            client_id: cid("conc-app"),
            raw_client_secret: Some(raw_secret),
            requested_scopes: None,
            requested_resources: None,
            requested_aud: None,
          )
          |> result.map(fn(r) {
            option.map(r.refresh_token, credential.refresh_token_to_string)
          })
        process.send(results_box, res)
      })
  })
  let refresh_gates =
    list.map([1, 2, 3, 4, 5, 6], fn(_) {
      let assert Ok(go) = process.receive(refresh_ready, within: 5000)
      go
    })
  list.each(refresh_gates, fn(go) { process.send(go, Nil) })
  let rt_results =
    list.map([1, 2, 3, 4, 5, 6], fn(_) {
      let assert Ok(res) = process.receive(results_box, within: 10_000)
      let assert Ok(Some(rt_str)) = res
      rt_str
    })
  assert list.length(list.unique(rt_results)) == 1

  // 2. Concurrent claim_due_bcl_jobs with SKIP LOCKED yields disjoint, duplicate-free claims.
  let bcl_jobs =
    list.map([1, 2, 3, 4, 5, 6], fn(i) {
      let s_id = "s-skip-" <> int.to_string(i)
      insert_minimal_client_and_session(
        deps.store,
        c,
        "conc-app",
        s_id,
        "user-skip-" <> int.to_string(i),
        1_700_000_000,
        [],
      )
      let assert Ok(oidc_sid) = kukuri_session.new_oidc_sid("oidc-" <> s_id)
      kukuri_session.BackChannelLogoutJob(
        session_id: sid(s_id),
        oidc_sid: oidc_sid,
        subject: sub("user-skip-" <> int.to_string(i)),
        client_id: cid("conc-app"),
        logout_uri: bcl_uri("https://app.example.com/bcl"),
        triggered_at: ts(1_700_000_000),
        reason: kukuri_session.AdminRevoked,
      )
    })
  let assert Ok(Nil) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.enqueue_bcl_jobs(bcl_jobs)
    })
  let kb = kagura_pg.new_backend(conn)
  let claim_ready = process.new_subject()
  let claim_box = process.new_subject()
  list.each([1, 2, 3], fn(_) {
    let _ =
      process.spawn(fn() {
        let my_go = process.new_subject()
        process.send(claim_ready, my_go)
        let assert Ok(Nil) = process.receive(my_go, within: 5000)
        let claimed = claim_pg_bcl_envelopes(kb, ts(1_700_000_000), 60, 2)
        process.send(
          claim_box,
          list.map(claimed, fn(env) {
            mikoshi_kernel.session_id_to_string(
              decode_pg_bcl_job(env).session_id,
            )
          }),
        )
      })
  })
  let claim_gates =
    list.map([1, 2, 3], fn(_) {
      let assert Ok(go) = process.receive(claim_ready, within: 5000)
      go
    })
  list.each(claim_gates, fn(go) { process.send(go, Nil) })
  let all_claimed =
    list.flat_map([1, 2, 3], fn(_) {
      let assert Ok(ids) = process.receive(claim_box, within: 10_000)
      ids
    })
  assert list.length(all_claimed) == 6
  assert list.length(list.unique(all_claimed)) == 6
}

// ---------------------------------------------------------------------------
// Test 4: Real PostgreSQL 40P01 deadlock & 40001 serialization retry
// ---------------------------------------------------------------------------

pub fn pg_deadlock_40p01_and_serialization_40001_retry_test() {
  let conn = start_pg_pool("retry", 3)
  let c = adapter.default_crypto()
  let retrying_store = pg_store.new_store(conn)
  let no_retry_store = pg_store.new_store_with_retry_limit(conn, 0)

  insert_minimal_client_and_session(
    retrying_store,
    c,
    "c-dl",
    "s-dl-a",
    "u-dl",
    1_700_000_000,
    [],
  )
  insert_minimal_client_and_session(
    retrying_store,
    c,
    "c-dl",
    "s-dl-b",
    "u-dl",
    1_700_000_000,
    [],
  )

  // 1a. Force a real 40P01 deadlock via opposite-order FOR UPDATE locks; retry store succeeds.
  let ready_dl = process.new_subject()
  let done_dl = process.new_subject()
  let spawn_retrying_worker = fn(first_sid: String, second_sid: String) {
    let _ =
      process.spawn(fn() {
        let attempt_box = process.new_subject()
        let my_go = process.new_subject()
        let res =
          store.with_transaction(retrying_store, fn(e) { e }, fn(repos) {
            let attempt = case process.receive(attempt_box, within: 0) {
              Ok(n) -> n + 1
              Error(Nil) -> 1
            }
            process.send(attempt_box, attempt)
            use first <- result.try(repos.get_session(sid(first_sid)))
            assert option.is_some(first)
            case attempt == 1 {
              True -> {
                process.send(ready_dl, my_go)
                let assert Ok(Nil) = process.receive(my_go, within: 5000)
                Nil
              }
              False -> Nil
            }
            use second <- result.try(repos.get_session(sid(second_sid)))
            assert option.is_some(second)
            Ok(Nil)
          })
        let final_attempts = case process.receive(attempt_box, within: 0) {
          Ok(n) -> n
          Error(Nil) -> 0
        }
        process.send(done_dl, #(final_attempts, res))
      })
    Nil
  }
  spawn_retrying_worker("s-dl-a", "s-dl-b")
  spawn_retrying_worker("s-dl-b", "s-dl-a")
  let assert Ok(go_dl_1) = process.receive(ready_dl, within: 5000)
  let assert Ok(go_dl_2) = process.receive(ready_dl, within: 5000)
  process.send(go_dl_1, Nil)
  process.send(go_dl_2, Nil)
  let assert Ok(#(att1, Ok(Nil))) = process.receive(done_dl, within: 10_000)
  let assert Ok(#(att2, Ok(Nil))) = process.receive(done_dl, within: 10_000)
  assert att1 + att2 >= 3

  // 1b. With retry_limit = 0, a real 40P01 deadlock surfaces as Retryable("deadlock_detected").
  let nr_ready = process.new_subject()
  let nr_done = process.new_subject()
  let spawn_no_retry_worker = fn(first_sid: String, second_sid: String) {
    let _ =
      process.spawn(fn() {
        let my_go = process.new_subject()
        let res =
          store.with_transaction(no_retry_store, fn(e) { e }, fn(repos) {
            use first <- result.try(repos.get_session(sid(first_sid)))
            assert option.is_some(first)
            process.send(nr_ready, my_go)
            let assert Ok(Nil) = process.receive(my_go, within: 5000)
            use second <- result.try(repos.get_session(sid(second_sid)))
            assert option.is_some(second)
            Ok(Nil)
          })
        process.send(nr_done, res)
      })
    Nil
  }
  spawn_no_retry_worker("s-dl-a", "s-dl-b")
  spawn_no_retry_worker("s-dl-b", "s-dl-a")
  let assert Ok(go_nr_1) = process.receive(nr_ready, within: 5000)
  let assert Ok(go_nr_2) = process.receive(nr_ready, within: 5000)
  process.send(go_nr_1, Nil)
  process.send(go_nr_2, Nil)
  let assert Ok(nr1) = process.receive(nr_done, within: 10_000)
  let assert Ok(nr2) = process.receive(nr_done, within: 10_000)
  assert {
      nr1 == Ok(Nil) && nr2 == Error(store.Retryable("deadlock_detected"))
    }
    || { nr2 == Ok(Nil) && nr1 == Error(store.Retryable("deadlock_detected")) }

  // 2. Real 40001 serialization_failure exercised directly through pg_store using a REPEATABLE READ pool.
  let rr_pool_name = process.new_name("mikoshi_pg_test_rr_40001")
  let assert Ok(rr_base_cfg) =
    pg_store.config_from_url(rr_pool_name, test_database_url(), 2)
  let rr_cfg =
    pog.connection_parameter(
      rr_base_cfg,
      name: "default_transaction_isolation",
      value: "repeatable read",
    )
  let rr_ready_box = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let started = pog.start(rr_cfg)
      process.send(rr_ready_box, started)
      process.sleep_forever()
    })
  let assert Ok(Ok(rr_started)) = process.receive(rr_ready_box, within: 5000)
  let rr_conn = rr_started.data
  let assert Ok(Nil) = pg_store.wait_until_ready(rr_conn, 5000)
  let rr_retrying_store = pg_store.new_store(rr_conn)
  let rr_no_retry_store = pg_store.new_store_with_retry_limit(rr_conn, 0)

  let make_40001_client = fn(extra_scope: option.Option(String)) {
    let scopes = case extra_scope {
      Some(s_name) -> [scope("openid"), scope(s_name)]
      None -> [scope("openid")]
    }
    let assert Ok(cl) =
      kukuri_client.new_client(
        id: cid("c-40001"),
        redirect_uris: [cb_uri("https://app.example.com/cb")],
        allowed_scopes: scopes,
        allowed_resources: [res_uri("https://api.example.com")],
        profile: kukuri_client.PublicClient,
        backchannel_logout_uri: None,
      )
    cl
  }
  let assert Ok(Nil) =
    store.with_transaction(retrying_store, fn(e) { e }, fn(repos) {
      repos.insert_client(make_40001_client(None))
    })

  // 2a. With retry_limit = 0, real 40001 surfaces as Retryable("serialization_failure").
  let ready_rr1 = process.new_subject()
  let done_rr1 = process.new_subject()
  let _ =
    process.spawn(fn() {
      let my_go = process.new_subject()
      let res =
        store.with_transaction(rr_no_retry_store, fn(e) { e }, fn(repos) {
          use c0 <- result.try(repos.get_client(cid("c-40001")))
          assert option.is_some(c0)
          process.send(ready_rr1, my_go)
          let assert Ok(Nil) = process.receive(my_go, within: 5000)
          repos.update_client(make_40001_client(Some("profile")))
        })
      process.send(done_rr1, res)
    })
  let assert Ok(go1) = process.receive(ready_rr1, within: 5000)
  let assert Ok(Nil) =
    store.with_transaction(retrying_store, fn(e) { e }, fn(repos) {
      repos.update_client(make_40001_client(Some("email")))
    })
  process.send(go1, Nil)
  assert process.receive(done_rr1, within: 10_000)
    == Ok(Error(store.Retryable("serialization_failure")))

  // 2b. With retrying store, real 40001 automatically retries and persists attempt 2.
  let ready_rr2 = process.new_subject()
  let done_rr2 = process.new_subject()
  let _ =
    process.spawn(fn() {
      let attempt_box = process.new_subject()
      let my_go = process.new_subject()
      let res =
        store.with_transaction(rr_retrying_store, fn(e) { e }, fn(repos) {
          let attempt = case process.receive(attempt_box, within: 0) {
            Ok(n) -> n + 1
            Error(Nil) -> 1
          }
          process.send(attempt_box, attempt)
          use c0 <- result.try(repos.get_client(cid("c-40001")))
          assert option.is_some(c0)
          case attempt == 1 {
            True -> {
              process.send(ready_rr2, my_go)
              let assert Ok(Nil) = process.receive(my_go, within: 5000)
              Nil
            }
            False -> Nil
          }
          repos.update_client(make_40001_client(Some("phone")))
        })
      let final_attempts = case process.receive(attempt_box, within: 0) {
        Ok(n) -> n
        Error(Nil) -> 0
      }
      process.send(done_rr2, #(final_attempts, res))
    })
  let assert Ok(go2) = process.receive(ready_rr2, within: 5000)
  let assert Ok(Nil) =
    store.with_transaction(retrying_store, fn(e) { e }, fn(repos) {
      repos.update_client(make_40001_client(Some("address")))
    })
  process.send(go2, Nil)
  assert process.receive(done_rr2, within: 10_000) == Ok(#(2, Ok(Nil)))
  let assert Ok(Some(after_2b)) =
    store.with_read_transaction(retrying_store, fn(e) { e }, fn(repos) {
      repos.get_client(cid("c-40001"))
    })
  assert list.contains(
    kukuri_client.client_allowed_scopes(after_2b),
    scope("phone"),
  )

  // 2c. Swallowing a 40001 error and returning Ok(Nil) still triggers retry instead of silent rollback.
  let ready_rr3 = process.new_subject()
  let done_rr3 = process.new_subject()
  let _ =
    process.spawn(fn() {
      let attempt_box = process.new_subject()
      let my_go = process.new_subject()
      let res =
        store.with_transaction(rr_retrying_store, fn(e) { e }, fn(repos) {
          let attempt = case process.receive(attempt_box, within: 0) {
            Ok(n) -> n + 1
            Error(Nil) -> 1
          }
          process.send(attempt_box, attempt)
          use c0 <- result.try(repos.get_client(cid("c-40001")))
          assert option.is_some(c0)
          case attempt == 1 {
            True -> {
              process.send(ready_rr3, my_go)
              let assert Ok(Nil) = process.receive(my_go, within: 5000)
              Nil
            }
            False -> Nil
          }
          let _ = repos.update_client(make_40001_client(Some("items:write")))
          Ok(Nil)
        })
      let final_attempts = case process.receive(attempt_box, within: 0) {
        Ok(n) -> n
        Error(Nil) -> 0
      }
      process.send(done_rr3, #(final_attempts, res))
    })
  let assert Ok(go3) = process.receive(ready_rr3, within: 5000)
  let assert Ok(Nil) =
    store.with_transaction(retrying_store, fn(e) { e }, fn(repos) {
      repos.update_client(make_40001_client(Some("items:read")))
    })
  process.send(go3, Nil)
  assert process.receive(done_rr3, within: 10_000) == Ok(#(2, Ok(Nil)))
  let assert Ok(Some(after_2c)) =
    store.with_read_transaction(retrying_store, fn(e) { e }, fn(repos) {
      repos.get_client(cid("c-40001"))
    })
  assert list.contains(
    kukuri_client.client_allowed_scopes(after_2c),
    scope("items:write"),
  )
}

// ---------------------------------------------------------------------------
// Test 5: 6-step purge_expired FK safety, successor closure & salt scrubbing
// ---------------------------------------------------------------------------

pub fn pg_purge_expired_fk_safety_closure_and_salt_scrub_test() {
  let conn = start_pg_pool("purge", 2)
  let s = pg_store.new_store(conn)
  let c = adapter.default_crypto()
  let api = res_uri("https://api.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let assert Ok(pkce) =
    kukuri_flow.new_pkce_s256_challenge(
      adapter.base64url_encode(adapter.sha256_bytes(<<"pkce-purge":utf8>>)),
    )

  // Setup client and sessions.
  insert_minimal_client_and_session(
    s,
    c,
    "c-purge",
    "s-active-grant",
    "u-p",
    1000,
    [],
  )
  insert_minimal_client_and_session(
    s,
    c,
    "c-purge",
    "s-expired-targetless",
    "u-p",
    1000,
    [],
  )
  insert_minimal_client_and_session(
    s,
    c,
    "c-purge",
    "s-expired-with-bcl",
    "u-p",
    1000,
    [
      kukuri_session.BackChannelLogoutTarget(
        client_id: cid("c-purge"),
        logout_uri: bcl_uri("https://app.example.com/bcl"),
      ),
    ],
  )
  insert_minimal_client_and_session(
    s,
    c,
    "c-purge",
    "s-old-chain",
    "u-p",
    1000,
    [],
  )

  // Terminated sessions: <= cutoff deleted, > cutoff kept.
  let assert Ok(oidc_term_del) = kukuri_session.new_oidc_sid("oidc-s-term-del")
  let assert Ok(s_term_del) =
    kukuri_session.from_stored(
      id: sid("s-term-del"),
      oidc_sid: oidc_term_del,
      subject: sub("u-p"),
      cookie_hash: c.sha256_hash(<<"cookie-term-del":utf8>>),
      authenticated_at: ts(1000),
      amr: ["pwd"],
      acr: None,
      created_at: ts(1000),
      last_seen_at: ts(1000),
      idle_timeout_seconds: 3600,
      absolute_timeout_seconds: 86_400,
      status: kukuri_session.Terminated(
        terminated_at: ts(2000),
        reason: kukuri_session.UserLogout,
      ),
      bcl_targets: [],
    )
  let assert Ok(oidc_term_keep) =
    kukuri_session.new_oidc_sid("oidc-s-term-keep")
  let assert Ok(s_term_keep) =
    kukuri_session.from_stored(
      id: sid("s-term-keep"),
      oidc_sid: oidc_term_keep,
      subject: sub("u-p"),
      cookie_hash: c.sha256_hash(<<"cookie-term-keep":utf8>>),
      authenticated_at: ts(1000),
      amr: ["pwd"],
      acr: None,
      created_at: ts(1000),
      last_seen_at: ts(1000),
      idle_timeout_seconds: 3600,
      absolute_timeout_seconds: 86_400,
      status: kukuri_session.Terminated(
        terminated_at: ts(6000),
        reason: kukuri_session.UserLogout,
      ),
      bcl_targets: [],
    )

  // Active grant with old CodeConsumed tombstone (must survive per R-29).
  let active_grant =
    make_grant("g-active-keep", "u-p", "c-purge", "s-active-grant", 1000)
  let req =
    kukuri_flow.AuthorizationRequest(
      client_id: cid("c-purge"),
      redirect_uri: cb,
      scopes: [scope("openid"), scope("items:read")],
      resources: [api],
      state: None,
      nonce: None,
      pkce_challenge: pkce,
    )
  let assert Ok(tombstone) =
    kukuri_flow.from_stored(
      id: fid("f-tombstone-keep"),
      request: req,
      created_at: ts(1000),
      state: kukuri_flow.FlowTerminated(
        terminated_at: ts(1010),
        reason: kukuri_flow.CodeConsumed(
          code_hash: c.sha256_hash(<<"code-keep":utf8>>),
          grant_id: gid("g-active-keep"),
        ),
      ),
    )
  // CodeConsumed tombstone on revoked grant g-old-del (both must be deleted).
  let assert Ok(tombstone_revoked) =
    kukuri_flow.from_stored(
      id: fid("f-tombstone-revoked-del"),
      request: req,
      created_at: ts(1000),
      state: kukuri_flow.FlowTerminated(
        terminated_at: ts(1060),
        reason: kukuri_flow.CodeConsumed(
          code_hash: c.sha256_hash(<<"code-rev-del":utf8>>),
          grant_id: gid("g-old-del"),
        ),
      ),
    )
  let assert Ok(expired_flow) =
    kukuri_flow.from_stored(
      id: fid("f-expired-del"),
      request: req,
      created_at: ts(1000),
      state: kukuri_flow.ParStaged(
        request_uri_hash: c.sha256_hash(<<"par-del":utf8>>),
        expires_at: ts(1050),
      ),
    )

  // Active grant refresh chain: rt_root (kept, rotated at 1_100) -> rt_leaf_old (abs_exp 1_200, MUST stay via recursive closure!).
  let assert Ok(rt_leaf_keep) =
    refresh.from_stored(
      id: rtid("rt-leaf-keep"),
      grant_id: gid("g-active-keep"),
      token_hash: c.refresh_token_hash("leaf-keep"),
      issued_at: ts(1100),
      idle_expires_at: ts(1150),
      absolute_expires_at: ts(1200),
      state: refresh.Unused,
    )
  let assert Ok(rt_root_keep) =
    refresh.from_stored(
      id: rtid("rt-root-keep"),
      grant_id: gid("g-active-keep"),
      token_hash: c.refresh_token_hash("root-keep"),
      issued_at: ts(1000),
      idle_expires_at: ts(2000),
      absolute_expires_at: ts(10_000),
      state: refresh.Rotated(
        rotated_at: ts(1100),
        successor_id: rtid("rt-leaf-keep"),
        rotation_salt: Some(<<1:256>>),
        requested_scopes: [scope("openid"), scope("items:read")],
        requested_resources: [api],
        resolved_aud: api,
      ),
    )

  // 60s vs 61s rotation_salt scrubbing boundary at cutoff = 5_000.
  let assert Ok(rt_b60_leaf) =
    refresh.from_stored(
      id: rtid("rt-b60-leaf"),
      grant_id: gid("g-active-keep"),
      token_hash: c.refresh_token_hash("b60-leaf"),
      issued_at: ts(4940),
      idle_expires_at: ts(9000),
      absolute_expires_at: ts(10_000),
      state: refresh.Unused,
    )
  let assert Ok(rt_b60_keep) =
    refresh.from_stored(
      id: rtid("rt-b60-keep"),
      grant_id: gid("g-active-keep"),
      token_hash: c.refresh_token_hash("b60-keep"),
      issued_at: ts(1000),
      idle_expires_at: ts(9000),
      absolute_expires_at: ts(10_000),
      state: refresh.Rotated(
        rotated_at: ts(4940),
        successor_id: rtid("rt-b60-leaf"),
        rotation_salt: Some(<<2:256>>),
        requested_scopes: [scope("openid"), scope("items:read")],
        requested_resources: [api],
        resolved_aud: api,
      ),
    )
  let assert Ok(rt_b61_leaf) =
    refresh.from_stored(
      id: rtid("rt-b61-leaf"),
      grant_id: gid("g-active-keep"),
      token_hash: c.refresh_token_hash("b61-leaf"),
      issued_at: ts(4939),
      idle_expires_at: ts(9000),
      absolute_expires_at: ts(10_000),
      state: refresh.Unused,
    )
  let assert Ok(rt_b61_scrub) =
    refresh.from_stored(
      id: rtid("rt-b61-scrub"),
      grant_id: gid("g-active-keep"),
      token_hash: c.refresh_token_hash("b61-scrub"),
      issued_at: ts(1000),
      idle_expires_at: ts(9000),
      absolute_expires_at: ts(10_000),
      state: refresh.Rotated(
        rotated_at: ts(4939),
        successor_id: rtid("rt-b61-leaf"),
        rotation_salt: Some(<<3:256>>),
        requested_scopes: [scope("openid"), scope("items:read")],
        requested_resources: [api],
        resolved_aud: api,
      ),
    )

  // Revoked grant with 2-hop expired rotated chain (deleted predecessor/referencer-first).
  let old_grant_raw =
    make_grant("g-old-del", "u-p", "c-purge", "s-old-chain", 1000)
  let assert Ok(old_grant_pending) =
    grant.revoke(old_grant_raw, ts(1050), grant.AdminRevoked)
  let assert Ok(#(old_grant, _)) =
    grant.fulfill_revocation(
      old_grant_pending,
      persist_grant: fn(_) { Ok(Nil) },
      revoke_refresh_tokens: fn(_, _) { Ok(Nil) },
    )
  let assert Ok(old_rt2) =
    refresh.from_stored(
      id: rtid("rt-old-2"),
      grant_id: gid("g-old-del"),
      token_hash: c.refresh_token_hash("old-2"),
      issued_at: ts(1020),
      idle_expires_at: ts(1100),
      absolute_expires_at: ts(1200),
      state: refresh.Unused,
    )
  let assert Ok(old_rt1) =
    refresh.from_stored(
      id: rtid("rt-old-1"),
      grant_id: gid("g-old-del"),
      token_hash: c.refresh_token_hash("old-1"),
      issued_at: ts(1000),
      idle_expires_at: ts(1100),
      absolute_expires_at: ts(1200),
      state: refresh.Rotated(
        rotated_at: ts(1020),
        successor_id: rtid("rt-old-2"),
        rotation_salt: None,
        requested_scopes: [scope("openid"), scope("items:read")],
        requested_resources: [api],
        resolved_aud: api,
      ),
    )

  // Delivered BCL job ready to purge.
  let assert Ok(oidc_bcl) = kukuri_session.new_oidc_sid("oidc-s-old-chain")
  let bcl_job =
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("s-old-chain"),
      oidc_sid: oidc_bcl,
      subject: sub("u-p"),
      client_id: cid("c-purge"),
      logout_uri: bcl_uri("https://app.example.com/bcl"),
      triggered_at: ts(1000),
      reason: kukuri_session.AdminRevoked,
    )

  // Expired consent ready to purge.
  let assert Ok(exp_consent) =
    kukuri_grant_consent.new(
      subject: sub("u-p"),
      client_id: cid("c-purge"),
      issuer_resource: res_uri("https://id.example.com"),
      scopes: [scope("openid")],
      resources: [],
      granted_at: ts(1000),
      expires_at: Some(ts(1200)),
    )

  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.insert_session(s_term_del)
      let assert Ok(Nil) = repos.insert_session(s_term_keep)
      let assert Ok(Nil) = repos.insert_grant(active_grant)
      let assert Ok(Nil) = repos.insert_grant(old_grant)
      let assert Ok(Nil) = repos.insert_flow(tombstone)
      let assert Ok(Nil) = repos.insert_flow(tombstone_revoked)
      let assert Ok(Nil) = repos.insert_flow(expired_flow)
      let assert Ok(Nil) = repos.insert_refresh_token(rt_leaf_keep)
      let assert Ok(Nil) = repos.insert_refresh_token(rt_root_keep)
      let assert Ok(Nil) = repos.insert_refresh_token(rt_b60_leaf)
      let assert Ok(Nil) = repos.insert_refresh_token(rt_b60_keep)
      let assert Ok(Nil) = repos.insert_refresh_token(rt_b61_leaf)
      let assert Ok(Nil) = repos.insert_refresh_token(rt_b61_scrub)
      let assert Ok(Nil) = repos.insert_refresh_token(old_rt2)
      let assert Ok(Nil) = repos.insert_refresh_token(old_rt1)
      let assert Ok(Nil) = repos.enqueue_bcl_jobs([bcl_job])
      repos.save_consent(exp_consent)
    })

  let kb_purge = kagura_pg.new_backend(conn)
  let assert [bcl_env] = claim_pg_bcl_envelopes(kb_purge, ts(1000), 60, 10)
  let assert Ok(backend.Applied) =
    kb_purge.resolve(backend.plan_handler_resolution(
      bcl_env.lease,
      kagura.Delivered,
      backend.default_backoff_policy(),
      ts(1050),
      0,
    ))

  // Purge at cutoff = 5_000 (past 1_100 + 60s max grace, past 1_000 + 3_600s idle timeout).
  let assert Ok(stats) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      repos.purge_expired(ts(5000))
    })
  assert stats.bcl_jobs_deleted == 0
  let assert Ok(purge_lim) = kagura.new_positive_limit(100)
  let assert Ok(backend.PurgeCompleted(k_purge)) =
    kb_purge.purge_chunk(bcl_topic.topic_name(), ts(5000), ts(5000), purge_lim)
  assert k_purge.finished_jobs_deleted == 1
  assert stats.refresh_tokens_deleted == 2
  assert stats.flows_deleted == 2
  assert stats.grants_deleted == 1
  // s-expired-targetless, s-old-chain, and s-term-del deleted; s-active-grant and s-term-keep kept.
  assert stats.sessions_deleted >= 3
  assert stats.consents_deleted == 1

  // Verify surviving rows, deleted rows, and 60s/61s rotation_salt scrubbing boundary.
  let assert Ok(Nil) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Some(_)) = repos.get_flow(fid("f-tombstone-keep"))
      let assert Ok(None) = repos.get_flow(fid("f-tombstone-revoked-del"))
      let assert Ok(None) = repos.get_flow(fid("f-expired-del"))
      let assert Ok(Some(_)) = repos.get_grant(gid("g-active-keep"))
      let assert Ok(None) = repos.get_grant(gid("g-old-del"))
      let assert Ok(Some(_)) = repos.get_refresh_token(rtid("rt-leaf-keep"))
      let assert Ok(Some(root)) = repos.get_refresh_token(rtid("rt-root-keep"))
      let assert refresh.Rotated(rotation_salt: None, ..) =
        refresh.refresh_token_state(root)
      let assert Ok(Some(b60)) = repos.get_refresh_token(rtid("rt-b60-keep"))
      let assert refresh.Rotated(rotation_salt: Some(s60), ..) =
        refresh.refresh_token_state(b60)
      assert s60 == <<2:256>>
      let assert Ok(Some(b61)) = repos.get_refresh_token(rtid("rt-b61-scrub"))
      let assert refresh.Rotated(rotation_salt: None, ..) =
        refresh.refresh_token_state(b61)
      let assert Ok(None) = repos.get_refresh_token(rtid("rt-old-1"))
      let assert Ok(None) = repos.get_refresh_token(rtid("rt-old-2"))
      let assert Ok(Some(_)) = repos.get_session(sid("s-expired-with-bcl"))
      let assert Ok(None) = repos.get_session(sid("s-expired-targetless"))
      let assert Ok(None) = repos.get_session(sid("s-term-del"))
      let assert Ok(Some(_)) = repos.get_session(sid("s-term-keep"))
      let assert Ok(None) = repos.get_consent(sub("u-p"), cid("c-purge"))
      Ok(Nil)
    })
}

pub fn stage6d_pre_http_completion_postgres_test() {
  let conn = start_pg_pool("stage6d", 2)
  let s = pg_store.new_store(conn)
  let api = res_uri("https://api.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let di_claims =
    id_token_claims.oidc_id_token_claims_with_user_loader(fn(_) {
      Ok(empty_mat)
    })
  let #(deps, clock, _c) = make_pg_deps(conn, 1_700_000_000, di_claims)

  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("pg-k6d-1"))
  let assert Ok(#(_client, issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("pg-conf-6d"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: Some(bcl_uri("https://app.example.com/bcl")),
      initial_secret_id: "s1",
    )
  assert string.starts_with(issued.raw_secret, "kcs1.")

  // Initial login at t=1_700_000_000.
  let pkce1 = "pkce-pg-6d-1-0123456789abcdef0123456789ABCD"
  let req1 = make_auth_request(cid("pg-conf-6d"), cb, scopes, [api], pkce1)
  let assert Ok(par1) =
    authorize_service.submit_par(deps, req1, Some(issued.raw_secret))
  let assert Ok(start1) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("pg-conf-6d"),
      credential.par_request_uri_to_string(par1.request_uri),
      None,
    )
  let assert Ok(login1) =
    authorize_service.complete_external_login(
      deps,
      par1.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("pg-user-6d"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: Some("urn:mikoshi:aal1"),
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret1)) =
    authorize_service.verify_login_callback(
      deps,
      start1.browser_cookie,
      login1.verifier,
      None,
    )
  let assert Some(csrf1) = ret1.consent_csrf_token
  let assert Ok(types.AuthorizationCodeResult(code: code1, ..)) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start1.browser_cookie,
      ret1.session_cookie,
      csrf1,
    )
  let assert Ok(tokens1) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code1),
      pkce_verifier: pkce1,
      client_id: cid("pg-conf-6d"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt1) = tokens1.refresh_token
  let session_cookie_str =
    credential.session_cookie_to_string(ret1.session_cookie)

  // Re-authentication reusing the existing session persists authenticated_at > created_at in PG18.
  let _ = fake_clock.advance_seconds(clock, 180)
  let pkce2 = "pkce-pg-6d-2-0123456789abcdef0123456789ABCD"
  let req2 = make_auth_request(cid("pg-conf-6d"), cb, scopes, [api], pkce2)
  let assert Ok(par2) =
    authorize_service.submit_par(deps, req2, Some(issued.raw_secret))
  let assert Ok(start2) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("pg-conf-6d"),
      credential.par_request_uri_to_string(par2.request_uri),
      None,
    )
  let assert Ok(login2) =
    authorize_service.complete_external_login(
      deps,
      par2.auth_flow_id,
      authn.TrustedDirectLogin(
        subject: sub("pg-user-6d"),
        authenticated_at: ts(1_700_000_175),
        amr: ["pwd", "hwk"],
        acr: Some("urn:mikoshi:aal2"),
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret2)) =
    authorize_service.verify_login_callback(
      deps,
      start2.browser_cookie,
      login2.verifier,
      Some(ret1.session_cookie),
    )
  assert ret2.session_id == ret1.session_id
  let assert Ok(Some(reauth_sess)) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.get_session(ret1.session_id)
    })
  assert kukuri_session.session_authenticated_at(reauth_sess)
    == ts(1_700_000_175)
  assert kukuri_session.session_amr(reauth_sess) == ["pwd", "hwk"]
  assert kukuri_session.session_acr(reauth_sess) == Some("urn:mikoshi:aal2")
  let assert Ok(types.AuthorizationCodeResult(code: code2, ..)) =
    authorize_service.issue_code_with_skipped_consent(
      deps,
      start2.browser_cookie,
      ret1.session_cookie,
    )
  let assert Ok(tokens2) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code2),
      pkce_verifier: pkce2,
      client_id: cid("pg-conf-6d"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(rt2) = tokens2.refresh_token

  // 3b. Subsequent SSO flow (Flow 3) reads PG18-hydrated re-authenticated Session claims into ID Token.
  let pkce3 = "pkce-pg-6d-3-0123456789abcdef0123456789ABCD"
  let req3 = make_auth_request(cid("pg-conf-6d"), cb, scopes, [api], pkce3)
  let assert Ok(par3) =
    authorize_service.submit_par(deps, req3, Some(issued.raw_secret))
  let assert Ok(start3) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("pg-conf-6d"),
      credential.par_request_uri_to_string(par3.request_uri),
      Some(ret1.session_cookie),
    )
  let assert types.ProceedWithActiveSession(
    next_step: kukuri_flow.SkipConsentReadyToIssueCode,
    ..,
  ) = start3.step
  let assert Ok(types.AuthorizationCodeResult(code: code3, ..)) =
    authorize_service.issue_code_with_skipped_consent(
      deps,
      start3.browser_cookie,
      ret1.session_cookie,
    )
  let assert Ok(tokens3) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code3),
      pkce_verifier: pkce3,
      client_id: cid("pg-conf-6d"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(id_tok3) = tokens3.id_token
  assert decode_jws_int_claim(id_tok3, "auth_time") == Ok(Some(1_700_000_175))
  assert decode_jws_string_list_claim(id_tok3, "amr")
    == Ok(Some(["pwd", "hwk"]))
  assert decode_jws_string_claim(id_tok3, "acr") == Ok(Some("urn:mikoshi:aal2"))

  // Register a second confidential client for cross-client revoke_token test.
  let assert Ok(#(_client2, issued2)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("pg-conf-6d-2"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )

  // Cross-client & forged-secret revoke_token return Ok(Nil) without revoking rt1 in PG18.
  let gid1 = credential.refresh_token_grant_id(rt1)
  let rtid1 = credential.refresh_token_id(rt1)
  let assert Ok(forged_rt1) =
    credential.new_refresh_token(gid1, rtid1, "wrong-pg-rt-secret-0123456789")
  assert token_service.revoke_token(
      deps: deps,
      raw_token: credential.refresh_token_to_string(rt1),
      token_type_hint: Some("refresh_token"),
      client_id: cid("pg-conf-6d-2"),
      raw_client_secret: Some(issued2.raw_secret),
    )
    == Ok(Nil)
  assert token_service.revoke_token(
      deps: deps,
      raw_token: credential.refresh_token_to_string(forged_rt1),
      token_type_hint: Some("refresh_token"),
      client_id: cid("pg-conf-6d"),
      raw_client_secret: Some(issued.raw_secret),
    )
    == Ok(Nil)

  // Rotate rt1 -> rt1_succ (proves rt1 survived cross-client and forged revoke attempts!).
  let assert Ok(rot1) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("pg-conf-6d"),
      raw_client_secret: Some(issued.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
  let assert Some(_rt1_succ) = rot1.refresh_token

  // RFC 7009 revoke_token presenting the OLDER Rotated rt1 revokes grant & entire RT family in PG18.
  let assert Ok(Nil) =
    token_service.revoke_token(
      deps: deps,
      raw_token: credential.refresh_token_to_string(rt1),
      token_type_hint: Some("refresh_token"),
      client_id: cid("pg-conf-6d"),
      raw_client_secret: Some(issued.raw_secret),
    )
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt1),
      client_id: cid("pg-conf-6d"),
      raw_client_secret: Some(issued.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
    == Error(types.GrantRevoked(gid1))
  let assert Ok(pg_family) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.list_refresh_tokens_by_grant(gid1)
    })
  assert list.length(pg_family) == 2
  assert list.all(pg_family, fn(rt) {
    case refresh.refresh_token_state(rt) {
      refresh.Revoked(reason: refresh.RevokedByUser, ..) -> True
      _ -> False
    }
  })
  // Also confirm rotation_salt column is NULL in PG18 for every revoked token in the family.
  let assert Ok(pog.Returned(rows: [non_null_salts], ..)) =
    pog.query(
      "SELECT COUNT(*)::int FROM refresh_tokens WHERE grant_id = $1 AND rotation_salt IS NOT NULL",
    )
    |> pog.parameter(pog.text(mikoshi_kernel.grant_id_to_string(gid1)))
    |> pog.returning({
      use n <- decode.field(0, decode.int)
      decode.success(n)
    })
    |> pog.execute(conn)
  assert non_null_salts == 0

  // Browser logout_session with verified same-origin POST proof terminates session, revokes rt2, enqueues BCL.
  let assert Ok(logout_proof) =
    types.verify_same_origin_logout_post(
      deps,
      "POST",
      Some("https://id.example.com"),
    )
  assert authorize_service.logout_session(
      deps,
      logout_proof,
      Some(session_cookie_str),
    )
    == Ok(types.LogoutResult(session_cookie: types.ClearSessionCookie))
  assert authorize_service.logout_session(
      deps,
      logout_proof,
      Some(session_cookie_str),
    )
    == Ok(types.LogoutResult(session_cookie: types.ClearSessionCookie))
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(rt2),
      client_id: cid("pg-conf-6d"),
      raw_client_secret: Some(issued.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: None,
    )
    == Error(types.GrantRevoked(credential.refresh_token_grant_id(rt2)))
  let kb_6d = kagura_pg.new_backend(conn)
  let assert Ok(h_6d) =
    kb_6d.inspect_health(Some(bcl_topic.topic_name()), ts(1_700_000_180))
  assert h_6d.ready_due == 1

  // Concurrent start_client_secret_rotation in PG18: FOR NO KEY UPDATE guarantees 1 win + 1 SecretRotationAlreadyInProgress.
  let rot_ready = process.new_subject()
  let rot_results = process.new_subject()
  list.each(["s2-a", "s2-b"], fn(sec_id) {
    let _ =
      process.spawn(fn() {
        let my_go = process.new_subject()
        process.send(rot_ready, my_go)
        let assert Ok(Nil) = process.receive(my_go, within: 5000)
        let res =
          admin_service.start_client_secret_rotation(
            deps,
            cid("pg-conf-6d"),
            sec_id,
          )
        process.send(rot_results, res)
      })
  })
  let assert Ok(go1) = process.receive(rot_ready, within: 5000)
  let assert Ok(go2) = process.receive(rot_ready, within: 5000)
  process.send(go1, Nil)
  process.send(go2, Nil)
  let assert Ok(r1) = process.receive(rot_results, within: 5000)
  let assert Ok(r2) = process.receive(rot_results, within: 5000)
  let winner_secret = case r1, r2 {
    Ok(win),
      Error(types.ClientPolicy(kukuri_client.SecretRotationAlreadyInProgress))
    -> win.raw_secret
    Error(types.ClientPolicy(kukuri_client.SecretRotationAlreadyInProgress)),
      Ok(win)
    -> win.raw_secret
    _, _ ->
      panic as "expected exactly one rotation winner and one SecretRotationAlreadyInProgress"
  }
  let assert Ok(_) =
    authorize_service.submit_par(deps, req3, Some(winner_secret))

  // PG18 sessions DDL CHECK (authenticated_at <= last_seen_at) rejects invalid rows directly.
  let bad_sess_res =
    pog.query(
      "INSERT INTO sessions (id, oidc_sid, subject, cookie_hash, authenticated_at, amr, acr, created_at, last_seen_at, idle_timeout_seconds, absolute_timeout_seconds, status) VALUES ('s-bad-auth-time', 'oidc-bad', 'u-bad', $1, 1001, ARRAY['pwd']::text[], NULL, 1000, 1000, 600, 3600, 'active')",
    )
    |> pog.parameter(pog.bytea(<<1:256>>))
    |> pog.execute(conn)
  let assert Error(pog.ConstraintViolated(..)) = bad_sess_res
}

pub fn http_public_postgres_e2e_test() {
  let conn = start_pg_pool("http_pub", 2)
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let di_claims =
    id_token_claims.oidc_id_token_claims_with_user_loader(fn(_) {
      Ok(empty_mat)
    })
  let #(deps, clock, _c) = make_pg_deps(conn, 1_700_000_000, di_claims)
  let assert Ok(http_cfg) =
    http_public.new_config(
      issuer: iss_uri("https://id.example.com"),
      login_ui_url: "https://id.example.com/login",
      consent_ui_url: "https://id.example.com/consent",
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("pg-http-k1"))
  let api = res_uri("https://api.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let assert Ok(#(_client, issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("pg-http-conf"),
      initial_secret_id: "s1",
      redirect_uris: [cb],
      allowed_scopes: [
        scope("openid"),
        scope("items:read"),
        scope("offline_access"),
      ],
      allowed_resources: [api],
      backchannel_logout_uri: Some(bcl_uri("https://app.example.com/bcl")),
    )
  let raw_basic = "pg-http-conf:" <> issued.raw_secret
  let basic_val = "Basic " <> bit_array.base64_encode(<<raw_basic:utf8>>, True)
  let post_form = fn(path: String, pairs: List(#(String, String))) {
    request.new()
    |> request.set_method(http.Post)
    |> request.set_scheme(http.Https)
    |> request.set_host("id.example.com")
    |> request.set_path(path)
    |> request.set_header("content-type", "application/x-www-form-urlencoded")
    |> request.set_body(uri.query_to_string(pairs))
  }
  let get_req = fn(path: String, query: String) {
    request.new()
    |> request.set_method(http.Get)
    |> request.set_scheme(http.Https)
    |> request.set_host("id.example.com")
    |> request.set_path(path)
    |> fn(r) { request.Request(..r, query: Some(query)) }
  }
  let json_str = fn(raw: String, field: String) {
    let assert Ok(v) =
      json.parse(raw, {
        use s <- decode.field(field, decode.string)
        decode.success(s)
      })
    v
  }
  let cookie_pair = fn(resp: response.Response(String), name: String) {
    let assert Ok(line) =
      resp.headers
      |> list.filter_map(fn(h) {
        case string.lowercase(h.0) == "set-cookie" {
          True -> Ok(h.1)
          False -> Error(Nil)
        }
      })
      |> list.find(fn(l) { string.starts_with(l, name <> "=") })
    let assert Ok(#(pair, _)) = string.split_once(line, ";")
    pair
  }
  let pkce_ver = "pkce-pg-http-0123456789abcdef0123456789ABCD"
  let challenge =
    adapter.base64url_encode(adapter.sha256_bytes(<<pkce_ver:utf8>>))

  // PAR
  let par_resp =
    http_public.handle(
      deps,
      http_cfg,
      post_form("/oauth/par", [
        #("response_type", "code"),
        #("redirect_uri", "https://app.example.com/cb"),
        #("scope", "openid items:read offline_access"),
        #("resource", "https://api.example.com"),
        #("code_challenge", challenge),
        #("code_challenge_method", "S256"),
        #("state", "pg-st"),
        #("nonce", "pg-nn"),
      ])
        |> request.set_header("authorization", basic_val),
    )
  assert par_resp.status == 201
  let req_uri = json_str(par_resp.body, "request_uri")

  // Authorize
  let auth_resp =
    http_public.handle(
      deps,
      http_cfg,
      get_req(
        "/oauth/authorize",
        uri.query_to_string([
          #("client_id", "pg-http-conf"),
          #("request_uri", req_uri),
        ]),
      ),
    )
  assert auth_resp.status == 303
  let assert Ok(login_loc) = response.get_header(auth_resp, "location")
  let assert Ok(login_u) = uri.parse(login_loc)
  let assert Some(login_q) = login_u.query
  let assert Ok(login_params) = uri.parse_query(login_q)
  let assert Ok(flow_id_str) = list.key_find(login_params, "flow_id")
  let assert Ok(fc_name) = credential.flow_browser_cookie_name(fid(flow_id_str))
  let fc_pair = cookie_pair(auth_resp, fc_name)

  // Complete external login + callback
  let assert Ok(login_done) =
    authorize_service.complete_external_login(
      deps,
      fid(flow_id_str),
      authn.TrustedDirectLogin(
        subject: sub("pg-http-user"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: Some("urn:mikoshi:aal1"),
        claim_material: empty_mat,
      ),
    )
  let cb_resp =
    http_public.handle(
      deps,
      http_cfg,
      get_req(
        "/oauth/login/callback",
        uri.query_to_string([
          #(
            "verifier",
            credential.login_verifier_to_string(login_done.verifier),
          ),
        ]),
      )
        |> request.set_header("cookie", fc_pair),
    )
  assert cb_resp.status == 303
  let assert Ok(consent_loc) = response.get_header(cb_resp, "location")
  let assert Ok(consent_u) = uri.parse(consent_loc)
  let assert Some(frag) = consent_u.fragment
  let assert Ok(frag_params) = uri.parse_query(frag)
  let assert Ok(csrf_str) = list.key_find(frag_params, "csrf_token")
  let sess_pair = cookie_pair(cb_resp, credential.session_cookie_name)

  // Consent approve (JSON)
  let approve_resp =
    http_public.handle(
      deps,
      http_cfg,
      request.new()
        |> request.set_method(http.Post)
        |> request.set_scheme(http.Https)
        |> request.set_host("id.example.com")
        |> request.set_path("/oauth/consent/approve")
        |> request.set_header("content-type", "application/json")
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc_pair <> "; " <> sess_pair)
        |> request.set_body(
          json.to_string(
            json.object([
              #("flow_id", json.string(flow_id_str)),
              #("csrf_token", json.string(csrf_str)),
            ]),
          ),
        ),
    )
  assert approve_resp.status == 200
  let assert Ok(cb_out_u) =
    uri.parse(json_str(approve_resp.body, "redirect_to"))
  let assert Some(cb_out_q) = cb_out_u.query
  let assert Ok(cb_out_params) = uri.parse_query(cb_out_q)
  let assert Ok(code_str) = list.key_find(cb_out_params, "code")

  // Token code exchange
  let tok_resp =
    http_public.handle(
      deps,
      http_cfg,
      post_form("/oauth/token", [
        #("grant_type", "authorization_code"),
        #("code", code_str),
        #("redirect_uri", "https://app.example.com/cb"),
        #("code_verifier", pkce_ver),
        #("resource", "https://api.example.com"),
      ])
        |> request.set_header("authorization", basic_val),
    )
  assert tok_resp.status == 200
  let rt1 = json_str(tok_resp.body, "refresh_token")

  // Refresh rotation
  let _ = fake_clock.advance_seconds(clock, 30)
  let rot_resp =
    http_public.handle(
      deps,
      http_cfg,
      post_form("/oauth/token", [
        #("grant_type", "refresh_token"),
        #("refresh_token", rt1),
        #("resource", "https://api.example.com"),
      ])
        |> request.set_header("authorization", basic_val),
    )
  assert rot_resp.status == 200
  let rt2 = json_str(rot_resp.body, "refresh_token")

  // Revoke + verify revoked + logout
  let rev_resp =
    http_public.handle(
      deps,
      http_cfg,
      post_form("/oauth/revoke", [#("token", rt2)])
        |> request.set_header("authorization", basic_val),
    )
  assert rev_resp.status == 200
  let after_rev =
    http_public.handle(
      deps,
      http_cfg,
      post_form("/oauth/token", [
        #("grant_type", "refresh_token"),
        #("refresh_token", rt2),
      ])
        |> request.set_header("authorization", basic_val),
    )
  assert after_rev.status == 400
  assert json_str(after_rev.body, "error") == "invalid_grant"

  let logout_resp =
    http_public.handle(
      deps,
      http_cfg,
      post_form("/oauth/logout", [])
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", sess_pair),
    )
  assert logout_resp.status == 200
  assert json_str(logout_resp.body, "status") == "logged_out"

  // NUL-byte (%00) inputs MUST be rejected at the HTTP boundary (400/401), never reaching PG18 (503).
  let nul_auth =
    http_public.handle(
      deps,
      http_cfg,
      get_req(
        "/oauth/authorize",
        "response_type=code&client_id=bad%00id&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&scope=openid&code_challenge="
          <> challenge
          <> "&code_challenge_method=S256",
      ),
    )
  assert nul_auth.status == 400

  let nul_token_form =
    http_public.handle(
      deps,
      http_cfg,
      post_form("/oauth/token", [
        #("grant_type", "authorization_code"),
        #("client_id", "bad\u{0000}id"),
      ]),
    )
  assert nul_token_form.status == 400

  let nul_basic_raw = "bad%00id:secret"
  let nul_token_basic =
    http_public.handle(
      deps,
      http_cfg,
      post_form("/oauth/token", [#("grant_type", "authorization_code")])
        |> request.set_header(
          "authorization",
          "Basic " <> bit_array.base64_encode(<<nul_basic_raw:utf8>>, True),
        ),
    )
  assert nul_token_basic.status == 401

  let nul_consent =
    http_public.handle(
      deps,
      http_cfg,
      get_req("/oauth/consent", "flow_id=bad%00flow"),
    )
  assert nul_consent.status == 400

  let nul_par_nonce =
    http_public.handle(
      deps,
      http_cfg,
      post_form("/oauth/par", [
        #("response_type", "code"),
        #("redirect_uri", "https://app.example.com/cb"),
        #("scope", "openid"),
        #("code_challenge", challenge),
        #("code_challenge_method", "S256"),
        #("nonce", "bad\u{0000}nonce"),
      ])
        |> request.set_header("authorization", basic_val),
    )
  assert nul_par_nonce.status == 400
}

pub fn client_secret_hmac_pepper_and_client_id_binding_pg_test() {
  let conn = start_pg_pool("cs_hmac", 2)
  let issuer = iss_uri("https://id.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let api = res_uri("https://api.example.com")
  let scopes = [scope("openid"), scope("items:read"), scope("offline_access")]
  let clock = fake_clock.new(ts(1_700_000_000))
  let s = pg_store.new_store(conn)
  let pepper_a = <<0x11:256>>
  let pepper_b = <<0x22:256>>
  let assert Ok(crypto_a1) = adapter.crypto_with_pepper(pepper_a)
  let assert Ok(crypto_a2) = adapter.crypto_with_pepper(pepper_a)
  let assert Ok(crypto_b) = adapter.crypto_with_pepper(pepper_b)
  let assert Ok(kp) =
    adapter.jwe_aes256_gcm_key_protector(crypto_a1.random_bytes(32))
  let make_deps = fn(c) {
    let assert Ok(d) =
      types.new_deps(
        config: types.default_config(issuer),
        store: s,
        clock: fake_clock.as_clock(clock),
        crypto: c,
        key_protector: kp,
      )
    d
  }
  let deps_a1 = make_deps(crypto_a1)
  let deps_a2 = make_deps(crypto_a2)
  let deps_b = make_deps(crypto_b)

  let assert Ok(#(_client_a, issued_a)) =
    admin_service.register_confidential_client(
      deps: deps_a1,
      id: cid("hmac-client-a"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let assert Ok(#(_client_b, _issued_b)) =
    admin_service.register_confidential_client(
      deps: deps_a1,
      id: cid("hmac-client-b"),
      redirect_uris: [cb],
      allowed_scopes: scopes,
      allowed_resources: [api],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  assert types.is_canonical_client_secret(issued_a.raw_secret)

  // Same 32-byte pepper on a second Deps instance authenticates cleanly against PG18.
  let assert Ok(Nil) =
    authorize_service.authenticate_client_only(
      deps_a2,
      cid("hmac-client-a"),
      Some(issued_a.raw_secret),
    )

  // Different 32-byte pepper rejects the exact same raw secret.
  assert authorize_service.authenticate_client_only(
      deps_b,
      cid("hmac-client-a"),
      Some(issued_a.raw_secret),
    )
    == Error(types.InvalidClientSecret(cid("hmac-client-a")))

  // Copying client-a's current_secret_hash onto client-b in PostgreSQL must still
  // fail authentication because ClientId is bound inside the HMAC-SHA256 input.
  let assert Ok(_) =
    pog.query(
      "UPDATE clients SET current_secret_hash = (SELECT current_secret_hash FROM clients WHERE id = 'hmac-client-a') WHERE id = 'hmac-client-b'",
    )
    |> pog.execute(conn)
  assert authorize_service.authenticate_client_only(
      deps_a2,
      cid("hmac-client-b"),
      Some(issued_a.raw_secret),
    )
    == Error(types.InvalidClientSecret(cid("hmac-client-b")))

  // Zero-downtime pepper ring (current=pepper_b, previous=[pepper_a]) authenticates
  // existing pepper_a secrets, and replace_client_secret_immediately persists a new
  // pepper_b secret that works after pepper_a is retired.
  let assert Ok(crypto_ring) =
    adapter.crypto_with_pepper_ring(pepper_b, [pepper_a])
  let deps_ring = make_deps(crypto_ring)
  let assert Ok(Nil) =
    authorize_service.authenticate_client_only(
      deps_ring,
      cid("hmac-client-a"),
      Some(issued_a.raw_secret),
    )
  let assert Ok(issued_a_v2) =
    admin_service.replace_client_secret_immediately(
      deps_ring,
      cid("hmac-client-a"),
      "s2",
    )
  assert authorize_service.authenticate_client_only(
      deps_ring,
      cid("hmac-client-a"),
      Some(issued_a.raw_secret),
    )
    == Error(types.InvalidClientSecret(cid("hmac-client-a")))
  let assert Ok(Nil) =
    authorize_service.authenticate_client_only(
      deps_ring,
      cid("hmac-client-a"),
      Some(issued_a_v2.raw_secret),
    )
  // After retiring pepper_a (deps_b only knows pepper_b), v2 still authenticates.
  let assert Ok(Nil) =
    authorize_service.authenticate_client_only(
      deps_b,
      cid("hmac-client-a"),
      Some(issued_a_v2.raw_secret),
    )
}

pub fn http_internal_and_public_postgres_e2e_test() {
  let conn = start_pg_pool("http_internal_e2e", 4)
  let issuer = iss_uri("https://id.example.com")
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let s = pg_store.new_store(conn)
  let assert Ok(deps) =
    types.new_deps_with_ports(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: kp,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      authn: authn.trusted_in_process_authn(),
    )
  let admin_tok = "pg-admin-bearer-token-0123456789abcdef-aaaa"
  let login_tok = "pg-login-bearer-token-0123456789abcdef-bbbb"
  let assert Ok(int_cfg) =
    http_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      credentials: [
        http_internal.BearerCredential(token: admin_tok, scopes: [
          http_internal.AdminControlScope,
        ]),
        http_internal.BearerCredential(token: login_tok, scopes: [
          http_internal.LoginCompletionScope,
        ]),
      ],
    )
  let assert Ok(pub_cfg) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://login.example.com/sign-in",
      consent_ui_url: "https://id.example.com/consent",
    )

  let post_json_int = fn(path: String, body: json.Json, tok: String) {
    http_internal.handle(
      deps,
      int_cfg,
      request.new()
        |> request.set_method(http.Post)
        |> request.set_scheme(http.Https)
        |> request.set_host("id.example.com")
        |> request.set_path(path)
        |> request.set_header("content-type", "application/json")
        |> request.set_header("authorization", "Bearer " <> tok)
        |> request.set_body(json.to_string(body)),
    )
  }
  let get_int = fn(path: String, query: String, tok: String) {
    http_internal.handle(
      deps,
      int_cfg,
      request.new()
        |> request.set_method(http.Get)
        |> request.set_scheme(http.Https)
        |> request.set_host("id.example.com")
        |> request.set_path(path)
        |> request.set_header("authorization", "Bearer " <> tok)
        |> fn(r) {
          case query == "" {
            True -> r
            False -> request.Request(..r, query: Some(query))
          }
        },
    )
  }
  let post_form_pub = fn(path: String, pairs: List(#(String, String))) {
    request.new()
    |> request.set_method(http.Post)
    |> request.set_scheme(http.Https)
    |> request.set_host("id.example.com")
    |> request.set_path(path)
    |> request.set_header("content-type", "application/x-www-form-urlencoded")
    |> request.set_body(uri.query_to_string(pairs))
  }
  let get_pub = fn(path: String, query: String) {
    request.new()
    |> request.set_method(http.Get)
    |> request.set_scheme(http.Https)
    |> request.set_host("id.example.com")
    |> request.set_path(path)
    |> fn(r) { request.Request(..r, query: Some(query)) }
  }
  let json_str_at = fn(raw: String, path: List(String)) {
    let assert Ok(v) = json.parse(raw, decode.at(path, decode.string))
    v
  }
  let json_int_at = fn(raw: String, path: List(String)) {
    let assert Ok(v) = json.parse(raw, decode.at(path, decode.int))
    v
  }
  let json_bool_at = fn(raw: String, path: List(String)) {
    let assert Ok(v) = json.parse(raw, decode.at(path, decode.bool))
    v
  }
  let cookie_pair = fn(resp: response.Response(String), name: String) {
    let assert Ok(line) =
      resp.headers
      |> list.filter_map(fn(h) {
        case string.lowercase(h.0) == "set-cookie" {
          True -> Ok(h.1)
          False -> Error(Nil)
        }
      })
      |> list.find(fn(l) { string.starts_with(l, name <> "=") })
    let assert Ok(#(pair, _)) = string.split_once(line, ";")
    pair
  }
  let basic_header = fn(client_id: String, secret: String) {
    let raw = client_id <> ":" <> secret
    "Basic " <> bit_array.base64_encode(<<raw:utf8>>, True)
  }

  // 1. Keyring init + client registration via http/internal
  assert post_json_int(
      "/internal/keyring/init",
      json.object([#("key_id", json.string("pg-int-k1"))]),
      admin_tok,
    ).status
    == 201
  let reg_resp =
    post_json_int(
      "/internal/clients/confidential",
      json.object([
        #("client_id", json.string("pg-int-client")),
        #(
          "redirect_uris",
          json.array(["https://app.example.com/cb"], json.string),
        ),
        #(
          "allowed_scopes",
          json.array(
            ["openid", "profile", "items:read", "offline_access"],
            json.string,
          ),
        ),
        #(
          "allowed_resources",
          json.array(["https://api.example.com"], json.string),
        ),
        #("backchannel_logout_uri", json.string("https://app.example.com/bcl")),
        #("initial_secret_id", json.string("s1")),
      ]),
      admin_tok,
    )
  assert reg_resp.status == 201
  let secret = json_str_at(reg_resp.body, ["issued_secret", "client_secret"])
  assert string.starts_with(secret, "kcs1.")

  let get_client_resp =
    get_int("/internal/clients", "client_id=pg-int-client", admin_tok)
  assert get_client_resp.status == 200
  assert json_bool_at(get_client_resp.body, ["client", "has_rotation_warning"])
    == False
  assert !string.contains(get_client_resp.body, "kcs1.")
  assert !string.contains(get_client_resp.body, "secret_hash")

  // 2. Full PAR -> Authorize -> internal login/complete -> callback -> consent -> token
  let pkce_ver = "pkce-pg-internal-0123456789abcdef0123456789ABCD"
  let challenge =
    adapter.base64url_encode(adapter.sha256_bytes(<<pkce_ver:utf8>>))
  let basic_val = basic_header("pg-int-client", secret)
  let par_resp =
    http_public.handle(
      deps,
      pub_cfg,
      post_form_pub("/oauth/par", [
        #("response_type", "code"),
        #("redirect_uri", "https://app.example.com/cb"),
        #("scope", "openid profile items:read offline_access"),
        #("resource", "https://api.example.com"),
        #("code_challenge", challenge),
        #("code_challenge_method", "S256"),
        #("state", "pg-int-st"),
        #("nonce", "pg-int-nn"),
      ])
        |> request.set_header("authorization", basic_val),
    )
  assert par_resp.status == 201
  let req_uri = json_str_at(par_resp.body, ["request_uri"])

  let auth_resp =
    http_public.handle(
      deps,
      pub_cfg,
      get_pub(
        "/oauth/authorize",
        uri.query_to_string([
          #("client_id", "pg-int-client"),
          #("request_uri", req_uri),
        ]),
      ),
    )
  assert auth_resp.status == 303
  let assert Ok(login_loc) = response.get_header(auth_resp, "location")
  let assert Ok(login_u) = uri.parse(login_loc)
  let assert Some(login_q) = login_u.query
  let assert Ok(login_params) = uri.parse_query(login_q)
  let assert Ok(flow_id_str) = list.key_find(login_params, "flow_id")
  let assert Ok(fc_name) = credential.flow_browser_cookie_name(fid(flow_id_str))
  let fc_pair = cookie_pair(auth_resp, fc_name)

  // JSON NUL-byte (\u0000) rejection MUST return 400 (never PG18 503)
  let nul_cases = [
    #(
      "/internal/login/complete",
      login_tok,
      json.object([
        #("flow_id", json.string("bad\u{0000}flow")),
        #("subject", json.string("pg-int-user")),
        #("authenticated_at", json.int(1_700_000_000)),
        #("amr", json.array(["pwd"], json.string)),
      ]),
    ),
    #(
      "/internal/login/complete",
      login_tok,
      json.object([
        #("flow_id", json.string(flow_id_str)),
        #("subject", json.string("pg-int-user")),
        #("authenticated_at", json.int(1_700_000_000)),
        #("amr", json.array(["pwd"], json.string)),
        #(
          "claim_material",
          json.object([
            #("schema_version", json.int(1)),
            #("claims", json.object([#("note", json.string("x\u{0000}y"))])),
          ]),
        ),
      ]),
    ),
    #(
      "/internal/keyring/revoke",
      admin_tok,
      json.object([
        #("key_id", json.string("pg-int-k1")),
        #("reason", json.string("bad\u{0000}reason")),
      ]),
    ),
    #(
      "/internal/clients/public",
      admin_tok,
      json.object([
        #("client_id", json.string("bad\u{0000}client")),
        #(
          "redirect_uris",
          json.array(["https://app.example.com/cb"], json.string),
        ),
        #("allowed_scopes", json.array(["openid"], json.string)),
      ]),
    ),
  ]
  list.each(nul_cases, fn(tc) {
    let #(path, tok, body) = tc
    assert post_json_int(path, body, tok).status == 400
  })

  // Valid login completion via http/internal
  let login_resp =
    post_json_int(
      "/internal/login/complete",
      json.object([
        #("flow_id", json.string(flow_id_str)),
        #("subject", json.string("pg-int-user")),
        #("authenticated_at", json.int(1_700_000_000)),
        #("amr", json.array(["pwd"], json.string)),
        #("acr", json.string("urn:mikoshi:aal1")),
        #(
          "claim_material",
          json.object([
            #("schema_version", json.int(1)),
            #(
              "claims",
              json.object([
                #("name", json.string("日本語ユーザー")),
                #("updated_at", json.int(1_700_000_000)),
              ]),
            ),
          ]),
        ),
      ]),
      login_tok,
    )
  assert login_resp.status == 200
  let verifier = json_str_at(login_resp.body, ["verifier"])

  let cb_resp =
    http_public.handle(
      deps,
      pub_cfg,
      get_pub(
        "/oauth/login/callback",
        uri.query_to_string([#("verifier", verifier)]),
      )
        |> request.set_header("cookie", fc_pair),
    )
  assert cb_resp.status == 303
  let assert Ok(consent_loc) = response.get_header(cb_resp, "location")
  let assert Ok(consent_u) = uri.parse(consent_loc)
  let assert Some(frag) = consent_u.fragment
  let assert Ok(frag_params) = uri.parse_query(frag)
  let assert Ok(csrf_str) = list.key_find(frag_params, "csrf_token")
  let sess_pair = cookie_pair(cb_resp, credential.session_cookie_name)

  let approve_resp =
    http_public.handle(
      deps,
      pub_cfg,
      request.new()
        |> request.set_method(http.Post)
        |> request.set_scheme(http.Https)
        |> request.set_host("id.example.com")
        |> request.set_path("/oauth/consent/approve")
        |> request.set_header("content-type", "application/json")
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc_pair <> "; " <> sess_pair)
        |> request.set_body(
          json.to_string(
            json.object([
              #("flow_id", json.string(flow_id_str)),
              #("csrf_token", json.string(csrf_str)),
            ]),
          ),
        ),
    )
  assert approve_resp.status == 200
  let assert Ok(cb_out_u) =
    uri.parse(json_str_at(approve_resp.body, ["redirect_to"]))
  let assert Some(cb_out_q) = cb_out_u.query
  let assert Ok(cb_out_params) = uri.parse_query(cb_out_q)
  let assert Ok(code_str) = list.key_find(cb_out_params, "code")

  let tok_resp =
    http_public.handle(
      deps,
      pub_cfg,
      post_form_pub("/oauth/token", [
        #("grant_type", "authorization_code"),
        #("code", code_str),
        #("redirect_uri", "https://app.example.com/cb"),
        #("code_verifier", pkce_ver),
        #("resource", "https://api.example.com"),
      ])
        |> request.set_header("authorization", basic_val),
    )
  assert tok_resp.status == 200
  let rt = json_str_at(tok_resp.body, ["refresh_token"])

  // Subject withdrawal via http/internal revokes session, consent, grant & enqueues BCL
  let withdraw_resp =
    post_json_int(
      "/internal/subjects/withdraw",
      json.object([
        #("subject", json.string("pg-int-user")),
        #("reason", json.string("user_revoked")),
      ]),
      admin_tok,
    )
  assert withdraw_resp.status == 200
  assert json_int_at(withdraw_resp.body, ["sessions_terminated"]) == 1
  assert json_int_at(withdraw_resp.body, ["consents_deleted"]) == 1
  assert json_int_at(withdraw_resp.body, ["grants_revoked"]) == 1
  assert json_int_at(withdraw_resp.body, ["bcl_jobs_enqueued"]) == 1

  let after_withdraw =
    http_public.handle(
      deps,
      pub_cfg,
      post_form_pub("/oauth/token", [
        #("grant_type", "refresh_token"),
        #("refresh_token", rt),
        #("resource", "https://api.example.com"),
      ])
        |> request.set_header("authorization", basic_val),
    )
  assert after_withdraw.status == 400
  assert json_str_at(after_withdraw.body, ["error"]) == "invalid_grant"

  // PG18 int4/int8 overflow checks MUST fail at HTTP boundary (400), never silently truncate
  assert post_json_int(
      "/internal/login/complete",
      json.object([
        #("flow_id", json.string(flow_id_str)),
        #("subject", json.string("pg-int-user")),
        #("authenticated_at", json.int(1_700_000_000)),
        #("amr", json.array(["pwd"], json.string)),
        #(
          "claim_material",
          json.object([
            #("schema_version", json.int(4_294_967_296)),
            #("claims", json.object([])),
          ]),
        ),
      ]),
      login_tok,
    ).status
    == 400
  assert post_json_int(
      "/internal/login/complete",
      json.object([
        #("flow_id", json.string(flow_id_str)),
        #("subject", json.string("pg-int-user")),
        #("authenticated_at", json.int(1_700_000_000)),
        #("amr", json.array(["pwd"], json.string)),
        #(
          "claim_material",
          json.object([
            #("schema_version", json.int(2_147_483_648)),
            #("claims", json.object([])),
          ]),
        ),
      ]),
      login_tok,
    ).status
    == 400
  assert post_json_int(
      "/internal/keyring/retire",
      json.object([
        #("key_id", json.string("pg-int-k1")),
        #("retain_until", json.int(18_446_744_073_709_551_616)),
      ]),
      admin_tok,
    ).status
    == 400

  // Concurrent keyring admin mutations MUST serialize cleanly via get_keyring_for_update
  // (no FOR SHARE -> FOR UPDATE 40P01 deadlock storm, zero 503s).
  let results_box = process.new_subject()
  let kids = ["pg-conc-k1", "pg-conc-k2", "pg-conc-k3", "pg-conc-k4"]
  list.each(kids, fn(k) {
    process.spawn_unlinked(fn() {
      let resp =
        post_json_int(
          "/internal/keyring/keys",
          json.object([#("key_id", json.string(k))]),
          admin_tok,
        )
      process.send(results_box, resp.status)
    })
  })
  let statuses =
    list.map(kids, fn(_) {
      let assert Ok(code) = process.receive(results_box, within: 30_000)
      code
    })
  assert statuses == [201, 201, 201, 201]
  let kr_after = get_int("/internal/keyring", "", admin_tok)
  assert kr_after.status == 200
  list.each(kids, fn(k) {
    assert string.contains(kr_after.body, "\"key_id\":\"" <> k <> "\"")
  })
}

pub fn contract_brackets_postgres_atomicity_and_third_code_reuse_test() {
  let conn = start_pg_pool("contract_brackets_pg", 2)
  let issuer = iss_uri("https://id.example.com")
  let cb = cb_uri("https://app.example.com/cb")
  let api = res_uri("https://api.example.com")
  let pkce = "pkce-pg-contract-0123456789abcdef0123456789AB"
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let s = pg_store.new_store(conn)
  let assert Ok(deps) =
    types.new_deps_with_ports(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: kp,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      authn: authn.trusted_in_process_authn(),
    )

  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("pg-cb-k1"))
  let assert Ok(#(_client, issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("pg-cb-app"),
      redirect_uris: [cb],
      allowed_scopes: [
        scope("openid"),
        scope("items:read"),
        scope("offline_access"),
      ],
      allowed_resources: [api],
      backchannel_logout_uri: Some(bcl_uri("https://app.example.com/bcl")),
      initial_secret_id: "s1",
    )

  let challenge_b64 =
    adapter.base64url_encode(adapter.sha256_bytes(<<pkce:utf8>>))
  let assert Ok(challenge) = kukuri_flow.new_pkce_s256_challenge(challenge_b64)
  let auth_req =
    kukuri_flow.AuthorizationRequest(
      client_id: cid("pg-cb-app"),
      redirect_uri: cb,
      scopes: [scope("openid"), scope("items:read"), scope("offline_access")],
      resources: [api],
      state: Some("st-pg"),
      nonce: Some("nc-pg"),
      pkce_challenge: challenge,
    )
  let issue_code = fn(subject: mikoshi_kernel.Subject) {
    let assert Ok(material) =
      mikoshi_contracts.new_claim_material(1, dict.new())
    let assert Ok(par) =
      authorize_service.submit_par(deps, auth_req, Some(issued.raw_secret))
    let assert Ok(start) =
      authorize_service.start_authorization_from_par(
        deps,
        cid("pg-cb-app"),
        credential.par_request_uri_to_string(par.request_uri),
        None,
      )
    let assert Ok(login) =
      authorize_service.complete_external_login(
        deps,
        par.auth_flow_id,
        authn.TrustedDirectLogin(
          subject: subject,
          authenticated_at: deps.clock.now(),
          amr: ["pwd"],
          acr: None,
          claim_material: material,
        ),
      )
    let assert Ok(types.LoginCallbackCompleted(ret)) =
      authorize_service.verify_login_callback(
        deps,
        start.browser_cookie,
        login.verifier,
        None,
      )
    let assert Ok(types.AuthorizationCodeResult(code:, ..)) = case
      ret.next_step,
      ret.consent_csrf_token
    {
      kukuri_flow.RequireConsent, Some(csrf) ->
        authorize_service.approve_consent_and_issue_code(
          deps,
          start.browser_cookie,
          ret.session_cookie,
          csrf,
        )
      kukuri_flow.SkipConsentReadyToIssueCode, None ->
        authorize_service.issue_code_with_skipped_consent(
          deps,
          start.browser_cookie,
          ret.session_cookie,
        )
      _, _ -> panic as "unexpected consent step"
    }
    credential.authorization_code_to_string(code)
  }

  // 1. 2nd & 3rd code reuse both return AuthorizationCodeReused and keep grant/RT revoked in PG18.
  let code_reuse = issue_code(sub("pg-cb-reuse"))
  let assert Ok(reuse_tok) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code_reuse,
      pkce_verifier: pkce,
      client_id: cid("pg-cb-app"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(reuse_rt) = reuse_tok.refresh_token
  let reuse_gid = credential.refresh_token_grant_id(reuse_rt)
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code_reuse,
      pkce_verifier: pkce,
      client_id: cid("pg-cb-app"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )
    == Error(types.AuthorizationCodeReused(grant_id: reuse_gid))
  assert token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code_reuse,
      pkce_verifier: pkce,
      client_id: cid("pg-cb-app"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )
    == Error(types.AuthorizationCodeReused(grant_id: reuse_gid))
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(reuse_rt),
      client_id: cid("pg-cb-app"),
      raw_client_secret: Some(issued.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    == Error(types.GrantRevoked(reuse_gid))

  // 2. withdraw_subject atomically terminates sessions, deletes consents,
  //    revokes grants/RTs, and enqueues BCL jobs on PG18.
  let code_wd = issue_code(sub("pg-cb-withdraw"))
  let assert Ok(wd_tok) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code_wd,
      pkce_verifier: pkce,
      client_id: cid("pg-cb-app"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(wd_rt) = wd_tok.refresh_token
  let assert Ok(wd_stats) =
    admin_service.withdraw_subject(
      deps,
      sub("pg-cb-withdraw"),
      kukuri_session.AdminRevoked,
      grant.AdminRevoked,
    )
  assert wd_stats.sessions_terminated == 1
  assert wd_stats.consents_deleted == 1
  assert wd_stats.grants_revoked == 1
  assert wd_stats.bcl_jobs_enqueued == 1
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: credential.refresh_token_to_string(wd_rt),
      client_id: cid("pg-cb-app"),
      raw_client_secret: Some(issued.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    == Error(types.GrantRevoked(credential.refresh_token_grant_id(wd_rt)))
  let kb_cb = kagura_pg.new_backend(conn)
  let bcl_envs = claim_pg_bcl_envelopes(kb_cb, deps.clock.now(), 30, 10)
  assert list.any(bcl_envs, fn(env) {
    decode_pg_bcl_job(env).subject == sub("pg-cb-withdraw")
  })

  // 3. guard_refresh_before_param_error: Ok(Nil) within grace, ReplayDetected + revoke past grace.
  let code_guard = issue_code(sub("pg-cb-guard"))
  let assert Ok(guard_tok) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: code_guard,
      pkce_verifier: pkce,
      client_id: cid("pg-cb-app"),
      redirect_uri: cb,
      raw_client_secret: Some(issued.raw_secret),
      requested_resource: Some(api),
    )
  let assert Some(guard_rt) = guard_tok.refresh_token
  let raw_guard_rt = credential.refresh_token_to_string(guard_rt)
  let assert Ok(_rotated_guard) =
    token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: raw_guard_rt,
      client_id: cid("pg-cb-app"),
      raw_client_secret: Some(issued.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
  assert token_service.guard_refresh_before_param_error(
      deps: deps,
      raw_refresh_token: raw_guard_rt,
      client_id: cid("pg-cb-app"),
      raw_client_secret: Some(issued.raw_secret),
    )
    == Ok(Nil)
  let _ = fake_clock.advance_seconds(clock, 11)
  let assert Error(types.ReplayDetected(grant_id: guard_gid, ..)) =
    token_service.guard_refresh_before_param_error(
      deps: deps,
      raw_refresh_token: raw_guard_rt,
      client_id: cid("pg-cb-app"),
      raw_client_secret: Some(issued.raw_secret),
    )
  assert guard_gid == credential.refresh_token_grant_id(guard_rt)
  assert token_service.exchange_refresh_token(
      deps: deps,
      raw_refresh_token: raw_guard_rt,
      client_id: cid("pg-cb-app"),
      raw_client_secret: Some(issued.raw_secret),
      requested_scopes: None,
      requested_resources: None,
      requested_aud: Some(api),
    )
    == Error(types.GrantRevoked(guard_gid))

  // 3b. RollbackErr genuinely leaves an existing consent row intact in PG18.
  let assert Ok(Some(_)) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.get_consent(sub("pg-cb-guard"), cid("pg-cb-app"))
    })
  assert types.with_verdict_tx(deps, fn(repos) {
      let assert Ok(Nil) =
        repos.delete_consent(sub("pg-cb-guard"), cid("pg-cb-app"))
      Ok(types.RollbackErr(types.NotFound("pg_rb")))
    })
    == Error(types.NotFound("pg_rb"))
  let assert Ok(Some(_)) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.get_consent(sub("pg-cb-guard"), cid("pg-cb-app"))
    })

  // 4. retire_key and revoke_key_compromised atomically update keyring & delete private_keys on PG18,
  //    and delete_private_key failure rolls back update_keyring in PG18.
  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("pg-cb-k2"))
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("pg-cb-k2"))
  let assert Ok(Nil) =
    admin_service.retire_key(deps, kid("pg-cb-k1"), ts(1_700_000_021 + 600))
  let assert Ok(None) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.get_private_key(kid("pg-cb-k1"))
    })
  let assert Ok(Some(_)) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.get_private_key(kid("pg-cb-k2"))
    })
  let wrap_fail_scrub = fn(
    runner: fn(fn(store.Repositories) -> Result(Nil, store.TxAbort)) ->
      Result(Nil, store.TxError),
  ) {
    fn(body: fn(store.Repositories) -> Result(Nil, store.TxAbort)) {
      runner(fn(repos: store.Repositories) {
        body(
          store.Repositories(..repos, delete_private_key: fn(_) {
            Error(store.StorageFailure("pg_scrub_boom"))
          }),
        )
      })
    }
  }
  let failing_pg_store =
    store.Store(
      run_transaction: wrap_fail_scrub(s.run_transaction),
      run_read_transaction: s.run_read_transaction,
    )
  let assert Ok(failing_pg_deps) =
    types.new_deps_with_ports(
      config: types.default_config(issuer),
      store: failing_pg_store,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: kp,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      authn: authn.trusted_in_process_authn(),
    )
  assert admin_service.revoke_key_compromised(
      failing_pg_deps,
      kid("pg-cb-k1"),
      "boom",
    )
    == Error(types.Storage(store.StorageFailure("pg_scrub_boom")))
  let assert Ok(jwks_before) = admin_service.public_jwks(deps)
  assert list.map(jwks_before, fn(entry) { entry.kid })
    == [kid("pg-cb-k1"), kid("pg-cb-k2")]
  let assert Ok(Nil) =
    admin_service.revoke_key_compromised(deps, kid("pg-cb-k1"), "pg-revoked")
  let assert Ok(jwks) = admin_service.public_jwks(deps)
  assert list.map(jwks, fn(entry) { entry.kid }) == [kid("pg-cb-k2")]
}

pub fn pg_bcl_failed_fencing_purge_and_ops_workers_e2e_test() {
  let conn = start_pg_pool("ops_workers_e2e", 4)
  let s = pg_store.new_store(conn)
  let assert Ok(issuer) =
    mikoshi_kernel.new_issuer_uri("https://id.example.com")
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let assert Ok(deps) =
    types.new_deps_with_ports(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: kp,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      authn: authn.trusted_in_process_authn(),
    )

  // /readyz transitions 503 -> 200 after keyring init on PG18
  let ops_cfg = http_ops.new_config(issuer: issuer)
  let ready_req =
    request.new()
    |> request.set_method(http.Get)
    |> request.set_scheme(http.Https)
    |> request.set_host("id.example.com")
    |> request.set_path("/readyz")
  assert http_ops.handle(deps, ops_cfg, ready_req).status == 503
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("pg-ops-k1"))
  assert http_ops.handle(deps, ops_cfg, ready_req).status == 200

  // Register 2 confidential clients with BCL URIs
  let assert Ok(cb) =
    mikoshi_kernel.new_redirect_uri("https://rp.example.com/cb")
  let assert Ok(ok_uri) =
    mikoshi_kernel.new_backchannel_logout_uri("https://ok.example.com/bcl")
  let assert Ok(fail_uri) =
    mikoshi_kernel.new_backchannel_logout_uri("https://fail.example.com/bcl")
  let assert Ok(_) =
    admin_service.register_confidential_client(
      deps,
      cid("pg-bcl-ok"),
      [cb],
      [scope("openid")],
      [],
      Some(ok_uri),
      initial_secret_id: "s1",
    )
  let assert Ok(_) =
    admin_service.register_confidential_client(
      deps,
      cid("pg-bcl-fail"),
      [cb],
      [scope("openid")],
      [],
      Some(fail_uri),
      initial_secret_id: "s1",
    )

  // Insert an active session targeting both clients
  let now = deps.clock.now()
  let assert Ok(osid) = kukuri_session.new_oidc_sid("osid-pg-ops-1")
  let assert Ok(sess) =
    kukuri_session.new(
      id: sid("pg-ops-s1"),
      oidc_sid: osid,
      subject: sub("pg-ops-user"),
      cookie_hash: c.sha256_hash(<<"pg-ops-cookie":utf8>>),
      authenticated_at: now,
      amr: ["pwd"],
      acr: None,
      created_at: now,
      idle_timeout_seconds: 100,
      absolute_timeout_seconds: 500,
    )
  let assert Ok(sess) =
    kukuri_session.register_bcl_target(
      sess,
      kukuri_session.BackChannelLogoutTarget(
        client_id: cid("pg-bcl-ok"),
        logout_uri: ok_uri,
      ),
      now,
    )
  let assert Ok(sess) =
    kukuri_session.register_bcl_target(
      sess,
      kukuri_session.BackChannelLogoutTarget(
        client_id: cid("pg-bcl-fail"),
        logout_uri: fail_uri,
      ),
      now,
    )
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      repos.insert_session(sess)
    })

  // Sweep expired session via maintenance_worker -> enqueues 2 BCL jobs
  let assert Ok(maint_cfg) =
    maintenance_worker.new_config(
      poll_interval_ms: 50,
      session_sweep_limit: 10,
      purge_retention_seconds: 60,
    )
  let _ = fake_clock.advance_seconds(clock, 120)
  let assert Ok(m1) = maintenance_worker.run_once(deps, maint_cfg)
  assert m1.sweep.sessions_expired == 1
  assert m1.sweep.bcl_jobs_enqueued == 2
  assert m1.purge.bcl_jobs_deleted == 0
  assert m1.purge.sessions_deleted == 0

  // Deliver ok (200) and permanently fail fail (400) via bcl_worker on PG18
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Ok(["93.184.216.34"]) })
  let transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(req) {
      case bcl_client.tls_server_name(req) {
        "ok.example.com" ->
          Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
        _ -> Ok(bcl_client.BclHttpResponse(status: 400, headers: []))
      }
    })
  let kb = kagura_pg.new_backend(conn)
  let assert Ok(bcl_stats) =
    bcl_worker.run_once(deps, kb, bcl_worker.default_config(), dns, transport)
  assert bcl_stats.claimed == 2
  assert bcl_stats.delivered == 1
  assert bcl_stats.failed == 1

  // Verify DLQ hydration and reason round-trip in PG18
  let assert Ok(lim10) = kagura.new_positive_limit(10)
  let assert Ok([failed_rec]) =
    kb.list_failed(Some(bcl_topic.topic_name()), lim10, None)
  assert kagura.partition_key_to_string(failed_rec.partition_key)
    == "pg-bcl-fail"
  assert kagura.error_reason_to_string(failed_rec.last_error) == "http_400"

  // Advance past retention: kukuri purges parent session, kagura purges finished+failed jobs
  let _ = fake_clock.advance_seconds(clock, 61)
  let assert Ok(m2) = maintenance_worker.run_once(deps, maint_cfg)
  assert m2.purge.bcl_jobs_deleted == 0
  assert m2.purge.sessions_deleted == 1
  let cutoff = deps.clock.now()
  let assert Ok(backend.PurgeCompleted(k_purge)) =
    kb.purge_chunk(bcl_topic.topic_name(), cutoff, cutoff, lim10)
  assert k_purge.finished_jobs_deleted == 1
  assert k_purge.failed_jobs_deleted == 1

  // Also verify stale lease ignored & NUL byte error sanitization in PG18
  let now2 = deps.clock.now()
  let assert Ok(sess2) =
    kukuri_session.new(
      id: sid("pg-ops-s2"),
      oidc_sid: osid,
      subject: sub("pg-ops-user"),
      cookie_hash: c.sha256_hash(<<"pg-ops-cookie-2":utf8>>),
      authenticated_at: now2,
      amr: ["pwd"],
      acr: None,
      created_at: now2,
      idle_timeout_seconds: 100,
      absolute_timeout_seconds: 500,
    )
  let assert Ok(sess2) =
    kukuri_session.register_bcl_target(
      sess2,
      kukuri_session.BackChannelLogoutTarget(
        client_id: cid("pg-bcl-fail"),
        logout_uri: fail_uri,
      ),
      now2,
    )
  let assert Ok(pending2) =
    kukuri_session.terminate(sess2, now2, kukuri_session.UserLogout)
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.insert_session(sess2)
      let assert Ok(_) =
        kukuri_session.fulfill_termination(
          pending2,
          persist_session: repos.update_session,
          between_ranks: fn() { Ok(Nil) },
          enqueue_bcl: repos.enqueue_bcl_jobs,
        )
      Ok(Nil)
    })
  let assert [leased] = claim_pg_bcl_envelopes(kb, now2, 30, 10)
  let fail_plan =
    backend.plan_handler_resolution(
      leased.lease,
      kagura.PermanentFailure(kagura.error_reason("ok_fail\u{0000}")),
      backend.default_backoff_policy(),
      now2,
      0,
    )
  assert kb.resolve(fail_plan) == Ok(backend.Applied)
  assert kb.resolve(fail_plan) == Ok(backend.StaleLeaseIgnored)
  let assert Ok([after_fail]) =
    kb.list_failed(Some(bcl_topic.topic_name()), lim10, None)
  assert !string.contains(
    kagura.error_reason_to_string(after_fail.last_error),
    "\u{0000}",
  )
}

pub fn pg_kagura_schema_idempotency_and_delivered_fencing_test() {
  let conn = start_pg_pool("bcl_mig_fence", 2)
  let s = pg_store.new_store(conn)
  let kb = kagura_pg.new_backend(conn)
  let c = adapter.default_crypto()
  let di_claims = id_token_claims.default_oidc_id_token_claims()
  let #(deps, _clock, _crypto) = make_pg_deps(conn, 1_700_000_000, di_claims)

  // Running migrate() repeatedly is a safe idempotent no-op for kukuri + kagura tables.
  assert pg_schema.migrate(conn) == Ok(Nil)
  assert pg_schema.migrate(conn) == Ok(Nil)

  let ok_uri = bcl_uri("https://rp-mig.example.com/bcl")
  let assert Ok(osid) = kukuri_session.new_oidc_sid("oidc-pg-mig-1")
  let now = deps.clock.now()
  insert_minimal_client_and_session(
    s,
    c,
    "pg-mig-client",
    "pg-mig-s1",
    "pg-mig-user",
    1_700_000_000,
    [
      kukuri_session.BackChannelLogoutTarget(
        client_id: cid("pg-mig-client"),
        logout_uri: ok_uri,
      ),
    ],
  )
  let job =
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("pg-mig-s1"),
      oidc_sid: osid,
      subject: sub("pg-mig-user"),
      client_id: cid("pg-mig-client"),
      logout_uri: ok_uri,
      triggered_at: now,
      reason: kukuri_session.UserLogout,
    )
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.enqueue_bcl_jobs([job])
      repos.enqueue_bcl_jobs([job])
    })

  // Completed lease ignores duplicate/stale resolutions cleanly.
  let assert [claimed] = claim_pg_bcl_envelopes(kb, now, 30, 10)
  let done_plan =
    backend.plan_handler_resolution(
      claimed.lease,
      kagura.Delivered,
      backend.default_backoff_policy(),
      now,
      0,
    )
  assert kb.resolve(done_plan) == Ok(backend.Applied)
  assert kb.resolve(done_plan) == Ok(backend.StaleLeaseIgnored)
  let assert Ok(h) = kb.inspect_health(Some(bcl_topic.topic_name()), now)
  assert h.ready_total == 0
  assert h.leased_active == 0
  assert h.failed_dlq == 0
}

pub fn pg_client_credentials_jwks_rotation_and_zero_writes_test() {
  let conn = start_pg_pool("client_creds", 2)
  let di_claims = id_token_claims.default_oidc_id_token_claims()
  let #(deps, clock, _crypto) = make_pg_deps(conn, 1_700_000_000, di_claims)
  let assert Ok(pub_cfg) =
    http_public.new_config(
      issuer: deps.config.issuer,
      login_ui_url: "https://login.example.com/sign-in",
      consent_ui_url: "https://id.example.com/consent",
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("pg-cc-k1"))
  let assert Ok(#(_, issued1)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("pg-cc-app"),
      redirect_uris: [cb_uri("https://m2m.example.com/cb")],
      allowed_scopes: [
        scope("openid"),
        scope("items:read"),
        scope("items:write"),
        scope("offline_access"),
      ],
      allowed_resources: [res_uri("https://api.example.com")],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )

  let call_cc = fn(secret: String) {
    let body =
      uri.query_to_string([
        #("grant_type", "client_credentials"),
        #("client_id", "pg-cc-app"),
        #("client_secret", secret),
      ])
    let req =
      request.new()
      |> request.set_method(http.Post)
      |> request.set_scheme(http.Https)
      |> request.set_host("id.example.com")
      |> request.set_path("/oauth/token")
      |> request.set_header("content-type", "application/x-www-form-urlencoded")
      |> request.set_body(body)
    http_public.handle(deps, pub_cfg, req)
  }

  let r1 = call_cc(issued1.raw_secret)
  assert r1.status == 200
  assert response.get_header(r1, "cache-control") == Ok("no-store")
  assert response.get_header(r1, "pragma") == Ok("no-cache")
  let assert Ok(resp_obj) =
    json.parse(r1.body, decode.dict(decode.string, decode.dynamic))
  assert list.sort(dict.keys(resp_obj), string.compare)
    == ["access_token", "expires_in", "scope", "token_type"]
  let assert Ok(tok_type) =
    json.parse(r1.body, decode.at(["token_type"], decode.string))
  assert tok_type == "Bearer"
  let assert Ok(expires_in) =
    json.parse(r1.body, decode.at(["expires_in"], decode.int))
  assert expires_in == deps.config.access_token_ttl_seconds
  let assert Ok(at1) =
    json.parse(r1.body, decode.at(["access_token"], decode.string))
  let assert Ok(scope1) =
    json.parse(r1.body, decode.at(["scope"], decode.string))
  assert scope1 == "items:read items:write"
  assert adapter.extract_jws_typ(at1) == Ok("at+jwt")

  // Verify signature strictly against JWKS endpoint output and assert all 8 RFC 9068 claims.
  let jwks_req =
    request.new()
    |> request.set_method(http.Get)
    |> request.set_scheme(http.Https)
    |> request.set_host("id.example.com")
    |> request.set_path("/.well-known/jwks.json")
  let jwks_resp = http_public.handle(deps, pub_cfg, jwks_req)
  assert jwks_resp.status == 200
  let assert Ok(jwk_kid) = adapter.extract_jws_kid(at1)
  assert jwk_kid == "pg-cc-k1"
  let jwk_decoder = {
    use k <- decode.field("kid", decode.string)
    use n <- decode.field("n", decode.string)
    use e <- decode.field("e", decode.string)
    decode.success(#(k, n, e))
  }
  let assert Ok(keys) =
    json.parse(jwks_resp.body, decode.at(["keys"], decode.list(jwk_decoder)))
  let assert Ok(#(_, n, e)) = list.find(keys, fn(entry) { entry.0 == jwk_kid })
  assert adapter.verify_rs256_jws(at1, claims.AccessTokenJwt, n, e)
  let assert [_, payload_b64, _] = string.split(at1, ".")
  let assert Ok(payload_bytes) = adapter.base64url_decode(payload_b64)
  let assert Ok(claim_dict) =
    json.parse_bits(payload_bytes, decode.dict(decode.string, decode.dynamic))
  assert list.sort(dict.keys(claim_dict), string.compare)
    == ["aud", "client_id", "exp", "iat", "iss", "jti", "scope", "sub"]
  assert json.parse_bits(payload_bytes, decode.at(["iss"], decode.string))
    == Ok("https://id.example.com")
  assert json.parse_bits(payload_bytes, decode.at(["sub"], decode.string))
    == Ok("pg-cc-app")
  assert json.parse_bits(payload_bytes, decode.at(["client_id"], decode.string))
    == Ok("pg-cc-app")
  assert json.parse_bits(payload_bytes, decode.at(["aud"], decode.string))
    == Ok("https://api.example.com")
  assert json.parse_bits(payload_bytes, decode.at(["scope"], decode.string))
    == Ok("items:read items:write")
  assert json.parse_bits(payload_bytes, decode.at(["iat"], decode.int))
    == Ok(1_700_000_000)
  assert json.parse_bits(payload_bytes, decode.at(["exp"], decode.int))
    == Ok(1_700_000_000 + deps.config.access_token_ttl_seconds)
  let assert Ok(jti1) =
    json.parse_bits(payload_bytes, decode.at(["jti"], decode.string))
  assert jti1 != ""

  // Rotate client secret on PG18: both new and unexpired old work; expired old fails 401.
  let assert Ok(issued2) =
    admin_service.start_client_secret_rotation(deps, cid("pg-cc-app"), "s2")
  assert call_cc(issued2.raw_secret).status == 200
  assert call_cc(issued1.raw_secret).status == 200
  let _ =
    fake_clock.advance_seconds(
      clock,
      deps.config.client_secret_rotation_ttl_seconds,
    )
  assert call_cc(issued1.raw_secret).status == 401
  assert call_cc(issued2.raw_secret).status == 200

  // Deterministic 2-process REPEATABLE READ snapshot test: reader pinned before
  // pg-cc-k2 promotion + pg-cc-k1 retirement still reads pg-cc-k1's private key.
  let reader_ready = process.new_subject()
  let reader_done = process.new_subject()
  let _ =
    process.spawn(fn() {
      let my_proceed = process.new_subject()
      let res =
        types.with_read_tx(deps, fn(repos) {
          use ring_opt <- result.try(
            repos.get_keyring() |> result.map_error(types.Storage),
          )
          let assert Some(ring) = ring_opt
          let assert Ok(active_before) = kukuri_keyring.signing_key(ring)
          assert active_before.id == kid("pg-cc-k1")
          process.send(reader_ready, my_proceed)
          let assert Ok(Nil) = process.receive(my_proceed, within: 5000)
          use priv_opt <- result.try(
            repos.get_private_key(kid("pg-cc-k1"))
            |> result.map_error(types.Storage),
          )
          assert option.is_some(priv_opt)
          Ok(Nil)
        })
      process.send(reader_done, res)
    })
  let assert Ok(reader_proceed) = process.receive(reader_ready, within: 5000)

  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("pg-cc-k2"))
  let _ = fake_clock.advance_seconds(clock, deps.config.min_key_publish_seconds)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("pg-cc-k2"))
  let now_ret = fake_clock.as_clock(clock).now()
  let assert Ok(retain_until) =
    mikoshi_kernel.timestamp_add_seconds(
      now_ret,
      deps.config.min_key_retain_seconds,
    )
  let assert Ok(Nil) =
    admin_service.retire_key(deps, kid("pg-cc-k1"), retain_until)

  process.send(reader_proceed, Nil)
  assert process.receive(reader_done, within: 5000) == Ok(Ok(Nil))

  // A fresh client_credentials request after retirement signs with pg-cc-k2.
  let r_k2 = call_cc(issued2.raw_secret)
  assert r_k2.status == 200
  let assert Ok(at_k2) =
    json.parse(r_k2.body, decode.at(["access_token"], decode.string))
  assert adapter.extract_jws_kid(at_k2) == Ok("pg-cc-k2")

  // Verify zero side effects written to grants, sessions, flows, refresh_tokens, consents, or kagura_jobs.
  let count_table = fn(table_name: String) {
    let assert Ok(pog.Returned(rows: [count], ..)) =
      pog.query("SELECT count(*)::integer FROM " <> table_name)
      |> pog.returning(decode.at([0], decode.int))
      |> pog.execute(conn)
    count
  }
  assert count_table("grants") == 0
  assert count_table("sessions") == 0
  assert count_table("flows") == 0
  assert count_table("refresh_tokens") == 0
  assert count_table("consents") == 0
  assert count_table("kagura_jobs") == 0
}

pub fn pg_userinfo_e2e_key_lifecycle_and_zero_writes_test() {
  let conn = start_pg_pool("userinfo_e2e", 2)
  let di_claims = id_token_claims.default_oidc_id_token_claims()
  let #(base_deps, clock, _crypto) =
    make_pg_deps(conn, 1_700_000_000, di_claims)
  let assert Ok(user_mat) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("name", mikoshi_contracts.StringClaim("PG User")),
        #("email", mikoshi_contracts.StringClaim("pg@example.com")),
        #("email_verified", mikoshi_contracts.BoolClaim(True)),
      ]),
    )
  let deps =
    types.Deps(
      ..base_deps,
      userinfo_claims: userinfo_claims.oidc_userinfo_claims_with_user_loader(
        fn(_subj) { Ok(user_mat) },
      ),
    )
  let assert Ok(pub_cfg) =
    http_public.new_config(
      issuer: deps.config.issuer,
      login_ui_url: "https://login.example.com/sign-in",
      consent_ui_url: "https://id.example.com/consent",
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("pg-ui-k1"))
  let assert Ok(#(_, ui_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("pg-ui-app"),
      redirect_uris: [cb_uri("https://pg-app.example.com/cb")],
      allowed_scopes: [scope("openid"), scope("profile"), scope("email")],
      allowed_resources: [],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )

  let pkce_ver = "pg-userinfo-pkce-verifier-0123456789abcdefghijklmno"
  let assert Ok(pkce_ch) =
    kukuri_flow.new_pkce_s256_challenge(
      adapter.base64url_encode(adapter.sha256_bytes(<<pkce_ver:utf8>>)),
    )
  let issue_pg_token = fn(state_s: String, subj_s: String) {
    let assert Ok(par) =
      authorize_service.submit_par(
        deps,
        kukuri_flow.AuthorizationRequest(
          client_id: cid("pg-ui-app"),
          redirect_uri: cb_uri("https://pg-app.example.com/cb"),
          scopes: [scope("openid"), scope("profile")],
          resources: [],
          state: Some(state_s),
          nonce: None,
          pkce_challenge: pkce_ch,
        ),
        Some(ui_issued.raw_secret),
      )
    let assert Ok(started) =
      authorize_service.start_authorization_from_par(
        deps,
        cid("pg-ui-app"),
        credential.par_request_uri_to_string(par.request_uri),
        None,
      )
    let assert Ok(empty_mat) =
      mikoshi_contracts.new_claim_material(1, dict.new())
    let assert Ok(login_done) =
      authorize_service.complete_external_login(
        deps,
        started.auth_flow_id,
        authn.TrustedDirectLogin(
          subject: sub(subj_s),
          authenticated_at: fake_clock.as_clock(clock).now(),
          amr: ["pwd"],
          acr: Some("urn:mikoshi:aal1"),
          claim_material: empty_mat,
        ),
      )
    let assert Ok(types.LoginCallbackCompleted(ret)) =
      authorize_service.verify_login_callback(
        deps,
        started.browser_cookie,
        login_done.verifier,
        None,
      )
    let assert Some(csrf) = ret.consent_csrf_token
    let assert Ok(code_res) =
      authorize_service.approve_consent_and_issue_code(
        deps,
        started.browser_cookie,
        ret.session_cookie,
        csrf,
      )
    let assert Ok(tok) =
      token_service.exchange_authorization_code(
        deps: deps,
        raw_code: credential.authorization_code_to_string(code_res.code),
        pkce_verifier: pkce_ver,
        client_id: cid("pg-ui-app"),
        redirect_uri: cb_uri("https://pg-app.example.com/cb"),
        raw_client_secret: Some(ui_issued.raw_secret),
        requested_resource: None,
      )
    tok
  }

  let tok = issue_pg_token("st-pg-ui", "user-pg-ui")

  let call_userinfo = fn(method: http.Method, token: String) {
    let req =
      request.new()
      |> request.set_method(method)
      |> request.set_scheme(http.Https)
      |> request.set_host("id.example.com")
      |> request.set_path("/oauth/userinfo")
      |> request.set_header("authorization", "Bearer " <> token)
    http_public.handle(deps, pub_cfg, req)
  }
  let count_table = fn(table_name: String) {
    let assert Ok(pog.Returned(rows: [count], ..)) =
      pog.query("SELECT count(*)::integer FROM " <> table_name)
      |> pog.returning(decode.at([0], decode.int))
      |> pog.execute(conn)
    count
  }

  let grants_before = count_table("grants")
  let sessions_before = count_table("sessions")
  let flows_before = count_table("flows")
  let rts_before = count_table("refresh_tokens")
  let consents_before = count_table("consents")
  let bcl_before = count_table("kagura_jobs")

  let r_get = call_userinfo(http.Get, tok.access_token)
  assert r_get.status == 200
  assert response.get_header(r_get, "cache-control") == Ok("no-store")
  assert json.parse(r_get.body, decode.at(["sub"], decode.string))
    == Ok("user-pg-ui")
  assert json.parse(r_get.body, decode.at(["name"], decode.string))
    == Ok("PG User")
  assert json.parse(r_get.body, decode.at(["email"], decode.string))
    == Error(
      json.UnableToDecode([decode.DecodeError("Field", "Nothing", ["email"])]),
    )

  let r_post = call_userinfo(http.Post, tok.access_token)
  assert r_post.status == 200
  assert json.parse(r_post.body, decode.at(["name"], decode.string))
    == Ok("PG User")

  // Zero writes from UserInfo calls.
  assert count_table("grants") == grants_before
  assert count_table("sessions") == sessions_before
  assert count_table("flows") == flows_before
  assert count_table("refresh_tokens") == rts_before
  assert count_table("consents") == consents_before
  assert count_table("kagura_jobs") == bcl_before

  // Key rotation lifecycle: Retired within retain_until succeeds (even when exp > retain_until!);
  // at retain_until fails 401; RevokedCompromised fails immediately with 401.
  let assert Ok(#(pg_k1_pub, pg_k1_wrapped)) =
    types.with_read_tx(deps, fn(repos) {
      let assert Ok(Some(ring)) = repos.get_keyring()
      let assert Ok(rec) = kukuri_keyring.get_key(ring, kid("pg-ui-k1"))
      let assert Ok(Some(w)) = repos.get_private_key(kid("pg-ui-k1"))
      Ok(#(rec.public_key, w))
    })
  let assert Ok(pg_k1_priv) =
    deps.key_protector.unwrap_private_key(kid("pg-ui-k1"), pg_k1_wrapped)
  let now_ret = fake_clock.as_clock(clock).now()
  let now_ret_s = mikoshi_kernel.timestamp_to_unix_seconds(now_ret)
  let assert Ok(long_pg_k1_tok) =
    deps.crypto.sign_rs256_jws(
      kid("pg-ui-k1"),
      pg_k1_pub,
      claims.AccessTokenJwt,
      pg_k1_priv,
      dict.from_list([
        #("iss", mikoshi_contracts.StringClaim("https://id.example.com")),
        #("aud", mikoshi_contracts.StringClaim("https://id.example.com")),
        #("sub", mikoshi_contracts.StringClaim("user-pg-ui")),
        #("client_id", mikoshi_contracts.StringClaim("pg-ui-app")),
        #("scope", mikoshi_contracts.StringClaim("openid profile")),
        #("jti", mikoshi_contracts.StringClaim("jti-pg-long-1")),
        #("iat", mikoshi_contracts.IntClaim(now_ret_s)),
        #("exp", mikoshi_contracts.IntClaim(now_ret_s + 600)),
      ]),
    )

  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("pg-ui-k2"))
  let _ = fake_clock.advance_seconds(clock, deps.config.min_key_publish_seconds)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("pg-ui-k2"))
  let now_after_promote = fake_clock.as_clock(clock).now()
  let assert Ok(retain_until) =
    mikoshi_kernel.timestamp_add_seconds(
      now_after_promote,
      deps.config.min_key_retain_seconds,
    )
  let assert Ok(Nil) =
    admin_service.retire_key(deps, kid("pg-ui-k1"), retain_until)
  assert call_userinfo(http.Get, tok.access_token).status == 200
  assert call_userinfo(http.Get, long_pg_k1_tok).status == 200

  let _ =
    fake_clock.advance_seconds(clock, deps.config.min_key_retain_seconds - 1)
  assert call_userinfo(http.Get, long_pg_k1_tok).status == 200

  let _ = fake_clock.advance_seconds(clock, 1)
  assert call_userinfo(http.Get, long_pg_k1_tok).status == 401
  assert call_userinfo(http.Get, tok.access_token).status == 401

  // Issue a fresh token signed by pg-ui-k2, verify SubjectInactive (401) & TemporarilyUnavailable (503, no WWW-Auth)
  // with zero DB writes, then promote pg-ui-k3 and compromise-revoke pg-ui-k2 -> immediate 401.
  let tok2 = issue_pg_token("st-pg-ui-2", "user-pg-ui-2")
  assert call_userinfo(http.Get, tok2.access_token).status == 200
  let grants_mid = count_table("grants")
  let sessions_mid = count_table("sessions")
  let call_with_deps = fn(d: types.Deps, token: String) {
    let req =
      request.new()
      |> request.set_method(http.Get)
      |> request.set_scheme(http.Https)
      |> request.set_host("id.example.com")
      |> request.set_path("/oauth/userinfo")
      |> request.set_header("authorization", "Bearer " <> token)
    http_public.handle(d, pub_cfg, req)
  }
  let r_inactive =
    call_with_deps(
      types.with_userinfo_claims(
        deps,
        userinfo_claims.oidc_userinfo_claims_with_active_user_loader(fn(_s) {
          Error(userinfo_claims.SubjectInactive)
        }),
      ),
      tok2.access_token,
    )
  assert r_inactive.status == 401
  assert response.get_header(r_inactive, "www-authenticate")
    == Ok("Bearer realm=\"kukuri\", error=\"invalid_token\"")
  let r_unavail =
    call_with_deps(
      types.with_userinfo_claims(
        deps,
        userinfo_claims.oidc_userinfo_claims_with_active_user_loader(fn(_s) {
          Error(userinfo_claims.TemporarilyUnavailable("user db timeout"))
        }),
      ),
      tok2.access_token,
    )
  assert r_unavail.status == 503
  assert response.get_header(r_unavail, "www-authenticate") == Error(Nil)
  assert count_table("grants") == grants_mid
  assert count_table("sessions") == sessions_mid

  let assert Ok(Nil) = admin_service.add_publish_only_key(deps, kid("pg-ui-k3"))
  let _ = fake_clock.advance_seconds(clock, deps.config.min_key_publish_seconds)
  let assert Ok(Nil) = admin_service.promote_key(deps, kid("pg-ui-k3"))
  let assert Ok(Nil) =
    admin_service.revoke_key_compromised(deps, kid("pg-ui-k2"), "compromised")
  assert call_userinfo(http.Get, tok2.access_token).status == 401
}

pub fn pg_reentrancy_guard_isolates_independent_stores_test() {
  let conn = start_pg_pool("reentrancy_iso", 2)
  let s1 = pg_store.new_store(conn)
  let s2 = pg_store.new_store(conn)

  // Two independent Store instances on the same process must not trip each other.
  assert store.with_transaction(s1, fn(e) { e }, fn(_r1) {
      store.with_transaction(s2, fn(e) { e }, fn(_r2) { Ok(Nil) })
    })
    == Ok(Nil)

  // True reentrancy on the same Store is still rejected.
  assert store.with_transaction(s1, fn(e) { e }, fn(_r1) {
      store.with_transaction(s1, fn(e) { e }, fn(_r2) { Ok(Nil) })
    })
    == Error(store.StorageFailure("reentrant_transaction_not_supported"))
  assert store.with_transaction(s1, fn(e) { e }, fn(_r1) {
      store.with_read_transaction(s1, fn(e) { e }, fn(_r2) { Ok(Nil) })
    })
    == Error(store.StorageFailure("reentrant_transaction_not_supported"))
}

pub fn postgres_store_does_not_rerun_transaction_after_enqueue_timeout_test() {
  let conn = start_pg_pool("enqueue_timeout", 2)
  let blocker_conn = start_pg_pool("enqueue_timeout_blocker", 1)
  let s = pg_store.new_store(conn)
  let assert Ok(oidc_sid) = kukuri_session.new_oidc_sid("oidc-timeout-1")
  let job =
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("s-timeout-1"),
      oidc_sid: oidc_sid,
      subject: sub("sub-timeout"),
      client_id: cid("c-timeout-1"),
      logout_uri: bcl_uri("https://app1.example.com/bcl"),
      triggered_at: ts(1_700_000_000),
      reason: kukuri_session.AdminRevoked,
    )

  // Hold kagura_jobs for longer than the default 5s query timeout.
  let blocker_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let _ =
        pog.query(
          "DO $$ BEGIN LOCK TABLE kagura_jobs IN ACCESS EXCLUSIVE MODE; PERFORM pg_sleep(30); END $$",
        )
        |> pog.timeout(40_000)
        |> pog.execute(blocker_conn)
      process.send(blocker_done, Nil)
    })
  let blocker_pid = wait_for_kagura_jobs_lock(conn, 100)

  let runs = process.new_subject()
  let outcome = {
    use <- exception.defer(fn() {
      let _ =
        pog.query("SELECT pg_cancel_backend($1::integer)")
        |> pog.parameter(pog.int(blocker_pid))
        |> pog.execute(conn)
      let _ = process.receive(blocker_done, within: 5000)
      Nil
    })
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      process.send(runs, Nil)
      repos.enqueue_bcl_jobs([job])
    })
  }

  assert outcome == Error(store.Retryable("query_timeout"))
  assert process.receive(runs, within: 0) == Ok(Nil)
  assert process.receive(runs, within: 0) == Error(Nil)
}

/// Waits until some backend holds the exclusive lock and returns its pid.
fn wait_for_kagura_jobs_lock(conn: pog.Connection, attempts_left: Int) -> Int {
  let assert Ok(pog.Returned(rows:, ..)) =
    pog.query(
      "SELECT pid FROM pg_locks WHERE relation = 'kagura_jobs'::regclass AND mode = 'AccessExclusiveLock' AND granted",
    )
    |> pog.returning(decode.at([0], decode.int))
    |> pog.execute(conn)
  case rows {
    [pid, ..] -> pid
    [] -> {
      assert attempts_left > 0
      process.sleep(20)
      wait_for_kagura_jobs_lock(conn, attempts_left - 1)
    }
  }
}

pub fn postgres_login_cancelled_pending_return_roundtrip_and_purge_test() {
  let conn = start_pg_pool("cancel_pending", 2)
  // Running migrate() again must remain an idempotent no-op after constraint update.
  assert pg_schema.migrate(conn) == Ok(Nil)

  let c = adapter.default_crypto()
  let clock = fake_clock.new(ts(1_700_000_000))
  let s = pg_store.new_store(conn)
  let issuer = iss_uri("https://id.example.com")
  let assert Ok(deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: test_key_protector(c),
    )

  let assert Ok(_) =
    admin_service.register_public_client(
      deps: deps,
      id: cid("pg-cancel-pub"),
      redirect_uris: [cb_uri("https://spa.example.com/cb")],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      backchannel_logout_uri: None,
    )
  let req =
    make_auth_request(
      cid("pg-cancel-pub"),
      cb_uri("https://spa.example.com/cb"),
      [scope("openid")],
      [],
      "pg-cancel-pkce-verifier-0123456789abcdef012345",
    )
  let assert Ok(started) =
    authorize_service.start_public_authorization(deps, req, None)
  let assert Ok(cancelled) =
    authorize_service.cancel_external_login(deps, started.auth_flow_id)

  // Reloading from PG18 decodes LoginCancelledPendingReturn cleanly.
  let assert Ok(Some(reloaded)) =
    types.with_read_tx(deps, fn(repos) {
      repos.get_flow(started.auth_flow_id) |> result.map_error(types.Storage)
    })
  assert kukuri_flow.flow_state_kind(kukuri_flow.flow_state(reloaded))
    == kukuri_flow.LoginCancelledPendingReturnState

  // Valid callback transitions flow to FlowTerminated(_, Cancelled).
  let assert Ok(types.LoginCallbackCancelled(denial)) =
    authorize_service.verify_login_callback(
      deps,
      started.browser_cookie,
      cancelled.verifier,
      None,
    )
  assert denial.error == types.RedirectAccessDenied
  let assert Ok(Some(terminated)) =
    types.with_read_tx(deps, fn(repos) {
      repos.get_flow(started.auth_flow_id) |> result.map_error(types.Storage)
    })
  assert kukuri_flow.flow_state_kind(kukuri_flow.flow_state(terminated))
    == kukuri_flow.FlowTerminatedState

  // Expired LoginCancelledPendingReturn flow is purged cleanly by purge_expired.
  let assert Ok(started2) =
    authorize_service.start_public_authorization(deps, req, None)
  let assert Ok(_) =
    authorize_service.cancel_external_login(deps, started2.auth_flow_id)
  let _ =
    fake_clock.advance_seconds(clock, deps.config.verifier_ttl_seconds + 1)
  let assert Ok(purged) = admin_service.purge_expired(deps, deps.clock.now())
  assert purged.flows_deleted >= 1
  let assert Ok(None) =
    types.with_read_tx(deps, fn(repos) {
      repos.get_flow(started2.auth_flow_id) |> result.map_error(types.Storage)
    })
}

pub fn pg_schema_versioned_migrations_test() {
  let conn = start_pg_pool("ver_mig", 6)
  use <- exception.defer(fn() {
    let _ =
      pog.query(
        "DROP TABLE IF EXISTS kukuri_schema_migrations, kagura_schema_migrations",
      )
      |> pog.execute(conn)
    let _ = pg_schema.migrate(conn)
    Nil
  })

  // 1. Read-only migration_status before tracking tables exist does not create them.
  let assert Ok(_) =
    pog.query(
      "DROP TABLE IF EXISTS kukuri_schema_migrations, kagura_schema_migrations",
    )
    |> pog.execute(conn)
  let assert Ok(status_before) = pg_schema.migration_status(conn)
  assert status_before.kukuri_applied == []
  assert list.map(status_before.kukuri_pending, fn(m) { m.version }) == [1, 2]
  assert status_before.kagura_applied == []
  assert list.map(status_before.kagura_pending, fn(m) { m.version }) == [1]
  let assert Ok(pog.Returned(rows: [kukuri_exists], ..)) =
    pog.query("SELECT to_regclass('kukuri_schema_migrations') IS NOT NULL")
    |> pog.returning(decode.at([0], decode.bool))
    |> pog.execute(conn)
  let assert Ok(pog.Returned(rows: [kagura_exists], ..)) =
    pog.query("SELECT to_regclass('kagura_schema_migrations') IS NOT NULL")
    |> pog.returning(decode.at([0], decode.bool))
    |> pog.execute(conn)
  assert !kukuri_exists
  assert !kagura_exists

  // 2. Concurrent migrate() calls from 4 unlinked workers all succeed under advisory lock.
  let done_box = process.new_subject()
  list.each([1, 2, 3, 4], fn(_) {
    let _ =
      process.spawn_unlinked(fn() {
        process.send(done_box, pg_schema.migrate(conn))
      })
    Nil
  })
  let results =
    list.map([1, 2, 3, 4], fn(_) {
      let assert Ok(res) = process.receive(done_box, within: 10_000)
      res
    })
  assert results == [Ok(Nil), Ok(Nil), Ok(Nil), Ok(Nil)]

  let assert Ok(status_after) = pg_schema.migration_status(conn)
  assert status_after.kukuri_pending == []
  assert status_after.kagura_pending == []
  let assert [k_v1, k_v2] = status_after.kukuri_applied
  assert k_v1.version == 1
  assert k_v1.name == "initial_kukuri_schema"
  assert k_v1.applied_at_unix > 0
  assert k_v2.version == 2
  assert k_v2.name == "subject_withdrawals"
  let assert [g_v1] = status_after.kagura_applied
  assert g_v1.version == 1
  assert g_v1.name == "initial_kagura_schema"

  // 2b. Verify kukuri advisory lock (1801545586, 3) actually serializes callers.
  let adv_held = process.new_subject()
  let adv_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let adv_release = process.new_subject()
      let assert Ok(Nil) =
        pog.transaction(conn, fn(tx) {
          let assert Ok(_) =
            pog.query(
              "SELECT 1 FROM pg_advisory_xact_lock(1801545586::integer, 3::integer)",
            )
            |> pog.returning(decode.at([0], decode.int))
            |> pog.execute(tx)
          process.send(adv_held, adv_release)
          let _ = process.receive(adv_release, within: 5000)
          Ok(Nil)
        })
      process.send(adv_done, Nil)
    })
  let assert Ok(adv_release) = process.receive(adv_held, within: 5000)
  let waiter_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      process.send(waiter_done, pg_schema.migrate(conn))
    })
  assert wait_for_ungranted_advisory_lock(conn, 50)
  assert process.receive(waiter_done, within: 0) == Error(Nil)
  process.send(adv_release, Nil)
  assert process.receive(adv_done, within: 5000) == Ok(Nil)
  assert process.receive(waiter_done, within: 5000) == Ok(Ok(Nil))

  // 3. Up-to-date migrate() finishes while reader still holds AccessShareLock
  // on clients and kagura_executions (proves no AccessExclusiveLock block).
  let lock_held = process.new_subject()
  let reader_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let release_lock = process.new_subject()
      let assert Ok(Nil) =
        pog.transaction(conn, fn(tx) {
          let assert Ok(_) =
            pog.query("SELECT count(*) FROM clients") |> pog.execute(tx)
          let assert Ok(_) =
            pog.query("SELECT count(*) FROM kagura_executions")
            |> pog.execute(tx)
          process.send(lock_held, release_lock)
          let _ = process.receive(release_lock, within: 5000)
          Ok(Nil)
        })
      process.send(reader_done, Nil)
    })
  let assert Ok(release_lock) = process.receive(lock_held, within: 5000)
  assert pg_schema.migrate(conn) == Ok(Nil)
  assert process.receive(reader_done, within: 0) == Error(Nil)
  process.send(release_lock, Nil)
  let assert Ok(Nil) = process.receive(reader_done, within: 5000)

  // 4. truncate_all preserves both migration tracking tables.
  let assert Ok(Nil) = pg_schema.truncate_all(conn)
  let assert Ok(status_post_trunc) = pg_schema.migration_status(conn)
  assert list.length(status_post_trunc.kukuri_applied) == 2
  assert list.length(status_post_trunc.kagura_applied) == 1

  // 4b. Pre-Track-3A upgrade: existing rows preserved when tracking tables are absent.
  let assert Ok(_) =
    pog.query(
      "INSERT INTO clients (id, redirect_uris, allowed_scopes, allowed_resources, client_kind)
       VALUES ('pre-3a-pub', ARRAY['https://app.example.com/cb'], ARRAY['openid'], ARRAY[]::text[], 'public')",
    )
    |> pog.execute(conn)
  let assert Ok(_) =
    pog.query(
      "DROP TABLE IF EXISTS kukuri_schema_migrations, kagura_schema_migrations",
    )
    |> pog.execute(conn)
  assert pg_schema.migrate(conn) == Ok(Nil)
  let assert Ok(pog.Returned(rows: [client_count], ..)) =
    pog.query("SELECT count(*)::integer FROM clients WHERE id = 'pre-3a-pub'")
    |> pog.returning(decode.at([0], decode.int))
    |> pog.execute(conn)
  assert client_count == 1
  let assert Ok(status_upgraded) = pg_schema.migration_status(conn)
  assert status_upgraded.kukuri_pending == []
  assert status_upgraded.kagura_pending == []

  // 5. Unknown future version is tolerated; name mismatch fails closed (kukuri and kagura).
  let assert Ok(_) =
    pog.query(
      "INSERT INTO kukuri_schema_migrations (version, name, applied_at)
       VALUES (999, 'future_kukuri_migration', 1700000000)",
    )
    |> pog.execute(conn)
  assert pg_schema.migrate(conn) == Ok(Nil)
  let assert Ok(status_future) = pg_schema.migration_status(conn)
  assert list.map(status_future.kukuri_applied, fn(a) { a.version })
    == [1, 2, 999]
  let assert Ok(_) =
    pog.query("DELETE FROM kukuri_schema_migrations WHERE version = 999")
    |> pog.execute(conn)

  let assert Ok(_) =
    pog.query(
      "UPDATE kagura_schema_migrations SET name = 'tampered_kagura' WHERE version = 1",
    )
    |> pog.execute(conn)
  assert pg_schema.migrate(conn)
    == Error(store.StorageFailure("migration_name_mismatch:v1"))
  assert pg_schema.migration_status(conn)
    == Error(store.StorageFailure("migration_name_mismatch:v1"))
  let assert Ok(_) =
    pog.query(
      "UPDATE kagura_schema_migrations SET name = 'initial_kagura_schema' WHERE version = 1",
    )
    |> pog.execute(conn)

  let assert Ok(_) =
    pog.query(
      "UPDATE kukuri_schema_migrations SET name = 'tampered' WHERE version = 1",
    )
    |> pog.execute(conn)
  assert pg_schema.migrate(conn)
    == Error(store.StorageFailure("migration_name_mismatch:v1"))
  assert pg_schema.migration_status(conn)
    == Error(store.StorageFailure("migration_name_mismatch:v1"))
}

fn wait_for_ungranted_advisory_lock(
  conn: pog.Connection,
  remaining: Int,
) -> Bool {
  case remaining <= 0 {
    True -> False
    False -> {
      let assert Ok(pog.Returned(rows: [waiting], ..)) =
        pog.query(
          "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted)",
        )
        |> pog.returning(decode.at([0], decode.bool))
        |> pog.execute(conn)
      case waiting {
        True -> True
        False -> {
          process.sleep(20)
          wait_for_ungranted_advisory_lock(conn, remaining - 1)
        }
      }
    }
  }
}

pub fn pg_rewrap_private_keys_atomicity_and_rotation_test() {
  let conn = start_pg_pool("rewrap_keys", 4)
  let c = adapter.default_crypto()
  let kek1 = c.random_bytes(32)
  let kek2 = c.random_bytes(32)
  let kek3 = c.random_bytes(32)
  let kek4 = c.random_bytes(32)
  let assert Ok(p1) = adapter.jwe_aes256_gcm_key_protector(kek1)
  let assert Ok(p2) = adapter.jwe_aes256_gcm_key_protector(kek2)
  let assert Ok(p3) = adapter.jwe_aes256_gcm_key_protector(kek3)
  let assert Ok(p4) = adapter.jwe_aes256_gcm_key_protector(kek4)
  let assert Ok(#(cur_3, fb_2_1)) =
    adapter.jwe_aes256_gcm_rewrap_protectors(kek3, [kek2, kek1])

  // 1. Empty table succeeds with zeroes.
  assert pg_store.rewrap_private_keys(
      conn,
      p2,
      Some(key_protector.as_unwrapper(p1)),
    )
    == Ok(pg_store.RewrapKeysSummary(total: 0, rewrapped: 0, already_current: 0))

  // 2. Multi-generation rotation: KEK_1 + KEK_2 + KEK_3 -> KEK_3 with fallback [KEK_2, KEK_1].
  let der1 = <<"mock-pkcs8-der-key-1":utf8>>
  let der2 = <<"mock-pkcs8-der-key-2":utf8>>
  let der3 = <<"mock-pkcs8-der-key-3":utf8>>
  let assert Ok(w1) = p1.wrap_private_key(kid("rw-k1"), der1)
  let assert Ok(w2) = p2.wrap_private_key(kid("rw-k2"), der2)
  let assert Ok(w3_cur) = p3.wrap_private_key(kid("rw-k3"), der3)
  let s = pg_store.new_store(conn)
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      use _ <- result.try(repos.insert_private_key(kid("rw-k1"), w1))
      use _ <- result.try(repos.insert_private_key(kid("rw-k2"), w2))
      repos.insert_private_key(kid("rw-k3"), w3_cur)
    })

  // Missing fallback fails cleanly with classified decrypt_failed code.
  assert pg_store.rewrap_private_keys(conn, p3, None)
    == Error(store.StorageFailure(
      "failed_to_unwrap_private_key:rw-k1:decrypt_failed",
    ))

  // Rewrap moves rw-k1 and rw-k2 to KEK_3, leaving rw-k3 untouched.
  assert pg_store.rewrap_private_keys(conn, cur_3, fb_2_1)
    == Ok(pg_store.RewrapKeysSummary(total: 3, rewrapped: 2, already_current: 1))
  // Second run is idempotent.
  assert pg_store.rewrap_private_keys(conn, cur_3, fb_2_1)
    == Ok(pg_store.RewrapKeysSummary(total: 3, rewrapped: 0, already_current: 3))

  // After retiring KEK_1 and KEK_2, all 3 keys unwrap under KEK_3 alone.
  let assert Ok(#(Some(rw_w1), Some(rw_w2), Some(rw_w3))) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      use a <- result.try(repos.get_private_key(kid("rw-k1")))
      use b <- result.try(repos.get_private_key(kid("rw-k2")))
      use d <- result.try(repos.get_private_key(kid("rw-k3")))
      Ok(#(a, b, d))
    })
  assert p3.unwrap_private_key(kid("rw-k1"), rw_w1) == Ok(der1)
  assert p3.unwrap_private_key(kid("rw-k2"), rw_w2) == Ok(der2)
  assert p3.unwrap_private_key(kid("rw-k3"), rw_w3) == Ok(der3)
  assert rw_w3 == w3_cur

  // 3. MVCC phantom-row protection: concurrent INSERT tx holding ROW EXCLUSIVE
  // forces rewrap_private_keys (SHARE ROW EXCLUSIVE) to wait until commit, then
  // rewraps the newly inserted row instead of missing it.
  let ins_held = process.new_subject()
  let ins_done = process.new_subject()
  let assert Ok(w1_late) = p1.wrap_private_key(kid("rw-late"), der1)
  let _ =
    process.spawn_unlinked(fn() {
      let ins_commit = process.new_subject()
      let assert Ok(Nil) =
        pog.transaction(conn, fn(tx) {
          let assert Ok(_) =
            pog.query(
              "INSERT INTO private_keys (key_id, wrapped_private_key) VALUES ('rw-late', $1::bytea)",
            )
            |> pog.parameter(pog.bytea(w1_late))
            |> pog.execute(tx)
          process.send(ins_held, ins_commit)
          let _ = process.receive(ins_commit, within: 5000)
          Ok(Nil)
        })
      process.send(ins_done, Nil)
    })
  let assert Ok(ins_commit) = process.receive(ins_held, within: 5000)
  let rw_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      process.send(
        rw_done,
        pg_store.rewrap_private_keys(
          conn,
          p2,
          Some(key_protector.as_unwrapper(p1)),
        ),
      )
    })
  process.sleep(80)
  assert process.receive(rw_done, within: 0) == Error(Nil)
  process.send(ins_commit, Nil)
  assert process.receive(ins_done, within: 5000) == Ok(Nil)
  // After ins_commit, rw-late (KEK_1) is visible, while rw-k1..3 are KEK_3 so
  // rewrap with (p2, Some(p1)) fails on rw-k1 — confirming rw-late was blocked
  // cleanly until commit. Re-run with (cur_3, fb_2_1) to prove rw-late is rewrapped!
  assert result.is_error(
    process.receive(rw_done, within: 5000)
    |> result.unwrap(Ok(pg_store.RewrapKeysSummary(0, 0, 0))),
  )
  assert pg_store.rewrap_private_keys(conn, cur_3, fb_2_1)
    == Ok(pg_store.RewrapKeysSummary(total: 4, rewrapped: 1, already_current: 3))
  let assert Ok(Some(rw_late_after)) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.get_private_key(kid("rw-late"))
    })
  assert p3.unwrap_private_key(kid("rw-late"), rw_late_after) == Ok(der1)

  // 4. Atomicity rollback using fallback p1 alone (not ring including p2).
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      use _ <- result.try(repos.delete_private_key(kid("rw-k1")))
      use _ <- result.try(repos.delete_private_key(kid("rw-k2")))
      use _ <- result.try(repos.delete_private_key(kid("rw-k3")))
      use _ <- result.try(repos.delete_private_key(kid("rw-late")))
      use w1_again <- result.try(
        p1.wrap_private_key(kid("rw-a"), der1)
        |> result.map_error(store.StorageFailure),
      )
      use w4 <- result.try(
        p4.wrap_private_key(kid("rw-b"), der2)
        |> result.map_error(store.StorageFailure),
      )
      use _ <- result.try(repos.insert_private_key(kid("rw-a"), w1_again))
      repos.insert_private_key(kid("rw-b"), w4)
    })

  assert pg_store.rewrap_private_keys(
      conn,
      p2,
      Some(key_protector.as_unwrapper(p1)),
    )
    == Error(store.StorageFailure(
      "failed_to_unwrap_private_key:rw-b:decrypt_failed",
    ))

  // Verify rw-a was NOT partially updated to KEK_2 (still encrypted only under KEK_1).
  let assert Ok(Some(still_w1)) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.get_private_key(kid("rw-a"))
    })
  assert result.is_error(p2.unwrap_private_key(kid("rw-a"), still_w1))
  assert p1.unwrap_private_key(kid("rw-a"), still_w1) == Ok(der1)

  // 5. Corrupt rows report classified codes (invalid_utf8, kid_mismatch)
  // without invoking fallback_unwrapper.
  let panic_fallback =
    key_protector.KeyUnwrapperPort(unwrap_private_key: fn(_, _) {
      panic as "fallback must not be called on structural error"
    })
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      use _ <- result.try(repos.delete_private_key(kid("rw-a")))
      use _ <- result.try(repos.delete_private_key(kid("rw-b")))
      repos.insert_private_key(kid("rw-utf8"), <<0xff, 0xfe>>)
    })
  assert pg_store.rewrap_private_keys(conn, p2, Some(panic_fallback))
    == Error(store.StorageFailure(
      "failed_to_unwrap_private_key:rw-utf8:invalid_utf8",
    ))

  let assert Ok(wrong_kid_wrapped) = p1.wrap_private_key(kid("other-kid"), der1)
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      use _ <- result.try(repos.delete_private_key(kid("rw-utf8")))
      repos.insert_private_key(kid("rw-kid"), wrong_kid_wrapped)
    })
  assert pg_store.rewrap_private_keys(conn, p2, Some(panic_fallback))
    == Error(store.StorageFailure(
      "failed_to_unwrap_private_key:rw-kid:kid_mismatch",
    ))
}

pub fn pg_migrate_and_rewrap_survive_lock_wait_beyond_5s_test() {
  let conn = start_pg_pool("wait_5s", 6)
  let c = adapter.default_crypto()
  let kek1 = c.random_bytes(32)
  let kek2 = c.random_bytes(32)
  let assert Ok(p1) = adapter.jwe_aes256_gcm_key_protector(kek1)
  let assert Ok(p2) = adapter.jwe_aes256_gcm_key_protector(kek2)
  let der = <<"mock-pkcs8-der-5s":utf8>>
  let assert Ok(w1) = p1.wrap_private_key(kid("rw-5s"), der)

  // Ensure schema is up to date and private_keys is empty before concurrent holds.
  assert pg_schema.migrate(conn) == Ok(Nil)
  let s = pg_store.new_store(conn)
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      repos.delete_private_key(kid("rw-5s"))
    })

  // Hold both locks concurrently for 5500ms (> pgo_pool's hardcoded 5000ms default)
  // so total wall time added is ~5.5s.
  let mig_held = process.new_subject()
  let mig_holder_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let release = process.new_subject()
      let assert Ok(Nil) =
        kagura_pg.transaction_with_timeout(conn, 15_000, fn(tx) {
          let assert Ok(_) =
            pog.query(
              "SELECT 1 FROM pg_advisory_xact_lock(1801545586::integer, 3::integer)",
            )
            |> pog.returning(decode.at([0], decode.int))
            |> pog.execute(tx)
          process.send(mig_held, release)
          let _ = process.receive(release, within: 10_000)
          Ok(Nil)
        })
      process.send(mig_holder_done, Nil)
    })

  let rw_held = process.new_subject()
  let rw_holder_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let release = process.new_subject()
      let assert Ok(Nil) =
        kagura_pg.transaction_with_timeout(conn, 15_000, fn(tx) {
          let assert Ok(_) =
            pog.query(
              "INSERT INTO private_keys (key_id, wrapped_private_key) VALUES ('rw-5s', $1::bytea)",
            )
            |> pog.parameter(pog.bytea(w1))
            |> pog.execute(tx)
          process.send(rw_held, release)
          let _ = process.receive(release, within: 10_000)
          Ok(Nil)
        })
      process.send(rw_holder_done, Nil)
    })

  let assert Ok(mig_release) = process.receive(mig_held, within: 5000)
  let assert Ok(rw_release) = process.receive(rw_held, within: 5000)

  let mig_waiter_done = process.new_subject()
  let rw_waiter_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      process.send(mig_waiter_done, pg_schema.migrate(conn))
    })
  let _ =
    process.spawn_unlinked(fn() {
      process.send(
        rw_waiter_done,
        pg_store.rewrap_private_keys(
          conn,
          p2,
          Some(key_protector.as_unwrapper(p1)),
        ),
      )
    })

  assert wait_for_ungranted_advisory_lock(conn, 50)
  process.sleep(5500)
  assert process.receive(mig_waiter_done, within: 0) == Error(Nil)
  assert process.receive(rw_waiter_done, within: 0) == Error(Nil)

  process.send(mig_release, Nil)
  process.send(rw_release, Nil)
  assert process.receive(mig_holder_done, within: 5000) == Ok(Nil)
  assert process.receive(rw_holder_done, within: 5000) == Ok(Nil)
  assert process.receive(mig_waiter_done, within: 5000) == Ok(Ok(Nil))
  assert process.receive(rw_waiter_done, within: 5000)
    == Ok(
      Ok(pg_store.RewrapKeysSummary(total: 1, rewrapped: 1, already_current: 0)),
    )

  let assert Ok(Some(rw_after)) =
    store.with_read_transaction(s, fn(e) { e }, fn(repos) {
      repos.get_private_key(kid("rw-5s"))
    })
  assert p2.unwrap_private_key(kid("rw-5s"), rw_after) == Ok(der)
}

pub fn codec_map_query_error_classifies_57014_non_retryable_test() {
  assert codec.map_query_error(pog.PostgresqlError(
      code: "55P03",
      name: "lock_not_available",
      message: "canceling statement due to lock timeout",
    ))
    == store.Retryable("pg_transient:55P03")
  assert codec.map_query_error(pog.PostgresqlError(
      code: "57014",
      name: "query_canceled",
      message: "canceling statement due to statement timeout",
    ))
    == store.StorageFailure("pg_error:57014:query_canceled")
  assert codec.map_query_error(pog.PostgresqlError(
      code: "40001",
      name: "serialization_failure",
      message: "",
    ))
    == store.Retryable("serialization_failure")
  assert codec.map_query_error(pog.PostgresqlError(
      code: "40P01",
      name: "deadlock_detected",
      message: "",
    ))
    == store.Retryable("deadlock_detected")
  assert codec.map_query_error(pog.QueryTimeout)
    == store.Retryable("query_timeout")
  assert codec.map_query_error(pog.ConnectionUnavailable)
    == store.Retryable("connection_unavailable")
}

/// `withdraw_subject` and a login callback for the same subject are serialized even
/// when the subject has no withdrawal row yet, so neither order leaves a live session.
pub fn pg_withdraw_subject_and_login_callback_are_serialized_test() {
  let conn = start_pg_pool("withdraw_race", 4)
  let #(deps, clock, _c) =
    make_pg_deps(
      conn,
      1_700_000_000,
      id_token_claims.default_oidc_id_token_claims(),
    )
  let client_id = cid("withdraw-spa")
  let cb = cb_uri("https://spa.example.com/cb")
  let assert Ok(_) =
    admin_service.register_public_client(
      deps: deps,
      id: client_id,
      redirect_uris: [cb],
      allowed_scopes: [scope("openid")],
      allowed_resources: [],
      backchannel_logout_uri: None,
    )
  let completed_login = fn(subject) {
    let assert Ok(started) =
      authorize_service.start_public_authorization(
        deps,
        make_auth_request(
          client_id,
          cb,
          [scope("openid")],
          [],
          "pkce-withdraw-race-0123456789abcdefghij-012",
        ),
        None,
      )
    let assert Ok(material) =
      mikoshi_contracts.new_claim_material(1, dict.new())
    let assert Ok(login) =
      authorize_service.complete_external_login(
        deps,
        started.auth_flow_id,
        authn.TrustedDirectLogin(
          subject: subject,
          authenticated_at: deps.clock.now(),
          amr: ["pwd"],
          acr: None,
          claim_material: material,
        ),
      )
    #(started.browser_cookie, login.verifier)
  }
  let callback = fn(d, login: #(_, _)) {
    authorize_service.verify_login_callback(d, login.0, login.1, None)
  }
  let withdraw = fn(d, subject) {
    admin_service.withdraw_subject(
      d,
      subject,
      kukuri_session.AdminRevoked,
      grant.AdminRevoked,
    )
  }
  // Runs `first` until it holds the subject lock, starts `second`, waits until
  // PostgreSQL reports it blocked, then lets `first` finish.
  let race = fn(first: fn(types.Deps) -> a, second: fn(types.Deps) -> b) {
    let paused = process.new_subject()
    let first_done = process.new_subject()
    let second_done = process.new_subject()
    let _ =
      process.spawn_unlinked(fn() {
        let release = process.new_subject()
        let pause = fn() {
          process.send(paused, release)
          let _ = process.receive(release, within: 5000)
          Nil
        }
        let paused_store =
          store.Store(..deps.store, run_transaction: fn(body) {
            deps.store.run_transaction(fn(repos) {
              body(
                store.Repositories(
                  ..repos,
                  record_subject_withdrawal: fn(subject, now) {
                    let recorded = repos.record_subject_withdrawal(subject, now)
                    pause()
                    recorded
                  },
                  get_subject_withdrawn_at: fn(subject) {
                    let found = repos.get_subject_withdrawn_at(subject)
                    pause()
                    found
                  },
                ),
              )
            })
          })
        process.send(first_done, first(types.Deps(..deps, store: paused_store)))
      })
    let assert Ok(release) = process.receive(paused, within: 5000)
    let _ =
      process.spawn_unlinked(fn() { process.send(second_done, second(deps)) })
    assert wait_for_ungranted_advisory_lock(conn, 100)
    process.send(release, Nil)
    let assert Ok(first_result) = process.receive(first_done, within: 5000)
    let assert Ok(second_result) = process.receive(second_done, within: 5000)
    #(first_result, second_result)
  }

  // Callback wins: the waiting withdrawal sees and terminates the new session.
  let alice = sub("race-alice")
  let alice_login = completed_login(alice)
  let #(alice_callback, alice_withdrawal) =
    race(callback(_, alice_login), withdraw(_, alice))
  let assert Ok(types.LoginCallbackCompleted(_)) = alice_callback
  let assert Ok(types.SubjectWithdrawalStats(sessions_terminated: 1, ..)) =
    alice_withdrawal

  // Withdrawal wins: the waiting callback sees the withdrawal and is rejected.
  let bob = sub("race-bob")
  let bob_login = completed_login(bob)
  let #(bob_withdrawal, bob_callback) =
    race(withdraw(_, bob), callback(_, bob_login))
  let assert Ok(types.SubjectWithdrawalStats(sessions_terminated: 0, ..)) =
    bob_withdrawal
  assert bob_callback == Error(types.Flow(kukuri_flow.FlowAlreadyTerminated))

  // A flow started after the withdrawal works again.
  let withdrawn_at = deps.clock.now()
  let _ = fake_clock.advance_seconds(clock, 1)
  let bob_again = completed_login(bob)
  let assert Ok(types.LoginCallbackCompleted(_)) = callback(deps, bob_again)

  // Recording never moves backwards, and purge keeps the time while an older flow
  // can still return.
  let read_withdrawn_at = fn() {
    let assert Ok(found) =
      types.with_read_tx(deps, fn(repos) {
        repos.get_subject_withdrawn_at(bob) |> result.map_error(types.Storage)
      })
    found
  }
  let assert Ok(Nil) =
    types.with_tx(deps, fn(repos) {
      repos.record_subject_withdrawal(bob, ts(1_600_000_000))
      |> result.map_error(types.Storage)
    })
  assert read_withdrawn_at() == Some(withdrawn_at)
  let _pending = completed_login(sub("race-carol"))
  let assert Ok(_) = withdraw(deps, bob)
  let assert Ok(_) = admin_service.purge_expired(deps, deps.clock.now())
  assert read_withdrawn_at() == Some(deps.clock.now())
  let _ = fake_clock.advance_seconds(clock, 10_000)
  let assert Ok(_) = admin_service.purge_expired(deps, deps.clock.now())
  assert read_withdrawn_at() == None
}

pub fn composed_write_tx_rollback_and_commit_pg_test() {
  let conn = start_pg_pool("composed_tx", 2)
  let assert Ok(_) =
    pog.query(
      "CREATE TABLE IF NOT EXISTS phase2_tx_scratch (id TEXT PRIMARY KEY)",
    )
    |> pog.execute(conn)
  use <- exception.defer(fn() {
    let _ =
      pog.query("DROP TABLE IF EXISTS phase2_tx_scratch") |> pog.execute(conn)
    Nil
  })
  let assert Ok(_) =
    pog.query("TRUNCATE TABLE phase2_tx_scratch") |> pog.execute(conn)

  let notifier_box = process.new_subject()
  let noop = notifier.noop_notifier()
  let notifier_port =
    notifier.NotifierPort(
      notify: fn(sig) { process.send(notifier_box, sig) },
      subscribe: noop.subscribe,
      unsubscribe: noop.unsubscribe,
    )
  let composed = pg_store.new_composed_store_with_notifier(conn, notifier_port)
  let app_store = pg_store.store_from_composed(composed)
  let assert Ok(issuer) =
    mikoshi_kernel.new_issuer_uri("https://id.example.com")
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let clock = fake_clock.new(ts(1_700_000_000))
  let assert Ok(deps) =
    types.new_deps_with_ports(
      config: types.default_config(issuer),
      store: app_store,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      authn: authn.trusted_in_process_authn(),
      key_protector: kp,
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("k-p2-pg"))
  let assert Ok(redirect) =
    mikoshi_kernel.new_redirect_uri("https://rp.example.com/cb")
  let assert Ok(bcl_uri) =
    mikoshi_kernel.new_backchannel_logout_uri("https://rp.example.com/bcl")
  let assert Ok(#(_client, issued_rp_secret)) =
    admin_service.register_confidential_client(
      deps,
      cid("rp-p2"),
      [redirect],
      [scope("openid"), scope("offline_access")],
      [],
      Some(bcl_uri),
      "sec-pg",
    )

  let verifier = "verifier-pg-0123456789abcdefghijklmnopqrstuvwxyz"
  let req =
    make_auth_request(
      cid("rp-p2"),
      redirect,
      [scope("openid"), scope("offline_access")],
      [],
      verifier,
    )
  let assert Ok(par) =
    authorize_service.submit_par(deps, req, Some(issued_rp_secret.raw_secret))
  let assert Ok(start) =
    authorize_service.start_authorization_from_par(
      deps,
      cid("rp-p2"),
      credential.par_request_uri_to_string(par.request_uri),
      None,
    )
  let assert Ok(material) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login) =
    authorize_service.complete_external_login_with_cookie(
      deps,
      start.browser_cookie,
      authn.TrustedDirectLogin(
        subject: sub("u-pg"),
        authenticated_at: deps.clock.now(),
        amr: ["ext_oidc"],
        acr: None,
        claim_material: material,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret)) =
    authorize_service.verify_login_callback(
      deps,
      start.browser_cookie,
      login.verifier,
      None,
    )
  let assert Some(csrf) = ret.consent_csrf_token
  let assert Ok(code_res) =
    authorize_service.approve_consent_and_issue_code(
      deps,
      start.browser_cookie,
      ret.session_cookie,
      csrf,
    )
  let assert Ok(_) =
    token_service.exchange_authorization_code(
      deps: deps,
      raw_code: credential.authorization_code_to_string(code_res.code),
      client_id: cid("rp-p2"),
      raw_client_secret: Some(issued_rp_secret.raw_secret),
      redirect_uri: redirect,
      pkce_verifier: verifier,
      requested_resource: None,
    )

  let now = ts(1_700_000_100)
  // 1) Outer abort MUST roll back both the scratch row and withdraw_subject_with_repos.
  let aborted =
    pg_store.run_composed_write_tx(composed, fn(tx_conn, repos, classify) {
      use _ <- result.try(
        pog.query("INSERT INTO phase2_tx_scratch (id) VALUES ($1)")
        |> pog.parameter(pog.text("rb-1"))
        |> pog.execute(tx_conn)
        |> result.map_error(fn(qerr) { pg_store.AbortStore(classify(qerr)) }),
      )
      use _ <- result.try(
        admin_service.withdraw_subject_with_repos(
          repos,
          sub("u-pg"),
          now,
          kukuri_session.AdminRevoked,
          grant.AdminRevoked,
        )
        |> result.map_error(fn(e) { pg_store.AbortBusiness(e) }),
      )
      Error(pg_store.AbortBusiness(types.NotFound("simulated_outer_failure")))
    })
  assert aborted
    == Error(
      pg_store.ComposedTxAborted(types.NotFound("simulated_outer_failure")),
    )
  assert p2_count_rows(conn, "SELECT count(*)::int FROM phase2_tx_scratch") == 0
  assert p2_count_rows(
      conn,
      "SELECT count(*)::int FROM subject_withdrawals WHERE subject = 'u-pg'",
    )
    == 0
  assert p2_count_rows(
      conn,
      "SELECT count(*)::int FROM sessions WHERE subject = 'u-pg' AND terminated_at IS NULL",
    )
    == 1
  assert p2_count_rows(
      conn,
      "SELECT count(*)::int FROM refresh_tokens WHERE revoked_at IS NULL",
    )
    == 1
  assert p2_count_rows(conn, "SELECT count(*)::int FROM kagura_jobs") == 0
  assert process.receive(notifier_box, within: 50) == Error(Nil)

  // 2) Commit succeeds atomically for scratch row + withdrawal + BCL job.
  let assert Ok(stats) =
    pg_store.run_composed_write_tx(composed, fn(tx_conn, repos, classify) {
      use _ <- result.try(
        pog.query("INSERT INTO phase2_tx_scratch (id) VALUES ($1)")
        |> pog.parameter(pog.text("ok-1"))
        |> pog.execute(tx_conn)
        |> result.map_error(fn(qerr) { pg_store.AbortStore(classify(qerr)) }),
      )
      admin_service.withdraw_subject_with_repos(
        repos,
        sub("u-pg"),
        now,
        kukuri_session.AdminRevoked,
        grant.AdminRevoked,
      )
      |> result.map_error(fn(e) { pg_store.AbortBusiness(e) })
    })
  assert stats.sessions_terminated == 1
  assert stats.grants_revoked == 1
  assert stats.consents_deleted == 1
  assert stats.bcl_jobs_enqueued == 1
  assert p2_count_rows(conn, "SELECT count(*)::int FROM phase2_tx_scratch") == 1
  assert p2_count_rows(
      conn,
      "SELECT count(*)::int FROM subject_withdrawals WHERE subject = 'u-pg'",
    )
    == 1
  assert p2_count_rows(
      conn,
      "SELECT count(*)::int FROM sessions WHERE subject = 'u-pg' AND terminated_at IS NULL",
    )
    == 0
  assert p2_count_rows(
      conn,
      "SELECT count(*)::int FROM refresh_tokens WHERE revoked_at IS NULL",
    )
    == 0
  assert p2_count_rows(conn, "SELECT count(*)::int FROM kagura_jobs") == 1
  assert result.is_ok(process.receive(notifier_box, within: 500))

  // 3) Mixed reentrancy guard rejects calling store_from_composed inside run_composed_write_tx.
  let reentrant =
    pg_store.run_composed_write_tx(composed, fn(_tx_conn, _repos, _classify) {
      let store.Store(run_read_transaction: run_read, ..) = app_store
      case run_read(fn(_r) { Ok(Nil) }) {
        Error(store.TransactionStoreError(store.StorageFailure(msg))) ->
          Error(pg_store.AbortBusiness(msg))
        _ -> Error(pg_store.AbortBusiness("unexpected"))
      }
    })
  assert reentrant
    == Error(pg_store.ComposedTxAborted("reentrant_transaction_not_supported"))

  // 4) Transient SQLSTATE 40001 surfaced through classify triggers automatic retry.
  let counter_name = process.new_name("p2_retry_counter")
  let assert Ok(counter) =
    actor.new(0)
    |> actor.on_message(fn(count, reply: process.Subject(Int)) {
      let next = count + 1
      process.send(reply, next)
      actor.continue(next)
    })
    |> actor.named(counter_name)
    |> actor.start
  let retry_res =
    pg_store.run_composed_write_tx(composed, fn(tx_conn, _repos, classify) {
      let attempt_no = process.call(counter.data, 1000, fn(r) { r })
      case attempt_no == 1 {
        True ->
          pog.query(
            "DO $$ BEGIN RAISE EXCEPTION 'sim' USING ERRCODE = '40001'; END $$;",
          )
          |> pog.execute(tx_conn)
          |> result.map(fn(_) { "unreachable" })
          |> result.map_error(fn(qerr) { pg_store.AbortStore(classify(qerr)) })
        False -> Ok("retried-ok")
      }
    })
  assert retry_res == Ok("retried-ok")
}

fn p2_count_rows(conn: pog.Connection, sql: String) -> Int {
  let assert Ok(pog.Returned(rows: [n], ..)) =
    pog.query(sql)
    |> pog.returning({
      use c <- decode.field(0, decode.int)
      decode.success(c)
    })
    |> pog.execute(conn)
  n
}

pub fn start_composed_mounts_route_child_and_metrics_test() {
  let assert Ok(issuer) =
    mikoshi_kernel.new_issuer_uri("https://id.example.com")
  let assert Ok(pub_bind) =
    http_server.new_bind_config("127.0.0.1", 0, 16_384, None)
  let assert Ok(ops_bind) =
    http_server.new_bind_config("127.0.0.1", 0, 16_384, None)
  let assert Ok(pub_cfg) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://id.example.com/login",
      consent_ui_url: "https://id.example.com/consent",
    )
  let assert Ok(node_id) = kagura.new_node_id("node-p2-test")
  let cfg =
    config.AppConfig(
      usecase_config: types.default_config(issuer),
      database: config.DatabaseConfig(
        database_url: test_database_url(),
        pool_size: 2,
        connect_timeout_ms: 5000,
        auto_migrate: True,
      ),
      secrets: runtime.PepperedSecrets(
        current_client_secret_pepper: <<1:256>>,
        previous_client_secret_peppers: [],
        key_encryption_key: <<2:256>>,
        previous_key_encryption_keys: [],
      ),
      notifier_mode: config.LocalNotifierMode,
      node_id: node_id,
      public_role: Some(config.PublicRoleConfig(bind: pub_bind, config: pub_cfg)),
      internal_role: None,
      ops_role: Some(config.OpsRoleConfig(bind: ops_bind)),
      bcl_worker: None,
      maintenance_worker: None,
      observability: config.ObservabilityConfig(
        log_format: observability.NoLogFormat,
        log_level: observability.InfoLevel,
      ),
      shutdown: config.ShutdownConfig(
        drain_grace_ms: 0,
        shutdown_timeout_ms: 2000,
      ),
    )

  assert app.start_composed(cfg, fn(_ctx) { Error("boom_init") })
    == Error(app.ExtensionInitFailed("boom_init"))

  let child_started = process.new_subject()
  let assert Ok(running) =
    app.start_composed(cfg, fn(_ctx) {
      let ports =
        app.AppPorts(
          authn: authn.trusted_in_process_authn(),
          id_token_claims: id_token_claims.default_oidc_id_token_claims(),
          userinfo_claims: userinfo_claims.default_oidc_userinfo_claims(),
          dns: bcl_client.DnsResolverPort(resolve_host: fn(_, _) {
            Error("unused")
          }),
          bcl_transport: bcl_client.BclTransportPort(send_pinned_https: fn(_) {
            Error(bcl_client.ConnectionFailed("unused"))
          }),
        )
      let child_spec =
        supervision.worker(fn() {
          actor.new(Nil)
          |> actor.on_message(fn(state, _msg: Nil) { actor.continue(state) })
          |> actor.start
          |> result.map(fn(started) {
            process.send(child_started, True)
            started
          })
        })
      let ext =
        runtime.RuntimeExtensions(
          wrap_public_handler: Some(fn(_deps, next) {
            fn(req: request.Request(String)) {
              case req.path {
                "/phase2-ping" ->
                  response.new(200)
                  |> response.set_header("content-type", "text/plain")
                  |> response.set_body("pong")
                _ -> next(req)
              }
            }
          }),
          wrap_internal_handler: None,
          has_extra_children: True,
          configure_supervisor: fn(sup) {
            static_supervisor.add(sup, child_spec)
          },
          extra_maintenance_hook: None,
        )
      Ok(app.AppComposition(
        ports: ports,
        runtime_extensions: ext,
        extra_metrics_renderer: Some(fn() { "phase2_custom_gauge 7\n" }),
      ))
    })

  assert process.receive(child_started, within: 2000) == Ok(True)
  let ports = app.listener_ports(running)
  let assert Some(pub_port) = ports.public_port
  let assert Some(ops_port) = ports.ops_port

  let assert Ok(ping_req) =
    request.to("http://127.0.0.1:" <> int.to_string(pub_port) <> "/phase2-ping")
  let assert Ok(ping_resp) = httpc.send(ping_req)
  assert ping_resp.status == 200
  assert ping_resp.body == "pong"

  let assert Ok(metrics_req) =
    request.to("http://127.0.0.1:" <> int.to_string(ops_port) <> "/metrics")
  let assert Ok(metrics_resp) = httpc.send(metrics_req)
  assert metrics_resp.status == 200
  assert string.contains(metrics_resp.body, "phase2_custom_gauge 7")
  assert string.contains(metrics_resp.body, "kukuri_process_draining 0")

  app.shutdown_with_options(running, 0, 2000)
}
