import exception
import gleam/bit_array
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/atom
import gleam/erlang/process
import gleam/http.{Get, Post}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/httpc
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import kagura
import kagura/backend.{type KaguraBackend}
import kagura/dispatcher as kagura_dispatcher
import kagura/memory as kagura_memory
import kagura/notifier.{type NotifierPort}
import kagura/recurring as kagura_recurring
import kukuri/crypto/adapter
import kukuri/http/internal as http_internal
import kukuri/http/ops as http_ops
import kukuri/http/public as http_public
import kukuri/http/server as http_server
import kukuri/memory/fake_clock
import kukuri/memory/store as memory_store
import kukuri/port/authn
import kukuri/port/bcl_client
import kukuri/port/bcl_topic
import kukuri/port/clock as port_clock
import kukuri/port/id_token_claims
import kukuri/port/store
import kukuri/port/userinfo_claims
import kukuri/runtime
import kukuri/usecase/admin_service
import kukuri/usecase/types
import kukuri/worker/bcl_worker
import kukuri/worker/maintenance_worker
import kukuri_grant/claims
import kukuri_keyring
import kukuri_session
import mikoshi_contracts
import mikoshi_kernel

const admin_token = "ops-test-admin-bearer-0123456789abcdef-aaaa"

const login_token = "ops-test-login-bearer-0123456789abcdef-bbbb"

const pkce_verifier = "ops-workers-runtime-pkce-verifier-0123456789abcdef"

fn iss_uri(raw: String) -> mikoshi_kernel.IssuerUri {
  let assert Ok(u) = mikoshi_kernel.new_issuer_uri(raw)
  u
}

fn ts(seconds: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(seconds)
  t
}

fn cid(raw: String) -> mikoshi_kernel.ClientId {
  let assert Ok(c) = mikoshi_kernel.new_client_id(raw)
  c
}

fn kid(raw: String) -> mikoshi_kernel.KeyId {
  let assert Ok(k) = mikoshi_kernel.new_key_id(raw)
  k
}

fn sid(raw: String) -> mikoshi_kernel.SessionId {
  let assert Ok(s) = mikoshi_kernel.new_session_id(raw)
  s
}

fn sub(raw: String) -> mikoshi_kernel.Subject {
  let assert Ok(s) = mikoshi_kernel.new_subject(raw)
  s
}

fn bcl_uri(raw: String) -> mikoshi_kernel.BackChannelLogoutUri {
  let assert Ok(u) = mikoshi_kernel.new_backchannel_logout_uri(raw)
  u
}

fn pkce_challenge(verifier: String) -> String {
  adapter.base64url_encode(adapter.sha256_bytes(<<verifier:utf8>>))
}

fn basic_auth_header(client_id: String, secret: String) -> String {
  let enc = fn(v: String) {
    uri.percent_encode(v) |> string.replace(each: "+", with: "%2B")
  }
  let raw = enc(client_id) <> ":" <> enc(secret)
  "Basic " <> bit_array.base64_encode(<<raw:utf8>>, True)
}

fn make_env(
  issuer_raw: String,
) -> #(
  types.Deps,
  fake_clock.FakeClock,
  http_public.PublicConfig,
  http_internal.InternalConfig,
  http_ops.OpsConfig,
) {
  let issuer = iss_uri(issuer_raw)
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let s = memory_store.new_store()
  let assert Ok(deps) =
    types.new_deps_with_ports(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      authn: authn.trusted_in_process_authn(),
      key_protector: kp,
    )
  let assert Ok(pub_cfg) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://login.example.com/sign-in",
      consent_ui_url: issuer_raw <> "/consent",
    )
  let assert Ok(int_cfg) =
    http_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      credentials: [
        http_internal.BearerCredential(token: admin_token, scopes: [
          http_internal.AdminControlScope,
        ]),
        http_internal.BearerCredential(token: login_token, scopes: [
          http_internal.LoginCompletionScope,
        ]),
      ],
    )
  let ops_cfg = http_ops.new_config(issuer: issuer)
  #(deps, clock, pub_cfg, int_cfg, ops_cfg)
}

fn make_env_with_kagura(
  issuer_raw: String,
) -> #(
  types.Deps,
  KaguraBackend,
  NotifierPort,
  fake_clock.FakeClock,
  http_public.PublicConfig,
  http_internal.InternalConfig,
  http_ops.OpsConfig,
) {
  let assert Ok(notif_started) = notifier.start_local_notifier()
  let notif = notifier.local_port(notif_started.data)
  let #(deps, kb, clock, pub_cfg, int_cfg, ops_cfg) =
    make_env_with_notifier(issuer_raw, notif)
  #(deps, kb, notif, clock, pub_cfg, int_cfg, ops_cfg)
}

fn make_env_with_notifier(
  issuer_raw: String,
  notif: NotifierPort,
) -> #(
  types.Deps,
  KaguraBackend,
  fake_clock.FakeClock,
  http_public.PublicConfig,
  http_internal.InternalConfig,
  http_ops.OpsConfig,
) {
  let issuer = iss_uri(issuer_raw)
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let #(s, kb) = memory_store.new_store_with_kagura(notif)
  let assert Ok(deps) =
    types.new_deps_with_ports(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      authn: authn.trusted_in_process_authn(),
      key_protector: kp,
    )
  let assert Ok(pub_cfg) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://login.example.com/sign-in",
      consent_ui_url: issuer_raw <> "/consent",
    )
  let assert Ok(int_cfg) =
    http_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      credentials: [
        http_internal.BearerCredential(token: admin_token, scopes: [
          http_internal.AdminControlScope,
        ]),
        http_internal.BearerCredential(token: login_token, scopes: [
          http_internal.LoginCompletionScope,
        ]),
      ],
    )
  let ops_cfg = http_ops.new_config(issuer: issuer)
  #(deps, kb, clock, pub_cfg, int_cfg, ops_cfg)
}

fn claim_bcl_envelopes(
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

fn req_get(path: String, query: Option(String)) -> Request(String) {
  request.new()
  |> request.set_method(Get)
  |> request.set_scheme(http.Https)
  |> request.set_host("id.example.com")
  |> request.set_path(path)
  |> fn(r) { request.Request(..r, query: query) }
}

fn req_post_json(
  path: String,
  body: json.Json,
  token: String,
) -> Request(String) {
  request.new()
  |> request.set_method(Post)
  |> request.set_scheme(http.Https)
  |> request.set_host("id.example.com")
  |> request.set_path(path)
  |> request.set_header("content-type", "application/json")
  |> request.set_header("authorization", "Bearer " <> token)
  |> request.set_body(json.to_string(body))
}

fn parse_cookie_map(resp: Response(String)) -> dict.Dict(String, String) {
  resp.headers
  |> list.filter_map(fn(h) {
    case string.lowercase(h.0) == "set-cookie" {
      False -> Error(Nil)
      True ->
        case string.split_once(h.1, ";") {
          Ok(#(pair, _)) -> string.split_once(pair, "=")
          Error(Nil) -> string.split_once(h.1, "=")
        }
    }
  })
  |> dict.from_list
}

fn format_cookie_header(cookies: dict.Dict(String, String)) -> String {
  dict.to_list(cookies)
  |> list.map(fn(pair) { pair.0 <> "=" <> pair.1 })
  |> string.join("; ")
}

fn extract_query_param(location: String, key: String) -> String {
  let assert Ok(parsed) = uri.parse(location)
  let assert Some(q) = parsed.query
  let assert Ok(pairs) = uri.parse_query(q)
  let assert Ok(val) = list.key_find(pairs, key)
  val
}

fn extract_fragment_param(location: String, key: String) -> String {
  let assert Ok(parsed) = uri.parse(location)
  let assert Some(frag) = parsed.fragment
  let assert Ok(pairs) = uri.parse_query(frag)
  let assert Ok(val) = list.key_find(pairs, key)
  val
}

fn decode_json_string_field(body: String, field: String) -> String {
  let decoder = decode.at([field], decode.string)
  let assert Ok(val) = json.parse(body, using: decoder)
  val
}

fn seed_session_for_bcl(
  deps: types.Deps,
  session_id: mikoshi_kernel.SessionId,
  client_id: mikoshi_kernel.ClientId,
  logout_uri: mikoshi_kernel.BackChannelLogoutUri,
  now: mikoshi_kernel.Timestamp,
) -> kukuri_session.OidcSid {
  let assert Ok(oidc_sid) =
    kukuri_session.new_oidc_sid(
      "osid-" <> mikoshi_kernel.session_id_to_string(session_id),
    )
  let hash = deps.crypto.sha256_hash(<<"seed-cookie":utf8>>)
  let assert Ok(sess) =
    kukuri_session.new(
      id: session_id,
      oidc_sid: oidc_sid,
      subject: sub("user-bcl"),
      cookie_hash: hash,
      authenticated_at: now,
      amr: ["pwd"],
      acr: Some("urn:example:loa1"),
      created_at: now,
      idle_timeout_seconds: 1800,
      absolute_timeout_seconds: 86_400,
    )
  let target =
    kukuri_session.BackChannelLogoutTarget(
      client_id: client_id,
      logout_uri: logout_uri,
    )
  let assert Ok(sess) = kukuri_session.register_bcl_target(sess, target, now)
  let assert Ok(pending) =
    kukuri_session.terminate(sess, now, kukuri_session.UserLogout)
  let assert Ok(Nil) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.insert_session(sess)
      let assert Ok(_) =
        kukuri_session.fulfill_termination(
          pending,
          persist_session: repos.update_session,
          between_ranks: fn() { Ok(Nil) },
          enqueue_bcl: repos.enqueue_bcl_jobs,
        )
      Ok(Nil)
    })
  oidc_sid
}

fn decode_jwt_payload_field(jwt: String, field: String) -> String {
  let assert [_, payload_b64, _] = string.split(jwt, ".")
  let assert Ok(bytes) = adapter.base64url_decode(payload_b64)
  let assert Ok(val) = json.parse_bits(bytes, decode.at([field], decode.string))
  val
}

fn decode_jwt_has_bcl_event(jwt: String) -> Bool {
  let assert [_, payload_b64, _] = string.split(jwt, ".")
  let assert Ok(bytes) = adapter.base64url_decode(payload_b64)
  let decoder =
    decode.at(
      ["events", "http://schemas.openid.net/event/backchannel-logout"],
      decode.dict(decode.string, decode.dynamic),
    )
  case json.parse_bits(bytes, decoder) {
    Ok(d) -> dict.size(d) == 0
    Error(_) -> False
  }
}

fn assert_no_store_security_headers(resp: Response(String)) {
  assert response.get_header(resp, "cache-control") == Ok("no-store")
  assert response.get_header(resp, "pragma") == Ok("no-cache")
  assert response.get_header(resp, "x-content-type-options") == Ok("nosniff")
  assert response.get_header(resp, "x-frame-options") == Ok("DENY")
  assert response.get_header(resp, "referrer-policy") == Ok("no-referrer")
}

// ---------------------------------------------------------------------------
// 1. Real wall-clock & kukuri/http/ops tests
// ---------------------------------------------------------------------------

pub fn system_clock_returns_sane_wall_time_test() {
  let clk = port_clock.system_clock()
  let now = mikoshi_kernel.timestamp_to_unix_seconds(clk.now())
  assert now >= 1_700_000_000
}

pub fn http_ops_healthz_and_readyz_contract_test() {
  let #(deps, _clock, _pub_cfg, int_cfg, ops_cfg) =
    make_env("https://id.example.com")

  // GET /healthz -> 200 ok with no-store & security headers
  let h_resp = http_ops.handle(deps, ops_cfg, req_get("/healthz", None))
  assert h_resp.status == 200
  assert decode_json_string_field(h_resp.body, "status") == "ok"
  assert_no_store_security_headers(h_resp)

  // Method, query, body, path-smuggling, and unknown-route checks
  let m_resp =
    http_ops.handle(
      deps,
      ops_cfg,
      request.set_method(req_get("/healthz", None), Post),
    )
  assert m_resp.status == 405
  assert response.get_header(m_resp, "allow") == Ok("GET")

  let q_resp =
    http_ops.handle(deps, ops_cfg, req_get("/healthz", Some("verbose=1")))
  assert q_resp.status == 400

  let b_resp =
    http_ops.handle(
      deps,
      ops_cfg,
      request.set_body(req_get("/readyz", None), "{}"),
    )
  assert b_resp.status == 400

  assert http_ops.handle(deps, ops_cfg, req_get("/healthz/", None)).status
    == 404
  assert http_ops.handle(deps, ops_cfg, req_get("/./healthz", None)).status
    == 404
  assert http_ops.handle(deps, ops_cfg, req_get("/metrics", None)).status == 404

  // Issuer mismatch -> 500 generic error
  let wrong_ops = http_ops.new_config(issuer: iss_uri("https://other.example"))
  let imm_resp = http_ops.handle(deps, wrong_ops, req_get("/healthz", None))
  assert imm_resp.status == 500
  assert decode_json_string_field(imm_resp.body, "status") == "error"
  assert_no_store_security_headers(imm_resp)

  // GET /readyz before keyring init -> 503 without leaking details
  let r_before = http_ops.handle(deps, ops_cfg, req_get("/readyz", None))
  assert r_before.status == 503
  assert decode_json_string_field(r_before.body, "status") == "not_ready"
  assert !string.contains(r_before.body, "keyring")
  assert_no_store_security_headers(r_before)

  // Init keyring via kukuri/http/internal -> GET /readyz becomes 200 ready
  let init_resp =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/init",
        json.object([#("key_id", json.string("ops-k1"))]),
        admin_token,
      ),
    )
  assert init_resp.status == 201
  let r_ok = http_ops.handle(deps, ops_cfg, req_get("/readyz", None))
  assert r_ok.status == 200
  assert decode_json_string_field(r_ok.body, "status") == "ready"
  assert !string.contains(r_ok.body, "ops-k1")
  assert_no_store_security_headers(r_ok)

  // Missing wrapped private key -> 503 without leaking key ID or error message
  let missing_priv_store =
    store.Store(
      run_transaction: deps.store.run_transaction,
      run_read_transaction: fn(body) {
        deps.store.run_read_transaction(fn(repos) {
          body(store.Repositories(..repos, get_private_key: fn(_) { Ok(None) }))
        })
      },
    )
  let deps_missing_priv = types.Deps(..deps, store: missing_priv_store)
  let r_missing =
    http_ops.handle(deps_missing_priv, ops_cfg, req_get("/readyz", None))
  assert r_missing.status == 503
  assert decode_json_string_field(r_missing.body, "status") == "not_ready"
  assert !string.contains(r_missing.body, "ops-k1")
  assert !string.contains(r_missing.body, "private_key")

  // Wrong KEK (cannot unwrap active signing key) -> 503 without leaking details
  let assert Ok(wrong_kp) =
    adapter.jwe_aes256_gcm_key_protector(deps.crypto.random_bytes(32))
  let deps_wrong_kek = types.Deps(..deps, key_protector: wrong_kp)
  let r_wrong_kek =
    http_ops.handle(deps_wrong_kek, ops_cfg, req_get("/readyz", None))
  assert r_wrong_kek.status == 503
  assert decode_json_string_field(r_wrong_kek.body, "status") == "not_ready"
  assert !string.contains(r_wrong_kek.body, "ops-k1")
  assert !string.contains(r_wrong_kek.body, "decrypt")

  // Store outage -> 503 generic not_ready
  let broken_store =
    store.Store(
      run_transaction: deps.store.run_transaction,
      run_read_transaction: fn(_body) {
        Error(
          store.TransactionStoreError(store.StorageFailure("db_secret_dsn")),
        )
      },
    )
  let deps_broken = types.Deps(..deps, store: broken_store)
  let r_broken = http_ops.handle(deps_broken, ops_cfg, req_get("/readyz", None))
  assert r_broken.status == 503
  assert !string.contains(r_broken.body, "db_secret_dsn")
}

// ---------------------------------------------------------------------------
// 2. R-15 bcl_client SSRF defense, failover, and status matrix
// ---------------------------------------------------------------------------

pub fn bcl_client_ssrf_defense_and_multi_ip_failover_test() {
  let target = bcl_uri("https://rp.example.com:8443/bcl?x=1")
  let calls_box = process.new_subject()
  let recording_transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(req) {
      process.send(calls_box, req)
      Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
    })

  // Mixed public + link-local metadata IP rejects ENTIRE resolution before transport
  let poisoned_dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) {
      Ok(["93.184.216.34", "169.254.169.254"])
    })
  let assert Error(bcl_client.ResolvedNonPublicIp("169.254.169.254")) =
    bcl_client.prepare_pinned_requests(
      logout_uri: target,
      logout_token: "tok.a.b",
      timeout_ms: 5000,
      dns: poisoned_dns,
    )
  let outcome =
    bcl_client.deliver(
      logout_uri: target,
      logout_token: "tok.a.b",
      timeout_ms: 5000,
      dns: poisoned_dns,
      transport: recording_transport,
    )
  let assert bcl_client.BclDeliveryRetryable(_, None) = outcome
  assert process.receive(calls_box, within: 0) == Error(Nil)

  // Non-public IPv6/NAT64/6to4/CGNAT DNS records are all blocked
  let blocked_ips = [
    "::ffff:127.0.0.1", "fd00:ec2::254", "100.64.0.1", "64:ff9b::10.0.0.1",
    "2002:7f00:1::",
  ]
  list.each(blocked_ips, fn(bad_ip) {
    let bad_dns =
      bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Ok([bad_ip]) })
    let assert Error(bcl_client.ResolvedNonPublicIp(_)) =
      bcl_client.prepare_pinned_requests(
        logout_uri: target,
        logout_token: "tok.a.b",
        timeout_ms: 5000,
        dns: bad_dns,
      )
  })

  // Multi-IP failover without re-resolving DNS
  let dns_calls = process.new_subject()
  let dual_dns =
    bcl_client.DnsResolverPort(resolve_host: fn(host, _timeout_ms) {
      process.send(dns_calls, host)
      Ok([
        "93.184.216.34",
        "2606:2800:220:1:248:1893:25c8:1946",
      ])
    })
  let attempted = process.new_subject()
  let failover_transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(req) {
      let ip_str = mikoshi_kernel.public_ip_to_string(bcl_client.pinned_ip(req))
      process.send(attempted, #(
        ip_str,
        bcl_client.tls_server_name(req),
        bcl_client.tls_server_is_dns_name(req),
        bcl_client.request_host_header(req),
        bcl_client.request_port(req),
        bcl_client.request_path_and_query(req),
        bcl_client.request_follow_redirects(req),
        bcl_client.request_body(req),
      ))
      case ip_str == "93.184.216.34" {
        True -> Error(bcl_client.ConnectionFailed("refused"))
        False -> Ok(bcl_client.BclHttpResponse(status: 204, headers: []))
      }
    })
  assert bcl_client.deliver(
      logout_uri: target,
      logout_token: "tok+a/b=c",
      timeout_ms: 5000,
      dns: dual_dns,
      transport: failover_transport,
    )
    == bcl_client.BclDeliverySucceeded(204)

  // DNS resolved exactly once
  assert process.receive(dns_calls, within: 0) == Ok("rp.example.com")
  assert process.receive(dns_calls, within: 0) == Error(Nil)

  // Both pre-validated IPs attempted in order with pinned headers & follow_redirects=False
  let assert Ok(#(
    "93.184.216.34",
    "rp.example.com",
    True,
    "rp.example.com:8443",
    8443,
    "/bcl?x=1",
    False,
    body1,
  )) = process.receive(attempted, within: 0)
  assert body1 == "logout_token=" <> uri.percent_encode("tok+a/b=c")
  let assert Ok(#(
    "2606:2800:220:1:248:1893:25c8:1946",
    "rp.example.com",
    True,
    "rp.example.com:8443",
    8443,
    "/bcl?x=1",
    False,
    _,
  )) = process.receive(attempted, within: 0)
  assert process.receive(attempted, within: 0) == Error(Nil)

  // Too many DNS records (> 8) rejected
  let many_dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) {
      Ok([
        "93.184.216.1", "93.184.216.2", "93.184.216.3", "93.184.216.4",
        "93.184.216.5", "93.184.216.6", "93.184.216.7", "93.184.216.8",
        "93.184.216.9",
      ])
    })
  let assert Error(bcl_client.TooManyDnsAddresses(9)) =
    bcl_client.prepare_pinned_requests(
      logout_uri: target,
      logout_token: "tok.a.b",
      timeout_ms: 5000,
      dns: many_dns,
    )
}

// ---------------------------------------------------------------------------
// 3. BCL worker status matrix, JWT verification, lease fencing & OTP actor
// ---------------------------------------------------------------------------

pub fn bcl_worker_status_matrix_jwt_and_lease_fencing_test() {
  let #(deps, kb, _notif, clock, pub_cfg, _int_cfg, _ops_cfg) =
    make_env_with_kagura("https://id.example.com")
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("bcl-w-k1"))
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Ok(["93.184.216.34"]) })
  let assert Ok(worker_cfg) =
    bcl_worker.new_config(
      poll_interval_ms: 50,
      batch_size: 10,
      lease_seconds: 10,
      base_backoff_seconds: 5,
      max_backoff_seconds: 20,
      request_timeout_ms: 2000,
    )

  // Seed jobs for 200, 204, 302 (redirect), 400 (permanent), 429 (clamped Retry-After), 503 (backoff -> failed)
  let now = deps.clock.now()
  let osid_200 =
    seed_session_for_bcl(
      deps,
      sid("s-200"),
      cid("c-200"),
      bcl_uri("https://rp200.example.com/bcl"),
      now,
    )
  let _ =
    seed_session_for_bcl(
      deps,
      sid("s-204"),
      cid("c-204"),
      bcl_uri("https://rp204.example.com/bcl"),
      now,
    )
  let _ =
    seed_session_for_bcl(
      deps,
      sid("s-302"),
      cid("c-302"),
      bcl_uri("https://rp302.example.com/bcl"),
      now,
    )
  let _ =
    seed_session_for_bcl(
      deps,
      sid("s-400"),
      cid("c-400"),
      bcl_uri("https://rp400.example.com/bcl"),
      now,
    )
  let _ =
    seed_session_for_bcl(
      deps,
      sid("s-429"),
      cid("c-429"),
      bcl_uri("https://rp429.example.com/bcl"),
      now,
    )
  let _ =
    seed_session_for_bcl(
      deps,
      sid("s-503"),
      cid("c-503"),
      bcl_uri("https://rp503.example.com/bcl"),
      now,
    )

  let captured_200_jwt = process.new_subject()
  let matrix_transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(req) {
      case bcl_client.tls_server_name(req) {
        "rp200.example.com" -> {
          let assert Ok(raw_tok) =
            string.split_once(bcl_client.request_body(req), "=")
          let assert Ok(jwt) = uri.percent_decode(raw_tok.1)
          process.send(captured_200_jwt, jwt)
          Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
        }
        "rp204.example.com" ->
          Ok(bcl_client.BclHttpResponse(status: 204, headers: []))
        "rp302.example.com" ->
          Ok(
            bcl_client.BclHttpResponse(status: 302, headers: [
              #("location", "https://evil.example.com/steal"),
            ]),
          )
        "rp400.example.com" ->
          Ok(bcl_client.BclHttpResponse(status: 400, headers: []))
        "rp429.example.com" ->
          Ok(
            bcl_client.BclHttpResponse(status: 429, headers: [
              #("Retry-After", "999999"),
            ]),
          )
        _ -> Ok(bcl_client.BclHttpResponse(status: 503, headers: []))
      }
    })

  let assert Ok(tick1) =
    bcl_worker.run_once(deps, kb, worker_cfg, dns, matrix_transport)
  assert tick1
    == bcl_worker.BclTickStats(
      claimed: 6,
      delivered: 2,
      retried: 2,
      failed: 2,
      lease_conflicts: 0,
    )

  // Verify delivered logout+jwt claims and RS256 signature against /.well-known/jwks.json
  let assert Ok(jwt) = process.receive(captured_200_jwt, within: 0)
  assert adapter.extract_jws_typ(jwt) == Ok("logout+jwt")
  assert decode_jwt_payload_field(jwt, "iss") == "https://id.example.com"
  assert decode_jwt_payload_field(jwt, "aud") == "c-200"
  assert decode_jwt_payload_field(jwt, "sub") == "user-bcl"
  let jwt_sid = decode_jwt_payload_field(jwt, "sid")
  assert jwt_sid == kukuri_session.oidc_sid_to_string(osid_200)
  assert jwt_sid != "s-200"
  assert decode_jwt_has_bcl_event(jwt)

  let jwks_resp =
    http_public.handle(deps, pub_cfg, req_get("/.well-known/jwks.json", None))
  assert jwks_resp.status == 200
  let ne_decoder =
    decode.at(
      ["keys"],
      decode.list({
        use n <- decode.field("n", decode.string)
        use e <- decode.field("e", decode.string)
        decode.success(#(n, e))
      }),
    )
  let assert Ok([#(n, e)]) = json.parse(jwks_resp.body, using: ne_decoder)
  assert adapter.verify_rs256_jws(jwt, claims.LogoutTokenJwt, n, e)

  // Inspect DLQ after tick 1: c-302 and c-400 failed immediately.
  let assert Ok(lim100) = kagura.new_positive_limit(100)
  let assert Ok(failed1) =
    kb.list_failed(Some(bcl_topic.topic_name()), lim100, None)
  let failed_by_pk =
    list.map(failed1, fn(f) {
      #(
        kagura.partition_key_to_string(f.partition_key),
        kagura.error_reason_to_string(f.last_error),
      )
    })
    |> dict.from_list
  assert dict.get(failed_by_pk, "c-302") == Ok("redirect_not_allowed_http_302")
  assert dict.get(failed_by_pk, "c-400") == Ok("http_400")

  // Verify c-429 & c-503 remain ready (scheduled with backoff / capped Retry-After).
  let assert Ok(health1) =
    kb.inspect_health(Some(bcl_topic.topic_name()), deps.clock.now())
  assert health1.ready_total == 2
  assert health1.ready_due == 0
  assert health1.failed_dlq == 2

  // Advance through retries until both c-429 and c-503 exhaust the topic budget.
  let ok_complete_after_retry = fn() {
    let _ = fake_clock.advance_seconds(clock, 25)
    bcl_worker.run_once(deps, kb, worker_cfg, dns, matrix_transport)
  }
  let max_attempts =
    kagura.budget_max_attempts(kagura.topic_retry_budget(bcl_topic.topic()))
  list.each(list.repeat(Nil, max_attempts - 2), fn(_) {
    let assert Ok(_) = ok_complete_after_retry()
  })
  let assert Ok(final_retry_tick) = ok_complete_after_retry()
  assert final_retry_tick.failed == 2
  let assert Ok(health_done) =
    kb.inspect_health(Some(bcl_topic.topic_name()), deps.clock.now())
  assert health_done.ready_total == 0
  assert health_done.failed_dlq == 4

  // Crashed worker reclaim at attempt >= max_attempts immediately dead-letters via lifeline reap
  let _ =
    seed_session_for_bcl(
      deps,
      sid("s-crash"),
      cid("c-crash"),
      bcl_uri("https://rpcrash.example.com/bcl"),
      deps.clock.now(),
    )
  list.each(list.repeat(Nil, max_attempts - 1), fn(_) {
    let _ = claim_bcl_envelopes(kb, deps.clock.now(), 10, 10)
    let _ = fake_clock.advance_seconds(clock, 10)
    let assert Ok(backend.ReapStats(requeued: 1, failed: 0)) =
      kb.reap_expired_leases(
        bcl_topic.topic_name(),
        deps.clock.now(),
        deps.clock.now(),
        lim100,
      )
  })
  let _ = claim_bcl_envelopes(kb, deps.clock.now(), 10, 10)
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok(backend.ReapStats(requeued: 0, failed: 1)) =
    kb.reap_expired_leases(
      bcl_topic.topic_name(),
      deps.clock.now(),
      deps.clock.now(),
      lim100,
    )

  // Stale lease conflict during completion is counted cleanly without aborting batch
  let _ =
    seed_session_for_bcl(
      deps,
      sid("s-stale"),
      cid("c-stale"),
      bcl_uri("https://rpstale.example.com/bcl"),
      deps.clock.now(),
    )
  let steal_transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      // Simulate lease expiry, reap & reclaim by another worker mid-flight
      let _ = fake_clock.advance_seconds(clock, 15)
      let assert Ok(_) =
        kb.reap_expired_leases(
          bcl_topic.topic_name(),
          deps.clock.now(),
          deps.clock.now(),
          lim100,
        )
      let assert [_] = claim_bcl_envelopes(kb, deps.clock.now(), 10, 10)
      Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
    })
  let assert Ok(stale_tick) =
    bcl_worker.run_once(deps, kb, worker_cfg, dns, steal_transport)
  assert stale_tick
    == bcl_worker.BclTickStats(
      claimed: 1,
      delivered: 0,
      retried: 0,
      failed: 0,
      lease_conflicts: 1,
    )
}

pub fn bcl_worker_otp_actor_periodic_and_clean_stop_test() {
  let #(deps, kb, notif, _clock, _pub_cfg, _int_cfg, _ops_cfg) =
    make_env_with_kagura("https://id.example.com")
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("bcl-otp-k1"))
  let _ =
    seed_session_for_bcl(
      deps,
      sid("s-otp"),
      cid("c-otp"),
      bcl_uri("https://rpotp.example.com/bcl"),
      deps.clock.now(),
    )
  let delivered_box = process.new_subject()
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Ok(["93.184.216.34"]) })
  let transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      process.send(delivered_box, Nil)
      Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
    })
  let assert Ok(cfg) =
    bcl_worker.new_config(
      poll_interval_ms: 20,
      batch_size: 5,
      lease_seconds: 10,
      base_backoff_seconds: 5,
      max_backoff_seconds: 60,
      request_timeout_ms: 2000,
    )
  let assert Ok(started) =
    bcl_worker.start(deps, kb, notif, cfg, dns, transport)
  let worker = started.data

  // Wait for periodic timer / wakeup to deliver the job automatically
  assert process.receive(delivered_box, within: 2000) == Ok(Nil)

  // trigger_sync completes cleanly with empty queue
  bcl_worker.trigger_sync(worker, 2000)
  let assert Ok(health) =
    kb.inspect_health(Some(bcl_topic.topic_name()), deps.clock.now())
  assert health.ready_total == 0

  bcl_worker.stop(worker, 2000)
}

// ---------------------------------------------------------------------------
// 4. Maintenance worker: sweep -> BCL deliver / dead-letter -> purge
// ---------------------------------------------------------------------------

pub fn maintenance_worker_sweeps_then_purges_delivered_and_failed_bcl_test() {
  let #(deps, kb, _notif, clock, _pub_cfg, _int_cfg, _ops_cfg) =
    make_env_with_kagura("https://id.example.com")
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("maint-k1"))
  let now = deps.clock.now()

  // Insert an active session with a BCL target
  let assert Ok(oidc_sid) = kukuri_session.new_oidc_sid("osid-exp-1")
  let assert Ok(sess) =
    kukuri_session.new(
      id: sid("s-exp-1"),
      oidc_sid: oidc_sid,
      subject: sub("user-exp"),
      cookie_hash: deps.crypto.sha256_hash(<<"exp-cookie":utf8>>),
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
        client_id: cid("c-exp-ok"),
        logout_uri: bcl_uri("https://ok.example.com/bcl"),
      ),
      now,
    )
  let assert Ok(sess) =
    kukuri_session.register_bcl_target(
      sess,
      kukuri_session.BackChannelLogoutTarget(
        client_id: cid("c-exp-fail"),
        logout_uri: bcl_uri("https://fail.example.com/bcl"),
      ),
      now,
    )
  let assert Ok(Nil) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.insert_session(sess)
    })

  let assert Ok(maint_cfg) =
    maintenance_worker.new_config(
      poll_interval_ms: 25,
      session_sweep_limit: 50,
      purge_retention_seconds: 60,
    )
  // Advance past idle expiry (100s): sweep runs first and enqueues 2 BCL jobs
  let _ = fake_clock.advance_seconds(clock, 120)
  let assert Ok(m1) = maintenance_worker.run_once(deps, maint_cfg)
  assert m1.sweep.sessions_expired == 1
  assert m1.sweep.bcl_jobs_enqueued == 2
  assert m1.purge.bcl_jobs_deleted == 0
  assert m1.purge.sessions_deleted == 0

  // Deliver one (200) and permanently fail the other (400)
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
  let assert Ok(bcl_stats) =
    bcl_worker.run_once(deps, kb, bcl_worker.default_config(), dns, transport)
  assert bcl_stats.delivered == 1
  assert bcl_stats.failed == 1

  // Advance past retention (60s): parent session purged by kukuri, finished+failed jobs purged by kagura
  let _ = fake_clock.advance_seconds(clock, 61)
  let assert Ok(m2) = maintenance_worker.run_once(deps, maint_cfg)
  assert m2.purge.bcl_jobs_deleted == 0
  assert m2.purge.sessions_deleted == 1
  let assert Ok(lim100) = kagura.new_positive_limit(100)
  let cutoff = deps.clock.now()
  let assert Ok(backend.PurgeCompleted(k_purge)) =
    kb.purge_chunk(bcl_topic.topic_name(), cutoff, cutoff, lim100)
  assert k_purge.finished_jobs_deleted == 1
  assert k_purge.failed_jobs_deleted == 1

  // Verify OTP actor start / trigger_sync / stop
  let assert Ok(started) = maintenance_worker.start(deps, maint_cfg)
  let assert Ok(_) = maintenance_worker.trigger_sync(started.data, 2000)
  maintenance_worker.stop(started.data, 2000)
}

// ---------------------------------------------------------------------------
// 5. Production runtime pepper/KEK enforcement & topology validation
// ---------------------------------------------------------------------------

pub fn runtime_production_deps_and_topology_validation_test() {
  let issuer = iss_uri("https://id.example.com")
  let cfg = types.default_config(issuer)
  let s = memory_store.new_store()
  let c = adapter.default_crypto()
  let p1 = c.random_bytes(32)
  let p2 = c.random_bytes(32)
  let p3 = c.random_bytes(32)
  let p4 = c.random_bytes(32)
  let p5 = c.random_bytes(32)
  let p6 = c.random_bytes(32)
  let kek = c.random_bytes(32)
  let claims_port = id_token_claims.default_oidc_id_token_claims()
  let authn_port = authn.trusted_in_process_authn()

  // Reject short pepper
  let assert Error(runtime.InvalidClientSecretPepper(_)) =
    runtime.new_production_deps(
      config: cfg,
      store: s,
      secrets: runtime.PepperedSecrets(
        current_client_secret_pepper: <<1, 2, 3>>,
        previous_client_secret_peppers: [],
        key_encryption_key: kek,
        previous_key_encryption_keys: [],
      ),
      id_token_claims: claims_port,
      authn: authn_port,
    )

  // Reject duplicate peppers
  let assert Error(runtime.InvalidClientSecretPepper(_)) =
    runtime.new_production_deps(
      config: cfg,
      store: s,
      secrets: runtime.PepperedSecrets(
        current_client_secret_pepper: p1,
        previous_client_secret_peppers: [p1],
        key_encryption_key: kek,
        previous_key_encryption_keys: [],
      ),
      id_token_claims: claims_port,
      authn: authn_port,
    )

  // Reject > 4 previous peppers
  let assert Error(runtime.InvalidClientSecretPepper(_)) =
    runtime.new_production_deps(
      config: cfg,
      store: s,
      secrets: runtime.PepperedSecrets(
        current_client_secret_pepper: p1,
        previous_client_secret_peppers: [p2, p3, p4, p5, p6],
        key_encryption_key: kek,
        previous_key_encryption_keys: [],
      ),
      id_token_claims: claims_port,
      authn: authn_port,
    )

  // Reject short KEK
  let assert Error(runtime.InvalidKeyEncryptionKey(_)) =
    runtime.new_production_deps(
      config: cfg,
      store: s,
      secrets: runtime.PepperedSecrets(
        current_client_secret_pepper: p1,
        previous_client_secret_peppers: [p2],
        key_encryption_key: <<0:128>>,
        previous_key_encryption_keys: [],
      ),
      id_token_claims: claims_port,
      authn: authn_port,
    )

  // Reject duplicate KEKs in ring
  let assert Error(runtime.InvalidKeyEncryptionKey(_)) =
    runtime.new_production_deps(
      config: cfg,
      store: s,
      secrets: runtime.PepperedSecrets(
        current_client_secret_pepper: p1,
        previous_client_secret_peppers: [p2],
        key_encryption_key: kek,
        previous_key_encryption_keys: [kek],
      ),
      id_token_claims: claims_port,
      authn: authn_port,
    )

  // Reject > 4 previous KEKs
  let assert Error(runtime.InvalidKeyEncryptionKey(_)) =
    runtime.new_production_deps(
      config: cfg,
      store: s,
      secrets: runtime.PepperedSecrets(
        current_client_secret_pepper: p1,
        previous_client_secret_peppers: [p2],
        key_encryption_key: kek,
        previous_key_encryption_keys: [p2, p3, p4, p5, p6],
      ),
      id_token_claims: claims_port,
      authn: authn_port,
    )

  // Valid 256-bit pepper ring + KEK ring succeeds with real wall clock
  let assert Ok(prod_deps) =
    runtime.new_production_deps(
      config: cfg,
      store: s,
      secrets: runtime.PepperedSecrets(
        current_client_secret_pepper: p1,
        previous_client_secret_peppers: [p2],
        key_encryption_key: kek,
        previous_key_encryption_keys: [p3],
      ),
      id_token_claims: claims_port,
      authn: authn_port,
    )
  assert mikoshi_kernel.timestamp_to_unix_seconds(prod_deps.clock.now())
    >= 1_700_000_000

  // Empty topology rejected
  let assert Error(runtime.EmptyRuntimeTopology) =
    runtime.validate_roles(runtime.RuntimeRoles(
      public_listener: None,
      internal_listener: None,
      ops_listener: None,
      bcl_worker: None,
      maintenance_worker: None,
    ))

  // Duplicate non-zero listener binding rejected
  let assert Ok(b1) =
    http_server.new_bind_config(
      interface: "127.0.0.1",
      port: 8443,
      max_body_bytes: 4096,
      on_listen: None,
    )
  let assert Ok(pub_cfg) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://login.example.com/sign-in",
      consent_ui_url: "https://id.example.com/consent",
    )
  let ops_cfg = http_ops.new_config(issuer: issuer)
  let assert Error(runtime.DuplicateListenerBinding("127.0.0.1", 8443)) =
    runtime.validate_roles(runtime.RuntimeRoles(
      public_listener: Some(#(b1, pub_cfg)),
      internal_listener: None,
      ops_listener: Some(#(b1, ops_cfg)),
      bcl_worker: None,
      maintenance_worker: None,
    ))

  // /internal/... never falls through to public handler when internal_config is None
  let pub_only =
    runtime.combine_http_handlers(
      deps: prod_deps,
      public_config: Some(pub_cfg),
      internal_config: None,
      ops_config: Some(ops_cfg),
    )
  assert pub_only(req_get("/internal/keyring", None)).status == 404
}

// ---------------------------------------------------------------------------
// 6. Live mist TCP socket E2E via gleam_httpc over 127.0.0.1:0
// ---------------------------------------------------------------------------

fn start_ephemeral_mist_server(
  max_body_bytes: Int,
  handler: fn(Request(String)) -> Response(String),
) -> Int {
  let port_box = process.new_subject()
  let assert Ok(bind_cfg) =
    http_server.new_bind_config(
      interface: "127.0.0.1",
      port: 0,
      max_body_bytes: max_body_bytes,
      on_listen: Some(fn(actual_port, _scheme, _addr) {
        process.send(port_box, actual_port)
      }),
    )
  let _ =
    process.spawn_unlinked(fn() {
      let assert Ok(_started) = http_server.start(bind_cfg, handler)
      process.sleep_forever()
    })
  let assert Ok(actual_port) = process.receive(port_box, within: 5000)
  actual_port
}

fn httpc_get(port: Int, path: String) -> Response(String) {
  let req =
    request.new()
    |> request.set_method(Get)
    |> request.set_scheme(http.Http)
    |> request.set_host("127.0.0.1")
    |> request.set_port(port)
    |> request.set_path(path)
  let assert Ok(resp) = httpc.send(req)
  resp
}

fn httpc_post(
  port: Int,
  path: String,
  content_type: String,
  body: String,
  headers: List(#(String, String)),
) -> Response(String) {
  let base =
    request.new()
    |> request.set_method(Post)
    |> request.set_scheme(http.Http)
    |> request.set_host("127.0.0.1")
    |> request.set_port(port)
    |> request.set_path(path)
    |> request.set_header("content-type", content_type)
    |> request.set_body(body)
  let req =
    list.fold(headers, base, fn(r, h) { request.set_header(r, h.0, h.1) })
  let assert Ok(resp) = httpc.send(req)
  resp
}

fn httpc_get_with_query_and_cookie(
  port: Int,
  path: String,
  query: String,
  cookie_hdr: Option(String),
) -> Response(String) {
  let base =
    request.new()
    |> request.set_method(Get)
    |> request.set_scheme(http.Http)
    |> request.set_host("127.0.0.1")
    |> request.set_port(port)
    |> request.set_path(path)
    |> fn(r) { request.Request(..r, query: Some(query)) }
  let req = case cookie_hdr {
    Some(c) -> request.set_header(base, "cookie", c)
    None -> base
  }
  let assert Ok(resp) = httpc.send(req)
  resp
}

pub fn mist_server_live_e2e_and_payload_limit_test() {
  let #(deps, kb, _notif, _clock, pub_cfg, int_cfg, ops_cfg) =
    make_env_with_kagura("https://id.example.com")
  let combined =
    runtime.combine_http_handlers(
      deps: deps,
      public_config: Some(pub_cfg),
      internal_config: Some(int_cfg),
      ops_config: Some(ops_cfg),
    )

  // Small-limit listener verifies 413 payload_too_large enforcement over TCP
  let small_port = start_ephemeral_mist_server(64, combined)
  let big_resp =
    httpc_post(
      small_port,
      "/internal/keyring/init",
      "application/json",
      string.repeat("a", 128),
      [#("authorization", "Bearer " <> admin_token)],
    )
  assert big_resp.status == 413

  // Combined listener for full OAuth/OIDC + ops + internal + BCL worker E2E
  let port = start_ephemeral_mist_server(16_384, combined)

  // RFC 9112 §6.1: conflicting Content-Length + Transfer-Encoding and unsupported TE -> 400
  let cl_te_resp =
    httpc_post(port, "/internal/keyring/init", "application/json", "{}", [
      #("authorization", "Bearer " <> admin_token),
      #("content-length", "2"),
      #("transfer-encoding", "chunked"),
    ])
  assert cl_te_resp.status == 400

  let gzip_te_resp =
    httpc_post(port, "/internal/keyring/init", "application/json", "{}", [
      #("authorization", "Bearer " <> admin_token),
      #("transfer-encoding", "gzip"),
    ])
  assert gzip_te_resp.status == 400

  // /healthz -> 200 ok; /readyz -> 503 before init
  let h = httpc_get(port, "/healthz")
  assert h.status == 200
  assert decode_json_string_field(h.body, "status") == "ok"
  let r0 = httpc_get(port, "/readyz")
  assert r0.status == 503

  // Unauthenticated /internal/keyring -> 401 (never falls through to public)
  assert httpc_get(port, "/internal/keyring").status == 401

  // Init keyring -> /readyz becomes 200 ready
  let init_resp =
    httpc_post(
      port,
      "/internal/keyring/init",
      "application/json",
      json.to_string(json.object([#("key_id", json.string("mist-k1"))])),
      [#("authorization", "Bearer " <> admin_token)],
    )
  assert init_resp.status == 201
  assert httpc_get(port, "/readyz").status == 200

  // Register confidential client with BCL URI
  let client_resp =
    httpc_post(
      port,
      "/internal/clients/confidential",
      "application/json",
      json.to_string(
        json.object([
          #("client_id", json.string("mist-rp")),
          #(
            "redirect_uris",
            json.array(["https://rp.example.com/cb"], json.string),
          ),
          #(
            "allowed_scopes",
            json.array(["openid", "offline_access"], json.string),
          ),
          #("allowed_resources", json.array([], json.string)),
          #("backchannel_logout_uri", json.string("https://rp.example.com/bcl")),
          #("initial_secret_id", json.string("s1")),
        ]),
      ),
      [#("authorization", "Bearer " <> admin_token)],
    )
  assert client_resp.status == 201
  let assert Ok(client_secret) =
    json.parse(
      client_resp.body,
      using: decode.at(["issued_secret", "client_secret"], decode.string),
    )

  // PAR -> /authorize -> /internal/login/complete -> /oauth/login/callback -> /oauth/consent/approve -> /oauth/token -> /oauth/logout
  let par_resp =
    httpc_post(
      port,
      "/oauth/par",
      "application/x-www-form-urlencoded",
      uri.query_to_string([
        #("response_type", "code"),
        #("client_id", "mist-rp"),
        #("redirect_uri", "https://rp.example.com/cb"),
        #("scope", "openid offline_access"),
        #("code_challenge", pkce_challenge(pkce_verifier)),
        #("code_challenge_method", "S256"),
        #("state", "st-mist"),
      ]),
      [#("authorization", basic_auth_header("mist-rp", client_secret))],
    )
  assert par_resp.status == 201
  let request_uri = decode_json_string_field(par_resp.body, "request_uri")

  let authz1 =
    httpc_get_with_query_and_cookie(
      port,
      "/oauth/authorize",
      uri.query_to_string([
        #("client_id", "mist-rp"),
        #("request_uri", request_uri),
      ]),
      None,
    )
  assert authz1.status == 303
  let assert Ok(login_loc) = response.get_header(authz1, "location")
  let flow_id = extract_query_param(login_loc, "flow_id")
  let cookies1 = parse_cookie_map(authz1)

  let login_done =
    httpc_post(
      port,
      "/internal/login/complete",
      "application/json",
      json.to_string(
        json.object([
          #("flow_id", json.string(flow_id)),
          #("subject", json.string("user-mist")),
          #("authenticated_at", json.int(1_700_000_000)),
          #("amr", json.array(["pwd"], json.string)),
          #("acr", json.string("urn:example:loa1")),
          #(
            "claim_material",
            json.object([
              #("schema_version", json.int(1)),
              #("claims", json.object([])),
            ]),
          ),
        ]),
      ),
      [#("authorization", "Bearer " <> login_token)],
    )
  assert login_done.status == 200
  let verifier = decode_json_string_field(login_done.body, "verifier")

  let ret_resp =
    httpc_get_with_query_and_cookie(
      port,
      "/oauth/login/callback",
      uri.query_to_string([#("verifier", verifier)]),
      Some(format_cookie_header(cookies1)),
    )
  assert ret_resp.status == 303
  let cookies2 = dict.merge(cookies1, parse_cookie_map(ret_resp))
  let assert Ok(consent_loc) = response.get_header(ret_resp, "location")
  let csrf = extract_fragment_param(consent_loc, "csrf_token")

  let consent_resp =
    httpc_post(
      port,
      "/oauth/consent/approve",
      "application/json",
      json.to_string(
        json.object([
          #("flow_id", json.string(flow_id)),
          #("csrf_token", json.string(csrf)),
        ]),
      ),
      [
        #("cookie", format_cookie_header(cookies2)),
        #("origin", "https://id.example.com"),
        #("sec-fetch-site", "same-origin"),
      ],
    )
  assert consent_resp.status == 200
  let cb_loc = decode_json_string_field(consent_resp.body, "redirect_to")
  let code = extract_query_param(cb_loc, "code")

  let token_resp =
    httpc_post(
      port,
      "/oauth/token",
      "application/x-www-form-urlencoded",
      uri.query_to_string([
        #("grant_type", "authorization_code"),
        #("code", code),
        #("redirect_uri", "https://rp.example.com/cb"),
        #("code_verifier", pkce_verifier),
      ]),
      [#("authorization", basic_auth_header("mist-rp", client_secret))],
    )
  assert token_resp.status == 200
  let _id_token = decode_json_string_field(token_resp.body, "id_token")

  // Logout enqueues BCL job; bcl_worker delivers signed logout+jwt
  let logout_resp =
    httpc_post(port, "/oauth/logout", "application/x-www-form-urlencoded", "", [
      #("cookie", format_cookie_header(cookies2)),
      #("origin", "https://id.example.com"),
      #("sec-fetch-site", "same-origin"),
    ])
  assert logout_resp.status == 200

  let bcl_jwt_box = process.new_subject()
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Ok(["93.184.216.34"]) })
  let transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(req) {
      let assert Ok(pair) = string.split_once(bcl_client.request_body(req), "=")
      let assert Ok(jwt) = uri.percent_decode(pair.1)
      process.send(bcl_jwt_box, jwt)
      Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
    })
  let assert Ok(stats) =
    bcl_worker.run_once(deps, kb, bcl_worker.default_config(), dns, transport)
  assert stats.claimed == 1
  assert stats.delivered == 1
  let assert Ok(logout_jwt) = process.receive(bcl_jwt_box, within: 0)
  assert adapter.extract_jws_typ(logout_jwt) == Ok("logout+jwt")
  assert decode_jwt_payload_field(logout_jwt, "aud") == "mist-rp"
  assert decode_jwt_payload_field(logout_jwt, "sub") == "user-mist"
  assert decode_jwt_has_bcl_event(logout_jwt)
}

// ---------------------------------------------------------------------------
// 7. PR #17 Review Hardening Tests
// ---------------------------------------------------------------------------

pub fn http_server_connection_close_ows_and_chunked_test() {
  let echo_handler = fn(req: Request(String)) {
    response.new(200)
    |> response.set_header("content-type", "text/plain")
    |> response.set_body(req.body)
  }

  let small_port = start_ephemeral_mist_server(16, echo_handler)

  // 413 oversized Content-Length must carry Connection: close
  let too_large =
    httpc_post(small_port, "/echo", "text/plain", string.repeat("x", 32), [])
  assert too_large.status == 413
  assert response.get_header(too_large, "connection") == Ok("close")

  // 400 conflicting Content-Length + Transfer-Encoding must carry Connection: close
  let cl_te =
    httpc_post(small_port, "/echo", "text/plain", "hi", [
      #("content-length", "2"),
      #("transfer-encoding", "chunked"),
    ])
  assert cl_te.status == 400
  assert response.get_header(cl_te, "connection") == Ok("close")

  // 400 unsupported Transfer-Encoding must carry Connection: close
  let bad_te =
    httpc_post(small_port, "/echo", "text/plain", "hi", [
      #("transfer-encoding", "gzip"),
    ])
  assert bad_te.status == 400
  assert response.get_header(bad_te, "connection") == Ok("close")

  // Content-Length with trailing HTTP OWS ("5 ") preserves full 5-byte body
  let ows_resp =
    httpc_post(small_port, "/echo", "text/plain", "hello", [
      #("content-length", "5 "),
    ])
  assert ows_resp.status == 200
  assert ows_resp.body == "hello"

  // Content-Length: 0 returns empty body cleanly without invoking mist.stream
  let zero_resp =
    httpc_post(small_port, "/echo", "text/plain", "", [
      #("content-length", "0"),
    ])
  assert zero_resp.status == 200
  assert zero_resp.body == ""

  // GET without Content-Length or Transfer-Encoding returns empty body (RFC 9112 §6.3)
  let get_resp = httpc_get(small_port, "/echo")
  assert get_resp.status == 200
  assert get_resp.body == ""

  // Note: Erlang's httpc overwrites outgoing Content-Length headers with the actual
  // body length, so malformed Content-Length / raw chunked wire framing are
  // verified directly over raw TCP outside gleam_httpc.
  let post_ok = httpc_post(small_port, "/echo", "text/plain", "hello", [])
  assert post_ok.status == 200
  assert post_ok.body == "hello"
}

pub fn bcl_client_ip_literals_503_retry_after_501_and_sanitization_test() {
  let panic_dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) {
      panic as "DNS must not be called for IP literal logout_uri"
    })
  // Direct public IPv4 literal skips DNS
  let assert Ok([v4_req]) =
    bcl_client.prepare_pinned_requests(
      logout_uri: bcl_uri("https://93.184.216.34/bcl"),
      logout_token: "tok-v4",
      timeout_ms: 2000,
      dns: panic_dns,
    )
  assert !bcl_client.tls_server_is_dns_name(v4_req)
  assert bcl_client.request_host_header(v4_req) == "93.184.216.34"

  // Direct public IPv6 literal with non-default port skips DNS and brackets Host header
  let assert Ok([v6_req]) =
    bcl_client.prepare_pinned_requests(
      logout_uri: bcl_uri(
        "https://[2606:2800:220:1:248:1893:25c8:1946]:8443/bcl",
      ),
      logout_token: "tok-v6",
      timeout_ms: 2000,
      dns: panic_dns,
    )
  assert !bcl_client.tls_server_is_dns_name(v6_req)
  assert bcl_client.request_port(v6_req) == 8443
  assert bcl_client.request_host_header(v6_req)
    == "[2606:2800:220:1:248:1893:25c8:1946]:8443"

  let ok_dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Ok(["93.184.216.34"]) })

  // 503 respects single Retry-After header
  let t_503 =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      Ok(
        bcl_client.BclHttpResponse(status: 503, headers: [
          #("Retry-After", "42"),
        ]),
      )
    })
  assert bcl_client.deliver(
      logout_uri: bcl_uri("https://rp.example.com/bcl"),
      logout_token: "tok",
      timeout_ms: 2000,
      dns: ok_dns,
      transport: t_503,
    )
    == bcl_client.BclDeliveryRetryable("http_503", Some(42))

  // Duplicate Retry-After headers are rejected (None)
  let t_dup_ra =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      Ok(
        bcl_client.BclHttpResponse(status: 429, headers: [
          #("retry-after", "10"),
          #("Retry-After", "99"),
        ]),
      )
    })
  assert bcl_client.deliver(
      logout_uri: bcl_uri("https://rp.example.com/bcl"),
      logout_token: "tok",
      timeout_ms: 2000,
      dns: ok_dns,
      transport: t_dup_ra,
    )
    == bcl_client.BclDeliveryRetryable("http_429", None)

  // 501 is a permanent failure
  let t_501 =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      Ok(bcl_client.BclHttpResponse(status: 501, headers: []))
    })
  assert bcl_client.deliver(
      logout_uri: bcl_uri("https://rp.example.com/bcl"),
      logout_token: "tok",
      timeout_ms: 2000,
      dns: ok_dns,
      transport: t_501,
    )
    == bcl_client.BclDeliveryPermanentFailure("http_501")

  // Control chars stripped from bcl_client error details
  let t_crlf =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      Error(bcl_client.ConnectionFailed("boom\r\ninjected\u{0007}\u{0085}end"))
    })
  assert bcl_client.deliver(
      logout_uri: bcl_uri("https://rp.example.com/bcl"),
      logout_token: "tok",
      timeout_ms: 2000,
      dns: ok_dns,
      transport: t_crlf,
    )
    == bcl_client.BclDeliveryRetryable(
      "connection_failed: boom  injectedend",
      None,
    )

  // kagura.error_reason sanitizes CRLF/control chars, truncates UTF-8 <= 4096 bytes,
  // and falls back to non-empty reason on control-only input.
  let #(deps, kb, _notif, _clock, _pub, _int, _ops) =
    make_env_with_kagura("https://id.example.com")
  let now = deps.clock.now()
  let _ =
    seed_session_for_bcl(
      deps,
      sid("s-san-1"),
      cid("c-san-1"),
      bcl_uri("https://rp1.example.com/bcl"),
      now,
    )
  let _ =
    seed_session_for_bcl(
      deps,
      sid("s-san-2"),
      cid("c-san-2"),
      bcl_uri("https://rp2.example.com/bcl"),
      now,
    )
  let envs_san = claim_bcl_envelopes(kb, now, 30, 10)
  let assert [san_e1, san_e2] = envs_san
  let reason1 =
    kagura.error_reason(
      "line1\r\nline2\t\u{0000}\u{007f}\u{008f}" <> string.repeat("あ", 1600),
    )
  let reason2 = kagura.error_reason("\r\n\t\u{0000}\u{001b}\u{007f}\u{0090}")
  let assert Ok(backend.Applied) =
    kb.resolve(backend.plan_handler_resolution(
      san_e1.lease,
      kagura.PermanentFailure(reason1),
      backend.default_backoff_policy(),
      now,
      0,
    ))
  let assert Ok(backend.Applied) =
    kb.resolve(backend.plan_handler_resolution(
      san_e2.lease,
      kagura.PermanentFailure(reason2),
      backend.default_backoff_policy(),
      now,
      0,
    ))
  let assert Ok(lim10) = kagura.new_positive_limit(10)
  let assert Ok(failed_san) =
    kb.list_failed(Some(bcl_topic.topic_name()), lim10, None)
  let assert Ok(f1) =
    list.find(failed_san, fn(f) {
      f.job_id == backend.lease_job_id(san_e1.lease)
    })
  let err1 = kagura.error_reason_to_string(f1.last_error)
  assert !string.contains(err1, "\r")
  assert !string.contains(err1, "\n")
  assert !string.contains(err1, "\t")
  assert !string.contains(err1, "\u{0000}")
  assert !string.contains(err1, "\u{007f}")
  assert !string.contains(err1, "\u{008f}")
  assert bit_array.byte_size(<<err1:utf8>>) <= 4096
  let assert Ok(f2) =
    list.find(failed_san, fn(f) {
      f.job_id == backend.lease_job_id(san_e2.lease)
    })
  assert kagura.error_reason_to_string(f2.last_error) != ""
}

pub fn worker_configs_mint_errors_delivered_conflict_and_nonblocking_stop_test() {
  // bcl_worker.new_config strictly enforces request_timeout_ms < lease_seconds * 1000
  let assert Error(bcl_worker.InvalidRequestTimeoutMs(5000, 4999)) =
    bcl_worker.new_config(
      poll_interval_ms: 50,
      batch_size: 5,
      lease_seconds: 5,
      base_backoff_seconds: 5,
      max_backoff_seconds: 60,
      request_timeout_ms: 5000,
    )
  let assert Ok(worker_cfg) =
    bcl_worker.new_config(
      poll_interval_ms: 50,
      batch_size: 5,
      lease_seconds: 5,
      base_backoff_seconds: 5,
      max_backoff_seconds: 60,
      request_timeout_ms: 4999,
    )
  let assert Error(bcl_worker.InvalidPollIntervalMs(9)) =
    bcl_worker.new_config(
      poll_interval_ms: 9,
      batch_size: 5,
      lease_seconds: 5,
      base_backoff_seconds: 5,
      max_backoff_seconds: 60,
      request_timeout_ms: 1000,
    )
  let assert Error(maintenance_worker.InvalidPollIntervalMs(9)) =
    maintenance_worker.new_config(
      poll_interval_ms: 9,
      session_sweep_limit: 10,
      purge_retention_seconds: 0,
    )
  let assert Error(maintenance_worker.InvalidSessionSweepLimit(0)) =
    maintenance_worker.new_config(
      poll_interval_ms: 10,
      session_sweep_limit: 0,
      purge_retention_seconds: 0,
    )
  let assert Error(maintenance_worker.InvalidPurgeRetentionSeconds(-1)) =
    maintenance_worker.new_config(
      poll_interval_ms: 10,
      session_sweep_limit: 10,
      purge_retention_seconds: -1,
    )

  // Permanent mint error (no keyring initialized) dead-letters immediately without burning retries
  let #(deps_nokey, kb_nk, _notif_nk, _clock_nk, _pub_nk, _int_nk, _ops_nk) =
    make_env_with_kagura("https://id.example.com")
  let _ =
    seed_session_for_bcl(
      deps_nokey,
      sid("s-mint-perm"),
      cid("c-mint-perm"),
      bcl_uri("https://rp.example.com/bcl"),
      deps_nokey.clock.now(),
    )
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Ok(["93.184.216.34"]) })
  let ok_transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
    })
  let assert Ok(mint_perm_stats) =
    bcl_worker.run_once(deps_nokey, kb_nk, worker_cfg, dns, ok_transport)
  assert mint_perm_stats
    == bcl_worker.BclTickStats(
      claimed: 1,
      delivered: 0,
      retried: 0,
      failed: 1,
      lease_conflicts: 0,
    )
  let assert Ok(lim10) = kagura.new_positive_limit(10)
  let assert Ok([perm_rec]) =
    kb_nk.list_failed(Some(bcl_topic.topic_name()), lim10, None)
  assert perm_rec.attempt == 1
  assert kagura.error_reason_to_string(perm_rec.last_error)
    == "mint_logout_token_missing_dependency"

  // Transient DB error during mint on item 1 releases it back to ready without stranding item 2
  let #(deps_sib, kb_sib, _notif_sib, _clock_sib, _pub_sib, _int_sib, _ops_sib) =
    make_env_with_kagura("https://id.example.com")
  let assert Ok(Nil) = admin_service.init_signing_key(deps_sib, kid("sib-k1"))
  let now_sib = deps_sib.clock.now()
  let _ =
    seed_session_for_bcl(
      deps_sib,
      sid("s-sib-1"),
      cid("c-sib-1"),
      bcl_uri("https://rp1.example.com/bcl"),
      now_sib,
    )
  let _ =
    seed_session_for_bcl(
      deps_sib,
      sid("s-sib-2"),
      cid("c-sib-2"),
      bcl_uri("https://rp2.example.com/bcl"),
      now_sib,
    )
  let read_count_box = process.new_subject()
  process.send(read_count_box, 0)
  let flaky_store =
    store.Store(
      run_transaction: deps_sib.store.run_transaction,
      run_read_transaction: fn(body) {
        let assert Ok(n) = process.receive(read_count_box, within: 100)
        process.send(read_count_box, n + 1)
        case n == 0 {
          True ->
            Error(store.TransactionStoreError(store.Retryable("transient_db")))
          False -> deps_sib.store.run_read_transaction(body)
        }
      },
    )
  let flaky_deps = types.Deps(..deps_sib, store: flaky_store)
  assert bcl_worker.run_once(flaky_deps, kb_sib, worker_cfg, dns, ok_transport)
    == Ok(bcl_worker.BclTickStats(
      claimed: 2,
      delivered: 1,
      retried: 1,
      failed: 0,
      lease_conflicts: 0,
    ))
  let assert Ok(sib_health) =
    kb_sib.inspect_health(Some(bcl_topic.topic_name()), now_sib)
  assert sib_health.ready_total == 1
  assert sib_health.failed_dlq == 0

  // Resolving against a job already completed by another worker counts lease_conflicts
  let #(deps_dup, kb_dup, _notif_dup, clock_dup, _pub_dup, _int_dup, _ops_dup) =
    make_env_with_kagura("https://id.example.com")
  let assert Ok(Nil) = admin_service.init_signing_key(deps_dup, kid("dup-k1"))
  let _ =
    seed_session_for_bcl(
      deps_dup,
      sid("s-dup-del"),
      cid("c-dup-del"),
      bcl_uri("https://rp.example.com/bcl"),
      deps_dup.clock.now(),
    )
  let race_deliver_transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      let _ = fake_clock.advance_seconds(clock_dup, 10)
      let assert Ok(_) =
        kb_dup.reap_expired_leases(
          bcl_topic.topic_name(),
          deps_dup.clock.now(),
          deps_dup.clock.now(),
          lim10,
        )
      let assert [reclaimed] =
        claim_bcl_envelopes(kb_dup, deps_dup.clock.now(), 5, 5)
      let assert Ok(backend.Applied) =
        kb_dup.resolve(backend.plan_handler_resolution(
          reclaimed.lease,
          kagura.Delivered,
          backend.default_backoff_policy(),
          deps_dup.clock.now(),
          0,
        ))
      Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
    })
  let assert Ok(dup_stats) =
    bcl_worker.run_once(
      deps_dup,
      kb_dup,
      worker_cfg,
      dns,
      race_deliver_transport,
    )
  assert dup_stats
    == bcl_worker.BclTickStats(
      claimed: 1,
      delivered: 0,
      retried: 0,
      failed: 0,
      lease_conflicts: 1,
    )

  // Non-blocking stop(): bcl_worker.stop returns promptly even while transport blocks
  let #(deps_nb, kb_nb, notif_nb, _clock_nb, _pub_nb, _int_nb, _ops_nb) =
    make_env_with_kagura("https://id.example.com")
  let assert Ok(Nil) = admin_service.init_signing_key(deps_nb, kid("nb-k1"))
  let _ =
    seed_session_for_bcl(
      deps_nb,
      sid("s-nb"),
      cid("c-nb"),
      bcl_uri("https://rp.example.com/bcl"),
      deps_nb.clock.now(),
    )
  let entered_box = process.new_subject()
  let blocking_transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      let my_release = process.new_subject()
      process.send(entered_box, my_release)
      let _ = process.receive(my_release, within: 5000)
      Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
    })
  let assert Ok(nb_started) =
    bcl_worker.start(
      deps_nb,
      kb_nb,
      notif_nb,
      worker_cfg,
      dns,
      blocking_transport,
    )
  let nb_worker = nb_started.data
  let assert Ok(release_box) = process.receive(entered_box, within: 2000)
  bcl_worker.stop(nb_worker, 200)
  process.send(release_box, Nil)
}

pub fn runtime_validate_roles_overlap_and_prefixed_internal_isolation_test() {
  let issuer = iss_uri("https://id.example.com/tenant1")
  let #(deps, _clock, pub_cfg, _int_cfg, ops_cfg) =
    make_env("https://id.example.com/tenant1")
  let bind = fn(iface: String, port: Int) {
    let assert Ok(b) =
      http_server.new_bind_config(
        interface: iface,
        port: port,
        max_body_bytes: 4096,
        on_listen: None,
      )
    b
  }
  let assert_overlap = fn(i1: String, i2: String) {
    let res =
      runtime.validate_roles(runtime.RuntimeRoles(
        public_listener: Some(#(bind(i1, 8080), pub_cfg)),
        internal_listener: None,
        ops_listener: Some(#(bind(i2, 8080), ops_cfg)),
        bcl_worker: None,
        maintenance_worker: None,
      ))
    let assert Error(runtime.DuplicateListenerBinding(_, 8080)) = res
    Nil
  }
  assert_overlap("0.0.0.0", "127.0.0.1")
  assert_overlap("localhost", "127.0.0.1")
  assert_overlap("::", "::1")
  assert_overlap("::1", "0:0:0:0:0:0:0:1")

  // Path-prefixed /tenant1/internal/... never leaks to public handler when internal_config is None
  let _ = issuer
  let handler =
    runtime.combine_http_handlers(
      deps: deps,
      public_config: Some(pub_cfg),
      internal_config: None,
      ops_config: Some(ops_cfg),
    )
  assert handler(req_get("/tenant1/internal/keyring", None)).status == 404
  assert handler(req_get("/tenant1/healthz", None)).status == 404
  assert handler(req_get("/healthz", None)).status == 200
}

pub fn runtime_userinfo_claims_di_and_combined_handler_test() {
  let issuer = iss_uri("https://id.example.com")
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let secrets =
    runtime.PepperedSecrets(
      current_client_secret_pepper: c.random_bytes(32),
      previous_client_secret_peppers: [],
      key_encryption_key: c.random_bytes(32),
      previous_key_encryption_keys: [],
    )
  let assert Ok(user_mat) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("name", mikoshi_contracts.StringClaim("Runtime User")),
      ]),
    )
  let assert Ok(deps) =
    runtime.new_production_deps_with_userinfo_claims_and_clock(
      config: types.default_config(issuer),
      store: memory_store.new_store(),
      clock: fake_clock.as_clock(clock),
      secrets: secrets,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      userinfo_claims: userinfo_claims.oidc_userinfo_claims_with_user_loader(
        fn(_subj) { Ok(user_mat) },
      ),
      authn: authn.trusted_in_process_authn(),
    )
  let assert Ok(pub_cfg) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://login.example.com/sign-in",
      consent_ui_url: "https://id.example.com/consent",
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("rt-ui-k1"))
  let assert Ok(#(pub_jwk, wrapped)) =
    types.with_read_tx(deps, fn(repos) {
      let assert Ok(Some(ring)) = repos.get_keyring()
      let assert Ok(rec) = kukuri_keyring.get_key(ring, kid("rt-ui-k1"))
      let assert Ok(Some(w)) = repos.get_private_key(kid("rt-ui-k1"))
      Ok(#(rec.public_key, w))
    })
  let assert Ok(priv) =
    deps.key_protector.unwrap_private_key(kid("rt-ui-k1"), wrapped)
  let assert Ok(at) =
    deps.crypto.sign_rs256_jws(
      kid("rt-ui-k1"),
      pub_jwk,
      claims.AccessTokenJwt,
      priv,
      dict.from_list([
        #("iss", mikoshi_contracts.StringClaim("https://id.example.com")),
        #("aud", mikoshi_contracts.StringClaim("https://id.example.com")),
        #("sub", mikoshi_contracts.StringClaim("user-rt-1")),
        #("client_id", mikoshi_contracts.StringClaim("rt-app")),
        #("scope", mikoshi_contracts.StringClaim("openid profile")),
        #("jti", mikoshi_contracts.StringClaim("jti-rt-ui-1")),
        #("iat", mikoshi_contracts.IntClaim(1_700_000_000)),
        #("exp", mikoshi_contracts.IntClaim(1_700_000_300)),
      ]),
    )
  let handler =
    runtime.combine_http_handlers(
      deps: deps,
      public_config: Some(pub_cfg),
      internal_config: None,
      ops_config: None,
    )
  let resp =
    handler(
      req_get("/oauth/userinfo", None)
      |> request.set_header("authorization", "Bearer " <> at),
    )
  assert resp.status == 200
  assert response.get_header(resp, "vary") == Ok("Authorization")
  assert json.parse(resp.body, decode.at(["sub"], decode.string))
    == Ok("user-rt-1")
  assert json.parse(resp.body, decode.at(["name"], decode.string))
    == Ok("Runtime User")

  // Live Mist TCP socket verification (GET, POST without CL, POST CL:0, GET+body, HEAD).
  let port = start_ephemeral_mist_server(16_384, handler)
  let base_req = fn(method: http.Method) {
    request.new()
    |> request.set_method(method)
    |> request.set_scheme(http.Http)
    |> request.set_host("127.0.0.1")
    |> request.set_port(port)
    |> request.set_path("/oauth/userinfo")
    |> request.set_header("authorization", "Bearer " <> at)
  }
  let assert Ok(tcp_get) = httpc.send(base_req(Get))
  assert tcp_get.status == 200
  assert response.get_header(tcp_get, "vary") == Ok("Authorization")
  assert json.parse(tcp_get.body, decode.at(["sub"], decode.string))
    == Ok("user-rt-1")
  assert json.parse(tcp_get.body, decode.at(["name"], decode.string))
    == Ok("Runtime User")

  let assert Ok(tcp_post_no_cl) = httpc.send(base_req(Post))
  assert tcp_post_no_cl.status == 200
  assert json.parse(tcp_post_no_cl.body, decode.at(["sub"], decode.string))
    == Ok("user-rt-1")

  let assert Ok(tcp_post_cl0) =
    httpc.send(
      base_req(Post)
      |> request.set_header("content-length", "0")
      |> request.set_body(""),
    )
  assert tcp_post_cl0.status == 200
  assert json.parse(tcp_post_cl0.body, decode.at(["sub"], decode.string))
    == Ok("user-rt-1")

  let assert Ok(tcp_post_body) =
    httpc.send(
      base_req(Post)
      |> request.set_header("content-type", "application/x-www-form-urlencoded")
      |> request.set_body("x=1"),
    )
  assert tcp_post_body.status == 400
  assert decode_json_string_field(tcp_post_body.body, "error")
    == "invalid_request"

  // Note: gleam_httpc drops request bodies for GET (erl_request_no_body), so
  // GET with non-empty body is tested directly via http_public.handle in http_public_test.gleam.
  let assert Ok(tcp_followup) = httpc.send(base_req(Get))
  assert tcp_followup.status == 200

  let assert Ok(tcp_head) = httpc.send(base_req(http.Head))
  assert tcp_head.status == 405
  assert response.get_header(tcp_head, "allow") == Ok("GET, POST")
  assert response.get_header(tcp_head, "vary") == Ok("Authorization")
  assert tcp_head.body == ""
}

// ---------------------------------------------------------------------------
// 8. kagura v5.1 integration tests: rollback atomicity, budget, /readyz drain
// ---------------------------------------------------------------------------

pub fn memory_store_kagura_rollback_atomicity_and_local_notifier_test() {
  let assert Ok(notif_started) = notifier.start_local_notifier()
  let notif = notifier.local_port(notif_started.data)
  let #(deps, kb, _clock, _pub, _int, _ops) =
    make_env_with_notifier("https://id.example.com", notif)
  let wake_subject = process.new_subject()
  let sub_handle = notif.subscribe(bcl_topic.topic_name(), wake_subject)
  let now = deps.clock.now()
  let assert Ok(osid) = kukuri_session.new_oidc_sid("osid-atomicity")
  let job =
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("s-atomic"),
      oidc_sid: osid,
      subject: sub("user-atomic"),
      client_id: cid("c-atomic"),
      logout_uri: bcl_uri("https://atomic.example.com/bcl"),
      triggered_at: now,
      reason: kukuri_session.UserLogout,
    )

  // Rolled-back transaction must leave 0 jobs and emit 0 wakeup signals.
  assert store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.enqueue_bcl_jobs([job])
      Error(store.Conflict("force_rollback"))
    })
    == Error(store.Conflict("force_rollback"))
  let assert Ok(h_after_rollback) =
    kb.inspect_health(Some(bcl_topic.topic_name()), now)
  assert h_after_rollback.ready_total == 0
  assert process.receive(wake_subject, within: 50) == Error(Nil)

  // Committed transaction enqueues 1 job and emits WakeUp(bcl_topic).
  let assert Ok(Nil) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.enqueue_bcl_jobs([job])
    })
  let assert Ok(h_after_commit) =
    kb.inspect_health(Some(bcl_topic.topic_name()), now)
  assert h_after_commit.ready_total == 1
  assert process.receive(wake_subject, within: 500)
    == Ok(notifier.WakeUp(bcl_topic.topic_name()))

  notif.unsubscribe(sub_handle)
}

pub fn memory_store_commits_enqueues_with_the_transaction_test() {
  let #(deps, kb, _clock, _pub, _int, _ops) =
    make_env_with_notifier("https://id.example.com", notifier.noop_notifier())
  let now = deps.clock.now()
  let assert Ok(osid) = kukuri_session.new_oidc_sid("osid-commit")
  let job = fn(client) {
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("s-commit"),
      oidc_sid: osid,
      subject: sub("user-commit"),
      client_id: cid(client),
      logout_uri: bcl_uri("https://commit.example.com/bcl"),
      triggered_at: now,
      reason: kukuri_session.UserLogout,
    )
  }
  let enqueue = fn(client) {
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.enqueue_bcl_jobs([job(client)])
    })
  }
  let ready = fn() {
    let assert Ok(health) = kb.inspect_health(Some(bcl_topic.topic_name()), now)
    health.ready_total
  }
  let during = fn(work: fn() -> Nil) {
    let done = process.new_subject()
    let _ =
      process.spawn(fn() {
        work()
        process.send(done, Nil)
      })
    let assert Ok(Nil) = process.receive(done, within: 2000)
    Nil
  }

  // A transaction that loses the optimistic race leaves no job behind.
  assert store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.enqueue_bcl_jobs([job("c-loser")])
      during(fn() {
        let assert Ok(Nil) = enqueue("c-winner")
        Nil
      })
      Ok(Nil)
    })
    == Error(store.Retryable("concurrent_transaction_conflict"))
  assert ready() == 1

  // Uncommitted jobs are invisible, and queue activity alone is no conflict.
  let assert Ok(Nil) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      let assert Ok(Nil) = repos.enqueue_bcl_jobs([job("c-second")])
      during(fn() {
        let assert Ok(lim) = kagura.new_positive_limit(1)
        let assert Ok(_) =
          kb.reap_expired_leases(bcl_topic.topic_name(), now, now, lim)
        assert ready() == 1
      })
      Ok(Nil)
    })
  assert ready() == 2

  // Invalid keys are still reported by the enqueue itself, not at commit.
  let assert Ok(Nil) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      assert repos.enqueue_bcl_jobs([job("bad\u{0000}cid")])
        == Error(store.StorageFailure("invalid_bcl_key"))
      Ok(Nil)
    })
  assert ready() == 2
}

pub fn bcl_client_deliver_with_budget_clamps_timeout_and_stops_failover_test() {
  let dns_two =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) {
      Ok(["93.184.216.34", "93.184.216.35"])
    })
  let seen_timeouts = process.new_subject()
  let cancel_box = process.new_subject()
  process.send(cancel_box, False)
  let transport_fail_first =
    bcl_client.BclTransportPort(send_pinned_https: fn(req) {
      process.send(seen_timeouts, bcl_client.request_timeout_ms(req))
      // Flip cancellation right after the first IP attempt so failover must stop.
      let _ = process.receive(cancel_box, within: 0)
      process.send(cancel_box, True)
      Error(bcl_client.ConnectionFailed("boom"))
    })
  let outcome =
    bcl_client.deliver_with_budget(
      logout_uri: bcl_uri("https://rp.example.com/bcl"),
      logout_token: "tok-budget",
      timeout_ms: 5000,
      dns: dns_two,
      transport: transport_fail_first,
      remaining_ms: fn() { 123 },
      is_cancelled: fn() {
        case process.receive(cancel_box, within: 0) {
          Ok(flag) -> {
            process.send(cancel_box, flag)
            flag
          }
          Error(Nil) -> False
        }
      },
      attempt: 1,
      rotation_seed: 0,
    )
  assert outcome
    == bcl_client.BclDeliveryCancelled("delivery_cancelled_or_deadline_expired")
  // First attempt clamped timeout_ms from 5000 -> 123, and second IP was never tried.
  assert process.receive(seen_timeouts, within: 0) == Ok(123)
  assert process.receive(seen_timeouts, within: 0) == Error(Nil)

  // Already-exhausted budget never invokes transport at all.
  let never_called =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      panic as "must not call transport when remaining_ms <= 0"
    })
  assert bcl_client.deliver_with_budget(
      logout_uri: bcl_uri("https://rp.example.com/bcl"),
      logout_token: "tok-budget",
      timeout_ms: 5000,
      dns: dns_two,
      transport: never_called,
      remaining_ms: fn() { 0 },
      is_cancelled: fn() { False },
      attempt: 1,
      rotation_seed: 0,
    )
    == bcl_client.BclDeliveryCancelled("delivery_cancelled_or_deadline_expired")
}

pub fn ops_readyz_returns_503_draining_with_drain_controller_test() {
  let #(deps, _clock, _pub, _int, _ops) = make_env("https://id.example.com")
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("drain-k1"))
  let ctrl = runtime.new_drain_controller()
  let ops_cfg =
    http_ops.new_config_with_drain_check(
      issuer: deps.config.issuer,
      is_draining: fn() { runtime.is_draining(ctrl) },
    )

  let ready_resp = http_ops.handle(deps, ops_cfg, req_get("/readyz", None))
  assert ready_resp.status == 200
  assert decode_json_string_field(ready_resp.body, "status") == "ready"

  runtime.begin_drain(ctrl)
  assert runtime.is_draining(ctrl) == True
  let draining_resp = http_ops.handle(deps, ops_cfg, req_get("/readyz", None))
  assert draining_resp.status == 503
  assert decode_json_string_field(draining_resp.body, "status") == "draining"
}

pub fn bcl_topic_nul_memory_panic_cleanup_test() {
  let #(deps, kb, _clock, _pub, _int, _ops) =
    make_env_with_notifier("https://id.example.com", notifier.noop_notifier())
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("rev-k1"))
  let now = deps.clock.now()
  let assert Ok(osid) = kukuri_session.new_oidc_sid("osid-rev")

  // 1. bcl_topic rejects NUL bytes in client_id and session_id instead of hashing them.
  let bad_cid_job =
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("s-ok"),
      oidc_sid: osid,
      subject: sub("user-rev"),
      client_id: cid("bad\u{0000}cid"),
      logout_uri: bcl_uri("https://rp.example.com/bcl"),
      triggered_at: now,
      reason: kukuri_session.UserLogout,
    )
  let bad_sid_job =
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("bad\u{0000}sid"),
      oidc_sid: osid,
      subject: sub("user-rev"),
      client_id: cid("c-ok"),
      logout_uri: bcl_uri("https://rp.example.com/bcl"),
      triggered_at: now,
      reason: kukuri_session.UserLogout,
    )
  let assert Error(kagura.InvalidKey(_)) =
    kb.run_tx(fn(tx) {
      kagura.enqueue(tx, bcl_topic.topic(), bad_cid_job, now)
      |> result.map(fn(p) { #(kagura.receipt_inserted_count(p.0), p.1) })
    })
  let assert Error(kagura.InvalidKey(_)) =
    kb.run_tx(fn(tx) {
      kagura.enqueue(tx, bcl_topic.topic(), bad_sid_job, now)
      |> result.map(fn(p) { #(kagura.receipt_inserted_count(p.0), p.1) })
    })

  // 2. Panicking inside write/read transactions must propagate and release owner.
  let assert Error(_) =
    exception.rescue(fn() {
      store.with_transaction(deps.store, fn(e) { e }, fn(_repos) {
        panic as "write tx boom"
      })
    })
  let assert Error(_) =
    exception.rescue(fn() {
      store.with_read_transaction(deps.store, fn(e) { e }, fn(_repos) {
        panic as "read tx boom"
      })
    })
  // Subsequent transaction from the same process must succeed cleanly.
  let assert Ok(Nil) =
    store.with_transaction(deps.store, fn(e) { e }, fn(_repos) { Ok(Nil) })
}

pub fn bcl_timeout_costs_an_attempt_and_moves_to_the_next_ip_test() {
  let #(deps, _kb, _clock, _pub, _int, _ops) =
    make_env_with_notifier("https://id.example.com", notifier.noop_notifier())
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("timeout-k1"))
  let now = deps.clock.now()
  let assert Ok(osid) = kukuri_session.new_oidc_sid("osid-timeout")
  let assert Ok(worker_cfg) =
    bcl_worker.new_config(
      poll_interval_ms: 100,
      batch_size: 2,
      lease_seconds: 30,
      base_backoff_seconds: 1,
      max_backoff_seconds: 10,
      request_timeout_ms: 2000,
    )
  // The resolver shuffles its answers; .34 never responds, .35 is healthy.
  let shuffled = process.new_subject()
  process.send(shuffled, ["93.184.216.35", "93.184.216.34"])
  process.send(shuffled, ["93.184.216.34", "93.184.216.35"])
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) {
      let assert Ok(ips) = process.receive(shuffled, within: 0)
      process.send(shuffled, ips)
      Ok(ips)
    })
  let seen = process.new_subject()
  let expired = process.new_subject()
  let transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(req) {
      let ip = mikoshi_kernel.public_ip_to_string(bcl_client.pinned_ip(req))
      process.send(seen, ip)
      case ip {
        "93.184.216.34" -> {
          process.send(expired, Nil)
          Error(bcl_client.TransportTimeout)
        }
        _ -> Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
      }
    })
  let ok_job =
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("s-ok"),
      oidc_sid: osid,
      subject: sub("user-rev"),
      client_id: cid("c-ok"),
      logout_uri: bcl_uri("https://rp.example.com/bcl"),
      triggered_at: now,
      reason: kukuri_session.UserLogout,
    )
  let assert Ok(jid) = kagura.new_job_id(1)
  let assert Ok(pk) = kagura.new_partition_key("c-ok")
  let claimed = fn(attempt) {
    kagura.ClaimedJob(
      job_id: jid,
      dedup_key: None,
      partition_key: pk,
      schema_version: 1,
      payload: ok_job,
      created_at: now,
      attempt: attempt,
      max_attempts: 5,
      releases: 0,
      max_releases: 10,
    )
  }
  let ctx = fn(draining) {
    // The timed-out request consumes the whole job deadline.
    kagura.new_job_context_with_clock(
      timeout_ms: 2000,
      now_mono_ms: fn() {
        case process.receive(expired, within: 0) {
          Ok(Nil) -> {
            process.send(expired, Nil)
            2000
          }
          Error(Nil) -> 0
        }
      },
      is_draining: draining,
    )
  }
  let run = fn(attempt, draining) {
    bcl_worker.handle_bcl_job(
      deps,
      worker_cfg,
      dns,
      transport,
      claimed(attempt),
      ctx(draining),
    )
  }

  // A timeout is a failed attempt (so it backs off), not a free release.
  let assert kagura.RetryableFailure(reason, None) = run(1, fn() { False })
  assert kagura.error_reason_to_string(reason) == "transport_timeout"
  assert process.receive(seen, within: 0) == Ok("93.184.216.34")
  assert process.receive(seen, within: 0) == Error(Nil)

  // The next attempt starts at the other address and delivers.
  let assert Ok(Nil) = process.receive(expired, within: 0)
  assert run(2, fn() { False }) == kagura.Delivered
  assert process.receive(seen, within: 0) == Ok("93.184.216.35")
  assert process.receive(seen, within: 0) == Error(Nil)

  // Shutdown is not the RP's fault, so it stays free of charge.
  let assert kagura.Released(..) = run(1, fn() { True })
  assert process.receive(seen, within: 0) == Error(Nil)
}

pub fn bcl_rotation_drain_retry_after_and_post_handler_clock_test() {
  let #(deps, kb, clock, _pub, _int, _ops) =
    make_env_with_kagura_no_notifier("https://id.example.com")
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("rot-k1"))
  let def_disp = bcl_worker.to_dispatcher_config(bcl_worker.default_config())
  assert kagura_dispatcher.config_drain_timeout_ms(def_disp) >= 10_000

  let now = deps.clock.now()
  let assert Ok(osid) = kukuri_session.new_oidc_sid("osid-rot")
  let ok_job =
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("s-rot"),
      oidc_sid: osid,
      subject: sub("user-rot"),
      client_id: cid("c-rot"),
      logout_uri: bcl_uri("https://rp.example.com/bcl"),
      triggered_at: now,
      reason: kukuri_session.UserLogout,
    )
  let worker_cfg = bcl_worker.default_config()

  // 1. [RST, Blackhole, Healthy]: attempt 1 hits RST then Blackhole; attempt 2
  // walks backward and delivers via Healthy instead of repeating Blackhole.
  let dns_three =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) {
      Ok(["93.184.216.10", "93.184.216.20", "93.184.216.30"])
    })
  let seen_ips = process.new_subject()
  let transport_three =
    bcl_client.BclTransportPort(send_pinned_https: fn(req) {
      let ip = mikoshi_kernel.public_ip_to_string(bcl_client.pinned_ip(req))
      process.send(seen_ips, ip)
      case ip {
        "93.184.216.10" -> Error(bcl_client.ConnectionFailed("rst"))
        "93.184.216.20" -> Error(bcl_client.TransportTimeout)
        _ -> Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
      }
    })
  assert bcl_client.deliver_with_budget(
      logout_uri: ok_job.logout_uri,
      logout_token: "tok-rot",
      timeout_ms: 5000,
      dns: dns_three,
      transport: transport_three,
      remaining_ms: fn() { 5000 },
      is_cancelled: fn() { False },
      attempt: 1,
      rotation_seed: 0,
    )
    == bcl_client.BclDeliveryRetryable("transport_timeout", None)
  assert process.receive(seen_ips, within: 0) == Ok("93.184.216.10")
  assert process.receive(seen_ips, within: 0) == Ok("93.184.216.20")
  assert bcl_client.deliver_with_budget(
      logout_uri: ok_job.logout_uri,
      logout_token: "tok-rot",
      timeout_ms: 5000,
      dns: dns_three,
      transport: transport_three,
      remaining_ms: fn() { 5000 },
      is_cancelled: fn() { False },
      attempt: 2,
      rotation_seed: 0,
    )
    == bcl_client.BclDeliverySucceeded(200)
  assert process.receive(seen_ips, within: 0) == Ok("93.184.216.30")

  // Different rotation_seed values spread Attempt 1 across distinct IPs.
  let capture_ip =
    bcl_client.BclTransportPort(send_pinned_https: fn(req) {
      process.send(
        seen_ips,
        mikoshi_kernel.public_ip_to_string(bcl_client.pinned_ip(req)),
      )
      Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
    })
  let _ =
    bcl_client.deliver_with_budget(
      logout_uri: ok_job.logout_uri,
      logout_token: "tok-rot",
      timeout_ms: 5000,
      dns: dns_three,
      transport: capture_ip,
      remaining_ms: fn() { 5000 },
      is_cancelled: fn() { False },
      attempt: 1,
      rotation_seed: 1,
    )
  assert process.receive(seen_ips, within: 0) == Ok("93.184.216.20")

  // 2. HTTP 429 Retry-After must be preserved even if PodDraining flips mid-request.
  let drain = kagura.new_drain_flag()
  let transport_429 =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      kagura.mark_draining(drain)
      Ok(
        bcl_client.BclHttpResponse(status: 429, headers: [
          #("Retry-After", "120"),
        ]),
      )
    })
  let assert Ok(jid) = kagura.new_job_id(1)
  let assert Ok(pk) = kagura.new_partition_key("c-rot")
  let claimed =
    kagura.ClaimedJob(
      job_id: jid,
      dedup_key: None,
      partition_key: pk,
      schema_version: 1,
      payload: ok_job,
      created_at: now,
      attempt: 1,
      max_attempts: 5,
      releases: 0,
      max_releases: 10,
    )
  let ctx_429 =
    kagura.new_job_context(timeout_ms: 5000, is_draining: fn() {
      kagura.is_draining(drain)
    })
  let assert kagura.RetryableFailure(reason_429, Some(delay_429)) =
    bcl_worker.handle_bcl_job(
      deps,
      worker_cfg,
      dns_three,
      transport_429,
      claimed,
      ctx_429,
    )
  assert kagura.error_reason_to_string(reason_429) == "http_429"
  assert kagura.delay_to_seconds(delay_429) == 120

  // 3. run_once must sample clock.now() AFTER handle_bcl_job so delivery latency
  // does not shrink backoff (5s elapsed + 5s base backoff => not due at +9s).
  let _ =
    seed_session_for_bcl(
      deps,
      sid("s-clk"),
      cid("c-clk"),
      bcl_uri("https://clk.example.com/bcl"),
      deps.clock.now(),
    )
  let slow_fail_transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      let _ = fake_clock.advance_seconds(clock, 5)
      Ok(
        bcl_client.BclHttpResponse(status: 503, headers: [
          #("Retry-After", "10"),
        ]),
      )
    })
  let assert Ok(s1) =
    bcl_worker.run_once(deps, kb, worker_cfg, dns_three, slow_fail_transport)
  assert s1.retried == 1
  // Only 9s after completion (14s after start): Retry-After: 10 must keep it un-due!
  let _ = fake_clock.advance_seconds(clock, 9)
  let assert Ok(h_wait) =
    kb.inspect_health(Some(bcl_topic.topic_name()), deps.clock.now())
  assert h_wait.ready_due == 0
  let _ = fake_clock.advance_seconds(clock, 1)
  let assert Ok(h_due) =
    kb.inspect_health(Some(bcl_topic.topic_name()), deps.clock.now())
  assert h_due.ready_due == 1
}

pub fn bcl_retries_outlast_a_fifteen_minute_outage_test() {
  let #(deps, kb, clock, _pub, _int, _ops) =
    make_env_with_kagura_no_notifier("https://id.example.com")
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("outage-k1"))
  let _ =
    seed_session_for_bcl(
      deps,
      sid("s-outage"),
      cid("c-outage"),
      bcl_uri("https://outage.example.com/bcl"),
      deps.clock.now(),
    )
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Ok(["93.184.216.34"]) })
  let respond = fn(status) {
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      Ok(bcl_client.BclHttpResponse(status:, headers: []))
    })
  }
  let tick = fn(status) {
    let assert Ok(stats) =
      bcl_worker.run_once(
        deps,
        kb,
        bcl_worker.default_config(),
        dns,
        respond(status),
      )
    let _ = fake_clock.advance_seconds(clock, 5)
    stats
  }
  // The RP answers 503 for 15 minutes, then recovers.
  list.each(list.repeat(Nil, 15 * 60 / 5), fn(_) {
    assert tick(503).failed == 0
  })
  let delivered =
    list.fold(list.repeat(Nil, 300 / 5 + 1), 0, fn(acc, _) {
      acc + tick(200).delivered
    })
  assert delivered == 1
}

pub fn bcl_dual_stack_prefers_ipv4_but_still_reaches_ipv6_test() {
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) {
      Ok([
        "2606:2800:220:1::1",
        "93.184.216.34",
        "2606:2800:220:1::2",
        "93.184.216.35",
      ])
    })
  // The family that is not `healthy_v6` silently drops every packet.
  let deliver = fn(healthy_v6, seed, attempt) {
    bcl_client.deliver_with_budget(
      logout_uri: bcl_uri("https://rp.example.com/bcl"),
      logout_token: "tok-dual",
      timeout_ms: 5000,
      dns: dns,
      transport: bcl_client.BclTransportPort(send_pinned_https: fn(req) {
        let is_v6 = mikoshi_kernel.public_ip_is_ipv6(bcl_client.pinned_ip(req))
        case is_v6 == healthy_v6 {
          True -> Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
          False -> Error(bcl_client.TransportTimeout)
        }
      }),
      remaining_ms: fn() { 5000 },
      is_cancelled: fn() { False },
      attempt: attempt,
      rotation_seed: seed,
    )
  }
  list.each([0, 1, 2, 3], fn(seed) {
    assert deliver(False, seed, 1) == bcl_client.BclDeliverySucceeded(200)
    assert deliver(True, seed, 1)
      == bcl_client.BclDeliveryRetryable("transport_timeout", None)
    assert deliver(True, seed, 3) == bcl_client.BclDeliverySucceeded(200)
  })
}

pub fn memory_store_retries_any_retryable_queue_error_test() {
  let assert Ok(queue_started) = kagura_memory.start()
  let base = kagura_memory.backend(queue_started.data)
  let errors = process.new_subject()
  let queue =
    backend.KaguraBackend(..base, run_tx: fn(body) {
      case process.call(errors, waiting: 1000, sending: fn(reply) { reply }) {
        Some(err) -> Error(err)
        None -> base.run_tx(body)
      }
    })
  let s = memory_store.new_store_with_queue(queue, notifier.noop_notifier())
  let assert Ok(osid) = kukuri_session.new_oidc_sid("osid-retry")
  let assert Ok(now) = mikoshi_kernel.timestamp_from_unix_seconds(1000)
  let job =
    kukuri_session.BackChannelLogoutJob(
      session_id: sid("s-retry"),
      oidc_sid: osid,
      subject: sub("user-retry"),
      client_id: cid("c-retry"),
      logout_uri: bcl_uri("https://retry.example.com/bcl"),
      triggered_at: now,
      reason: kukuri_session.UserLogout,
    )
  // Runs one enqueueing transaction while answering its commits from `script`.
  let run = fn(script) {
    let done = process.new_subject()
    let _ =
      process.spawn(fn() {
        process.send(
          done,
          store.with_transaction(s, fn(e) { e }, fn(repos) {
            repos.enqueue_bcl_jobs([job])
          }),
        )
      })
    list.each(script, fn(answer) {
      let assert Ok(reply) = process.receive(errors, within: 1000)
      process.send(reply, answer)
    })
    process.receive(done, within: 1000)
  }

  assert run([Some(kagura.BackendFailure("broken"))])
    == Ok(Error(store.StorageFailure("broken")))
  assert run([Some(kagura.BackendRetryable("any_reason")), None]) == Ok(Ok(Nil))
  let assert Ok(health) = base.inspect_health(Some(bcl_topic.topic_name()), now)
  assert health.ready_total == 1
}

fn make_env_with_kagura_no_notifier(issuer: String) {
  let #(deps, kb, _notif, clock, pub_h, int_h, ops_h) =
    make_env_with_kagura(issuer)
  #(deps, kb, clock, pub_h, int_h, ops_h)
}

pub fn bcl_client_rejects_control_del_non_ascii_and_oversized_tokens_test() {
  let target = bcl_uri("https://rp.example.com/bcl")
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Ok(["93.184.216.34"]) })
  let bad_tokens = [
    "",
    "tok\u{0000}nul",
    "tok\u{0001}c0",
    "tok\u{007f}del",
    "tok-é",
    "tok with space",
    string.repeat("a", 8193),
  ]
  list.each(bad_tokens, fn(tok) {
    assert bcl_client.prepare_pinned_requests(
        logout_uri: target,
        logout_token: tok,
        timeout_ms: 5000,
        dns: dns,
      )
      == Error(bcl_client.EmptyLogoutToken)
  })
  let assert Ok([_req]) =
    bcl_client.prepare_pinned_requests(
      logout_uri: target,
      logout_token: string.repeat("a", 8192),
      timeout_ms: 5000,
      dns: dns,
    )
  Nil
}

fn seed_expiring_session_with_bcl(
  deps: types.Deps,
  session_id_raw: String,
  oidc_sid_raw: String,
  client_id_raw: String,
  logout_uri_raw: String,
  now: mikoshi_kernel.Timestamp,
) -> Nil {
  let assert Ok(osid) = kukuri_session.new_oidc_sid(oidc_sid_raw)
  let assert Ok(sess) =
    kukuri_session.new(
      id: sid(session_id_raw),
      oidc_sid: osid,
      subject: sub("user-" <> session_id_raw),
      cookie_hash: deps.crypto.sha256_hash(bit_array.from_string(
        "cookie-" <> session_id_raw,
      )),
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
        client_id: cid(client_id_raw),
        logout_uri: bcl_uri(logout_uri_raw),
      ),
      now,
    )
  let assert Ok(Nil) =
    store.with_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.insert_session(sess)
    })
  Nil
}

pub fn maintenance_worker_recurring_leaderless_dedup_and_drain_test() {
  let #(deps, kb, _notif, clock, _pub_cfg, _int_cfg, _ops_cfg) =
    make_env_with_kagura("https://id.example.com")
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("rec-maint-k1"))
  seed_expiring_session_with_bcl(
    deps,
    "s-rec-maint-1",
    "osid-rec-maint-1",
    "c-rec-maint-1",
    "https://rp-rec.example.com/bcl",
    deps.clock.now(),
  )
  let _ = fake_clock.advance_seconds(clock, 120)

  let assert Ok(maint_cfg) =
    maintenance_worker.new_config(
      poll_interval_ms: 5000,
      session_sweep_limit: 50,
      purge_retention_seconds: 60,
    )
  let assert Ok(n1) = kagura.new_node_id("maint-node-1")
  let assert Ok(n2) = kagura.new_node_id("maint-node-2")
  let drain_flag = kagura.new_drain_flag()

  let assert Ok(r1) =
    maintenance_worker.start_recurring(
      deps: deps,
      backend: kb,
      config: maint_cfg,
      node_id: n1,
      external_is_draining: fn() { kagura.is_draining(drain_flag) },
    )
  let assert Ok(r2) =
    maintenance_worker.start_recurring(
      deps: deps,
      backend: kb,
      config: maint_cfg,
      node_id: n2,
      external_is_draining: fn() { kagura.is_draining(drain_flag) },
    )

  // Both nodes share the same recurring slot; exactly one wins and sweeps once.
  let assert Ok(True) = kagura_recurring.trigger_sync(r1.data, 2000)
  let assert Ok(False) = kagura_recurring.trigger_sync(r2.data, 2000)

  let assert Ok(health) =
    kb.inspect_health(Some(bcl_topic.topic_name()), deps.clock.now())
  assert health.ready_total == 1

  // Flipping external drain rejects subsequent trigger_sync calls.
  kagura.mark_draining(drain_flag)
  assert kagura_recurring.trigger_sync(r1.data, 2000)
    == Error(kagura.BackendRetryable("recurring_draining"))
  assert kagura_recurring.trigger_sync(r2.data, 2000)
    == Error(kagura.BackendRetryable("recurring_draining"))

  kagura_recurring.stop_gracefully(r1.data, 2000)
  kagura_recurring.stop_gracefully(r2.data, 2000)
}

pub fn runtime_supervised_ops_bcl_and_maintenance_e2e_test() {
  let #(deps, kb, notif, clock, _pub_cfg, _int_cfg, _ops_cfg) =
    make_env_with_kagura("https://id.example.com")
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("sup-e2e-k1"))
  let ctrl = runtime.new_drain_controller()

  let port_box = process.new_subject()
  let assert Ok(ops_bind) =
    http_server.new_bind_config(
      interface: "127.0.0.1",
      port: 0,
      max_body_bytes: 4096,
      on_listen: Some(fn(actual_port, _scheme, _addr) {
        process.send(port_box, actual_port)
      }),
    )
  let ops_cfg =
    http_ops.new_config_with_drain_check(
      issuer: deps.config.issuer,
      is_draining: fn() { runtime.is_draining(ctrl) },
    )
  let assert Ok(bcl_cfg) =
    bcl_worker.new_config(
      poll_interval_ms: 25,
      batch_size: 4,
      lease_seconds: 30,
      base_backoff_seconds: 1,
      max_backoff_seconds: 10,
      request_timeout_ms: 2000,
    )
  let assert Ok(maint_cfg) =
    maintenance_worker.new_config(
      poll_interval_ms: 25,
      session_sweep_limit: 50,
      purge_retention_seconds: 60,
    )
  let assert Ok(node_id) = kagura.new_node_id("sup-e2e-node-1")

  let delivered = process.new_subject()
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_, _) { Ok(["93.184.216.34"]) })
  let transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(req) {
      process.send(delivered, bcl_client.tls_server_name(req))
      Ok(bcl_client.BclHttpResponse(status: 200, headers: []))
    })

  // Seed session 1 already past its idle timeout so maintenance sweeps it once started.
  seed_expiring_session_with_bcl(
    deps,
    "s-e2e-1",
    "osid-e2e-1",
    "c-e2e-1",
    "https://rp-e2e-1.example.com/bcl",
    deps.clock.now(),
  )
  let _ = fake_clock.advance_seconds(clock, 120)

  let roles =
    runtime.RuntimeRoles(
      public_listener: None,
      internal_listener: None,
      ops_listener: Some(#(ops_bind, ops_cfg)),
      bcl_worker: Some(runtime.BclWorkerRole(
        backend: kb,
        notifier: notif,
        config: bcl_cfg,
        dns: dns,
        transport: transport,
        drain_controller: Some(ctrl),
      )),
      maintenance_worker: Some(runtime.MaintenanceWorkerRole(
        backend: kb,
        config: maint_cfg,
        node_id: node_id,
        drain_controller: Some(ctrl),
      )),
    )

  let assert Ok(Ok(sup_started)) = runtime.start_supervised(deps, roles)
  let assert Ok(ops_port) = process.receive(port_box, within: 5000)

  // 1. /readyz reports ready before drain.
  let ready_resp = httpc_get(ops_port, "/readyz")
  assert ready_resp.status == 200
  assert decode_json_string_field(ready_resp.body, "status") == "ready"

  // 2. Supervised maintenance_worker sweeps s-e2e-1 and supervised bcl_worker delivers it.
  assert process.receive(delivered, within: 3000) == Ok("rp-e2e-1.example.com")

  // 3. Begin drain -> /readyz switches to 503 draining.
  runtime.begin_drain(ctrl)
  let drain_resp = httpc_get(ops_port, "/readyz")
  assert drain_resp.status == 503
  assert decode_json_string_field(drain_resp.body, "status") == "draining"

  // 4. Advance past recurring slot interval and seed s-e2e-2; must NOT be swept while draining.
  let _ = fake_clock.advance_seconds(clock, 10)
  seed_expiring_session_with_bcl(
    deps,
    "s-e2e-2",
    "osid-e2e-2",
    "c-e2e-2",
    "https://rp-e2e-2.example.com/bcl",
    ts(1_700_000_000),
  )
  assert process.receive(delivered, within: 200) == Error(Nil)
  let assert Ok(Some(unswept)) =
    store.with_read_transaction(deps.store, fn(e) { e }, fn(repos) {
      repos.get_session(sid("s-e2e-2"))
    })
  assert kukuri_session.session_status(unswept) == kukuri_session.Active

  // 5. Stop supervisor gracefully with OTP `shutdown` so no crash report is emitted.
  let sup_mon = process.monitor(sup_started.pid)
  process.trap_exits(True)
  process.send_abnormal_exit(sup_started.pid, atom.create("shutdown"))
  let down_sel =
    process.new_selector()
    |> process.select_specific_monitor(sup_mon, fn(_) { Nil })
  let assert Ok(Nil) = process.selector_receive(down_sel, within: 5000)
  let exit_sel =
    process.new_selector()
    |> process.select_trapped_exits(fn(_) { Nil })
  let _ = process.selector_receive(exit_sel, within: 100)
  process.trap_exits(False)
}

pub fn jwe_key_protector_ring_test() {
  let c = adapter.default_crypto()
  let k1 = c.random_bytes(32)
  let k2 = c.random_bytes(32)
  let k3 = c.random_bytes(32)
  let k4 = c.random_bytes(32)
  let k5 = c.random_bytes(32)
  let k6 = c.random_bytes(32)
  let kid1 = kid("ring-k1")
  let kid2 = kid("ring-k2")
  let der = <<"sample-pkcs8-der-material":utf8>>

  // Validation failures.
  assert result.is_error(
    adapter.jwe_aes256_gcm_key_protector_ring(<<0:128>>, []),
  )
  assert result.is_error(
    adapter.jwe_aes256_gcm_key_protector_ring(k1, [<<0:128>>]),
  )
  assert result.is_error(adapter.jwe_aes256_gcm_key_protector_ring(k1, [k1]))
  assert result.is_error(
    adapter.jwe_aes256_gcm_key_protector_ring(k1, [k2, k2]),
  )
  assert result.is_error(
    adapter.jwe_aes256_gcm_key_protector_ring(k1, [k2, k3, k4, k5, k6]),
  )

  let assert Ok(p1) = adapter.jwe_aes256_gcm_key_protector(k1)
  let assert Ok(p2) = adapter.jwe_aes256_gcm_key_protector(k2)
  let assert Ok(p3) = adapter.jwe_aes256_gcm_key_protector(k3)
  let assert Ok(p4) = adapter.jwe_aes256_gcm_key_protector(k4)
  let assert Ok(ring_5_to_1) =
    adapter.jwe_aes256_gcm_key_protector_ring(k5, [k4, k3, k2, k1])

  // All previous slots (k4, k3, k2, k1) unwrap via max-size ring (current + 4 previous).
  let assert Ok(w_k4) = p4.wrap_private_key(kid1, der)
  let assert Ok(w_k3) = p3.wrap_private_key(kid1, der)
  let assert Ok(w_k2) = p2.wrap_private_key(kid1, der)
  let assert Ok(w_old) = p1.wrap_private_key(kid1, der)
  assert ring_5_to_1.unwrap_private_key(kid1, w_k4) == Ok(der)
  assert ring_5_to_1.unwrap_private_key(kid1, w_k3) == Ok(der)
  assert ring_5_to_1.unwrap_private_key(kid1, w_k2) == Ok(der)
  assert ring_5_to_1.unwrap_private_key(kid1, w_old) == Ok(der)
  // Still rejects kid mismatch and unknown key.
  assert result.is_error(ring_5_to_1.unwrap_private_key(kid2, w_old))
  let assert Ok(p6) = adapter.jwe_aes256_gcm_key_protector(k6)
  let assert Ok(w_unknown) = p6.wrap_private_key(kid1, der)
  assert result.is_error(ring_5_to_1.unwrap_private_key(kid1, w_unknown))

  // Wrapping via ring always uses current KEK (k5), never previous KEKs.
  let assert Ok(ring_5_2) = adapter.jwe_aes256_gcm_key_protector_ring(k5, [k2])
  let assert Ok(w_new) = ring_5_2.wrap_private_key(kid1, der)
  let assert Ok(p5) = adapter.jwe_aes256_gcm_key_protector(k5)
  assert p5.unwrap_private_key(kid1, w_new) == Ok(der)
  assert result.is_error(p2.unwrap_private_key(kid1, w_new))

  // Single-pass rewrap protectors: fallback is unwrap-only (KeyUnwrapperPort) for previous KEKs only.
  let assert Ok(#(cur_rw, Some(fb_rw))) =
    adapter.jwe_aes256_gcm_rewrap_protectors(k5, [k2, k1])
  assert fb_rw.unwrap_private_key(kid1, w_old) == Ok(der)
  assert fb_rw.unwrap_private_key(kid1, w_k2) == Ok(der)
  assert result.is_error(fb_rw.unwrap_private_key(kid1, w_new))
  assert cur_rw.unwrap_private_key(kid1, w_new) == Ok(der)
  assert result.is_error(cur_rw.unwrap_private_key(kid1, w_old))
  let assert Ok(#(_, None)) = adapter.jwe_aes256_gcm_rewrap_protectors(k5, [])
}
