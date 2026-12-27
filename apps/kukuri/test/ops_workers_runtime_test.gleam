import gleam/bit_array
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/http.{Get, Post}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/httpc
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam/uri
import kukuri/crypto/adapter
import kukuri/http/internal as http_internal
import kukuri/http/ops as http_ops
import kukuri/http/public as http_public
import kukuri/http/server as http_server
import kukuri/memory/fake_clock
import kukuri/memory/store as memory_store
import kukuri/port/authn
import kukuri/port/bcl_client
import kukuri/port/clock as port_clock
import kukuri/port/id_token_claims
import kukuri/port/store
import kukuri/runtime
import kukuri/usecase/admin_service
import kukuri/usecase/types
import kukuri/worker/bcl_worker
import kukuri/worker/maintenance_worker
import kukuri_grant/claims
import kukuri_session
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
      Ok(bcl_client.BclHttpResponse(status: 200, headers: [], body_bytes: 0))
    })

  // Mixed public + link-local metadata IP rejects ENTIRE resolution before transport
  let poisoned_dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_) {
      Ok(["93.184.216.34", "169.254.169.254"])
    })
  let assert Error(bcl_client.ResolvedNonPublicIp("169.254.169.254")) =
    bcl_client.prepare_pinned_requests(
      logout_uri: target,
      logout_token: "tok.a.b",
      timeout_ms: 5000,
      max_response_bytes: 4096,
      dns: poisoned_dns,
    )
  let outcome =
    bcl_client.deliver(
      logout_uri: target,
      logout_token: "tok.a.b",
      timeout_ms: 5000,
      max_response_bytes: 4096,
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
      bcl_client.DnsResolverPort(resolve_host: fn(_) { Ok([bad_ip]) })
    let assert Error(bcl_client.ResolvedNonPublicIp(_)) =
      bcl_client.prepare_pinned_requests(
        logout_uri: target,
        logout_token: "tok.a.b",
        timeout_ms: 5000,
        max_response_bytes: 4096,
        dns: bad_dns,
      )
  })

  // Multi-IP failover without re-resolving DNS
  let dns_calls = process.new_subject()
  let dual_dns =
    bcl_client.DnsResolverPort(resolve_host: fn(host) {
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
        False ->
          Ok(bcl_client.BclHttpResponse(status: 204, headers: [], body_bytes: 0))
      }
    })
  assert bcl_client.deliver(
      logout_uri: target,
      logout_token: "tok+a/b=c",
      timeout_ms: 5000,
      max_response_bytes: 4096,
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
    bcl_client.DnsResolverPort(resolve_host: fn(_) {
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
      max_response_bytes: 4096,
      dns: many_dns,
    )
}

// ---------------------------------------------------------------------------
// 3. BCL worker status matrix, JWT verification, lease fencing & OTP actor
// ---------------------------------------------------------------------------

pub fn bcl_worker_status_matrix_jwt_and_lease_fencing_test() {
  let #(deps, clock, pub_cfg, _int_cfg, _ops_cfg) =
    make_env("https://id.example.com")
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("bcl-w-k1"))
  let dns =
    bcl_client.DnsResolverPort(resolve_host: fn(_) { Ok(["93.184.216.34"]) })
  let assert Ok(worker_cfg) =
    bcl_worker.new_config(
      poll_interval_ms: 50,
      batch_size: 10,
      lease_seconds: 10,
      max_attempts: 3,
      base_backoff_seconds: 5,
      max_backoff_seconds: 20,
      request_timeout_ms: 2000,
      max_response_bytes: 4096,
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
          Ok(bcl_client.BclHttpResponse(status: 200, headers: [], body_bytes: 0))
        }
        "rp204.example.com" ->
          Ok(bcl_client.BclHttpResponse(status: 204, headers: [], body_bytes: 0))
        "rp302.example.com" ->
          Ok(bcl_client.BclHttpResponse(
            status: 302,
            headers: [#("location", "https://evil.example.com/steal")],
            body_bytes: 0,
          ))
        "rp400.example.com" ->
          Ok(bcl_client.BclHttpResponse(status: 400, headers: [], body_bytes: 0))
        "rp429.example.com" ->
          Ok(bcl_client.BclHttpResponse(
            status: 429,
            headers: [#("Retry-After", "999999")],
            body_bytes: 0,
          ))
        _ ->
          Ok(bcl_client.BclHttpResponse(status: 503, headers: [], body_bytes: 0))
      }
    })

  let assert Ok(tick1) =
    bcl_worker.run_once(deps, worker_cfg, dns, matrix_transport)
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

  // Inspect outbox states after tick 1
  let assert Ok(records) = admin_service.list_bcl_outbox(deps)
  let by_cid =
    list.map(records, fn(r) {
      #(mikoshi_kernel.client_id_to_string(r.job.client_id), r)
    })
    |> dict.from_list

  let assert Ok(r200) = dict.get(by_cid, "c-200")
  let assert store.BclDelivered(..) = r200.state
  let assert Ok(r204) = dict.get(by_cid, "c-204")
  let assert store.BclDelivered(..) = r204.state
  let assert Ok(r302) = dict.get(by_cid, "c-302")
  let assert store.BclFailed(..) = r302.state
  assert r302.last_error == Some("redirect_not_allowed_http_302")
  let assert Ok(r400) = dict.get(by_cid, "c-400")
  let assert store.BclFailed(..) = r400.state
  assert r400.last_error == Some("http_400")
  let assert Ok(r429) = dict.get(by_cid, "c-429")
  assert r429.state == store.BclPending(next_attempt_at: ts(1_700_000_020))
  let assert Ok(r503) = dict.get(by_cid, "c-503")
  assert r503.state == store.BclPending(next_attempt_at: ts(1_700_000_005))

  // Tick 2 at +5s: retries c-503 (attempts 1 -> 2, backoff 10s -> +15s)
  let _ = fake_clock.advance_seconds(clock, 5)
  let assert Ok(tick2) =
    bcl_worker.run_once(deps, worker_cfg, dns, matrix_transport)
  assert tick2
    == bcl_worker.BclTickStats(
      claimed: 1,
      delivered: 0,
      retried: 1,
      failed: 0,
      lease_conflicts: 0,
    )

  // Tick 3 at +20s: c-429 & c-503 retry again; c-503 hits max_attempts=3 -> BclFailed
  let _ = fake_clock.advance_seconds(clock, 15)
  let assert Ok(tick3) =
    bcl_worker.run_once(deps, worker_cfg, dns, matrix_transport)
  assert tick3
    == bcl_worker.BclTickStats(
      claimed: 2,
      delivered: 0,
      retried: 1,
      failed: 1,
      lease_conflicts: 0,
    )
  let assert Ok(records3) = admin_service.list_bcl_outbox(deps)
  let assert Ok(r503_done) =
    list.find(records3, fn(r) { r.job.client_id == cid("c-503") })
  let assert store.BclFailed(..) = r503_done.state
  assert r503_done.attempts == 3

  // Resolve remaining c-429 job so the following sub-scenarios isolate 1 job each
  let assert Ok(r429_done) =
    list.find(records3, fn(r) { r.job.client_id == cid("c-429") })
  let assert Ok(Nil) =
    admin_service.complete_bcl_job(
      deps,
      r429_done.job.session_id,
      r429_done.job.client_id,
    )

  // Crashed worker reclaim at attempts >= max_attempts immediately dead-letters
  let _ =
    seed_session_for_bcl(
      deps,
      sid("s-crash"),
      cid("c-crash"),
      bcl_uri("https://rpcrash.example.com/bcl"),
      deps.clock.now(),
    )
  let assert Ok([_]) = admin_service.claim_due_bcl_jobs(deps, 10, 10)
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok([_]) = admin_service.claim_due_bcl_jobs(deps, 10, 10)
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok([_]) = admin_service.claim_due_bcl_jobs(deps, 10, 10)
  let _ = fake_clock.advance_seconds(clock, 10)
  let assert Ok([_]) = admin_service.claim_due_bcl_jobs(deps, 10, 10)
  let _ = fake_clock.advance_seconds(clock, 10)
  let transport_never_called =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      panic as "must not deliver when attempts >= max_attempts"
    })
  let assert Ok(crash_tick) =
    bcl_worker.run_once(deps, worker_cfg, dns, transport_never_called)
  assert crash_tick
    == bcl_worker.BclTickStats(
      claimed: 1,
      delivered: 0,
      retried: 0,
      failed: 1,
      lease_conflicts: 0,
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
      // Simulate lease expiry & reclaim by another worker mid-flight
      let _ = fake_clock.advance_seconds(clock, 15)
      let assert Ok([_]) = admin_service.claim_due_bcl_jobs(deps, 10, 10)
      Ok(bcl_client.BclHttpResponse(status: 200, headers: [], body_bytes: 0))
    })
  let assert Ok(stale_tick) =
    bcl_worker.run_once(deps, worker_cfg, dns, steal_transport)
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
  let #(deps, _clock, _pub_cfg, _int_cfg, _ops_cfg) =
    make_env("https://id.example.com")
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
    bcl_client.DnsResolverPort(resolve_host: fn(_) { Ok(["93.184.216.34"]) })
  let transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(_) {
      process.send(delivered_box, Nil)
      Ok(bcl_client.BclHttpResponse(status: 200, headers: [], body_bytes: 0))
    })
  let assert Ok(cfg) =
    bcl_worker.new_config(
      poll_interval_ms: 20,
      batch_size: 5,
      lease_seconds: 10,
      max_attempts: 3,
      base_backoff_seconds: 5,
      max_backoff_seconds: 60,
      request_timeout_ms: 2000,
      max_response_bytes: 4096,
    )
  let assert Ok(started) = bcl_worker.start(deps, cfg, dns, transport)
  let worker = started.data

  // Wait for periodic timer tick to deliver the job automatically
  assert process.receive(delivered_box, within: 2000) == Ok(Nil)

  // trigger_sync sees empty queue
  let assert Ok(sync_stats) = bcl_worker.trigger_sync(worker, 2000)
  assert sync_stats.claimed == 0

  bcl_worker.stop(worker, 2000)
}

// ---------------------------------------------------------------------------
// 4. Maintenance worker: sweep -> BCL deliver / dead-letter -> purge
// ---------------------------------------------------------------------------

pub fn maintenance_worker_sweeps_then_purges_delivered_and_failed_bcl_test() {
  let #(deps, clock, _pub_cfg, _int_cfg, _ops_cfg) =
    make_env("https://id.example.com")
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
    bcl_client.DnsResolverPort(resolve_host: fn(_) { Ok(["93.184.216.34"]) })
  let transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(req) {
      case bcl_client.tls_server_name(req) {
        "ok.example.com" ->
          Ok(bcl_client.BclHttpResponse(status: 200, headers: [], body_bytes: 0))
        _ ->
          Ok(bcl_client.BclHttpResponse(status: 400, headers: [], body_bytes: 0))
      }
    })
  let assert Ok(bcl_stats) =
    bcl_worker.run_once(deps, bcl_worker.default_config(), dns, transport)
  assert bcl_stats.delivered == 1
  assert bcl_stats.failed == 1

  // Advance past retention (60s): both delivered and failed BCL rows AND parent session are purged
  let _ = fake_clock.advance_seconds(clock, 61)
  let assert Ok(m2) = maintenance_worker.run_once(deps, maint_cfg)
  assert m2.purge.bcl_jobs_deleted == 2
  assert m2.purge.sessions_deleted == 1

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
      ),
      id_token_claims: claims_port,
      authn: authn_port,
    )

  // Valid 256-bit pepper ring + KEK succeeds with real wall clock
  let assert Ok(prod_deps) =
    runtime.new_production_deps(
      config: cfg,
      store: s,
      secrets: runtime.PepperedSecrets(
        current_client_secret_pepper: p1,
        previous_client_secret_peppers: [p2],
        key_encryption_key: kek,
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
  let #(deps, _clock, pub_cfg, int_cfg, ops_cfg) =
    make_env("https://id.example.com")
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
    bcl_client.DnsResolverPort(resolve_host: fn(_) { Ok(["93.184.216.34"]) })
  let transport =
    bcl_client.BclTransportPort(send_pinned_https: fn(req) {
      let assert Ok(pair) = string.split_once(bcl_client.request_body(req), "=")
      let assert Ok(jwt) = uri.percent_decode(pair.1)
      process.send(bcl_jwt_box, jwt)
      Ok(bcl_client.BclHttpResponse(status: 200, headers: [], body_bytes: 0))
    })
  let assert Ok(stats) =
    bcl_worker.run_once(deps, bcl_worker.default_config(), dns, transport)
  assert stats.claimed == 1
  assert stats.delivered == 1
  let assert Ok(logout_jwt) = process.receive(bcl_jwt_box, within: 0)
  assert adapter.extract_jws_typ(logout_jwt) == Ok("logout+jwt")
  assert decode_jwt_payload_field(logout_jwt, "aud") == "mist-rp"
  assert decode_jwt_payload_field(logout_jwt, "sub") == "user-mist"
  assert decode_jwt_has_bcl_event(logout_jwt)
}
