import envoy
import exception
import gleam/bit_array
import gleam/crypto
import gleam/dict.{type Dict}
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/http.{Get, Post}
import gleam/http/request
import gleam/http/response.{type Response}
import gleam/httpc
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import gleeunit
import kagura
import kryptos/ec
import kryptos/ecdsa
import kryptos/hash
import kukuri/app as kukuri_app
import kukuri/config as kukuri_config
import kukuri/http/internal as kukuri_internal
import kukuri/http/public as kukuri_public
import kukuri/http/server as http_server
import kukuri/observability
import kukuri/runtime
import kukuri/usecase/admin_service
import kukuri/usecase/types as kukuri_types
import kukuri/worker/bcl_worker
import kukuri_grant/claims as grant_claims
import mikoshi
import mikoshi/app as mikoshi_app
import mikoshi/config.{MikoshiConfig}
import mikoshi/http/ui
import mikoshi_contracts
import mikoshi_kernel
import mikoshi_kernel/credential
import mitama_account
import mitama_account/account
import mitama_account/claims_projection
import pog
import yata/mock_google
import yata/port as yata_port

const test_issuer = "https://id.example.com"

const test_mitama_aud = "https://id.example.com/mitama"

const test_portal_cid = "mikoshi-portal"

const test_portal_redirect = "https://id.example.com/portal"

const test_operator_token = "op-secret-token-0123456789abcdef0123"

const test_google_cid = "google-client-e2e"

const test_google_secret = "google-secret-e2e"

pub fn main() {
  gleeunit.main()
}

fn test_database_url() -> String {
  case envoy.get("MIKOSHI_TEST_DATABASE_URL") {
    Ok(url) if url != "" -> url
    _ -> "postgres://mikoshi:mikoshi@127.0.0.1:5432/mikoshi"
  }
}

fn ts(sec: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(sec)
  t
}

fn now_unix_seconds() -> Int {
  let clock = yata_port.system_clock()
  mikoshi_kernel.timestamp_to_unix_seconds(clock.now())
}

fn b64url(bytes: BitArray) -> String {
  bit_array.base64_url_encode(bytes, False)
}

fn pkce_pair() -> #(String, String) {
  let verifier = b64url(crypto.strong_random_bytes(32))
  let challenge = b64url(crypto.hash(crypto.Sha256, <<verifier:utf8>>))
  #(verifier, challenge)
}

fn truncate_all_tables(db_url: String) -> Nil {
  let pool_name = process.new_name("mikoshi_e2e_cleanup")
  let assert Ok(pog_cfg) = pog.url_config(pool_name, db_url)
  let assert Ok(started) = pog.start(pog.pool_size(pog_cfg, 1))
  let conn = started.data
  let stmts = [
    "TRUNCATE TABLE yata_passkey_challenges, yata_passkey_credentials, yata_login_attempts, mitama_audit_events, mitama_operator_identity_blocks, mitama_access_check_clients, mitama_invitations, mitama_memberships, mitama_external_identities, mitama_accounts, mitama_engagements, mitama_organizations, subject_withdrawals, refresh_tokens, flows, grants, consents, sessions, clients, private_keys, keyring_keys, keyring_meta RESTART IDENTITY CASCADE",
    "DELETE FROM kagura_jobs",
  ]
  list.each(stmts, fn(sql) {
    let _ = pog.query(sql) |> pog.execute(conn)
    Nil
  })
  process.unlink(started.pid)
  process.send_exit(started.pid)
}

fn start_test_mikoshi(
  mock: mock_google.MockGoogle,
) -> #(mikoshi_app.RunningMikoshi, Int, Int, Int) {
  let db_url = test_database_url()
  let assert Ok(issuer) = mikoshi_kernel.new_issuer_uri(test_issuer)
  let assert Ok(mitama_aud) = mikoshi_kernel.new_resource_uri(test_mitama_aud)
  let assert Ok(pub_bind) =
    http_server.new_bind_config("127.0.0.1", 0, 32_768, None)
  let assert Ok(int_bind) =
    http_server.new_bind_config("127.0.0.1", 0, 32_768, None)
  let assert Ok(ops_bind) =
    http_server.new_bind_config("127.0.0.1", 0, 16_384, None)
  let assert Ok(pub_cfg) =
    kukuri_public.new_config(
      issuer: issuer,
      login_ui_url: test_issuer <> "/login",
      consent_ui_url: test_issuer <> "/consent",
    )
  let assert Ok(int_cfg) =
    kukuri_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: kukuri_internal.TrustedDirectOnly,
      credentials: [
        kukuri_internal.BearerCredential(
          token: "kukuri-internal-bearer-0123456789abcdef",
          scopes: [
            kukuri_internal.AdminControlScope,
            kukuri_internal.LoginCompletionScope,
          ],
        ),
      ],
    )
  let assert Ok(node_id) = kagura.new_node_id("node-mikoshi-e2e")
  let kukuri_cfg =
    kukuri_config.AppConfig(
      usecase_config: kukuri_types.default_config(issuer),
      database: kukuri_config.DatabaseConfig(
        database_url: db_url,
        pool_size: 4,
        connect_timeout_ms: 5000,
        auto_migrate: True,
      ),
      secrets: runtime.PepperedSecrets(
        current_client_secret_pepper: <<11:256>>,
        previous_client_secret_peppers: [],
        key_encryption_key: <<22:256>>,
        previous_key_encryption_keys: [],
      ),
      notifier_mode: kukuri_config.LocalNotifierMode,
      node_id: node_id,
      public_role: Some(kukuri_config.PublicRoleConfig(
        bind: pub_bind,
        config: pub_cfg,
      )),
      internal_role: Some(kukuri_config.InternalRoleConfig(
        bind: int_bind,
        config: int_cfg,
        login_submission_mode: kukuri_internal.TrustedDirectOnly,
      )),
      ops_role: Some(kukuri_config.OpsRoleConfig(bind: ops_bind)),
      bcl_worker: None,
      maintenance_worker: None,
      observability: kukuri_config.ObservabilityConfig(
        log_format: observability.NoLogFormat,
        log_level: observability.InfoLevel,
      ),
      shutdown: kukuri_config.ShutdownConfig(
        drain_grace_ms: 0,
        shutdown_timeout_ms: 2000,
      ),
    )
  let cfg =
    MikoshiConfig(
      kukuri: kukuri_cfg,
      google_client_id: test_google_cid,
      google_client_secret: test_google_secret,
      google_endpoints: mock.endpoints,
      mitama_resource_uri: mitama_aud,
      operator_bearer_token: Some(test_operator_token),
      portal_client_id: test_portal_cid,
      portal_redirect_uri: test_portal_redirect,
    )
  let assert Ok(running) = mikoshi_app.start(cfg)
  let ports = mikoshi_app.listener_ports(running)
  let assert Some(pub_port) = ports.public_port
  let assert Some(int_port) = ports.internal_port
  let assert Some(ops_port) = ports.ops_port
  #(running, pub_port, int_port, ops_port)
}

// ---------------------------------------------------------------------------
// Test-only HTTP + Cookie Jar helpers
// ---------------------------------------------------------------------------

type CookieJar =
  Dict(String, String)

fn empty_jar() -> CookieJar {
  dict.new()
}

fn update_jar(jar: CookieJar, resp: Response(String)) -> CookieJar {
  list.fold(resp.headers, jar, fn(acc, hdr) {
    case string.lowercase(hdr.0) == "set-cookie" {
      False -> acc
      True -> {
        let parts = string.split(hdr.1, ";")
        case parts {
          [] -> acc
          [nv, ..attrs] ->
            case string.split_once(nv, "=") {
              Error(Nil) -> acc
              Ok(#(k, v)) -> {
                let name = string.trim(k)
                let val = string.trim(v)
                let expired =
                  val == ""
                  || list.any(attrs, fn(a) {
                    let lower = string.lowercase(string.trim(a))
                    lower == "max-age=0"
                    || string.starts_with(lower, "max-age=-")
                  })
                case expired {
                  True -> dict.delete(acc, name)
                  False -> dict.insert(acc, name, val)
                }
              }
            }
        }
      }
    }
  })
}

fn cookie_header(jar: CookieJar) -> Option(String) {
  let pairs =
    dict.to_list(jar)
    |> list.map(fn(p) { p.0 <> "=" <> p.1 })
  case pairs {
    [] -> None
    _ -> Some(string.join(pairs, "; "))
  }
}

fn send_raw(
  port: Int,
  method: http.Method,
  path_and_query: String,
  jar: CookieJar,
  extra_headers: List(#(String, String)),
  body: String,
) -> #(Response(String), CookieJar) {
  let url = "http://127.0.0.1:" <> int.to_string(port) <> path_and_query
  let assert Ok(base) = request.to(url)
  let req =
    base
    |> request.set_method(method)
    |> request.set_body(body)
  let req = case cookie_header(jar) {
    Some(ch) -> request.set_header(req, "cookie", ch)
    None -> req
  }
  let req =
    list.fold(extra_headers, req, fn(r, h) { request.set_header(r, h.0, h.1) })
  let http_cfg =
    httpc.configure()
    |> httpc.follow_redirects(False)
    |> httpc.timeout(5000)
  let assert Ok(resp) = httpc.dispatch(http_cfg, req)
  #(resp, update_jar(jar, resp))
}

fn get_json(
  port: Int,
  path_and_query: String,
  jar: CookieJar,
  extra_headers: List(#(String, String)),
) -> #(Response(String), CookieJar) {
  send_raw(
    port,
    Get,
    path_and_query,
    jar,
    [#("sec-fetch-site", "same-origin"), ..extra_headers],
    "",
  )
}

fn post_json(
  port: Int,
  path: String,
  jar: CookieJar,
  extra_headers: List(#(String, String)),
  payload: json.Json,
) -> #(Response(String), CookieJar) {
  send_raw(
    port,
    Post,
    path,
    jar,
    [
      #("content-type", "application/json"),
      #("origin", test_issuer),
      #("sec-fetch-site", "same-origin"),
      ..extra_headers
    ],
    json.to_string(payload),
  )
}

fn post_form(
  port: Int,
  path: String,
  extra_headers: List(#(String, String)),
  params: List(#(String, String)),
) -> Response(String) {
  let #(resp, _) =
    send_raw(
      port,
      Post,
      path,
      empty_jar(),
      [#("content-type", "application/x-www-form-urlencoded"), ..extra_headers],
      uri.query_to_string(params),
    )
  resp
}

fn header_val(resp: Response(String), name: String) -> String {
  let target = string.lowercase(name)
  let assert Ok(found) =
    list.find(resp.headers, fn(h) { string.lowercase(h.0) == target })
  found.1
}

fn json_string_field(body: String, key: String) -> String {
  let assert Ok(val) =
    json.parse(from: body, using: {
      use v <- decode.field(key, decode.string)
      decode.success(v)
    })
  val
}

fn json_bool_field(body: String, key: String) -> Bool {
  let assert Ok(val) =
    json.parse(from: body, using: {
      use v <- decode.field(key, decode.bool)
      decode.success(v)
    })
  val
}

fn json_optional_string_field(body: String, key: String) -> Option(String) {
  let assert Ok(val) =
    json.parse(from: body, using: {
      use v <- decode.field(key, decode.optional(decode.string))
      decode.success(v)
    })
  val
}

fn path_and_query_of(raw_url: String) -> String {
  let assert Ok(parsed) = uri.parse(raw_url)
  case parsed.query {
    Some(q) if q != "" -> parsed.path <> "?" <> q
    _ -> parsed.path
  }
}

fn query_param(raw_url: String, key: String) -> String {
  let assert Ok(parsed) = uri.parse(raw_url)
  let assert Ok(pairs) = uri.parse_query(option.unwrap(parsed.query, ""))
  let assert Ok(v) = list.key_find(pairs, key)
  v
}

fn fragment_param(raw_url: String, key: String) -> String {
  let assert Ok(parsed) = uri.parse(raw_url)
  let assert Ok(pairs) = uri.parse_query(option.unwrap(parsed.fragment, ""))
  let assert Ok(v) = list.key_find(pairs, key)
  v
}

// ---------------------------------------------------------------------------
// Simulated Browser Login + Consent + Token Exchange Helper
// ---------------------------------------------------------------------------

type LoginTokens {
  LoginTokens(
    jar: CookieJar,
    access_token: String,
    refresh_token: Option(String),
  )
}

fn start_authorize_flow(
  pub_port: Int,
  client_id: String,
  redirect_uri: String,
  client_secret_opt: Option(String),
  scopes: String,
  resource_opt: Option(String),
  challenge: String,
  state: String,
  jar: CookieJar,
) -> #(Response(String), CookieJar) {
  let core_params = [
    #("response_type", "code"),
    #("client_id", client_id),
    #("redirect_uri", redirect_uri),
    #("scope", scopes),
    #("state", state),
    #("code_challenge", challenge),
    #("code_challenge_method", "S256"),
  ]
  let base_params = case resource_opt {
    Some(r) -> [#("resource", r), ..core_params]
    None -> core_params
  }
  case client_secret_opt {
    None ->
      send_raw(
        pub_port,
        Get,
        "/oauth/authorize?" <> uri.query_to_string(base_params),
        jar,
        [],
        "",
      )
    Some(secret) -> {
      let basic =
        "Basic "
        <> bit_array.base64_encode(<<client_id:utf8, ":", secret:utf8>>, True)
      let par_resp =
        post_form(
          pub_port,
          "/oauth/par",
          [#("authorization", basic)],
          base_params,
        )
      assert #(par_resp.status, par_resp.body) == #(201, par_resp.body)
      let req_uri = json_string_field(par_resp.body, "request_uri")
      let qs =
        uri.query_to_string([
          #("client_id", client_id),
          #("request_uri", req_uri),
        ])
      send_raw(pub_port, Get, "/oauth/authorize?" <> qs, jar, [], "")
    }
  }
}

fn full_browser_login(
  pub_port: Int,
  mock: mock_google.MockGoogle,
  ticket_opt: Option(String),
  client_id: String,
  redirect_uri: String,
  client_secret_opt: Option(String),
  scopes: String,
  google_sub: String,
  google_email: String,
  initial_jar: CookieJar,
) -> LoginTokens {
  // Optionally stage an OnboardingTicket via /login/invite/prepare (Path A).
  let jar = case ticket_opt {
    None -> initial_jar
    Some(raw_ticket) -> {
      let #(prep_resp, jar1) =
        post_json(
          pub_port,
          "/login/invite/prepare",
          initial_jar,
          [],
          json.object([#("ticket", json.string(raw_ticket))]),
        )
      assert prep_resp.status == 200
      jar1
    }
  }
  let #(verifier, challenge) = pkce_pair()
  let #(auth_resp, jar2) =
    start_authorize_flow(
      pub_port,
      client_id,
      redirect_uri,
      client_secret_opt,
      scopes,
      Some(test_mitama_aud),
      challenge,
      "st-" <> b64url(crypto.strong_random_bytes(8)),
      jar,
    )
  assert #(auth_resp.status, auth_resp.body) == #(303, "")
  let login_loc = header_val(auth_resp, "location")
  let flow_id = query_param(login_loc, "flow_id")

  let #(ctx_resp, jar3) =
    get_json(pub_port, "/login/context?flow_id=" <> flow_id, jar2, [])
  assert ctx_resp.status == 200
  let use_inv = option.is_some(ticket_opt)

  let #(start_resp, jar4) =
    post_json(
      pub_port,
      "/login/google/start",
      jar3,
      [],
      json.object([
        #("flow_id", json.string(flow_id)),
        #("use_invitation", json.bool(use_inv)),
      ]),
    )
  assert start_resp.status == 200
  let google_url = json_string_field(start_resp.body, "redirect_to")
  let g_state = query_param(google_url, "state")
  let g_nonce = query_param(google_url, "nonce")
  let code_id = "gc-" <> b64url(crypto.strong_random_bytes(8))
  mock_google.issue_code(
    mock,
    code_id,
    g_nonce,
    mock_google.default_mock_identity(google_sub, google_email),
  )

  let cb_qs = uri.query_to_string([#("code", code_id), #("state", g_state)])
  let #(gcb_resp, jar5) =
    send_raw(pub_port, Get, "/login/google/callback?" <> cb_qs, jar4, [], "")
  assert gcb_resp.status == 303
  let kukuri_cb_loc = header_val(gcb_resp, "location")
  let #(kcb_resp, jar6) =
    send_raw(pub_port, Get, path_and_query_of(kukuri_cb_loc), jar5, [], "")
  assert kcb_resp.status == 303
  let after_login_loc = header_val(kcb_resp, "location")

  let #(rp_cb_url, jar7) = case string.contains(after_login_loc, "/consent") {
    False -> #(after_login_loc, jar6)
    True -> {
      let csrf = fragment_param(after_login_loc, "csrf_token")
      let #(cp_resp, jar_c1) =
        get_json(pub_port, "/oauth/consent?flow_id=" <> flow_id, jar6, [])
      assert cp_resp.status == 200
      let #(app_resp, jar_c2) =
        post_json(
          pub_port,
          "/oauth/consent/approve",
          jar_c1,
          [#("x-kukuri-csrf-token", csrf)],
          json.object([#("csrf_token", json.string(csrf))]),
        )
      assert app_resp.status == 200
      #(json_string_field(app_resp.body, "redirect_to"), jar_c2)
    }
  }
  let auth_code = query_param(rp_cb_url, "code")
  let auth_hdr = case client_secret_opt {
    None -> []
    Some(secret) -> [
      #(
        "authorization",
        "Basic "
          <> bit_array.base64_encode(<<client_id:utf8, ":", secret:utf8>>, True),
      ),
    ]
  }
  let base_form = [
    #("grant_type", "authorization_code"),
    #("code", auth_code),
    #("redirect_uri", redirect_uri),
    #("code_verifier", verifier),
    #("resource", test_mitama_aud),
  ]
  let form = case client_secret_opt {
    None -> [#("client_id", client_id), ..base_form]
    Some(_) -> base_form
  }
  let tok_resp = post_form(pub_port, "/oauth/token", auth_hdr, form)
  assert tok_resp.status == 200
  let at = json_string_field(tok_resp.body, "access_token")
  let rt =
    json.parse(from: tok_resp.body, using: {
      use v <- decode.optional_field(
        "refresh_token",
        None,
        decode.optional(decode.string),
      )
      decode.success(v)
    })
    |> result.unwrap(None)
  LoginTokens(jar: jar7, access_token: at, refresh_token: rt)
}

fn obtain_issuer_tokens_via_sso(
  pub_port: Int,
  client_id: String,
  redirect_uri: String,
  client_secret: String,
  scopes: String,
  jar: CookieJar,
) -> LoginTokens {
  let #(verifier, challenge) = pkce_pair()
  let #(auth_resp, jar2) =
    start_authorize_flow(
      pub_port,
      client_id,
      redirect_uri,
      Some(client_secret),
      scopes,
      None,
      challenge,
      "sso-" <> b64url(crypto.strong_random_bytes(8)),
      jar,
    )
  assert #(auth_resp.status, auth_resp.body) == #(303, "")
  let loc = header_val(auth_resp, "location")
  let #(rp_cb_url, jar3) = case string.contains(loc, "/consent") {
    False -> #(loc, jar2)
    True -> {
      let flow_id = query_param(loc, "flow_id")
      let csrf = fragment_param(loc, "csrf_token")
      let #(cp_resp, jar_c1) =
        get_json(pub_port, "/oauth/consent?flow_id=" <> flow_id, jar2, [])
      assert cp_resp.status == 200
      let #(app_resp, jar_c2) =
        post_json(
          pub_port,
          "/oauth/consent/approve",
          jar_c1,
          [#("x-kukuri-csrf-token", csrf)],
          json.object([#("csrf_token", json.string(csrf))]),
        )
      assert app_resp.status == 200
      #(json_string_field(app_resp.body, "redirect_to"), jar_c2)
    }
  }
  let auth_code = query_param(rp_cb_url, "code")
  let basic =
    "Basic "
    <> bit_array.base64_encode(
      <<client_id:utf8, ":", client_secret:utf8>>,
      True,
    )
  let tok_resp =
    post_form(pub_port, "/oauth/token", [#("authorization", basic)], [
      #("grant_type", "authorization_code"),
      #("code", auth_code),
      #("redirect_uri", redirect_uri),
      #("code_verifier", verifier),
    ])
  assert #(tok_resp.status, tok_resp.body) == #(200, tok_resp.body)
  let at = json_string_field(tok_resp.body, "access_token")
  let rt =
    json.parse(from: tok_resp.body, using: {
      use v <- decode.optional_field(
        "refresh_token",
        None,
        decode.optional(decode.string),
      )
      decode.success(v)
    })
    |> result.unwrap(None)
  LoginTokens(jar: jar3, access_token: at, refresh_token: rt)
}

fn client_credentials_token(
  pub_port: Int,
  client_id: String,
  client_secret: String,
) -> String {
  let basic =
    "Basic "
    <> bit_array.base64_encode(
      <<client_id:utf8, ":", client_secret:utf8>>,
      True,
    )
  let resp =
    post_form(pub_port, "/oauth/token", [#("authorization", basic)], [
      #("grant_type", "client_credentials"),
      #("scope", "mitama:access_check"),
      #("resource", test_mitama_aud),
    ])
  assert resp.status == 200
  json_string_field(resp.body, "access_token")
}

// ---------------------------------------------------------------------------
// 1. Minor #13 Round-Trip Test: mitama_account -> kukuri_grant/claims
// ---------------------------------------------------------------------------

pub fn claims_projection_round_trip_validates_in_kukuri_grant_test() {
  let assert Ok(sub) = mikoshi_kernel.new_subject("usr_rt_1")
  let assert Ok(org_id) = mitama_account.new_org_id("org-rt")
  let assert Ok(email) = mikoshi_contracts.verified_email("Alice@Acme.test")
  let now = ts(1_700_000_000)
  let acc =
    account.Account(
      subject: sub,
      ownership: account.OwnedByOrg(org_id),
      lifecycle: account.AccountActive,
      profile: account.AccountProfile(
        display_name: Some("Alice Example"),
        given_name: Some("Alice"),
        family_name: Some("Example"),
        picture_url: Some("https://cdn.example.com/alice.png"),
        locale: Some("ja-JP"),
        updated_at: now,
      ),
      created_at: now,
    )
  let id =
    account.ExternalIdentity(
      subject: sub,
      provider: "google",
      provider_sub: "g-alice-rt",
      email: email,
      linked_at: now,
      last_login_at: now,
      unlinked_at: None,
      unlink_reason: None,
    )
  let assert Ok(material) =
    claims_projection.project_oidc_claims(acc, [id], Some(id))
  assert grant_claims.validate_oidc_claim_material(material) == Ok(Nil)
}

// ---------------------------------------------------------------------------
// 2. UI & Strict-CSP + Mounted Observability Metrics Test
// ---------------------------------------------------------------------------

pub fn ui_routes_enforce_strict_csp_and_external_assets_test() {
  truncate_all_tables(test_database_url())
  let mock = mock_google.start(test_google_cid, now_unix_seconds)
  let #(running, pub_port, _int_port, ops_port) = start_test_mikoshi(mock)
  use <- exception.defer(fn() { mikoshi_app.shutdown(running) })

  list.each(["/invite", "/login", "/consent", "/portal"], fn(path) {
    let #(resp, _) = send_raw(pub_port, Get, path, empty_jar(), [], "")
    assert resp.status == 200
    assert header_val(resp, "content-security-policy") == ui.strict_csp
    assert header_val(resp, "cache-control") == "no-store"
    assert header_val(resp, "x-content-type-options") == "nosniff"
    assert !string.contains(resp.body, "style=")
    assert !string.contains(resp.body, "<script>")
  })

  let #(css, _) =
    send_raw(pub_port, Get, "/assets/mikoshi.css", empty_jar(), [], "")
  assert css.status == 200
  assert string.contains(header_val(css, "content-type"), "text/css")

  let #(js, _) =
    send_raw(pub_port, Get, "/assets/mikoshi.js", empty_jar(), [], "")
  assert js.status == 200
  assert string.contains(js.body, "x-kukuri-csrf-token")
  assert string.contains(js.body, "/oauth/consent/continue")

  let #(metrics_resp, _) =
    send_raw(ops_port, Get, "/metrics", empty_jar(), [], "")
  assert metrics_resp.status == 200
  assert string.contains(metrics_resp.body, "yata_")
}

// ---------------------------------------------------------------------------
// 3. Full Completion Scenario 1–5 E2E (Spec v3 §6)
// ---------------------------------------------------------------------------

pub fn phase2_completion_scenario_1_to_5_e2e_test() {
  truncate_all_tables(test_database_url())
  let mock = mock_google.start(test_google_cid, now_unix_seconds)
  let #(running, pub_port, int_port, _ops_port) = start_test_mikoshi(mock)
  use <- exception.defer(fn() { mikoshi_app.shutdown(running) })

  let kdeps = kukuri_app.deps(running.kukuri_app)
  let assert Ok(kid) = mikoshi_kernel.new_key_id("e2e-k1")
  let assert Ok(Nil) = admin_service.init_signing_key(kdeps, kid)

  let assert Ok(mitama_aud) = mikoshi_kernel.new_resource_uri(test_mitama_aud)
  let assert Ok(s_openid) = mikoshi_kernel.new_scope("openid")
  let assert Ok(s_profile) = mikoshi_kernel.new_scope("profile")
  let assert Ok(s_email) = mikoshi_kernel.new_scope("email")
  let assert Ok(s_offline) = mikoshi_kernel.new_scope("offline_access")
  let assert Ok(s_portal) = mikoshi_kernel.new_scope("mitama:portal")
  let assert Ok(s_check) = mikoshi_kernel.new_scope("mitama:access_check")

  let assert Ok(issuer_uri) = mikoshi_kernel.new_issuer_uri(test_issuer)
  let issuer_res = mikoshi_kernel.issuer_uri_to_resource_uri(issuer_uri)
  let assert Ok(rp_a_cid) = mikoshi_kernel.new_client_id("rp-org-a")
  let assert Ok(rp_a_redir) =
    mikoshi_kernel.new_redirect_uri("https://rpa.example.com/cb")
  let assert Ok(#(_, rp_a_sec)) =
    admin_service.register_confidential_client(
      deps: kdeps,
      id: rp_a_cid,
      redirect_uris: [rp_a_redir],
      allowed_scopes: [
        s_openid,
        s_profile,
        s_email,
        s_offline,
        s_portal,
        s_check,
      ],
      allowed_resources: [issuer_res, mitama_aud],
      backchannel_logout_uri: None,
      initial_secret_id: "rpa-s1",
    )

  let assert Ok(rp_b_cid) = mikoshi_kernel.new_client_id("rp-org-b")
  let assert Ok(rp_b_redir) =
    mikoshi_kernel.new_redirect_uri("https://rpb.example.com/cb")
  let assert Ok(#(_, rp_b_sec)) =
    admin_service.register_confidential_client(
      deps: kdeps,
      id: rp_b_cid,
      redirect_uris: [rp_b_redir],
      allowed_scopes: [
        s_openid,
        s_profile,
        s_email,
        s_offline,
        s_portal,
        s_check,
      ],
      allowed_resources: [issuer_res, mitama_aud],
      backchannel_logout_uri: None,
      initial_secret_id: "rpb-s1",
    )

  let op_hdr = [#("authorization", "Bearer " <> test_operator_token)]

  // Unauthorized operator API call must be rejected with 401.
  let #(unauth_op, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations",
      empty_jar(),
      [],
      json.object([
        #("org_id", json.string("org-nope")),
        #("name", json.string("Nope")),
        #("owner_email", json.string("nope@example.com")),
      ]),
    )
  assert unauth_op.status == 401

  // --- Scenario 1: Create Org A, Partner Org X, Org B + Allowlists ---
  let #(c_a, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations",
      empty_jar(),
      op_hdr,
      json.object([
        #("org_id", json.string("org-a")),
        #("name", json.string("Org A")),
        #("initial_owner_kind", json.string("managed")),
        #("owner_display_name", json.string("Alice Owner")),
        #("owner_email", json.string("owner-a@orga.example")),
      ]),
    )
  assert c_a.status == 201
  let owner_a_ticket = json_string_field(c_a.body, "onboarding_ticket")

  let #(c_x, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations",
      empty_jar(),
      op_hdr,
      json.object([
        #("org_id", json.string("org-x")),
        #("name", json.string("Partner Firm X")),
        #("initial_owner_kind", json.string("managed")),
        #("owner_display_name", json.string("Xavier Owner")),
        #("owner_email", json.string("owner-x@orgx.example")),
      ]),
    )
  assert c_x.status == 201
  let owner_x_ticket = json_string_field(c_x.body, "onboarding_ticket")

  let #(c_b, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations",
      empty_jar(),
      op_hdr,
      json.object([
        #("org_id", json.string("org-b")),
        #("name", json.string("Org B")),
        #("initial_owner_kind", json.string("managed")),
        #("owner_display_name", json.string("Bob Owner")),
        #("owner_email", json.string("owner-b@orgb.example")),
      ]),
    )
  assert c_b.status == 201
  let owner_b_ticket = json_string_field(c_b.body, "onboarding_ticket")

  let #(al_a, _) =
    post_json(
      int_port,
      "/internal/mitama/access-check-clients",
      empty_jar(),
      op_hdr,
      json.object([
        #("client_id", json.string("rp-org-a")),
        #("org_id", json.string("org-a")),
      ]),
    )
  assert al_a.status == 200
  let #(al_b, _) =
    post_json(
      int_port,
      "/internal/mitama/access-check-clients",
      empty_jar(),
      op_hdr,
      json.object([
        #("client_id", json.string("rp-org-b")),
        #("org_id", json.string("org-b")),
      ]),
    )
  assert al_b.status == 200

  let rp_a_cc =
    client_credentials_token(pub_port, "rp-org-a", rp_a_sec.raw_secret)
  let rp_b_cc =
    client_credentials_token(pub_port, "rp-org-b", rp_b_sec.raw_secret)

  // Onboard Owners A, X, B via Portal (Path A).
  let owner_a =
    full_browser_login(
      pub_port,
      mock,
      Some(owner_a_ticket),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-owner-a",
      "owner-a@orga.example",
      empty_jar(),
    )
  let owner_x =
    full_browser_login(
      pub_port,
      mock,
      Some(owner_x_ticket),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-owner-x",
      "owner-x@orgx.example",
      empty_jar(),
    )
  let owner_b =
    full_browser_login(
      pub_port,
      mock,
      Some(owner_b_ticket),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-owner-b",
      "owner-b@orgb.example",
      empty_jar(),
    )

  // Provision Org X employee (managed account).
  let #(prov_x_emp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-x/employees",
      empty_jar(),
      [#("authorization", "Bearer " <> owner_x.access_token)],
      json.object([
        #("email", json.string("consultant@orgx.example")),
        #("display_name", json.string("X Consultant")),
        #("role", json.string("member")),
      ]),
    )
  assert prov_x_emp.status == 201
  let x_emp_sub = json_string_field(prov_x_emp.body, "subject")
  let x_emp_ticket = json_string_field(prov_x_emp.body, "onboarding_ticket")

  // Org X employee logs in via RP A (with offline_access so we also get refresh_token!).
  let x_emp =
    full_browser_login(
      pub_port,
      mock,
      Some(x_emp_ticket),
      "rp-org-a",
      "https://rpa.example.com/cb",
      Some(rp_a_sec.raw_secret),
      "openid profile email offline_access mitama:portal",
      "g-x-emp",
      "consultant@orgx.example",
      empty_jar(),
    )
  let assert Some(x_emp_rt) = x_emp.refresh_token

  // Mitama-audience token must NOT be accepted at /oauth/userinfo (strict RFC 9068 aud separation).
  let #(ui_wrong_aud, _) =
    send_raw(
      pub_port,
      Get,
      "/oauth/userinfo",
      empty_jar(),
      [#("authorization", "Bearer " <> x_emp.access_token)],
      "",
    )
  assert ui_wrong_aud.status == 401

  // Obtain an issuer-audience access token via SSO for /oauth/userinfo checks.
  let x_emp_ui =
    obtain_issuer_tokens_via_sso(
      pub_port,
      "rp-org-a",
      "https://rpa.example.com/cb",
      rp_a_sec.raw_secret,
      "openid profile email offline_access",
      x_emp.jar,
    )
  let #(ui_ok, _) =
    send_raw(
      pub_port,
      Get,
      "/oauth/userinfo",
      empty_jar(),
      [#("authorization", "Bearer " <> x_emp_ui.access_token)],
      "",
    )
  assert ui_ok.status == 200
  assert json_string_field(ui_ok.body, "sub") == x_emp_sub

  // --- Scenario 2: Engagements & Invitations (Path A + Path B) ---
  // Org A creates PartnerOrg(org-x) engagement and invites X's employee (Path A).
  let #(eng_ax_resp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-a/engagements",
      empty_jar(),
      [#("authorization", "Bearer " <> owner_a.access_token)],
      json.object([
        #("partner_kind", json.string("org")),
        #("partner_org_id", json.string("org-x")),
        #("label", json.string("Payroll Advisory A-X")),
      ]),
    )
  assert eng_ax_resp.status == 201
  let eng_ax_id = json_string_field(eng_ax_resp.body, "engagement_id")

  let #(inv_ax, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-a/invitations",
      empty_jar(),
      [#("authorization", "Bearer " <> owner_a.access_token)],
      json.object([
        #("email", json.string("consultant@orgx.example")),
        #("role", json.string("member")),
        #("engagement_id", json.string(eng_ax_id)),
      ]),
    )
  assert inv_ax.status == 201
  let inv_ax_ticket = json_string_field(inv_ax.body, "onboarding_ticket")

  // Org A creates PartnerIndividual engagement and invites individual auditor (Path A creates SelfOwned!).
  let #(eng_aud_resp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-a/engagements",
      empty_jar(),
      [#("authorization", "Bearer " <> owner_a.access_token)],
      json.object([
        #("partner_kind", json.string("individual")),
        #("label", json.string("External Audit")),
      ]),
    )
  assert eng_aud_resp.status == 201
  let eng_aud_id = json_string_field(eng_aud_resp.body, "engagement_id")

  let #(inv_aud, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-a/invitations",
      empty_jar(),
      [#("authorization", "Bearer " <> owner_a.access_token)],
      json.object([
        #("email", json.string("auditor@freelance.example")),
        #("role", json.string("member")),
        #("engagement_id", json.string(eng_aud_id)),
      ]),
    )
  assert inv_aud.status == 201
  let inv_aud_ticket = json_string_field(inv_aud.body, "onboarding_ticket")

  let auditor =
    full_browser_login(
      pub_port,
      mock,
      Some(inv_aud_ticket),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-auditor",
      "auditor@freelance.example",
      empty_jar(),
    )
  let #(aud_me, _) =
    send_raw(
      pub_port,
      Get,
      "/mitama/me",
      empty_jar(),
      [#("authorization", "Bearer " <> auditor.access_token)],
      "",
    )
  assert aud_me.status == 200
  let auditor_sub = json_string_field(aud_me.body, "subject")

  // Org B creates PartnerOrg(org-x) engagement and invites X's employee (accepted via Path B!).
  let #(eng_bx_resp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-b/engagements",
      empty_jar(),
      [#("authorization", "Bearer " <> owner_b.access_token)],
      json.object([
        #("partner_kind", json.string("org")),
        #("partner_org_id", json.string("org-x")),
        #("label", json.string("Payroll Advisory B-X")),
      ]),
    )
  assert eng_bx_resp.status == 201
  let eng_bx_id = json_string_field(eng_bx_resp.body, "engagement_id")

  let #(inv_bx, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-b/invitations",
      empty_jar(),
      [#("authorization", "Bearer " <> owner_b.access_token)],
      json.object([
        #("email", json.string("consultant@orgx.example")),
        #("role", json.string("member")),
        #("engagement_id", json.string(eng_bx_id)),
      ]),
    )
  assert inv_bx.status == 201
  let inv_bx_ticket = json_string_field(inv_bx.body, "onboarding_ticket")

  // X's employee joins Org A via Path A (new login with invite ticket).
  let _ =
    full_browser_login(
      pub_port,
      mock,
      Some(inv_ax_ticket),
      "rp-org-a",
      "https://rpa.example.com/cb",
      Some(rp_a_sec.raw_secret),
      "openid profile email offline_access mitama:portal",
      "g-x-emp",
      "consultant@orgx.example",
      empty_jar(),
    )

  // X's employee joins Org B via Path B (already-authenticated /mitama/invitations/accept!).
  let #(accept_b, _) =
    post_json(
      pub_port,
      "/mitama/invitations/accept",
      empty_jar(),
      [#("authorization", "Bearer " <> x_emp.access_token)],
      json.object([#("ticket", json.string(inv_bx_ticket))]),
    )
  assert accept_b.status == 200
  assert json_string_field(accept_b.body, "org_id") == "org-b"

  // Allowlist check: rp-org-a CANNOT query org-b (403).
  let #(cross_org, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      [#("authorization", "Bearer " <> rp_a_cc)],
      json.object([
        #("subject", json.string(x_emp_sub)),
        #("org_id", json.string("org-b")),
      ]),
    )
  assert cross_org.status == 403

  // Allowed checks before engagement end.
  let #(chk_ax_1, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      [#("authorization", "Bearer " <> rp_a_cc)],
      json.object([
        #("subject", json.string(x_emp_sub)),
        #("org_id", json.string("org-a")),
      ]),
    )
  assert chk_ax_1.status == 200
  assert json_bool_field(chk_ax_1.body, "allowed") == True

  let #(chk_bx_1, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      [#("authorization", "Bearer " <> rp_b_cc)],
      json.object([
        #("subject", json.string(x_emp_sub)),
        #("org_id", json.string("org-b")),
      ]),
    )
  assert chk_bx_1.status == 200
  assert json_bool_field(chk_bx_1.body, "allowed") == True

  let #(chk_aud_1, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      [#("authorization", "Bearer " <> rp_a_cc)],
      json.object([
        #("subject", json.string(auditor_sub)),
        #("org_id", json.string("org-a")),
      ]),
    )
  assert chk_aud_1.status == 200
  assert json_bool_field(chk_aud_1.body, "allowed") == True

  // --- Scenario 3: Org A ends engagement with Partner Org X ---
  let #(end_ax, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-a/engagements/" <> eng_ax_id <> "/end",
      empty_jar(),
      [#("authorization", "Bearer " <> owner_a.access_token)],
      json.object([]),
    )
  assert end_ax.status == 200

  let #(chk_ax_2, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      [#("authorization", "Bearer " <> rp_a_cc)],
      json.object([
        #("subject", json.string(x_emp_sub)),
        #("org_id", json.string("org-a")),
      ]),
    )
  assert chk_ax_2.status == 200
  assert json_bool_field(chk_ax_2.body, "allowed") == False

  // Same session/token STILL works on Org B and UserInfo!
  let #(chk_bx_2, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      [#("authorization", "Bearer " <> rp_b_cc)],
      json.object([
        #("subject", json.string(x_emp_sub)),
        #("org_id", json.string("org-b")),
      ]),
    )
  assert chk_bx_2.status == 200
  assert json_bool_field(chk_bx_2.body, "allowed") == True

  let #(ui_still_ok, _) =
    send_raw(
      pub_port,
      Get,
      "/oauth/userinfo",
      empty_jar(),
      [#("authorization", "Bearer " <> x_emp_ui.access_token)],
      "",
    )
  assert ui_still_ok.status == 200

  // Individual auditor is unaffected on Org A.
  let #(chk_aud_2, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      [#("authorization", "Bearer " <> rp_a_cc)],
      json.object([
        #("subject", json.string(auditor_sub)),
        #("org_id", json.string("org-a")),
      ]),
    )
  assert chk_aud_2.status == 200
  assert json_bool_field(chk_aud_2.body, "allowed") == True

  // --- Scenario 4: Host Org A CANNOT suspend Partner Org X's employee ---
  let #(bad_susp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-a/employees/" <> x_emp_sub <> "/suspend",
      empty_jar(),
      [#("authorization", "Bearer " <> owner_a.access_token)],
      json.object([#("reason", json.string("host_should_not_suspend"))]),
    )
  assert bad_susp.status == 403

  // --- Scenario 5: Start in-flight login, THEN Partner Org X suspends employee ---
  let #(_v_inf, ch_inf) = pkce_pair()
  let #(inf_auth_resp, inf_jar1) =
    start_authorize_flow(
      pub_port,
      "rp-org-b",
      "https://rpb.example.com/cb",
      Some(rp_b_sec.raw_secret),
      "openid profile email",
      None,
      ch_inf,
      "inf-state-01",
      empty_jar(),
    )
  assert #(inf_auth_resp.status, inf_auth_resp.body) == #(303, "")
  let inf_flow_id =
    query_param(header_val(inf_auth_resp, "location"), "flow_id")
  let #(inf_start, inf_jar2) =
    post_json(
      pub_port,
      "/login/google/start",
      inf_jar1,
      [],
      json.object([
        #("flow_id", json.string(inf_flow_id)),
        #("use_invitation", json.bool(False)),
      ]),
    )
  assert inf_start.status == 200
  let inf_g_url = json_string_field(inf_start.body, "redirect_to")
  let inf_g_state = query_param(inf_g_url, "state")
  let inf_g_nonce = query_param(inf_g_url, "nonce")
  mock_google.issue_code(
    mock,
    "gc-inflight",
    inf_g_nonce,
    mock_google.default_mock_identity("g-x-emp", "consultant@orgx.example"),
  )
  let #(inf_gcb, inf_jar3) =
    send_raw(
      pub_port,
      Get,
      "/login/google/callback?"
        <> uri.query_to_string([
        #("code", "gc-inflight"),
        #("state", inf_g_state),
      ]),
      inf_jar2,
      [],
      "",
    )
  assert inf_gcb.status == 303
  let inf_kukuri_cb = path_and_query_of(header_val(inf_gcb, "location"))

  // Now Partner Org X suspends X's employee (same PG tx as withdraw_subject!).
  let #(susp_ok, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-x/employees/" <> x_emp_sub <> "/suspend",
      empty_jar(),
      [#("authorization", "Bearer " <> owner_x.access_token)],
      json.object([#("reason", json.string("security_incident"))]),
    )
  assert susp_ok.status == 200

  // 5a) Org B check_access immediately denies.
  let #(chk_bx_3, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      [#("authorization", "Bearer " <> rp_b_cc)],
      json.object([
        #("subject", json.string(x_emp_sub)),
        #("org_id", json.string("org-b")),
      ]),
    )
  assert chk_bx_3.status == 200
  assert json_bool_field(chk_bx_3.body, "allowed") == False
  assert json_optional_string_field(chk_bx_3.body, "reason")
    == Some("account_not_usable")

  // 5b) Existing issuer-audience access token gets 401 on /oauth/userinfo due to SubjectInactive.
  let #(ui_revoked, _) =
    send_raw(
      pub_port,
      Get,
      "/oauth/userinfo",
      empty_jar(),
      [#("authorization", "Bearer " <> x_emp_ui.access_token)],
      "",
    )
  assert ui_revoked.status == 401

  // 5c) Refresh token fails with 400 invalid_grant.
  let basic_a =
    "Basic "
    <> bit_array.base64_encode(
      <<"rp-org-a":utf8, ":", rp_a_sec.raw_secret:utf8>>,
      True,
    )
  let rt_resp =
    post_form(pub_port, "/oauth/token", [#("authorization", basic_a)], [
      #("grant_type", "refresh_token"),
      #("refresh_token", x_emp_rt),
      #("resource", test_mitama_aud),
    ])
  assert rt_resp.status == 400
  assert json_string_field(rt_resp.body, "error") == "invalid_grant"

  // 5d) Pre-suspension in-flight login callback is rejected (PR #36 cutoff!).
  let #(inf_final, inf_jar4) =
    send_raw(pub_port, Get, inf_kukuri_cb, inf_jar3, [], "")
  assert dict.get(inf_jar4, credential.session_cookie_name) == Error(Nil)
  case inf_final.status {
    303 -> {
      let loc = header_val(inf_final, "location")
      assert !string.contains(loc, "/consent")
      assert !string.contains(loc, "code=")
    }
    400 | 401 | 403 -> Nil
    other ->
      panic as {
        "unexpected in-flight callback status: " <> int.to_string(other)
      }
  }
}

// ---------------------------------------------------------------------------
// 4. Regression & Audit Fix Tests (6 user-reported defects + C1–C6, I1–I8)
// ---------------------------------------------------------------------------

pub fn cli_parse_command_and_base_path_ui_test() {
  assert mikoshi.parse_command([]) == Ok(mikoshi.ServeCommand)
  assert mikoshi.parse_command(["serve"]) == Ok(mikoshi.ServeCommand)
  assert mikoshi.parse_command(["migrate"]) == Ok(mikoshi.MigrateCommand)
  assert mikoshi.parse_command(["migrate", "--status"])
    == Ok(mikoshi.MigrateStatusCommand)
  assert mikoshi.parse_command(["check-config"])
    == Ok(mikoshi.CheckConfigCommand)
  assert mikoshi.parse_command(["bootstrap-key", "k1"])
    == Ok(mikoshi.BootstrapKeyCommand(key_id: "k1"))
  assert mikoshi.parse_command(["rewrap-keys"]) == Ok(mikoshi.RewrapKeysCommand)
  assert mikoshi.parse_command(["--help"]) == Ok(mikoshi.HelpCommand)
  assert result.is_error(mikoshi.parse_command(["bootstrap-key", "--bad"]))
  assert result.is_error(mikoshi.parse_command(["bootstrap-key"]))
  assert result.is_error(mikoshi.parse_command(["unknown"]))

  let req_unprefixed =
    request.new()
    |> request.set_method(Get)
    |> request.set_path("/portal")
  assert ui.try_handle(
      "/idp",
      test_portal_cid,
      "https://id.example.com/idp/portal",
      "https://id.example.com/idp/mitama",
      req_unprefixed,
    )
    == None

  let req_prefixed =
    request.new()
    |> request.set_method(Get)
    |> request.set_path("/idp/portal")
  let assert Some(resp) =
    ui.try_handle(
      "/idp",
      test_portal_cid,
      "https://id.example.com/idp/portal",
      "https://id.example.com/idp/mitama",
      req_prefixed,
    )
  assert resp.status == 200
  assert string.contains(resp.body, "data-base-path=\"/idp\"")
  assert string.contains(resp.body, "href=\"/idp/assets/mikoshi.css\"")
  assert string.contains(resp.body, "src=\"/idp/assets/mikoshi.js\"")
}

pub fn migrations_and_bcl_worker_startup_test() {
  truncate_all_tables(test_database_url())
  let db =
    kukuri_config.DatabaseConfig(
      database_url: test_database_url(),
      pool_size: 2,
      connect_timeout_ms: 5000,
      auto_migrate: False,
    )
  let assert Ok(Nil) = mikoshi_app.run_all_migrations(db)
  let assert Ok(status) = mikoshi_app.all_migration_status(db)
  assert status.mitama.pending_versions == []
  assert status.yata.pending_versions == []
  assert status.mitama.applied_versions != []
  assert status.yata.applied_versions != []

  let mock = mock_google.start(test_google_cid, now_unix_seconds)
  let assert Ok(issuer) = mikoshi_kernel.new_issuer_uri(test_issuer)
  let assert Ok(mitama_aud) = mikoshi_kernel.new_resource_uri(test_mitama_aud)
  let assert Ok(pub_bind) =
    http_server.new_bind_config("127.0.0.1", 0, 32_768, None)
  let assert Ok(int_bind) =
    http_server.new_bind_config("127.0.0.1", 0, 32_768, None)
  let assert Ok(pub_cfg) =
    kukuri_public.new_config(
      issuer: issuer,
      login_ui_url: test_issuer <> "/login",
      consent_ui_url: test_issuer <> "/consent",
    )
  let assert Ok(int_cfg) =
    kukuri_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: kukuri_internal.TrustedDirectOnly,
      credentials: [
        kukuri_internal.BearerCredential(
          token: "kukuri-internal-bearer-0123456789abcdef",
          scopes: [
            kukuri_internal.AdminControlScope,
            kukuri_internal.LoginCompletionScope,
          ],
        ),
      ],
    )
  let assert Ok(node_id) = kagura.new_node_id("node-mikoshi-bcl-test")
  let kukuri_cfg =
    kukuri_config.AppConfig(
      usecase_config: kukuri_types.default_config(issuer),
      database: kukuri_config.DatabaseConfig(
        database_url: test_database_url(),
        pool_size: 4,
        connect_timeout_ms: 5000,
        auto_migrate: True,
      ),
      secrets: runtime.PepperedSecrets(
        current_client_secret_pepper: <<11:256>>,
        previous_client_secret_peppers: [],
        key_encryption_key: <<22:256>>,
        previous_key_encryption_keys: [],
      ),
      notifier_mode: kukuri_config.LocalNotifierMode,
      node_id: node_id,
      public_role: Some(kukuri_config.PublicRoleConfig(
        bind: pub_bind,
        config: pub_cfg,
      )),
      internal_role: Some(kukuri_config.InternalRoleConfig(
        bind: int_bind,
        config: int_cfg,
        login_submission_mode: kukuri_internal.TrustedDirectOnly,
      )),
      ops_role: None,
      bcl_worker: Some(bcl_worker.default_config()),
      maintenance_worker: None,
      observability: kukuri_config.ObservabilityConfig(
        log_format: observability.NoLogFormat,
        log_level: observability.InfoLevel,
      ),
      shutdown: kukuri_config.ShutdownConfig(
        drain_grace_ms: 0,
        shutdown_timeout_ms: 2000,
      ),
    )
  let cfg =
    MikoshiConfig(
      kukuri: kukuri_cfg,
      google_client_id: test_google_cid,
      google_client_secret: test_google_secret,
      google_endpoints: mock.endpoints,
      mitama_resource_uri: mitama_aud,
      operator_bearer_token: Some(test_operator_token),
      portal_client_id: test_portal_cid,
      portal_redirect_uri: test_portal_redirect,
    )
  let assert Ok(running) = mikoshi_app.start(cfg)
  mikoshi_app.shutdown(running)
}

fn clears_cookie(resp: Response(String), cookie_name: String) -> Bool {
  list.any(resp.headers, fn(h) {
    string.lowercase(h.0) == "set-cookie"
    && string.starts_with(h.1, cookie_name <> "=")
    && string.contains(string.lowercase(h.1), "max-age=0")
  })
}

pub fn defects_and_audit_fixes_e2e_test() {
  truncate_all_tables(test_database_url())
  let mock = mock_google.start(test_google_cid, now_unix_seconds)
  let #(running, pub_port, int_port, _ops_port) = start_test_mikoshi(mock)
  use <- exception.defer(fn() { mikoshi_app.shutdown(running) })

  let kdeps = kukuri_app.deps(running.kukuri_app)
  let assert Ok(kid) = mikoshi_kernel.new_key_id("fix-k1")
  let assert Ok(Nil) = admin_service.init_signing_key(kdeps, kid)

  let assert Ok(mitama_aud) = mikoshi_kernel.new_resource_uri(test_mitama_aud)
  let assert Ok(s_openid) = mikoshi_kernel.new_scope("openid")
  let assert Ok(s_profile) = mikoshi_kernel.new_scope("profile")
  let assert Ok(s_email) = mikoshi_kernel.new_scope("email")
  let assert Ok(s_portal) = mikoshi_kernel.new_scope("mitama:portal")
  let assert Ok(s_check) = mikoshi_kernel.new_scope("mitama:access_check")
  let assert Ok(rp_cid) = mikoshi_kernel.new_client_id("rp-fix")
  let assert Ok(rp_redir) =
    mikoshi_kernel.new_redirect_uri("https://rpfix.example.com/cb")
  let assert Ok(#(_, rp_sec)) =
    admin_service.register_confidential_client(
      deps: kdeps,
      id: rp_cid,
      redirect_uris: [rp_redir],
      allowed_scopes: [s_openid, s_profile, s_email, s_portal, s_check],
      allowed_resources: [mitama_aud],
      backchannel_logout_uri: None,
      initial_secret_id: "rpfix-s1",
    )

  let op_hdr = [#("authorization", "Bearer " <> test_operator_token)]

  // Internal login bypass endpoints must be blocked (404).
  let #(blocked_login, _) =
    post_json(
      int_port,
      "/internal/login/complete",
      empty_jar(),
      [#("authorization", "Bearer kukuri-internal-bearer-0123456789abcdef")],
      json.object([]),
    )
  assert blocked_login.status == 404

  // Duplicate Authorization header must be rejected (401).
  let #(dup_op_auth, _) =
    send_raw(
      int_port,
      Post,
      "/internal/mitama/organizations",
      empty_jar(),
      [
        #("authorization", "Bearer " <> test_operator_token),
        #("authorization", "Bearer wrong"),
        #("content-type", "application/json"),
      ],
      "{}",
    )
  assert dup_op_auth.status == 401

  // Non-JSON content-type on POST must be rejected (415).
  let #(bad_ct_op, _) =
    send_raw(
      int_port,
      Post,
      "/internal/mitama/organizations",
      empty_jar(),
      [
        #("authorization", "Bearer " <> test_operator_token),
        #("content-type", "text/plain"),
      ],
      "{}",
    )
  assert bad_ct_op.status == 415

  // Create org & onboard initial owner via auto-seeded mikoshi-portal.
  let #(c_org, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations",
      empty_jar(),
      op_hdr,
      json.object([
        #("org_id", json.string("org-fix")),
        #("name", json.string("Fix Corp")),
        #("initial_owner_kind", json.string("managed")),
        #("owner_display_name", json.string("Fix Owner")),
        #("owner_email", json.string("owner@fix.example")),
      ]),
    )
  assert c_org.status == 201
  let owner_ticket = json_string_field(c_org.body, "onboarding_ticket")

  let owner =
    full_browser_login(
      pub_port,
      mock,
      Some(owner_ticket),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-fix-owner",
      "owner@fix.example",
      empty_jar(),
    )
  let owner_hdr = [#("authorization", "Bearer " <> owner.access_token)]

  // Duplicate Authorization & non-JSON content-type on /mitama/* too.
  let #(dup_mitama, _) =
    send_raw(
      pub_port,
      Get,
      "/mitama/me",
      empty_jar(),
      [
        #("authorization", "Bearer " <> owner.access_token),
        #("authorization", "Bearer extra"),
      ],
      "",
    )
  assert dup_mitama.status == 401
  let #(bad_ct_mitama, _) =
    send_raw(
      pub_port,
      Post,
      "/mitama/organizations/org-fix/employees",
      empty_jar(),
      [
        #("authorization", "Bearer " <> owner.access_token),
        #("content-type", "text/plain"),
      ],
      "{}",
    )
  assert bad_ct_mitama.status == 415

  // Provision employee and then reissue bind invitation (User #1).
  let #(prov, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-fix/employees",
      empty_jar(),
      owner_hdr,
      json.object([
        #("email", json.string("emp@fix.example")),
        #("display_name", json.string("Fix Emp")),
        #("role", json.string("member")),
      ]),
    )
  assert prov.status == 201
  let emp_sub = json_string_field(prov.body, "subject")

  let #(reinv, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-fix/employees/" <> emp_sub <> "/reinvite",
      empty_jar(),
      owner_hdr,
      json.object([#("email", json.string("emp@fix.example"))]),
    )
  assert reinv.status == 201
  let emp_ticket = json_string_field(reinv.body, "onboarding_ticket")

  // GET /mitama/me and GET /mitama/organizations/org-fix include rich lists (User #6).
  let #(me_resp, _) =
    send_raw(pub_port, Get, "/mitama/me", empty_jar(), owner_hdr, "")
  assert me_resp.status == 200
  assert string.contains(me_resp.body, "\"employees\"")
  assert string.contains(me_resp.body, "\"members\"")
  assert string.contains(me_resp.body, "\"engagements\"")
  assert string.contains(me_resp.body, "\"pending_invitations\"")
  let #(org_view, _) =
    send_raw(
      pub_port,
      Get,
      "/mitama/organizations/org-fix",
      empty_jar(),
      owner_hdr,
      "",
    )
  assert org_view.status == 200
  assert string.contains(org_view.body, emp_sub)
  assert string.contains(org_view.body, "emp@fix.example")

  // Onboard employee via RP that also holds mitama:access_check scope.
  let emp =
    full_browser_login(
      pub_port,
      mock,
      Some(emp_ticket),
      "rp-fix",
      "https://rpfix.example.com/cb",
      Some(rp_sec.raw_secret),
      "openid profile email mitama:portal mitama:access_check",
      "g-fix-emp",
      "emp@fix.example",
      empty_jar(),
    )

  // End-user access token must NOT call POST /mitama/access/check (I7).
  let #(user_chk, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      [#("authorization", "Bearer " <> emp.access_token)],
      json.object([
        #("subject", json.string(emp_sub)),
        #("org_id", json.string("org-fix")),
      ]),
    )
  assert user_chk.status == 403

  // Allowlist grant -> CC works -> revoke -> CC gets 403 (I7).
  let #(grant_al, _) =
    post_json(
      int_port,
      "/internal/mitama/access-check-clients",
      empty_jar(),
      op_hdr,
      json.object([
        #("client_id", json.string("rp-fix")),
        #("org_id", json.string("org-fix")),
      ]),
    )
  assert grant_al.status == 200
  let rp_cc = client_credentials_token(pub_port, "rp-fix", rp_sec.raw_secret)
  let #(cc_ok, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      [#("authorization", "Bearer " <> rp_cc)],
      json.object([
        #("subject", json.string(emp_sub)),
        #("org_id", json.string("org-fix")),
      ]),
    )
  assert cc_ok.status == 200
  assert json_bool_field(cc_ok.body, "allowed") == True

  let #(rev_al, _) =
    post_json(
      int_port,
      "/internal/mitama/access-check-clients/revoke",
      empty_jar(),
      op_hdr,
      json.object([
        #("client_id", json.string("rp-fix")),
        #("org_id", json.string("org-fix")),
      ]),
    )
  assert rev_al.status == 200
  let #(cc_denied, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      [#("authorization", "Bearer " <> rp_cc)],
      json.object([
        #("subject", json.string(emp_sub)),
        #("org_id", json.string("org-fix")),
      ]),
    )
  assert cc_denied.status == 403

  // Operator emergency suspend cannot be lifted by org owner; operator resume lifts it (User #2).
  let #(op_susp, _) =
    post_json(
      int_port,
      "/internal/mitama/accounts/" <> emp_sub <> "/suspend",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("trust_safety"))]),
    )
  assert op_susp.status == 200
  let #(owner_resume_fail, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-fix/employees/" <> emp_sub <> "/resume",
      empty_jar(),
      owner_hdr,
      json.object([]),
    )
  assert owner_resume_fail.status == 403
  assert json_string_field(owner_resume_fail.body, "error")
    == "cannot_resume_operator_suspension"
  let #(op_resume_ok, _) =
    post_json(
      int_port,
      "/internal/mitama/accounts/" <> emp_sub <> "/resume",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("cleared"))]),
    )
  assert op_resume_ok.status == 200
  assert json_string_field(op_resume_ok.body, "status") == "active"

  // Advance past the suspension Unix second so the new login satisfies PR #36's
  // strict `flow.created_at > withdrawn_at` cutoff.
  process.sleep(1100)
  // Re-login employee so we have a fresh active token for Path B cookie tests.
  let emp2 =
    full_browser_login(
      pub_port,
      mock,
      None,
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-fix-emp",
      "emp@fix.example",
      empty_jar(),
    )

  // Path B invite cookie semantics (User #5, C3).
  let #(collab_inv, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-fix/invitations",
      empty_jar(),
      owner_hdr,
      json.object([
        #("email", json.string("other@fix.example")),
        #("role", json.string("member")),
      ]),
    )
  assert collab_inv.status == 201
  let collab_inv_id = json_string_field(collab_inv.body, "invitation_id")
  let collab_ticket = json_string_field(collab_inv.body, "onboarding_ticket")

  let #(prep, inv_jar) =
    post_json(
      pub_port,
      "/login/invite/prepare",
      empty_jar(),
      [],
      json.object([#("ticket", json.string(collab_ticket))]),
    )
  assert prep.status == 200
  assert dict.has_key(inv_jar, credential.invite_staging_cookie_name)

  // Explicit invalid ticket in JSON body does NOT fall back to or clear cookie.
  let #(explicit_bad, _) =
    post_json(
      pub_port,
      "/mitama/invitations/accept",
      inv_jar,
      [#("authorization", "Bearer " <> emp2.access_token)],
      json.object([#("ticket", json.string("not-a-valid-ticket"))]),
    )
  assert explicit_bad.status == 400
  assert !clears_cookie(explicit_bad, credential.invite_staging_cookie_name)

  // Wrong-account Path B attempt preserves __Host-yata_invite cookie.
  let #(wrong_acc, inv_jar_after_mismatch) =
    post_json(
      pub_port,
      "/mitama/invitations/accept",
      inv_jar,
      [#("authorization", "Bearer " <> emp2.access_token)],
      json.object([]),
    )
  assert wrong_acc.status == 400
  assert !clears_cookie(wrong_acc, credential.invite_staging_cookie_name)
  assert dict.has_key(
    inv_jar_after_mismatch,
    credential.invite_staging_cookie_name,
  )

  // Revoke invitation -> terminal error DOES clear __Host-yata_invite cookie.
  let #(rev_inv, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-fix/invitations/" <> collab_inv_id <> "/revoke",
      empty_jar(),
      owner_hdr,
      json.object([]),
    )
  assert rev_inv.status == 200
  let #(terminal_err, inv_jar_after_rev) =
    post_json(
      pub_port,
      "/mitama/invitations/accept",
      inv_jar,
      [#("authorization", "Bearer " <> emp2.access_token)],
      json.object([]),
    )
  assert terminal_err.status == 400
  assert clears_cookie(terminal_err, credential.invite_staging_cookie_name)
  assert !dict.has_key(inv_jar_after_rev, credential.invite_staging_cookie_name)
}

pub fn round2_security_and_management_e2e_test() {
  truncate_all_tables(test_database_url())
  let mock = mock_google.start(test_google_cid, now_unix_seconds)
  let #(running, pub_port, int_port, _ops_port) = start_test_mikoshi(mock)
  use <- exception.defer(fn() { mikoshi_app.shutdown(running) })

  let kdeps = kukuri_app.deps(running.kukuri_app)
  let assert Ok(kid) = mikoshi_kernel.new_key_id("r2-k1")
  let assert Ok(Nil) = admin_service.init_signing_key(kdeps, kid)
  let op_hdr = [#("authorization", "Bearer " <> test_operator_token)]

  // Create org and onboard initial owner A.
  let #(c_org, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations",
      empty_jar(),
      op_hdr,
      json.object([
        #("org_id", json.string("org-r2")),
        #("name", json.string("Round2 Corp")),
        #("initial_owner_kind", json.string("managed")),
        #("owner_display_name", json.string("Owner A")),
        #("owner_email", json.string("owner-a@r2.example")),
      ]),
    )
  assert c_org.status == 201
  let owner_a_ticket = json_string_field(c_org.body, "onboarding_ticket")
  let owner_a =
    full_browser_login(
      pub_port,
      mock,
      Some(owner_a_ticket),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-r2-owner-a",
      "owner-a@r2.example",
      empty_jar(),
    )
  let owner_a_hdr = [#("authorization", "Bearer " <> owner_a.access_token)]

  // Provision & bind Owner B.
  let #(prov_b, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-r2/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("owner-b@r2.example")),
        #("display_name", json.string("Owner B")),
        #("role", json.string("owner")),
      ]),
    )
  assert prov_b.status == 201
  let owner_b_sub = json_string_field(prov_b.body, "subject")
  let owner_b_ticket = json_string_field(prov_b.body, "onboarding_ticket")
  let _owner_b =
    full_browser_login(
      pub_port,
      mock,
      Some(owner_b_ticket),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-r2-owner-b",
      "owner-b@r2.example",
      empty_jar(),
    )

  // 1) Owner B starts rebind (now unbound with unlinked identity history).
  // Operator issues recovery invite for outsider -> MUST get a distinct subject.
  let #(rebind_b, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-r2/employees/" <> owner_b_sub <> "/rebind",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("owner-b-new@r2.example")),
        #("reason", json.string("rotate")),
      ]),
    )
  assert rebind_b.status == 200
  let #(rec_out, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations/org-r2/recovery-invitations",
      empty_jar(),
      op_hdr,
      json.object([
        #("owner_kind", json.string("managed")),
        #("owner_display_name", json.string("Outsider Owner")),
        #("owner_email", json.string("outsider-owner@r2.example")),
      ]),
    )
  assert rec_out.status == 201
  let outsider_ticket = json_string_field(rec_out.body, "onboarding_ticket")
  let outsider =
    full_browser_login(
      pub_port,
      mock,
      Some(outsider_ticket),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-r2-outsider",
      "outsider-owner@r2.example",
      empty_jar(),
    )
  let #(outsider_me, _) =
    send_raw(
      pub_port,
      Get,
      "/mitama/me",
      empty_jar(),
      [#("authorization", "Bearer " <> outsider.access_token)],
      "",
    )
  assert outsider_me.status == 200
  assert json_string_field(outsider_me.body, "subject") != owner_b_sub

  // 2) Org suspends employee -> operator upgrades to emergency suspend -> owner cannot resume/reclaim/rebind.
  let #(prov_emp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-r2/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("emp@r2.example")),
        #("display_name", json.string("Emp")),
        #("role", json.string("member")),
      ]),
    )
  assert prov_emp.status == 201
  let emp_sub = json_string_field(prov_emp.body, "subject")
  let emp_ticket = json_string_field(prov_emp.body, "onboarding_ticket")
  let _emp =
    full_browser_login(
      pub_port,
      mock,
      Some(emp_ticket),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-r2-emp",
      "emp@r2.example",
      empty_jar(),
    )
  let #(org_susp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-r2/employees/" <> emp_sub <> "/suspend",
      empty_jar(),
      owner_a_hdr,
      json.object([#("reason", json.string("leave"))]),
    )
  assert org_susp.status == 200
  let #(op_susp, _) =
    post_json(
      int_port,
      "/internal/mitama/accounts/" <> emp_sub <> "/suspend",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("escalated"))]),
    )
  assert op_susp.status == 200

  let #(try_resume, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-r2/employees/" <> emp_sub <> "/resume",
      empty_jar(),
      owner_a_hdr,
      json.object([]),
    )
  assert try_resume.status == 403
  assert json_string_field(try_resume.body, "error")
    == "cannot_resume_operator_suspension"
  let #(try_rebind, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-r2/employees/" <> emp_sub <> "/rebind",
      empty_jar(),
      owner_a_hdr,
      json.object([#("email", json.string("emp2@r2.example"))]),
    )
  assert try_rebind.status == 403
  assert json_string_field(try_rebind.body, "error")
    == "account_suspended_by_operator"
  // Reclaim succeeds so the org can still be dissolved, while quarantine stays intact.
  let #(try_reclaim, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-r2/employees/" <> emp_sub <> "/reclaim",
      empty_jar(),
      owner_a_hdr,
      json.object([]),
    )
  assert try_reclaim.status == 200
  assert json_string_field(try_reclaim.body, "status") == "terminated"
  let #(reprov_emp_dup, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-r2/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("emp@r2.example")),
        #("role", json.string("member")),
      ]),
    )
  assert reprov_emp_dup.status == 409
  let #(prov_bypass, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-r2/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("emp-bypass@r2.example")),
        #("role", json.string("member")),
      ]),
    )
  assert prov_bypass.status == 201
  let bypass_resp =
    attempt_rejected_browser_login(
      pub_port,
      mock,
      Some(json_string_field(prov_bypass.body, "onboarding_ticket")),
      "g-r2-emp",
      "emp-bypass@r2.example",
    )
  assert bypass_resp.status == 403
  assert string.contains(bypass_resp.body, "login-rejected")

  // 3) Pending invitation email collision returns 409 (not 503).
  let #(dup_emp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-r2/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("pending-dup@r2.example")),
        #("role", json.string("member")),
      ]),
    )
  assert dup_emp.status == 201
  let #(dup_emp2, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-r2/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("pending-dup@r2.example")),
        #("role", json.string("member")),
      ]),
    )
  assert dup_emp2.status == 409
  assert json_string_field(dup_emp2.body, "error") == "conflict"

  // 4) Expired engagement reports active=false, expired=true in management view.
  let exp_ts = now_unix_seconds() + 1
  let #(eng_resp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-r2/engagements",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("partner_kind", json.string("individual")),
        #("label", json.string("Expiring")),
        #("ends_at", json.int(exp_ts)),
      ]),
    )
  assert eng_resp.status == 201
  process.sleep(1500)
  let #(org_view, _) =
    send_raw(
      pub_port,
      Get,
      "/mitama/organizations/org-r2",
      empty_jar(),
      owner_a_hdr,
      "",
    )
  assert org_view.status == 200
  assert string.contains(org_view.body, "\"active\":false")
  assert string.contains(org_view.body, "\"expired\":true")

  // Portal JS hides operator-suspended buttons, dissolved org mutations, and shows 期限切れ.
  let #(js_resp, _) =
    send_raw(pub_port, Get, "/assets/mikoshi.js", empty_jar(), [], "")
  assert js_resp.status == 200
  assert string.contains(js_resp.body, "suspended_operator")
  assert string.contains(js_resp.body, "期限切れ")
}

fn attempt_rejected_browser_login(
  pub_port: Int,
  mock: mock_google.MockGoogle,
  ticket_opt: Option(String),
  google_sub: String,
  google_email: String,
) -> Response(String) {
  let jar = case ticket_opt {
    None -> empty_jar()
    Some(raw_ticket) -> {
      let #(prep_resp, jar1) =
        post_json(
          pub_port,
          "/login/invite/prepare",
          empty_jar(),
          [],
          json.object([#("ticket", json.string(raw_ticket))]),
        )
      assert prep_resp.status == 200
      jar1
    }
  }
  let #(_verifier, challenge) = pkce_pair()
  let #(auth_resp, jar2) =
    start_authorize_flow(
      pub_port,
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      Some(test_mitama_aud),
      challenge,
      "st-" <> b64url(crypto.strong_random_bytes(8)),
      jar,
    )
  assert #(auth_resp.status, auth_resp.body) == #(303, "")
  let flow_id = query_param(header_val(auth_resp, "location"), "flow_id")
  let #(ctx_resp, jar3) =
    get_json(pub_port, "/login/context?flow_id=" <> flow_id, jar2, [])
  assert ctx_resp.status == 200
  let #(start_resp, jar4) =
    post_json(
      pub_port,
      "/login/google/start",
      jar3,
      [],
      json.object([
        #("flow_id", json.string(flow_id)),
        #("use_invitation", json.bool(option.is_some(ticket_opt))),
      ]),
    )
  assert start_resp.status == 200
  let google_url = json_string_field(start_resp.body, "redirect_to")
  let g_state = query_param(google_url, "state")
  let g_nonce = query_param(google_url, "nonce")
  let code_id = "gc-" <> b64url(crypto.strong_random_bytes(8))
  mock_google.issue_code(
    mock,
    code_id,
    g_nonce,
    mock_google.default_mock_identity(google_sub, google_email),
  )
  let cb_qs = uri.query_to_string([#("code", code_id), #("state", g_state)])
  let #(gcb_resp, _jar5) =
    send_raw(pub_port, Get, "/login/google/callback?" <> cb_qs, jar4, [], "")
  gcb_resp
}

pub fn operator_suspension_quarantine_and_orthogonal_http_test() {
  truncate_all_tables(test_database_url())
  let mock = mock_google.start(test_google_cid, now_unix_seconds)
  let #(running, pub_port, int_port, _ops_port) = start_test_mikoshi(mock)
  use <- exception.defer(fn() { mikoshi_app.shutdown(running) })

  let kdeps = kukuri_app.deps(running.kukuri_app)
  let assert Ok(kid) = mikoshi_kernel.new_key_id("op-hard-k1")
  let assert Ok(Nil) = admin_service.init_signing_key(kdeps, kid)
  let assert Ok(issuer_uri) = mikoshi_kernel.new_issuer_uri(test_issuer)
  let issuer_res = mikoshi_kernel.issuer_uri_to_resource_uri(issuer_uri)
  let assert Ok(s_openid) = mikoshi_kernel.new_scope("openid")
  let assert Ok(s_profile) = mikoshi_kernel.new_scope("profile")
  let assert Ok(s_email) = mikoshi_kernel.new_scope("email")
  let assert Ok(rp_cid) = mikoshi_kernel.new_client_id("rp-oh")
  let assert Ok(rp_redir) =
    mikoshi_kernel.new_redirect_uri("https://rpoh.example.com/cb")
  let assert Ok(#(_, rp_sec)) =
    admin_service.register_confidential_client(
      deps: kdeps,
      id: rp_cid,
      redirect_uris: [rp_redir],
      allowed_scopes: [s_openid, s_profile, s_email],
      allowed_resources: [issuer_res],
      backchannel_logout_uri: None,
      initial_secret_id: "rpoh-s1",
    )
  let op_hdr = [#("authorization", "Bearer " <> test_operator_token)]

  // Direct kukuri /internal/subjects/withdraw MUST be blocked (404) in mikoshi.
  let #(direct_withdraw, _) =
    post_json(
      int_port,
      "/internal/subjects/withdraw",
      empty_jar(),
      op_hdr,
      json.object([#("subject", json.string("usr-any"))]),
    )
  assert direct_withdraw.status == 404
  assert json_string_field(direct_withdraw.body, "error") == "not_found"

  // Create org and onboard Owner A.
  let #(c_org, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations",
      empty_jar(),
      op_hdr,
      json.object([
        #("org_id", json.string("org-oh")),
        #("name", json.string("Hard Corp")),
        #("initial_owner_kind", json.string("managed")),
        #("owner_display_name", json.string("Owner A")),
        #("owner_email", json.string("owner-a@oh.example")),
      ]),
    )
  assert c_org.status == 201
  let owner_a =
    full_browser_login(
      pub_port,
      mock,
      Some(json_string_field(c_org.body, "onboarding_ticket")),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-oh-owner-a",
      "owner-a@oh.example",
      empty_jar(),
    )
  let owner_a_hdr = [#("authorization", "Bearer " <> owner_a.access_token)]

  // --- 1) rebind -> operator suspend -> re-provision & browser login blocked -> resume ---
  let #(prov1, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("quar@e2e.example")),
        #("display_name", json.string("Quar Emp")),
        #("role", json.string("member")),
      ]),
    )
  assert prov1.status == 201
  let sub1 = json_string_field(prov1.body, "subject")
  let _emp1 =
    full_browser_login(
      pub_port,
      mock,
      Some(json_string_field(prov1.body, "onboarding_ticket")),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-e2e-quar",
      "quar@e2e.example",
      empty_jar(),
    )
  let #(rebind1, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh/employees/" <> sub1 <> "/rebind",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("quar-rebind@e2e.example")),
        #("reason", json.string("rotate")),
      ]),
    )
  assert rebind1.status == 200
  let stale_rebind_ticket = json_string_field(rebind1.body, "onboarding_ticket")

  let #(op_susp1, _) =
    post_json(
      int_port,
      "/internal/mitama/accounts/" <> sub1 <> "/suspend",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("security_hold"))]),
    )
  assert op_susp1.status == 200
  assert json_string_field(op_susp1.body, "status") == "suspended"

  // Re-provisioning the same email must return 409.
  let #(reprov_dup, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("quar@e2e.example")),
        #("role", json.string("member")),
      ]),
    )
  assert reprov_dup.status == 409

  // Provisioning a different email and attempting login with quarantined g-e2e-quar is rejected.
  let #(prov2, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("quar-alt@e2e.example")),
        #("role", json.string("member")),
      ]),
    )
  assert prov2.status == 201
  let alt_ticket = json_string_field(prov2.body, "onboarding_ticket")
  let rejected_resp =
    attempt_rejected_browser_login(
      pub_port,
      mock,
      Some(alt_ticket),
      "g-e2e-quar",
      "quar-alt@e2e.example",
    )
  assert rejected_resp.status == 403
  assert string.contains(rejected_resp.body, "login-rejected")

  // Operator resume restores sub1 to active; old rebind ticket remains revoked; fresh reinvite succeeds.
  let #(op_res1, _) =
    post_json(
      int_port,
      "/internal/mitama/accounts/" <> sub1 <> "/resume",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("cleared"))]),
    )
  assert op_res1.status == 200
  assert json_string_field(op_res1.body, "status") == "active"

  let #(stale_prep, _) =
    post_json(
      pub_port,
      "/login/invite/prepare",
      empty_jar(),
      [],
      json.object([#("ticket", json.string(stale_rebind_ticket))]),
    )
  assert stale_prep.status == 400

  let #(reinv, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh/employees/" <> sub1 <> "/reinvite",
      empty_jar(),
      owner_a_hdr,
      json.object([#("email", json.string("quar-rebind@e2e.example"))]),
    )
  assert reinv.status == 201
  let fresh_ticket = json_string_field(reinv.body, "onboarding_ticket")
  process.sleep(1100)
  let _rebound_ok =
    full_browser_login(
      pub_port,
      mock,
      Some(fresh_ticket),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-e2e-quar",
      "quar-rebind@e2e.example",
      empty_jar(),
    )

  // --- 2) Pre-emptive reclaim -> operator suspend -> terminated_quarantined -> resume -> terminated ---
  let #(prov_rec, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("rec@e2e.example")),
        #("role", json.string("member")),
      ]),
    )
  assert prov_rec.status == 201
  let rec_sub = json_string_field(prov_rec.body, "subject")
  let _rec_tok =
    full_browser_login(
      pub_port,
      mock,
      Some(json_string_field(prov_rec.body, "onboarding_ticket")),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-e2e-rec",
      "rec@e2e.example",
      empty_jar(),
    )
  let #(reclaim_ok, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh/employees/" <> rec_sub <> "/reclaim",
      empty_jar(),
      owner_a_hdr,
      json.object([]),
    )
  assert reclaim_ok.status == 200
  let #(op_susp_term, _) =
    post_json(
      int_port,
      "/internal/mitama/accounts/" <> rec_sub <> "/suspend",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("post_reclaim_hold"))]),
    )
  assert op_susp_term.status == 200
  assert json_string_field(op_susp_term.body, "status")
    == "terminated_quarantined"
  let #(op_res_term, _) =
    post_json(
      int_port,
      "/internal/mitama/accounts/" <> rec_sub <> "/resume",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("cleared_hold"))]),
    )
  assert op_res_term.status == 200
  assert json_string_field(op_res_term.body, "status") == "terminated"

  // --- 3) Orthogonal OrgSuspended -> BothSuspended -> operator resume -> suspended_org ---
  let #(prov_orth, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("orth@e2e.example")),
        #("role", json.string("member")),
      ]),
    )
  assert prov_orth.status == 201
  let orth_sub = json_string_field(prov_orth.body, "subject")
  let orth_portal =
    full_browser_login(
      pub_port,
      mock,
      Some(json_string_field(prov_orth.body, "onboarding_ticket")),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-e2e-orth",
      "orth@e2e.example",
      empty_jar(),
    )
  let orth_userinfo_tok =
    obtain_issuer_tokens_via_sso(
      pub_port,
      "rp-oh",
      "https://rpoh.example.com/cb",
      rp_sec.raw_secret,
      "openid profile email",
      orth_portal.jar,
    )
  let #(org_susp_orth, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh/employees/" <> orth_sub <> "/suspend",
      empty_jar(),
      owner_a_hdr,
      json.object([#("reason", json.string("org_leave"))]),
    )
  assert org_susp_orth.status == 200
  // Operator resume on org-only suspension must return 409.
  let #(op_res_org_only, _) =
    post_json(
      int_port,
      "/internal/mitama/accounts/" <> orth_sub <> "/resume",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("mistake"))]),
    )
  assert op_res_org_only.status == 409
  assert json_string_field(op_res_org_only.body, "error")
    == "account_not_suspended_by_operator"
  // Escalate to BothSuspended.
  let #(op_susp_orth, _) =
    post_json(
      int_port,
      "/internal/mitama/accounts/" <> orth_sub <> "/suspend",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("op_hold"))]),
    )
  assert op_susp_orth.status == 200
  // Operator resume leaves OrgSuspended intact.
  let #(op_res_both, _) =
    post_json(
      int_port,
      "/internal/mitama/accounts/" <> orth_sub <> "/resume",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("op_cleared"))]),
    )
  assert op_res_both.status == 200
  assert json_string_field(op_res_both.body, "status") == "suspended_org"
  // UserInfo with previous token MUST still return 401.
  let #(ui_still_blocked, _) =
    send_raw(
      pub_port,
      Get,
      "/oauth/userinfo",
      empty_jar(),
      [#("authorization", "Bearer " <> orth_userinfo_tok.access_token)],
      "",
    )
  assert ui_still_blocked.status == 401
  // Org owner resumes -> employee becomes active again.
  let #(org_res_orth, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh/employees/" <> orth_sub <> "/resume",
      empty_jar(),
      owner_a_hdr,
      json.object([]),
    )
  assert org_res_orth.status == 200

  // --- 4) Cross-org email-hold isolation: org-oh suspending bob@oh2.example never blocks org-oh-2 ---
  let #(c_org2, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations",
      empty_jar(),
      op_hdr,
      json.object([
        #("org_id", json.string("org-oh-2")),
        #("name", json.string("Innocent Corp")),
        #("initial_owner_kind", json.string("managed")),
        #("owner_display_name", json.string("Bob OH2")),
        #("owner_email", json.string("bob@oh2.example")),
      ]),
    )
  assert c_org2.status == 201
  let bob_oh2_ticket = json_string_field(c_org2.body, "onboarding_ticket")

  let #(prov_fake_bob, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("bob@oh2.example")),
        #("role", json.string("member")),
      ]),
    )
  assert prov_fake_bob.status == 201
  let fake_bob_sub = json_string_field(prov_fake_bob.body, "subject")
  let #(susp_fake_bob, _) =
    post_json(
      int_port,
      "/internal/mitama/accounts/" <> fake_bob_sub <> "/suspend",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("wrong_org_hold"))]),
    )
  assert susp_fake_bob.status == 200

  // Owning org-oh receives 409 when trying to re-provision bob@oh2.example.
  let #(reprov_oh_bob, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("bob@oh2.example")),
        #("role", json.string("member")),
      ]),
    )
  assert reprov_oh_bob.status == 409

  // Innocent org-oh-2 owner can still complete browser login normally.
  let bob_oh2_logged_in =
    full_browser_login(
      pub_port,
      mock,
      Some(bob_oh2_ticket),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-bob-oh2",
      "bob@oh2.example",
      empty_jar(),
    )
  let bob_oh2_hdr = [
    #("authorization", "Bearer " <> bob_oh2_logged_in.access_token),
  ]
  // Provision an employee in org-oh-2, operator-suspend, reclaim, and dissolve org-oh-2.
  let #(prov_diss, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh-2/employees",
      empty_jar(),
      bob_oh2_hdr,
      json.object([
        #("email", json.string("diss-emp@oh2.example")),
        #("role", json.string("member")),
      ]),
    )
  assert prov_diss.status == 201
  let diss_emp_sub = json_string_field(prov_diss.body, "subject")
  let #(op_susp_diss, _) =
    post_json(
      int_port,
      "/internal/mitama/accounts/" <> diss_emp_sub <> "/suspend",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("diss_test_hold"))]),
    )
  assert op_susp_diss.status == 200
  let #(reclaim_diss, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh-2/employees/" <> diss_emp_sub <> "/reclaim",
      empty_jar(),
      bob_oh2_hdr,
      json.object([]),
    )
  assert reclaim_diss.status == 200
  assert json_string_field(reclaim_diss.body, "status") == "terminated"
  let #(diss_resp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-oh-2/dissolve",
      empty_jar(),
      bob_oh2_hdr,
      json.object([]),
    )
  assert diss_resp.status == 200
  assert json_string_field(diss_resp.body, "status") == "dissolved"
  Nil
}

pub fn organization_lifecycle_http_e2e_test() {
  truncate_all_tables(test_database_url())
  let mock = mock_google.start(test_google_cid, now_unix_seconds)
  let #(running, pub_port, int_port, _ops_port) = start_test_mikoshi(mock)
  use <- exception.defer(fn() { mikoshi_app.shutdown(running) })

  let kdeps = kukuri_app.deps(running.kukuri_app)
  let assert Ok(kid) = mikoshi_kernel.new_key_id("org-lc-k1")
  let assert Ok(Nil) = admin_service.init_signing_key(kdeps, kid)
  let assert Ok(issuer_uri) = mikoshi_kernel.new_issuer_uri(test_issuer)
  let issuer_res = mikoshi_kernel.issuer_uri_to_resource_uri(issuer_uri)
  let assert Ok(mitama_res) = mikoshi_kernel.new_resource_uri(test_mitama_aud)
  let assert Ok(s_openid) = mikoshi_kernel.new_scope("openid")
  let assert Ok(s_profile) = mikoshi_kernel.new_scope("profile")
  let assert Ok(s_email) = mikoshi_kernel.new_scope("email")
  let assert Ok(s_offline) = mikoshi_kernel.new_scope("offline_access")
  let assert Ok(s_access_check) =
    mikoshi_kernel.new_scope("mitama:access_check")
  let assert Ok(s_portal) = mikoshi_kernel.new_scope("mitama:portal")
  let assert Ok(rp_cid) = mikoshi_kernel.new_client_id("rp-org-lc")
  let assert Ok(rp_redir) =
    mikoshi_kernel.new_redirect_uri("https://rplc.example.com/cb")
  let assert Ok(#(_, rp_sec)) =
    admin_service.register_confidential_client(
      deps: kdeps,
      id: rp_cid,
      redirect_uris: [rp_redir],
      allowed_scopes: [s_openid, s_profile, s_email, s_offline, s_portal],
      allowed_resources: [issuer_res, mitama_res],
      backchannel_logout_uri: None,
      initial_secret_id: "rplc-s1",
    )
  let assert Ok(cc_cid) = mikoshi_kernel.new_client_id("cc-org-lc")
  let assert Ok(#(_, cc_sec)) =
    admin_service.register_confidential_client(
      deps: kdeps,
      id: cc_cid,
      redirect_uris: [rp_redir],
      allowed_scopes: [s_access_check],
      allowed_resources: [mitama_res],
      backchannel_logout_uri: None,
      initial_secret_id: "cclc-s1",
    )
  let op_hdr = [#("authorization", "Bearer " <> test_operator_token)]

  // Create Org X (managed owner), Host Org A (managed owner), and SelfOwned co-owner alice_self.
  let #(c_org_x, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations",
      empty_jar(),
      op_hdr,
      json.object([
        #("org_id", json.string("org-hlc-x")),
        #("name", json.string("HLC X")),
        #("initial_owner_kind", json.string("managed")),
        #("owner_display_name", json.string("Owner X")),
        #("owner_email", json.string("owner-x@hlcx.example")),
      ]),
    )
  assert c_org_x.status == 201
  let owner_x =
    full_browser_login(
      pub_port,
      mock,
      Some(json_string_field(c_org_x.body, "onboarding_ticket")),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-hlc-owner-x",
      "owner-x@hlcx.example",
      empty_jar(),
    )
  let owner_x_hdr = [#("authorization", "Bearer " <> owner_x.access_token)]

  let #(c_org_a, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations",
      empty_jar(),
      op_hdr,
      json.object([
        #("org_id", json.string("org-hlc-a")),
        #("name", json.string("HLC A")),
        #("initial_owner_kind", json.string("managed")),
        #("owner_display_name", json.string("Owner A")),
        #("owner_email", json.string("owner-a@hlca.example")),
      ]),
    )
  assert c_org_a.status == 201
  let owner_a =
    full_browser_login(
      pub_port,
      mock,
      Some(json_string_field(c_org_a.body, "onboarding_ticket")),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-hlc-owner-a",
      "owner-a@hlca.example",
      empty_jar(),
    )
  let owner_a_hdr = [#("authorization", "Bearer " <> owner_a.access_token)]

  // Allow cc-org-lc to call /mitama/access/check for both Org X and Org A.
  let #(allow_x, _) =
    post_json(
      int_port,
      "/internal/mitama/access-check-clients",
      empty_jar(),
      op_hdr,
      json.object([
        #("client_id", json.string("cc-org-lc")),
        #("org_id", json.string("org-hlc-x")),
      ]),
    )
  assert allow_x.status == 200
  let #(allow_a, _) =
    post_json(
      int_port,
      "/internal/mitama/access-check-clients",
      empty_jar(),
      op_hdr,
      json.object([
        #("client_id", json.string("cc-org-lc")),
        #("org_id", json.string("org-hlc-a")),
      ]),
    )
  assert allow_a.status == 200
  let cc_tok =
    client_credentials_token(pub_port, "cc-org-lc", cc_sec.raw_secret)
  let cc_hdr = [#("authorization", "Bearer " <> cc_tok)]

  // Invite SelfOwned co-owner alice_self to Org X.
  let #(inv_alice, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-hlc-x/invitations",
      empty_jar(),
      owner_x_hdr,
      json.object([
        #("email", json.string("alice-hlc@personal.example")),
        #("role", json.string("owner")),
      ]),
    )
  assert inv_alice.status == 201
  let alice_portal =
    full_browser_login(
      pub_port,
      mock,
      Some(json_string_field(inv_alice.body, "onboarding_ticket")),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-hlc-alice",
      "alice-hlc@personal.example",
      empty_jar(),
    )
  let alice_ui =
    obtain_issuer_tokens_via_sso(
      pub_port,
      "rp-org-lc",
      "https://rplc.example.com/cb",
      rp_sec.raw_secret,
      "openid profile email offline_access",
      alice_portal.jar,
    )
  let alice_portal_hdr = [
    #("authorization", "Bearer " <> alice_portal.access_token),
  ]

  // Provision managed employee in Org X and join Host Org A via PartnerOrg(org-hlc-x) engagement.
  let #(prov_emp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-hlc-x/employees",
      empty_jar(),
      owner_x_hdr,
      json.object([
        #("email", json.string("emp@hlcx.example")),
        #("display_name", json.string("Emp X")),
        #("role", json.string("member")),
      ]),
    )
  assert prov_emp.status == 201
  let emp_sub = json_string_field(prov_emp.body, "subject")
  let emp_tokens =
    full_browser_login(
      pub_port,
      mock,
      Some(json_string_field(prov_emp.body, "onboarding_ticket")),
      "rp-org-lc",
      "https://rplc.example.com/cb",
      Some(rp_sec.raw_secret),
      "openid profile email offline_access mitama:portal",
      "g-hlc-emp",
      "emp@hlcx.example",
      empty_jar(),
    )
  let emp_ui =
    obtain_issuer_tokens_via_sso(
      pub_port,
      "rp-org-lc",
      "https://rplc.example.com/cb",
      rp_sec.raw_secret,
      "openid profile email offline_access",
      emp_tokens.jar,
    )
  let assert Some(emp_rt) = emp_tokens.refresh_token

  let #(eng_ax, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-hlc-a/engagements",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("partner_kind", json.string("org")),
        #("partner_org_id", json.string("org-hlc-x")),
        #("label", json.string("HLC A-X")),
      ]),
    )
  assert eng_ax.status == 201
  let eng_ax_id = json_string_field(eng_ax.body, "engagement_id")
  let #(inv_ax, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-hlc-a/invitations",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("emp@hlcx.example")),
        #("role", json.string("member")),
        #("engagement_id", json.string(eng_ax_id)),
      ]),
    )
  assert inv_ax.status == 201
  let emp_portal =
    full_browser_login(
      pub_port,
      mock,
      Some(json_string_field(inv_ax.body, "onboarding_ticket")),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-hlc-emp",
      "emp@hlcx.example",
      empty_jar(),
    )
  let _ = emp_portal

  // Resume on active org returns 409 organization_not_suspended.
  let #(bad_resume, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations/org-hlc-x/resume",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("too_early"))]),
    )
  assert bad_resume.status == 409
  assert json_string_field(bad_resume.body, "error")
    == "organization_not_suspended"

  // Suspend Org X over internal API.
  let #(susp_x, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations/org-hlc-x/suspend",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("incident"))]),
    )
  assert susp_x.status == 200
  assert json_string_field(susp_x.body, "status") == "suspended"

  // Employee's UserInfo -> 401 and refresh token grant -> 400 invalid_grant.
  let #(emp_ui_resp, _) =
    send_raw(
      pub_port,
      Get,
      "/oauth/userinfo",
      empty_jar(),
      [#("authorization", "Bearer " <> emp_ui.access_token)],
      "",
    )
  assert emp_ui_resp.status == 401

  let basic_hdr =
    "Basic "
    <> bit_array.base64_encode(
      <<"rp-org-lc":utf8, ":", rp_sec.raw_secret:utf8>>,
      True,
    )
  let emp_refresh =
    post_form(pub_port, "/oauth/token", [#("authorization", basic_hdr)], [
      #("grant_type", "refresh_token"),
      #("refresh_token", emp_rt),
    ])
  assert emp_refresh.status == 400
  assert json_string_field(emp_refresh.body, "error") == "invalid_grant"

  // /mitama/access/check reports organization_suspended on Org X and account_not_usable on Host Org A.
  let #(chk_x, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      cc_hdr,
      json.object([
        #("subject", json.string(emp_sub)),
        #("org_id", json.string("org-hlc-x")),
      ]),
    )
  assert chk_x.status == 200
  assert json_bool_field(chk_x.body, "allowed") == False
  assert json_string_field(chk_x.body, "reason") == "organization_suspended"

  let #(chk_a, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      cc_hdr,
      json.object([
        #("subject", json.string(emp_sub)),
        #("org_id", json.string("org-hlc-a")),
      ]),
    )
  assert chk_a.status == 200
  assert json_bool_field(chk_a.body, "allowed") == False
  assert json_string_field(chk_a.body, "reason") == "account_not_usable"

  // SelfOwned co-owner alice_self stays usable on UserInfo and /mitama/me, with org_suspended=true.
  let #(alice_ui_resp, _) =
    send_raw(
      pub_port,
      Get,
      "/oauth/userinfo",
      empty_jar(),
      [#("authorization", "Bearer " <> alice_ui.access_token)],
      "",
    )
  assert alice_ui_resp.status == 200
  let #(alice_me, _) =
    send_raw(pub_port, Get, "/mitama/me", empty_jar(), alice_portal_hdr, "")
  assert alice_me.status == 200
  assert string.contains(alice_me.body, "\"org_suspended\":true")
  assert string.contains(alice_me.body, "\"org_status\":\"suspended\"")

  // Mutations by alice_self on suspended Org X return 403 organization_suspended.
  let #(blocked_emp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-hlc-x/employees",
      empty_jar(),
      alice_portal_hdr,
      json.object([
        #("email", json.string("blocked@hlcx.example")),
        #("role", json.string("member")),
      ]),
    )
  assert blocked_emp.status == 403
  assert json_string_field(blocked_emp.body, "error")
    == "organization_suspended"

  // Host Org A management view reports partner_suspended=true, expired=false for eng_ax while Org X is suspended.
  let #(a_view, _) =
    send_raw(
      pub_port,
      Get,
      "/mitama/organizations/org-hlc-a",
      empty_jar(),
      owner_a_hdr,
      "",
    )
  assert a_view.status == 200
  assert string.contains(a_view.body, "\"partner_suspended\":true")
  assert string.contains(a_view.body, "\"expired\":false")

  // Resume Org X -> 200, and employee can log in again.
  let #(res_x, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations/org-hlc-x/resume",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("resolved"))]),
    )
  assert res_x.status == 200
  assert json_string_field(res_x.body, "status") == "active"

  process.sleep(1100)
  let _emp_after_resume =
    full_browser_login(
      pub_port,
      mock,
      None,
      "rp-org-lc",
      "https://rplc.example.com/cb",
      Some(rp_sec.raw_secret),
      "openid profile email mitama:portal",
      "g-hlc-emp",
      "emp@hlcx.example",
      empty_jar(),
    )

  // Forced operator dissolution -> 200, then subsequent suspend/resume -> 409 organization_already_dissolved.
  let #(diss_x, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations/org-hlc-x/dissolve",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("shutdown"))]),
    )
  assert diss_x.status == 200
  assert json_string_field(diss_x.body, "status") == "dissolved"
  assert json_string_field(diss_x.body, "dissolved_by") == "operator"

  let #(susp_after_diss, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations/org-hlc-x/suspend",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("late"))]),
    )
  assert susp_after_diss.status == 409
  assert json_string_field(susp_after_diss.body, "error")
    == "organization_already_dissolved"

  let #(res_after_diss, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations/org-hlc-x/resume",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("late"))]),
    )
  assert res_after_diss.status == 409
  assert json_string_field(res_after_diss.body, "error")
    == "organization_already_dissolved"

  // Portal JS includes suspended org badge and orgEditable guard.
  let #(js_resp, _) =
    send_raw(pub_port, Get, "/assets/mikoshi.js", empty_jar(), [], "")
  assert js_resp.status == 200
  assert string.contains(js_resp.body, "運営停止中")
  assert string.contains(js_resp.body, "相手組織停止中")
  assert string.contains(js_resp.body, "orgEditable")
  Nil
}

pub fn operator_read_apis_and_metrics_http_e2e_test() {
  truncate_all_tables(test_database_url())
  let mock = mock_google.start(test_google_cid, now_unix_seconds)
  let #(running, pub_port, int_port, ops_port) = start_test_mikoshi(mock)
  use <- exception.defer(fn() { mikoshi_app.shutdown(running) })

  let kdeps = kukuri_app.deps(running.kukuri_app)
  let assert Ok(kid) = mikoshi_kernel.new_key_id("ops-read-k1")
  let assert Ok(Nil) = admin_service.init_signing_key(kdeps, kid)
  let assert Ok(mitama_res) = mikoshi_kernel.new_resource_uri(test_mitama_aud)
  let assert Ok(s_access_check) =
    mikoshi_kernel.new_scope("mitama:access_check")
  let assert Ok(rp_redir) =
    mikoshi_kernel.new_redirect_uri("https://opsread.example.com/cb")
  let assert Ok(cc_cid) = mikoshi_kernel.new_client_id("cc-ops-read")
  let assert Ok(#(_, cc_sec)) =
    admin_service.register_confidential_client(
      deps: kdeps,
      id: cc_cid,
      redirect_uris: [rp_redir],
      allowed_scopes: [s_access_check],
      allowed_resources: [mitama_res],
      backchannel_logout_uri: None,
      initial_secret_id: "ccor-s1",
    )
  let op_hdr = [#("authorization", "Bearer " <> test_operator_token)]

  // 1. Unauthenticated GET requests return 401.
  list.each(
    [
      "/internal/mitama/organizations",
      "/internal/mitama/organizations/org-ops-a",
      "/internal/mitama/accounts/sub-missing",
      "/internal/mitama/audit-events",
    ],
    fn(path) {
      let #(resp, _) = send_raw(int_port, Get, path, empty_jar(), [], "")
      assert resp.status == 401
    },
  )

  // 2. Invalid query parameters return 400.
  list.each(
    [
      "/internal/mitama/organizations?limit=0",
      "/internal/mitama/organizations?limit=201",
      "/internal/mitama/organizations?limit=abc",
      "/internal/mitama/organizations?status=bogus",
      "/internal/mitama/organizations?limit=1&limit=2",
      "/internal/mitama/organizations?orgid=foo",
      "/internal/mitama/audit-events?before_id=0",
      "/internal/mitama/audit-events?before_id=9223372036854775808",
      "/internal/mitama/audit-events?before_id=18446744073709551618",
      "/internal/mitama/audit-events?orgid=org-ops-a",
    ],
    fn(path) {
      let #(resp, _) = send_raw(int_port, Get, path, empty_jar(), op_hdr, "")
      assert resp.status == 400
    },
  )

  // 3. Missing org/account return 404.
  let #(nf_org, _) =
    send_raw(
      int_port,
      Get,
      "/internal/mitama/organizations/org-does-not-exist",
      empty_jar(),
      op_hdr,
      "",
    )
  assert nf_org.status == 404
  let #(nf_acc, _) =
    send_raw(
      int_port,
      Get,
      "/internal/mitama/accounts/sub-does-not-exist",
      empty_jar(),
      op_hdr,
      "",
    )
  assert nf_acc.status == 404

  // Seed two organizations, onboard Owner A, provision & suspend an employee, check access.
  let #(c_org_a, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations",
      empty_jar(),
      op_hdr,
      json.object([
        #("org_id", json.string("org-ops-a")),
        #("name", json.string("Ops Corp A")),
        #("initial_owner_kind", json.string("managed")),
        #("owner_display_name", json.string("Owner A")),
        #("owner_email", json.string("owner-a@opsa.example")),
      ]),
    )
  assert c_org_a.status == 201
  let #(c_org_b, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations",
      empty_jar(),
      op_hdr,
      json.object([
        #("org_id", json.string("org-ops-b")),
        #("name", json.string("Ops Corp B")),
        #("initial_owner_kind", json.string("managed")),
        #("owner_display_name", json.string("Owner B")),
        #("owner_email", json.string("owner-b@opsb.example")),
      ]),
    )
  assert c_org_b.status == 201

  let owner_a =
    full_browser_login(
      pub_port,
      mock,
      Some(json_string_field(c_org_a.body, "onboarding_ticket")),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-ops-owner-a",
      "owner-a@opsa.example",
      empty_jar(),
    )
  let owner_a_hdr = [#("authorization", "Bearer " <> owner_a.access_token)]

  let #(allow_cc, _) =
    post_json(
      int_port,
      "/internal/mitama/access-check-clients",
      empty_jar(),
      op_hdr,
      json.object([
        #("client_id", json.string("cc-ops-read")),
        #("org_id", json.string("org-ops-a")),
      ]),
    )
  assert allow_cc.status == 200

  let #(prov_emp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-ops-a/employees",
      empty_jar(),
      owner_a_hdr,
      json.object([
        #("email", json.string("emp@opsa.example")),
        #("display_name", json.string("Emp Ops")),
        #("role", json.string("member")),
      ]),
    )
  assert prov_emp.status == 201
  let emp_sub = json_string_field(prov_emp.body, "subject")
  let _emp_login =
    full_browser_login(
      pub_port,
      mock,
      Some(json_string_field(prov_emp.body, "onboarding_ticket")),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-ops-emp",
      "emp@opsa.example",
      empty_jar(),
    )

  // Suspend emp via owner, emergency-suspend via operator, and suspend org-ops-b.
  let #(susp_emp, _) =
    post_json(
      pub_port,
      "/mitama/organizations/org-ops-a/employees/" <> emp_sub <> "/suspend",
      empty_jar(),
      owner_a_hdr,
      json.object([#("reason", json.string("leave"))]),
    )
  assert susp_emp.status == 200
  let #(op_susp_emp, _) =
    post_json(
      int_port,
      "/internal/mitama/accounts/" <> emp_sub <> "/suspend",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("security_hold"))]),
    )
  assert op_susp_emp.status == 200
  let #(susp_b, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations/org-ops-b/suspend",
      empty_jar(),
      op_hdr,
      json.object([#("reason", json.string("billing"))]),
    )
  assert susp_b.status == 200

  // Trigger check_access over public API.
  let cc_tok =
    client_credentials_token(pub_port, "cc-ops-read", cc_sec.raw_secret)
  let #(cc_resp, _) =
    post_json(
      pub_port,
      "/mitama/access/check",
      empty_jar(),
      [#("authorization", "Bearer " <> cc_tok)],
      json.object([
        #("subject", json.string(emp_sub)),
        #("org_id", json.string("org-ops-a")),
      ]),
    )
  assert cc_resp.status == 200

  // 4. GET /organizations with status filter & cursor pagination.
  let #(list_p1, _) =
    send_raw(
      int_port,
      Get,
      "/internal/mitama/organizations?limit=1",
      empty_jar(),
      op_hdr,
      "",
    )
  assert list_p1.status == 200
  let assert Ok(next_after) =
    json.parse(list_p1.body, {
      use na <- decode.field("next_after", decode.string)
      decode.success(na)
    })
  assert next_after == "org-ops-a"
  let #(list_p2, _) =
    send_raw(
      int_port,
      Get,
      "/internal/mitama/organizations?limit=1&after=" <> next_after,
      empty_jar(),
      op_hdr,
      "",
    )
  assert list_p2.status == 200
  assert string.contains(list_p2.body, "org-ops-b")
  let #(list_susp, _) =
    send_raw(
      int_port,
      Get,
      "/internal/mitama/organizations?status=suspended",
      empty_jar(),
      op_hdr,
      "",
    )
  assert list_susp.status == 200
  assert string.contains(list_susp.body, "org-ops-b")
  assert !string.contains(list_susp.body, "org-ops-a")

  // GET /organizations/:org_id includes access_check_clients and has_operator_hold.
  let #(org_det, _) =
    send_raw(
      int_port,
      Get,
      "/internal/mitama/organizations/org-ops-a",
      empty_jar(),
      op_hdr,
      "",
    )
  assert org_det.status == 200
  assert string.contains(
    org_det.body,
    "\"access_check_clients\":[\"cc-ops-read\"]",
  )
  assert string.contains(org_det.body, "\"has_operator_hold\":true")

  // GET /accounts/:subject includes is_operator_blocked=true on identities.
  let #(acc_det, _) =
    send_raw(
      int_port,
      Get,
      "/internal/mitama/accounts/" <> emp_sub,
      empty_jar(),
      op_hdr,
      "",
    )
  assert acc_det.status == 200
  assert string.contains(acc_det.body, "\"has_operator_suspension\":true")
  assert string.contains(acc_det.body, "\"is_operator_blocked\":true")
  assert string.contains(acc_det.body, "\"status\":\"suspended_both\"")

  // GET /audit-events returns real JSON object in "detail" and working next_before_id cursor.
  let #(ev1, _) =
    send_raw(
      int_port,
      Get,
      "/internal/mitama/audit-events?org_id=org-ops-a&limit=2",
      empty_jar(),
      op_hdr,
      "",
    )
  assert ev1.status == 200
  let assert Ok(#(ev1_count, next_before)) =
    json.parse(ev1.body, {
      let ev_decoder = {
        use id <- decode.field("id", decode.int)
        use _detail <- decode.field(
          "detail",
          decode.dict(decode.string, decode.dynamic),
        )
        decode.success(id)
      }
      use evs <- decode.field("events", decode.list(ev_decoder))
      use nb <- decode.field("next_before_id", decode.int)
      decode.success(#(list.length(evs), nb))
    })
  assert ev1_count == 2
  let #(ev2, _) =
    send_raw(
      int_port,
      Get,
      "/internal/mitama/audit-events?org_id=org-ops-a&limit=2&before_id="
        <> int.to_string(next_before),
      empty_jar(),
      op_hdr,
      "",
    )
  assert ev2.status == 200
  let assert Ok(ev2_ids) =
    json.parse(ev2.body, {
      let ev_decoder = {
        use id <- decode.field("id", decode.int)
        decode.success(id)
      }
      use evs <- decode.field("events", decode.list(ev_decoder))
      decode.success(evs)
    })
  assert ev2_ids != []
  assert list.all(ev2_ids, fn(id) { id < next_before })

  // 5. GET /metrics exposes mitama_* and yata_google_token_exchange_duration_ms_count.
  let #(metrics_resp, _) =
    send_raw(ops_port, Get, "/metrics", empty_jar(), [], "")
  assert metrics_resp.status == 200
  assert string.contains(
    metrics_resp.body,
    "mitama_login_resolutions_total{outcome=\"allowed\"}",
  )
  assert string.contains(
    metrics_resp.body,
    "mitama_deactivations_total{kind=\"account_suspend\",outcome=\"ok\"}",
  )
  assert string.contains(
    metrics_resp.body,
    "mitama_access_checks_total{outcome=\"denied\"}",
  )
  assert string.contains(
    metrics_resp.body,
    "yata_google_token_exchange_duration_ms_count ",
  )
  Nil
}

fn pk_cbor_uint(major: Int, n: Int) -> BitArray {
  let prefix = major * 32
  case n {
    _ if n < 24 -> {
      let b = prefix + n
      <<b:size(8)>>
    }
    _ if n < 256 -> {
      let b = prefix + 24
      <<b:size(8), n:size(8)>>
    }
    _ -> {
      let b = prefix + 25
      <<b:size(8), n:big-size(16)>>
    }
  }
}

fn pk_cbor_bstr(bytes: BitArray) -> BitArray {
  <<pk_cbor_uint(2, bit_array.byte_size(bytes)):bits, bytes:bits>>
}

fn pk_cbor_tstr(text: String) -> BitArray {
  let bytes = <<text:utf8>>
  <<pk_cbor_uint(3, bit_array.byte_size(bytes)):bits, bytes:bits>>
}

fn pk_encode_es256_cose(x: BitArray, y: BitArray) -> BitArray {
  <<
    0xA5,
    pk_cbor_uint(0, 1):bits,
    pk_cbor_uint(0, 2):bits,
    pk_cbor_uint(0, 3):bits,
    0x26,
    0x20,
    pk_cbor_uint(0, 1):bits,
    0x21,
    pk_cbor_bstr(x):bits,
    0x22,
    pk_cbor_bstr(y):bits,
  >>
}

fn pk_build_reg_json(
  challenge_id: String,
  challenge_b64: String,
  origin: String,
  rp_id: String,
  cred_raw: BitArray,
  cose_key: BitArray,
  sign_count: Int,
  label: String,
) -> json.Json {
  let rp_hash = crypto.hash(crypto.Sha256, <<rp_id:utf8>>)
  let aaguid = <<0:size(128)>>
  let cred_len = bit_array.byte_size(cred_raw)
  let auth_data = <<
    rp_hash:bits,
    0x45:size(8),
    sign_count:big-size(32),
    aaguid:bits,
    cred_len:big-size(16),
    cred_raw:bits,
    cose_key:bits,
  >>
  let att_obj = <<
    0xA3,
    pk_cbor_tstr("fmt"):bits,
    pk_cbor_tstr("none"):bits,
    pk_cbor_tstr("attStmt"):bits,
    0xA0,
    pk_cbor_tstr("authData"):bits,
    pk_cbor_bstr(auth_data):bits,
  >>
  let cd_json =
    json.object([
      #("type", json.string("webauthn.create")),
      #("challenge", json.string(challenge_b64)),
      #("origin", json.string(origin)),
    ])
    |> json.to_string
  let cred_b64 = b64url(cred_raw)
  json.object([
    #("challenge_id", json.string(challenge_id)),
    #("label", json.string(label)),
    #(
      "credential",
      json.object([
        #("id", json.string(cred_b64)),
        #("rawId", json.string(cred_b64)),
        #("type", json.string("public-key")),
        #(
          "response",
          json.object([
            #("attestationObject", json.string(b64url(att_obj))),
            #("clientDataJSON", json.string(b64url(<<cd_json:utf8>>))),
          ]),
        ),
      ]),
    ),
  ])
}

fn pk_build_assert_json(
  flow_id: String,
  attempt_id: String,
  challenge_b64: String,
  origin: String,
  rp_id: String,
  cred_b64: String,
  sign_count: Int,
  ec_priv: ec.PrivateKey,
) -> json.Json {
  let rp_hash = crypto.hash(crypto.Sha256, <<rp_id:utf8>>)
  let auth_data = <<rp_hash:bits, 0x05:size(8), sign_count:big-size(32)>>
  let cd_json =
    json.object([
      #("type", json.string("webauthn.get")),
      #("challenge", json.string(challenge_b64)),
      #("origin", json.string(origin)),
    ])
    |> json.to_string
  let cd_bytes = <<cd_json:utf8>>
  let cd_hash = crypto.hash(crypto.Sha256, cd_bytes)
  let sig = ecdsa.sign(ec_priv, <<auth_data:bits, cd_hash:bits>>, hash.Sha256)
  json.object([
    #("flow_id", json.string(flow_id)),
    #("attempt_id", json.string(attempt_id)),
    #(
      "credential",
      json.object([
        #("id", json.string(cred_b64)),
        #("rawId", json.string(cred_b64)),
        #("type", json.string("public-key")),
        #(
          "response",
          json.object([
            #("authenticatorData", json.string(b64url(auth_data))),
            #("clientDataJSON", json.string(b64url(cd_bytes))),
            #("signature", json.string(b64url(sig))),
          ]),
        ),
      ]),
    ),
  ])
}

pub fn passkey_registration_login_claims_and_unlink_e2e_test() {
  truncate_all_tables(test_database_url())
  let mock = mock_google.start(test_google_cid, now_unix_seconds)
  let #(running, pub_port, int_port, ops_port) = start_test_mikoshi(mock)
  use <- exception.defer(fn() { mikoshi_app.shutdown(running) })

  let kdeps = kukuri_app.deps(running.kukuri_app)
  let assert Ok(kid) = mikoshi_kernel.new_key_id("pk-e2e-k1")
  let assert Ok(Nil) = admin_service.init_signing_key(kdeps, kid)

  let op_hdr = [#("authorization", "Bearer " <> test_operator_token)]
  let #(c_org, _) =
    post_json(
      int_port,
      "/internal/mitama/organizations",
      empty_jar(),
      op_hdr,
      json.object([
        #("org_id", json.string("org-pk-e2e")),
        #("name", json.string("Passkey E2E Corp")),
        #("initial_owner_kind", json.string("managed")),
        #("owner_display_name", json.string("PK Owner")),
        #("owner_email", json.string("pk-owner@example.test")),
      ]),
    )
  assert c_org.status == 201
  let owner_ticket = json_string_field(c_org.body, "onboarding_ticket")

  // 1. Onboard owner via mock Google.
  let owner =
    full_browser_login(
      pub_port,
      mock,
      Some(owner_ticket),
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      "g-pk-owner",
      "pk-owner@example.test",
      empty_jar(),
    )
  let owner_hdr = [#("authorization", "Bearer " <> owner.access_token)]

  let id_dec = {
    use id <- decode.field("id", decode.int)
    use provider <- decode.field("provider", decode.string)
    use label <- decode.field("label", decode.optional(decode.string))
    use alg <- decode.field("algorithm", decode.optional(decode.string))
    use can_unlink <- decode.field("can_unlink", decode.bool)
    decode.success(#(id, provider, label, alg, can_unlink))
  }
  let me_dec = {
    use pk_enabled <- decode.field("passkey_enabled", decode.bool)
    use ids <- decode.field("identities", decode.list(id_dec))
    decode.success(#(pk_enabled, ids))
  }

  // 2. GET /mitama/me shows passkey_enabled=true and 1 Google identity (can_unlink=false).
  let #(me0, _) =
    send_raw(pub_port, Get, "/mitama/me", empty_jar(), owner_hdr, "")
  assert me0.status == 200
  let assert Ok(#(True, [#(google_id, "google", None, None, False)])) =
    json.parse(me0.body, me_dec)

  // 3. Register real ES256 Passkey via /mitama/me/passkeys/register/start & /finish.
  let #(reg_start, _) =
    post_json(
      pub_port,
      "/mitama/me/passkeys/register/start",
      empty_jar(),
      owner_hdr,
      json.object([]),
    )
  assert reg_start.status == 200
  let reg_cid = json_string_field(reg_start.body, "challenge_id")
  let assert Ok(reg_ch) =
    json.parse(
      reg_start.body,
      decode.at(["public_key", "challenge"], decode.string),
    )

  let #(ec_priv, ec_pub) = ec.generate_key_pair(ec.P256)
  let assert <<0x04, ec_x:bytes-size(32), ec_y:bytes-size(32)>> =
    ec.public_key_to_raw_point(ec_pub)
  let cred_raw = crypto.strong_random_bytes(24)
  let cred_b64 = b64url(cred_raw)
  let reg_body =
    pk_build_reg_json(
      reg_cid,
      reg_ch,
      test_issuer,
      "id.example.com",
      cred_raw,
      pk_encode_es256_cose(ec_x, ec_y),
      1,
      "E2E Touch ID",
    )
  let #(reg_fin, _) =
    post_json(
      pub_port,
      "/mitama/me/passkeys/register/finish",
      empty_jar(),
      owner_hdr,
      reg_body,
    )
  assert reg_fin.status == 201

  // 4. GET /mitama/me now has 2 identities (Google can_unlink=false, Passkey can_unlink=true).
  let #(me1, _) =
    send_raw(pub_port, Get, "/mitama/me", empty_jar(), owner_hdr, "")
  assert me1.status == 200
  let assert Ok(#(True, ids1)) = json.parse(me1.body, me_dec)
  assert list.length(ids1) == 2
  let assert Ok(#(pk_id, "passkey", Some("E2E Touch ID"), Some("ES256"), True)) =
    list.find(ids1, fn(x) { x.1 == "passkey" })

  // 5. Unlinking Google corporate email identity returns 409.
  let #(unlink_g, _) =
    post_json(
      pub_port,
      "/mitama/me/identities/" <> int.to_string(google_id) <> "/unlink",
      empty_jar(),
      owner_hdr,
      json.object([]),
    )
  assert unlink_g.status == 409

  // 6. Fresh OAuth PKCE flow completed purely via Passkey login.
  let #(verifier, challenge) = pkce_pair()
  let #(auth_r, pk_jar1) =
    start_authorize_flow(
      pub_port,
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      Some(test_mitama_aud),
      challenge,
      "st-pk-" <> b64url(crypto.strong_random_bytes(8)),
      empty_jar(),
    )
  assert auth_r.status == 303
  let flow_id = query_param(header_val(auth_r, "location"), "flow_id")
  let #(lctx, pk_jar2) =
    get_json(pub_port, "/login/context?flow_id=" <> flow_id, pk_jar1, [])
  assert lctx.status == 200
  assert json_bool_field(lctx.body, "passkey_enabled") == True

  let #(pk_start, pk_jar3) =
    post_json(
      pub_port,
      "/login/passkey/start",
      pk_jar2,
      [],
      json.object([#("flow_id", json.string(flow_id))]),
    )
  assert pk_start.status == 200
  let att_id = json_string_field(pk_start.body, "attempt_id")
  let assert Ok(login_ch) =
    json.parse(
      pk_start.body,
      decode.at(["public_key", "challenge"], decode.string),
    )
  let pk_fin_body =
    pk_build_assert_json(
      flow_id,
      att_id,
      login_ch,
      test_issuer,
      "id.example.com",
      cred_b64,
      2,
      ec_priv,
    )
  // Forged __Host-yata_login_<att_id> cookie returns 403 without clearing cookie or burning challenge.
  let forged_jar =
    dict.insert(
      pk_jar3,
      "__Host-yata_login_" <> att_id,
      att_id <> ".forged-secret-0123456789abcdef0123456789",
    )
  let #(forged_resp, _) =
    post_json(pub_port, "/login/passkey/finish", forged_jar, [], pk_fin_body)
  assert forged_resp.status == 403
  assert !clears_cookie(forged_resp, "__Host-yata_login_" <> att_id)

  let #(pk_fin, pk_jar4) =
    post_json(pub_port, "/login/passkey/finish", pk_jar3, [], pk_fin_body)
  assert pk_fin.status == 200
  assert clears_cookie(pk_fin, "__Host-yata_login_" <> att_id)
  let cb_loc = json_string_field(pk_fin.body, "redirect_to")
  let #(kcb_resp, pk_jar5) =
    send_raw(pub_port, Get, path_and_query_of(cb_loc), pk_jar4, [], "")
  assert kcb_resp.status == 303
  let after_cb = header_val(kcb_resp, "location")
  let rp_cb = case string.contains(after_cb, "/consent") {
    False -> after_cb
    True -> {
      let #(cont, _) =
        post_json(
          pub_port,
          "/oauth/consent/continue",
          pk_jar5,
          [],
          json.object([#("flow_id", json.string(flow_id))]),
        )
      assert cont.status == 200
      json_string_field(cont.body, "redirect_to")
    }
  }
  let code = query_param(rp_cb, "code")
  let tok_r =
    post_form(pub_port, "/oauth/token", [], [
      #("grant_type", "authorization_code"),
      #("client_id", test_portal_cid),
      #("code", code),
      #("redirect_uri", test_portal_redirect),
      #("code_verifier", verifier),
      #("resource", test_mitama_aud),
    ])
  assert tok_r.status == 200
  let id_tok = json_string_field(tok_r.body, "id_token")
  let assert [_, payload_b64, _] = string.split(id_tok, ".")
  let assert Ok(payload_bytes) = bit_array.base64_url_decode(payload_b64)
  let assert Ok(payload_str) = bit_array.to_string(payload_bytes)
  let assert Ok(#(acr, amr, email)) =
    json.parse(payload_str, {
      use c <- decode.field("acr", decode.string)
      use a <- decode.field("amr", decode.list(decode.string))
      use e <- decode.field("email", decode.string)
      decode.success(#(c, a, e))
    })
  assert acr == "urn:mikoshi:acr:passkey:uv"
  assert amr == ["pop", "hwk", "user"]
  assert email == "pk-owner@example.test"

  // 6b. Orphaned Passkey reconciliation deletes only stale unlinked rows.
  let sweep_pool = process.new_name("mikoshi_orphan_sweep_test")
  let assert Ok(sweep_cfg) = pog.url_config(sweep_pool, test_database_url())
  let assert Ok(sweep_started) = pog.start(pog.pool_size(sweep_cfg, 1))
  use <- exception.defer(fn() {
    process.unlink(sweep_started.pid)
    process.send_exit(sweep_started.pid)
  })
  let sconn = sweep_started.data
  let now_sec = now_unix_seconds()
  let assert Ok(now_ts) = mikoshi_kernel.timestamp_from_unix_seconds(now_sec)
  let dummy_spki = crypto.strong_random_bytes(64)
  let zero_aaguid = <<0:128>>

  // Age the actively linked credential oldest (created_at = 500) so batch_size = 1
  // must paginate past it via keyset cursor to reach orphan-stale-cred.
  let assert Ok(_) =
    pog.query(
      "UPDATE yata_passkey_credentials SET created_at = 500, last_used_at = 500 WHERE credential_id = $1",
    )
    |> pog.parameter(pog.text(cred_b64))
    |> pog.execute(sconn)
  // Insert one stale orphan (should be deleted) and one recent orphan (within grace window).
  let assert Ok(_) =
    pog.query(
      "INSERT INTO yata_passkey_credentials (credential_id, cose_alg, public_key_spki, sign_count, aaguid, label, created_at, last_used_at) VALUES ($1, -7, $2, 0, $3, 'orphan', $4, $4)",
    )
    |> pog.parameter(pog.text("orphan-stale-cred"))
    |> pog.parameter(pog.bytea(dummy_spki))
    |> pog.parameter(pog.bytea(zero_aaguid))
    |> pog.parameter(pog.int(1000))
    |> pog.execute(sconn)
  let assert Ok(_) =
    pog.query(
      "INSERT INTO yata_passkey_credentials (credential_id, cose_alg, public_key_spki, sign_count, aaguid, label, created_at, last_used_at) VALUES ($1, -7, $2, 0, $3, 'orphan', $4, $4)",
    )
    |> pog.parameter(pog.text("orphan-recent-cred"))
    |> pog.parameter(pog.bytea(dummy_spki))
    |> pog.parameter(pog.bytea(zero_aaguid))
    |> pog.parameter(pog.int(now_sec - 10))
    |> pog.execute(sconn)

  let assert Ok(1) =
    mikoshi_app.reconcile_orphaned_passkeys_with_limits(sconn, now_ts, 1, 10)
  let cid_dec = {
    use cid <- decode.field(0, decode.string)
    decode.success(cid)
  }
  let assert Ok(remaining) =
    pog.query(
      "SELECT credential_id FROM yata_passkey_credentials ORDER BY credential_id ASC",
    )
    |> pog.returning(cid_dec)
    |> pog.execute(sconn)
  assert !list.contains(remaining.rows, "orphan-stale-cred")
  assert list.contains(remaining.rows, "orphan-recent-cred")
  assert list.contains(remaining.rows, cred_b64)

  // 7. Unlink Passkey succeeds (200) and deletes the yata_passkey_credentials row.
  let #(unlink_pk, _) =
    post_json(
      pub_port,
      "/mitama/me/identities/" <> int.to_string(pk_id) <> "/unlink",
      empty_jar(),
      owner_hdr,
      json.object([]),
    )
  assert unlink_pk.status == 200
  let assert Ok(after_unlink) =
    pog.query(
      "SELECT credential_id FROM yata_passkey_credentials WHERE credential_id = $1",
    )
    |> pog.parameter(pog.text(cred_b64))
    |> pog.returning(cid_dec)
    |> pog.execute(sconn)
  assert after_unlink.rows == []

  // 8. Subsequent Passkey login with unlinked credential is rejected (401/403).
  let #(auth_r2, jar2_1) =
    start_authorize_flow(
      pub_port,
      test_portal_cid,
      test_portal_redirect,
      None,
      "openid profile email mitama:portal",
      Some(test_mitama_aud),
      challenge,
      "st-pk2-" <> b64url(crypto.strong_random_bytes(8)),
      empty_jar(),
    )
  let flow_id2 = query_param(header_val(auth_r2, "location"), "flow_id")
  let #(pk_start2, jar2_2) =
    post_json(
      pub_port,
      "/login/passkey/start",
      jar2_1,
      [],
      json.object([#("flow_id", json.string(flow_id2))]),
    )
  assert pk_start2.status == 200
  let att_id2 = json_string_field(pk_start2.body, "attempt_id")
  let assert Ok(login_ch2) =
    json.parse(
      pk_start2.body,
      decode.at(["public_key", "challenge"], decode.string),
    )
  let #(pk_fin2, _) =
    post_json(
      pub_port,
      "/login/passkey/finish",
      jar2_2,
      [],
      pk_build_assert_json(
        flow_id2,
        att_id2,
        login_ch2,
        test_issuer,
        "id.example.com",
        cred_b64,
        3,
        ec_priv,
      ),
    )
  assert pk_fin2.status == 401 || pk_fin2.status == 403
  assert !string.contains(pk_fin2.body, "verifier")

  // 9. /metrics exposes yata_passkey_* series.
  let #(metrics_resp, _) =
    send_raw(ops_port, Get, "/metrics", empty_jar(), [], "")
  assert metrics_resp.status == 200
  assert string.contains(
    metrics_resp.body,
    "yata_passkey_registrations_total{outcome=\"ok\"} 1",
  )
  assert string.contains(
    metrics_resp.body,
    "yata_passkey_assertions_total{outcome=\"ok\"} 1",
  )
}
