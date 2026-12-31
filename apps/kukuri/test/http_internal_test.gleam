import gleam/bit_array
import gleam/dict
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/http.{type Method, Get, Post}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/json.{type Json}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam/uri
import kagura
import kagura/backend
import kagura/notifier
import kukuri/crypto/adapter
import kukuri/http/internal as http_internal
import kukuri/http/public as http_public
import kukuri/memory/fake_clock
import kukuri/memory/store as memory_store
import kukuri/port/authn
import kukuri/port/bcl_topic
import kukuri/port/crypto as port_crypto
import kukuri/port/id_token_claims
import kukuri/port/store
import kukuri/usecase/types
import kukuri_grant/claims
import kukuri_session
import mikoshi_contracts
import mikoshi_kernel
import mikoshi_kernel/credential

const admin_token = "admin-bearer-token-0123456789abcdef-aaaa"

const login_token = "login-bearer-token-0123456789abcdef-bbbb"

const both_token = "both-bearer-token-0123456789abcdef-ccccc"

const pkce_verifier = "internal-http-e2e-pkce-verifier-0123456789abcdef"

fn iss_uri(raw: String) -> mikoshi_kernel.IssuerUri {
  let assert Ok(u) = mikoshi_kernel.new_issuer_uri(raw)
  u
}

fn ts(seconds: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(seconds)
  t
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

fn bearer(token: String) -> String {
  "Bearer " <> token
}

fn default_internal_cfg(
  issuer: mikoshi_kernel.IssuerUri,
  mode: http_internal.LoginSubmissionMode,
) -> http_internal.InternalConfig {
  let assert Ok(cfg) =
    http_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: mode,
      credentials: [
        http_internal.BearerCredential(token: admin_token, scopes: [
          http_internal.AdminControlScope,
        ]),
        http_internal.BearerCredential(token: login_token, scopes: [
          http_internal.LoginCompletionScope,
        ]),
        http_internal.BearerCredential(token: both_token, scopes: [
          http_internal.AdminControlScope,
          http_internal.LoginCompletionScope,
        ]),
      ],
    )
  cfg
}

fn default_public_cfg(
  issuer: mikoshi_kernel.IssuerUri,
) -> http_public.PublicConfig {
  let raw = mikoshi_kernel.issuer_uri_to_string(issuer)
  let base = case string.ends_with(raw, "/") {
    True -> string.drop_end(raw, 1)
    False -> raw
  }
  let assert Ok(cfg) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://login.example.com/sign-in",
      consent_ui_url: base <> "/consent",
    )
  cfg
}

fn make_env(
  issuer_str: String,
  mode: http_internal.LoginSubmissionMode,
) -> #(
  types.Deps,
  fake_clock.FakeClock,
  http_internal.InternalConfig,
  http_public.PublicConfig,
) {
  let issuer = iss_uri(issuer_str)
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
      key_protector: kp,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      authn: authn.trusted_in_process_authn(),
    )
  #(deps, clock, default_internal_cfg(issuer, mode), default_public_cfg(issuer))
}

fn req_get(
  path: String,
  query: Option(String),
  token: Option(String),
) -> Request(String) {
  let base =
    request.new()
    |> request.set_method(Get)
    |> request.set_scheme(http.Https)
    |> request.set_host("id.example.com")
    |> request.set_path(path)
    |> fn(r) { request.Request(..r, query: query) }
  case token {
    Some(t) -> request.set_header(base, "authorization", bearer(t))
    None -> base
  }
}

fn req_post_json(
  path: String,
  body: Json,
  token: Option(String),
) -> Request(String) {
  let base =
    request.new()
    |> request.set_method(Post)
    |> request.set_scheme(http.Https)
    |> request.set_host("id.example.com")
    |> request.set_path(path)
    |> request.set_header("content-type", "application/json")
    |> request.set_body(json.to_string(body))
  case token {
    Some(t) -> request.set_header(base, "authorization", bearer(t))
    None -> base
  }
}

fn req_post_raw(
  path: String,
  raw_body: String,
  content_type: Option(String),
  token: Option(String),
) -> Request(String) {
  let base =
    request.new()
    |> request.set_method(Post)
    |> request.set_scheme(http.Https)
    |> request.set_host("id.example.com")
    |> request.set_path(path)
    |> request.set_body(raw_body)
  let with_ct = case content_type {
    Some(ct) -> request.set_header(base, "content-type", ct)
    None -> base
  }
  case token {
    Some(t) -> request.set_header(with_ct, "authorization", bearer(t))
    None -> with_ct
  }
}

fn pub_post_form(
  path: String,
  pairs: List(#(String, String)),
) -> Request(String) {
  request.new()
  |> request.set_method(Post)
  |> request.set_scheme(http.Https)
  |> request.set_host("id.example.com")
  |> request.set_path(path)
  |> request.set_header("content-type", "application/x-www-form-urlencoded")
  |> request.set_body(uri.query_to_string(pairs))
}

fn assert_internal_headers(resp: Response(String)) -> Nil {
  assert response.get_header(resp, "x-content-type-options") == Ok("nosniff")
  assert response.get_header(resp, "referrer-policy") == Ok("no-referrer")
  assert response.get_header(resp, "x-frame-options") == Ok("DENY")
  assert response.get_header(resp, "cache-control") == Ok("no-store")
  assert response.get_header(resp, "pragma") == Ok("no-cache")
}

fn json_string_field(raw: String, field: String) -> String {
  let assert Ok(val) = json.parse(raw, decode.at([field], decode.string))
  val
}

fn json_int_field(raw: String, field: String) -> Int {
  let assert Ok(val) = json.parse(raw, decode.at([field], decode.int))
  val
}

fn json_path_string(raw: String, path: List(String)) -> String {
  let assert Ok(val) = json.parse(raw, decode.at(path, decode.string))
  val
}

fn json_path_bool(raw: String, path: List(String)) -> Bool {
  let assert Ok(val) = json.parse(raw, decode.at(path, decode.bool))
  val
}

fn json_path_optional_string(
  raw: String,
  path: List(String),
) -> Option(String) {
  let assert Ok(val) =
    json.parse(raw, decode.at(path, decode.optional(decode.string)))
  val
}

fn extract_cookie_pair(resp: Response(String), name: String) -> String {
  let assert Ok(line) =
    resp.headers
    |> list.filter_map(fn(h) {
      case string.lowercase(h.0) == "set-cookie" {
        True -> Ok(h.1)
        False -> Error(Nil)
      }
    })
    |> list.find(fn(line) { string.starts_with(line, name <> "=") })
  let assert Ok(#(pair, _)) = string.split_once(line, ";")
  pair
}

fn parse_location_uri(resp: Response(String)) -> uri.Uri {
  let assert Ok(loc) = response.get_header(resp, "location")
  let assert Ok(parsed) = uri.parse(loc)
  parsed
}

fn query_param(u: uri.Uri, key: String) -> String {
  let assert Some(q) = u.query
  let assert Ok(pairs) = uri.parse_query(q)
  let assert Ok(v) = list.key_find(pairs, key)
  v
}

fn decode_jwt_payload(jwt: String) -> DictStringDynamic {
  let parts = string.split(jwt, ".")
  let assert [_, payload_b64, _] = parts
  let assert Ok(bytes) = adapter.base64url_decode(payload_b64)
  let assert Ok(payload_str) = bit_array.to_string(bytes)
  let assert Ok(obj) =
    json.parse(payload_str, decode.dict(decode.string, decode.dynamic))
  obj
}

type DictStringDynamic =
  dict.Dict(String, Dynamic)

fn start_code_flow_with_public(
  deps: types.Deps,
  pub_cfg: http_public.PublicConfig,
  client_id: String,
  secret: String,
  scope_str: String,
  resource_str: String,
) -> #(String, String) {
  let par_resp =
    http_public.handle(
      deps,
      pub_cfg,
      pub_post_form("/oauth/par", [
        #("response_type", "code"),
        #("redirect_uri", "https://app.example.com/cb"),
        #("scope", scope_str),
        #("resource", resource_str),
        #("state", "st-internal-1"),
        #("nonce", "nc-internal-1"),
        #("code_challenge", pkce_challenge(pkce_verifier)),
        #("code_challenge_method", "S256"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header(client_id, secret),
        ),
    )
  assert par_resp.status == 201
  let request_uri = json_string_field(par_resp.body, "request_uri")

  let auth_resp =
    http_public.handle(
      deps,
      pub_cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("client_id", client_id),
            #("request_uri", request_uri),
          ]),
        ),
        None,
      ),
    )
  assert auth_resp.status == 303
  let login_uri = parse_location_uri(auth_resp)
  let flow_id = query_param(login_uri, "flow_id")
  let assert Ok(flow_id_val) = mikoshi_kernel.new_auth_flow_id(flow_id)
  let assert Ok(fc_name) = credential.flow_browser_cookie_name(flow_id_val)
  let flow_cookie = extract_cookie_pair(auth_resp, fc_name)
  #(flow_id, flow_cookie)
}

fn finish_consent_and_exchange(
  deps: types.Deps,
  pub_cfg: http_public.PublicConfig,
  client_id: String,
  secret: String,
  flow_id: String,
  flow_cookie: String,
  login_verifier: String,
) -> #(String, String, String, String) {
  let cb_resp =
    http_public.handle(
      deps,
      pub_cfg,
      req_get(
        "/oauth/login/callback",
        Some(uri.query_to_string([#("verifier", login_verifier)])),
        None,
      )
        |> request.set_header("cookie", flow_cookie),
    )
  assert cb_resp.status == 303
  let session_cookie =
    extract_cookie_pair(cb_resp, credential.session_cookie_name)
  let consent_loc = parse_location_uri(cb_resp)
  assert consent_loc.path == "/consent"
  let assert Some(frag) = consent_loc.fragment
  let assert Ok(frag_params) = uri.parse_query(frag)
  let assert Ok(csrf) = list.key_find(frag_params, "csrf_token")

  let approve_resp =
    http_public.handle(
      deps,
      pub_cfg,
      req_post_json(
        "/oauth/consent/approve",
        json.object([
          #("flow_id", json.string(flow_id)),
          #("csrf_token", json.string(csrf)),
        ]),
        None,
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("sec-fetch-site", "same-origin")
        |> request.set_header("cookie", flow_cookie <> "; " <> session_cookie),
    )
  assert approve_resp.status == 200
  let assert Ok(rp_uri) =
    uri.parse(json_string_field(approve_resp.body, "redirect_to"))
  let code = query_param(rp_uri, "code")

  let tok_resp =
    http_public.handle(
      deps,
      pub_cfg,
      pub_post_form("/oauth/token", [
        #("grant_type", "authorization_code"),
        #("code", code),
        #("redirect_uri", "https://app.example.com/cb"),
        #("code_verifier", pkce_verifier),
        #("resource", "https://api-a.example.com"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header(client_id, secret),
        ),
    )
  assert tok_resp.status == 200
  let id_token = json_string_field(tok_resp.body, "id_token")
  let access_token = json_string_field(tok_resp.body, "access_token")
  let refresh_token = json_string_field(tok_resp.body, "refresh_token")
  #(id_token, access_token, refresh_token, session_cookie)
}

fn count_subject_messages(subj: process.Subject(a), acc: Int) -> Int {
  case process.receive(subj, within: 0) {
    Ok(_) -> count_subject_messages(subj, acc + 1)
    Error(Nil) -> acc
  }
}

// ---------------------------------------------------------------------------
// Configuration & Issuer Guards
// ---------------------------------------------------------------------------

pub fn internal_config_validation_and_issuer_guard_test() {
  let issuer = iss_uri("https://id.example.com")
  let other_issuer = iss_uri("https://other.example.com")

  assert http_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      credentials: [],
    )
    == Error(http_internal.EmptyCredentials)

  assert http_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      credentials: [
        http_internal.BearerCredential(token: "too-short", scopes: [
          http_internal.AdminControlScope,
        ]),
      ],
    )
    == Error(http_internal.InvalidBearerToken)

  assert http_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      credentials: [
        http_internal.BearerCredential(
          token: "has space inside token 0123456789abcdef",
          scopes: [http_internal.AdminControlScope],
        ),
      ],
    )
    == Error(http_internal.InvalidBearerToken)

  assert http_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      credentials: [
        http_internal.BearerCredential(
          token: "has\u{0000}nul-inside-token-0123456789abcdef",
          scopes: [http_internal.AdminControlScope],
        ),
      ],
    )
    == Error(http_internal.InvalidBearerToken)

  assert http_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      credentials: [
        http_internal.BearerCredential(token: string.repeat("a", 257), scopes: [
          http_internal.AdminControlScope,
        ]),
      ],
    )
    == Error(http_internal.InvalidBearerToken)

  assert http_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      credentials: [
        http_internal.BearerCredential(token: admin_token, scopes: []),
      ],
    )
    == Error(http_internal.EmptyCredentialScopes)

  assert http_internal.new_bearer_config(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      credentials: [
        http_internal.BearerCredential(token: admin_token, scopes: [
          http_internal.AdminControlScope,
        ]),
        http_internal.BearerCredential(token: admin_token, scopes: [
          http_internal.LoginCompletionScope,
        ]),
      ],
    )
    == Error(http_internal.DuplicateBearerToken)

  assert http_internal.new_bearer_config_with_limits(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      credentials: [
        http_internal.BearerCredential(token: admin_token, scopes: [
          http_internal.AdminControlScope,
        ]),
      ],
      max_body_bytes: 255,
    )
    == Error(http_internal.InvalidMaxBodyBytes(255))

  assert http_internal.new_bearer_config_with_limits(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      credentials: [
        http_internal.BearerCredential(token: admin_token, scopes: [
          http_internal.AdminControlScope,
        ]),
      ],
      max_body_bytes: 65_537,
    )
    == Error(http_internal.InvalidMaxBodyBytes(65_537))

  assert http_internal.new_config_with_authenticator(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      max_body_bytes: 100,
      authenticate: fn(_, _) { Ok([http_internal.AdminControlScope]) },
    )
    == Error(http_internal.InvalidMaxBodyBytes(100))

  // Mismatched issuer must fail closed with 500 server_error
  let #(deps, _, _, _) =
    make_env("https://id.example.com", http_internal.TrustedDirectOnly)
  let wrong_cfg =
    default_internal_cfg(other_issuer, http_internal.TrustedDirectOnly)
  let mismatch_resp =
    http_internal.handle(
      deps,
      wrong_cfg,
      req_get("/internal/keyring", None, Some(admin_token)),
    )
  assert mismatch_resp.status == 500
  assert json_string_field(mismatch_resp.body, "error") == "server_error"
  assert_internal_headers(mismatch_resp)
}

pub fn internal_path_prefix_routing_test() {
  let #(deps, _, int_cfg, _) =
    make_env("https://id.example.com/tenant1", http_internal.TrustedDirectOnly)

  // Missing prefix -> 404
  let unprefixed =
    http_internal.handle(
      deps,
      int_cfg,
      req_get("/internal/keyring", None, Some(admin_token)),
    )
  assert unprefixed.status == 404
  assert_internal_headers(unprefixed)

  // With tenant prefix -> reaches handler (201)
  let init_resp =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/tenant1/internal/keyring/init",
        json.object([#("key_id", json.string("tenant1-k1"))]),
        Some(admin_token),
      ),
    )
  assert init_resp.status == 201
  assert_internal_headers(init_resp)

  let get_resp =
    http_internal.handle(
      deps,
      int_cfg,
      req_get("/tenant1/internal/keyring", None, Some(admin_token)),
    )
  assert get_resp.status == 200
  assert json_string_field(get_resp.body, "active_signing_key_id")
    == "tenant1-k1"
  assert_internal_headers(get_resp)

  // Unprefixed login lifecycle route with login_token -> 403 insufficient_scope (not_found_or_forbidden).
  let unprefixed_login =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/login/extend",
        json.object([#("flow_id", json.string("flow-missing"))]),
        Some(login_token),
      ),
    )
  assert unprefixed_login.status == 403
  assert json_string_field(unprefixed_login.body, "error")
    == "insufficient_scope"
  assert_internal_headers(unprefixed_login)

  // Prefixed login lifecycle routes reach handler (404 missing flow).
  list.each(
    ["/tenant1/internal/login/extend", "/tenant1/internal/login/cancel"],
    fn(path) {
      let resp =
        http_internal.handle(
          deps,
          int_cfg,
          req_post_json(
            path,
            json.object([#("flow_id", json.string("flow-missing"))]),
            Some(login_token),
          ),
        )
      assert resp.status == 404
      assert json_string_field(resp.body, "error") == "invalid_request"
      assert json_string_field(resp.body, "error_description")
        == "resource not found"
      assert_internal_headers(resp)
    },
  )
}

// ---------------------------------------------------------------------------
// Auth, Constant-Work Dummy Compares, Scope Separation & Precedence
// ---------------------------------------------------------------------------

pub fn internal_auth_dummy_work_scopes_and_precedence_test() {
  let issuer = iss_uri("https://id.example.com")
  let clock = fake_clock.new(ts(1_700_000_000))
  let base_crypto = adapter.default_crypto()
  let hash_calls = process.new_subject()
  let eq_calls = process.new_subject()
  let spy_crypto =
    port_crypto.Crypto(
      ..base_crypto,
      sha256_hash: fn(bytes) {
        process.send(hash_calls, Nil)
        base_crypto.sha256_hash(bytes)
      },
      hash_equal: fn(a, b) {
        process.send(eq_calls, Nil)
        base_crypto.hash_equal(a, b)
      },
    )
  let assert Ok(kp) =
    adapter.jwe_aes256_gcm_key_protector(base_crypto.random_bytes(32))
  let s = memory_store.new_store()
  let assert Ok(deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: spy_crypto,
      key_protector: kp,
    )
  let assert Ok(int_cfg) =
    http_internal.new_bearer_config_with_limits(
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
      max_body_bytes: 256,
    )

  // Helper verifying every 401 path performs constant-work sha256 + hash_equal
  let check_401 = fn(req: Request(String)) {
    let resp = http_internal.handle(deps, int_cfg, req)
    assert resp.status == 401
    assert json_string_field(resp.body, "error") == "unauthorized"
    assert response.get_header(resp, "www-authenticate")
      == Ok("Bearer realm=\"kukuri-internal\"")
    assert_internal_headers(resp)
    let hashes = count_subject_messages(hash_calls, 0)
    let eqs = count_subject_messages(eq_calls, 0)
    assert hashes == 3
    assert eqs == 2
  }

  // Missing header
  check_401(req_get("/internal/keyring", None, None))
  // Malformed scheme
  check_401(
    req_get("/internal/keyring", None, None)
    |> request.set_header("authorization", "Basic abc"),
  )
  // Extra spaces between Bearer and token
  check_401(
    req_get("/internal/keyring", None, None)
    |> request.set_header("authorization", "Bearer   " <> admin_token),
  )
  // Duplicate authorization header
  check_401(
    req_get("/internal/keyring", None, Some(admin_token))
    |> request.prepend_header("authorization", bearer(admin_token)),
  )
  // Wrong token
  check_401(req_get(
    "/internal/keyring",
    None,
    Some("wrong-bearer-token-0123456789abcdef-zzzz"),
  ))
  // Oversized presented bearer token (> 512 bytes)
  check_401(req_get("/internal/keyring", None, Some(string.repeat("x", 513))))
  // Oversized Authorization header (> 1024 bytes)
  check_401(
    req_get("/internal/keyring", None, None)
    |> request.set_header(
      "authorization",
      "Bearer " <> string.repeat(" ", 1025) <> admin_token,
    ),
  )
  // Unauthenticated wrong-method and unknown path MUST return 401 (with dummy work)
  check_401(req_get("/internal/keyring/init", None, None))
  check_401(req_get("/internal/does-not-exist", None, None))

  // Auth runs BEFORE 413 oversized body and 400 JSON parsing / RSA keygen
  let unauth_huge =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_raw(
        "/internal/keyring/init",
        string.repeat("z", 1024),
        Some("text/plain"),
        None,
      ),
    )
  assert unauth_huge.status == 401
  let _ = count_subject_messages(hash_calls, 0)
  let _ = count_subject_messages(eq_calls, 0)

  // Keyring still empty (no side effect / RSA keygen ran)
  let keyring_after_unauth =
    http_internal.handle(
      deps,
      int_cfg,
      req_get("/internal/keyring", None, Some(admin_token)),
    )
  assert keyring_after_unauth.status == 404

  // Scope separation: LoginCompletionScope cannot access admin endpoints (403),
  // wrong-method on admin routes (403, not 405), or unknown paths (403, not 404).
  let cross_admin_method =
    http_internal.handle(
      deps,
      int_cfg,
      req_get("/internal/keyring/init", None, Some(login_token)),
    )
  assert cross_admin_method.status == 403
  assert json_string_field(cross_admin_method.body, "error")
    == "insufficient_scope"
  assert_internal_headers(cross_admin_method)

  let cross_unknown =
    http_internal.handle(
      deps,
      int_cfg,
      req_get("/internal/does-not-exist", None, Some(login_token)),
    )
  assert cross_unknown.status == 403
  assert json_string_field(cross_unknown.body, "error") == "insufficient_scope"
  assert_internal_headers(cross_unknown)

  // Full 20-route 401 (unauthenticated) & 403 (wrong-scope) matrix
  let all_routes: List(#(String, Method, String)) = [
    #("/internal/login/complete", Post, admin_token),
    #("/internal/login/extend", Post, admin_token),
    #("/internal/login/cancel", Post, admin_token),
    #("/internal/keyring", Get, login_token),
    #("/internal/keyring/init", Post, login_token),
    #("/internal/keyring/keys", Post, login_token),
    #("/internal/keyring/promote", Post, login_token),
    #("/internal/keyring/retire", Post, login_token),
    #("/internal/keyring/revoke", Post, login_token),
    #("/internal/clients", Get, login_token),
    #("/internal/clients/public", Post, login_token),
    #("/internal/clients/confidential", Post, login_token),
    #("/internal/clients/metadata", Post, login_token),
    #("/internal/clients/secrets/rotate", Post, login_token),
    #("/internal/clients/secrets/replace", Post, login_token),
    #("/internal/clients/secrets/complete", Post, login_token),
    #("/internal/clients/secrets/cancel", Post, login_token),
    #("/internal/sessions/terminate", Post, login_token),
    #("/internal/consents/revoke", Post, login_token),
    #("/internal/subjects/withdraw", Post, login_token),
  ]
  assert list.length(all_routes) == 20
  list.each(all_routes, fn(route) {
    let #(path, method, wrong_scope_tok) = route
    let mk_req = fn(tok: Option(String)) {
      let r =
        request.new()
        |> request.set_method(method)
        |> request.set_scheme(http.Https)
        |> request.set_host("id.example.com")
        |> request.set_path(path)
      case tok {
        Some(t) -> request.set_header(r, "authorization", bearer(t))
        None -> r
      }
    }
    let resp_401 = http_internal.handle(deps, int_cfg, mk_req(None))
    assert resp_401.status == 401
    assert json_string_field(resp_401.body, "error") == "unauthorized"
    assert response.get_header(resp_401, "www-authenticate")
      == Ok("Bearer realm=\"kukuri-internal\"")
    assert_internal_headers(resp_401)
    let _ = count_subject_messages(hash_calls, 0)
    let _ = count_subject_messages(eq_calls, 0)

    let resp_403 =
      http_internal.handle(deps, int_cfg, mk_req(Some(wrong_scope_tok)))
    assert resp_403.status == 403
    assert json_string_field(resp_403.body, "error") == "insufficient_scope"
    assert response.get_header(resp_403, "www-authenticate")
      == Ok("Bearer realm=\"kukuri-internal\", error=\"insufficient_scope\"")
    assert_internal_headers(resp_403)
    let _ = count_subject_messages(hash_calls, 0)
    let _ = count_subject_messages(eq_calls, 0)
  })

  // Custom authenticator adapter (e.g. mTLS identity)
  let assert Ok(custom_cfg) =
    http_internal.new_config_with_authenticator(
      issuer: issuer,
      login_submission_mode: http_internal.TrustedDirectOnly,
      max_body_bytes: 512,
      authenticate: fn(_, req) {
        case request.get_header(req, "x-mtls-role") {
          Ok("admin") -> Ok([http_internal.AdminControlScope])
          Ok("reader") -> Error(http_internal.InsufficientScope)
          Ok("bad") -> Error(http_internal.InvalidCredentials)
          _ -> Error(http_internal.MissingCredentials)
        }
      },
    )
  assert http_internal.handle(
      deps,
      custom_cfg,
      req_get("/internal/keyring", None, None),
    ).status
    == 401
  assert http_internal.handle(
      deps,
      custom_cfg,
      req_get("/internal/keyring", None, None)
        |> request.set_header("x-mtls-role", "bad"),
    ).status
    == 401
  assert http_internal.handle(
      deps,
      custom_cfg,
      req_get("/internal/keyring", None, None)
        |> request.set_header("x-mtls-role", "reader"),
    ).status
    == 403
  assert http_internal.handle(
      deps,
      custom_cfg,
      req_get("/internal/keyring", None, None)
        |> request.set_header("x-mtls-role", "admin"),
    ).status
    == 404
}

// ---------------------------------------------------------------------------
// Cross-Adapter E2E: Keyring, Clients, Secrets, Login, Consent, Tokens, Revoke
// ---------------------------------------------------------------------------

pub fn internal_and_public_full_lifecycle_e2e_test() {
  let #(deps, clock, int_cfg, pub_cfg) =
    make_env("https://id.example.com", http_internal.TrustedDirectOnly)

  // 1. Keyring lifecycle via internal HTTP + JWKS verification via public HTTP
  assert http_internal.handle(
      deps,
      int_cfg,
      req_get("/internal/keyring", None, Some(admin_token)),
    ).status
    == 404

  let init_k1 =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/init",
        json.object([#("key_id", json.string("k1"))]),
        Some(admin_token),
      ),
    )
  assert init_k1.status == 201
  assert json_string_field(init_k1.body, "status") == "active_signing"
  assert_internal_headers(init_k1)

  // Duplicate init -> 409
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/init",
        json.object([#("key_id", json.string("k2"))]),
        Some(admin_token),
      ),
    ).status
    == 409

  let add_k2 =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/keys",
        json.object([#("key_id", json.string("k2"))]),
        Some(admin_token),
      ),
    )
  assert add_k2.status == 201
  assert json_string_field(add_k2.body, "status") == "publish_only"

  // Duplicate key -> 409
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/keys",
        json.object([#("key_id", json.string("k2"))]),
        Some(admin_token),
      ),
    ).status
    == 409

  // Premature promotion before min_key_publish_seconds elapses -> 409
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/promote",
        json.object([#("key_id", json.string("k2"))]),
        Some(admin_token),
      ),
    ).status
    == 409

  let _ = fake_clock.advance_seconds(clock, 10)
  let promote_k2 =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/promote",
        json.object([#("key_id", json.string("k2"))]),
        Some(admin_token),
      ),
    )
  assert promote_k2.status == 200
  assert json_string_field(promote_k2.body, "status") == "active_signing"

  let retire_k1 =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/retire",
        json.object([
          #("key_id", json.string("k1")),
          #("retain_until", json.int(1_700_010_000)),
        ]),
        Some(admin_token),
      ),
    )
  assert retire_k1.status == 200
  assert json_string_field(retire_k1.body, "status") == "retired"

  let revoke_k1 =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/revoke",
        json.object([
          #("key_id", json.string("k1")),
          #("reason", json.string("planned key drill")),
        ]),
        Some(admin_token),
      ),
    )
  assert revoke_k1.status == 200
  assert json_string_field(revoke_k1.body, "status") == "revoked_compromised"

  let kr_status =
    http_internal.handle(
      deps,
      int_cfg,
      req_get("/internal/keyring", None, Some(admin_token)),
    )
  assert kr_status.status == 200
  assert json_string_field(kr_status.body, "active_signing_key_id") == "k2"
  assert string.contains(kr_status.body, "planned key drill")

  // Public JWKS shows k2 only (revoked k1 removed)
  let jwks_resp =
    http_public.handle(
      deps,
      pub_cfg,
      req_get("/.well-known/jwks.json", None, None),
    )
  assert jwks_resp.status == 200
  assert string.contains(jwks_resp.body, "\"kid\":\"k2\"")
  assert !string.contains(jwks_resp.body, "\"kid\":\"k1\"")

  // 2. Client lifecycle: public URL-like client_id + confidential client
  let url_client_id = "https://client.example.com/app"
  let reg_pub =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/public",
        json.object([
          #("client_id", json.string(url_client_id)),
          #(
            "redirect_uris",
            json.array(["https://client.example.com/cb"], json.string),
          ),
          #("allowed_scopes", json.array(["openid", "profile"], json.string)),
        ]),
        Some(admin_token),
      ),
    )
  assert reg_pub.status == 201
  assert json_path_string(reg_pub.body, ["client", "client_id"])
    == url_client_id
  assert json_path_string(reg_pub.body, ["client", "client_kind"]) == "public"

  let get_pub =
    http_internal.handle(
      deps,
      int_cfg,
      req_get(
        "/internal/clients",
        Some(uri.query_to_string([#("client_id", url_client_id)])),
        Some(admin_token),
      ),
    )
  assert get_pub.status == 200
  assert json_path_string(get_pub.body, ["client", "client_id"])
    == url_client_id

  // Confidential client registration & rotation warning toggle
  let reg_conf =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/confidential",
        json.object([
          #("client_id", json.string("conf-app")),
          #(
            "redirect_uris",
            json.array(["https://app.example.com/cb"], json.string),
          ),
          #(
            "allowed_scopes",
            json.array(
              [
                "openid", "profile", "email", "address", "items:read",
                "offline_access",
              ],
              json.string,
            ),
          ),
          #(
            "allowed_resources",
            json.array(["https://api-a.example.com"], json.string),
          ),
          #(
            "backchannel_logout_uri",
            json.string("https://app.example.com/bcl"),
          ),
          #("initial_secret_id", json.string("s1")),
        ]),
        Some(admin_token),
      ),
    )
  assert reg_conf.status == 201
  let s1_raw =
    json_path_string(reg_conf.body, ["issued_secret", "client_secret"])
  assert string.starts_with(s1_raw, "kcs1.")
  assert json_path_bool(reg_conf.body, ["client", "has_rotation_warning"])
    == False

  // Duplicate confidential registration -> 409
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/confidential",
        json.object([
          #("client_id", json.string("conf-app")),
          #(
            "redirect_uris",
            json.array(["https://app.example.com/cb"], json.string),
          ),
          #("allowed_scopes", json.array(["openid"], json.string)),
          #("initial_secret_id", json.string("s1")),
        ]),
        Some(admin_token),
      ),
    ).status
    == 409

  // Metadata update
  let upd_meta =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/metadata",
        json.object([
          #("client_id", json.string("conf-app")),
          #(
            "redirect_uris",
            json.array(["https://app.example.com/cb"], json.string),
          ),
          #(
            "allowed_scopes",
            json.array(
              [
                "openid", "profile", "email", "address", "items:read",
                "offline_access",
              ],
              json.string,
            ),
          ),
          #(
            "allowed_resources",
            json.array(
              ["https://api-a.example.com", "https://api-b.example.com"],
              json.string,
            ),
          ),
          #(
            "backchannel_logout_uri",
            json.string("https://app.example.com/bcl"),
          ),
        ]),
        Some(admin_token),
      ),
    )
  assert upd_meta.status == 200

  // Rotate -> has_rotation_warning == True -> cancel -> False
  let rot_start =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/secrets/rotate",
        json.object([
          #("client_id", json.string("conf-app")),
          #("new_secret_id", json.string("s2")),
        ]),
        Some(admin_token),
      ),
    )
  assert rot_start.status == 200
  let s2_raw =
    json_path_string(rot_start.body, ["issued_secret", "client_secret"])
  assert s2_raw != s1_raw

  // Second concurrent rotation -> 409
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/secrets/rotate",
        json.object([
          #("client_id", json.string("conf-app")),
          #("new_secret_id", json.string("s3")),
        ]),
        Some(admin_token),
      ),
    ).status
    == 409

  let get_rotating =
    http_internal.handle(
      deps,
      int_cfg,
      req_get(
        "/internal/clients",
        Some("client_id=conf-app"),
        Some(admin_token),
      ),
    )
  assert get_rotating.status == 200
  assert json_path_bool(get_rotating.body, ["client", "has_rotation_warning"])
    == True
  assert json_path_string(get_rotating.body, ["client", "current_secret_id"])
    == "s2"
  assert json_path_optional_string(get_rotating.body, [
      "client", "previous_secret_id",
    ])
    == Some("s1")
  // Never leak raw secrets or hashes in GET /internal/clients
  assert !string.contains(get_rotating.body, "kcs1.")
  assert !string.contains(get_rotating.body, "secret_hash")
  assert !string.contains(get_rotating.body, s1_raw)
  assert !string.contains(get_rotating.body, s2_raw)

  let cancel_rot =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/secrets/cancel",
        json.object([#("client_id", json.string("conf-app"))]),
        Some(admin_token),
      ),
    )
  assert cancel_rot.status == 200
  assert json_string_field(cancel_rot.body, "status") == "rotation_cancelled"

  let get_cancelled =
    http_internal.handle(
      deps,
      int_cfg,
      req_get(
        "/internal/clients",
        Some("client_id=conf-app"),
        Some(admin_token),
      ),
    )
  assert json_path_bool(get_cancelled.body, ["client", "has_rotation_warning"])
    == False
  assert json_path_string(get_cancelled.body, ["client", "current_secret_id"])
    == "s1"

  // Cancel when not rotating -> 409
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/secrets/cancel",
        json.object([#("client_id", json.string("conf-app"))]),
        Some(admin_token),
      ),
    ).status
    == 409

  // Rotate -> complete -> replace immediately
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/secrets/rotate",
        json.object([
          #("client_id", json.string("conf-app")),
          #("new_secret_id", json.string("s2b")),
        ]),
        Some(admin_token),
      ),
    ).status
    == 200
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/secrets/complete",
        json.object([#("client_id", json.string("conf-app"))]),
        Some(admin_token),
      ),
    ).status
    == 200

  let replaced =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/secrets/replace",
        json.object([
          #("client_id", json.string("conf-app")),
          #("new_secret_id", json.string("s3")),
        ]),
        Some(admin_token),
      ),
    )
  assert replaced.status == 200
  let s3_raw =
    json_path_string(replaced.body, ["issued_secret", "client_secret"])
  assert string.starts_with(s3_raw, "kcs1.")

  // 3. PAR -> Authorize -> POST /internal/login/complete -> Consent -> Token
  let #(flow_id, flow_cookie) =
    start_code_flow_with_public(
      deps,
      pub_cfg,
      "conf-app",
      s3_raw,
      "openid profile email address items:read offline_access",
      "https://api-a.example.com",
    )

  let login_resp =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(flow_id)),
          #("subject", json.string("user-山田-1")),
          #("authenticated_at", json.int(1_699_999_990)),
          #("amr", json.array(["pwd", "mfa"], json.string)),
          #("acr", json.string("urn:mace:incommon:iap:silver")),
          #(
            "claim_material",
            json.object([
              #("schema_version", json.int(1)),
              #(
                "claims",
                json.object([
                  #("name", json.string("山田太郎")),
                  #("updated_at", json.int(1_700_000_000)),
                  #("email", json.string("taro@example.com")),
                  #("email_verified", json.bool(True)),
                  #(
                    "address",
                    json.object([
                      #("formatted", json.string("東京都千代田区")),
                      #("country", json.string("JP")),
                    ]),
                  ),
                ]),
              ),
            ]),
          ),
        ]),
        Some(login_token),
      ),
    )
  assert login_resp.status == 200
  assert json_string_field(login_resp.body, "flow_id") == flow_id
  let verifier = json_string_field(login_resp.body, "verifier")
  assert_internal_headers(login_resp)

  // Duplicate login completion on the same flow -> 409
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(flow_id)),
          #("subject", json.string("user-山田-1")),
          #("authenticated_at", json.int(1_699_999_990)),
          #("amr", json.array(["pwd"], json.string)),
        ]),
        Some(login_token),
      ),
    ).status
    == 409

  let #(id_token, _at, rt1, sess_cookie) =
    finish_consent_and_exchange(
      deps,
      pub_cfg,
      "conf-app",
      s3_raw,
      flow_id,
      flow_cookie,
      verifier,
    )
  let payload = decode_jwt_payload(id_token)
  let assert Ok(sub_dyn) = dict.get(payload, "sub")
  let assert Ok("user-山田-1") = decode.run(sub_dyn, decode.string)
  let assert Ok(sid_dyn) = dict.get(payload, "sid")
  let assert Ok(oidc_sid) = decode.run(sid_dyn, decode.string)
  let assert Ok(#(_cookie_name, cookie_val)) =
    string.split_once(sess_cookie, "=")
  let assert Ok(parsed_sc) = credential.parse_session_cookie(cookie_val)
  let session_id =
    mikoshi_kernel.session_id_to_string(credential.session_cookie_session_id(
      parsed_sc,
    ))
  assert oidc_sid != session_id
  let assert Ok(acr_dyn) = dict.get(payload, "acr")
  let assert Ok("urn:mace:incommon:iap:silver") =
    decode.run(acr_dyn, decode.string)
  let assert Ok(name_dyn) = dict.get(payload, "name")
  let assert Ok("山田太郎") = decode.run(name_dyn, decode.string)
  let assert Ok(updated_dyn) = dict.get(payload, "updated_at")
  let assert Ok(1_700_000_000) = decode.run(updated_dyn, decode.int)
  let assert Ok(email_dyn) = dict.get(payload, "email")
  let assert Ok("taro@example.com") = decode.run(email_dyn, decode.string)
  let assert Ok(ev_dyn) = dict.get(payload, "email_verified")
  let assert Ok(True) = decode.run(ev_dyn, decode.bool)
  let assert Ok(addr_dyn) = dict.get(payload, "address")
  let assert Ok("JP") =
    decode.run(addr_dyn, decode.at(["country"], decode.string))

  // 4. Consent revoke & session terminate
  let rev_consent =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/consents/revoke",
        json.object([
          #("subject", json.string("user-山田-1")),
          #("client_id", json.string("conf-app")),
          #("reason", json.string("user_revoked")),
        ]),
        Some(admin_token),
      ),
    )
  assert rev_consent.status == 200
  assert json_int_field(rev_consent.body, "grants_revoked") == 1

  let term_sess =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/sessions/terminate",
        json.object([
          #("session_id", json.string(session_id)),
          #("reason", json.string("admin_revoked")),
        ]),
        Some(admin_token),
      ),
    )
  assert term_sess.status == 200
  assert json_int_field(term_sess.body, "bcl_jobs_enqueued") == 1

  // Duplicate termination -> 409
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/sessions/terminate",
        json.object([#("session_id", json.string(session_id))]),
        Some(admin_token),
      ),
    ).status
    == 409

  // Downstream refresh token is now revoked
  let after_term =
    http_public.handle(
      deps,
      pub_cfg,
      pub_post_form("/oauth/token", [
        #("grant_type", "refresh_token"),
        #("refresh_token", rt1),
        #("resource", "https://api-a.example.com"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-app", s3_raw),
        ),
    )
  assert after_term.status == 400
  assert json_string_field(after_term.body, "error") == "invalid_grant"

  // 5. Start a second flow and verify subject withdrawal revokes everything
  let _ = fake_clock.advance_seconds(clock, 10)
  let #(flow2, flow2_cookie) =
    start_code_flow_with_public(
      deps,
      pub_cfg,
      "conf-app",
      s3_raw,
      "openid profile items:read offline_access",
      "https://api-a.example.com",
    )
  let login2 =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(flow2)),
          #("subject", json.string("user-山田-1")),
          #("authenticated_at", json.int(1_700_000_005)),
          #("amr", json.array(["pwd"], json.string)),
        ]),
        Some(login_token),
      ),
    )
  assert login2.status == 200
  let v2 = json_string_field(login2.body, "verifier")
  let #(_id2, _at2, rt2, _sc2) =
    finish_consent_and_exchange(
      deps,
      pub_cfg,
      "conf-app",
      s3_raw,
      flow2,
      flow2_cookie,
      v2,
    )

  let withdraw =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/subjects/withdraw",
        json.object([
          #("subject", json.string("user-山田-1")),
          #("reason", json.string("user_revoked")),
        ]),
        Some(admin_token),
      ),
    )
  assert withdraw.status == 200
  assert json_int_field(withdraw.body, "sessions_terminated") == 1
  assert json_int_field(withdraw.body, "consents_deleted") == 1
  assert json_int_field(withdraw.body, "grants_revoked") == 1
  assert json_int_field(withdraw.body, "bcl_jobs_enqueued") == 1

  let after_withdraw =
    http_public.handle(
      deps,
      pub_cfg,
      pub_post_form("/oauth/token", [
        #("grant_type", "refresh_token"),
        #("refresh_token", rt2),
        #("resource", "https://api-a.example.com"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-app", s3_raw),
        ),
    )
  assert after_withdraw.status == 400
  assert json_string_field(after_withdraw.body, "error") == "invalid_grant"
}

// ---------------------------------------------------------------------------
// Login Submission Mode Isolation (SignedAssertionOnly vs TrustedDirectOnly)
// ---------------------------------------------------------------------------

pub fn internal_login_submission_mode_isolation_test() {
  let issuer = iss_uri("https://id.example.com")
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let s = memory_store.new_store()
  let assert Ok(subj) = mikoshi_kernel.new_subject("signed-user-1")
  let assert Ok(empty_claims) =
    mikoshi_contracts.new_claim_material(1, dict.new())
  let custom_authn =
    authn.AuthnPort(verify_login: fn(flow_id, submission, now) {
      case submission {
        authn.SignedLoginAssertion(assertion:) if assertion == "valid.sig.tok" ->
          mikoshi_contracts.new_external_login_result(
            auth_flow_id: flow_id,
            subject: subj,
            authenticated_at: now,
            amr: ["hwk"],
            acr: Some("urn:example:loa3"),
            claim_material: empty_claims,
          )
          |> result_map_err
        _ -> Error(authn.UntrustedLoginAssertion("invalid assertion"))
      }
    })
  let assert Ok(deps) =
    types.new_deps_with_ports(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: kp,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      authn: custom_authn,
    )
  let signed_cfg =
    default_internal_cfg(issuer, http_internal.SignedAssertionOnly)
  let direct_cfg = default_internal_cfg(issuer, http_internal.TrustedDirectOnly)
  let pub_cfg = default_public_cfg(issuer)

  assert http_internal.handle(
      deps,
      signed_cfg,
      req_post_json(
        "/internal/keyring/init",
        json.object([#("key_id", json.string("k1"))]),
        Some(admin_token),
      ),
    ).status
    == 201
  let reg =
    http_internal.handle(
      deps,
      signed_cfg,
      req_post_json(
        "/internal/clients/confidential",
        json.object([
          #("client_id", json.string("c1")),
          #(
            "redirect_uris",
            json.array(["https://app.example.com/cb"], json.string),
          ),
          #("allowed_scopes", json.array(["openid", "items:read"], json.string)),
          #(
            "allowed_resources",
            json.array(["https://api-a.example.com"], json.string),
          ),
          #("initial_secret_id", json.string("s1")),
        ]),
        Some(admin_token),
      ),
    )
  let secret = json_path_string(reg.body, ["issued_secret", "client_secret"])
  let #(flow_id, _flow_cookie) =
    start_code_flow_with_public(
      deps,
      pub_cfg,
      "c1",
      secret,
      "openid items:read",
      "https://api-a.example.com",
    )

  // SignedAssertionOnly rejects direct subject payload
  assert http_internal.handle(
      deps,
      signed_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(flow_id)),
          #("subject", json.string("spoofed-user")),
          #("authenticated_at", json.int(1_700_000_000)),
          #("amr", json.array(["pwd"], json.string)),
        ]),
        Some(login_token),
      ),
    ).status
    == 400

  // TrustedDirectOnly rejects signed assertion payload
  assert http_internal.handle(
      deps,
      direct_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(flow_id)),
          #("assertion", json.string("valid.sig.tok")),
        ]),
        Some(login_token),
      ),
    ).status
    == 400

  // SignedAssertionOnly rejects untrusted signed assertion with 400 invalid_request (not 401)
  let bad_sig_resp =
    http_internal.handle(
      deps,
      signed_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(flow_id)),
          #("assertion", json.string("bad.sig.tok")),
        ]),
        Some(login_token),
      ),
    )
  assert bad_sig_resp.status == 400
  assert json_string_field(bad_sig_resp.body, "error") == "invalid_request"
  assert_internal_headers(bad_sig_resp)

  // SignedAssertionOnly accepts valid signed assertion
  let ok_resp =
    http_internal.handle(
      deps,
      signed_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(flow_id)),
          #("assertion", json.string("valid.sig.tok")),
        ]),
        Some(login_token),
      ),
    )
  assert ok_resp.status == 200
  assert json_string_field(ok_resp.body, "flow_id") == flow_id
  assert string.length(json_string_field(ok_resp.body, "verifier")) > 10
}

fn result_map_err(
  res: Result(
    mikoshi_contracts.ExternalLoginResult,
    mikoshi_contracts.ContractError,
  ),
) -> Result(mikoshi_contracts.ExternalLoginResult, authn.AuthnError) {
  case res {
    Ok(v) -> Ok(v)
    Error(e) -> Error(authn.InvalidAuthnContract(e))
  }
}

// ---------------------------------------------------------------------------
// Hostile Input, Bounds, Reserved Claims, Method/Status Matrix & Retryable 503
// ---------------------------------------------------------------------------

pub fn internal_hostile_inputs_and_status_matrix_test() {
  let #(deps, _, int_cfg, pub_cfg) =
    make_env("https://id.example.com", http_internal.TrustedDirectOnly)

  // Setup keyring & client for flow-level checks
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/init",
        json.object([#("key_id", json.string("k1"))]),
        Some(admin_token),
      ),
    ).status
    == 201
  let reg =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/confidential",
        json.object([
          #("client_id", json.string("h-app")),
          #(
            "redirect_uris",
            json.array(["https://app.example.com/cb"], json.string),
          ),
          #("allowed_scopes", json.array(["openid", "items:read"], json.string)),
          #(
            "allowed_resources",
            json.array(["https://api-a.example.com"], json.string),
          ),
          #("initial_secret_id", json.string("s1")),
        ]),
        Some(admin_token),
      ),
    )
  let secret = json_path_string(reg.body, ["issued_secret", "client_secret"])
  let #(flow_id, _fc) =
    start_code_flow_with_public(
      deps,
      pub_cfg,
      "h-app",
      secret,
      "openid items:read",
      "https://api-a.example.com",
    )

  // Deeply nested ClaimMaterial (depth 9 > max 8) -> 400
  let deep_val =
    list.fold(int_range(1, 9, []), json.string("leaf"), fn(acc, _) {
      json.object([#("n", acc)])
    })
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(flow_id)),
          #("subject", json.string("u1")),
          #("authenticated_at", json.int(1_700_000_000)),
          #("amr", json.array(["pwd"], json.string)),
          #(
            "claim_material",
            json.object([
              #("schema_version", json.int(1)),
              #("claims", json.object([#("deep", deep_val)])),
            ]),
          ),
        ]),
        Some(login_token),
      ),
    ).status
    == 400

  // Too many ClaimMaterial nodes (> 256) -> 400
  let wide_claims =
    int_range(1, 260, [])
    |> list.map(fn(i) { #("k" <> int.to_string(i), json.int(i)) })
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(flow_id)),
          #("subject", json.string("u1")),
          #("authenticated_at", json.int(1_700_000_000)),
          #("amr", json.array(["pwd"], json.string)),
          #(
            "claim_material",
            json.object([
              #("schema_version", json.int(1)),
              #("claims", json.object(wide_claims)),
            ]),
          ),
        ]),
        Some(login_token),
      ),
    ).status
    == 400

  // NUL bytes rejected with 400 across fields
  let nul_cases = [
    #(
      "/internal/login/complete",
      login_token,
      json.object([
        #("flow_id", json.string("bad\u{0000}flow")),
        #("subject", json.string("u1")),
        #("authenticated_at", json.int(1_700_000_000)),
        #("amr", json.array(["pwd"], json.string)),
      ]),
    ),
    #(
      "/internal/login/complete",
      login_token,
      json.object([
        #("flow_id", json.string(flow_id)),
        #("subject", json.string("bad\u{0000}sub")),
        #("authenticated_at", json.int(1_700_000_000)),
        #("amr", json.array(["pwd"], json.string)),
      ]),
    ),
    #(
      "/internal/login/complete",
      login_token,
      json.object([
        #("flow_id", json.string(flow_id)),
        #("subject", json.string("u1")),
        #("authenticated_at", json.int(1_700_000_000)),
        #("amr", json.array(["bad\u{0000}amr"], json.string)),
      ]),
    ),
    #(
      "/internal/login/complete",
      login_token,
      json.object([
        #("flow_id", json.string(flow_id)),
        #("subject", json.string("u1")),
        #("authenticated_at", json.int(1_700_000_000)),
        #("amr", json.array(["pwd"], json.string)),
        #("acr", json.string("bad\u{0000}acr")),
      ]),
    ),
    #(
      "/internal/login/complete",
      login_token,
      json.object([
        #("flow_id", json.string(flow_id)),
        #("subject", json.string("u1")),
        #("authenticated_at", json.int(1_700_000_000)),
        #("amr", json.array(["pwd"], json.string)),
        #(
          "claim_material",
          json.object([
            #("schema_version", json.int(1)),
            #("claims", json.object([#("note", json.string("a\u{0000}b"))])),
          ]),
        ),
      ]),
    ),
    #(
      "/internal/keyring/revoke",
      admin_token,
      json.object([
        #("key_id", json.string("k1")),
        #("reason", json.string("bad\u{0000}reason")),
      ]),
    ),
    #(
      "/internal/clients/public",
      admin_token,
      json.object([
        #("client_id", json.string("bad\u{0000}client")),
        #(
          "redirect_uris",
          json.array(["https://app.example.com/cb"], json.string),
        ),
        #("allowed_scopes", json.array(["openid"], json.string)),
      ]),
    ),
    #(
      "/internal/sessions/terminate",
      admin_token,
      json.object([#("session_id", json.string("bad\u{0000}sess"))]),
    ),
  ]
  list.each(nul_cases, fn(tc) {
    let #(path, tok, body) = tc
    let resp =
      http_internal.handle(deps, int_cfg, req_post_json(path, body, Some(tok)))
    assert resp.status == 400
    assert_internal_headers(resp)
  })

  // Reserved JWT claim name in claim_material -> 400 (AdminEndpoint mapping)
  let reserved_resp =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(flow_id)),
          #("subject", json.string("u1")),
          #("authenticated_at", json.int(1_700_000_000)),
          #("amr", json.array(["pwd"], json.string)),
          #(
            "claim_material",
            json.object([
              #("schema_version", json.int(1)),
              #("claims", json.object([#("acr", json.string("forged"))])),
            ]),
          ),
        ]),
        Some(login_token),
      ),
    )
  assert reserved_resp.status == 400
  assert_internal_headers(reserved_resp)

  // 404 cases: missing client, missing flow, missing session
  assert http_internal.handle(
      deps,
      int_cfg,
      req_get(
        "/internal/clients",
        Some("client_id=does-not-exist"),
        Some(admin_token),
      ),
    ).status
    == 404
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string("missing-flow")),
          #("subject", json.string("u1")),
          #("authenticated_at", json.int(1_700_000_000)),
          #("amr", json.array(["pwd"], json.string)),
        ]),
        Some(login_token),
      ),
    ).status
    == 404
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/sessions/terminate",
        json.object([#("session_id", json.string("missing-session"))]),
        Some(admin_token),
      ),
    ).status
    == 404

  // Bad Content-Type, invalid JSON, non-object JSON, GET with body,
  // GET with unexpected query, POST with query, oversized body (413)
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_raw(
        "/internal/keyring/init",
        "{}",
        Some("text/plain"),
        Some(admin_token),
      ),
    ).status
    == 400
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_raw(
        "/internal/keyring/init",
        "{not-json",
        Some("application/json"),
        Some(admin_token),
      ),
    ).status
    == 400
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_raw(
        "/internal/keyring/init",
        "[1,2,3]",
        Some("application/json"),
        Some(admin_token),
      ),
    ).status
    == 400
  assert http_internal.handle(
      deps,
      int_cfg,
      req_get("/internal/keyring", None, Some(admin_token))
        |> request.set_body("unexpected"),
    ).status
    == 400
  assert http_internal.handle(
      deps,
      int_cfg,
      req_get("/internal/keyring", Some("foo=bar"), Some(admin_token)),
    ).status
    == 400
  assert http_internal.handle(
      deps,
      int_cfg,
      req_get(
        "/internal/clients",
        Some("client_id=h-app&extra=1"),
        Some(admin_token),
      ),
    ).status
    == 400
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/init",
        json.object([#("key_id", json.string("k-q"))]),
        Some(admin_token),
      )
        |> fn(r) { request.Request(..r, query: Some("foo=bar")) },
    ).status
    == 400
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_raw(
        "/internal/keyring/init",
        string.repeat("a", http_internal.default_max_body_bytes + 1),
        Some("application/json"),
        Some(admin_token),
      ),
    ).status
    == 413

  // 405 + exact Allow header across ALL 20 internal routes
  let routes: List(#(String, Method, String)) = [
    #("/internal/login/complete", Get, "POST"),
    #("/internal/login/extend", Get, "POST"),
    #("/internal/login/cancel", Get, "POST"),
    #("/internal/keyring", Post, "GET"),
    #("/internal/keyring/init", Get, "POST"),
    #("/internal/keyring/keys", Get, "POST"),
    #("/internal/keyring/promote", Get, "POST"),
    #("/internal/keyring/retire", Get, "POST"),
    #("/internal/keyring/revoke", Get, "POST"),
    #("/internal/clients", Post, "GET"),
    #("/internal/clients/public", Get, "POST"),
    #("/internal/clients/confidential", Get, "POST"),
    #("/internal/clients/metadata", Get, "POST"),
    #("/internal/clients/secrets/rotate", Get, "POST"),
    #("/internal/clients/secrets/replace", Get, "POST"),
    #("/internal/clients/secrets/complete", Get, "POST"),
    #("/internal/clients/secrets/cancel", Get, "POST"),
    #("/internal/sessions/terminate", Get, "POST"),
    #("/internal/consents/revoke", Get, "POST"),
    #("/internal/subjects/withdraw", Get, "POST"),
  ]
  assert list.length(routes) == 20
  list.each(routes, fn(route) {
    let #(path, wrong_method, expected_allow) = route
    let req =
      request.new()
      |> request.set_method(wrong_method)
      |> request.set_scheme(http.Https)
      |> request.set_host("id.example.com")
      |> request.set_path(path)
      |> request.set_header("authorization", bearer(both_token))
    let resp = http_internal.handle(deps, int_cfg, req)
    assert resp.status == 405
    assert response.get_header(resp, "allow") == Ok(expected_allow)
    assert_internal_headers(resp)
  })

  // Retryable store failure -> 503
  let issuer = iss_uri("https://id.example.com")
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let failing_store =
    store.new_unified_store(fn(_) {
      Error(store.TransactionStoreError(store.Retryable("db busy")))
    })
  let assert Ok(failing_deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: failing_store,
      clock: fake_clock.as_clock(fake_clock.new(ts(1_700_000_000))),
      crypto: c,
      key_protector: kp,
    )
  let resp_503 =
    http_internal.handle(
      failing_deps,
      int_cfg,
      req_get("/internal/keyring", None, Some(admin_token)),
    )
  assert resp_503.status == 503
  assert_internal_headers(resp_503)
}

fn int_range(from: Int, to: Int, acc: List(Int)) -> List(Int) {
  case from > to {
    True -> list.reverse(acc)
    False -> int_range(from + 1, to, [from, ..acc])
  }
}

pub fn internal_custom_claim_value_variants_test() {
  let issuer = iss_uri("https://id.example.com")
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let s = memory_store.new_store()
  let custom_claims_port =
    id_token_claims.IdTokenClaimsPort(
      validate_login_claims: claims.validate_login_reserved_claims,
      resolve_claims: fn(_grant, mat_opt) {
        Ok(
          option.map(mat_opt, mikoshi_contracts.claim_material_claims)
          |> option.unwrap(dict.new()),
        )
      },
    )
  let assert Ok(deps) =
    types.new_deps_with_ports(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: kp,
      id_token_claims: custom_claims_port,
      authn: authn.trusted_in_process_authn(),
    )
  let int_cfg = default_internal_cfg(issuer, http_internal.TrustedDirectOnly)
  let pub_cfg = default_public_cfg(issuer)

  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/init",
        json.object([#("key_id", json.string("k-var"))]),
        Some(admin_token),
      ),
    ).status
    == 201
  let reg =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/confidential",
        json.object([
          #("client_id", json.string("var-app")),
          #(
            "redirect_uris",
            json.array(["https://app.example.com/cb"], json.string),
          ),
          #(
            "allowed_scopes",
            json.array(["openid", "items:read", "offline_access"], json.string),
          ),
          #(
            "allowed_resources",
            json.array(["https://api-a.example.com"], json.string),
          ),
          #("initial_secret_id", json.string("s1")),
        ]),
        Some(admin_token),
      ),
    )
  assert reg.status == 201
  let secret = json_path_string(reg.body, ["issued_secret", "client_secret"])
  let #(flow_id, flow_cookie) =
    start_code_flow_with_public(
      deps,
      pub_cfg,
      "var-app",
      secret,
      "openid items:read offline_access",
      "https://api-a.example.com",
    )

  let login_resp =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(flow_id)),
          #("subject", json.string("var-user")),
          #("authenticated_at", json.int(1_700_000_000)),
          #("amr", json.array(["pwd"], json.string)),
          #(
            "claim_material",
            json.object([
              #("schema_version", json.int(1)),
              #(
                "claims",
                json.object([
                  #("level", json.int(42)),
                  #("score", json.float(3.5)),
                  #("verified", json.bool(True)),
                  #("display_name", json.string("山田")),
                  #("tags", json.array(["beta", "内部"], json.string)),
                  #(
                    "meta",
                    json.object([
                      #("tier", json.int(2)),
                      #("note", json.null()),
                    ]),
                  ),
                ]),
              ),
            ]),
          ),
        ]),
        Some(login_token),
      ),
    )
  assert login_resp.status == 200
  let verifier = json_string_field(login_resp.body, "verifier")
  let #(id_token, _at, _rt, _sc) =
    finish_consent_and_exchange(
      deps,
      pub_cfg,
      "var-app",
      secret,
      flow_id,
      flow_cookie,
      verifier,
    )
  let payload = decode_jwt_payload(id_token)
  let assert Ok(level_dyn) = dict.get(payload, "level")
  let assert Ok(42) = decode.run(level_dyn, decode.int)
  let assert Ok(score_dyn) = dict.get(payload, "score")
  let assert Ok(3.5) = decode.run(score_dyn, decode.float)
  let assert Ok(verified_dyn) = dict.get(payload, "verified")
  let assert Ok(True) = decode.run(verified_dyn, decode.bool)
  let assert Ok(name_dyn) = dict.get(payload, "display_name")
  let assert Ok("山田") = decode.run(name_dyn, decode.string)
  let assert Ok(tags_dyn) = dict.get(payload, "tags")
  let assert Ok(["beta", "内部"]) =
    decode.run(tags_dyn, decode.list(decode.string))
  let assert Ok(meta_dyn) = dict.get(payload, "meta")
  let assert Ok(2) = decode.run(meta_dyn, decode.at(["tier"], decode.int))
  let assert Ok(None) =
    decode.run(meta_dyn, decode.at(["note"], decode.optional(decode.string)))
}

// ---------------------------------------------------------------------------
// Review Hardening & R-08 Negative/Contract Matrix
// ---------------------------------------------------------------------------

pub fn internal_review_hardening_and_negative_matrix_test() {
  let #(deps, clock, int_cfg, pub_cfg) =
    make_env("https://id.example.com", http_internal.TrustedDirectOnly)
  let signed_cfg =
    default_internal_cfg(
      iss_uri("https://id.example.com"),
      http_internal.SignedAssertionOnly,
    )

  // Keyring init + negative keyring cases
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/init",
        json.object([
          #("key_id", json.string("rk1")),
          #("extra", json.bool(True)),
        ]),
        Some(admin_token),
      ),
    ).status
    == 400
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/init",
        json.object([#("key_id", json.string("rk1"))]),
        Some(admin_token),
      ),
    ).status
    == 201

  // Missing key -> 404 on promote/retire/revoke (proves KeyNotFound -> 404 branch)
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/promote",
        json.object([#("key_id", json.string("no-such-key"))]),
        Some(admin_token),
      ),
    ).status
    == 404
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/retire",
        json.object([
          #("key_id", json.string("no-such-key")),
          #("retain_until", json.int(1_700_010_000)),
        ]),
        Some(admin_token),
      ),
    ).status
    == 404
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/revoke",
        json.object([
          #("key_id", json.string("no-such-key")),
          #("reason", json.string("drill")),
        ]),
        Some(admin_token),
      ),
    ).status
    == 404

  // Retire/revoke last active key -> 409
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/retire",
        json.object([
          #("key_id", json.string("rk1")),
          #("retain_until", json.int(1_700_010_000)),
        ]),
        Some(admin_token),
      ),
    ).status
    == 409
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/revoke",
        json.object([
          #("key_id", json.string("rk1")),
          #("reason", json.string("drill")),
        ]),
        Some(admin_token),
      ),
    ).status
    == 409

  // Revoke reason: padded, empty, C1 control -> 400
  list.each([" padded", "padded ", "", "bad\u{0085}nel"], fn(bad_reason) {
    assert http_internal.handle(
        deps,
        int_cfg,
        req_post_json(
          "/internal/keyring/revoke",
          json.object([
            #("key_id", json.string("rk1")),
            #("reason", json.string(bad_reason)),
          ]),
          Some(admin_token),
        ),
      ).status
      == 400
  })

  // Add rk2 (PublishOnly) & rk3 (to promote and retire rk1) so GET /internal/keyring encodes PublishOnly + Retired
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/keys",
        json.object([#("key_id", json.string("rk2"))]),
        Some(admin_token),
      ),
    ).status
    == 201
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/keys",
        json.object([#("key_id", json.string("rk3"))]),
        Some(admin_token),
      ),
    ).status
    == 201
  let _ = fake_clock.advance_seconds(clock, 10)
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/promote",
        json.object([#("key_id", json.string("rk3"))]),
        Some(admin_token),
      ),
    ).status
    == 200

  // Invalid retain_until (< retired_at, < min_key_retain_seconds, > max timestamp 2^64) -> 400
  list.each([1_699_999_999, 1_700_000_050, 18_446_744_073_709_551_616], fn(rt) {
    assert http_internal.handle(
        deps,
        int_cfg,
        req_post_json(
          "/internal/keyring/retire",
          json.object([
            #("key_id", json.string("rk1")),
            #("retain_until", json.int(rt)),
          ]),
          Some(admin_token),
        ),
      ).status
      == 400
  })

  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/keyring/retire",
        json.object([
          #("key_id", json.string("rk1")),
          #("retain_until", json.int(1_700_010_000)),
        ]),
        Some(admin_token),
      ),
    ).status
    == 200

  let kr_all =
    http_internal.handle(
      deps,
      int_cfg,
      req_get("/internal/keyring", None, Some(admin_token)),
    )
  assert kr_all.status == 200
  assert string.contains(kr_all.body, "\"status\":\"publish_only\"")
  assert string.contains(kr_all.body, "\"status\":\"retired\"")
  assert string.contains(kr_all.body, "\"status\":\"active_signing\"")

  // Path-normalization smuggling with valid admin token -> 404
  list.each(
    [
      "//internal/keyring",
      "/internal/keyring/",
      "/internal/../internal/keyring",
    ],
    fn(bad_path) {
      assert http_internal.handle(
          deps,
          int_cfg,
          req_get(bad_path, None, Some(admin_token)),
        ).status
        == 404
    },
  )

  // Public client with allowed_resources: null -> 201 (treated as [])
  let pub_null =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/public",
        json.object([
          #("client_id", json.string("pub-neg")),
          #(
            "redirect_uris",
            json.array(["https://app.example.com/cb"], json.string),
          ),
          #("allowed_scopes", json.array(["openid"], json.string)),
          #("allowed_resources", json.null()),
        ]),
        Some(admin_token),
      ),
    )
  assert pub_null.status == 201

  // Duplicate client_id query param -> 400 "duplicate client_id parameter"
  let dup_q =
    http_internal.handle(
      deps,
      int_cfg,
      req_get(
        "/internal/clients",
        Some("client_id=pub-neg&client_id=other"),
        Some(admin_token),
      ),
    )
  assert dup_q.status == 400
  assert json_string_field(dup_q.body, "error_description")
    == "duplicate client_id parameter"

  // Unknown field on metadata update (typo Backchannel_logout_uri) -> 400
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/metadata",
        json.object([
          #("client_id", json.string("pub-neg")),
          #(
            "redirect_uris",
            json.array(["https://app.example.com/cb"], json.string),
          ),
          #("allowed_scopes", json.array(["openid"], json.string)),
          #(
            "Backchannel_logout_uri",
            json.string("https://app.example.com/bcl"),
          ),
        ]),
        Some(admin_token),
      ),
    ).status
    == 400

  // Missing client on metadata update -> 404
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/metadata",
        json.object([
          #("client_id", json.string("missing-client")),
          #(
            "redirect_uris",
            json.array(["https://app.example.com/cb"], json.string),
          ),
          #("allowed_scopes", json.array(["openid"], json.string)),
        ]),
        Some(admin_token),
      ),
    ).status
    == 404

  // Public client with offline_access -> 400 invalid_request (not unauthorized_client)
  let pub_offline =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/metadata",
        json.object([
          #("client_id", json.string("pub-neg")),
          #(
            "redirect_uris",
            json.array(["https://app.example.com/cb"], json.string),
          ),
          #(
            "allowed_scopes",
            json.array(["openid", "offline_access"], json.string),
          ),
          #("allowed_resources", json.null()),
        ]),
        Some(admin_token),
      ),
    )
  assert pub_offline.status == 400
  assert json_string_field(pub_offline.body, "error") == "invalid_request"

  // Secret endpoints on public client -> 409, on missing client -> 404
  list.each(
    [
      #(
        "/internal/clients/secrets/rotate",
        json.object([
          #("client_id", json.string("pub-neg")),
          #("new_secret_id", json.string("s2")),
        ]),
        409,
      ),
      #(
        "/internal/clients/secrets/replace",
        json.object([
          #("client_id", json.string("pub-neg")),
          #("new_secret_id", json.string("s2")),
        ]),
        409,
      ),
      #(
        "/internal/clients/secrets/complete",
        json.object([#("client_id", json.string("pub-neg"))]),
        409,
      ),
      #(
        "/internal/clients/secrets/cancel",
        json.object([#("client_id", json.string("pub-neg"))]),
        409,
      ),
      #(
        "/internal/clients/secrets/rotate",
        json.object([
          #("client_id", json.string("missing-client")),
          #("new_secret_id", json.string("s2")),
        ]),
        404,
      ),
    ],
    fn(tc) {
      let #(path, body, expected_status) = tc
      assert http_internal.handle(
          deps,
          int_cfg,
          req_post_json(path, body, Some(admin_token)),
        ).status
        == expected_status
    },
  )

  // Confidential client: invalid secret_id & duplicate secret_id & complete when not rotating
  list.each(
    ["", "has space", "bad\u{0000}id", string.repeat("s", 129)],
    fn(bad) {
      assert http_internal.handle(
          deps,
          int_cfg,
          req_post_json(
            "/internal/clients/confidential",
            json.object([
              #("client_id", json.string("conf-neg")),
              #(
                "redirect_uris",
                json.array(["https://app.example.com/cb"], json.string),
              ),
              #(
                "allowed_scopes",
                json.array(["openid", "items:read"], json.string),
              ),
              #(
                "allowed_resources",
                json.array(["https://api-a.example.com"], json.string),
              ),
              #("initial_secret_id", json.string(bad)),
            ]),
            Some(admin_token),
          ),
        ).status
        == 400
    },
  )

  let reg_conf =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/confidential",
        json.object([
          #("client_id", json.string("conf-neg")),
          #(
            "redirect_uris",
            json.array(["https://app.example.com/cb"], json.string),
          ),
          #("allowed_scopes", json.array(["openid", "items:read"], json.string)),
          #(
            "allowed_resources",
            json.array(["https://api-a.example.com"], json.string),
          ),
          #("initial_secret_id", json.string("s1")),
        ]),
        Some(admin_token),
      ),
    )
  assert reg_conf.status == 201
  let conf_secret =
    json_path_string(reg_conf.body, ["issued_secret", "client_secret"])

  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/secrets/rotate",
        json.object([
          #("client_id", json.string("conf-neg")),
          #("new_secret_id", json.string("s1")),
        ]),
        Some(admin_token),
      ),
    ).status
    == 409
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/clients/secrets/complete",
        json.object([#("client_id", json.string("conf-neg"))]),
        Some(admin_token),
      ),
    ).status
    == 409

  // Start flow for login & ClaimMaterial negative bounds
  let #(flow_id, _fc) =
    start_code_flow_with_public(
      deps,
      pub_cfg,
      "conf-neg",
      conf_secret,
      "openid items:read",
      "https://api-a.example.com",
    )

  // SignedAssertionOnly: sibling fields (acr, claim_material) and invalid assertions -> 400
  list.each(
    [
      json.object([
        #("flow_id", json.string(flow_id)),
        #("assertion", json.string("valid.tok")),
        #("acr", json.string("urn:spoof")),
      ]),
      json.object([
        #("flow_id", json.string(flow_id)),
        #("assertion", json.string("valid.tok")),
        #("claim_material", json.null()),
      ]),
      json.object([
        #("flow_id", json.string(flow_id)),
        #("assertion", json.string("")),
      ]),
      json.object([
        #("flow_id", json.string(flow_id)),
        #("assertion", json.string("has space")),
      ]),
      json.object([
        #("flow_id", json.string(flow_id)),
        #("assertion", json.string("bad\u{0000}tok")),
      ]),
      json.object([
        #("flow_id", json.string(flow_id)),
        #("assertion", json.string(string.repeat("a", 8193))),
      ]),
    ],
    fn(body) {
      assert http_internal.handle(
          deps,
          signed_cfg,
          req_post_json("/internal/login/complete", body, Some(login_token)),
        ).status
        == 400
    },
  )

  // TrustedDirectOnly: top-level unknown "claims", extra claim_material key, schema_version 0 / 2^32,
  // authenticated_at bounds, amr/acr bounds, claim key/value control & length bounds, ListClaim depth > 8
  let now_sec = 1_700_000_010
  let deep_list =
    list.fold(int_range(1, 9, []), json.int(1), fn(acc, _) {
      json.preprocessed_array([acc])
    })
  let bad_login_bodies = [
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array(["pwd"], json.string)),
      #("claims", json.object([])),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array(["pwd"], json.string)),
      #(
        "claim_material",
        json.object([
          #("schema_version", json.int(1)),
          #("claims", json.object([])),
          #("extra", json.int(1)),
        ]),
      ),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array(["pwd"], json.string)),
      #(
        "claim_material",
        json.object([
          #("schema_version", json.int(0)),
          #("claims", json.object([])),
        ]),
      ),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array(["pwd"], json.string)),
      #(
        "claim_material",
        json.object([
          #("schema_version", json.int(4_294_967_296)),
          #("claims", json.object([])),
        ]),
      ),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(0)),
      #("amr", json.array(["pwd"], json.string)),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec + 6)),
      #("amr", json.array(["pwd"], json.string)),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array([""], json.string)),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array([" padded"], json.string)),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #(
        "amr",
        json.array(
          list.map(int_range(1, 33, []), fn(i) { "m" <> int.to_string(i) }),
          json.string,
        ),
      ),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array(["bad\u{0085}amr"], json.string)),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array(["pwd"], json.string)),
      #("acr", json.string(string.repeat("a", 257))),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array(["pwd"], json.string)),
      #(
        "claim_material",
        json.object([
          #("schema_version", json.int(1)),
          #("claims", json.object([#("bad\u{0000}key", json.string("v"))])),
        ]),
      ),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array(["pwd"], json.string)),
      #(
        "claim_material",
        json.object([
          #("schema_version", json.int(1)),
          #(
            "claims",
            json.object([#(string.repeat("k", 129), json.string("v"))]),
          ),
        ]),
      ),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array(["pwd"], json.string)),
      #(
        "claim_material",
        json.object([
          #("schema_version", json.int(1)),
          #(
            "claims",
            json.object([#("name", json.string(string.repeat("x", 4097)))]),
          ),
        ]),
      ),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array(["pwd"], json.string)),
      #(
        "claim_material",
        json.object([
          #("schema_version", json.int(1)),
          #("claims", json.object([#("name", json.string("bad\u{0007}bel"))])),
        ]),
      ),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array(["pwd"], json.string)),
      #(
        "claim_material",
        json.object([
          #("schema_version", json.int(1)),
          #("claims", json.object([#("name", json.string("bad\u{007f}del"))])),
        ]),
      ),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array(["pwd"], json.string)),
      #(
        "claim_material",
        json.object([
          #("schema_version", json.int(1)),
          #("claims", json.object([#("name", json.string("bad\u{0085}nel"))])),
        ]),
      ),
    ]),
    json.object([
      #("flow_id", json.string(flow_id)),
      #("subject", json.string("u1")),
      #("authenticated_at", json.int(now_sec)),
      #("amr", json.array(["pwd"], json.string)),
      #(
        "claim_material",
        json.object([
          #("schema_version", json.int(1)),
          #("claims", json.object([#("deep", deep_list)])),
        ]),
      ),
    ]),
  ]
  list.each(bad_login_bodies, fn(body) {
    assert http_internal.handle(
        deps,
        int_cfg,
        req_post_json("/internal/login/complete", body, Some(login_token)),
      ).status
      == 400
  })

  // Multiline claim string (\n) MUST still succeed
  assert http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(flow_id)),
          #("subject", json.string("u1")),
          #("authenticated_at", json.int(now_sec)),
          #("amr", json.array(["pwd"], json.string)),
          #(
            "claim_material",
            json.object([
              #("schema_version", json.int(1)),
              #(
                "claims",
                json.object([
                  #(
                    "address",
                    json.object([
                      #("formatted", json.string("東京都\n千代田区")),
                    ]),
                  ),
                ]),
              ),
            ]),
          ),
        ]),
        Some(login_token),
      ),
    ).status
    == 200

  // Session/consent/subject: unknown fields & invalid reason -> 400
  list.each(
    [
      #(
        "/internal/sessions/terminate",
        json.object([
          #("session_id", json.string("s1")),
          #("reasons", json.string("user_logout")),
        ]),
      ),
      #(
        "/internal/sessions/terminate",
        json.object([
          #("session_id", json.string("s1")),
          #("reason", json.string("bogus")),
        ]),
      ),
      #(
        "/internal/consents/revoke",
        json.object([
          #("subject", json.string("u1")),
          #("client_id", json.string("pub-neg")),
          #("reason", json.string("bogus")),
        ]),
      ),
      #(
        "/internal/subjects/withdraw",
        json.object([
          #("subject", json.string("u1")),
          #("reason", json.string("bogus")),
        ]),
      ),
    ],
    fn(tc) {
      let #(path, body) = tc
      assert http_internal.handle(
          deps,
          int_cfg,
          req_post_json(path, body, Some(admin_token)),
        ).status
        == 400
    },
  )

  // Idempotent withdraw on unknown subject -> 200 with zeros
  let empty_withdraw =
    http_internal.handle(
      deps,
      int_cfg,
      req_post_json(
        "/internal/subjects/withdraw",
        json.object([#("subject", json.string("never-existed"))]),
        Some(admin_token),
      ),
    )
  assert empty_withdraw.status == 200
  assert json_int_field(empty_withdraw.body, "sessions_terminated") == 0
  assert json_int_field(empty_withdraw.body, "grants_revoked") == 0
}

pub fn internal_queue_admin_routes_auth_pagination_and_replay_wakeup_test() {
  let issuer = iss_uri("https://id.example.com")
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let assert Ok(notif_started) = notifier.start_local_notifier()
  let notif = notifier.local_port(notif_started.data)
  let wake_subject = process.new_subject()
  let sub_handle = notif.subscribe(bcl_topic.topic_name(), wake_subject)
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
  let base_cfg = default_internal_cfg(issuer, http_internal.TrustedDirectOnly)
  let admin_cfg = http_internal.with_kagura_admin(base_cfg, kb, notif)

  // Disabled (kagura_admin: None) -> 404 for AdminControlScope, 403 for LoginCompletionScope.
  assert http_internal.handle(
      deps,
      base_cfg,
      req_get("/internal/queue/health", None, Some(admin_token)),
    ).status
    == 404
  assert http_internal.handle(
      deps,
      admin_cfg,
      req_get("/internal/queue/health", None, Some(login_token)),
    ).status
    == 403
  assert http_internal.handle(
      deps,
      admin_cfg,
      req_post_json(
        "/internal/queue/dlq/replay",
        json.object([#("job_ids", json.array([1], json.int))]),
        Some(login_token),
      ),
    ).status
    == 403

  // Seed 2 failed BCL jobs via enqueue -> claim -> PlanFail.
  let assert Ok(sid1) = mikoshi_kernel.new_session_id("q-s1")
  let assert Ok(sid2) = mikoshi_kernel.new_session_id("q-s2")
  let assert Ok(osid1) = mikoshi_kernel_osid("q-os1")
  let assert Ok(osid2) = mikoshi_kernel_osid("q-os2")
  let assert Ok(sub1) = mikoshi_kernel.new_subject("q-u1")
  let assert Ok(cid1) = mikoshi_kernel.new_client_id("q-c1")
  let assert Ok(luri) =
    mikoshi_kernel.new_backchannel_logout_uri("https://rp.example.com/bcl")
  let now = deps.clock.now()
  let assert Ok(Nil) =
    store.with_transaction(s, fn(e) { e }, fn(repos) {
      repos.enqueue_bcl_jobs([
        kukuri_session_bcl_job(sid1, osid1, sub1, cid1, luri, now),
        kukuri_session_bcl_job(sid2, osid2, sub1, cid1, luri, now),
      ])
    })
  // Drain initial enqueue wakeup.
  assert process.receive(wake_subject, within: 500)
    == Ok(notifier.WakeUp(bcl_topic.topic_name()))

  let topic = bcl_topic.topic()
  let assert Ok(lease_until) = mikoshi_kernel.timestamp_add_seconds(now, 30)
  let assert Ok(lim10) = kagura.new_positive_limit(10)
  let assert Ok([e1, e2]) =
    kb.claim_due(backend.ClaimQuery(
      topic: kagura.topic_name(topic),
      now: now,
      lease_until: lease_until,
      limit: lim10,
      active_partitions: dict.new(),
      per_node_partition_cap: None,
      max_supported_schema_version: kagura.topic_current_schema_version(topic),
    ))
  let fail_err = kagura.error_reason("permanent_http_400")
  let assert Ok(backend.Applied) =
    kb.resolve(backend.plan_handler_resolution(
      e1.lease,
      kagura.PermanentFailure(fail_err),
      backend.default_backoff_policy(),
      now,
      0,
    ))
  let _ = fake_clock.advance_seconds(clock, 5)
  let assert Ok(backend.Applied) =
    kb.resolve(backend.plan_handler_resolution(
      e2.lease,
      kagura.PermanentFailure(fail_err),
      backend.default_backoff_policy(),
      deps.clock.now(),
      0,
    ))

  // GET /internal/queue/health
  let health_resp =
    http_internal.handle(
      deps,
      admin_cfg,
      req_get(
        "/internal/queue/health",
        Some("topic=" <> bcl_topic.topic_name_str),
        Some(admin_token),
      ),
    )
  assert health_resp.status == 200
  assert json_int_field(health_resp.body, "failed_dlq") == 2
  assert json_int_field(health_resp.body, "ready_total") == 0

  // Reject half-specified cursor on GET /internal/queue/dlq
  assert http_internal.handle(
      deps,
      admin_cfg,
      req_get(
        "/internal/queue/dlq",
        Some("before_failed_at=1700000005"),
        Some(admin_token),
      ),
    ).status
    == 400

  // GET /internal/queue/dlq?limit=1 + keyset pagination
  let page1 =
    http_internal.handle(
      deps,
      admin_cfg,
      req_get("/internal/queue/dlq", Some("limit=1"), Some(admin_token)),
    )
  assert page1.status == 200
  let item_decoder = {
    use jid <- decode.field("job_id", decode.int)
    use failed_at <- decode.field("failed_at", decode.int)
    decode.success(#(jid, failed_at))
  }
  let assert Ok([#(id_p1, ts_p1)]) =
    json.parse(page1.body, decode.at(["items"], decode.list(item_decoder)))
  let page2 =
    http_internal.handle(
      deps,
      admin_cfg,
      req_get(
        "/internal/queue/dlq",
        Some(
          "limit=1&before_failed_at="
          <> int.to_string(ts_p1)
          <> "&before_job_id="
          <> int.to_string(id_p1),
        ),
        Some(admin_token),
      ),
    )
  assert page2.status == 200
  let assert Ok([#(id_p2, _ts_p2)]) =
    json.parse(page2.body, decode.at(["items"], decode.list(item_decoder)))
  assert id_p1 != id_p2

  // POST /internal/queue/dlq/replay replays 1 job and emits WakeUp via notifier
  let replay_resp =
    http_internal.handle(
      deps,
      admin_cfg,
      req_post_json(
        "/internal/queue/dlq/replay",
        json.object([#("job_ids", json.array([id_p1], json.int))]),
        Some(admin_token),
      ),
    )
  assert replay_resp.status == 200
  assert json_int_field(replay_resp.body, "replayed") == 1
  assert process.receive(wake_subject, within: 500)
    == Ok(notifier.WakeUp(bcl_topic.topic_name()))

  // POST /internal/queue/dlq/discard removes the other failed job
  let discard_resp =
    http_internal.handle(
      deps,
      admin_cfg,
      req_post_json(
        "/internal/queue/dlq/discard",
        json.object([#("job_ids", json.array([id_p2], json.int))]),
        Some(admin_token),
      ),
    )
  assert discard_resp.status == 200
  assert json_int_field(discard_resp.body, "discarded") == 1

  let health_final =
    http_internal.handle(
      deps,
      admin_cfg,
      req_get("/internal/queue/health", None, Some(admin_token)),
    )
  assert health_final.status == 200
  assert json_int_field(health_final.body, "failed_dlq") == 0
  assert json_int_field(health_final.body, "ready_total") == 1

  let overflow_resp =
    http_internal.handle(
      deps,
      admin_cfg,
      req_post_json(
        "/internal/queue/dlq/replay",
        json.object([
          #("job_ids", json.array([9_223_372_036_854_775_808], json.int)),
        ]),
        Some(admin_token),
      ),
    )
  assert overflow_resp.status == 400

  notif.unsubscribe(sub_handle)
}

pub fn internal_login_extend_and_cancel_routes_test() {
  let #(deps, clock, trusted_cfg, pub_cfg) =
    make_env("https://id.example.com", http_internal.TrustedDirectOnly)
  let signed_cfg =
    default_internal_cfg(
      iss_uri("https://id.example.com"),
      http_internal.SignedAssertionOnly,
    )

  // Setup keyring + public client via internal routes.
  assert http_internal.handle(
      deps,
      trusted_cfg,
      req_post_json(
        "/internal/keyring/init",
        json.object([#("key_id", json.string("ext-k1"))]),
        Some(admin_token),
      ),
    ).status
    == 201
  assert http_internal.handle(
      deps,
      trusted_cfg,
      req_post_json(
        "/internal/clients/public",
        json.object([
          #("client_id", json.string("pub-int-login")),
          #(
            "redirect_uris",
            json.array(["https://spa.example.com/cb"], json.string),
          ),
          #("allowed_scopes", json.array(["openid"], json.string)),
          #("allowed_resources", json.array([], json.string)),
        ]),
        Some(admin_token),
      ),
    ).status
    == 201

  let start_flow = fn(state_val: String) {
    let r =
      http_public.handle(
        deps,
        pub_cfg,
        request.new()
          |> request.set_method(Get)
          |> request.set_scheme(http.Https)
          |> request.set_host("id.example.com")
          |> request.set_path("/oauth/authorize")
          |> fn(req) {
            request.Request(
              ..req,
              query: Some(
                uri.query_to_string([
                  #("response_type", "code"),
                  #("client_id", "pub-int-login"),
                  #("redirect_uri", "https://spa.example.com/cb"),
                  #("scope", "openid"),
                  #("code_challenge", pkce_challenge(pkce_verifier)),
                  #("code_challenge_method", "S256"),
                  #("state", state_val),
                ]),
              ),
            )
          },
      )
    let fid_str = query_param(parse_location_uri(r), "flow_id")
    let assert Ok(fid_val) = mikoshi_kernel.new_auth_flow_id(fid_str)
    let assert Ok(fc_name) = credential.flow_browser_cookie_name(fid_val)
    #(fid_str, fc_name, extract_cookie_pair(r, fc_name))
  }

  // Auth, scope, method, content-type, size, and payload validation across both routes.
  list.each(["/internal/login/extend", "/internal/login/cancel"], fn(path) {
    let r_no_auth =
      http_internal.handle(
        deps,
        trusted_cfg,
        req_post_json(
          path,
          json.object([#("flow_id", json.string("flow-x"))]),
          None,
        ),
      )
    assert r_no_auth.status == 401
    assert json_string_field(r_no_auth.body, "error") == "unauthorized"
    assert response.get_header(r_no_auth, "www-authenticate")
      == Ok("Bearer realm=\"kukuri-internal\"")
    assert_internal_headers(r_no_auth)

    let r_bad_auth =
      http_internal.handle(
        deps,
        trusted_cfg,
        req_post_json(
          path,
          json.object([#("flow_id", json.string("flow-x"))]),
          Some("invalid-token-0123456789abcdef0123456789"),
        ),
      )
    assert r_bad_auth.status == 401
    assert json_string_field(r_bad_auth.body, "error") == "unauthorized"
    assert_internal_headers(r_bad_auth)

    let r_scope =
      http_internal.handle(
        deps,
        trusted_cfg,
        req_post_json(
          path,
          json.object([#("flow_id", json.string("flow-x"))]),
          Some(admin_token),
        ),
      )
    assert r_scope.status == 403
    assert json_string_field(r_scope.body, "error") == "insufficient_scope"
    assert_internal_headers(r_scope)

    let m_resp =
      http_internal.handle(
        deps,
        trusted_cfg,
        req_get(path, None, Some(login_token)),
      )
    assert m_resp.status == 405
    assert response.get_header(m_resp, "allow") == Ok("POST")
    assert_internal_headers(m_resp)

    let r_ct =
      http_internal.handle(
        deps,
        trusted_cfg,
        req_post_raw(
          path,
          "flow_id=flow-x",
          Some("application/x-www-form-urlencoded"),
          Some(login_token),
        ),
      )
    assert r_ct.status == 400
    assert json_string_field(r_ct.body, "error") == "invalid_request"
    assert_internal_headers(r_ct)

    let r_big =
      http_internal.handle(
        deps,
        trusted_cfg,
        req_post_raw(
          path,
          "{\"flow_id\":\"" <> string.repeat("a", 17_000) <> "\"}",
          Some("application/json"),
          Some(login_token),
        ),
      )
    assert r_big.status == 413
    assert json_string_field(r_big.body, "error") == "invalid_request"
    assert_internal_headers(r_big)

    list.each(
      [
        json.object([
          #("flow_id", json.string("flow-x")),
          #("extra", json.string("nope")),
        ]),
        json.object([]),
        json.object([#("flow_id", json.string("bad\nflow"))]),
      ],
      fn(payload) {
        let r_bad =
          http_internal.handle(
            deps,
            trusted_cfg,
            req_post_json(path, payload, Some(login_token)),
          )
        assert r_bad.status == 400
        assert json_string_field(r_bad.body, "error") == "invalid_request"
        assert_internal_headers(r_bad)
      },
    )

    let r_query =
      http_internal.handle(
        deps,
        trusted_cfg,
        req_post_json(
          path,
          json.object([#("flow_id", json.string("flow-x"))]),
          Some(login_token),
        )
          |> fn(r) { request.Request(..r, query: Some("a=1")) },
      )
    assert r_query.status == 400
    assert json_string_field(r_query.body, "error") == "invalid_request"
    assert_internal_headers(r_query)

    let r_missing =
      http_internal.handle(
        deps,
        trusted_cfg,
        req_post_json(
          path,
          json.object([#("flow_id", json.string("flow-missing"))]),
          Some(login_token),
        ),
      )
    assert r_missing.status == 404
    assert json_string_field(r_missing.body, "error") == "invalid_request"
    assert json_string_field(r_missing.body, "error_description")
      == "resource not found"
    assert_internal_headers(r_missing)
  })

  // SignedAssertionOnly mode: extend & cancel both succeed; cancel returns opaque verifier
  // (never disclosing redirect_uri or state over S2S) and clears flow cookie on callback hop.
  let #(fid1, fc1_name, fc1_pair) = start_flow("st-signed")
  let _ = fake_clock.advance_seconds(clock, 100)
  let ext1 =
    http_internal.handle(
      deps,
      signed_cfg,
      req_post_json(
        "/internal/login/extend",
        json.object([#("flow_id", json.string(fid1))]),
        Some(login_token),
      ),
    )
  assert ext1.status == 200
  assert_internal_headers(ext1)
  assert json_string_field(ext1.body, "flow_id") == fid1
  assert json_int_field(ext1.body, "expires_at")
    == 1_700_000_100 + deps.config.login_ttl_seconds
  assert json_int_field(ext1.body, "remaining_seconds")
    == deps.config.login_ttl_seconds

  let cancel1 =
    http_internal.handle(
      deps,
      signed_cfg,
      req_post_json(
        "/internal/login/cancel",
        json.object([#("flow_id", json.string(fid1))]),
        Some(login_token),
      ),
    )
  assert cancel1.status == 200
  assert_internal_headers(cancel1)
  assert json_string_field(cancel1.body, "flow_id") == fid1
  assert !string.contains(cancel1.body, "redirect_to")
  assert !string.contains(cancel1.body, "spa.example.com")
  assert !string.contains(cancel1.body, "st-signed")
  let cancel1_verifier = json_string_field(cancel1.body, "verifier")

  // Cancelling again or completing while LoginCancelledPendingReturn -> 409 conflict.
  let r_dup_cancel =
    http_internal.handle(
      deps,
      signed_cfg,
      req_post_json(
        "/internal/login/cancel",
        json.object([#("flow_id", json.string(fid1))]),
        Some(login_token),
      ),
    )
  assert r_dup_cancel.status == 409
  assert json_string_field(r_dup_cancel.body, "error") == "invalid_request"
  assert_internal_headers(r_dup_cancel)

  let r_ext_cancelled =
    http_internal.handle(
      deps,
      trusted_cfg,
      req_post_json(
        "/internal/login/extend",
        json.object([#("flow_id", json.string(fid1))]),
        Some(login_token),
      ),
    )
  assert r_ext_cancelled.status == 409
  assert json_string_field(r_ext_cancelled.body, "error") == "invalid_request"
  assert_internal_headers(r_ext_cancelled)

  let r_complete_cancelled =
    http_internal.handle(
      deps,
      trusted_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(fid1)),
          #("subject", json.string("user-1")),
          #("authenticated_at", json.int(1_700_000_100)),
          #("amr", json.array(["pwd"], json.string)),
        ]),
        Some(login_token),
      ),
    )
  assert r_complete_cancelled.status == 409
  assert json_string_field(r_complete_cancelled.body, "error")
    == "invalid_request"
  assert_internal_headers(r_complete_cancelled)

  // Wrong flow cookie on cancel callback -> 403 without terminating the flow.
  let assert Ok(fid1_val) = mikoshi_kernel.new_auth_flow_id(fid1)
  let assert Ok(forged_fc1) =
    credential.new_flow_browser_cookie(
      fid1_val,
      "forged-cookie-secret-0123456789abcdef012345",
    )
  let cb_bad_cookie =
    http_public.handle(
      deps,
      pub_cfg,
      request.new()
        |> request.set_method(Get)
        |> request.set_scheme(http.Https)
        |> request.set_host("id.example.com")
        |> request.set_path("/oauth/login/callback")
        |> fn(r) {
          request.Request(
            ..r,
            query: Some(uri.query_to_string([#("verifier", cancel1_verifier)])),
          )
        }
        |> request.set_header("sec-fetch-site", "cross-site")
        |> request.set_header(
          "cookie",
          fc1_name
            <> "="
            <> credential.flow_browser_cookie_to_string(forged_fc1),
        ),
    )
  assert cb_bad_cookie.status == 403
  assert json_string_field(cb_bad_cookie.body, "error") == "access_denied"
  assert response.get_header(cb_bad_cookie, "vary") == Ok("Cookie")
  assert_internal_headers(cb_bad_cookie)

  // Valid cross-site top-level GET /oauth/login/callback?verifier=... clears __Host- flow cookie
  // and 303-redirects to RP with error=access_denied, state, and RFC 9207 iss.
  let cb_cancel_ok =
    http_public.handle(
      deps,
      pub_cfg,
      request.new()
        |> request.set_method(Get)
        |> request.set_scheme(http.Https)
        |> request.set_host("id.example.com")
        |> request.set_path("/oauth/login/callback")
        |> fn(r) {
          request.Request(
            ..r,
            query: Some(uri.query_to_string([#("verifier", cancel1_verifier)])),
          )
        }
        |> request.set_header("sec-fetch-site", "cross-site")
        |> request.set_header("cookie", fc1_pair),
    )
  assert cb_cancel_ok.status == 303
  assert response.get_header(cb_cancel_ok, "vary") == Ok("Cookie")
  let assert Ok(fc1_clear) =
    cb_cancel_ok.headers
    |> list.filter_map(fn(h) {
      case string.lowercase(h.0) == "set-cookie" {
        True -> Ok(h.1)
        False -> Error(Nil)
      }
    })
    |> list.find(fn(line) { string.starts_with(line, fc1_name <> "=") })
  assert string.contains(fc1_clear, "Max-Age=0")
  assert string.contains(fc1_clear, "Secure")
  assert string.contains(fc1_clear, "HttpOnly")
  assert string.contains(fc1_clear, "SameSite=Lax")
  let cancel1_uri = parse_location_uri(cb_cancel_ok)
  assert cancel1_uri.host == Some("spa.example.com")
  assert query_param(cancel1_uri, "error") == "access_denied"
  assert query_param(cancel1_uri, "error_description") == "access denied"
  assert query_param(cancel1_uri, "state") == "st-signed"
  assert query_param(cancel1_uri, "iss") == "https://id.example.com"

  // Wrong cancel verifier & expired cancel verifier -> direct 400 + Max-Age=0 (no Location).
  let #(fid_cv1, fc_cv1_name, fc_cv1_pair) = start_flow("st-cv1")
  let cancel_cv1 =
    http_internal.handle(
      deps,
      signed_cfg,
      req_post_json(
        "/internal/login/cancel",
        json.object([#("flow_id", json.string(fid_cv1))]),
        Some(login_token),
      ),
    )
  assert cancel_cv1.status == 200
  let assert Ok(fid_cv1_val) = mikoshi_kernel.new_auth_flow_id(fid_cv1)
  let assert Ok(bad_cv1) =
    credential.new_login_verifier(
      fid_cv1_val,
      "wrong-cancel-verifier-0123456789abcdef012345",
    )
  let cb_bad_cv1 =
    http_public.handle(
      deps,
      pub_cfg,
      request.new()
        |> request.set_method(Get)
        |> request.set_scheme(http.Https)
        |> request.set_host("id.example.com")
        |> request.set_path("/oauth/login/callback")
        |> fn(r) {
          request.Request(
            ..r,
            query: Some(
              uri.query_to_string([
                #("verifier", credential.login_verifier_to_string(bad_cv1)),
              ]),
            ),
          )
        }
        |> request.set_header("cookie", fc_cv1_pair),
    )
  assert cb_bad_cv1.status == 400
  assert response.get_header(cb_bad_cv1, "location") == Error(Nil)
  let assert Ok(cv1_clear) =
    cb_bad_cv1.headers
    |> list.filter_map(fn(h) {
      case string.lowercase(h.0) == "set-cookie" {
        True -> Ok(h.1)
        False -> Error(Nil)
      }
    })
    |> list.find(fn(line) { string.starts_with(line, fc_cv1_name <> "=") })
  assert string.contains(cv1_clear, "Max-Age=0")

  let #(fid_cv2, fc_cv2_name, fc_cv2_pair) = start_flow("st-cv2")
  let cancel_cv2 =
    http_internal.handle(
      deps,
      signed_cfg,
      req_post_json(
        "/internal/login/cancel",
        json.object([#("flow_id", json.string(fid_cv2))]),
        Some(login_token),
      ),
    )
  assert cancel_cv2.status == 200
  let cv2_ver = json_string_field(cancel_cv2.body, "verifier")
  let _ =
    fake_clock.advance_seconds(clock, deps.config.verifier_ttl_seconds + 1)
  let cb_exp_cv2 =
    http_public.handle(
      deps,
      pub_cfg,
      request.new()
        |> request.set_method(Get)
        |> request.set_scheme(http.Https)
        |> request.set_host("id.example.com")
        |> request.set_path("/oauth/login/callback")
        |> fn(r) {
          request.Request(
            ..r,
            query: Some(uri.query_to_string([#("verifier", cv2_ver)])),
          )
        }
        |> request.set_header("cookie", fc_cv2_pair),
    )
  assert cb_exp_cv2.status == 400
  assert response.get_header(cb_exp_cv2, "location") == Error(Nil)
  let assert Ok(cv2_clear) =
    cb_exp_cv2.headers
    |> list.filter_map(fn(h) {
      case string.lowercase(h.0) == "set-cookie" {
        True -> Ok(h.1)
        False -> Error(Nil)
      }
    })
    |> list.find(fn(line) { string.starts_with(line, fc_cv2_name <> "=") })
  assert string.contains(cv2_clear, "Max-Age=0")

  // TrustedDirectOnly mode: extend ACTUALLY hits max_flow_lifetime_seconds cap (exact == assertion).
  let created_at2 =
    mikoshi_kernel.timestamp_to_unix_seconds(fake_clock.as_clock(clock).now())
  let #(fid2, _fc2_name, _fc2_pair) = start_flow("st-trusted")
  let _ = fake_clock.advance_seconds(clock, 700)
  let ext2a =
    http_internal.handle(
      deps,
      trusted_cfg,
      req_post_json(
        "/internal/login/extend",
        json.object([#("flow_id", json.string(fid2))]),
        Some(login_token),
      ),
    )
  assert ext2a.status == 200
  assert_internal_headers(ext2a)
  assert json_int_field(ext2a.body, "expires_at") == created_at2 + 1600
  assert json_int_field(ext2a.body, "remaining_seconds") == 900

  let _ = fake_clock.advance_seconds(clock, 500)
  let ext2b =
    http_internal.handle(
      deps,
      trusted_cfg,
      req_post_json(
        "/internal/login/extend",
        json.object([#("flow_id", json.string(fid2))]),
        Some(login_token),
      ),
    )
  assert ext2b.status == 200
  assert_internal_headers(ext2b)
  // now = created_at2 + 1200, now + 900 = created_at2 + 2100 -> MUST cap at created_at2 + 1800.
  assert json_int_field(ext2b.body, "expires_at") == created_at2 + 1800
  assert json_int_field(ext2b.body, "remaining_seconds") == 600

  assert http_internal.handle(
      deps,
      trusted_cfg,
      req_post_json(
        "/internal/login/complete",
        json.object([
          #("flow_id", json.string(fid2)),
          #("subject", json.string("user-2")),
          #("authenticated_at", json.int(created_at2 + 1200)),
          #("amr", json.array(["pwd"], json.string)),
        ]),
        Some(login_token),
      ),
    ).status
    == 200
  // After complete_external_login (LoginCompletedPendingReturn) -> both extend & cancel return 409.
  list.each(["/internal/login/extend", "/internal/login/cancel"], fn(path) {
    let r_409 =
      http_internal.handle(
        deps,
        trusted_cfg,
        req_post_json(
          path,
          json.object([#("flow_id", json.string(fid2))]),
          Some(login_token),
        ),
      )
    assert r_409.status == 409
    assert json_string_field(r_409.body, "error") == "invalid_request"
    assert_internal_headers(r_409)
  })

  // Expired flow -> 400 with distinct "authorization flow is expired or closed" on both extend & cancel.
  let #(fid3, _fc3_name, _fc3_pair) = start_flow("st-exp")
  let _ = fake_clock.advance_seconds(clock, deps.config.login_ttl_seconds + 1)
  list.each(["/internal/login/extend", "/internal/login/cancel"], fn(path) {
    let r_exp =
      http_internal.handle(
        deps,
        trusted_cfg,
        req_post_json(
          path,
          json.object([#("flow_id", json.string(fid3))]),
          Some(login_token),
        ),
      )
    assert r_exp.status == 400
    assert json_string_field(r_exp.body, "error") == "invalid_request"
    assert json_string_field(r_exp.body, "error_description")
      == "authorization flow is expired or closed"
    assert_internal_headers(r_exp)
  })
}

fn mikoshi_kernel_osid(raw: String) {
  kukuri_session_new_oidc_sid(raw)
}

fn kukuri_session_new_oidc_sid(raw: String) {
  kukuri_session.new_oidc_sid(raw)
}

fn kukuri_session_bcl_job(
  sid_val,
  osid_val,
  sub_val,
  cid_val,
  luri_val,
  now_val,
) {
  kukuri_session.BackChannelLogoutJob(
    session_id: sid_val,
    oidc_sid: osid_val,
    subject: sub_val,
    client_id: cid_val,
    logout_uri: luri_val,
    triggered_at: now_val,
    reason: kukuri_session.AdminRevoked,
  )
}
