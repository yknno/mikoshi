import gleam/bit_array
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/http
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam/uri
import kukuri/crypto/adapter
import kukuri/http/public as http_public
import kukuri/internal/http/client_auth
import kukuri/internal/http/wire
import kukuri/memory/fake_clock
import kukuri/memory/store as memory_store
import kukuri/port/authn
import kukuri/port/crypto as port_crypto
import kukuri/port/id_token_claims
import kukuri/port/store
import kukuri/port/userinfo_claims
import kukuri/usecase/admin_service
import kukuri/usecase/authorize_service
import kukuri/usecase/types
import kukuri_grant/claims
import mikoshi_contracts
import mikoshi_kernel
import mikoshi_kernel/credential

fn iss_uri(raw: String) -> mikoshi_kernel.IssuerUri {
  let assert Ok(u) = mikoshi_kernel.new_issuer_uri(raw)
  u
}

fn res_uri(raw: String) -> mikoshi_kernel.ResourceUri {
  let assert Ok(u) = mikoshi_kernel.new_resource_uri(raw)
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

fn scope(raw: String) -> mikoshi_kernel.Scope {
  let assert Ok(s) = mikoshi_kernel.new_scope(raw)
  s
}

fn cid(raw: String) -> mikoshi_kernel.ClientId {
  let assert Ok(c) = mikoshi_kernel.new_client_id(raw)
  c
}

fn fid(raw: String) -> mikoshi_kernel.AuthFlowId {
  let assert Ok(f) = mikoshi_kernel.new_auth_flow_id(raw)
  f
}

fn kid(raw: String) -> mikoshi_kernel.KeyId {
  let assert Ok(k) = mikoshi_kernel.new_key_id(raw)
  k
}

fn sub(raw: String) -> mikoshi_kernel.Subject {
  let assert Ok(s) = mikoshi_kernel.new_subject(raw)
  s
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

fn http_cfg_for(issuer: mikoshi_kernel.IssuerUri) -> http_public.PublicConfig {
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
) -> #(types.Deps, fake_clock.FakeClock, http_public.PublicConfig) {
  let issuer = iss_uri(issuer_str)
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let s = memory_store.new_store()
  let assert Ok(deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: kp,
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("key-http-1"))
  #(deps, clock, http_cfg_for(issuer))
}

fn register_conf_client(
  deps: types.Deps,
  client_id_str: String,
  redirects: List(String),
) -> String {
  let assert Ok(#(_client, issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid(client_id_str),
      redirect_uris: list.map(redirects, cb_uri),
      allowed_scopes: [
        scope("openid"),
        scope("profile"),
        scope("items:read"),
        scope("offline_access"),
      ],
      allowed_resources: [
        res_uri("https://api-a.example.com"),
        res_uri("https://api-b.example.com"),
      ],
      backchannel_logout_uri: Some(bcl_uri("https://app.example.com/bcl")),
      initial_secret_id: "s1",
    )
  issued.raw_secret
}

fn register_pub_client(
  deps: types.Deps,
  client_id_str: String,
  redirects: List(String),
) -> Nil {
  let assert Ok(_) =
    admin_service.register_public_client(
      deps: deps,
      id: cid(client_id_str),
      redirect_uris: list.map(redirects, cb_uri),
      allowed_scopes: [
        scope("openid"),
        scope("profile"),
        scope("items:read"),
      ],
      allowed_resources: [
        res_uri("https://api-a.example.com"),
        res_uri("https://api-b.example.com"),
      ],
      backchannel_logout_uri: None,
    )
  Nil
}

fn req_get(path: String, query: Option(String)) -> Request(String) {
  request.new()
  |> request.set_method(http.Get)
  |> request.set_scheme(http.Https)
  |> request.set_host("id.example.com")
  |> request.set_path(path)
  |> fn(r) { request.Request(..r, query: query) }
}

fn req_post_form(
  path: String,
  pairs: List(#(String, String)),
) -> Request(String) {
  request.new()
  |> request.set_method(http.Post)
  |> request.set_scheme(http.Https)
  |> request.set_host("id.example.com")
  |> request.set_path(path)
  |> request.set_header("content-type", "application/x-www-form-urlencoded")
  |> request.set_body(uri.query_to_string(pairs))
}

fn req_post_json(path: String, body: json.Json) -> Request(String) {
  request.new()
  |> request.set_method(http.Post)
  |> request.set_scheme(http.Https)
  |> request.set_host("id.example.com")
  |> request.set_path(path)
  |> request.set_header("content-type", "application/json")
  |> request.set_body(json.to_string(body))
}

fn set_cookie_headers(resp: Response(String)) -> List(String) {
  resp.headers
  |> list.filter_map(fn(h) {
    case string.lowercase(h.0) == "set-cookie" {
      True -> Ok(h.1)
      False -> Error(Nil)
    }
  })
}

fn find_set_cookie_line(resp: Response(String), name: String) -> String {
  let assert Ok(line) =
    set_cookie_headers(resp)
    |> list.find(fn(line) { string.starts_with(line, name <> "=") })
  line
}

fn extract_cookie_pair(resp: Response(String), name: String) -> String {
  let line = find_set_cookie_line(resp, name)
  let assert Ok(#(pair, _)) = string.split_once(line, ";")
  pair
}

fn assert_host_cookie_attrs(line: String) -> Nil {
  assert string.contains(line, "Secure")
  assert string.contains(line, "HttpOnly")
  assert string.contains(line, "SameSite=Lax")
  assert string.contains(line, "Path=/")
  assert !string.contains(line, "Domain=")
}

fn assert_no_store_security_headers(resp: Response(String)) -> Nil {
  assert response.get_header(resp, "x-content-type-options") == Ok("nosniff")
  assert response.get_header(resp, "referrer-policy") == Ok("no-referrer")
  assert response.get_header(resp, "x-frame-options") == Ok("DENY")
  assert response.get_header(resp, "cache-control") == Ok("no-store")
  assert response.get_header(resp, "pragma") == Ok("no-cache")
}

fn decode_json_string_field(raw: String, field: String) -> String {
  let decoder = {
    use v <- decode.field(field, decode.string)
    decode.success(v)
  }
  let assert Ok(val) = json.parse(raw, decoder)
  val
}

fn decode_optional_string_field(raw: String, field: String) -> Option(String) {
  let decoder = {
    use v <- decode.optional_field(field, None, decode.optional(decode.string))
    decode.success(v)
  }
  let assert Ok(val) = json.parse(raw, decoder)
  val
}

fn parse_location_uri(resp: Response(String)) -> uri.Uri {
  assert resp.status == 303
  assert resp.body == ""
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

fn fragment_param(u: uri.Uri, key: String) -> String {
  let assert Some(f) = u.fragment
  let assert Ok(pairs) = uri.parse_query(f)
  let assert Ok(v) = list.key_find(pairs, key)
  v
}

fn verify_jwt_with_jwks_json(
  jwks_body: String,
  jwt: String,
  expected_typ: claims.JwtTyp,
) -> String {
  let jwk_decoder = {
    use kid_s <- decode.field("kid", decode.string)
    use kty <- decode.field("kty", decode.string)
    use use_ <- decode.field("use", decode.string)
    use alg <- decode.field("alg", decode.string)
    use n <- decode.field("n", decode.string)
    use e <- decode.field("e", decode.string)
    decode.success(#(kid_s, kty, use_, alg, n, e))
  }
  let doc_decoder = {
    use keys <- decode.field("keys", decode.list(jwk_decoder))
    decode.success(keys)
  }
  let assert Ok(keys) = json.parse(jwks_body, doc_decoder)
  let assert Ok(jwt_kid) = adapter.extract_jws_kid(jwt)
  let assert Ok(#(_k, kty, use_, k_alg, n, e)) =
    list.find(keys, fn(entry) { entry.0 == jwt_kid })
  assert kty == "RSA"
  assert use_ == "sig"
  assert k_alg == "RS256"
  assert adapter.verify_rs256_jws(jwt, expected_typ, n, e)
  let assert [_hdr_b64, payload_b64, _sig_b64] = string.split(jwt, ".")
  let assert Ok(payload_bytes) = adapter.base64url_decode(payload_b64)
  let assert Ok(payload_str) = bit_array.to_string(payload_bytes)
  payload_str
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

pub fn http_public_config_validation_test() {
  let issuer = iss_uri("https://id.example.com")
  // Same-origin HTTPS consent + external HTTPS login is permitted.
  let assert Ok(_) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://yata.example.com/login",
      consent_ui_url: "https://id.example.com/consent",
    )
  // Default port :443 matches issuer origin.
  let assert Ok(_) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://id.example.com/login",
      consent_ui_url: "https://id.example.com:443/consent",
    )
  // Cross-origin consent UI URL MUST be rejected.
  let assert Error(http_public.InvalidConsentUiUrl(_)) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://yata.example.com/login",
      consent_ui_url: "https://consent.example.com/approve",
    )
  // Non-default port mismatch on consent UI URL MUST be rejected.
  let assert Error(http_public.InvalidConsentUiUrl(_)) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://yata.example.com/login",
      consent_ui_url: "https://id.example.com:8443/consent",
    )
  // Plain http:// (even loopback) MUST be rejected for both login and consent UI URLs.
  let assert Error(http_public.InvalidConsentUiUrl(_)) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://yata.example.com/login",
      consent_ui_url: "http://127.0.0.1:3000/consent",
    )
  let assert Error(http_public.InvalidLoginUiUrl(_)) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "http://127.0.0.1:3000/login",
      consent_ui_url: "https://id.example.com/consent",
    )
  // Custom native schemes MUST be rejected.
  let assert Error(http_public.InvalidConsentUiUrl(_)) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://yata.example.com/login",
      consent_ui_url: "com.example.app:/consent",
    )
  // Reserved /.well-known and /oauth paths on the issuer origin MUST be rejected.
  let assert Error(http_public.InvalidConsentUiUrl(_)) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://yata.example.com/login",
      consent_ui_url: "https://id.example.com/oauth/consent",
    )
  let assert Error(http_public.InvalidConsentUiUrl(_)) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://yata.example.com/login",
      consent_ui_url: "https://id.example.com/.well-known/jwks.json",
    )
  let tenant_issuer = iss_uri("https://id.example.com/tenant1")
  let assert Error(http_public.InvalidLoginUiUrl(_)) =
    http_public.new_config(
      issuer: tenant_issuer,
      login_ui_url: "https://id.example.com/tenant1/oauth/login",
      consent_ui_url: "https://id.example.com/tenant1/consent",
    )
  // Body byte limits.
  let assert Error(http_public.InvalidMaxBodyBytes(0)) =
    http_public.new_config_with_limits(
      issuer: issuer,
      login_ui_url: "https://yata.example.com/login",
      consent_ui_url: "https://id.example.com/consent",
      max_body_bytes: 0,
    )
  let assert Error(http_public.InvalidMaxBodyBytes(65_537)) =
    http_public.new_config_with_limits(
      issuer: issuer,
      login_ui_url: "https://yata.example.com/login",
      consent_ui_url: "https://id.example.com/consent",
      max_body_bytes: 65_537,
    )
}

pub fn http_public_discovery_and_jwks_root_and_prefixed_test() {
  let #(deps, _clock, cfg) = make_env("https://id.example.com")
  let oidc =
    http_public.handle(
      deps,
      cfg,
      req_get("/.well-known/openid-configuration", None),
    )
  assert oidc.status == 200
  assert decode_json_string_field(oidc.body, "issuer")
    == "https://id.example.com"
  assert decode_json_string_field(oidc.body, "authorization_endpoint")
    == "https://id.example.com/oauth/authorize"
  assert decode_json_string_field(
      oidc.body,
      "pushed_authorization_request_endpoint",
    )
    == "https://id.example.com/oauth/par"
  assert decode_json_string_field(oidc.body, "revocation_endpoint")
    == "https://id.example.com/oauth/revoke"
  assert response.get_header(oidc, "cache-control") == Ok("public, max-age=300")

  let rfc8414 =
    http_public.handle(
      deps,
      cfg,
      req_get("/.well-known/oauth-authorization-server", None),
    )
  assert rfc8414.status == 200
  assert decode_json_string_field(rfc8414.body, "issuer")
    == "https://id.example.com"

  let jwks =
    http_public.handle(deps, cfg, req_get("/.well-known/jwks.json", None))
  assert jwks.status == 200
  assert string.contains(jwks.body, "\"use\":\"sig\"")
  assert string.contains(jwks.body, "\"kty\":\"RSA\"")
  assert string.contains(jwks.body, "\"alg\":\"RS256\"")
  assert response.get_header(jwks, "cache-control") == Ok("public, max-age=10")

  // Path-prefixed issuer supports both OIDC Discovery §4.1 and RFC 8414 §3.1.
  let #(pdeps, _pclock, pcfg) = make_env("https://id.example.com/tenant1")
  let p_oidc =
    http_public.handle(
      pdeps,
      pcfg,
      req_get("/tenant1/.well-known/openid-configuration", None),
    )
  assert p_oidc.status == 200
  assert decode_json_string_field(p_oidc.body, "issuer")
    == "https://id.example.com/tenant1"
  assert decode_json_string_field(p_oidc.body, "token_endpoint")
    == "https://id.example.com/tenant1/oauth/token"

  let p_rfc8414 =
    http_public.handle(
      pdeps,
      pcfg,
      req_get("/.well-known/oauth-authorization-server/tenant1", None),
    )
  assert p_rfc8414.status == 200
  assert decode_json_string_field(p_rfc8414.body, "issuer")
    == "https://id.example.com/tenant1"

  let p_jwks =
    http_public.handle(
      pdeps,
      pcfg,
      req_get("/tenant1/.well-known/jwks.json", None),
    )
  assert p_jwks.status == 200
  // Root path must 404 when issuer has /tenant1 prefix.
  let wrong_root =
    http_public.handle(pdeps, pcfg, req_get("/.well-known/jwks.json", None))
  assert wrong_root.status == 404
}

pub fn http_public_confidential_full_e2e_test() {
  let #(deps, clock, cfg) = make_env("https://id.example.com")
  let special_secret =
    register_conf_client(deps, "conf-1", ["https://app.example.com/cb"])
  let pkce_ver = "pkce-http-conf-0123456789abcdef0123456789XY"
  let challenge = pkce_challenge(pkce_ver)

  // 1. PAR with RFC 6749 §2.3.1 form-url-encoded client_secret_basic.
  let par_req =
    req_post_form("/oauth/par", [
      #("response_type", "code"),
      #("redirect_uri", "https://app.example.com/cb"),
      #("scope", "openid items:read offline_access"),
      #("resource", "https://api-a.example.com"),
      #("resource", "https://api-b.example.com"),
      #("code_challenge", challenge),
      #("code_challenge_method", "S256"),
      #("state", "st-123"),
      #("nonce", "nn-456"),
    ])
    |> request.set_header(
      "authorization",
      basic_auth_header("conf-1", special_secret),
    )
  let par_resp = http_public.handle(deps, cfg, par_req)
  assert par_resp.status == 201
  assert_no_store_security_headers(par_resp)
  let request_uri = decode_json_string_field(par_resp.body, "request_uri")

  // 2. GET /oauth/authorize -> 303 to Login UI + __Host-kukuri_flow_<id> cookie.
  let auth_resp =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("client_id", "conf-1"),
            #("request_uri", request_uri),
          ]),
        ),
      ),
    )
  let login_loc = parse_location_uri(auth_resp)
  assert_no_store_security_headers(auth_resp)
  assert login_loc.host == Some("login.example.com")
  let flow_id_str = query_param(login_loc, "flow_id")
  let assert Ok(flow_cookie_name) =
    credential.flow_browser_cookie_name(fid(flow_id_str))
  let flow_cookie_line = find_set_cookie_line(auth_resp, flow_cookie_name)
  assert_host_cookie_attrs(flow_cookie_line)
  let flow_cookie_pair = extract_cookie_pair(auth_resp, flow_cookie_name)

  // 3. External login completion + GET /oauth/login/callback -> 303 Consent UI (#csrf_token).
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login_done) =
    authorize_service.complete_external_login(
      deps,
      fid(flow_id_str),
      authn.TrustedDirectLogin(
        subject: sub("user-http-1"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: Some("urn:mikoshi:aal1"),
        claim_material: empty_mat,
      ),
    )
  let cb_req =
    req_get(
      "/oauth/login/callback",
      Some(
        uri.query_to_string([
          #(
            "verifier",
            credential.login_verifier_to_string(login_done.verifier),
          ),
        ]),
      ),
    )
    |> request.set_header("cookie", "prefs=a,b; " <> flow_cookie_pair)
  let cb_resp = http_public.handle(deps, cfg, cb_req)
  let consent_loc = parse_location_uri(cb_resp)
  assert consent_loc.host == Some("id.example.com")
  assert query_param(consent_loc, "flow_id") == flow_id_str
  // csrf_token MUST be in fragment only, never in query string.
  let assert Some(consent_q) = consent_loc.query
  assert !string.contains(consent_q, "csrf_token")
  let csrf_str = fragment_param(consent_loc, "csrf_token")
  let sess_cookie_line =
    find_set_cookie_line(cb_resp, credential.session_cookie_name)
  assert_host_cookie_attrs(sess_cookie_line)
  let sess_cookie_pair =
    extract_cookie_pair(cb_resp, credential.session_cookie_name)

  // 4. GET /oauth/consent prompt JSON.
  let prompt_req =
    req_get(
      "/oauth/consent",
      Some(uri.query_to_string([#("flow_id", flow_id_str)])),
    )
    |> request.set_header(
      "cookie",
      flow_cookie_pair <> "; " <> sess_cookie_pair,
    )
  let prompt_resp = http_public.handle(deps, cfg, prompt_req)
  assert prompt_resp.status == 200
  assert decode_json_string_field(prompt_resp.body, "status")
    == "consent_required"
  assert decode_json_string_field(prompt_resp.body, "subject") == "user-http-1"

  // 5. POST /oauth/consent/approve (JSON mode) -> 200 {"redirect_to": ...} + clears flow cookie.
  let approve_req =
    req_post_json(
      "/oauth/consent/approve",
      json.object([
        #("flow_id", json.string(flow_id_str)),
        #("csrf_token", json.string(csrf_str)),
      ]),
    )
    |> request.set_header("origin", "https://id.example.com")
    |> request.set_header(
      "cookie",
      flow_cookie_pair <> "; " <> sess_cookie_pair,
    )
  let approve_resp = http_public.handle(deps, cfg, approve_req)
  assert approve_resp.status == 200
  assert string.contains(
    find_set_cookie_line(approve_resp, flow_cookie_name),
    "Max-Age=0",
  )
  let redirect_to = decode_json_string_field(approve_resp.body, "redirect_to")
  let assert Ok(cb_u) = uri.parse(redirect_to)
  let auth_code = query_param(cb_u, "code")
  assert query_param(cb_u, "state") == "st-123"
  assert query_param(cb_u, "iss") == "https://id.example.com"

  // 6. POST /oauth/token (authorization_code) -> verifies AT/ID signatures against JWKS endpoint.
  let tok_req =
    req_post_form("/oauth/token", [
      #("grant_type", "authorization_code"),
      #("code", auth_code),
      #("redirect_uri", "https://app.example.com/cb"),
      #("code_verifier", pkce_ver),
      #("resource", "https://api-a.example.com"),
    ])
    |> request.set_header(
      "authorization",
      basic_auth_header("conf-1", special_secret),
    )
  let tok_resp = http_public.handle(deps, cfg, tok_req)
  assert tok_resp.status == 200
  assert_no_store_security_headers(tok_resp)
  let at = decode_json_string_field(tok_resp.body, "access_token")
  let idt = decode_json_string_field(tok_resp.body, "id_token")
  let rt1 = decode_json_string_field(tok_resp.body, "refresh_token")

  let jwks_resp =
    http_public.handle(deps, cfg, req_get("/.well-known/jwks.json", None))
  let at_payload =
    verify_jwt_with_jwks_json(jwks_resp.body, at, claims.AccessTokenJwt)
  assert decode_json_string_field(at_payload, "aud")
    == "https://api-a.example.com"
  let id_payload =
    verify_jwt_with_jwks_json(jwks_resp.body, idt, claims.IdTokenJwt)
  assert decode_json_string_field(id_payload, "nonce") == "nn-456"

  // 7. Refresh rotation -> grace replay -> R-64 replay with multiple resource params revokes grant!
  let rot_req =
    req_post_form("/oauth/token", [
      #("grant_type", "refresh_token"),
      #("refresh_token", rt1),
      #("resource", "https://api-a.example.com"),
    ])
    |> request.set_header(
      "authorization",
      basic_auth_header("conf-1", special_secret),
    )
  let rot_resp = http_public.handle(deps, cfg, rot_req)
  assert rot_resp.status == 200
  let rt2 = decode_json_string_field(rot_resp.body, "refresh_token")
  assert decode_optional_string_field(rot_resp.body, "id_token") == None

  // Grace replay within 10s succeeds and returns the same successor RT.
  let _ = fake_clock.advance_seconds(clock, 5)
  let grace_resp = http_public.handle(deps, cfg, rot_req)
  assert grace_resp.status == 200
  assert decode_json_string_field(grace_resp.body, "refresh_token") == rt2

  // Past grace window: replaying rt1 with multiple resources MUST still trigger R-64 replay revocation.
  let _ = fake_clock.advance_seconds(clock, 10)
  let replay_multi_req =
    req_post_form("/oauth/token", [
      #("grant_type", "refresh_token"),
      #("refresh_token", rt1),
      #("resource", "https://api-a.example.com"),
      #("resource", "https://api-b.example.com"),
    ])
    |> request.set_header(
      "authorization",
      basic_auth_header("conf-1", special_secret),
    )
  let replay_resp = http_public.handle(deps, cfg, replay_multi_req)
  assert replay_resp.status == 400
  assert decode_json_string_field(replay_resp.body, "error") == "invalid_grant"

  // Confirm rt2 is now revoked too (family wiped by R-64).
  let rt2_after =
    req_post_form("/oauth/token", [
      #("grant_type", "refresh_token"),
      #("refresh_token", rt2),
      #("resource", "https://api-a.example.com"),
    ])
    |> request.set_header(
      "authorization",
      basic_auth_header("conf-1", special_secret),
    )
  let rt2_after_resp = http_public.handle(deps, cfg, rt2_after)
  assert rt2_after_resp.status == 400
  assert decode_json_string_field(rt2_after_resp.body, "error")
    == "invalid_grant"

  // 8. RFC 7009 /oauth/revoke: bad auth -> 401 + WWW-Authenticate even with missing token; valid auth + missing token -> 400.
  let bad_rev =
    req_post_form("/oauth/revoke", [])
    |> request.set_header(
      "authorization",
      basic_auth_header("conf-1", "wrong-secret"),
    )
  let bad_rev_resp = http_public.handle(deps, cfg, bad_rev)
  assert bad_rev_resp.status == 401
  assert response.get_header(bad_rev_resp, "www-authenticate")
    == Ok("Basic realm=\"kukuri\", charset=\"UTF-8\"")

  let blank_rev =
    req_post_form("/oauth/revoke", [])
    |> request.set_header(
      "authorization",
      basic_auth_header("conf-1", special_secret),
    )
  let blank_rev_resp = http_public.handle(deps, cfg, blank_rev)
  assert blank_rev_resp.status == 400
  assert decode_json_string_field(blank_rev_resp.body, "error")
    == "invalid_request"

  let ok_rev =
    req_post_form("/oauth/revoke", [
      #("token", rt2),
      #("token_type_hint", "refresh_token"),
    ])
    |> request.set_header(
      "authorization",
      basic_auth_header("conf-1", special_secret),
    )
  let ok_rev_resp = http_public.handle(deps, cfg, ok_rev)
  assert ok_rev_resp.status == 200
  assert ok_rev_resp.body == ""

  // 9. POST /oauth/logout enforces Origin and clears __Host-kukuri_session unconditionally.
  let bad_logout =
    req_post_form("/oauth/logout", [])
    |> request.set_header("origin", "https://evil.example.com")
    |> request.set_header("cookie", sess_cookie_pair)
  assert http_public.handle(deps, cfg, bad_logout).status == 403

  let ok_logout =
    req_post_form("/oauth/logout", [])
    |> request.set_header("origin", "https://id.example.com")
    |> request.set_header("cookie", sess_cookie_pair)
  let logout_resp = http_public.handle(deps, cfg, ok_logout)
  assert logout_resp.status == 200
  assert decode_json_string_field(logout_resp.body, "status") == "logged_out"
  let cleared_sess =
    find_set_cookie_line(logout_resp, credential.session_cookie_name)
  assert_host_cookie_attrs(cleared_sess)
  assert string.contains(cleared_sess, "Max-Age=0")
}

pub fn http_public_skipped_consent_cookies_and_sso_fast_path_test() {
  let #(deps, _clock, cfg) = make_env("https://id.example.com")
  register_pub_client(deps, "pub-1", [
    "https://spa.example.com/cb?mode=popup",
    "com.example.app:/cb",
  ])
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  // Flow 1: Public client direct authorize -> login -> approve (form 303).
  let pkce1 = "pkce-pub-1-0123456789abcdef0123456789ABCDEFGH"
  let auth1 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-1"),
            #("redirect_uri", "https://spa.example.com/cb?mode=popup"),
            #("scope", "openid items:read"),
            #("resource", "https://api-a.example.com"),
            #("code_challenge", pkce_challenge(pkce1)),
            #("code_challenge_method", "S256"),
            #("state", "s1"),
          ]),
        ),
      ),
    )
  let fid1_str = query_param(parse_location_uri(auth1), "flow_id")
  let assert Ok(fc1_name) = credential.flow_browser_cookie_name(fid(fid1_str))
  let fc1_pair = extract_cookie_pair(auth1, fc1_name)
  let assert Ok(l1) =
    authorize_service.complete_external_login(
      deps,
      fid(fid1_str),
      authn.TrustedDirectLogin(
        subject: sub("user-sso"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let cb1 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(l1.verifier)),
          ]),
        ),
      )
        |> request.set_header("cookie", fc1_pair),
    )
  let csrf1 = fragment_param(parse_location_uri(cb1), "csrf_token")
  let sess_pair = extract_cookie_pair(cb1, credential.session_cookie_name)

  // Form-encoded approve returns 303 preserving existing `?mode=popup`.
  let app1 =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/consent/approve", [#("csrf_token", csrf1)])
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc1_pair <> "; " <> sess_pair),
    )
  let app1_loc = parse_location_uri(app1)
  assert query_param(app1_loc, "mode") == "popup"
  assert query_param(app1_loc, "state") == "s1"
  assert query_param(app1_loc, "iss") == "https://id.example.com"
  let _ = query_param(app1_loc, "code")

  // Flow 2: No session cookie, but consent already granted -> login callback skips consent,
  // setting __Host-kukuri_session AND clearing __Host-kukuri_flow_<id> in the same 303!
  let pkce2 = "pkce-pub-2-0123456789abcdef0123456789ABCDEFGH"
  let auth2 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-1"),
            #("redirect_uri", "com.example.app:/cb"),
            #("scope", "openid items:read"),
            #("resource", "https://api-a.example.com"),
            #("code_challenge", pkce_challenge(pkce2)),
            #("code_challenge_method", "S256"),
          ]),
        ),
      ),
    )
  let fid2_str = query_param(parse_location_uri(auth2), "flow_id")
  let assert Ok(fc2_name) = credential.flow_browser_cookie_name(fid(fid2_str))
  let fc2_pair = extract_cookie_pair(auth2, fc2_name)
  let assert Ok(l2) =
    authorize_service.complete_external_login(
      deps,
      fid(fid2_str),
      authn.TrustedDirectLogin(
        subject: sub("user-sso"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let cb2 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(l2.verifier)),
          ]),
        ),
      )
        |> request.set_header("cookie", fc2_pair),
    )
  let cb2_loc = parse_location_uri(cb2)
  assert cb2_loc.scheme == Some("com.example.app")
  let _ = query_param(cb2_loc, "code")
  let sess2_line = find_set_cookie_line(cb2, credential.session_cookie_name)
  assert_host_cookie_attrs(sess2_line)
  assert !string.contains(sess2_line, "Max-Age=0")
  let fc2_clear = find_set_cookie_line(cb2, fc2_name)
  assert string.contains(fc2_clear, "Max-Age=0")

  // Flow 3: Active session + covered consent -> single-hop SSO redirect without setting/clearing flow cookie.
  let pkce3 = "pkce-pub-3-0123456789abcdef0123456789ABCDEFGH"
  let auth3 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-1"),
            #("redirect_uri", "https://spa.example.com/cb?mode=popup"),
            #("scope", "openid items:read"),
            #("resource", "https://api-a.example.com"),
            #("code_challenge", pkce_challenge(pkce3)),
            #("code_challenge_method", "S256"),
          ]),
        ),
      )
        |> request.set_header("cookie", sess_pair),
    )
  let auth3_loc = parse_location_uri(auth3)
  assert query_param(auth3_loc, "mode") == "popup"
  let _ = query_param(auth3_loc, "code")
  assert set_cookie_headers(auth3) == []
}

pub fn http_public_consent_lifecycle_and_login_extend_cancel_test() {
  let #(deps, clock, cfg) = make_env("https://id.example.com")
  register_pub_client(deps, "pub-life", ["https://spa.example.com/cb"])
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  let start_flow = fn(pkce_ver: String) {
    let r =
      http_public.handle(
        deps,
        cfg,
        req_get(
          "/oauth/authorize",
          Some(
            uri.query_to_string([
              #("response_type", "code"),
              #("client_id", "pub-life"),
              #("redirect_uri", "https://spa.example.com/cb"),
              #("scope", "openid items:read"),
              #("resource", "https://api-a.example.com"),
              #("code_challenge", pkce_challenge(pkce_ver)),
              #("code_challenge_method", "S256"),
              #("state", "st-life"),
            ]),
          ),
        ),
      )
    let fid_str = query_param(parse_location_uri(r), "flow_id")
    let assert Ok(fc_name) = credential.flow_browser_cookie_name(fid(fid_str))
    #(fid_str, fc_name, extract_cookie_pair(r, fc_name))
  }

  // Login extend (CSRF rejected without Origin) + cancel (JSON).
  let #(fid1, fc1_name, fc1_pair) =
    start_flow("pkce-life-1-0123456789abcdef0123456789ABCDEFGH")
  assert http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/login/extend",
        json.object([#("flow_id", json.string(fid1))]),
      )
        |> request.set_header("cookie", fc1_pair),
    ).status
    == 403
  let ext_login =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/login/extend",
        json.object([#("flow_id", json.string(fid1))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc1_pair),
    )
  assert ext_login.status == 200
  assert decode_json_string_field(ext_login.body, "flow_id") == fid1

  let cancel_resp =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/login/cancel",
        json.object([#("flow_id", json.string(fid1))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc1_pair),
    )
  assert cancel_resp.status == 200
  assert string.contains(
    find_set_cookie_line(cancel_resp, fc1_name),
    "Max-Age=0",
  )
  let assert Ok(cancel_u) =
    uri.parse(decode_json_string_field(cancel_resp.body, "redirect_to"))
  assert query_param(cancel_u, "error") == "access_denied"

  // Consent extend + deny (form 303).
  let #(fid2, fc2_name, fc2_pair) =
    start_flow("pkce-life-2-0123456789abcdef0123456789ABCDEFGH")
  let assert Ok(l2) =
    authorize_service.complete_external_login(
      deps,
      fid(fid2),
      authn.TrustedDirectLogin(
        subject: sub("user-life"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let cb2 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(l2.verifier)),
          ]),
        ),
      )
        |> request.set_header("cookie", fc2_pair),
    )
  let csrf2 = fragment_param(parse_location_uri(cb2), "csrf_token")
  let sess_pair = extract_cookie_pair(cb2, credential.session_cookie_name)

  let ext_consent =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/consent/extend", [#("flow_id", fid2)])
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc2_pair <> "; " <> sess_pair),
    )
  assert ext_consent.status == 200

  let deny_resp =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/consent/deny", [#("csrf_token", csrf2)])
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc2_pair <> "; " <> sess_pair),
    )
  let deny_loc = parse_location_uri(deny_resp)
  assert query_param(deny_loc, "error") == "access_denied"
  assert string.contains(find_set_cookie_line(deny_resp, fc2_name), "Max-Age=0")

  // Consent prompt statuses: code_already_issued & expired.
  let #(fid3, fc3_name, fc3_pair) =
    start_flow("pkce-life-3-0123456789abcdef0123456789ABCDEFGH")
  let assert Ok(l3) =
    authorize_service.complete_external_login(
      deps,
      fid(fid3),
      authn.TrustedDirectLogin(
        subject: sub("user-life"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let cb3 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(l3.verifier)),
          ]),
        ),
      )
        |> request.set_header("cookie", fc3_pair),
    )
  let csrf3 = fragment_param(parse_location_uri(cb3), "csrf_token")
  let sess3_pair = extract_cookie_pair(cb3, credential.session_cookie_name)
  let _ =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/consent/approve", [])
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("x-kukuri-csrf-token", csrf3)
        |> request.set_header("cookie", fc3_pair <> "; " <> sess3_pair),
    )
  let issued_prompt =
    http_public.handle(
      deps,
      cfg,
      req_get("/oauth/consent", Some(uri.query_to_string([#("flow_id", fid3)])))
        |> request.set_header("cookie", fc3_pair <> "; " <> sess3_pair),
    )
  assert issued_prompt.status == 200
  assert decode_json_string_field(issued_prompt.body, "status")
    == "code_already_issued"
  assert string.contains(issued_prompt.body, "redirect_to")
  let _ = fc3_name

  // Flow 4: Expired consent prompt clears flow cookie and returns status: "expired".
  let #(fid4, fc4_name, fc4_pair) =
    start_flow("pkce-life-4-0123456789abcdef0123456789ABCDEFGH")
  let assert Ok(l4) =
    authorize_service.complete_external_login(
      deps,
      fid(fid4),
      authn.TrustedDirectLogin(
        subject: sub("user-life-exp"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let cb4 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(l4.verifier)),
          ]),
        ),
      )
        |> request.set_header("cookie", fc4_pair),
    )
  let sess4_pair = extract_cookie_pair(cb4, credential.session_cookie_name)
  let _ = fake_clock.advance_seconds(clock, 901)
  let exp_prompt =
    http_public.handle(
      deps,
      cfg,
      req_get("/oauth/consent", Some(uri.query_to_string([#("flow_id", fid4)])))
        |> request.set_header("cookie", fc4_pair <> "; " <> sess4_pair),
    )
  assert exp_prompt.status == 200
  assert decode_json_string_field(exp_prompt.body, "status") == "expired"
  assert string.contains(
    find_set_cookie_line(exp_prompt, fc4_name),
    "Max-Age=0",
  )
}

pub fn http_public_security_and_wire_hardening_test() {
  let #(deps, _clock, _default_cfg) = make_env("https://id.example.com")
  let assert Ok(cfg) =
    http_public.new_config_with_limits(
      issuer: iss_uri("https://id.example.com"),
      login_ui_url: "https://login.example.com/sign-in",
      consent_ui_url: "https://id.example.com/consent",
      max_body_bytes: 256,
    )
  let conf_sec_secret =
    register_conf_client(deps, "conf-sec", ["https://conf.example.com/cb"])
  register_pub_client(deps, "pub-sec", ["https://pub.example.com/cb"])

  // Open-redirect blocks: unknown client, unregistered redirect_uri, confidential client direct authorize, extra PAR query param.
  let assert Error(Nil) =
    response.get_header(
      http_public.handle(
        deps,
        cfg,
        req_get(
          "/oauth/authorize",
          Some(
            "response_type=token&client_id=unknown&redirect_uri=https://evil.example/cb",
          ),
        ),
      ),
      "location",
    )
  let assert Error(Nil) =
    response.get_header(
      http_public.handle(
        deps,
        cfg,
        req_get(
          "/oauth/authorize",
          Some(
            "response_type=token&client_id=pub-sec&redirect_uri=https://evil.example/cb",
          ),
        ),
      ),
      "location",
    )
  let assert Error(Nil) =
    response.get_header(
      http_public.handle(
        deps,
        cfg,
        req_get(
          "/oauth/authorize",
          Some(
            "response_type=token&client_id=conf-sec&redirect_uri=https://conf.example.com/cb",
          ),
        ),
      ),
      "location",
    )
  let par_extra =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          "client_id=conf-sec&request_uri=urn:ietf:params:oauth:request_uri:kpr1.f.s&redirect_uri=https://evil.example/cb",
        ),
      ),
    )
  assert par_extra.status == 400
  assert response.get_header(par_extra, "location") == Error(Nil)

  // Verified public client redirectable errors return 303 + iss.
  let bad_rt =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "token"),
            #("client_id", "pub-sec"),
            #("redirect_uri", "https://pub.example.com/cb"),
            #("state", "st-err"),
          ]),
        ),
      ),
    )
  let bad_rt_loc = parse_location_uri(bad_rt)
  assert query_param(bad_rt_loc, "error") == "unsupported_response_type"
  assert query_param(bad_rt_loc, "state") == "st-err"
  assert query_param(bad_rt_loc, "iss") == "https://id.example.com"

  let bad_scope =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-sec"),
            #("redirect_uri", "https://pub.example.com/cb"),
            #("scope", ""),
            #(
              "code_challenge",
              pkce_challenge("v-0123456789abcdef0123456789abcdef0123456789"),
            ),
            #("code_challenge_method", "S256"),
          ]),
        ),
      ),
    )
  assert query_param(parse_location_uri(bad_scope), "error") == "invalid_scope"

  let bad_pkce =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-sec"),
            #("redirect_uri", "https://pub.example.com/cb"),
            #("scope", "openid"),
            #("code_challenge", "too-short"),
            #("code_challenge_method", "S256"),
          ]),
        ),
      ),
    )
  assert query_param(parse_location_uri(bad_pkce), "error") == "invalid_request"

  // Client auth edge cases: dual credentials, mismatched client_id, public client sending secret, bad Basic, PAR containing request_uri.
  let dual_auth =
    req_post_form("/oauth/token", [
      #("grant_type", "authorization_code"),
      #("client_secret", conf_sec_secret),
    ])
    |> request.set_header(
      "authorization",
      basic_auth_header("conf-sec", conf_sec_secret),
    )
  assert http_public.handle(deps, cfg, dual_auth).status == 400

  let mismatch_cid =
    req_post_form("/oauth/token", [
      #("grant_type", "authorization_code"),
      #("client_id", "pub-sec"),
    ])
    |> request.set_header(
      "authorization",
      basic_auth_header("conf-sec", conf_sec_secret),
    )
  assert http_public.handle(deps, cfg, mismatch_cid).status == 400

  let pub_with_secret =
    req_post_form("/oauth/revoke", [
      #("client_id", "pub-sec"),
      #("client_secret", "nope"),
      #("token", "x"),
    ])
  let pub_secret_resp = http_public.handle(deps, cfg, pub_with_secret)
  assert pub_secret_resp.status == 401
  assert response.get_header(pub_secret_resp, "www-authenticate")
    == Ok("Basic realm=\"kukuri\", charset=\"UTF-8\"")

  let bad_basic =
    req_post_form("/oauth/token", [#("grant_type", "authorization_code")])
    |> request.set_header("authorization", "Basic !!!not-base64!!!")
  assert http_public.handle(deps, cfg, bad_basic).status == 401

  let par_with_req_uri =
    req_post_form("/oauth/par", [
      #("request_uri", "urn:ietf:params:oauth:request_uri:kpr1.f.s"),
    ])
    |> request.set_header(
      "authorization",
      basic_auth_header("conf-sec", conf_sec_secret),
    )
  assert http_public.handle(deps, cfg, par_with_req_uri).status == 400

  let unsupported_gt =
    req_post_form("/oauth/token", [
      #("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
      #("client_id", "pub-sec"),
    ])
  let unsupported_gt_resp = http_public.handle(deps, cfg, unsupported_gt)
  assert unsupported_gt_resp.status == 400
  assert decode_json_string_field(unsupported_gt_resp.body, "error")
    == "unsupported_grant_type"

  // Wire hardening: duplicate params, duplicate headers, dot-segments, double slash, 405, 413, duplicate flow cookie.
  assert http_public.handle(
      deps,
      cfg,
      req_get("/oauth/authorize", Some("client_id=a&client_id=b")),
    ).status
    == 400

  let dup_origin =
    req_post_form("/oauth/logout", [])
    |> request.prepend_header("origin", "https://id.example.com")
    |> request.prepend_header("origin", "https://evil.example.com")
  assert http_public.handle(deps, cfg, dup_origin).status == 403

  let dup_auth =
    req_post_form("/oauth/token", [#("grant_type", "refresh_token")])
    |> request.prepend_header(
      "authorization",
      basic_auth_header("conf-sec", conf_sec_secret),
    )
    |> request.prepend_header(
      "authorization",
      basic_auth_header("conf-sec", conf_sec_secret),
    )
  assert http_public.handle(deps, cfg, dup_auth).status == 401

  assert http_public.handle(deps, cfg, req_get("/oauth/../oauth/token", None)).status
    == 404
  assert http_public.handle(deps, cfg, req_get("//oauth/authorize", None)).status
    == 404

  let wrong_method =
    http_public.handle(deps, cfg, req_get("/oauth/token", None))
  assert wrong_method.status == 405
  assert response.get_header(wrong_method, "allow") == Ok("POST")

  let head_auth =
    req_get("/oauth/authorize", None) |> request.set_method(http.Head)
  assert http_public.handle(deps, cfg, head_auth).status == 405

  let big_body =
    request.new()
    |> request.set_method(http.Post)
    |> request.set_path("/oauth/token")
    |> request.set_header("content-type", "application/x-www-form-urlencoded")
    |> request.set_body(string.repeat("a", 300))
  assert http_public.handle(deps, cfg, big_body).status == 413

  let assert Ok(dup_fc_name) =
    credential.flow_browser_cookie_name(fid("flow-x"))
  let dup_fc_req =
    req_get("/oauth/consent", Some("flow_id=flow-x"))
    |> request.set_header(
      "cookie",
      dup_fc_name <> "=kfc1.flow-x.aaa; " <> dup_fc_name <> "=kfc1.flow-x.bbb",
    )
  assert http_public.handle(deps, cfg, dup_fc_req).status == 403
}

pub fn http_public_same_origin_browser_and_vary_test() {
  let #(deps, _clock, cfg) = make_env("https://id.example.com")
  register_pub_client(deps, "pub-so", ["https://spa.example.com/cb"])
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  // Mismatched issuer between deps and PublicConfig returns 500 server_error.
  let wrong_issuer_cfg = http_cfg_for(iss_uri("https://other.example.com"))
  let mismatch_resp =
    http_public.handle(
      deps,
      wrong_issuer_cfg,
      req_get("/.well-known/openid-configuration", None),
    )
  assert mismatch_resp.status == 500
  assert decode_json_string_field(mismatch_resp.body, "error") == "server_error"

  // Start a flow and advance to AwaitingExternalConsent so we can probe Sec-Fetch-Site & Vary.
  let pkce = "pkce-same-origin-0123456789abcdef0123456789ABCDEF"
  let auth =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-so"),
            #("redirect_uri", "https://spa.example.com/cb"),
            #("scope", "openid items:read"),
            #("resource", "https://api-a.example.com"),
            #("code_challenge", pkce_challenge(pkce)),
            #("code_challenge_method", "S256"),
          ]),
        ),
      ),
    )
  assert response.get_header(auth, "vary") == Ok("Cookie")
  let fid_str = query_param(parse_location_uri(auth), "flow_id")
  let assert Ok(fc_name) = credential.flow_browser_cookie_name(fid(fid_str))
  let fc_pair = extract_cookie_pair(auth, fc_name)

  let assert Ok(l1) =
    authorize_service.complete_external_login(
      deps,
      fid(fid_str),
      authn.TrustedDirectLogin(
        subject: sub("user-so"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let cb =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(l1.verifier)),
          ]),
        ),
      )
        |> request.set_header("cookie", fc_pair),
    )
  assert response.get_header(cb, "vary") == Ok("Cookie")
  let csrf = fragment_param(parse_location_uri(cb), "csrf_token")
  let sess_pair = extract_cookie_pair(cb, credential.session_cookie_name)

  // GET /oauth/consent: cross-site, same-site, duplicate Sec-Fetch-Site -> 403; none and same-origin -> 200.
  let get_prompt = fn(sites: List(String)) {
    let base =
      req_get(
        "/oauth/consent",
        Some(uri.query_to_string([#("flow_id", fid_str)])),
      )
      |> request.set_header("cookie", fc_pair <> "; " <> sess_pair)
    let with_sites =
      list.fold(sites, base, fn(r, s) {
        request.prepend_header(r, "sec-fetch-site", s)
      })
    http_public.handle(deps, cfg, with_sites)
  }
  assert get_prompt(["cross-site"]).status == 403
  assert get_prompt(["same-site"]).status == 403
  assert get_prompt(["same-origin", "same-origin"]).status == 403
  let prompt_none = get_prompt(["none"])
  assert prompt_none.status == 200
  assert response.get_header(prompt_none, "vary") == Ok("Cookie")
  let prompt_same = get_prompt(["same-origin"])
  assert prompt_same.status == 200
  assert response.get_header(prompt_same, "vary") == Ok("Cookie")

  // POST endpoints reject cross-site, same-site, and none Sec-Fetch-Site with 403.
  list.each(["cross-site", "same-site", "none"], fn(site) {
    let r =
      req_post_json(
        "/oauth/consent/extend",
        json.object([#("flow_id", json.string(fid_str))]),
      )
      |> request.set_header("origin", "https://id.example.com")
      |> request.set_header("sec-fetch-site", site)
      |> request.set_header("cookie", fc_pair <> "; " <> sess_pair)
    let resp = http_public.handle(deps, cfg, r)
    assert resp.status == 403
    assert response.get_header(resp, "vary") == Ok("Cookie")

    let lo =
      req_post_form("/oauth/logout", [])
      |> request.set_header("origin", "https://id.example.com")
      |> request.set_header("sec-fetch-site", site)
      |> request.set_header("cookie", sess_pair)
    let lo_resp = http_public.handle(deps, cfg, lo)
    assert lo_resp.status == 403
    assert response.get_header(lo_resp, "vary") == Ok("Cookie")
  })

  // Same-origin Sec-Fetch-Site passes on POST /oauth/consent/approve.
  let app_resp =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/approve",
        json.object([
          #("flow_id", json.string(fid_str)),
          #("csrf_token", json.string(csrf)),
        ]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("sec-fetch-site", "same-origin")
        |> request.set_header("cookie", fc_pair <> "; " <> sess_pair),
    )
  assert app_resp.status == 200
  assert response.get_header(app_resp, "vary") == Ok("Cookie")
}

pub fn http_public_client_auth_first_and_r64_precedence_test() {
  let #(deps, clock, cfg) = make_env("https://id.example.com")
  let secret =
    register_conf_client(deps, "conf-post", ["https://app.example.com/cb"])
  let pkce = "pkce-post-auth-0123456789abcdef0123456789ABCDEF"
  let challenge = pkce_challenge(pkce)

  // 1. Wrong client_secret MUST yield 401 invalid_client BEFORE parameter 400 errors on PAR and Token.
  let bad_par_req_uri =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [
        #("client_id", "conf-post"),
        #("client_secret", "wrong"),
        #("request_uri", "urn:ietf:params:oauth:request_uri:kpr1.f.s"),
      ]),
    )
  assert bad_par_req_uri.status == 401
  assert response.get_header(bad_par_req_uri, "www-authenticate")
    == Ok("Basic realm=\"kukuri\", charset=\"UTF-8\"")

  let bad_par_rt =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [
        #("client_id", "conf-post"),
        #("client_secret", "wrong"),
        #("response_type", "token"),
      ]),
    )
  assert bad_par_rt.status == 401

  let bad_tok_missing_gt =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("client_id", "conf-post"),
        #("client_secret", "wrong"),
      ]),
    )
  assert bad_tok_missing_gt.status == 401

  let bad_tok_unsupported_gt =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("client_id", "conf-post"),
        #("client_secret", "wrong"),
        #("grant_type", "client_credentials"),
      ]),
    )
  assert bad_tok_unsupported_gt.status == 401

  let bad_tok_missing_code =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("client_id", "conf-post"),
        #("client_secret", "wrong"),
        #("grant_type", "authorization_code"),
      ]),
    )
  assert bad_tok_missing_code.status == 401

  // 2. client_secret_post happy path -> issue RT1 -> rotate to RT2 -> test R-64 with malformed scope/resource!
  let par =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [
        #("client_id", "conf-post"),
        #("client_secret", secret),
        #("response_type", "code"),
        #("redirect_uri", "https://app.example.com/cb"),
        #("scope", "openid items:read offline_access"),
        #("resource", "https://api-a.example.com"),
        #("code_challenge", challenge),
        #("code_challenge_method", "S256"),
      ]),
    )
  assert par.status == 201
  let req_uri = decode_json_string_field(par.body, "request_uri")

  let auth =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("client_id", "conf-post"),
            #("request_uri", req_uri),
          ]),
        ),
      ),
    )
  let fid_str = query_param(parse_location_uri(auth), "flow_id")
  let assert Ok(fc_name) = credential.flow_browser_cookie_name(fid(fid_str))
  let fc_pair = extract_cookie_pair(auth, fc_name)
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login) =
    authorize_service.complete_external_login(
      deps,
      fid(fid_str),
      authn.TrustedDirectLogin(
        subject: sub("user-r64"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let cb =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(login.verifier)),
          ]),
        ),
      )
        |> request.set_header("cookie", fc_pair),
    )
  let csrf = fragment_param(parse_location_uri(cb), "csrf_token")
  let sess_pair = extract_cookie_pair(cb, credential.session_cookie_name)
  let app =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/consent/approve", [#("csrf_token", csrf)])
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc_pair <> "; " <> sess_pair),
    )
  let code = query_param(parse_location_uri(app), "code")

  let tok =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("client_id", "conf-post"),
        #("client_secret", secret),
        #("grant_type", "authorization_code"),
        #("code", code),
        #("redirect_uri", "https://app.example.com/cb"),
        #("code_verifier", pkce),
        #("resource", "https://api-a.example.com"),
      ]),
    )
  assert tok.status == 200
  let rt1 = decode_json_string_field(tok.body, "refresh_token")

  // Valid unused RT1 with wrong client_secret -> 401 (even with scope="").
  let bad_rt_auth =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("client_id", "conf-post"),
        #("client_secret", "wrong"),
        #("grant_type", "refresh_token"),
        #("refresh_token", rt1),
        #("scope", ""),
      ]),
    )
  assert bad_rt_auth.status == 401

  // Valid unused RT1 with malformed scope="" -> 400 invalid_scope and RT1 remains usable!
  let bad_scope_unused =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("client_id", "conf-post"),
        #("client_secret", secret),
        #("grant_type", "refresh_token"),
        #("refresh_token", rt1),
        #("scope", ""),
      ]),
    )
  assert bad_scope_unused.status == 400
  assert decode_json_string_field(bad_scope_unused.body, "error")
    == "invalid_scope"

  let rot =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("client_id", "conf-post"),
        #("client_secret", secret),
        #("grant_type", "refresh_token"),
        #("refresh_token", rt1),
        #("resource", "https://api-a.example.com"),
      ]),
    )
  assert rot.status == 200
  let rt2 = decode_json_string_field(rot.body, "refresh_token")

  // Advance past grace window and replay RT1 with malformed resource="http://bad" -> MUST trigger R-64 invalid_grant & revoke RT2!
  let _ = fake_clock.advance_seconds(clock, 15)
  let replay_bad_res =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("client_id", "conf-post"),
        #("client_secret", secret),
        #("grant_type", "refresh_token"),
        #("refresh_token", rt1),
        #("resource", "http://bad"),
      ]),
    )
  assert replay_bad_res.status == 400
  assert decode_json_string_field(replay_bad_res.body, "error")
    == "invalid_grant"

  let rt2_after =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("client_id", "conf-post"),
        #("client_secret", secret),
        #("grant_type", "refresh_token"),
        #("refresh_token", rt2),
        #("resource", "https://api-a.example.com"),
      ]),
    )
  assert rt2_after.status == 400
  assert decode_json_string_field(rt2_after.body, "error") == "invalid_grant"
}

pub fn http_public_redirectable_authorize_errors_test() {
  let #(deps, _clock, cfg) = make_env("https://id.example.com")
  register_pub_client(deps, "pub-red", ["https://pub.example.com/cb"])
  let chal = pkce_challenge("pkce-redir-test-0123456789abcdef0123456789ABCDEF")

  let assert_redirects_invalid_request = fn(pairs: List(#(String, String))) {
    let resp =
      http_public.handle(
        deps,
        cfg,
        req_get("/oauth/authorize", Some(uri.query_to_string(pairs))),
      )
    let loc = parse_location_uri(resp)
    assert loc.host == Some("pub.example.com")
    assert query_param(loc, "error") == "invalid_request"
    assert query_param(loc, "error_description") != ""
    assert query_param(loc, "state") == "st-r"
    assert query_param(loc, "iss") == "https://id.example.com"
  }

  let base = [
    #("client_id", "pub-red"),
    #("redirect_uri", "https://pub.example.com/cb"),
    #("state", "st-r"),
  ]
  // Missing response_type.
  assert_redirects_invalid_request(base)
  // Unsupported response_mode.
  assert_redirects_invalid_request([
    #("response_type", "code"),
    #("response_mode", "fragment"),
    ..base
  ])
  // Unsupported request object parameter.
  assert_redirects_invalid_request([
    #("response_type", "code"),
    #("request", "eyJ.abc.def"),
    ..base
  ])
  // Missing code_challenge.
  assert_redirects_invalid_request([
    #("response_type", "code"),
    #("scope", "openid"),
    #("code_challenge_method", "S256"),
    ..base
  ])
  // Plain code_challenge_method.
  assert_redirects_invalid_request([
    #("response_type", "code"),
    #("scope", "openid"),
    #("code_challenge", chal),
    #("code_challenge_method", "plain"),
    ..base
  ])
  // Invalid nonce (blank).
  assert_redirects_invalid_request([
    #("response_type", "code"),
    #("scope", "openid"),
    #("code_challenge", chal),
    #("code_challenge_method", "S256"),
    #("nonce", "   "),
    ..base
  ])
  // Invalid target resource.
  assert_redirects_invalid_request([
    #("response_type", "code"),
    #("scope", "openid"),
    #("code_challenge", chal),
    #("code_challenge_method", "S256"),
    #("resource", "http://not-https.example/api"),
    ..base
  ])

  // Invalid state containing control char MUST NOT redirect!
  let bad_state_resp =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("client_id", "pub-red"),
            #("redirect_uri", "https://pub.example.com/cb"),
            #("response_type", "code"),
            #("scope", "openid"),
            #("code_challenge", chal),
            #("code_challenge_method", "S256"),
            #("state", "bad\nstate"),
          ]),
        ),
      ),
    )
  assert bad_state_resp.status == 400
  assert response.get_header(bad_state_resp, "location") == Error(Nil)
}

pub fn http_public_consent_continue_conflict_session_and_csrf_test() {
  let #(deps, clock, cfg) = make_env("https://id.example.com")
  register_pub_client(deps, "pub-cont", ["https://spa.example.com/cb"])
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  // Flow 1: establish consent + active session, verify forged flow cookie never leaks Location, and test 409 Conflict.
  let pkce1 = "pkce-cont-1-0123456789abcdef0123456789ABCDEFGH"
  let auth1 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-cont"),
            #("redirect_uri", "https://spa.example.com/cb"),
            #("scope", "openid items:read"),
            #("resource", "https://api-a.example.com"),
            #("code_challenge", pkce_challenge(pkce1)),
            #("code_challenge_method", "S256"),
          ]),
        ),
      ),
    )
  let fid1 = query_param(parse_location_uri(auth1), "flow_id")
  let assert Ok(fc1_name) = credential.flow_browser_cookie_name(fid(fid1))
  let fc1_pair = extract_cookie_pair(auth1, fc1_name)
  let forged_fc_pair = fc1_name <> "=kfc1." <> fid1 <> ".forged-secret"
  let assert Ok(l1) =
    authorize_service.complete_external_login(
      deps,
      fid(fid1),
      authn.TrustedDirectLogin(
        subject: sub("user-cont"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )

  // Forged flow cookie on /oauth/login/callback -> 403 direct JSON with NO Location header.
  let forged_cb =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(l1.verifier)),
          ]),
        ),
      )
        |> request.set_header("cookie", forged_fc_pair),
    )
  assert forged_cb.status == 403
  assert response.get_header(forged_cb, "location") == Error(Nil)

  // Legitimate callback succeeds.
  let cb1 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(l1.verifier)),
          ]),
        ),
      )
        |> request.set_header("cookie", fc1_pair),
    )
  let csrf1 = fragment_param(parse_location_uri(cb1), "csrf_token")
  let sess_pair = extract_cookie_pair(cb1, credential.session_cookie_name)

  // CSRF header vs body mismatch and flow_id mismatch -> 403.
  let csrf_mismatch =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/approve",
        json.object([
          #("flow_id", json.string(fid1)),
          #("csrf_token", json.string(csrf1)),
        ]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header(
          "x-kukuri-csrf-token",
          "kcc1." <> fid1 <> ".other",
        )
        |> request.set_header("cookie", fc1_pair <> "; " <> sess_pair),
    )
  assert csrf_mismatch.status == 403

  let fid_mismatch =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/approve",
        json.object([
          #("flow_id", json.string("flow-other")),
          #("csrf_token", json.string(csrf1)),
        ]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc1_pair <> "; " <> sess_pair),
    )
  assert fid_mismatch.status == 403

  // Forged flow cookie on approve & cancel -> 403 without Location.
  let forged_app =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/approve",
        json.object([
          #("flow_id", json.string(fid1)),
          #("csrf_token", json.string(csrf1)),
        ]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", forged_fc_pair <> "; " <> sess_pair),
    )
  assert forged_app.status == 403
  assert response.get_header(forged_app, "location") == Error(Nil)

  // Corrupted session cookie on GET /oauth/consent -> 401 login_required + clears session cookie.
  let bad_sess_prompt =
    http_public.handle(
      deps,
      cfg,
      req_get("/oauth/consent", Some(uri.query_to_string([#("flow_id", fid1)])))
        |> request.set_header(
          "cookie",
          fc1_pair <> "; " <> credential.session_cookie_name <> "=corrupted",
        ),
    )
  assert bad_sess_prompt.status == 401
  assert string.contains(
    find_set_cookie_line(bad_sess_prompt, credential.session_cookie_name),
    "Max-Age=0",
  )

  // First approve succeeds; second approve, deny, and extend return 409 Conflict!
  let app1 =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/approve",
        json.object([
          #("flow_id", json.string(fid1)),
          #("csrf_token", json.string(csrf1)),
        ]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc1_pair <> "; " <> sess_pair),
    )
  assert app1.status == 200
  let dup_app =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/approve",
        json.object([
          #("flow_id", json.string(fid1)),
          #("csrf_token", json.string(csrf1)),
        ]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc1_pair <> "; " <> sess_pair),
    )
  assert dup_app.status == 409
  let post_code_deny =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/deny",
        json.object([
          #("flow_id", json.string(fid1)),
          #("csrf_token", json.string(csrf1)),
        ]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc1_pair <> "; " <> sess_pair),
    )
  assert post_code_deny.status == 409
  let post_code_ext =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/extend",
        json.object([#("flow_id", json.string(fid1))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc1_pair <> "; " <> sess_pair),
    )
  assert post_code_ext.status == 409

  // Flow 2: Leave flow in ConsentSatisfied (no csrf_token), verify GET /oauth/consent & POST /oauth/consent/continue.
  let pkce2 = "pkce-cont-2-0123456789abcdef0123456789ABCDEFGH"
  let auth2 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-cont"),
            #("redirect_uri", "https://spa.example.com/cb"),
            #("scope", "openid items:read"),
            #("resource", "https://api-a.example.com"),
            #("code_challenge", pkce_challenge(pkce2)),
            #("code_challenge_method", "S256"),
          ]),
        ),
      ),
    )
  let fid2 = query_param(parse_location_uri(auth2), "flow_id")
  let assert Ok(fc2_name) = credential.flow_browser_cookie_name(fid(fid2))
  let fc2_pair = extract_cookie_pair(auth2, fc2_name)
  let assert Ok(raw_fc2) = string.split_once(fc2_pair, "=")
  let assert Ok(fc2_obj) = credential.parse_flow_browser_cookie(raw_fc2.1)
  let assert Ok(l2) =
    authorize_service.complete_external_login(
      deps,
      fid(fid2),
      authn.TrustedDirectLogin(
        subject: sub("user-cont"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let assert Ok(types.LoginCallbackCompleted(ret2)) =
    authorize_service.verify_login_callback(deps, fc2_obj, l2.verifier, None)
  let sess2_pair =
    credential.session_cookie_name
    <> "="
    <> credential.session_cookie_to_string(ret2.session_cookie)

  let sat_prompt =
    http_public.handle(
      deps,
      cfg,
      req_get("/oauth/consent", Some(uri.query_to_string([#("flow_id", fid2)])))
        |> request.set_header("cookie", fc2_pair <> "; " <> sess2_pair),
    )
  assert sat_prompt.status == 200
  assert decode_json_string_field(sat_prompt.body, "status")
    == "consent_satisfied"

  let cont_resp =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/continue",
        json.object([#("flow_id", json.string(fid2))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc2_pair <> "; " <> sess2_pair),
    )
  assert cont_resp.status == 200
  assert string.contains(find_set_cookie_line(cont_resp, fc2_name), "Max-Age=0")
  let assert Ok(cont_u) =
    uri.parse(decode_json_string_field(cont_resp.body, "redirect_to"))
  let _ = query_param(cont_u, "code")

  // Expired session cookie on GET /oauth/authorize redirects to login UI and clears session cookie.
  let _ = fake_clock.advance_seconds(clock, 1801)
  let exp_auth =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-cont"),
            #("redirect_uri", "https://spa.example.com/cb"),
            #("scope", "openid"),
            #("code_challenge", pkce_challenge(pkce2)),
            #("code_challenge_method", "S256"),
          ]),
        ),
      )
        |> request.set_header("cookie", sess2_pair),
    )
  assert parse_location_uri(exp_auth).host == Some("login.example.com")
  assert string.contains(
    find_set_cookie_line(exp_auth, credential.session_cookie_name),
    "Max-Age=0",
  )
}

pub fn http_public_status_matrix_503_500_and_wire_edge_cases_test() {
  let issuer = iss_uri("https://id.example.com")
  let cfg = http_cfg_for(issuer)
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))

  // Uninitialized keyring -> 500 on GET /.well-known/jwks.json.
  let assert Ok(empty_deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: memory_store.new_store(),
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: kp,
    )
  assert http_public.handle(
      empty_deps,
      cfg,
      req_get("/.well-known/jwks.json", None),
    ).status
    == 500

  // Failing store (Retryable) -> 503 across public routes including JSON approve mode!
  let failing_store =
    store.new_unified_store(fn(_) {
      Error(store.TransactionStoreError(store.Retryable("db unavailable")))
    })
  let assert Ok(down_deps) =
    types.new_deps(
      config: types.default_config(issuer),
      store: failing_store,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: kp,
    )
  assert http_public.handle(
      down_deps,
      cfg,
      req_get("/.well-known/jwks.json", None),
    ).status
    == 503
  assert http_public.handle(
      down_deps,
      cfg,
      req_post_form("/oauth/par", [#("client_id", "c1")]),
    ).status
    == 503
  assert http_public.handle(
      down_deps,
      cfg,
      req_post_form("/oauth/token", [
        #("client_id", "c1"),
        #("grant_type", "authorization_code"),
      ]),
    ).status
    == 503
  assert http_public.handle(
      down_deps,
      cfg,
      req_post_form("/oauth/revoke", [#("client_id", "c1"), #("token", "x")]),
    ).status
    == 503

  let assert Ok(dummy_sess) =
    credential.new_session_cookie(
      {
        let assert Ok(s) = mikoshi_kernel.new_session_id("sess-down")
        s
      },
      "secret-down-0123456789abcdef0123456789AB",
    )
  assert http_public.handle(
      down_deps,
      cfg,
      req_post_form("/oauth/logout", [])
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header(
          "cookie",
          credential.session_cookie_name
            <> "="
            <> credential.session_cookie_to_string(dummy_sess),
        ),
    ).status
    == 503

  // JSON-mode POST /oauth/consent/approve with failing store returns 503 (NOT 400).
  let #(ok_deps, _ok_clock, ok_cfg) = make_env("https://id.example.com")
  register_pub_client(ok_deps, "pub-503", ["https://spa.example.com/cb"])
  let pkce = "pkce-503-test-0123456789abcdef0123456789ABCDEF"
  let auth =
    http_public.handle(
      ok_deps,
      ok_cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-503"),
            #("redirect_uri", "https://spa.example.com/cb"),
            #("scope", "openid"),
            #("code_challenge", pkce_challenge(pkce)),
            #("code_challenge_method", "S256"),
          ]),
        ),
      ),
    )
  let fid_s = query_param(parse_location_uri(auth), "flow_id")
  let assert Ok(fc_name) = credential.flow_browser_cookie_name(fid(fid_s))
  let fc_pair = extract_cookie_pair(auth, fc_name)
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(l) =
    authorize_service.complete_external_login(
      ok_deps,
      fid(fid_s),
      authn.TrustedDirectLogin(
        subject: sub("u-503"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let cb =
    http_public.handle(
      ok_deps,
      ok_cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(l.verifier)),
          ]),
        ),
      )
        |> request.set_header("cookie", fc_pair),
    )
  let csrf = fragment_param(parse_location_uri(cb), "csrf_token")
  let sess_pair = extract_cookie_pair(cb, credential.session_cookie_name)

  // Wrap ok_deps.store so read succeeds (resolving verified_target) while write fails (503)!
  let write_fail_store =
    store.Store(
      run_transaction: fn(_) {
        Error(store.TransactionStoreError(store.Retryable("write unavailable")))
      },
      run_read_transaction: ok_deps.store.run_read_transaction,
    )
  let write_fail_deps = types.Deps(..ok_deps, store: write_fail_store)
  let approve_503_json =
    http_public.handle(
      write_fail_deps,
      ok_cfg,
      req_post_json(
        "/oauth/consent/approve",
        json.object([
          #("flow_id", json.string(fid_s)),
          #("csrf_token", json.string(csrf)),
        ]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc_pair <> "; " <> sess_pair),
    )
  assert approve_503_json.status == 503
  assert decode_json_string_field(approve_503_json.body, "error")
    == "temporarily_unavailable"
  assert string.contains(approve_503_json.body, "redirect_to")

  let approve_503_form =
    http_public.handle(
      write_fail_deps,
      ok_cfg,
      req_post_form("/oauth/consent/approve", [#("csrf_token", csrf)])
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc_pair <> "; " <> sess_pair),
    )
  assert query_param(parse_location_uri(approve_503_form), "error")
    == "temporarily_unavailable"

  // Content-Type & body parser edge cases.
  let ct_utf8 =
    request.new()
    |> request.set_method(http.Post)
    |> request.set_path("/oauth/token")
    |> request.set_header(
      "content-type",
      "application/x-www-form-urlencoded; charset=\"UTF-8\"",
    )
    |> request.set_body(
      "client_id=pub-503&grant_type=urn:ietf:params:oauth:grant-type:device_code",
    )
  let ct_utf8_resp = http_public.handle(ok_deps, ok_cfg, ct_utf8)
  assert decode_json_string_field(ct_utf8_resp.body, "error")
    == "unsupported_grant_type"

  let ct_latin1 =
    request.set_header(
      ct_utf8,
      "content-type",
      "application/x-www-form-urlencoded; charset=iso-8859-1",
    )
  assert http_public.handle(ok_deps, ok_cfg, ct_latin1).status == 400

  let ct_plain = request.set_header(ct_utf8, "content-type", "text/plain")
  assert http_public.handle(ok_deps, ok_cfg, ct_plain).status == 400

  let ct_dup =
    ct_utf8
    |> request.prepend_header(
      "content-type",
      "application/x-www-form-urlencoded",
    )
  assert http_public.handle(ok_deps, ok_cfg, ct_dup).status == 400

  let bad_json =
    request.new()
    |> request.set_method(http.Post)
    |> request.set_path("/oauth/login/extend")
    |> request.set_header("origin", "https://id.example.com")
    |> request.set_header("content-type", "application/json")
    |> request.set_body("{not-json")
  assert http_public.handle(ok_deps, ok_cfg, bad_json).status == 400

  let wrong_json_type = request.set_body(bad_json, "{\"flow_id\": 123}")
  assert http_public.handle(ok_deps, ok_cfg, wrong_json_type).status == 400

  let bad_query_pct = req_get("/oauth/authorize", Some("client_id=%ZZ"))
  assert http_public.handle(ok_deps, ok_cfg, bad_query_pct).status == 400

  let huge_query =
    req_get("/oauth/authorize", Some("a=" <> string.repeat("x", 8200)))
  assert http_public.handle(ok_deps, ok_cfg, huge_query).status == 400

  // Oversized Cookie header (> 16 KiB) rejected cleanly, and 12,000 trailing spaces completes quickly via O(N) trim.
  let huge_cookie =
    req_get("/oauth/consent", Some("flow_id=flow-x"))
    |> request.set_header("cookie", "pad=" <> string.repeat("x", 17_000))
  assert http_public.handle(ok_deps, ok_cfg, huge_cookie).status == 403

  let padded_spaces_cookie =
    req_get("/oauth/consent", Some("flow_id=" <> fid_s))
    |> request.set_header(
      "cookie",
      fc_pair <> string.repeat(" ", 12_000) <> "; " <> sess_pair,
    )
  assert http_public.handle(ok_deps, ok_cfg, padded_spaces_cookie).status == 200

  // 405 Method Not Allowed + exact Allow header across all public routes.
  let expect_405 = fn(
    path: String,
    wrong_method: http.Method,
    expected_allow: String,
  ) {
    let r =
      req_get(path, None)
      |> request.set_method(wrong_method)
    let resp = http_public.handle(ok_deps, ok_cfg, r)
    assert resp.status == 405
    assert response.get_header(resp, "allow") == Ok(expected_allow)
  }
  expect_405("/.well-known/openid-configuration", http.Post, "GET")
  expect_405("/.well-known/oauth-authorization-server", http.Post, "GET")
  expect_405("/.well-known/jwks.json", http.Post, "GET")
  expect_405("/oauth/par", http.Get, "POST")
  expect_405("/oauth/authorize", http.Post, "GET")
  expect_405("/oauth/login/callback", http.Post, "GET")
  expect_405("/oauth/login/extend", http.Get, "POST")
  expect_405("/oauth/login/cancel", http.Get, "POST")
  expect_405("/oauth/consent", http.Post, "GET")
  expect_405("/oauth/consent/approve", http.Get, "POST")
  expect_405("/oauth/consent/deny", http.Get, "POST")
  expect_405("/oauth/consent/extend", http.Get, "POST")
  expect_405("/oauth/consent/continue", http.Get, "POST")
  expect_405("/oauth/token", http.Get, "POST")
  expect_405("/oauth/userinfo", http.Put, "GET, POST")
  expect_405("/oauth/userinfo", http.Delete, "GET, POST")
  expect_405("/oauth/revoke", http.Get, "POST")
  expect_405("/oauth/logout", http.Get, "POST")
}

pub fn http_public_basic_percent_decoding_and_special_client_id_test() {
  // RFC 6749 §2.3.1 percent-decoding covers special chars (+, %20, :, =, /) in both ID and secret.
  let assert Ok(empty_params) = wire.parse_params("", 256)
  let raw_id = "conf:basic+pct%20id"
  let raw_sec = "sec+with%20special:chars=ok/1"
  let req =
    request.new()
    |> request.set_method(http.Post)
    |> request.set_path("/oauth/par")
    |> request.set_header("authorization", basic_auth_header(raw_id, raw_sec))
  let assert Ok(extracted) = client_auth.extract(req, empty_params)
  assert mikoshi_kernel.client_id_to_string(extracted.client_id) == raw_id
  assert extracted.raw_client_secret == Some(raw_sec)

  // End-to-end PAR authentication via HTTP with special characters in ClientId and server-generated 32-byte secret.
  let #(deps, _clock, cfg) = make_env("https://id.example.com")
  let server_secret =
    register_conf_client(deps, raw_id, ["https://app.example.com/cb"])
  assert types.is_canonical_client_secret(server_secret)
  let pkce = "pkce-basic-pct-0123456789abcdef0123456789ABCDEF"
  let par_resp =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [
        #("response_type", "code"),
        #("redirect_uri", "https://app.example.com/cb"),
        #("scope", "openid"),
        #("code_challenge", pkce_challenge(pkce)),
        #("code_challenge_method", "S256"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header(raw_id, server_secret),
        ),
    )
  assert par_resp.status == 201
}

pub fn http_public_canonical_client_secret_wire_and_dummy_spy_test() {
  let #(deps, _clock, cfg) = make_env("https://id.example.com")
  register_pub_client(deps, "pub-wire", ["https://pub.example.com/cb"])
  let pkce = "pkce-wire-canon-0123456789abcdef0123456789ABCD"
  let chal = pkce_challenge(pkce)

  // L-5: Deterministically generate a canonical kcs1. secret containing both '-' and '_'.
  let dash_underscore_bytes = <<0xFB, 0xFF, 0xBF, 0:232>>
  let det_deps =
    types.Deps(
      ..deps,
      crypto: port_crypto.Crypto(..deps.crypto, random_bytes: fn(n) {
        case n == 32 {
          True -> dash_underscore_bytes
          False -> deps.crypto.random_bytes(n)
        }
      }),
    )
  let canon_secret =
    register_conf_client(det_deps, "conf-wire", ["https://app.example.com/cb"])
  assert types.is_canonical_client_secret(canon_secret)
  assert string.contains(canon_secret, "-")
  assert string.contains(canon_secret, "_")

  // Authenticate with raw Basic, percent-encoded (%2D/%5F/%2E) Basic, and POST form.
  let par_fields = [
    #("response_type", "code"),
    #("redirect_uri", "https://app.example.com/cb"),
    #("scope", "openid"),
    #("code_challenge", chal),
    #("code_challenge_method", "S256"),
  ]
  assert http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", par_fields)
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-wire", canon_secret),
        ),
    ).status
    == 201

  let encoded_secret =
    canon_secret
    |> string.replace(each: "-", with: "%2D")
    |> string.replace(each: "_", with: "%5F")
    |> string.replace(each: ".", with: "%2E")
  let encoded_raw_basic = "conf-wire:" <> encoded_secret
  assert http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", par_fields)
        |> request.set_header(
          "authorization",
          "Basic " <> bit_array.base64_encode(<<encoded_raw_basic:utf8>>, True),
        ),
    ).status
    == 201

  assert http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [
        #("client_id", "conf-wire"),
        #("client_secret", canon_secret),
        ..par_fields
      ]),
    ).status
    == 201

  // M-2: PublicClient presenting a valid canonical kcs1.<43-char> secret is rejected (401)
  //      on both /oauth/par and /oauth/token via both client_secret_post and client_secret_basic.
  let pub_par_post =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [
        #("client_id", "pub-wire"),
        #("client_secret", canon_secret),
        ..par_fields
      ]),
    )
  assert pub_par_post.status == 401
  assert decode_json_string_field(pub_par_post.body, "error")
    == "invalid_client"

  let pub_par_basic =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", par_fields)
        |> request.set_header(
          "authorization",
          basic_auth_header("pub-wire", canon_secret),
        ),
    )
  assert pub_par_basic.status == 401

  let pub_tok_post =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "authorization_code"),
        #("client_id", "pub-wire"),
        #("client_secret", canon_secret),
      ]),
    )
  assert pub_tok_post.status == 401

  let pub_tok_basic =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [#("grant_type", "authorization_code")])
        |> request.set_header(
          "authorization",
          basic_auth_header("pub-wire", canon_secret),
        ),
    )
  assert pub_tok_basic.status == 401

  // L-5: Hostile wire inputs: non-UTF-8 Base64 Basic, NUL in client_secret, > 2048B Basic header.
  let non_utf8_b64 = bit_array.base64_encode(<<0xFF, 0xFE, 0x3A, 0x41>>, True)
  assert http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [#("grant_type", "authorization_code")])
        |> request.set_header("authorization", "Basic " <> non_utf8_b64),
    ).status
    == 401

  assert http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "authorization_code"),
        #("client_id", "conf-wire"),
        #("client_secret", "kcs1.bad\u{0000}secret"),
      ]),
    ).status
    == 401

  let huge_basic =
    "Basic " <> bit_array.base64_encode(<<string.repeat("a", 1600):utf8>>, True)
  assert http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [#("grant_type", "authorization_code")])
        |> request.set_header("authorization", huge_basic),
    ).status
    == 401

  // L-2: Spy confirms malformed Authorization: Basic triggers dummy_client_secret_check
  //      (both client_secret_hash and hash_equal).
  let hmac_hit = process.new_subject()
  let eq_hit = process.new_subject()
  let spy_deps =
    types.Deps(
      ..deps,
      crypto: port_crypto.Crypto(
        ..deps.crypto,
        client_secret_hash: fn(client_id, bytes) {
          process.send(hmac_hit, Nil)
          deps.crypto.client_secret_hash(client_id, bytes)
        },
        hash_equal: fn(a, b) {
          process.send(eq_hit, Nil)
          deps.crypto.hash_equal(a, b)
        },
      ),
    )
  let bad_basic_resp =
    http_public.handle(
      spy_deps,
      cfg,
      req_post_form("/oauth/token", [#("grant_type", "authorization_code")])
        |> request.set_header("authorization", "Basic !!!"),
    )
  assert bad_basic_resp.status == 401
  assert process.receive(hmac_hit, within: 0) == Ok(Nil)
  assert process.receive(eq_hit, within: 0) == Ok(Nil)
}

pub fn http_public_client_credentials_e2e_and_anti_oracle_test() {
  let #(deps, _clock, cfg) = make_env("https://id.example.com")
  let multi_secret =
    register_conf_client(deps, "cc-multi", ["https://cc.example.com/cb"])
  let _ = register_pub_client(deps, "cc-pub", ["https://pub.example.com/cb"])
  let assert Ok(#(_, single_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("cc-single"),
      redirect_uris: [cb_uri("https://single.example.com/cb")],
      allowed_scopes: [
        scope("openid"),
        scope("items:read"),
        scope("items:write"),
        scope("offline_access"),
      ],
      allowed_resources: [res_uri("https://api-only.example.com")],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )
  let jwks_resp =
    http_public.handle(deps, cfg, req_get("/.well-known/jwks.json", None))
  assert jwks_resp.status == 200

  let assert_cc_json_and_claims = fn(
    resp: Response(String),
    expected_sub: String,
    expected_aud: String,
    expected_scope: String,
  ) {
    assert resp.status == 200
    assert_no_store_security_headers(resp)
    let assert Ok(obj) =
      json.parse(resp.body, decode.dict(decode.string, decode.dynamic))
    assert list.sort(dict.keys(obj), string.compare)
      == ["access_token", "expires_in", "scope", "token_type"]
    assert decode_json_string_field(resp.body, "token_type") == "Bearer"
    let assert Ok(expires_in) =
      json.parse(resp.body, decode.at(["expires_in"], decode.int))
    assert expires_in == deps.config.access_token_ttl_seconds
    assert decode_json_string_field(resp.body, "scope") == expected_scope
    let tok = decode_json_string_field(resp.body, "access_token")
    assert adapter.extract_jws_typ(tok) == Ok("at+jwt")
    let payload_str =
      verify_jwt_with_jwks_json(jwks_resp.body, tok, claims.AccessTokenJwt)
    let assert Ok(claim_dict) =
      json.parse(payload_str, decode.dict(decode.string, decode.dynamic))
    assert list.sort(dict.keys(claim_dict), string.compare)
      == ["aud", "client_id", "exp", "iat", "iss", "jti", "scope", "sub"]
    assert json.parse(payload_str, decode.at(["iss"], decode.string))
      == Ok("https://id.example.com")
    assert json.parse(payload_str, decode.at(["sub"], decode.string))
      == Ok(expected_sub)
    assert json.parse(payload_str, decode.at(["client_id"], decode.string))
      == Ok(expected_sub)
    assert json.parse(payload_str, decode.at(["aud"], decode.string))
      == Ok(expected_aud)
    assert json.parse(payload_str, decode.at(["scope"], decode.string))
      == Ok(expected_scope)
    assert json.parse(payload_str, decode.at(["iat"], decode.int))
      == Ok(1_700_000_000)
    assert json.parse(payload_str, decode.at(["exp"], decode.int))
      == Ok(1_700_000_000 + deps.config.access_token_ttl_seconds)
    let assert Ok(jti_val) =
      json.parse(payload_str, decode.at(["jti"], decode.string))
    assert jti_val != ""
  }

  // 1. Discovery (OIDC & RFC 8414) advertises client_credentials.
  let oidc =
    http_public.handle(
      deps,
      cfg,
      req_get("/.well-known/openid-configuration", None),
    )
  assert oidc.status == 200
  let assert Ok(oidc_grants) =
    json.parse(
      oidc.body,
      decode.at(["grant_types_supported"], decode.list(decode.string)),
    )
  assert list.contains(oidc_grants, "client_credentials")

  let rfc8414 =
    http_public.handle(
      deps,
      cfg,
      req_get("/.well-known/oauth-authorization-server", None),
    )
  assert rfc8414.status == 200
  let assert Ok(rfc_grants) =
    json.parse(
      rfc8414.body,
      decode.at(["grant_types_supported"], decode.list(decode.string)),
    )
  assert list.contains(rfc_grants, "client_credentials")

  // 2. client_secret_basic succeeds on multi-resource client with explicit resource & omitted scope.
  let basic_resp =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "client_credentials"),
        #("resource", "https://api-b.example.com"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-multi", multi_secret),
        ),
    )
  assert_cc_json_and_claims(
    basic_resp,
    "cc-multi",
    "https://api-b.example.com",
    "items:read",
  )

  // 2b. Basic auth + matching body client_id succeeds; mismatched body client_id or Basic + body secret fails 400.
  let basic_match_id =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "client_credentials"),
        #("client_id", "cc-multi"),
        #("resource", "https://api-a.example.com"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-multi", multi_secret),
        ),
    )
  assert_cc_json_and_claims(
    basic_match_id,
    "cc-multi",
    "https://api-a.example.com",
    "items:read",
  )
  list.each(
    [
      [
        #("grant_type", "client_credentials"),
        #("client_secret", multi_secret),
      ],
      [
        #("grant_type", "client_credentials"),
        #("client_id", "cc-single"),
      ],
    ],
    fn(dual_params) {
      let r =
        http_public.handle(
          deps,
          cfg,
          req_post_form("/oauth/token", dual_params)
            |> request.set_header(
              "authorization",
              basic_auth_header("cc-multi", multi_secret),
            ),
        )
      assert r.status == 400
      assert decode_json_string_field(r.body, "error") == "invalid_request"
    },
  )

  // 3. client_secret_post succeeds on single-resource client omitting both scope & resource.
  let post_resp =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "client_credentials"),
        #("client_id", "cc-single"),
        #("client_secret", single_issued.raw_secret),
      ]),
    )
  assert_cc_json_and_claims(
    post_resp,
    "cc-single",
    "https://api-only.example.com",
    "items:read items:write",
  )

  // 3b. Unsorted/duplicate scope tokens inside a single parameter normalize cleanly.
  let norm_scope_resp =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "client_credentials"),
        #("scope", "items:write items:read items:write"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-single", single_issued.raw_secret),
        ),
    )
  assert_cc_json_and_claims(
    norm_scope_resp,
    "cc-single",
    "https://api-only.example.com",
    "items:read items:write",
  )

  // 4. Multi-resource omit, multiple resource params, self-issuer resource -> 400 invalid_target.
  let omit_res =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [#("grant_type", "client_credentials")])
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-multi", multi_secret),
        ),
    )
  assert omit_res.status == 400
  assert decode_json_string_field(omit_res.body, "error") == "invalid_target"

  let multi_res =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "client_credentials"),
        #("resource", "https://api-a.example.com"),
        #("resource", "https://api-b.example.com"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-multi", multi_secret),
        ),
    )
  assert multi_res.status == 400
  assert decode_json_string_field(multi_res.body, "error") == "invalid_target"

  let self_res =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "client_credentials"),
        #("resource", "https://id.example.com"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-multi", multi_secret),
        ),
    )
  assert self_res.status == 400
  assert decode_json_string_field(self_res.body, "error") == "invalid_target"

  // 5. Identity/offline, empty, whitespace, and double-space scopes -> 400 invalid_scope.
  list.each(
    [
      "openid items:read",
      "",
      " ",
      "items:read  items:write",
    ],
    fn(bad_s) {
      let r =
        http_public.handle(
          deps,
          cfg,
          req_post_form("/oauth/token", [
            #("grant_type", "client_credentials"),
            #("scope", bad_s),
          ])
            |> request.set_header(
              "authorization",
              basic_auth_header("cc-single", single_issued.raw_secret),
            ),
        )
      assert r.status == 400
      assert decode_json_string_field(r.body, "error") == "invalid_scope"
    },
  )

  // 6. RFC 6749 §3.2: unknown extension param ignored (200 OK); cross-grant params & dup scope -> 400.
  let ext_param_resp =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "client_credentials"),
        #("resource", "https://api-a.example.com"),
        #("foo", "bar"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-multi", multi_secret),
        ),
    )
  assert_cc_json_and_claims(
    ext_param_resp,
    "cc-multi",
    "https://api-a.example.com",
    "items:read",
  )
  list.each(
    [
      #("code", "kac1.f.s"),
      #("refresh_token", "krt1.g.r.s"),
      #("redirect_uri", "https://cc.example.com/cb"),
      #("code_verifier", "v"),
      #("request", "jwt"),
      #("request_uri", "urn:example:1"),
      #("response_type", "code"),
    ],
    fn(extra) {
      let r =
        http_public.handle(
          deps,
          cfg,
          req_post_form("/oauth/token", [
            #("grant_type", "client_credentials"),
            #("resource", "https://api-a.example.com"),
            extra,
          ])
            |> request.set_header(
              "authorization",
              basic_auth_header("cc-multi", multi_secret),
            ),
        )
      assert r.status == 400
      assert decode_json_string_field(r.body, "error") == "invalid_request"
    },
  )
  let dup_scope =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "client_credentials"),
        #("scope", "items:read"),
        #("scope", "items:read"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-single", single_issued.raw_secret),
        ),
    )
  assert dup_scope.status == 400
  assert decode_json_string_field(dup_scope.body, "error") == "invalid_request"

  // 6b. POST query parameters rejected (preventing silent full-scope grant on ?scope=...).
  let query_token_ok_auth =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [#("grant_type", "client_credentials")])
        |> fn(r) { request.Request(..r, query: Some("scope=items:read")) }
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-single", single_issued.raw_secret),
        ),
    )
  assert query_token_ok_auth.status == 400
  assert decode_json_string_field(query_token_ok_auth.body, "error")
    == "invalid_request"
  let query_token_bad_auth =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [#("grant_type", "client_credentials")])
        |> fn(r) { request.Request(..r, query: Some("scope=items:read")) }
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-single", "wrong-secret"),
        ),
    )
  assert query_token_bad_auth.status == 401
  assert decode_json_string_field(query_token_bad_auth.body, "error")
    == "invalid_client"
  assert option.is_some(
    response.get_header(query_token_bad_auth, "www-authenticate")
    |> option.from_result,
  )
  let query_revoke_bad_auth =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/revoke", [#("token", "abc")])
        |> fn(r) { request.Request(..r, query: Some("x=1")) }
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-single", "wrong-secret"),
        ),
    )
  assert query_revoke_bad_auth.status == 401
  let query_logout =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/logout", [])
        |> fn(r) { request.Request(..r, query: Some("x=1")) }
        |> request.set_header("origin", "https://id.example.com"),
    )
  assert query_logout.status == 400
  assert decode_json_string_field(query_logout.body, "error")
    == "invalid_request"

  // 6c. Empty grant_type="" returns 400 invalid_request with valid auth and 401 with wrong secret.
  let empty_gt_ok =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [#("grant_type", "")])
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-single", single_issued.raw_secret),
        ),
    )
  assert empty_gt_ok.status == 400
  assert decode_json_string_field(empty_gt_ok.body, "error")
    == "invalid_request"
  let empty_gt_bad =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [#("grant_type", "")])
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-single", "wrong-secret"),
        ),
    )
  assert empty_gt_bad.status == 401
  assert decode_json_string_field(empty_gt_bad.body, "error")
    == "invalid_client"

  // 7. Anti-Oracle: wrong secret MUST return 401 invalid_client + WWW-Authenticate even on bad/duplicate params.
  list.each(
    [
      [#("grant_type", "client_credentials"), #("scope", "")],
      [
        #("grant_type", "client_credentials"),
        #("scope", "items:read"),
        #("scope", "items:read"),
      ],
      [#("grant_type", "client_credentials"), #("resource", "http://bad")],
      [#("grant_type", "client_credentials"), #("code", "abc")],
    ],
    fn(bad_params) {
      let r =
        http_public.handle(
          deps,
          cfg,
          req_post_form("/oauth/token", bad_params)
            |> request.set_header(
              "authorization",
              basic_auth_header("cc-multi", "wrong-secret"),
            ),
        )
      assert r.status == 401
      assert decode_json_string_field(r.body, "error") == "invalid_client"
      assert option.is_some(
        response.get_header(r, "www-authenticate") |> option.from_result,
      )
    },
  )

  // 8. Public client (no secret) -> 400 unauthorized_client; public w/ secret (empty/body/Basic),
  //    unknown client (no secret), and confidential (no secret) -> 401 invalid_client + WWW-Authenticate.
  list.each(
    [
      [
        #("grant_type", "client_credentials"),
        #("client_id", "cc-pub"),
        #("scope", "items:read"),
        #("resource", "https://api-a.example.com"),
      ],
      [
        #("grant_type", "client_credentials"),
        #("client_id", "cc-pub"),
        #("scope", ""),
      ],
      [
        #("grant_type", "client_credentials"),
        #("client_id", "cc-pub"),
        #("resource", "http://bad"),
      ],
      [
        #("grant_type", "client_credentials"),
        #("client_id", "cc-pub"),
        #("code", "abc"),
      ],
    ],
    fn(pub_params) {
      let r =
        http_public.handle(deps, cfg, req_post_form("/oauth/token", pub_params))
      assert r.status == 400
      assert decode_json_string_field(r.body, "error") == "unauthorized_client"
    },
  )
  list.each(
    [
      req_post_form("/oauth/token", [
        #("grant_type", "client_credentials"),
        #("client_id", "cc-pub"),
        #("client_secret", "bogus"),
      ]),
      req_post_form("/oauth/token", [
        #("grant_type", "client_credentials"),
        #("client_id", "cc-pub"),
        #("client_secret", ""),
      ]),
      req_post_form("/oauth/token", [#("grant_type", "client_credentials")])
        |> request.set_header("authorization", basic_auth_header("cc-pub", "x")),
      req_post_form("/oauth/token", [
        #("grant_type", "client_credentials"),
        #("client_id", "cc-unknown"),
      ]),
      req_post_form("/oauth/token", [
        #("grant_type", "client_credentials"),
        #("client_id", "cc-multi"),
      ]),
    ],
    fn(req) {
      let r = http_public.handle(deps, cfg, req)
      assert r.status == 401
      assert decode_json_string_field(r.body, "error") == "invalid_client"
      assert option.is_some(
        response.get_header(r, "www-authenticate") |> option.from_result,
      )
    },
  )

  // 9. Regression check: authorization_code exchange after admin narrows allowed_scopes returns 400 unauthorized_client.
  let pkce_ver = "cc-reg-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
  let par_resp =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [
        #("response_type", "code"),
        #("redirect_uri", "https://cc.example.com/cb"),
        #("scope", "openid items:read"),
        #("resource", "https://api-a.example.com"),
        #("code_challenge", pkce_challenge(pkce_ver)),
        #("code_challenge_method", "S256"),
        #("state", "st-narrow"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-multi", multi_secret),
        ),
    )
  assert par_resp.status == 201
  let req_uri_str = decode_json_string_field(par_resp.body, "request_uri")
  let auth_resp =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("client_id", "cc-multi"),
            #("request_uri", req_uri_str),
          ]),
        ),
      ),
    )
  let login_loc = parse_location_uri(auth_resp)
  let flow_id_str = query_param(login_loc, "flow_id")
  let assert Ok(flow_cookie_name) =
    credential.flow_browser_cookie_name(fid(flow_id_str))
  let flow_cookie_pair = extract_cookie_pair(auth_resp, flow_cookie_name)
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let assert Ok(login_done) =
    authorize_service.complete_external_login(
      deps,
      fid(flow_id_str),
      authn.TrustedDirectLogin(
        subject: sub("user-narrow-1"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: Some("urn:mikoshi:aal1"),
        claim_material: empty_mat,
      ),
    )
  let cb_resp =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #(
              "verifier",
              credential.login_verifier_to_string(login_done.verifier),
            ),
          ]),
        ),
      )
        |> request.set_header("cookie", flow_cookie_pair),
    )
  let consent_loc = parse_location_uri(cb_resp)
  let csrf_str = fragment_param(consent_loc, "csrf_token")
  let sess_cookie_pair =
    extract_cookie_pair(cb_resp, credential.session_cookie_name)
  let approve_resp =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/approve",
        json.object([
          #("flow_id", json.string(flow_id_str)),
          #("csrf_token", json.string(csrf_str)),
        ]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header(
          "cookie",
          flow_cookie_pair <> "; " <> sess_cookie_pair,
        ),
    )
  assert approve_resp.status == 200
  let assert Ok(cb_u) =
    uri.parse(decode_json_string_field(approve_resp.body, "redirect_to"))
  let auth_code = query_param(cb_u, "code")

  let assert Ok(_) =
    admin_service.update_client_metadata(
      deps: deps,
      id: cid("cc-multi"),
      redirect_uris: [cb_uri("https://cc.example.com/cb")],
      allowed_scopes: [scope("openid")],
      allowed_resources: [res_uri("https://api-a.example.com")],
      backchannel_logout_uri: None,
    )
  let narrowed_resp =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "authorization_code"),
        #("code", auth_code),
        #("redirect_uri", "https://cc.example.com/cb"),
        #("code_verifier", pkce_ver),
        #("resource", "https://api-a.example.com"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("cc-multi", multi_secret),
        ),
    )
  assert narrowed_resp.status == 400
  assert decode_json_string_field(narrowed_resp.body, "error")
    == "unauthorized_client"
}

pub fn http_public_userinfo_e2e_and_rfc6750_test() {
  let issuer_str = "https://id.example.com"
  let issuer = iss_uri(issuer_str)
  let clock = fake_clock.new(ts(1_700_000_000))
  let c = adapter.default_crypto()
  let assert Ok(kp) = adapter.jwe_aes256_gcm_key_protector(c.random_bytes(32))
  let s = memory_store.new_store()
  let assert Ok(user_mat) =
    mikoshi_contracts.new_claim_material(
      1,
      dict.from_list([
        #("name", mikoshi_contracts.StringClaim("Grace Hopper")),
        #("email", mikoshi_contracts.StringClaim("grace@example.com")),
        #("email_verified", mikoshi_contracts.BoolClaim(True)),
        #(
          "address",
          mikoshi_contracts.ObjectClaim(
            dict.from_list([
              #("country", mikoshi_contracts.StringClaim("US")),
            ]),
          ),
        ),
        #("phone_number", mikoshi_contracts.StringClaim("+1-555-0100")),
      ]),
    )
  let assert Ok(deps) =
    types.new_deps_with_userinfo_claims(
      config: types.default_config(issuer),
      store: s,
      clock: fake_clock.as_clock(clock),
      crypto: c,
      id_token_claims: id_token_claims.default_oidc_id_token_claims(),
      userinfo_claims: userinfo_claims.oidc_userinfo_claims_with_user_loader(
        fn(_subj) { Ok(user_mat) },
      ),
      authn: authn.default_direct_authn(),
      key_protector: kp,
    )
  let assert Ok(Nil) = admin_service.init_signing_key(deps, kid("key-ui-http"))
  let cfg = http_cfg_for(issuer)

  let assert Ok(#(_, ui_issued)) =
    admin_service.register_confidential_client(
      deps: deps,
      id: cid("ui-http"),
      redirect_uris: [cb_uri("https://app.example.com/cb")],
      allowed_scopes: [
        scope("openid"),
        scope("profile"),
        scope("email"),
        scope("address"),
        scope("phone"),
        scope("items:read"),
        scope("offline_access"),
      ],
      allowed_resources: [res_uri("https://api-a.example.com")],
      backchannel_logout_uri: None,
      initial_secret_id: "s1",
    )

  // 1. Discovery (root & path-prefixed issuer) advertises userinfo_endpoint, address, and phone.
  let oidc =
    http_public.handle(
      deps,
      cfg,
      req_get("/.well-known/openid-configuration", None),
    )
  assert oidc.status == 200
  assert decode_json_string_field(oidc.body, "userinfo_endpoint")
    == "https://id.example.com/oauth/userinfo"
  let assert Ok(scopes_sup) =
    json.parse(
      oidc.body,
      decode.at(["scopes_supported"], decode.list(decode.string)),
    )
  assert list.contains(scopes_sup, "address")
  assert list.contains(scopes_sup, "phone")
  let assert Ok(claims_sup) =
    json.parse(
      oidc.body,
      decode.at(["claims_supported"], decode.list(decode.string)),
    )
  assert list.contains(claims_sup, "address")
  assert list.contains(claims_sup, "phone_number")
  assert list.contains(claims_sup, "phone_number_verified")

  let p_issuer = iss_uri("https://id.example.com/tenant1")
  let assert Ok(p_deps) =
    types.new_deps(
      config: types.default_config(p_issuer),
      store: memory_store.new_store(),
      clock: fake_clock.as_clock(clock),
      crypto: c,
      key_protector: kp,
    )
  let p_oidc =
    http_public.handle(
      p_deps,
      http_cfg_for(p_issuer),
      req_get("/tenant1/.well-known/openid-configuration", None),
    )
  assert decode_json_string_field(p_oidc.body, "userinfo_endpoint")
    == "https://id.example.com/tenant1/oauth/userinfo"

  // Helper to obtain authorization_code tokens through HTTP endpoints.
  let issue_http_tokens = fn(
    scopes_str: String,
    resources: List(String),
    state_s: String,
  ) {
    let pkce_ver = "userinfo-http-pkce-verifier-0123456789abcdefghijkl"
    let base_par = [
      #("response_type", "code"),
      #("redirect_uri", "https://app.example.com/cb"),
      #("scope", scopes_str),
      #("code_challenge", pkce_challenge(pkce_ver)),
      #("code_challenge_method", "S256"),
      #("state", state_s),
    ]
    let par_fields =
      list.append(base_par, list.map(resources, fn(r) { #("resource", r) }))
    let par_resp =
      http_public.handle(
        deps,
        cfg,
        req_post_form("/oauth/par", par_fields)
          |> request.set_header(
            "authorization",
            basic_auth_header("ui-http", ui_issued.raw_secret),
          ),
      )
    assert par_resp.status == 201
    let req_uri_str = decode_json_string_field(par_resp.body, "request_uri")
    let auth_resp =
      http_public.handle(
        deps,
        cfg,
        req_get(
          "/oauth/authorize",
          Some(
            uri.query_to_string([
              #("client_id", "ui-http"),
              #("request_uri", req_uri_str),
            ]),
          ),
        ),
      )
    let login_loc = parse_location_uri(auth_resp)
    let flow_id_str = query_param(login_loc, "flow_id")
    let assert Ok(flow_cookie_name) =
      credential.flow_browser_cookie_name(fid(flow_id_str))
    let flow_cookie_pair = extract_cookie_pair(auth_resp, flow_cookie_name)
    let assert Ok(empty_mat) =
      mikoshi_contracts.new_claim_material(1, dict.new())
    let assert Ok(login_done) =
      authorize_service.complete_external_login(
        deps,
        fid(flow_id_str),
        authn.TrustedDirectLogin(
          subject: sub("user-grace"),
          authenticated_at: ts(1_700_000_000),
          amr: ["pwd"],
          acr: Some("urn:mikoshi:aal1"),
          claim_material: empty_mat,
        ),
      )
    let cb_resp =
      http_public.handle(
        deps,
        cfg,
        req_get(
          "/oauth/login/callback",
          Some(
            uri.query_to_string([
              #(
                "verifier",
                credential.login_verifier_to_string(login_done.verifier),
              ),
            ]),
          ),
        )
          |> request.set_header("cookie", flow_cookie_pair),
      )
    let consent_loc = parse_location_uri(cb_resp)
    let auth_code = case consent_loc.fragment {
      Some(_) -> {
        let csrf_str = fragment_param(consent_loc, "csrf_token")
        let sess_cookie_pair =
          extract_cookie_pair(cb_resp, credential.session_cookie_name)
        let approve_resp =
          http_public.handle(
            deps,
            cfg,
            req_post_json(
              "/oauth/consent/approve",
              json.object([
                #("flow_id", json.string(flow_id_str)),
                #("csrf_token", json.string(csrf_str)),
              ]),
            )
              |> request.set_header("origin", "https://id.example.com")
              |> request.set_header(
                "cookie",
                flow_cookie_pair <> "; " <> sess_cookie_pair,
              ),
          )
        assert approve_resp.status == 200
        let assert Ok(cb_u) =
          uri.parse(decode_json_string_field(approve_resp.body, "redirect_to"))
        query_param(cb_u, "code")
      }
      None -> query_param(consent_loc, "code")
    }
    let tok_resp =
      http_public.handle(
        deps,
        cfg,
        req_post_form("/oauth/token", [
          #("grant_type", "authorization_code"),
          #("code", auth_code),
          #("redirect_uri", "https://app.example.com/cb"),
          #("code_verifier", pkce_ver),
        ])
          |> request.set_header(
            "authorization",
            basic_auth_header("ui-http", ui_issued.raw_secret),
          ),
      )
    assert tok_resp.status == 200
    tok_resp.body
  }

  let tok_body =
    issue_http_tokens(
      "openid profile email address phone offline_access",
      [],
      "st-ui-1",
    )
  let self_at = decode_json_string_field(tok_body, "access_token")
  let self_idt = decode_json_string_field(tok_body, "id_token")

  // 2. GET & POST /oauth/userinfo with valid Bearer (leading/trailing OWS, case-insensitive, multiple SP, ambient cookie, cross-site).
  let assert_ok_userinfo = fn(req: Request(String)) {
    let r = http_public.handle(deps, cfg, req)
    assert r.status == 200
    assert_no_store_security_headers(r)
    assert response.get_header(r, "vary") == Ok("Authorization")
    assert decode_json_string_field(r.body, "sub") == "user-grace"
    assert decode_json_string_field(r.body, "name") == "Grace Hopper"
    assert decode_json_string_field(r.body, "email") == "grace@example.com"
    assert json.parse(r.body, decode.at(["email_verified"], decode.bool))
      == Ok(True)
    assert json.parse(r.body, decode.at(["address", "country"], decode.string))
      == Ok("US")
    assert decode_json_string_field(r.body, "phone_number") == "+1-555-0100"
  }
  assert_ok_userinfo(
    req_get("/oauth/userinfo", None)
    |> request.set_header("authorization", "Bearer " <> self_at),
  )
  assert_ok_userinfo(
    req_get("/oauth/userinfo", None)
    |> request.set_header("authorization", " \tBearer " <> self_at),
  )
  assert_ok_userinfo(
    req_get("/oauth/userinfo", None)
    |> request.set_header("authorization", "bearer   " <> self_at <> " \t"),
  )
  assert_ok_userinfo(
    req_get("/oauth/userinfo", None)
    |> request.set_header("authorization", "Bearer " <> self_at)
    |> request.set_header("cookie", "__Host-kukuri-session=bad; broken")
    |> request.set_header("sec-fetch-site", "cross-site"),
  )
  assert_ok_userinfo(
    request.new()
    |> request.set_method(http.Post)
    |> request.set_scheme(http.Https)
    |> request.set_host("id.example.com")
    |> request.set_path("/oauth/userinfo")
    |> request.set_header("authorization", "Bearer " <> self_at),
  )
  assert_ok_userinfo(
    request.new()
    |> request.set_method(http.Post)
    |> request.set_scheme(http.Https)
    |> request.set_host("id.example.com")
    |> request.set_path("/oauth/userinfo")
    |> request.set_header("content-type", "application/x-www-form-urlencoded")
    |> request.set_header("authorization", "Bearer " <> self_at),
  )

  // 2b. 405 Method Not Allowed also carries Vary: Authorization.
  let r_405 =
    http_public.handle(
      deps,
      cfg,
      request.new()
        |> request.set_method(http.Delete)
        |> request.set_scheme(http.Https)
        |> request.set_host("id.example.com")
        |> request.set_path("/oauth/userinfo"),
    )
  assert r_405.status == 405
  assert response.get_header(r_405, "allow") == Ok("GET, POST")
  assert response.get_header(r_405, "vary") == Ok("Authorization")

  // 3. RFC 6750 §3.1: missing header, non-Bearer scheme (incl. oversized), and unauthenticated
  //    non-access_token query/body return empty 401 without error=.
  list.each(
    [
      req_get("/oauth/userinfo", None),
      req_post_json("/oauth/userinfo", json.object([])),
      req_get("/oauth/userinfo", Some("foo=1")),
      req_get("/oauth/userinfo", None)
        |> request.set_header("authorization", "Basic dXNlcjpwYXNz"),
      req_get("/oauth/userinfo", None)
        |> request.set_header(
          "authorization",
          "Basic " <> string.repeat("A", 10_000),
        ),
      req_get("/oauth/userinfo", None)
        |> request.set_header("authorization", string.repeat(" ", 9000)),
      req_get("/oauth/userinfo", None)
        |> request.set_header("authorization", "BearerFoo abc"),
    ],
    fn(req) {
      let r = http_public.handle(deps, cfg, req)
      assert r.status == 401
      assert r.body == ""
      assert response.get_header(r, "content-type") == Error(Nil)
      assert response.get_header(r, "www-authenticate")
        == Ok("Bearer realm=\"kukuri\"")
      assert response.get_header(r, "vary") == Ok("Authorization")
      assert_no_store_security_headers(r)
    },
  )

  // 4. Malformed Bearer, invalid JWT, ID Token, external API AT, and M2M AT -> 401 error="invalid_token".
  let api_tok_body =
    issue_http_tokens(
      "openid items:read",
      ["https://api-a.example.com"],
      "st-2",
    )
  let api_at = decode_json_string_field(api_tok_body, "access_token")
  let cc_resp =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "client_credentials"),
        #("scope", "items:read"),
        #("resource", "https://api-a.example.com"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("ui-http", ui_issued.raw_secret),
        ),
    )
  assert cc_resp.status == 200
  let cc_at = decode_json_string_field(cc_resp.body, "access_token")

  list.each(
    [
      "Bearer",
      "Bearer   ",
      "Bearer a b",
      "Bearer\t" <> self_at,
      "Bearer not-a-jwt",
      "   Bearer   " <> string.repeat("a", 8192) <> " \t",
      "Bearer " <> string.repeat("a", 8193),
      "Bearer " <> self_idt,
      "Bearer " <> api_at,
      "Bearer " <> cc_at,
    ],
    fn(hdr) {
      let r =
        http_public.handle(
          deps,
          cfg,
          req_get("/oauth/userinfo", None)
            |> request.set_header("authorization", hdr),
        )
      assert r.status == 401
      assert decode_json_string_field(r.body, "error") == "invalid_token"
      assert response.get_header(r, "www-authenticate")
        == Ok("Bearer realm=\"kukuri\", error=\"invalid_token\"")
      assert response.get_header(r, "vary") == Ok("Authorization")
    },
  )

  // 5. Token with aud == issuer but missing openid scope -> 403 insufficient_scope.
  let no_oid_body = issue_http_tokens("profile", [], "st-no-oid")
  let no_oid_at = decode_json_string_field(no_oid_body, "access_token")
  let r_403 =
    http_public.handle(
      deps,
      cfg,
      req_get("/oauth/userinfo", None)
        |> request.set_header("authorization", "Bearer " <> no_oid_at),
    )
  assert r_403.status == 403
  assert decode_json_string_field(r_403.body, "error") == "insufficient_scope"
  assert response.get_header(r_403, "www-authenticate")
    == Ok(
      "Bearer realm=\"kukuri\", error=\"insufficient_scope\", scope=\"openid\"",
    )
  assert response.get_header(r_403, "vary") == Ok("Authorization")

  // 6. Query access_token, form access_token, Bearer + query/body, and duplicate Authorization header -> 400 invalid_request.
  list.each(
    [
      req_get("/oauth/userinfo", Some("access_token=" <> self_at)),
      req_get("/oauth/userinfo", None)
        |> request.set_header("authorization", "Bearer " <> self_at)
        |> request.set_body("x=1"),
      req_get("/oauth/userinfo", Some("foo=1"))
        |> request.set_header("authorization", "Bearer " <> self_at),
      req_post_form("/oauth/userinfo", [#("access_token", self_at)]),
      req_get("/oauth/userinfo", None)
        |> request.prepend_header("authorization", "Bearer " <> self_at)
        |> request.prepend_header("authorization", "Bearer " <> self_at),
    ],
    fn(req) {
      let r = http_public.handle(deps, cfg, req)
      assert r.status == 400
      assert decode_json_string_field(r.body, "error") == "invalid_request"
      assert response.get_header(r, "www-authenticate")
        == Ok("Bearer realm=\"kukuri\", error=\"invalid_request\"")
      assert response.get_header(r, "vary") == Ok("Authorization")
    },
  )

  // 7. Oversized POST body -> 413.
  let big_cfg = http_cfg_for(issuer)
  let big_req =
    request.new()
    |> request.set_method(http.Post)
    |> request.set_scheme(http.Https)
    |> request.set_host("id.example.com")
    |> request.set_path("/oauth/userinfo")
    |> request.set_body(string.repeat("a", 20_000))
  let r_413 = http_public.handle(deps, big_cfg, big_req)
  assert r_413.status == 413
  assert response.get_header(r_413, "vary") == Ok("Authorization")

  // 8. Port errors: SubjectInactive -> 401 invalid_token; TemporarilyUnavailable -> 503 (no WWW-Authenticate);
  //    ReservedClaimCollision / NullClaim / missing keyring -> 500 (no WWW-Authenticate).
  let call_with = fn(d: types.Deps) {
    http_public.handle(
      d,
      cfg,
      req_get("/oauth/userinfo", None)
        |> request.set_header("authorization", "Bearer " <> self_at),
    )
  }
  let r_inactive =
    call_with(types.with_userinfo_claims(
      deps,
      userinfo_claims.UserInfoClaimsPort(resolve_claims: fn(_ctx) {
        Error(userinfo_claims.SubjectInactive)
      }),
    ))
  assert r_inactive.status == 401
  assert decode_json_string_field(r_inactive.body, "error") == "invalid_token"
  assert response.get_header(r_inactive, "www-authenticate")
    == Ok("Bearer realm=\"kukuri\", error=\"invalid_token\"")

  let r_503_port =
    call_with(types.with_userinfo_claims(
      deps,
      userinfo_claims.UserInfoClaimsPort(resolve_claims: fn(_ctx) {
        Error(userinfo_claims.TemporarilyUnavailable("user db down"))
      }),
    ))
  assert r_503_port.status == 503
  assert decode_json_string_field(r_503_port.body, "error")
    == "temporarily_unavailable"
  assert response.get_header(r_503_port, "www-authenticate") == Error(Nil)
  assert response.get_header(r_503_port, "vary") == Ok("Authorization")

  let r_500_collision =
    call_with(types.with_userinfo_claims(
      deps,
      userinfo_claims.UserInfoClaimsPort(resolve_claims: fn(_ctx) {
        Ok(dict.from_list([#("iss", mikoshi_contracts.StringClaim("evil"))]))
      }),
    ))
  assert r_500_collision.status == 500
  assert decode_json_string_field(r_500_collision.body, "error")
    == "server_error"
  assert response.get_header(r_500_collision, "www-authenticate") == Error(Nil)

  let r_500_null =
    call_with(types.with_userinfo_claims(
      deps,
      userinfo_claims.UserInfoClaimsPort(resolve_claims: fn(_ctx) {
        Ok(dict.from_list([#("org", mikoshi_contracts.NullClaim)]))
      }),
    ))
  assert r_500_null.status == 500
  assert response.get_header(r_500_null, "www-authenticate") == Error(Nil)

  let empty_store_deps = types.Deps(..deps, store: memory_store.new_store())
  let r_500_keyring = call_with(empty_store_deps)
  assert r_500_keyring.status == 500
  assert response.get_header(r_500_keyring, "www-authenticate") == Error(Nil)

  let failing_store =
    store.Store(..deps.store, run_read_transaction: fn(_body) {
      Error(store.TransactionStoreError(store.StorageFailure("pg down")))
    })
  let r_503_store = call_with(types.Deps(..deps, store: failing_store))
  assert r_503_store.status == 503
  assert response.get_header(r_503_store, "www-authenticate") == Error(Nil)
}

// ---------------------------------------------------------------------------
// Track 1C: Cross-origin login_ui_url, extend cookie clearing, error matrices
// ---------------------------------------------------------------------------

pub fn http_public_cross_origin_login_ui_browser_flow_test() {
  let issuer = iss_uri("https://id.example.com")
  let #(deps, clock, _default_cfg) = make_env("https://id.example.com")
  let assert Ok(cfg) =
    http_public.new_config(
      issuer: issuer,
      login_ui_url: "https://login.example.com/sign-in",
      consent_ui_url: "https://id.example.com/ui/consent",
    )
  register_pub_client(deps, "pub-xo", ["https://spa.example.com/cb"])
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  let start_flow = fn(
    pkce_ver: String,
    state_val: String,
    extra_headers: List(#(String, String)),
  ) {
    let base =
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-xo"),
            #("redirect_uri", "https://spa.example.com/cb"),
            #("scope", "openid items:read"),
            #("resource", "https://api-a.example.com"),
            #("code_challenge", pkce_challenge(pkce_ver)),
            #("code_challenge_method", "S256"),
            #("state", state_val),
          ]),
        ),
      )
    let req =
      list.fold(extra_headers, base, fn(r, h) {
        request.set_header(r, h.0, h.1)
      })
    http_public.handle(deps, cfg, req)
  }

  // Flow 1: authorize redirects to cross-origin login_ui_url with __Host- flow cookie & Vary: Cookie.
  let auth1 =
    start_flow("pkce-xo-1-0123456789abcdef0123456789ABCDEFGH", "st-xo-1", [])
  let loc1 = parse_location_uri(auth1)
  assert loc1.scheme == Some("https")
  assert loc1.host == Some("login.example.com")
  assert loc1.path == "/sign-in"
  assert response.get_header(auth1, "vary") == Ok("Cookie")
  assert_no_store_security_headers(auth1)
  let fid1 = query_param(loc1, "flow_id")
  let assert Ok(fc1_name) = credential.flow_browser_cookie_name(fid(fid1))
  assert_host_cookie_attrs(find_set_cookie_line(auth1, fc1_name))
  let fc1_pair = extract_cookie_pair(auth1, fc1_name)

  // Cross-origin browser POSTs to /oauth/login/extend and /oauth/login/cancel are rejected (403)
  // both with bad Sec-Fetch-Site AND when Sec-Fetch-Site is absent (Origin guard alone).
  list.each([Some("same-site"), Some("cross-site"), None], fn(fetch_site) {
    let apply_site = fn(r: Request(String)) {
      case fetch_site {
        Some(s) -> request.set_header(r, "sec-fetch-site", s)
        None -> r
      }
    }
    let ext_blocked =
      http_public.handle(
        deps,
        cfg,
        req_post_json(
          "/oauth/login/extend",
          json.object([#("flow_id", json.string(fid1))]),
        )
          |> request.set_header("origin", "https://login.example.com")
          |> apply_site
          |> request.set_header("cookie", fc1_pair),
      )
    assert ext_blocked.status == 403
    assert decode_json_string_field(ext_blocked.body, "error")
      == "access_denied"
    assert response.get_header(ext_blocked, "vary") == Ok("Cookie")
    assert set_cookie_headers(ext_blocked) == []
    assert_no_store_security_headers(ext_blocked)

    let cancel_blocked =
      http_public.handle(
        deps,
        cfg,
        req_post_json(
          "/oauth/login/cancel",
          json.object([#("flow_id", json.string(fid1))]),
        )
          |> request.set_header("origin", "https://login.example.com")
          |> apply_site
          |> request.set_header("cookie", fc1_pair),
      )
    assert cancel_blocked.status == 403
    assert decode_json_string_field(cancel_blocked.body, "error")
      == "access_denied"
    assert response.get_header(cancel_blocked, "vary") == Ok("Cookie")
    assert set_cookie_headers(cancel_blocked) == []
    assert_no_store_security_headers(cancel_blocked)
  })

  // Flow stays alive; server-to-server extend_external_login_ttl succeeds.
  let _ = fake_clock.advance_seconds(clock, 120)
  let assert Ok(ext_s2s) =
    authorize_service.extend_external_login_ttl(deps, fid(fid1))
  assert ext_s2s.remaining_seconds == deps.config.login_ttl_seconds

  // Top-level cross-site GET /oauth/login/callback succeeds with SameSite=Lax flow cookie.
  let assert Ok(l1) =
    authorize_service.complete_external_login(
      deps,
      fid(fid1),
      authn.TrustedDirectLogin(
        subject: sub("user-xo-1"),
        authenticated_at: ts(1_700_000_120),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let cb1 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(l1.verifier)),
          ]),
        ),
      )
        |> request.set_header("sec-fetch-site", "cross-site")
        |> request.set_header("cookie", fc1_pair),
    )
  let cb1_loc = parse_location_uri(cb1)
  assert cb1_loc.host == Some("id.example.com")
  assert cb1_loc.path == "/ui/consent"
  assert response.get_header(cb1, "vary") == Ok("Cookie")
  assert_no_store_security_headers(cb1)
  let csrf1 = fragment_param(cb1_loc, "csrf_token")
  let sess1_pair = extract_cookie_pair(cb1, credential.session_cookie_name)

  // Consent UI on same origin rejects cross-site/same-site, accepts same-origin.
  list.each(["cross-site", "same-site"], fn(bad_site) {
    let r =
      http_public.handle(
        deps,
        cfg,
        req_get(
          "/oauth/consent",
          Some(uri.query_to_string([#("flow_id", fid1)])),
        )
          |> request.set_header("sec-fetch-site", bad_site)
          |> request.set_header("cookie", fc1_pair <> "; " <> sess1_pair),
      )
    assert r.status == 403
    assert decode_json_string_field(r.body, "error") == "access_denied"
    assert response.get_header(r, "vary") == Ok("Cookie")
    assert_no_store_security_headers(r)
  })
  let prompt_ok =
    http_public.handle(
      deps,
      cfg,
      req_get("/oauth/consent", Some(uri.query_to_string([#("flow_id", fid1)])))
        |> request.set_header("sec-fetch-site", "same-origin")
        |> request.set_header("cookie", fc1_pair <> "; " <> sess1_pair),
    )
  assert prompt_ok.status == 200
  assert response.get_header(prompt_ok, "vary") == Ok("Cookie")
  assert_no_store_security_headers(prompt_ok)

  let approve1 =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/approve",
        json.object([
          #("flow_id", json.string(fid1)),
          #("csrf_token", json.string(csrf1)),
        ]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("sec-fetch-site", "same-origin")
        |> request.set_header("cookie", fc1_pair <> "; " <> sess1_pair),
    )
  assert approve1.status == 200
  assert response.get_header(approve1, "vary") == Ok("Cookie")
  assert_no_store_security_headers(approve1)

  // Flow 2: same-site top-level GET /oauth/login/callback (cancel hop) clears flow cookie & redirects to RP.
  let auth2 =
    start_flow("pkce-xo-2-0123456789abcdef0123456789ABCDEFGH", "st-xo-2", [])
  let fid2 = query_param(parse_location_uri(auth2), "flow_id")
  let assert Ok(fc2_name) = credential.flow_browser_cookie_name(fid(fid2))
  let fc2_pair = extract_cookie_pair(auth2, fc2_name)
  let assert Ok(cancel2) =
    authorize_service.cancel_external_login(deps, fid(fid2))
  let cb2 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(cancel2.verifier)),
          ]),
        ),
      )
        |> request.set_header("sec-fetch-site", "same-site")
        |> request.set_header("cookie", fc2_pair),
    )
  let cb2_loc = parse_location_uri(cb2)
  assert cb2_loc.host == Some("spa.example.com")
  assert query_param(cb2_loc, "error") == "access_denied"
  assert query_param(cb2_loc, "state") == "st-xo-2"
  assert query_param(cb2_loc, "iss") == "https://id.example.com"
  assert response.get_header(cb2, "vary") == Ok("Cookie")
  let fc2_clear = find_set_cookie_line(cb2, fc2_name)
  assert string.contains(fc2_clear, "Max-Age=0")
  assert_host_cookie_attrs(fc2_clear)

  // Flow 3: GET /oauth/authorize with expired session cookie redirects to cross-origin login UI
  // AND emits BOTH Set-Cookie for the new flow cookie and Max-Age=0 clear for the dead session cookie.
  let _ =
    fake_clock.advance_seconds(clock, deps.config.session_idle_ttl_seconds + 1)
  let auth3 =
    start_flow("pkce-xo-3-0123456789abcdef0123456789ABCDEFGH", "st-xo-3", [
      #("cookie", sess1_pair),
    ])
  let loc3 = parse_location_uri(auth3)
  assert loc3.host == Some("login.example.com")
  let fid3 = query_param(loc3, "flow_id")
  let assert Ok(fc3_name) = credential.flow_browser_cookie_name(fid(fid3))
  assert_host_cookie_attrs(find_set_cookie_line(auth3, fc3_name))
  let sess3_clear = find_set_cookie_line(auth3, credential.session_cookie_name)
  assert string.contains(sess3_clear, "Max-Age=0")
  assert_host_cookie_attrs(sess3_clear)

  // Prefix-issuer cross-origin login_ui_url E2E (path-less Origin: https://id.example.com).
  let p_iss_str = "https://id.example.com/tenant1"
  let #(p_deps, _p_clock, _p_default_cfg) = make_env(p_iss_str)
  let assert Ok(p_cfg) =
    http_public.new_config(
      issuer: iss_uri(p_iss_str),
      login_ui_url: "https://login.example.com/sign-in",
      consent_ui_url: "https://id.example.com/tenant1/ui/consent",
    )
  register_pub_client(p_deps, "pub-pxo", ["https://spa.example.com/cb"])
  let p_auth =
    http_public.handle(
      p_deps,
      p_cfg,
      req_get(
        "/tenant1/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-pxo"),
            #("redirect_uri", "https://spa.example.com/cb"),
            #("scope", "openid"),
            #(
              "code_challenge",
              pkce_challenge("pkce-pxo-0123456789abcdef0123456789ABCDEFGH"),
            ),
            #("code_challenge_method", "S256"),
            #("state", "st-pxo"),
          ]),
        ),
      ),
    )
  let p_loc = parse_location_uri(p_auth)
  assert p_loc.host == Some("login.example.com")
  let p_fid = query_param(p_loc, "flow_id")
  let assert Ok(p_fc_name) = credential.flow_browser_cookie_name(fid(p_fid))
  let p_fc_pair = extract_cookie_pair(p_auth, p_fc_name)
  let assert Ok(p_login) =
    authorize_service.complete_external_login(
      p_deps,
      fid(p_fid),
      authn.TrustedDirectLogin(
        subject: sub("user-pxo"),
        authenticated_at: ts(1_700_000_000),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let p_cb =
    http_public.handle(
      p_deps,
      p_cfg,
      req_get(
        "/tenant1/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(p_login.verifier)),
          ]),
        ),
      )
        |> request.set_header("sec-fetch-site", "cross-site")
        |> request.set_header("cookie", p_fc_pair),
    )
  let p_cb_loc = parse_location_uri(p_cb)
  assert p_cb_loc.path == "/tenant1/ui/consent"
  let p_csrf = fragment_param(p_cb_loc, "csrf_token")
  let p_sess_pair = extract_cookie_pair(p_cb, credential.session_cookie_name)
  let p_app =
    http_public.handle(
      p_deps,
      p_cfg,
      req_post_json(
        "/tenant1/oauth/consent/approve",
        json.object([
          #("flow_id", json.string(p_fid)),
          #("csrf_token", json.string(p_csrf)),
        ]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("sec-fetch-site", "same-origin")
        |> request.set_header("cookie", p_fc_pair <> "; " <> p_sess_pair),
    )
  assert p_app.status == 200
  let assert Ok(p_rp) =
    uri.parse(decode_json_string_field(p_app.body, "redirect_to"))
  assert query_param(p_rp, "iss") == p_iss_str
  assert query_param(p_rp, "state") == "st-pxo"
}

pub fn http_public_extend_and_login_callback_error_cookie_matrix_test() {
  let #(deps, clock, cfg) = make_env("https://id.example.com")
  register_pub_client(deps, "pub-ec", ["https://spa.example.com/cb"])
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  let start_flow = fn(pkce_ver: String, state_val: String) {
    let r =
      http_public.handle(
        deps,
        cfg,
        req_get(
          "/oauth/authorize",
          Some(
            uri.query_to_string([
              #("response_type", "code"),
              #("client_id", "pub-ec"),
              #("redirect_uri", "https://spa.example.com/cb"),
              #("scope", "openid items:read"),
              #("resource", "https://api-a.example.com"),
              #("code_challenge", pkce_challenge(pkce_ver)),
              #("code_challenge_method", "S256"),
              #("state", state_val),
            ]),
          ),
        ),
      )
    let fid_str = query_param(parse_location_uri(r), "flow_id")
    let assert Ok(fc_name) = credential.flow_browser_cookie_name(fid(fid_str))
    #(fid_str, fc_name, extract_cookie_pair(r, fc_name))
  }

  let complete_to_consent = fn(pkce_ver: String, subject_str: String) {
    let #(fid_s, fc_name, fc_pair) = start_flow(pkce_ver, "st-ec")
    let assert Ok(l) =
      authorize_service.complete_external_login(
        deps,
        fid(fid_s),
        authn.TrustedDirectLogin(
          subject: sub(subject_str),
          authenticated_at: fake_clock.as_clock(clock).now(),
          amr: ["pwd"],
          acr: None,
          claim_material: empty_mat,
        ),
      )
    let cb =
      http_public.handle(
        deps,
        cfg,
        req_get(
          "/oauth/login/callback",
          Some(
            uri.query_to_string([
              #("verifier", credential.login_verifier_to_string(l.verifier)),
            ]),
          ),
        )
          |> request.set_header("cookie", fc_pair),
      )
    let sess_pair = extract_cookie_pair(cb, credential.session_cookie_name)
    #(fid_s, fc_name, fc_pair, sess_pair)
  }

  // Transient 503 on /oauth/login/extend preserves flow cookie and omits redirect_to.
  let #(fid0, _fc0_name, fc0_pair) =
    start_flow("pkce-ec-0-0123456789abcdef0123456789ABCDEFGH", "st-0")
  let down_deps =
    types.Deps(
      ..deps,
      store: store.new_unified_store(fn(_) {
        Error(store.TransactionStoreError(store.Retryable("db down")))
      }),
    )
  let ext_login_503 =
    http_public.handle(
      down_deps,
      cfg,
      req_post_json(
        "/oauth/login/extend",
        json.object([#("flow_id", json.string(fid0))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc0_pair),
    )
  assert ext_login_503.status == 503
  assert decode_json_string_field(ext_login_503.body, "error")
    == "temporarily_unavailable"
  assert !string.contains(ext_login_503.body, "redirect_to")
  assert set_cookie_headers(ext_login_503) == []
  assert response.get_header(ext_login_503, "vary") == Ok("Cookie")
  assert_no_store_security_headers(ext_login_503)

  // 1. POST /oauth/login/extend on expired flow -> 400 + redirect_to + clears flow cookie.
  let #(fid1, fc1_name, fc1_pair) =
    start_flow("pkce-ec-1-0123456789abcdef0123456789ABCDEFGH", "st-1")
  let _ = fake_clock.advance_seconds(clock, deps.config.login_ttl_seconds + 1)
  let ext_login_exp =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/login/extend",
        json.object([#("flow_id", json.string(fid1))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc1_pair),
    )
  assert ext_login_exp.status == 400
  assert decode_json_string_field(ext_login_exp.body, "error")
    == "invalid_request"
  let assert Ok(ext_login_exp_u) =
    uri.parse(decode_json_string_field(ext_login_exp.body, "redirect_to"))
  assert query_param(ext_login_exp_u, "error") == "invalid_request"
  assert query_param(ext_login_exp_u, "state") == "st-1"
  assert query_param(ext_login_exp_u, "iss") == "https://id.example.com"
  let fc1_clear = find_set_cookie_line(ext_login_exp, fc1_name)
  assert string.contains(fc1_clear, "Max-Age=0")
  assert_host_cookie_attrs(fc1_clear)
  assert response.get_header(ext_login_exp, "vary") == Ok("Cookie")
  assert_no_store_security_headers(ext_login_exp)

  // 2. POST /oauth/login/cancel form mode (303 access_denied) + expired form/JSON modes.
  let #(fid2, fc2_name, fc2_pair) =
    start_flow("pkce-ec-2-0123456789abcdef0123456789ABCDEFGH", "st-cancel-form")
  let cancel_form =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/login/cancel", [#("flow_id", fid2)])
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc2_pair),
    )
  let cancel_loc = parse_location_uri(cancel_form)
  assert query_param(cancel_loc, "error") == "access_denied"
  assert query_param(cancel_loc, "state") == "st-cancel-form"
  assert query_param(cancel_loc, "iss") == "https://id.example.com"
  let fc2_clear = find_set_cookie_line(cancel_form, fc2_name)
  assert string.contains(fc2_clear, "Max-Age=0")
  assert_host_cookie_attrs(fc2_clear)

  let #(fid3, fc3_name, fc3_pair) =
    start_flow("pkce-ec-3-0123456789abcdef0123456789ABCDEFGH", "st-cancel-exp")
  let _ = fake_clock.advance_seconds(clock, deps.config.login_ttl_seconds + 1)
  let cancel_exp_form =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/login/cancel", [#("flow_id", fid3)])
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc3_pair),
    )
  let cancel_exp_loc = parse_location_uri(cancel_exp_form)
  assert query_param(cancel_exp_loc, "error") == "invalid_request"
  assert query_param(cancel_exp_loc, "state") == "st-cancel-exp"
  assert query_param(cancel_exp_loc, "iss") == "https://id.example.com"
  assert_host_cookie_attrs(find_set_cookie_line(cancel_exp_form, fc3_name))
  let cancel_exp_json =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/login/cancel",
        json.object([#("flow_id", json.string(fid3))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc3_pair),
    )
  assert cancel_exp_json.status == 400
  assert decode_json_string_field(cancel_exp_json.body, "error")
    == "invalid_request"
  let assert Ok(cancel_exp_u) =
    uri.parse(decode_json_string_field(cancel_exp_json.body, "redirect_to"))
  assert query_param(cancel_exp_u, "error") == "invalid_request"
  assert query_param(cancel_exp_u, "state") == "st-cancel-exp"
  assert query_param(cancel_exp_u, "iss") == "https://id.example.com"
  let fc3_clear = find_set_cookie_line(cancel_exp_json, fc3_name)
  assert string.contains(fc3_clear, "Max-Age=0")
  assert_host_cookie_attrs(fc3_clear)

  // Forged valid-format flow cookie on /oauth/login/extend -> 403 without clearing cookie.
  let assert Ok(forged_fc3) =
    credential.new_flow_browser_cookie(
      fid(fid3),
      "forged-cookie-secret-0123456789abcdef012345",
    )
  let ext_login_forged =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/login/extend",
        json.object([#("flow_id", json.string(fid3))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header(
          "cookie",
          fc3_name
            <> "="
            <> credential.flow_browser_cookie_to_string(forged_fc3),
        ),
    )
  assert ext_login_forged.status == 403
  assert decode_json_string_field(ext_login_forged.body, "error")
    == "access_denied"
  assert set_cookie_headers(ext_login_forged) == []

  // 3. POST /oauth/consent/extend on expired session -> 401 + redirect_to + clears BOTH cookies!
  let #(fid4, fc4_name, fc4_pair, sess4_pair) =
    complete_to_consent(
      "pkce-ec-4-0123456789abcdef0123456789ABCDEFGH",
      "user-ec-4",
    )
  let _ =
    fake_clock.advance_seconds(clock, deps.config.session_idle_ttl_seconds + 1)
  let ext_consent_sess_exp =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/extend",
        json.object([#("flow_id", json.string(fid4))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc4_pair <> "; " <> sess4_pair),
    )
  assert ext_consent_sess_exp.status == 401
  assert decode_json_string_field(ext_consent_sess_exp.body, "error")
    == "login_required"
  let assert Ok(ext_cs_u) =
    uri.parse(decode_json_string_field(ext_consent_sess_exp.body, "redirect_to"))
  assert query_param(ext_cs_u, "error") == "login_required"
  assert query_param(ext_cs_u, "state") == "st-ec"
  assert query_param(ext_cs_u, "iss") == "https://id.example.com"
  let sess4_clear =
    find_set_cookie_line(ext_consent_sess_exp, credential.session_cookie_name)
  let fc4_clear = find_set_cookie_line(ext_consent_sess_exp, fc4_name)
  assert string.contains(sess4_clear, "Max-Age=0")
  assert string.contains(fc4_clear, "Max-Age=0")
  assert_host_cookie_attrs(sess4_clear)
  assert_host_cookie_attrs(fc4_clear)
  assert response.get_header(ext_consent_sess_exp, "vary") == Ok("Cookie")
  assert_no_store_security_headers(ext_consent_sess_exp)

  // 4. POST /oauth/consent/extend: transient 503 preserves cookies; expired flow (active session,
  // since default session_idle_ttl_seconds=1800 > consent_ttl_seconds=900) clears ONLY flow cookie.
  let #(fid5, fc5_name, fc5_pair, sess5_pair) =
    complete_to_consent(
      "pkce-ec-5-0123456789abcdef0123456789ABCDEFGH",
      "user-ec-5",
    )
  let ext_consent_503 =
    http_public.handle(
      down_deps,
      cfg,
      req_post_json(
        "/oauth/consent/extend",
        json.object([#("flow_id", json.string(fid5))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc5_pair <> "; " <> sess5_pair),
    )
  assert ext_consent_503.status == 503
  assert decode_json_string_field(ext_consent_503.body, "error")
    == "temporarily_unavailable"
  assert !string.contains(ext_consent_503.body, "redirect_to")
  assert set_cookie_headers(ext_consent_503) == []

  let _ = fake_clock.advance_seconds(clock, deps.config.consent_ttl_seconds + 1)
  let ext_consent_flow_exp =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/extend",
        json.object([#("flow_id", json.string(fid5))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc5_pair <> "; " <> sess5_pair),
    )
  assert ext_consent_flow_exp.status == 400
  assert decode_json_string_field(ext_consent_flow_exp.body, "error")
    == "invalid_request"
  let assert Ok(ext_cf_u) =
    uri.parse(decode_json_string_field(ext_consent_flow_exp.body, "redirect_to"))
  assert query_param(ext_cf_u, "error") == "invalid_request"
  assert query_param(ext_cf_u, "state") == "st-ec"
  assert query_param(ext_cf_u, "iss") == "https://id.example.com"
  assert list.length(set_cookie_headers(ext_consent_flow_exp)) == 1
  let fc5_clear = find_set_cookie_line(ext_consent_flow_exp, fc5_name)
  assert string.contains(fc5_clear, "Max-Age=0")
  assert_host_cookie_attrs(fc5_clear)

  // Missing / malformed session cookie on POST /oauth/consent/extend.
  assert http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/extend",
        json.object([#("flow_id", json.string(fid5))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc5_pair),
    )
    |> fn(r) { r.status == 401 && set_cookie_headers(r) == [] }
  let ext_c_bad_sess =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/extend",
        json.object([#("flow_id", json.string(fid5))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header(
          "cookie",
          fc5_pair <> "; " <> credential.session_cookie_name <> "=bad",
        ),
    )
  assert ext_c_bad_sess.status == 401
  assert string.contains(
    find_set_cookie_line(ext_c_bad_sess, credential.session_cookie_name),
    "Max-Age=0",
  )

  // 5. GET /oauth/login/callback error matrix.
  list.each(
    [
      None,
      Some("verifier=abc&extra=1"),
      Some("verifier=%ZZ"),
      Some("verifier=not-a-valid-verifier"),
    ],
    fn(q) {
      let r = http_public.handle(deps, cfg, req_get("/oauth/login/callback", q))
      assert r.status == 400
      assert decode_json_string_field(r.body, "error") == "invalid_request"
      assert response.get_header(r, "location") == Error(Nil)
      assert response.get_header(r, "vary") == Ok("Cookie")
      assert_no_store_security_headers(r)
    },
  )

  let #(fid6, fc6_name, fc6_pair) =
    start_flow("pkce-ec-6-0123456789abcdef0123456789ABCDEFGH", "st-cb-6")
  let assert Ok(l6) =
    authorize_service.complete_external_login(
      deps,
      fid(fid6),
      authn.TrustedDirectLogin(
        subject: sub("user-ec-6"),
        authenticated_at: fake_clock.as_clock(clock).now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let v6_str = credential.login_verifier_to_string(l6.verifier)
  let cb_q = Some(uri.query_to_string([#("verifier", v6_str)]))
  let assert Ok(forged_fc6) =
    credential.new_flow_browser_cookie(
      fid(fid6),
      "forged-cb-cookie-0123456789abcdef01234567",
    )
  // Missing, malformed, syntactically valid forged (domain LoginCsrfMismatch), and duplicate flow cookie -> 403.
  list.each(
    [
      None,
      Some(fc6_name <> "=wrong"),
      Some(
        fc6_name <> "=" <> credential.flow_browser_cookie_to_string(forged_fc6),
      ),
      Some(fc6_pair <> "; " <> fc6_pair),
    ],
    fn(c_opt) {
      let base = req_get("/oauth/login/callback", cb_q)
      let req = case c_opt {
        Some(c) -> request.set_header(base, "cookie", c)
        None -> base
      }
      let r = http_public.handle(deps, cfg, req)
      assert r.status == 403
      assert decode_json_string_field(r.body, "error") == "access_denied"
      assert response.get_header(r, "location") == Error(Nil)
      assert set_cookie_headers(r) == []
      assert response.get_header(r, "vary") == Ok("Cookie")
      assert_no_store_security_headers(r)
    },
  )

  // Wrong verifier secret -> direct JSON error (no Location) + terminates flow + clears flow cookie.
  let assert Ok(wrong_v6) =
    credential.new_login_verifier(
      fid(fid6),
      "wrong-verifier-secret-0123456789abcdef012345",
    )
  let bad_ver_resp =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(wrong_v6)),
          ]),
        ),
      )
        |> request.set_header("cookie", fc6_pair),
    )
  assert bad_ver_resp.status == 400
  assert decode_json_string_field(bad_ver_resp.body, "error")
    == "invalid_request"
  assert response.get_header(bad_ver_resp, "location") == Error(Nil)
  let fc6_clear = find_set_cookie_line(bad_ver_resp, fc6_name)
  assert string.contains(fc6_clear, "Max-Age=0")
  assert_host_cookie_attrs(fc6_clear)

  // Valid verifier afterwards fails with 403 (anti-oracle LoginCsrfMismatch) because flow was terminated.
  let replay_after_term =
    http_public.handle(
      deps,
      cfg,
      req_get("/oauth/login/callback", cb_q)
        |> request.set_header("cookie", fc6_pair),
    )
  assert replay_after_term.status == 403
  assert decode_json_string_field(replay_after_term.body, "error")
    == "access_denied"
  assert set_cookie_headers(replay_after_term) == []

  // Expired verifier -> direct JSON error (no Location) + terminates flow + clears flow cookie.
  let #(fid7, fc7_name, fc7_pair) =
    start_flow("pkce-ec-7-0123456789abcdef0123456789ABCDEFGH", "st-cb-7")
  let assert Ok(l7) =
    authorize_service.complete_external_login(
      deps,
      fid(fid7),
      authn.TrustedDirectLogin(
        subject: sub("user-ec-7"),
        authenticated_at: fake_clock.as_clock(clock).now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let _ =
    fake_clock.advance_seconds(clock, deps.config.verifier_ttl_seconds + 1)
  let exp_ver_resp =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(l7.verifier)),
          ]),
        ),
      )
        |> request.set_header("cookie", fc7_pair),
    )
  assert exp_ver_resp.status == 400
  assert decode_json_string_field(exp_ver_resp.body, "error")
    == "invalid_request"
  assert response.get_header(exp_ver_resp, "location") == Error(Nil)
  let fc7_clear = find_set_cookie_line(exp_ver_resp, fc7_name)
  assert string.contains(fc7_clear, "Max-Age=0")
  assert_host_cookie_attrs(fc7_clear)
}

pub fn http_public_exhaustive_endpoint_error_matrix_test() {
  let #(deps, clock, cfg) = make_env("https://id.example.com")
  let conf_secret =
    register_conf_client(deps, "conf-em", ["https://app.example.com/cb"])
  register_pub_client(deps, "pub-em", ["https://spa.example.com/cb"])
  let chal = pkce_challenge("pkce-em-0123456789abcdef0123456789ABCDEFGH")
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  let assert_direct_err = fn(
    resp: Response(String),
    status: Int,
    err_code: String,
  ) {
    assert resp.status == status
    assert decode_json_string_field(resp.body, "error") == err_code
    assert response.get_header(resp, "location") == Error(Nil)
    assert_no_store_security_headers(resp)
  }

  let assert_401_basic = fn(resp: Response(String)) {
    assert_direct_err(resp, 401, "invalid_client")
    assert response.get_header(resp, "www-authenticate")
      == Ok("Basic realm=\"kukuri\", charset=\"UTF-8\"")
  }

  // --- GET /oauth/authorize error matrix ---
  let conf_no_par =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "conf-em"),
            #("redirect_uri", "https://app.example.com/cb"),
            #("scope", "openid"),
            #("code_challenge", chal),
            #("code_challenge_method", "S256"),
          ]),
        ),
      ),
    )
  assert_direct_err(conf_no_par, 400, "invalid_request")

  // PAR authorize: extra param, missing client_id, invalid client_id, unknown/malformed request_uri,
  // wrong client_id, expired request_uri, reused request_uri.
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("client_id", "conf-em"),
            #("request_uri", "urn:ietf:params:oauth:request_uri:x"),
            #("scope", "openid"),
          ]),
        ),
      ),
    ),
    400,
    "invalid_request",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("request_uri", "urn:ietf:params:oauth:request_uri:x"),
          ]),
        ),
      ),
    ),
    400,
    "invalid_request",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("client_id", "bad\nclient"),
            #("request_uri", "urn:ietf:params:oauth:request_uri:x"),
          ]),
        ),
      ),
    ),
    400,
    "invalid_request",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("client_id", "conf-em"),
            #("request_uri", "urn:ietf:params:oauth:request_uri:not-valid"),
          ]),
        ),
      ),
    ),
    400,
    "invalid_request_uri",
  )
  let assert Ok(unknown_par_uri) =
    credential.new_par_request_uri(
      fid("flow-unknown-par"),
      "unknown-par-secret-0123456789abcdef0123456",
    )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("client_id", "conf-em"),
            #(
              "request_uri",
              credential.par_request_uri_to_string(unknown_par_uri),
            ),
          ]),
        ),
      ),
    ),
    400,
    "invalid_request_uri",
  )

  let submit_par_ok = fn() {
    let r =
      http_public.handle(
        deps,
        cfg,
        req_post_form("/oauth/par", [
          #("client_id", "conf-em"),
          #("redirect_uri", "https://app.example.com/cb"),
          #("response_type", "code"),
          #("scope", "openid"),
          #("code_challenge", chal),
          #("code_challenge_method", "S256"),
        ])
          |> request.set_header(
            "authorization",
            basic_auth_header("conf-em", conf_secret),
          ),
      )
    assert r.status == 201
    decode_json_string_field(r.body, "request_uri")
  }
  let par_uri = submit_par_ok()
  let par_wrong_cid =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("client_id", "pub-em"),
            #("request_uri", par_uri),
          ]),
        ),
      )
        |> request.set_header(
          "cookie",
          credential.session_cookie_name <> "=not-valid",
        ),
    )
  assert_direct_err(par_wrong_cid, 400, "invalid_request_uri")
  assert_host_cookie_attrs(find_set_cookie_line(
    par_wrong_cid,
    credential.session_cookie_name,
  ))

  // Use par_uri once (succeeds), then replay it -> 400 invalid_request_uri.
  let par_use1 =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("client_id", "conf-em"),
            #("request_uri", par_uri),
          ]),
        ),
      ),
    )
  assert par_use1.status == 303
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("client_id", "conf-em"),
            #("request_uri", par_uri),
          ]),
        ),
      ),
    ),
    400,
    "invalid_request_uri",
  )

  // Expired PAR request_uri -> 400 invalid_request_uri.
  let par_exp_uri = submit_par_ok()
  let _ = fake_clock.advance_seconds(clock, deps.config.par_ttl_seconds + 1)
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("client_id", "conf-em"),
            #("request_uri", par_exp_uri),
          ]),
        ),
      ),
    ),
    400,
    "invalid_request_uri",
  )

  // Public authorize: unknown client -> 400 invalid_client; unregistered redirect_uri -> 400 invalid_request.
  list.each(
    [
      #("unknown-em", "https://spa.example.com/cb", "invalid_client"),
      #("pub-em", "https://evil.example.com/cb", "invalid_request"),
    ],
    fn(case_item) {
      let r =
        http_public.handle(
          deps,
          cfg,
          req_get(
            "/oauth/authorize",
            Some(
              uri.query_to_string([
                #("response_type", "code"),
                #("client_id", case_item.0),
                #("redirect_uri", case_item.1),
                #("scope", "openid"),
                #("code_challenge", chal),
                #("code_challenge_method", "S256"),
              ]),
            ),
          ),
        )
      assert_direct_err(r, 400, case_item.2)
    },
  )

  // Public authorize: disallowed scope -> 303 invalid_scope; disallowed resource -> 303 invalid_request.
  let bad_scope_resp =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-em"),
            #("redirect_uri", "https://spa.example.com/cb"),
            #("scope", "openid admin:write"),
            #("code_challenge", chal),
            #("code_challenge_method", "S256"),
            #("state", "st-scope"),
          ]),
        ),
      ),
    )
  let bad_scope_loc = parse_location_uri(bad_scope_resp)
  assert query_param(bad_scope_loc, "error") == "invalid_scope"
  assert query_param(bad_scope_loc, "state") == "st-scope"
  assert query_param(bad_scope_loc, "iss") == "https://id.example.com"

  let bad_res_resp =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-em"),
            #("redirect_uri", "https://spa.example.com/cb"),
            #("scope", "openid items:read"),
            #("resource", "https://forbidden.example.com"),
            #("code_challenge", chal),
            #("code_challenge_method", "S256"),
            #("state", "st-res"),
          ]),
        ),
      ),
    )
  let bad_res_loc = parse_location_uri(bad_res_resp)
  assert query_param(bad_res_loc, "error") == "invalid_request"
  assert query_param(bad_res_loc, "state") == "st-res"
  assert query_param(bad_res_loc, "iss") == "https://id.example.com"

  // --- Consent endpoint error matrix ---
  let auth_c =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-em"),
            #("redirect_uri", "https://spa.example.com/cb"),
            #("scope", "openid items:read"),
            #("resource", "https://api-a.example.com"),
            #("code_challenge", chal),
            #("code_challenge_method", "S256"),
            #("state", "st-c"),
          ]),
        ),
      ),
    )
  let fid_c = query_param(parse_location_uri(auth_c), "flow_id")
  let assert Ok(fc_c_name) = credential.flow_browser_cookie_name(fid(fid_c))
  let fc_c_pair = extract_cookie_pair(auth_c, fc_c_name)
  let assert Ok(l_c) =
    authorize_service.complete_external_login(
      deps,
      fid(fid_c),
      authn.TrustedDirectLogin(
        subject: sub("user-em-c"),
        authenticated_at: fake_clock.as_clock(clock).now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let cb_c =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(l_c.verifier)),
          ]),
        ),
      )
        |> request.set_header("cookie", fc_c_pair),
    )
  let csrf_c = fragment_param(parse_location_uri(cb_c), "csrf_token")
  let sess_c_pair = extract_cookie_pair(cb_c, credential.session_cookie_name)

  // GET /oauth/consent: missing session cookie -> 401 (no Set-Cookie); malformed AND duplicate -> 401 + clear.
  let c_no_sess =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/consent",
        Some(uri.query_to_string([#("flow_id", fid_c)])),
      )
        |> request.set_header("cookie", fc_c_pair),
    )
  assert_direct_err(c_no_sess, 401, "login_required")
  assert set_cookie_headers(c_no_sess) == []
  assert response.get_header(c_no_sess, "vary") == Ok("Cookie")

  list.each(
    [
      credential.session_cookie_name <> "=bad",
      sess_c_pair <> "; " <> sess_c_pair,
    ],
    fn(sess_hdr) {
      let r =
        http_public.handle(
          deps,
          cfg,
          req_get(
            "/oauth/consent",
            Some(uri.query_to_string([#("flow_id", fid_c)])),
          )
            |> request.set_header("cookie", fc_c_pair <> "; " <> sess_hdr),
        )
      assert_direct_err(r, 401, "login_required")
      let cleared = find_set_cookie_line(r, credential.session_cookie_name)
      assert string.contains(cleared, "Max-Age=0")
      assert_host_cookie_attrs(cleared)
    },
  )

  // GET /oauth/consent with NotFound("session") clears BOTH session and flow cookies.
  let missing_sess_deps =
    types.Deps(
      ..deps,
      store: store.Store(
        run_transaction: deps.store.run_transaction,
        run_read_transaction: fn(body) {
          deps.store.run_read_transaction(fn(repos) {
            body(store.Repositories(..repos, get_session: fn(_) { Ok(None) }))
          })
        },
      ),
    )
  let c_not_found_sess =
    http_public.handle(
      missing_sess_deps,
      cfg,
      req_get(
        "/oauth/consent",
        Some(uri.query_to_string([#("flow_id", fid_c)])),
      )
        |> request.set_header("cookie", fc_c_pair <> "; " <> sess_c_pair),
    )
  assert_direct_err(c_not_found_sess, 401, "login_required")
  assert string.contains(
    find_set_cookie_line(c_not_found_sess, credential.session_cookie_name),
    "Max-Age=0",
  )
  assert string.contains(
    find_set_cookie_line(c_not_found_sess, fc_c_name),
    "Max-Age=0",
  )

  // POST /oauth/consent/approve & /deny CSRF edge cases -> 403.
  list.each(["/oauth/consent/approve", "/oauth/consent/deny"], fn(path) {
    let assert_csrf_403 = fn(r: Request(String)) {
      let resp = http_public.handle(deps, cfg, r)
      assert_direct_err(resp, 403, "access_denied")
      assert response.get_header(resp, "vary") == Ok("Cookie")
      assert set_cookie_headers(resp) == []
    }
    assert_csrf_403(
      req_post_json(path, json.object([#("flow_id", json.string(fid_c))]))
      |> request.set_header("origin", "https://id.example.com")
      |> request.set_header("cookie", fc_c_pair <> "; " <> sess_c_pair),
    )
    assert_csrf_403(
      req_post_json(
        path,
        json.object([
          #("flow_id", json.string(fid_c)),
          #("csrf_token", json.string(csrf_c)),
        ]),
      )
      |> request.set_header("origin", "https://id.example.com")
      |> request.set_header("x-kukuri-csrf-token", csrf_c <> "x")
      |> request.set_header("cookie", fc_c_pair <> "; " <> sess_c_pair),
    )
    assert_csrf_403(
      req_post_json(path, json.object([#("flow_id", json.string(fid_c))]))
      |> request.set_header("origin", "https://id.example.com")
      |> request.set_header("x-kukuri-csrf-token", csrf_c)
      |> request.prepend_header("x-kukuri-csrf-token", csrf_c)
      |> request.set_header("cookie", fc_c_pair <> "; " <> sess_c_pair),
    )
    assert_csrf_403(
      req_post_json(
        path,
        json.object([
          #("flow_id", json.string("flow-other")),
          #("csrf_token", json.string(csrf_c)),
        ]),
      )
      |> request.set_header("origin", "https://id.example.com")
      |> request.set_header("cookie", fc_c_pair <> "; " <> sess_c_pair),
    )
  })

  // --- POST /oauth/par error matrix (with otherwise-valid PAR bodies!) ---
  let valid_par_pairs = [
    #("client_id", "pub-em"),
    #("redirect_uri", "https://spa.example.com/cb"),
    #("response_type", "code"),
    #("scope", "openid"),
    #("code_challenge", chal),
    #("code_challenge_method", "S256"),
  ]
  assert_401_basic(http_public.handle(
    deps,
    cfg,
    req_post_form("/oauth/par", [
      #("client_id", "conf-em"),
      #("request_uri", "urn:ietf:params:oauth:request_uri:x"),
    ]),
  ))
  assert_401_basic(http_public.handle(
    deps,
    cfg,
    req_post_form("/oauth/par", [
      #("client_id", "conf-em"),
      #("request", "eyJ.abc.def"),
    ]),
  ))
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [
        #("client_id", "conf-em"),
        #("request_uri", "urn:ietf:params:oauth:request_uri:x"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-em", conf_secret),
        ),
    ),
    400,
    "invalid_request",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [
        #("client_id", "conf-em"),
        #("request", "eyJ.abc.def"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-em", conf_secret),
        ),
    ),
    400,
    "invalid_request",
  )
  // Invalid confidential client auth returns 401 before query/duplicate 400.
  assert_401_basic(http_public.handle(
    deps,
    cfg,
    req_post_form("/oauth/par", [#("client_id", "conf-em")])
      |> fn(r) { request.Request(..r, query: Some("a=1")) },
  ))
  let par_q =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", valid_par_pairs)
        |> fn(r) { request.Request(..r, query: Some("a=1")) },
    )
  assert_direct_err(par_q, 400, "invalid_request")
  assert decode_json_string_field(par_q.body, "error_description")
    == "POST request must not include query parameters"

  let par_dup =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [#("scope", "profile"), ..valid_par_pairs]),
    )
  assert_direct_err(par_dup, 400, "invalid_request")
  assert decode_json_string_field(par_dup.body, "error_description")
    == "duplicate form parameter"

  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [
        #("client_id", "pub-em"),
        #("redirect_uri", "https://spa.example.com/cb"),
        #("response_type", "token"),
        #("scope", "openid"),
        #("code_challenge", chal),
        #("code_challenge_method", "S256"),
      ]),
    ),
    400,
    "unsupported_response_type",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [
        #("client_id", "pub-em"),
        #("redirect_uri", "https://spa.example.com/cb"),
        #("response_type", "code"),
        #("code_challenge", chal),
        #("code_challenge_method", "S256"),
      ]),
    ),
    400,
    "invalid_scope",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [
        #("resource", "http://not-https.example/api"),
        ..valid_par_pairs
      ]),
    ),
    400,
    "invalid_target",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/par", [
        #("client_id", "pub-em"),
        #("pad", string.repeat("a", 17_000)),
      ]),
    ),
    413,
    "invalid_request",
  )

  // --- POST /oauth/token error matrix ---
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [#("client_id", "pub-em")]),
    ),
    400,
    "invalid_request",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("client_id", "pub-em"),
        #("grant_type", "authorization_code"),
      ]),
    ),
    400,
    "invalid_request",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("client_id", "pub-em"),
        #("grant_type", "authorization_code"),
        #("code", "c"),
        #("redirect_uri", "https://spa.example.com/cb"),
        #("code_verifier", "v"),
        #("resource", "https://api-a.example.com"),
        #("resource", "https://api-b.example.com"),
      ]),
    ),
    400,
    "invalid_target",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("client_id", "pub-em"),
        #("grant_type", "authorization_code"),
        #("code", "c"),
        #("redirect_uri", "http://bad.example.com/cb"),
        #("code_verifier", "v"),
      ]),
    ),
    400,
    "invalid_grant",
  )
  assert_401_basic(http_public.handle(
    deps,
    cfg,
    req_post_form("/oauth/token", [
      #("grant_type", "authorization_code"),
      #("code", "c"),
      #("redirect_uri", "https://app.example.com/cb"),
      #("code_verifier", "v"),
      #("resource", "http://not-https.example/api"),
    ])
      |> request.set_header(
        "authorization",
        basic_auth_header("conf-em", "wrong"),
      ),
  ))
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "authorization_code"),
        #("code", "c"),
        #("redirect_uri", "https://app.example.com/cb"),
        #("code_verifier", "v"),
        #("resource", "http://not-https.example/api"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-em", conf_secret),
        ),
    ),
    400,
    "invalid_target",
  )

  // --- POST /oauth/revoke error matrix ---
  assert_401_basic(http_public.handle(
    deps,
    cfg,
    req_post_form("/oauth/revoke", [])
      |> request.set_header(
        "authorization",
        basic_auth_header("conf-em", "wrong"),
      ),
  ))
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/revoke", [#("token", "   ")])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-em", conf_secret),
        ),
    ),
    400,
    "invalid_request",
  )
  let revoke_unknown =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/revoke", [#("token", "opaque-unknown")])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-em", conf_secret),
        ),
    )
  assert revoke_unknown.status == 200
  assert revoke_unknown.body == ""
  assert_no_store_security_headers(revoke_unknown)
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/revoke", [#("token", "x")])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-em", conf_secret),
        )
        |> fn(r) { request.Request(..r, query: Some("a=1")) },
    ),
    400,
    "invalid_request",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/revoke", [#("token", "x"), #("token", "y")])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-em", conf_secret),
        ),
    ),
    400,
    "invalid_request",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/revoke", [
        #("token", string.repeat("z", 17_000)),
      ]),
    ),
    413,
    "invalid_request",
  )

  // --- POST /oauth/logout error matrix ---
  assert_direct_err(
    http_public.handle(deps, cfg, req_post_form("/oauth/logout", [])),
    403,
    "access_denied",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/logout", [])
        |> request.set_header("origin", "https://evil.example.com"),
    ),
    403,
    "access_denied",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/logout", [])
        |> request.set_header("origin", "https://id.example.com")
        |> request.prepend_header("origin", "https://id.example.com"),
    ),
    403,
    "access_denied",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/logout", [])
        |> request.set_header("origin", "https://id.example.com")
        |> fn(r) { request.Request(..r, query: Some("a=1")) },
    ),
    400,
    "invalid_request",
  )
  assert_direct_err(
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/logout", [#("pad", string.repeat("a", 17_000))])
        |> request.set_header("origin", "https://id.example.com"),
    ),
    413,
    "invalid_request",
  )
  let logout_bad_cookie =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/logout", [])
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header(
          "cookie",
          credential.session_cookie_name <> "=bad",
        ),
    )
  assert logout_bad_cookie.status == 200
  assert decode_json_string_field(logout_bad_cookie.body, "status")
    == "logged_out"
  assert response.get_header(logout_bad_cookie, "vary") == Ok("Cookie")
  let lo_clear =
    find_set_cookie_line(logout_bad_cookie, credential.session_cookie_name)
  assert string.contains(lo_clear, "Max-Age=0")
  assert_host_cookie_attrs(lo_clear)

  // POST /oauth/consent/deny with expired session: form 303 & JSON 401 both clear session & flow cookies.
  let _ =
    fake_clock.advance_seconds(clock, deps.config.session_idle_ttl_seconds + 1)
  let deny_exp_form =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/consent/deny", [#("csrf_token", csrf_c)])
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc_c_pair <> "; " <> sess_c_pair),
    )
  let deny_exp_loc = parse_location_uri(deny_exp_form)
  assert query_param(deny_exp_loc, "error") == "login_required"
  assert query_param(deny_exp_loc, "state") == "st-c"
  assert query_param(deny_exp_loc, "iss") == "https://id.example.com"
  assert response.get_header(deny_exp_form, "vary") == Ok("Cookie")
  assert_host_cookie_attrs(find_set_cookie_line(
    deny_exp_form,
    credential.session_cookie_name,
  ))
  assert_host_cookie_attrs(find_set_cookie_line(deny_exp_form, fc_c_name))

  let deny_exp_json =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/deny",
        json.object([#("csrf_token", json.string(csrf_c))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc_c_pair <> "; " <> sess_c_pair),
    )
  assert deny_exp_json.status == 401
  assert decode_json_string_field(deny_exp_json.body, "error")
    == "login_required"
  let assert Ok(deny_exp_u) =
    uri.parse(decode_json_string_field(deny_exp_json.body, "redirect_to"))
  assert query_param(deny_exp_u, "error") == "login_required"
  assert query_param(deny_exp_u, "state") == "st-c"
  assert query_param(deny_exp_u, "iss") == "https://id.example.com"
  assert response.get_header(deny_exp_json, "vary") == Ok("Cookie")
  assert_host_cookie_attrs(find_set_cookie_line(
    deny_exp_json,
    credential.session_cookie_name,
  ))
  assert_host_cookie_attrs(find_set_cookie_line(deny_exp_json, fc_c_name))
}

pub fn http_public_r64_refresh_duplicate_and_query_guard_test() {
  let #(deps, clock, cfg) = make_env("https://id.example.com")
  let secret =
    register_conf_client(deps, "conf-r64g", ["https://app.example.com/cb"])
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())

  let issue_rt = fn(pkce_ver: String, sub_s: String) {
    let par =
      http_public.handle(
        deps,
        cfg,
        req_post_form("/oauth/par", [
          #("client_id", "conf-r64g"),
          #("redirect_uri", "https://app.example.com/cb"),
          #("response_type", "code"),
          #("scope", "openid offline_access items:read"),
          #("resource", "https://api-a.example.com"),
          #("code_challenge", pkce_challenge(pkce_ver)),
          #("code_challenge_method", "S256"),
        ])
          |> request.set_header(
            "authorization",
            basic_auth_header("conf-r64g", secret),
          ),
      )
    let r_uri = decode_json_string_field(par.body, "request_uri")
    let auth =
      http_public.handle(
        deps,
        cfg,
        req_get(
          "/oauth/authorize",
          Some(
            uri.query_to_string([
              #("client_id", "conf-r64g"),
              #("request_uri", r_uri),
            ]),
          ),
        ),
      )
    let fid_s = query_param(parse_location_uri(auth), "flow_id")
    let assert Ok(fc_name) = credential.flow_browser_cookie_name(fid(fid_s))
    let fc_pair = extract_cookie_pair(auth, fc_name)
    let assert Ok(l) =
      authorize_service.complete_external_login(
        deps,
        fid(fid_s),
        authn.TrustedDirectLogin(
          subject: sub(sub_s),
          authenticated_at: fake_clock.as_clock(clock).now(),
          amr: ["pwd"],
          acr: None,
          claim_material: empty_mat,
        ),
      )
    let cb =
      http_public.handle(
        deps,
        cfg,
        req_get(
          "/oauth/login/callback",
          Some(
            uri.query_to_string([
              #("verifier", credential.login_verifier_to_string(l.verifier)),
            ]),
          ),
        )
          |> request.set_header("cookie", fc_pair),
      )
    let csrf = fragment_param(parse_location_uri(cb), "csrf_token")
    let sess_pair = extract_cookie_pair(cb, credential.session_cookie_name)
    let app =
      http_public.handle(
        deps,
        cfg,
        req_post_form("/oauth/consent/approve", [#("csrf_token", csrf)])
          |> request.set_header("origin", "https://id.example.com")
          |> request.set_header("cookie", fc_pair <> "; " <> sess_pair),
      )
    let code = query_param(parse_location_uri(app), "code")
    let tok =
      http_public.handle(
        deps,
        cfg,
        req_post_form("/oauth/token", [
          #("grant_type", "authorization_code"),
          #("code", code),
          #("redirect_uri", "https://app.example.com/cb"),
          #("code_verifier", pkce_ver),
          #("resource", "https://api-a.example.com"),
        ])
          |> request.set_header(
            "authorization",
            basic_auth_header("conf-r64g", secret),
          ),
      )
    assert tok.status == 200
    decode_json_string_field(tok.body, "refresh_token")
  }

  let rotate = fn(rt: String) {
    let r =
      http_public.handle(
        deps,
        cfg,
        req_post_form("/oauth/token", [
          #("grant_type", "refresh_token"),
          #("refresh_token", rt),
        ])
          |> request.set_header(
            "authorization",
            basic_auth_header("conf-r64g", secret),
          ),
      )
    assert r.status == 200
    decode_json_string_field(r.body, "refresh_token")
  }

  // Case A: Replayed RT1 + duplicate scope MUST return 400 invalid_grant AND revoke RT2!
  let rt1a =
    issue_rt("pkce-r64-dup-0123456789abcdef0123456789ABCDEF", "user-r64-a")
  let rt2a = rotate(rt1a)
  let _ = fake_clock.advance_seconds(clock, 15)
  let replay_dup =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "refresh_token"),
        #("refresh_token", rt1a),
        #("scope", "openid"),
        #("scope", "items:read"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-r64g", secret),
        ),
    )
  assert replay_dup.status == 400
  assert decode_json_string_field(replay_dup.body, "error") == "invalid_grant"
  let rt2a_after =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "refresh_token"),
        #("refresh_token", rt2a),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-r64g", secret),
        ),
    )
  assert rt2a_after.status == 400
  assert decode_json_string_field(rt2a_after.body, "error") == "invalid_grant"

  // Case B: Replayed RT1 + query param (?x=1) MUST return 400 invalid_grant AND revoke RT2!
  let rt1b =
    issue_rt("pkce-r64-qry-0123456789abcdef0123456789ABCDEF", "user-r64-b")
  let rt2b = rotate(rt1b)
  let _ = fake_clock.advance_seconds(clock, 15)
  let replay_q =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "refresh_token"),
        #("refresh_token", rt1b),
      ])
        |> fn(r) { request.Request(..r, query: Some("x=1")) }
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-r64g", secret),
        ),
    )
  assert replay_q.status == 400
  assert decode_json_string_field(replay_q.body, "error") == "invalid_grant"
  let rt2b_after =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "refresh_token"),
        #("refresh_token", rt2b),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-r64g", secret),
        ),
    )
  assert rt2b_after.status == 400
  assert decode_json_string_field(rt2b_after.body, "error") == "invalid_grant"

  // Missing refresh_token (401 unauthenticated / 400 authenticated) & malformed resource on unused RT.
  assert http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [#("grant_type", "refresh_token")])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-r64g", "wrong"),
        ),
    ).status
    == 401
  let miss_rt =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [#("grant_type", "refresh_token")])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-r64g", secret),
        ),
    )
  assert miss_rt.status == 400
  assert decode_json_string_field(miss_rt.body, "error") == "invalid_request"

  let rt_ok =
    issue_rt("pkce-r64-ok-0123456789abcdef0123456789ABCDEFG", "user-r64-ok")
  let bad_rt_res =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "refresh_token"),
        #("refresh_token", rt_ok),
        #("resource", "http://bad.example/api"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-r64g", secret),
        ),
    )
  assert bad_rt_res.status == 400
  assert decode_json_string_field(bad_rt_res.body, "error") == "invalid_target"
  // Unused RT remains usable after invalid_target.
  let _ = rotate(rt_ok)

  // authorization_code: valid resource + invalid redirect_uri -> 400 invalid_grant.
  let bad_ac_redir =
    http_public.handle(
      deps,
      cfg,
      req_post_form("/oauth/token", [
        #("grant_type", "authorization_code"),
        #("code", "c"),
        #("redirect_uri", "http://bad.example/cb"),
        #("code_verifier", "v"),
        #("resource", "https://api-a.example.com"),
      ])
        |> request.set_header(
          "authorization",
          basic_auth_header("conf-r64g", secret),
        ),
    )
  assert bad_ac_redir.status == 400
  assert decode_json_string_field(bad_ac_redir.body, "error") == "invalid_grant"

  // client_credentials: invalid syntax & disallowed resource -> 400 invalid_target.
  list.each(
    ["http://bad.example/api", "https://forbidden.example.com"],
    fn(res) {
      let r =
        http_public.handle(
          deps,
          cfg,
          req_post_form("/oauth/token", [
            #("grant_type", "client_credentials"),
            #("resource", res),
          ])
            |> request.set_header(
              "authorization",
              basic_auth_header("conf-r64g", secret),
            ),
        )
      assert r.status == 400
      assert decode_json_string_field(r.body, "error") == "invalid_target"
    },
  )
}

pub fn http_public_consent_continue_and_wire_redirect_matrix_test() {
  let #(deps, clock, cfg) = make_env("https://id.example.com")
  register_pub_client(deps, "pub-ccw", ["https://spa.example.com/cb"])
  let assert Ok(empty_mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let chal = pkce_challenge("pkce-ccw-0123456789abcdef0123456789ABCDEFGH")

  let start_to_consent = fn(state_s: String, sub_s: String) {
    let auth =
      http_public.handle(
        deps,
        cfg,
        req_get(
          "/oauth/authorize",
          Some(
            uri.query_to_string([
              #("response_type", "code"),
              #("client_id", "pub-ccw"),
              #("redirect_uri", "https://spa.example.com/cb"),
              #("scope", "openid items:read"),
              #("resource", "https://api-a.example.com"),
              #("code_challenge", chal),
              #("code_challenge_method", "S256"),
              #("state", state_s),
            ]),
          ),
        ),
      )
    let fid_s = query_param(parse_location_uri(auth), "flow_id")
    let assert Ok(fc_name) = credential.flow_browser_cookie_name(fid(fid_s))
    let fc_pair = extract_cookie_pair(auth, fc_name)
    let assert Ok(l) =
      authorize_service.complete_external_login(
        deps,
        fid(fid_s),
        authn.TrustedDirectLogin(
          subject: sub(sub_s),
          authenticated_at: fake_clock.as_clock(clock).now(),
          amr: ["pwd"],
          acr: None,
          claim_material: empty_mat,
        ),
      )
    let cb =
      http_public.handle(
        deps,
        cfg,
        req_get(
          "/oauth/login/callback",
          Some(
            uri.query_to_string([
              #("verifier", credential.login_verifier_to_string(l.verifier)),
            ]),
          ),
        )
          |> request.set_header("cookie", fc_pair),
      )
    let csrf = fragment_param(parse_location_uri(cb), "csrf_token")
    let sess_pair = extract_cookie_pair(cb, credential.session_cookie_name)
    #(fid_s, fc_name, fc_pair, sess_pair, csrf)
  }

  // Syntactically valid forged CSRF token -> domain ConsentCsrfMismatch (403, no Set-Cookie, flow alive).
  let #(fid_c1, fc_c1_name, fc_c1_pair, sess_c1_pair, csrf_c1) =
    start_to_consent("st-ccw-1", "user-ccw-1")
  let assert Ok(forged_csrf) =
    credential.new_consent_csrf_token(
      fid(fid_c1),
      "forged-csrf-secret-0123456789abcdef0123456",
    )
  let forged_approve =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/approve",
        json.object([
          #("flow_id", json.string(fid_c1)),
          #(
            "csrf_token",
            json.string(credential.consent_csrf_token_to_string(forged_csrf)),
          ),
        ]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc_c1_pair <> "; " <> sess_c1_pair),
    )
  assert forged_approve.status == 403
  assert decode_json_string_field(forged_approve.body, "error")
    == "access_denied"
  assert set_cookie_headers(forged_approve) == []

  // POST /oauth/consent/continue error matrix on AwaitingExternalConsent flow.
  assert http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/continue",
        json.object([#("flow_id", json.string(fid_c1))]),
      )
        |> request.set_header("cookie", fc_c1_pair <> "; " <> sess_c1_pair),
    ).status
    == 403
  assert http_public.handle(
      deps,
      cfg,
      req_post_json("/oauth/consent/continue", json.object([]))
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc_c1_pair <> "; " <> sess_c1_pair),
    ).status
    == 400
  assert http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/continue",
        json.object([#("flow_id", json.string(string.repeat("x", 17_000)))]),
      )
        |> request.set_header("origin", "https://id.example.com"),
    ).status
    == 413
  let assert Ok(forged_fc1) =
    credential.new_flow_browser_cookie(
      fid(fid_c1),
      "forged-cont-fc-0123456789abcdef01234567890",
    )
  let cont_forged_fc =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/continue",
        json.object([#("flow_id", json.string(fid_c1))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header(
          "cookie",
          fc_c1_name
            <> "="
            <> credential.flow_browser_cookie_to_string(forged_fc1)
            <> "; "
            <> sess_c1_pair,
        ),
    )
  assert cont_forged_fc.status == 403
  assert set_cookie_headers(cont_forged_fc) == []
  assert http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/continue",
        json.object([#("flow_id", json.string(fid_c1))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc_c1_pair),
    ).status
    == 401
  let cont_bad_state =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/continue",
        json.object([#("flow_id", json.string(fid_c1))]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc_c1_pair <> "; " <> sess_c1_pair),
    )
  assert cont_bad_state.status == 409
  assert response.get_header(cont_bad_state, "location") == Error(Nil)

  // Approve flow 1 so consent is saved for user-ccw-1.
  let app1 =
    http_public.handle(
      deps,
      cfg,
      req_post_json(
        "/oauth/consent/approve",
        json.object([
          #("flow_id", json.string(fid_c1)),
          #("csrf_token", json.string(csrf_c1)),
        ]),
      )
        |> request.set_header("origin", "https://id.example.com")
        |> request.set_header("cookie", fc_c1_pair <> "; " <> sess_c1_pair),
    )
  assert app1.status == 200

  // Revoked consent -> POST /oauth/consent/continue form 303 & JSON 403 (Wait: ConsentSatisfied comes
  // from authorize with an active session when consent already exists).
  let auth_skip =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-ccw"),
            #("redirect_uri", "https://spa.example.com/cb"),
            #("scope", "openid items:read"),
            #("resource", "https://api-a.example.com"),
            #("code_challenge", chal),
            #("code_challenge_method", "S256"),
            #("state", "st-skip-form"),
          ]),
        ),
      )
        |> request.set_header("cookie", sess_c1_pair),
    )
  assert auth_skip.status == 303
  assert query_param(parse_location_uri(auth_skip), "code") != ""

  // SHOULD-FIX #7a: finish_auth_start single-hop SSO-skip DB 503 must NOT emit Set-Cookie: __Host-kukuri_flow_*!
  let fail_code_deps =
    types.Deps(
      ..deps,
      store: store.Store(
        run_transaction: fn(body) {
          deps.store.run_transaction(fn(repos) {
            body(
              store.Repositories(..repos, update_flow: fn(_) {
                Error(store.Retryable("write failed"))
              }),
            )
          })
        },
        run_read_transaction: deps.store.run_read_transaction,
      ),
    )
  let sso_503 =
    http_public.handle(
      fail_code_deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-ccw"),
            #("redirect_uri", "https://spa.example.com/cb"),
            #("scope", "openid items:read"),
            #("resource", "https://api-a.example.com"),
            #("code_challenge", chal),
            #("code_challenge_method", "S256"),
            #("state", "st-sso-503"),
          ]),
        ),
      )
        |> request.set_header("cookie", sess_c1_pair),
    )
  assert sso_503.status == 303
  let sso_503_loc = parse_location_uri(sso_503)
  assert query_param(sso_503_loc, "error") == "temporarily_unavailable"
  assert query_param(sso_503_loc, "state") == "st-sso-503"
  assert set_cookie_headers(sso_503) == []

  // SHOULD-FIX #7b: handle_login_callback post-login SSO-skip where new session disappears
  // (sess.had_raw == False) must NOT emit Set-Cookie for the dead session!
  let auth_cb_skip =
    http_public.handle(
      deps,
      cfg,
      req_get(
        "/oauth/authorize",
        Some(
          uri.query_to_string([
            #("response_type", "code"),
            #("client_id", "pub-ccw"),
            #("redirect_uri", "https://spa.example.com/cb"),
            #("scope", "openid items:read"),
            #("resource", "https://api-a.example.com"),
            #("code_challenge", chal),
            #("code_challenge_method", "S256"),
            #("state", "st-cb-skip-dead"),
          ]),
        ),
      ),
    )
  let fid_cs = query_param(parse_location_uri(auth_cb_skip), "flow_id")
  let assert Ok(fc_cs_name) = credential.flow_browser_cookie_name(fid(fid_cs))
  let fc_cs_pair = extract_cookie_pair(auth_cb_skip, fc_cs_name)
  let assert Ok(l_cs) =
    authorize_service.complete_external_login(
      deps,
      fid(fid_cs),
      authn.TrustedDirectLogin(
        subject: sub("user-ccw-1"),
        authenticated_at: fake_clock.as_clock(clock).now(),
        amr: ["pwd"],
        acr: None,
        claim_material: empty_mat,
      ),
    )
  let dead_sess_deps =
    types.Deps(
      ..deps,
      store: store.Store(
        run_transaction: fn(body) {
          deps.store.run_transaction(fn(repos) {
            body(store.Repositories(..repos, get_session: fn(_) { Ok(None) }))
          })
        },
        run_read_transaction: deps.store.run_read_transaction,
      ),
    )
  let cb_dead =
    http_public.handle(
      dead_sess_deps,
      cfg,
      req_get(
        "/oauth/login/callback",
        Some(
          uri.query_to_string([
            #("verifier", credential.login_verifier_to_string(l_cs.verifier)),
          ]),
        ),
      )
        |> request.set_header("cookie", fc_cs_pair),
    )
  assert query_param(parse_location_uri(cb_dead), "error") == "login_required"
  assert list.all(set_cookie_headers(cb_dead), fn(h) {
    !string.starts_with(h, credential.session_cookie_name <> "=")
  })

  // wire.build_error_redirect_url & wire.build_denial_redirect_url edge cases:
  let iss = iss_uri("https://id.example.com/t1")
  let with_q =
    wire.build_error_redirect_url(
      cb_uri("https://spa.example.com/cb?mode=popup"),
      "invalid_request",
      Some("bad flow"),
      Some("st-1"),
      iss,
    )
  let assert Ok(with_q_u) = uri.parse(with_q)
  assert query_param(with_q_u, "mode") == "popup"
  assert query_param(with_q_u, "error") == "invalid_request"
  assert query_param(with_q_u, "error_description") == "bad flow"
  assert query_param(with_q_u, "state") == "st-1"
  assert query_param(with_q_u, "iss") == "https://id.example.com/t1"

  let no_opt =
    wire.build_error_redirect_url(
      cb_uri("com.example.app:/oauth/cb"),
      "access_denied",
      None,
      None,
      iss,
    )
  assert string.starts_with(no_opt, "com.example.app:/oauth/cb?")
  assert !string.contains(no_opt, "error_description=")
  assert !string.contains(no_opt, "state=")

  let denial_empty_desc =
    wire.build_error_redirect_url(
      cb_uri("https://spa.example.com/cb"),
      "access_denied",
      Some(""),
      None,
      iss,
    )
  assert !string.contains(denial_empty_desc, "error_description=")
  let denial_full =
    wire.build_denial_redirect_url(types.ConsentDenialResult(
      redirect_uri: cb_uri("https://spa.example.com/cb?a=b"),
      state: Some("s"),
      issuer: iss,
      error: types.RedirectAccessDenied,
      cookies: types.CookieDirectives(
        flow_cookie: types.ClearFlowBrowserCookie,
        session_cookie: types.KeepSessionCookie,
      ),
    ))
  let assert Ok(denial_u) = uri.parse(denial_full)
  assert query_param(denial_u, "a") == "b"
  assert query_param(denial_u, "error") == "access_denied"
  assert query_param(denial_u, "error_description") == "access denied"
  assert query_param(denial_u, "state") == "s"
  assert query_param(denial_u, "iss") == "https://id.example.com/t1"
}
