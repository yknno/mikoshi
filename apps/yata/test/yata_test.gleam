import envoy
import gleam/bit_array
import gleam/crypto
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/http.{Get, Post}
import gleam/http/request
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/result
import gleam/string
import gleam/uri
import gleeunit
import kryptos/ec
import kryptos/ecdsa
import kryptos/hash
import kryptos/rsa
import mikoshi_contracts
import mikoshi_kernel
import mikoshi_kernel/credential
import pog
import yata/google_client
import yata/http as yata_http
import yata/jwks_actor
import yata/metrics
import yata/mock_google
import yata/passkey
import yata/port
import yata/postgres/schema
import yata/postgres/store as attempt_store
import yata_authn/attempt
import yata_authn/webauthn

pub fn main() -> Nil {
  gleeunit.main()
}

fn db_url() -> String {
  envoy.get("YATA_TEST_DATABASE_URL")
  |> result.lazy_or(fn() { envoy.get("KUKURI_TEST_DATABASE_URL") })
  |> result.lazy_or(fn() { envoy.get("DATABASE_URL") })
  |> result.unwrap("postgres://mikoshi:mikoshi@127.0.0.1:5432/mikoshi")
}

fn start_pg_pool(label: String) -> pog.Connection {
  let pool_name = process.new_name("yata_test_" <> label)
  let assert Ok(cfg) = pog.url_config(pool_name, db_url())
  let cfg = pog.pool_size(cfg, 1) |> pog.rows_as_map(False)
  let ready = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let started = pog.start(cfg)
      process.send(ready, started)
      process.sleep_forever()
    })
  let assert Ok(Ok(started)) = process.receive(ready, within: 5000)
  let conn = started.data
  let assert Ok(Nil) = schema.migrate(conn)
  let assert Ok(Nil) = schema.migrate(conn)
  let assert Ok(Nil) = schema.truncate_all(conn)
  conn
}

type ClockMsg {
  SetNow(mikoshi_kernel.Timestamp)
  GetNow(process.Subject(mikoshi_kernel.Timestamp))
}

fn new_fake_clock(
  initial: mikoshi_kernel.Timestamp,
) -> #(process.Subject(ClockMsg), port.ClockPort) {
  let assert Ok(started) =
    actor.new(initial)
    |> actor.on_message(fn(cur, msg: ClockMsg) {
      case msg {
        SetNow(next) -> actor.continue(next)
        GetNow(reply) -> {
          process.send(reply, cur)
          actor.continue(cur)
        }
      }
    })
    |> actor.start
  let clock =
    port.ClockPort(now: fn() { process.call(started.data, 1000, GetNow) })
  #(started.data, clock)
}

fn ts(sec: Int) -> mikoshi_kernel.Timestamp {
  let assert Ok(t) = mikoshi_kernel.timestamp_from_unix_seconds(sec)
  t
}

fn extract_cookie_value(
  headers: List(#(String, String)),
  name: String,
) -> Option(String) {
  list.find_map(headers, fn(h) {
    case string.lowercase(h.0) == "set-cookie" {
      False -> Error(Nil)
      True ->
        case string.split_once(h.1, ";") {
          Ok(#(nv, _)) ->
            case string.split_once(nv, "=") {
              Ok(#(k, v)) if k == name -> Ok(v)
              _ -> Error(Nil)
            }
          Error(Nil) -> Error(Nil)
        }
    }
  })
  |> option.from_result
}

fn find_attempt_cookie(headers: List(#(String, String))) -> #(String, String) {
  let assert Ok(pair) =
    list.find_map(headers, fn(h) {
      case string.lowercase(h.0) == "set-cookie" {
        False -> Error(Nil)
        True ->
          case string.split_once(h.1, ";") {
            Ok(#(nv, _)) ->
              case string.split_once(nv, "=") {
                Ok(#(k, v)) ->
                  case string.starts_with(k, "__Host-yata_login_") && v != "" {
                    True -> Ok(#(k, v))
                    False -> Error(Nil)
                  }
                _ -> Error(Nil)
              }
            Error(Nil) -> Error(Nil)
          }
      }
    })
  pair
}

fn parse_query_val(url: String, key: String) -> String {
  let assert Ok(parsed) = uri.parse(url)
  let assert Ok(pairs) = uri.parse_query(option.unwrap(parsed.query, ""))
  let assert Ok(v) = list.key_find(pairs, key)
  v
}

fn make_flow_cookie(flow_id_str: String) -> #(String, String) {
  let assert Ok(fid) = mikoshi_kernel.new_auth_flow_id(flow_id_str)
  let assert Ok(fc) =
    credential.new_flow_browser_cookie(fid, "flow-secret-0123456789abcdef0123")
  let assert Ok(name) = credential.flow_browser_cookie_name(fid)
  #(name, credential.flow_browser_cookie_to_string(fc))
}

fn make_ticket(inv_id: String, secret: String) -> credential.OnboardingTicket {
  let assert Ok(tid) = mikoshi_kernel.new_onboarding_ticket_id(inv_id)
  let assert Ok(t) = credential.new_onboarding_ticket(tid, secret)
  t
}

pub fn yata_invited_flow_non_destructive_csrf_and_replay_test() {
  let conn = start_pg_pool("invited_csrf")
  let t0 = ts(1_700_000_000)
  let #(_set_clock, clock) = new_fake_clock(t0)
  let mock =
    mock_google.start("google-client-test", fn() {
      mikoshi_kernel.timestamp_to_unix_seconds(clock.now())
    })
  let assert Ok(metrics_h) = metrics.start_unsupervised()
  let assert Ok(jwks) =
    jwks_actor.start_unsupervised(mock.endpoints, clock, Some(metrics_h))

  let ticket = make_ticket("inv_1", "super-secret-ticket-0123456789ab")
  let assert Ok(sub_alice) = mikoshi_kernel.new_subject("usr_alice")
  let assert Ok(mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let resolved_tickets = process.new_subject()
  let completed_box = process.new_subject()
  let cancelled_box = process.new_subject()

  let flow_port =
    port.LoginFlowPort(
      extend_login: fn(_fc) {
        Ok(port.FlowExtensionInfo(
          expires_at: ts(1_700_000_600),
          remaining_seconds: 600,
        ))
      },
      complete_login: fn(_fc, auth) {
        process.send(completed_box, auth)
        let assert Ok(fid) = mikoshi_kernel.new_auth_flow_id("flow-1")
        let assert Ok(v) =
          credential.new_login_verifier(fid, "ver-secret-0123456789abcdef")
        Ok(v)
      },
      cancel_login: fn(_fc) {
        process.send(cancelled_box, True)
        Ok("https://rp.example.com/cb?error=access_denied")
      },
    )
  let deps =
    yata_http.YataHttpDeps(
      config: port.YataConfig(
        issuer_origin: "https://id.example.com",
        base_path: "",
        google_client_id: "google-client-test",
        google_client_secret: "google-secret-test",
        callback_url: "https://id.example.com/login/google/callback",
        portal_authorize_url: "https://id.example.com/portal",
        endpoints: mock.endpoints,
      ),
      conn: conn,
      jwks: jwks,
      inspector: port.OnboardingInspectorPort(inspect: fn(tk) {
        case tk == ticket {
          False -> Error(port.OnboardingTicketInvalid)
          True ->
            Ok(mikoshi_contracts.AuthCeremonySpec(
              ticket: tk,
              allowed_methods: [mikoshi_contracts.ExternalOidc("google")],
              expected_email_hint: Some("alice@acme.test"),
              notice: mikoshi_contracts.ManagedAccountBindingNotice("Acme"),
              expires_at: ts(1_700_003_600),
            ))
        }
      }),
      resolver: port.AccountResolverPort(resolve: fn(_id, tk_opt) {
        process.send(resolved_tickets, tk_opt)
        Ok(mikoshi_contracts.LoginAllowed(
          subject: sub_alice,
          claim_material: mat,
        ))
      }),
      flow: flow_port,
      clock: clock,
      crypto: port.default_attempt_crypto(),
      metrics: Some(metrics_h),
    )

  // 1) Stage invite cookie via POST /login/invite/prepare.
  let prep_req =
    request.new()
    |> request.set_method(Post)
    |> request.set_path("/login/invite/prepare")
    |> request.set_header("origin", "https://id.example.com")
    |> request.set_header("sec-fetch-site", "same-origin")
    |> request.set_header("content-type", "application/json")
    |> request.set_body(
      json.object([
        #("ticket", json.string(credential.onboarding_ticket_to_string(ticket))),
      ])
      |> json.to_string,
    )
  let assert Some(prep_resp) = yata_http.try_handle(deps, prep_req)
  assert prep_resp.status == 200
  let assert Some(invite_cookie_val) =
    extract_cookie_value(prep_resp.headers, "__Host-yata_invite")

  // 2) Start Google login with invitation bound.
  let #(flow_cname, flow_cval) = make_flow_cookie("flow-1")
  let start_req =
    request.new()
    |> request.set_method(Post)
    |> request.set_path("/login/google/start")
    |> request.set_header("origin", "https://id.example.com")
    |> request.set_header("sec-fetch-site", "same-origin")
    |> request.set_header("content-type", "application/json")
    |> request.set_header(
      "cookie",
      flow_cname
        <> "="
        <> flow_cval
        <> "; __Host-yata_invite="
        <> invite_cookie_val,
    )
    |> request.set_body(
      json.object([
        #("flow_id", json.string("flow-1")),
        #("use_invitation", json.bool(True)),
      ])
      |> json.to_string,
    )
  let assert Some(start_resp) = yata_http.try_handle(deps, start_req)
  assert start_resp.status == 200
  let assert Ok(redirect_to) =
    json.parse(start_resp.body, decode.at(["redirect_to"], decode.string))
  let state = parse_query_val(redirect_to, "state")
  let nonce = parse_query_val(redirect_to, "nonce")
  assert parse_query_val(redirect_to, "prompt") == "select_account"
  assert parse_query_val(redirect_to, "login_hint") == "alice@acme.test"
  let #(att_cname, att_cval) = find_attempt_cookie(start_resp.headers)
  // Staging invite cookie MUST be preserved on start so wrong-account retries keep it.
  assert extract_cookie_value(start_resp.headers, "__Host-yata_invite") == None

  // 3) Forged/wrong cookie on callback returns 403 WITHOUT consuming attempt!
  let bad_cb_req =
    request.new()
    |> request.set_method(Get)
    |> request.set_path("/login/google/callback")
    |> request.set_query([#("code", "c1"), #("state", state)])
    |> request.set_header("cookie", flow_cname <> "=" <> flow_cval)
  let assert Some(bad_cb_resp) = yata_http.try_handle(deps, bad_cb_req)
  assert bad_cb_resp.status == 403

  // 4) Legitimate browser callback succeeds, forwards OnboardingTicket, and clears invite cookie.
  mock_google.issue_code(
    mock,
    "c1",
    nonce,
    mock_google.default_mock_identity("g-alice-1", "alice@acme.test"),
  )
  let ok_cb_req =
    request.new()
    |> request.set_method(Get)
    |> request.set_path("/login/google/callback")
    |> request.set_query([#("code", "c1"), #("state", state)])
    |> request.set_header(
      "cookie",
      flow_cname <> "=" <> flow_cval <> "; " <> att_cname <> "=" <> att_cval,
    )
  let assert Some(ok_cb_resp) = yata_http.try_handle(deps, ok_cb_req)
  assert ok_cb_resp.status == 303
  let assert Ok(loc) = list.key_find(ok_cb_resp.headers, "location")
  assert string.starts_with(loc, "/oauth/login/callback?verifier=")
  assert extract_cookie_value(ok_cb_resp.headers, "__Host-yata_invite")
    == Some("")
  assert process.receive(resolved_tickets, within: 500) == Ok(Some(ticket))
  assert result.is_ok(process.receive(completed_box, within: 500))

  // 5) Replaying the same callback is rejected.
  let assert Some(replay_resp) = yata_http.try_handle(deps, ok_cb_req)
  assert replay_resp.status == 400
  let _ = cancelled_box
  let _ = attempt_store.purge_expired
}

pub fn yata_jwks_rotation_cooldown_stale_grace_and_faults_test() {
  let t0 = ts(1_700_000_000)
  let #(set_clock, clock) = new_fake_clock(t0)
  let mock =
    mock_google.start("google-client-test", fn() {
      mikoshi_kernel.timestamp_to_unix_seconds(clock.now())
    })
  mock_google.set_cache_max_age(mock, 60)
  let assert Ok(jwks) =
    jwks_actor.start_unsupervised(mock.endpoints, clock, None)

  // Initial fetch populates mock-k1.
  let assert Ok(k1) = jwks_actor.get_key(jwks, "mock-k1")
  assert k1.kid == "mock-k1"
  assert mock_google.get_counts(mock).0 == 1

  // Cache hit does not refetch.
  let assert Ok(_) = jwks_actor.get_key(jwks, "mock-k1")
  assert mock_google.get_counts(mock).0 == 1

  // Unknown kid triggers 1 fetch, then enforces 60s cooldown.
  let assert Error(_) = jwks_actor.get_key(jwks, "unknown-1")
  assert mock_google.get_counts(mock).0 == 2
  let assert Error(_) = jwks_actor.get_key(jwks, "unknown-2")
  assert mock_google.get_counts(mock).0 == 2

  // Rotate to mock-k2 and advance 60s -> refresh succeeds and serves mock-k2.
  mock_google.rotate_key(mock, "mock-k2", True)
  process.send(set_clock, SetNow(ts(1_700_000_060)))
  process.sleep(20)
  let assert Ok(k2) = jwks_actor.get_key(jwks, "mock-k2")
  assert k2.kid == "mock-k2"
  assert mock_google.get_counts(mock).0 == 3

  // Upstream 500 after cache expiry falls back to stale grace for known kid.
  mock_google.set_jwks_fault(mock, mock_google.ReturnHttp500)
  process.send(set_clock, SetNow(ts(1_700_000_200)))
  process.sleep(20)
  let assert Ok(stale_k2) = jwks_actor.get_key(jwks, "mock-k2")
  assert stale_k2.kid == "mock-k2"

  // Oversized (>64 KiB) response is rejected cleanly.
  mock_google.set_jwks_fault(mock, mock_google.ReturnOversizedBody)
  assert google_client.fetch_jwks(mock.endpoints)
    == Error(google_client.ResponseTooLarge)

  // Token exchange timeout is enforced cleanly.
  mock_google.set_token_fault(mock, mock_google.DelayMs(2500))
  let tok_err =
    google_client.exchange_code_for_id_token(
      endpoints: mock.endpoints,
      client_id: "google-client-test",
      client_secret: "secret",
      redirect_uri: "https://id.example.com/login/google/callback",
      code: "slow",
      code_verifier: "verifier",
    )
  assert result.is_error(tok_err)
}

pub fn yata_google_cancel_vs_mitama_reject_test() {
  let conn = start_pg_pool("cancel_reject")
  let t0 = ts(1_700_000_000)
  let #(_set_clock, clock) = new_fake_clock(t0)
  let mock =
    mock_google.start("google-client-test", fn() {
      mikoshi_kernel.timestamp_to_unix_seconds(clock.now())
    })
  let assert Ok(jwks) =
    jwks_actor.start_unsupervised(mock.endpoints, clock, None)
  let cancelled_box = process.new_subject()
  let deps =
    yata_http.YataHttpDeps(
      config: port.YataConfig(
        issuer_origin: "https://id.example.com",
        base_path: "",
        google_client_id: "google-client-test",
        google_client_secret: "google-secret-test",
        callback_url: "https://id.example.com/login/google/callback",
        portal_authorize_url: "https://id.example.com/portal",
        endpoints: mock.endpoints,
      ),
      conn: conn,
      jwks: jwks,
      inspector: port.OnboardingInspectorPort(inspect: fn(_) {
        Error(port.OnboardingTicketInvalid)
      }),
      resolver: port.AccountResolverPort(resolve: fn(_, _) {
        Ok(mikoshi_contracts.LoginRejected("unregistered_identity"))
      }),
      flow: port.LoginFlowPort(
        extend_login: fn(_) {
          Ok(port.FlowExtensionInfo(ts(1_700_000_600), 600))
        },
        complete_login: fn(_, _) { Error(port.FlowOpFailed("unused")) },
        cancel_login: fn(_) {
          process.send(cancelled_box, True)
          Ok("https://rp.example.com/cb?error=access_denied")
        },
      ),
      clock: clock,
      crypto: port.default_attempt_crypto(),
      metrics: None,
    )

  let start_once = fn(flow_id: String) {
    let #(fc_name, fc_val) = make_flow_cookie(flow_id)
    let req =
      request.new()
      |> request.set_method(Post)
      |> request.set_path("/login/google/start")
      |> request.set_header("origin", "https://id.example.com")
      |> request.set_header("sec-fetch-site", "same-origin")
      |> request.set_header("content-type", "application/json")
      |> request.set_header("cookie", fc_name <> "=" <> fc_val)
      |> request.set_body(
        json.object([#("flow_id", json.string(flow_id))]) |> json.to_string,
      )
    let assert Some(resp) = yata_http.try_handle(deps, req)
    let assert Ok(redir) =
      json.parse(resp.body, decode.at(["redirect_to"], decode.string))
    let state = parse_query_val(redir, "state")
    let nonce = parse_query_val(redir, "nonce")
    let #(ac_name, ac_val) = find_attempt_cookie(resp.headers)
    #(fc_name, fc_val, ac_name, ac_val, state, nonce)
  }

  // 1) mitama rejection renders uniform 403 HTML with viewport, #error-msg, and retry link.
  let #(fc1_n, fc1_v, ac1_n, ac1_v, st1, nc1) = start_once("flow-rej")
  mock_google.issue_code(
    mock,
    "c-rej",
    nc1,
    mock_google.default_mock_identity("g-stranger", "stranger@example.com"),
  )
  let rej_req =
    request.new()
    |> request.set_method(Get)
    |> request.set_path("/login/google/callback")
    |> request.set_query([#("code", "c-rej"), #("state", st1)])
    |> request.set_header(
      "cookie",
      fc1_n <> "=" <> fc1_v <> "; " <> ac1_n <> "=" <> ac1_v,
    )
  let assert Some(rej_resp) = yata_http.try_handle(deps, rej_req)
  assert rej_resp.status == 403
  assert string.contains(rej_resp.body, "data-page=\"login-rejected\"")
  assert string.contains(rej_resp.body, "name=\"viewport\"")
  assert string.contains(rej_resp.body, "id=\"error-msg\"")
  assert string.contains(rej_resp.body, "/login?flow_id=flow-rej")
  assert extract_cookie_value(rej_resp.headers, "__Host-yata_invite") == None
  assert !string.contains(rej_resp.body, "unregistered_identity")
  assert process.receive(cancelled_box, within: 50) == Error(Nil)

  // 2) Google error=access_denied immediately calls cancel_login and 303-redirects to RP.
  let #(fc2_n, fc2_v, ac2_n, ac2_v, st2, _nc2) = start_once("flow-cancel")
  let cancel_req =
    request.new()
    |> request.set_method(Get)
    |> request.set_path("/login/google/callback")
    |> request.set_query([#("error", "access_denied"), #("state", st2)])
    |> request.set_header(
      "cookie",
      fc2_n <> "=" <> fc2_v <> "; " <> ac2_n <> "=" <> ac2_v,
    )
  let assert Some(cancel_resp) = yata_http.try_handle(deps, cancel_req)
  assert cancel_resp.status == 303
  assert list.key_find(cancel_resp.headers, "location")
    == Ok("https://rp.example.com/cb?error=access_denied")
  assert process.receive(cancelled_box, within: 500) == Ok(True)

  let _ = attempt.new_attempt
  let _ = bit_array.byte_size
}

pub fn yata_flow_check_before_resolve_headers_cookies_and_base_path_test() {
  let conn = start_pg_pool("hardening_bp")
  let t0 = ts(1_700_000_000)
  let #(_set_clock, clock) = new_fake_clock(t0)
  let mock =
    mock_google.start("google-client-test", fn() {
      mikoshi_kernel.timestamp_to_unix_seconds(clock.now())
    })
  let assert Ok(jwks) =
    jwks_actor.start_unsupervised(mock.endpoints, clock, None)

  let ticket = make_ticket("inv_bp", "super-secret-bp-0123456789abcdef")
  let assert Ok(sub_alice) = mikoshi_kernel.new_subject("usr_bp")
  let assert Ok(mat) = mikoshi_contracts.new_claim_material(1, dict.new())
  let resolver_called = process.new_subject()
  let extend_count = process.new_subject()
  process.send(extend_count, True)

  let deps_bp =
    yata_http.YataHttpDeps(
      config: port.YataConfig(
        issuer_origin: "https://id.example.com",
        base_path: "/idp",
        google_client_id: "google-client-test",
        google_client_secret: "google-secret-test",
        callback_url: "https://id.example.com/idp/login/google/callback",
        portal_authorize_url: "https://id.example.com/idp/portal?autostart=1",
        endpoints: mock.endpoints,
      ),
      conn: conn,
      jwks: jwks,
      inspector: port.OnboardingInspectorPort(inspect: fn(tk) {
        case tk == ticket {
          False -> Error(port.OnboardingTicketInvalid)
          True ->
            Ok(mikoshi_contracts.AuthCeremonySpec(
              ticket: tk,
              allowed_methods: [mikoshi_contracts.ExternalOidc("google")],
              expected_email_hint: Some("alice@acme.test"),
              notice: mikoshi_contracts.ManagedAccountBindingNotice("Acme"),
              expires_at: ts(1_700_003_600),
            ))
        }
      }),
      resolver: port.AccountResolverPort(resolve: fn(_, _) {
        process.send(resolver_called, True)
        Ok(mikoshi_contracts.LoginAllowed(
          subject: sub_alice,
          claim_material: mat,
        ))
      }),
      flow: port.LoginFlowPort(
        extend_login: fn(_fc) {
          // Succeed on first call (/start), fail on second call (/callback).
          case process.receive(extend_count, within: 0) {
            Ok(_) -> Ok(port.FlowExtensionInfo(ts(1_700_000_600), 600))
            Error(Nil) -> Error(port.FlowCsrfRejected)
          }
        },
        complete_login: fn(_, _) { Error(port.FlowOpFailed("unused")) },
        cancel_login: fn(_) { Error(port.FlowOpFailed("unused")) },
      ),
      clock: clock,
      crypto: port.default_attempt_crypto(),
      metrics: None,
    )

  // Mixed-case Sec-Fetch-Site: cross-site is rejected with 403 (I1).
  let cross_req =
    request.new()
    |> request.set_method(Post)
    |> request.set_path("/idp/login/invite/prepare")
    |> request.set_header("Origin", "https://id.example.com")
    |> request.set_header("Sec-Fetch-Site", "cross-site")
    |> request.set_header("Content-Type", "application/json")
    |> request.set_body("{}")
  let assert Some(cross_resp) = yata_http.try_handle(deps_bp, cross_req)
  assert cross_resp.status == 403

  // Missing Content-Type: application/json returns 415 (I1).
  let ct_req =
    request.new()
    |> request.set_method(Post)
    |> request.set_path("/idp/login/invite/prepare")
    |> request.set_header("origin", "https://id.example.com")
    |> request.set_header("sec-fetch-site", "same-origin")
    |> request.set_body("{}")
  let assert Some(ct_resp) = yata_http.try_handle(deps_bp, ct_req)
  assert ct_resp.status == 415

  // Duplicate __Host-yata_invite cookie is rejected (I1).
  let raw_tk = credential.onboarding_ticket_to_string(ticket)
  let dup_req =
    request.new()
    |> request.set_method(Get)
    |> request.set_path("/idp/login/invite/current")
    |> request.set_header("sec-fetch-site", "same-origin")
    |> request.set_header(
      "cookie",
      "__Host-yata_invite=" <> raw_tk <> "; __Host-yata_invite=other",
    )
  let assert Some(dup_resp) = yata_http.try_handle(deps_bp, dup_req)
  assert dup_resp.status == 200
  assert string.contains(dup_resp.body, "\"has_invitation\":false")

  // Non-matching path outside base_path returns None (C6).
  let root_req =
    request.new()
    |> request.set_method(Get)
    |> request.set_path("/login/invite/current")
  assert yata_http.try_handle(deps_bp, root_req) == None

  // Forged/rejected FlowBrowserCookie on callback MUST NOT call resolver.resolve (C4).
  let #(fc_n, fc_v) = make_flow_cookie("flow-bp")
  let start_req =
    request.new()
    |> request.set_method(Post)
    |> request.set_path("/idp/login/google/start")
    |> request.set_header("origin", "https://id.example.com")
    |> request.set_header("sec-fetch-site", "same-origin")
    |> request.set_header("content-type", "application/json")
    |> request.set_header(
      "cookie",
      fc_n <> "=" <> fc_v <> "; __Host-yata_invite=" <> raw_tk,
    )
    |> request.set_body(
      json.object([
        #("flow_id", json.string("flow-bp")),
        #("use_invitation", json.bool(True)),
      ])
      |> json.to_string,
    )
  let assert Some(start_resp) = yata_http.try_handle(deps_bp, start_req)
  assert start_resp.status == 200
  let assert Ok(redir) =
    json.parse(start_resp.body, decode.at(["redirect_to"], decode.string))
  let state = parse_query_val(redir, "state")
  let nonce = parse_query_val(redir, "nonce")
  let #(ac_n, ac_v) = find_attempt_cookie(start_resp.headers)
  mock_google.issue_code(
    mock,
    "c-bp",
    nonce,
    mock_google.default_mock_identity("g-bp", "alice@acme.test"),
  )
  let cb_req =
    request.new()
    |> request.set_method(Get)
    |> request.set_path("/idp/login/google/callback")
    |> request.set_query([#("code", "c-bp"), #("state", state)])
    |> request.set_header(
      "cookie",
      fc_n <> "=" <> fc_v <> "; " <> ac_n <> "=" <> ac_v,
    )
  let assert Some(cb_resp) = yata_http.try_handle(deps_bp, cb_req)
  assert cb_resp.status == 403
  assert string.contains(cb_resp.body, "/idp/assets/mikoshi.css")
  assert process.receive(resolver_called, within: 50) == Error(Nil)
}

fn cbor_uint(major: Int, n: Int) -> BitArray {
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
    _ if n < 65_536 -> {
      let b = prefix + 25
      <<b:size(8), n:big-size(16)>>
    }
    _ -> {
      let b = prefix + 26
      <<b:size(8), n:big-size(32)>>
    }
  }
}

fn cbor_nint(n: Int) -> BitArray {
  cbor_uint(1, -1 - n)
}

fn cbor_bstr(bytes: BitArray) -> BitArray {
  <<cbor_uint(2, bit_array.byte_size(bytes)):bits, bytes:bits>>
}

fn cbor_tstr(text: String) -> BitArray {
  let bytes = <<text:utf8>>
  <<cbor_uint(3, bit_array.byte_size(bytes)):bits, bytes:bits>>
}

fn encode_cose_es256(x: BitArray, y: BitArray) -> BitArray {
  <<
    0xA5,
    cbor_uint(0, 1):bits,
    cbor_uint(0, 2):bits,
    cbor_uint(0, 3):bits,
    cbor_nint(-7):bits,
    cbor_nint(-1):bits,
    cbor_uint(0, 1):bits,
    cbor_nint(-2):bits,
    cbor_bstr(x):bits,
    cbor_nint(-3):bits,
    cbor_bstr(y):bits,
  >>
}

fn encode_cose_rs256(n_bytes: BitArray, e_bytes: BitArray) -> BitArray {
  <<
    0xA4,
    cbor_uint(0, 1):bits,
    cbor_uint(0, 3):bits,
    cbor_uint(0, 3):bits,
    cbor_nint(-257):bits,
    cbor_nint(-1):bits,
    cbor_bstr(n_bytes):bits,
    cbor_nint(-2):bits,
    cbor_bstr(e_bytes):bits,
  >>
}

fn encode_att_obj(auth_data: BitArray) -> BitArray {
  <<
    0xA3,
    cbor_tstr("fmt"):bits,
    cbor_tstr("none"):bits,
    cbor_tstr("attStmt"):bits,
    0xA0,
    cbor_tstr("authData"):bits,
    cbor_bstr(auth_data):bits,
  >>
}

fn build_reg_payload(
  challenge_id: String,
  challenge_b64: String,
  origin: String,
  rp_id: String,
  cred_id_raw: BitArray,
  cose_key: BitArray,
  sign_count: Int,
  label: String,
) -> String {
  let rp_hash = crypto.hash(crypto.Sha256, <<rp_id:utf8>>)
  let aaguid = <<0:size(128)>>
  let cred_len = bit_array.byte_size(cred_id_raw)
  // Flags: UP (0x01) | UV (0x04) | AT (0x40) = 0x45
  let auth_data = <<
    rp_hash:bits,
    0x45:size(8),
    sign_count:big-size(32),
    aaguid:bits,
    cred_len:big-size(16),
    cred_id_raw:bits,
    cose_key:bits,
  >>
  let att_obj = encode_att_obj(auth_data)
  let cd_json =
    json.object([
      #("type", json.string("webauthn.create")),
      #("challenge", json.string(challenge_b64)),
      #("origin", json.string(origin)),
    ])
    |> json.to_string
  let cred_id_b64 = bit_array.base64_url_encode(cred_id_raw, False)
  json.object([
    #("challenge_id", json.string(challenge_id)),
    #("label", json.string(label)),
    #(
      "credential",
      json.object([
        #("id", json.string(cred_id_b64)),
        #("rawId", json.string(cred_id_b64)),
        #("type", json.string("public-key")),
        #(
          "response",
          json.object([
            #(
              "attestationObject",
              json.string(bit_array.base64_url_encode(att_obj, False)),
            ),
            #(
              "clientDataJSON",
              json.string(bit_array.base64_url_encode(<<cd_json:utf8>>, False)),
            ),
          ]),
        ),
      ]),
    ),
  ])
  |> json.to_string
}

fn build_assert_payload(
  challenge_b64: String,
  origin: String,
  rp_id: String,
  cred_id_b64: String,
  sign_count: Int,
  signer: fn(BitArray) -> BitArray,
) -> String {
  let rp_hash = crypto.hash(crypto.Sha256, <<rp_id:utf8>>)
  // Flags: UP (0x01) | UV (0x04) = 0x05
  let auth_data = <<
    rp_hash:bits,
    0x05:size(8),
    sign_count:big-size(32),
  >>
  let cd_json =
    json.object([
      #("type", json.string("webauthn.get")),
      #("challenge", json.string(challenge_b64)),
      #("origin", json.string(origin)),
    ])
    |> json.to_string
  let cd_bytes = <<cd_json:utf8>>
  let cd_hash = crypto.hash(crypto.Sha256, cd_bytes)
  let sig = signer(<<auth_data:bits, cd_hash:bits>>)
  json.object([
    #(
      "credential",
      json.object([
        #("id", json.string(cred_id_b64)),
        #("rawId", json.string(cred_id_b64)),
        #("type", json.string("public-key")),
        #(
          "response",
          json.object([
            #(
              "authenticatorData",
              json.string(bit_array.base64_url_encode(auth_data, False)),
            ),
            #(
              "clientDataJSON",
              json.string(bit_array.base64_url_encode(cd_bytes, False)),
            ),
            #("signature", json.string(bit_array.base64_url_encode(sig, False))),
          ]),
        ),
      ]),
    ),
  ])
  |> json.to_string
}

pub fn passkey_migration_v2_es256_rs256_csrf_clone_and_purge_test() {
  let conn = start_pg_pool("yata_passkey")
  let assert Ok(_) = schema.migrate(conn)
  let assert Ok(status) = schema.migration_status(conn)
  assert status.current_version == 2
  let assert Ok(_) = schema.truncate_all(conn)

  let assert Ok(mh) = metrics.start_unsupervised()

  let origin = "https://id.example.com"
  let rp_id = "id.example.com"
  let now = ts(1_760_000_000)
  let deps =
    passkey.PasskeyDeps(
      conn: conn,
      issuer_origin: origin,
      clock: port.fixed_clock(now),
      crypto: port.default_attempt_crypto(),
      metrics: Some(mh),
    )
  let assert Ok(sub) = mikoshi_kernel.new_subject("sub_pk_user")
  let assert Ok(flow_id) = mikoshi_kernel.new_auth_flow_id("flow_pk_1")

  // 1. Real ES256 registration & assertion with sign_count progression (1 -> 2, then clone 2 -> 2 / 2 -> 1 rejected)
  let #(ec_priv, ec_pub) = ec.generate_key_pair(ec.P256)
  let assert <<0x04, ec_x:bytes-size(32), ec_y:bytes-size(32)>> =
    ec.public_key_to_raw_point(ec_pub)
  let es_cose = encode_cose_es256(ec_x, ec_y)
  let es_cred_raw = crypto.strong_random_bytes(24)
  let es_cred_b64 = bit_array.base64_url_encode(es_cred_raw, False)

  let assert Ok(start_es) =
    passkey.start_registration(deps, sub, "alice@example.com", "Alice", [])
  let start_es_json = json.to_string(start_es)
  let assert Ok(reg_cid) =
    json.parse(start_es_json, decode.at(["challenge_id"], decode.string))
  let assert Ok(reg_ch) =
    json.parse(
      start_es_json,
      decode.at(["public_key", "challenge"], decode.string),
    )
  let es_reg_body =
    build_reg_payload(
      reg_cid,
      reg_ch,
      origin,
      rp_id,
      es_cred_raw,
      es_cose,
      1,
      "ES256 Key",
    )
  let assert Ok(#(stored_es, _vid_es)) =
    passkey.finish_registration(deps, sub, es_reg_body)
  assert stored_es.credential_id == es_cred_b64
  assert stored_es.cose_alg == webauthn.cose_alg_es256
  assert stored_es.sign_count == 1

  // Replaying the same registration challenge fails.
  assert passkey.finish_registration(deps, sub, es_reg_body)
    == Error(passkey.PasskeyChallengeInvalid)

  // Start ES256 login challenge (verify TTL clamping to 45s).
  let assert Ok(#(att_id_str, att_cookie, att_ttl, login_payload)) =
    passkey.start_login(deps, flow_id, 45)
  assert att_ttl == 45
  let assert Ok(45_000) =
    json.parse(
      json.to_string(login_payload),
      decode.at(["public_key", "timeout"], decode.int),
    )
  let assert Ok(att_id) = mikoshi_kernel.new_login_attempt_id(att_id_str)
  let assert Ok(login_ch) =
    json.parse(
      json.to_string(login_payload),
      decode.at(["public_key", "challenge"], decode.string),
    )
  let es_signer = fn(msg) { ecdsa.sign(ec_priv, msg, hash.Sha256) }
  let es_assert_body =
    build_assert_payload(login_ch, origin, rp_id, es_cred_b64, 2, es_signer)

  // Padded base64url in clientDataJSON is rejected without burning the challenge.
  let padded_body =
    string.replace(
      es_assert_body,
      "\"clientDataJSON\":\"",
      "\"clientDataJSON\":\"=",
    )
  assert result.is_error(passkey.verify_login_assertion(
    deps,
    flow_id,
    att_id,
    att_cookie,
    padded_body,
  ))

  // Non-canonical trailing unused bits ("AB" vs "AA") are rejected with PasskeyBadRequest.
  let non_canonical_body =
    json.object([
      #("flow_id", json.string(mikoshi_kernel.auth_flow_id_to_string(flow_id))),
      #(
        "attempt_id",
        json.string(mikoshi_kernel.login_attempt_id_to_string(att_id)),
      ),
      #(
        "credential",
        json.object([
          #("id", json.string(es_cred_b64)),
          #("rawId", json.string("AB")),
          #("type", json.string("public-key")),
          #(
            "response",
            json.object([
              #("authenticatorData", json.string("AA")),
              #("clientDataJSON", json.string("AA")),
              #("signature", json.string("AA")),
            ]),
          ),
        ]),
      ),
    ])
    |> json.to_string
  case
    passkey.verify_login_assertion(
      deps,
      flow_id,
      att_id,
      att_cookie,
      non_canonical_body,
    )
  {
    Error(passkey.PasskeyBadRequest(_)) -> Nil
    other ->
      panic as { "expected PasskeyBadRequest, got: " <> string.inspect(other) }
  }

  // Forged cookie MUST NOT burn the legitimate pending login challenge.
  let assert Ok(forged_cookie) =
    credential.new_login_attempt_cookie(att_id, port.random_token_secret())
  assert passkey.verify_login_assertion(
      deps,
      flow_id,
      att_id,
      forged_cookie,
      es_assert_body,
    )
    == Error(passkey.PasskeyCsrfRejected)

  // Legitimate cookie succeeds and advances sign_count from 1 -> 2.
  let assert Ok(verified_es) =
    passkey.verify_login_assertion(
      deps,
      flow_id,
      att_id,
      att_cookie,
      es_assert_body,
    )
  assert mikoshi_contracts.verified_identity_provider(verified_es)
    == webauthn.passkey_provider
  assert mikoshi_contracts.verified_identity_sub(verified_es) == es_cred_b64
  assert mikoshi_contracts.verified_identity_amr(verified_es)
    == ["pop", "hwk", "user"]
  assert mikoshi_contracts.verified_identity_acr(verified_es)
    == Some(webauthn.acr_passkey_uv)

  // Replay with same consumed challenge fails.
  assert passkey.verify_login_assertion(
      deps,
      flow_id,
      att_id,
      att_cookie,
      es_assert_body,
    )
    == Error(passkey.PasskeyChallengeInvalid)

  // Stale/cloned sign_count (2 <= 2) is rejected.
  let assert Ok(#(att_id2_s, att_cookie2, _, login_payload2)) =
    passkey.start_login(deps, flow_id, 300)
  let assert Ok(att_id2) = mikoshi_kernel.new_login_attempt_id(att_id2_s)
  let assert Ok(login_ch2) =
    json.parse(
      json.to_string(login_payload2),
      decode.at(["public_key", "challenge"], decode.string),
    )
  let clone_body =
    build_assert_payload(login_ch2, origin, rp_id, es_cred_b64, 2, es_signer)
  assert result.is_error(passkey.verify_login_assertion(
    deps,
    flow_id,
    att_id2,
    att_cookie2,
    clone_body,
  ))

  // 2. Real RS256 registration & 0 -> 0 sign_count assertion allowed.
  let assert Ok(#(rsa_priv, rsa_pub)) = rsa.generate_key_pair(2048)
  let rs_cose =
    encode_cose_rs256(
      rsa.public_key_modulus(rsa_pub),
      rsa.public_key_exponent_bytes(rsa_pub),
    )
  let rs_cred_raw = crypto.strong_random_bytes(24)
  let rs_cred_b64 = bit_array.base64_url_encode(rs_cred_raw, False)

  let assert Ok(start_rs) =
    passkey.start_registration(deps, sub, "alice@example.com", "Alice", [
      es_cred_b64,
    ])
  let start_rs_json = json.to_string(start_rs)
  let assert Ok(rs_reg_cid) =
    json.parse(start_rs_json, decode.at(["challenge_id"], decode.string))
  let assert Ok(rs_reg_ch) =
    json.parse(
      start_rs_json,
      decode.at(["public_key", "challenge"], decode.string),
    )
  let rs_reg_body =
    build_reg_payload(
      rs_reg_cid,
      rs_reg_ch,
      origin,
      rp_id,
      rs_cred_raw,
      rs_cose,
      0,
      "RS256 Key",
    )
  let assert Ok(#(stored_rs, _)) =
    passkey.finish_registration(deps, sub, rs_reg_body)
  assert stored_rs.cose_alg == webauthn.cose_alg_rs256

  let assert Ok(#(att_id3_s, att_cookie3, _, login_payload3)) =
    passkey.start_login(deps, flow_id, 300)
  let assert Ok(att_id3) = mikoshi_kernel.new_login_attempt_id(att_id3_s)
  let assert Ok(login_ch3) =
    json.parse(
      json.to_string(login_payload3),
      decode.at(["public_key", "challenge"], decode.string),
    )
  let rs_signer = fn(msg) { rsa.sign(rsa_priv, msg, hash.Sha256, rsa.Pkcs1v15) }
  let rs_assert_body =
    build_assert_payload(login_ch3, origin, rp_id, rs_cred_b64, 0, rs_signer)
  assert result.is_ok(passkey.verify_login_assertion(
    deps,
    flow_id,
    att_id3,
    att_cookie3,
    rs_assert_body,
  ))

  // Metadata lookup returns both labels.
  let assert Ok(meta_map) =
    passkey.get_credentials_metadata(deps, [es_cred_b64, rs_cred_b64])
  let assert Ok(es_meta) = dict.get(meta_map, es_cred_b64)
  assert es_meta.label == "ES256 Key"
  assert es_meta.sign_count == 2
  let assert Ok(rs_meta) = dict.get(meta_map, rs_cred_b64)
  assert rs_meta.label == "RS256 Key"

  // 3. purge_expired deletes expired yata_passkey_challenges and keeps active ones.
  let expired_deps =
    passkey.PasskeyDeps(..deps, clock: port.fixed_clock(ts(1_759_999_000)))
  let assert Ok(_) = passkey.start_login(expired_deps, flow_id, 300)
  let assert Ok(_) = passkey.start_login(deps, flow_id, 300)
  let assert Ok(_) = attempt_store.purge_expired(conn, now)
  let count_dec = decode.at([0], decode.int)
  let assert Ok(qres) =
    pog.query(
      "SELECT COUNT(*)::bigint FROM yata_passkey_challenges WHERE expires_at <= $1::bigint",
    )
    |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(now)))
    |> pog.returning(count_dec)
    |> pog.execute(conn)
  assert qres.rows == [0]
  let assert Ok(qres_active) =
    pog.query(
      "SELECT COUNT(*)::bigint FROM yata_passkey_challenges WHERE expires_at > $1::bigint",
    )
    |> pog.parameter(pog.int(mikoshi_kernel.timestamp_to_unix_seconds(now)))
    |> pog.returning(count_dec)
    |> pog.execute(conn)
  // 5 earlier challenges + 1 newly created active challenge remain; the 1 expired challenge was deleted.
  assert qres_active.rows == [6]

  // 4. POST /login/passkey/start rejects ManagedAccountBindingNotice staged invite cookies with 400.
  let mock = mock_google.start("cid-pk-bind", fn() { 1_760_000_000 })
  let assert Ok(jwks_h) =
    jwks_actor.start_unsupervised(mock.endpoints, port.fixed_clock(now), None)
  let bind_ticket =
    make_ticket("inv_pk_bind", "secret_pk_bind_0123456789abcdef0123")
  let bind_spec =
    mikoshi_contracts.AuthCeremonySpec(
      ticket: bind_ticket,
      allowed_methods: [mikoshi_contracts.ExternalOidc("google")],
      expected_email_hint: Some("alice@bind.test"),
      notice: mikoshi_contracts.ManagedAccountBindingNotice("Bind Corp"),
      expires_at: ts(1_760_003_600),
    )
  let raw_bind_tk = credential.onboarding_ticket_to_string(bind_ticket)
  let #(fc_n, fc_v) = make_flow_cookie("flow_pk_bind")
  let http_deps =
    yata_http.YataHttpDeps(
      config: port.YataConfig(
        issuer_origin: origin,
        base_path: "",
        google_client_id: "cid-pk-bind",
        google_client_secret: "sec-pk-bind",
        endpoints: mock.endpoints,
        callback_url: origin <> "/login/google/callback",
        portal_authorize_url: origin <> "/portal?autostart=1",
      ),
      conn: conn,
      jwks: jwks_h,
      inspector: port.OnboardingInspectorPort(inspect: fn(_) { Ok(bind_spec) }),
      resolver: port.AccountResolverPort(resolve: fn(_, _) {
        Error("unexpected")
      }),
      flow: port.LoginFlowPort(
        extend_login: fn(_) {
          Ok(port.FlowExtensionInfo(
            expires_at: ts(1_760_000_120),
            remaining_seconds: 120,
          ))
        },
        complete_login: fn(_, _) { Error(port.FlowExpiredOrClosed) },
        cancel_login: fn(_) { Error(port.FlowExpiredOrClosed) },
      ),
      clock: port.fixed_clock(now),
      crypto: port.default_attempt_crypto(),
      metrics: Some(mh),
    )
  let bind_start_req =
    request.new()
    |> request.set_method(Post)
    |> request.set_path("/login/passkey/start")
    |> request.set_header("origin", origin)
    |> request.set_header("sec-fetch-site", "same-origin")
    |> request.set_header("content-type", "application/json")
    |> request.set_header(
      "cookie",
      fc_n <> "=" <> fc_v <> "; __Host-yata_invite=" <> raw_bind_tk,
    )
    |> request.set_body("{\"flow_id\":\"flow_pk_bind\"}")
  let assert Some(bind_start_resp) =
    yata_http.try_handle(http_deps, bind_start_req)
  assert bind_start_resp.status == 400

  // Prometheus counters reflect passkey operations.
  let prom = metrics.render_prometheus(mh)
  assert string.contains(
    prom,
    "yata_passkey_registrations_total{outcome=\"ok\"} 2",
  )
  assert string.contains(
    prom,
    "yata_passkey_assertions_total{outcome=\"ok\"} 2",
  )
}
