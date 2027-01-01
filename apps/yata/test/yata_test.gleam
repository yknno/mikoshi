import envoy
import gleam/bit_array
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
import mikoshi_contracts
import mikoshi_kernel
import mikoshi_kernel/credential
import pog
import yata/google_client
import yata/http as yata_http
import yata/jwks_actor
import yata/metrics
import yata/mock_google
import yata/port
import yata/postgres/schema
import yata/postgres/store as attempt_store
import yata_authn/attempt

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
  let cfg = pog.pool_size(cfg, 4) |> pog.rows_as_map(False)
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
