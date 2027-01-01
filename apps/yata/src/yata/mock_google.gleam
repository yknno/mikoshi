import gleam/bit_array
import gleam/bytes_tree
import gleam/dict.{type Dict}
import gleam/dynamic/decode
import gleam/erlang/process.{type Subject}
import gleam/http.{Get, Post}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/result
import gleam/string
import gleam/uri
import gose
import gose/jose/jwk
import gose/jose/jws
import mist
import yata/port.{type GoogleProviderEndpoints, GoogleProviderEndpoints}

/// Programmable profile for a mocked Google OIDC identity returned at `/token`.
pub type MockIdentity {
  MockIdentity(
    sub: String,
    email: Option(String),
    email_verified: Option(Bool),
    name: Option(String),
    aud_override: Option(List(String)),
    azp_override: Option(String),
    iss_override: Option(String),
    iat_offset_seconds: Int,
    exp_offset_seconds: Int,
    auth_time_offset_seconds: Option(Int),
    sign_with_wrong_key: Bool,
    override_kid: Option(String),
  )
}

pub fn default_mock_identity(sub: String, email: String) -> MockIdentity {
  MockIdentity(
    sub: sub,
    email: Some(email),
    email_verified: Some(True),
    name: Some("Mock User " <> sub),
    aud_override: None,
    azp_override: None,
    iss_override: None,
    iat_offset_seconds: -5,
    exp_offset_seconds: 3600,
    auth_time_offset_seconds: Some(-10),
    sign_with_wrong_key: False,
    override_kid: None,
  )
}

pub type MockKeyPair {
  MockKeyPair(kid: String, key: gose.Key(String), n: String, e: String)
}

pub type MockFault {
  NoFault
  ReturnHttp500
  ReturnOversizedBody
  ReturnMalformedJson
  DelayMs(Int)
}

type State {
  State(
    client_id: String,
    active_key: MockKeyPair,
    published_keys: List(MockKeyPair),
    wrong_key: MockKeyPair,
    cache_max_age: Int,
    jwks_fault: MockFault,
    token_fault: MockFault,
    jwks_hits: Int,
    token_hits: Int,
    codes: Dict(String, #(String, MockIdentity)),
    browser_queue: List(MockIdentity),
    next_code_seq: Int,
    now_unix: fn() -> Int,
  )
}

pub opaque type Msg {
  RotateKey(new_kid: String, keep_previous: Bool, reply: Subject(Nil))
  SetCacheMaxAge(Int, Subject(Nil))
  SetJwksFault(MockFault, Subject(Nil))
  SetTokenFault(MockFault, Subject(Nil))
  IssueCode(
    code: String,
    nonce: String,
    identity: MockIdentity,
    reply: Subject(Nil),
  )
  EnqueueBrowserIdentity(identity: MockIdentity, reply: Subject(Nil))
  HandleBrowserAuth(
    client_id: String,
    redirect_uri: String,
    response_type: String,
    state: String,
    nonce: String,
    reply: Subject(#(Int, List(#(String, String)), BitArray)),
  )
  HandleJwks(reply: Subject(#(Int, List(#(String, String)), BitArray)))
  HandleToken(
    code: String,
    reply: Subject(#(Int, List(#(String, String)), BitArray)),
  )
  GetCounts(reply: Subject(#(Int, Int)))
}

pub type MockGoogle {
  MockGoogle(port: Int, endpoints: GoogleProviderEndpoints, ctrl: Subject(Msg))
}

pub fn start(client_id: String, now_unix: fn() -> Int) -> MockGoogle {
  let k1 = generate_mock_key("mock-k1")
  let wrong = generate_mock_key("mock-wrong")
  let init_state =
    State(
      client_id: client_id,
      active_key: k1,
      published_keys: [k1],
      wrong_key: wrong,
      cache_max_age: 3600,
      jwks_fault: NoFault,
      token_fault: NoFault,
      jwks_hits: 0,
      token_hits: 0,
      codes: dict.new(),
      browser_queue: [],
      next_code_seq: 1,
      now_unix: now_unix,
    )
  let assert Ok(ctrl_started) =
    actor.new(init_state)
    |> actor.on_message(handle_msg)
    |> actor.start
  let ctrl = ctrl_started.data

  let handler = fn(req: Request(mist.Connection)) -> Response(mist.ResponseData) {
    case req.method, req.path {
      Get, "/auth" -> {
        let params =
          req.query
          |> option.unwrap("")
          |> uri.parse_query
          |> result.unwrap([])
        let cid = list.key_find(params, "client_id") |> result.unwrap("")
        let redir = list.key_find(params, "redirect_uri") |> result.unwrap("")
        let rtype = list.key_find(params, "response_type") |> result.unwrap("")
        let st = list.key_find(params, "state") |> result.unwrap("")
        let nonce = list.key_find(params, "nonce") |> result.unwrap("")
        let #(status, headers, body) =
          process.call(ctrl, 5000, fn(reply) {
            HandleBrowserAuth(
              client_id: cid,
              redirect_uri: redir,
              response_type: rtype,
              state: st,
              nonce: nonce,
              reply: reply,
            )
          })
        build_mist_resp(status, headers, body)
      }
      Post, "/__control/enqueue" ->
        case mist.read_body(req, 16_384) {
          Error(_) -> build_mist_resp(400, [], <<"invalid body">>)
          Ok(full_req) -> {
            let body_str =
              bit_array.to_string(full_req.body) |> result.unwrap("")
            let decoder = {
              use sub <- decode.field("sub", decode.string)
              use email <- decode.field("email", decode.string)
              decode.success(#(sub, email))
            }
            case json.parse(from: body_str, using: decoder) {
              Error(_) -> build_mist_resp(400, [], <<"invalid json">>)
              Ok(#(sub, email)) -> {
                let id = default_mock_identity(sub, email)
                process.call(ctrl, 5000, fn(reply) {
                  EnqueueBrowserIdentity(id, reply)
                })
                build_mist_resp(200, [#("content-type", "application/json")], <<
                  "{\"status\":\"queued\"}",
                >>)
              }
            }
          }
        }
      Get, "/jwks" -> {
        let #(status, headers, body) = process.call(ctrl, 15_000, HandleJwks)
        build_mist_resp(status, headers, body)
      }
      Post, "/token" ->
        case mist.read_body(req, 16_384) {
          Error(_) -> build_mist_resp(400, [], <<"invalid body">>)
          Ok(full_req) -> {
            let body_str =
              bit_array.to_string(full_req.body) |> result.unwrap("")
            let form = uri.parse_query(body_str) |> result.unwrap([])
            let code = list.key_find(form, "code") |> result.unwrap("")
            let #(status, headers, resp_body) =
              process.call(ctrl, 15_000, fn(reply) {
                HandleToken(code:, reply:)
              })
            build_mist_resp(status, headers, resp_body)
          }
        }
      _, _ -> build_mist_resp(404, [], <<"not found">>)
    }
  }

  let port_box = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let assert Ok(_started) =
        mist.new(handler)
        |> mist.bind("127.0.0.1")
        |> mist.port(0)
        |> mist.after_start(fn(bound, _scheme, _addr) {
          process.send(port_box, bound)
        })
        |> mist.start
      process.sleep_forever()
    })
  let assert Ok(bound_port) = process.receive(port_box, within: 5000)
  let base = "http://127.0.0.1:" <> int.to_string(bound_port)
  let endpoints =
    GoogleProviderEndpoints(
      authorization_url: base <> "/auth",
      token_url: base <> "/token",
      jwks_url: base <> "/jwks",
      verify_tls: False,
      timeout_ms: 1500,
    )
  MockGoogle(port: bound_port, endpoints: endpoints, ctrl: ctrl)
}

pub fn rotate_key(
  mock: MockGoogle,
  new_kid: String,
  keep_previous: Bool,
) -> Nil {
  process.call(mock.ctrl, 5000, fn(reply) {
    RotateKey(new_kid:, keep_previous:, reply:)
  })
}

pub fn set_cache_max_age(mock: MockGoogle, seconds: Int) -> Nil {
  process.call(mock.ctrl, 5000, fn(reply) { SetCacheMaxAge(seconds, reply) })
}

pub fn set_jwks_fault(mock: MockGoogle, fault: MockFault) -> Nil {
  process.call(mock.ctrl, 5000, fn(reply) { SetJwksFault(fault, reply) })
}

pub fn set_token_fault(mock: MockGoogle, fault: MockFault) -> Nil {
  process.call(mock.ctrl, 5000, fn(reply) { SetTokenFault(fault, reply) })
}

pub fn issue_code(
  mock: MockGoogle,
  code: String,
  nonce: String,
  identity: MockIdentity,
) -> Nil {
  process.call(mock.ctrl, 5000, fn(reply) {
    IssueCode(code:, nonce:, identity:, reply:)
  })
}

pub fn enqueue_browser_identity(
  mock: MockGoogle,
  identity: MockIdentity,
) -> Nil {
  process.call(mock.ctrl, 5000, fn(reply) {
    EnqueueBrowserIdentity(identity:, reply:)
  })
}

pub fn get_counts(mock: MockGoogle) -> #(Int, Int) {
  process.call(mock.ctrl, 5000, GetCounts)
}

fn handle_msg(state: State, msg: Msg) -> actor.Next(State, Msg) {
  case msg {
    RotateKey(new_kid:, keep_previous:, reply:) -> {
      let next_key = generate_mock_key(new_kid)
      let published = case keep_previous {
        True -> [next_key, ..state.published_keys]
        False -> [next_key]
      }
      process.send(reply, Nil)
      actor.continue(
        State(..state, active_key: next_key, published_keys: published),
      )
    }
    SetCacheMaxAge(secs, reply) -> {
      process.send(reply, Nil)
      actor.continue(State(..state, cache_max_age: secs))
    }
    SetJwksFault(fault, reply) -> {
      process.send(reply, Nil)
      actor.continue(State(..state, jwks_fault: fault))
    }
    SetTokenFault(fault, reply) -> {
      process.send(reply, Nil)
      actor.continue(State(..state, token_fault: fault))
    }
    IssueCode(code:, nonce:, identity:, reply:) -> {
      process.send(reply, Nil)
      actor.continue(
        State(
          ..state,
          codes: dict.insert(state.codes, code, #(nonce, identity)),
        ),
      )
    }
    EnqueueBrowserIdentity(identity:, reply:) -> {
      process.send(reply, Nil)
      actor.continue(
        State(
          ..state,
          browser_queue: list.append(state.browser_queue, [identity]),
        ),
      )
    }
    HandleBrowserAuth(
      client_id:,
      redirect_uri:,
      response_type:,
      state: oauth_state,
      nonce:,
      reply:,
    ) ->
      case
        client_id == state.client_id
        && response_type == "code"
        && redirect_uri != ""
        && oauth_state != ""
        && nonce != ""
      {
        False -> {
          process.send(
            reply,
            #(400, [], <<"invalid browser authorization request">>),
          )
          actor.continue(state)
        }
        True ->
          case state.browser_queue {
            [] -> {
              process.send(
                reply,
                #(400, [], <<"no queued mock browser identity">>),
              )
              actor.continue(state)
            }
            [identity, ..rest] -> {
              let seq = state.next_code_seq
              let code = "mock_browser_code_" <> int.to_string(seq)
              let sep = case string.contains(redirect_uri, "?") {
                True -> "&"
                False -> "?"
              }
              let loc =
                redirect_uri
                <> sep
                <> "code="
                <> uri.percent_encode(code)
                <> "&state="
                <> uri.percent_encode(oauth_state)
              process.send(reply, #(302, [#("location", loc)], <<>>))
              actor.continue(
                State(
                  ..state,
                  browser_queue: rest,
                  next_code_seq: seq + 1,
                  codes: dict.insert(state.codes, code, #(nonce, identity)),
                ),
              )
            }
          }
      }
    GetCounts(reply) -> {
      process.send(reply, #(state.jwks_hits, state.token_hits))
      actor.continue(state)
    }
    HandleJwks(reply) -> {
      let next_state = State(..state, jwks_hits: state.jwks_hits + 1)
      let resp = case next_state.jwks_fault {
        ReturnHttp500 -> #(500, [], <<"internal error">>)
        ReturnOversizedBody -> #(
          200,
          [#("content-type", "application/json")],
          oversized_json(),
        )
        ReturnMalformedJson -> #(200, [#("content-type", "application/json")], <<
          "{not-json",
        >>)
        DelayMs(ms) -> {
          process.sleep(ms)
          jwks_ok_response(next_state)
        }
        NoFault -> jwks_ok_response(next_state)
      }
      process.send(reply, resp)
      actor.continue(next_state)
    }
    HandleToken(code:, reply:) -> {
      let next_state = State(..state, token_hits: state.token_hits + 1)
      let resp = case next_state.token_fault {
        ReturnHttp500 -> #(500, [], <<"token error">>)
        ReturnOversizedBody -> #(
          200,
          [#("content-type", "application/json")],
          oversized_json(),
        )
        ReturnMalformedJson -> #(200, [#("content-type", "application/json")], <<
          "{bad",
        >>)
        DelayMs(ms) -> {
          process.sleep(ms)
          #(504, [], <<"timeout">>)
        }
        NoFault ->
          case dict.get(next_state.codes, code) {
            Error(Nil) -> #(400, [], <<"{\"error\":\"invalid_grant\"}">>)
            Ok(#(nonce, identity)) -> {
              let id_tok = sign_mock_id_token(next_state, nonce, identity)
              let body =
                json.object([
                  #("access_token", json.string("mock-access")),
                  #("token_type", json.string("Bearer")),
                  #("id_token", json.string(id_tok)),
                ])
                |> json.to_string
              #(200, [#("content-type", "application/json")], <<body:utf8>>)
            }
          }
      }
      // Authorization codes are single-use.
      let consumed_codes = dict.delete(next_state.codes, code)
      process.send(reply, resp)
      actor.continue(State(..next_state, codes: consumed_codes))
    }
  }
}

fn jwks_ok_response(state: State) -> #(Int, List(#(String, String)), BitArray) {
  let keys =
    list.map(state.published_keys, fn(kp) {
      json.object([
        #("kty", json.string("RSA")),
        #("use", json.string("sig")),
        #("alg", json.string("RS256")),
        #("kid", json.string(kp.kid)),
        #("n", json.string(kp.n)),
        #("e", json.string(kp.e)),
      ])
    })
  let body =
    json.object([#("keys", json.preprocessed_array(keys))]) |> json.to_string
  #(
    200,
    [
      #("content-type", "application/json"),
      #(
        "cache-control",
        "public, max-age=" <> int.to_string(state.cache_max_age),
      ),
    ],
    <<body:utf8>>,
  )
}

fn sign_mock_id_token(
  state: State,
  nonce: String,
  identity: MockIdentity,
) -> String {
  let now = state.now_unix()
  let signer = case identity.sign_with_wrong_key {
    True -> state.wrong_key
    False -> state.active_key
  }
  let kid = option.unwrap(identity.override_kid, signer.kid)
  let iss = option.unwrap(identity.iss_override, "https://accounts.google.com")
  let aud_json = case identity.aud_override {
    None -> json.string(state.client_id)
    Some([single]) -> json.string(single)
    Some(multi) -> json.array(multi, json.string)
  }
  let base_claims = [
    #("iss", json.string(iss)),
    #("aud", aud_json),
    #("sub", json.string(identity.sub)),
    #("nonce", json.string(nonce)),
    #("iat", json.int(now + identity.iat_offset_seconds)),
    #("exp", json.int(now + identity.exp_offset_seconds)),
  ]
  let claims =
    base_claims
    |> add_opt_str("azp", identity.azp_override)
    |> add_opt_int(
      "auth_time",
      option.map(identity.auth_time_offset_seconds, fn(off) { now + off }),
    )
    |> add_opt_str("email", identity.email)
    |> add_opt_bool("email_verified", identity.email_verified)
    |> add_opt_str("name", identity.name)
  let payload = json.object(claims) |> json.to_string
  let alg = gose.DigitalSignature(gose.RsaPkcs1(gose.RsaPkcs1Sha256))
  let signing_key = gose.with_kid(signer.key, kid)
  let assert Ok(signed) =
    jws.new(alg)
    |> jws.with_kid(kid)
    |> jws.with_typ("JWT")
    |> jws.sign(key: signing_key, payload: <<payload:utf8>>)
  let assert Ok(compact) = jws.serialize_compact(signed)
  compact
}

fn generate_mock_key(kid: String) -> MockKeyPair {
  let assert Ok(priv_key) = gose.generate_rsa(2048)
  let assert Ok(pub_key) = gose.public_key(priv_key)
  let pub_json = jwk.to_json(pub_key) |> json.to_string
  let decoder = {
    use n <- decode.field("n", decode.string)
    use e <- decode.field("e", decode.string)
    decode.success(#(n, e))
  }
  let assert Ok(#(n, e)) = json.parse(from: pub_json, using: decoder)
  MockKeyPair(kid: kid, key: priv_key, n: n, e: e)
}

fn oversized_json() -> BitArray {
  let pad = string.repeat("a", 70_000)
  let s = "{\"pad\":\"" <> pad <> "\"}"
  <<s:utf8>>
}

fn build_mist_resp(
  status: Int,
  headers: List(#(String, String)),
  body: BitArray,
) -> Response(mist.ResponseData) {
  let base =
    response.new(status)
    |> response.set_body(mist.Bytes(bytes_tree.from_bit_array(body)))
  list.fold(headers, base, fn(r, h) { response.set_header(r, h.0, h.1) })
}

fn add_opt_str(
  items: List(#(String, json.Json)),
  k: String,
  v: Option(String),
) -> List(#(String, json.Json)) {
  case v {
    Some(s) -> [#(k, json.string(s)), ..items]
    None -> items
  }
}

fn add_opt_int(
  items: List(#(String, json.Json)),
  k: String,
  v: Option(Int),
) -> List(#(String, json.Json)) {
  case v {
    Some(n) -> [#(k, json.int(n)), ..items]
    None -> items
  }
}

fn add_opt_bool(
  items: List(#(String, json.Json)),
  k: String,
  v: Option(Bool),
) -> List(#(String, json.Json)) {
  case v {
    Some(b) -> [#(k, json.bool(b)), ..items]
    None -> items
  }
}
