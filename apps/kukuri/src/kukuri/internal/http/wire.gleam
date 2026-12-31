import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/http/cookie
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/json.{type Json}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam/uri
import kukuri/internal/claim_json
import kukuri/usecase/types.{
  type Config, type CookieDirectives, type FlowCookieDirective,
  type SessionCookieDirective, ClearFlowBrowserCookie, ClearSessionCookie,
  CookieDirectives, KeepFlowBrowserCookie, KeepSessionCookie,
  SetFlowBrowserCookie, SetSessionCookie,
}
import mikoshi_contracts.{type ClaimValue}
import mikoshi_kernel.{type AuthFlowId, type IssuerUri}
import mikoshi_kernel/credential

pub const max_query_bytes = 8192

pub const max_cookie_header_bytes = 16_384

pub type ParsedParams =
  List(#(String, String))

pub type CookieLookup {
  CookieAbsent
  CookiePresent(String)
  CookieDuplicate
}

/// Parses an HTTP request path strictly without collapsing dot-segments.
/// Rejects paths without a leading `/`, empty segments (`//` or trailing `/`),
/// `.`, and `..` so path-normalization smuggling resolves to `404`.
pub fn strict_path_segments(path: String) -> Result(List(String), Nil) {
  case string.split(path, "/") {
    ["", ""] -> Ok([])
    ["", ..rest] ->
      case list.any(rest, fn(seg) { seg == "" || seg == "." || seg == ".." }) {
        True -> Error(Nil)
        False -> Ok(rest)
      }
    _ -> Error(Nil)
  }
}

/// Extracts non-empty path segments from an `IssuerUri` (e.g. `[]` for root or
/// `["tenant1"]` for `https://auth.example.com/tenant1`).
pub fn issuer_path_segments(issuer: IssuerUri) -> List(String) {
  case uri.parse(mikoshi_kernel.issuer_uri_to_string(issuer)) {
    Ok(parsed) ->
      parsed.path
      |> string.split("/")
      |> list.filter(fn(seg) { seg != "" })
    Error(_) -> []
  }
}

/// Strips `prefix` from `segments` if `segments` starts with `prefix`.
pub fn strip_prefix_segments(
  segments: List(String),
  prefix: List(String),
) -> Result(List(String), Nil) {
  case prefix, segments {
    [], rest -> Ok(rest)
    [p, ..p_rest], [s, ..s_rest] if p == s ->
      strip_prefix_segments(s_rest, p_rest)
    _, _ -> Error(Nil)
  }
}

/// Returns all header values matching `lowercase_name` case-insensitively.
pub fn find_headers(req: Request(a), lowercase_name: String) -> List(String) {
  req.headers
  |> list.filter_map(fn(header) {
    let #(name, value) = header
    case string.lowercase(name) == lowercase_name {
      True -> Ok(value)
      False -> Error(Nil)
    }
  })
}

/// Looks up a header that must appear at most once.
/// Returns `Error(Nil)` if duplicate headers exist to prevent header smuggling.
pub fn get_single_header(
  req: Request(a),
  lowercase_name: String,
) -> Result(Option(String), Nil) {
  case find_headers(req, lowercase_name) {
    [] -> Ok(None)
    [value] -> Ok(Some(value))
    _ -> Error(Nil)
  }
}

/// Parses a `Content-Type` header value and returns its lowercased `type/subtype`.
/// Validates optional parameters; if `charset` is present it must be `utf-8`.
pub fn parse_media_type(content_type: String) -> Result(String, Nil) {
  let parts = string.split(content_type, ";")
  case parts {
    [] -> Error(Nil)
    [raw_type, ..params] -> {
      let media_type = string.lowercase(string.trim(raw_type))
      case is_valid_media_type_token(media_type) {
        False -> Error(Nil)
        True ->
          case list.all(params, is_valid_content_type_param) {
            True -> Ok(media_type)
            False -> Error(Nil)
          }
      }
    }
  }
}

fn is_valid_media_type_token(media_type: String) -> Bool {
  case string.split(media_type, "/") {
    [t, sub] -> t != "" && sub != "" && is_tchar_str(t) && is_tchar_str(sub)
    _ -> False
  }
}

fn is_valid_content_type_param(raw_param: String) -> Bool {
  let trimmed = string.trim(raw_param)
  case trimmed {
    "" -> True
    _ ->
      case string.split_once(trimmed, "=") {
        Ok(#(k, v)) -> {
          let key = string.lowercase(string.trim(k))
          let raw_val = string.trim(v)
          let val = unquote_token(raw_val)
          case key == "" || !is_tchar_str(key) || val == "" {
            True -> False
            False ->
              case key == "charset" {
                True -> string.lowercase(val) == "utf-8"
                False -> is_tchar_str(val)
              }
          }
        }
        Error(Nil) -> False
      }
  }
}

fn unquote_token(value: String) -> String {
  case string.starts_with(value, "\"") && string.ends_with(value, "\"") {
    True -> {
      let len = string.length(value)
      case len >= 2 {
        True -> string.slice(value, 1, len - 2)
        False -> value
      }
    }
    False -> value
  }
}

fn is_tchar_str(value: String) -> Bool {
  let bytes = <<value:utf8>>
  bit_array.byte_size(bytes) > 0 && is_tchar_bytes(bytes)
}

fn is_tchar_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<b, rest:bits>> ->
      case is_tchar(b) {
        True -> is_tchar_bytes(rest)
        False -> False
      }
    _ -> False
  }
}

fn is_tchar(b: Int) -> Bool {
  { b >= 0x30 && b <= 0x39 }
  || { b >= 0x41 && b <= 0x5A }
  || { b >= 0x61 && b <= 0x7A }
  || b == 0x21
  || b == 0x23
  || b == 0x24
  || b == 0x25
  || b == 0x26
  || b == 0x27
  || b == 0x2A
  || b == 0x2B
  || b == 0x2D
  || b == 0x2E
  || b == 0x5E
  || b == 0x5F
  || b == 0x60
  || b == 0x7C
  || b == 0x7E
}

/// Parses an `application/x-www-form-urlencoded` query or body string strictly.
pub fn parse_params(raw: String, max_bytes: Int) -> Result(ParsedParams, Nil) {
  case bit_array.byte_size(<<raw:utf8>>) > max_bytes {
    True -> Error(Nil)
    False ->
      case raw {
        "" -> Ok([])
        _ -> uri.parse_query(raw)
      }
  }
}

/// Rejects any parameter key that appears more than once unless listed in
/// `multi_allowed_keys` (e.g. `["resource"]` for RFC 8707).
pub fn reject_duplicate_params_except(
  params: ParsedParams,
  multi_allowed_keys: List(String),
) -> Result(Nil, Nil) {
  check_unique_keys(params, multi_allowed_keys, [])
}

fn check_unique_keys(
  params: ParsedParams,
  multi_allowed_keys: List(String),
  seen: List(String),
) -> Result(Nil, Nil) {
  case params {
    [] -> Ok(Nil)
    [#(key, _), ..rest] ->
      case list.contains(multi_allowed_keys, key) {
        True -> check_unique_keys(rest, multi_allowed_keys, seen)
        False ->
          case list.contains(seen, key) {
            True -> Error(Nil)
            False -> check_unique_keys(rest, multi_allowed_keys, [key, ..seen])
          }
      }
  }
}

pub fn get_unique_param(
  params: ParsedParams,
  key: String,
) -> Result(Option(String), Nil) {
  let values = get_multi_param(params, key)
  case values {
    [] -> Ok(None)
    [value] -> Ok(Some(value))
    _ -> Error(Nil)
  }
}

pub fn get_multi_param(params: ParsedParams, key: String) -> List(String) {
  params
  |> list.filter_map(fn(pair) {
    let #(k, v) = pair
    case k == key {
      True -> Ok(v)
      False -> Error(Nil)
    }
  })
}

pub fn has_param(params: ParsedParams, key: String) -> Bool {
  list.any(params, fn(pair) { pair.0 == key })
}

/// Strictly parses `Cookie` request headers using RFC 6265 `;` delimiters only
/// (unlike `gleam/http/cookie.parse`, which also splits on `,`).
/// Rejects oversized combined headers to bound CPU/memory usage.
pub fn parse_cookies(req: Request(a)) -> Result(List(#(String, String)), Nil) {
  let headers = find_headers(req, "cookie")
  let total_bytes =
    list.fold(headers, 0, fn(acc, h) { acc + bit_array.byte_size(<<h:utf8>>) })
  case total_bytes > max_cookie_header_bytes {
    True -> Error(Nil)
    False ->
      Ok(
        headers
        |> list.flat_map(fn(header) {
          header
          |> string.split(";")
          |> list.filter_map(parse_cookie_pair)
        }),
      )
  }
}

fn parse_cookie_pair(raw_pair: String) -> Result(#(String, String), Nil) {
  case string.split_once(raw_pair, "=") {
    Error(Nil) -> Error(Nil)
    Ok(#(raw_name, raw_value)) -> {
      let name = trim_http_ows(raw_name)
      let value = trim_http_ows(raw_value)
      case
        name != ""
        && is_tchar_str(name)
        && !has_cookie_invalid_value_chars(value)
      {
        True -> Ok(#(name, value))
        False -> Error(Nil)
      }
    }
  }
}

/// Trims strictly RFC 9110 HTTP OWS (`SP` 0x20 and `HTAB` 0x09) from both ends.
/// Leaves CR, LF, VT, FF, and non-ASCII whitespace intact so callers reject them.
pub fn trim_http_ows(value: String) -> String {
  value
  |> trim_leading_ows
  |> trim_trailing_ows
}

fn trim_leading_ows(value: String) -> String {
  case value {
    " " <> rest | "\t" <> rest -> trim_leading_ows(rest)
    other -> other
  }
}

fn trim_trailing_ows(value: String) -> String {
  let bytes = <<value:utf8>>
  let total = bit_array.byte_size(bytes)
  let trimmed_len = find_trimmed_end_len(bytes, total)
  case trimmed_len == total {
    True -> value
    False ->
      case bit_array.slice(bytes, 0, trimmed_len) {
        Ok(prefix) ->
          case bit_array.to_string(prefix) {
            Ok(s) -> s
            Error(_) -> value
          }
        Error(_) -> value
      }
  }
}

fn find_trimmed_end_len(bytes: BitArray, len: Int) -> Int {
  case len > 0 {
    False -> 0
    True ->
      case bit_array.slice(bytes, len - 1, 1) {
        Ok(<<0x20>>) | Ok(<<0x09>>) -> find_trimmed_end_len(bytes, len - 1)
        _ -> len
      }
  }
}

fn has_cookie_invalid_value_chars(value: String) -> Bool {
  has_invalid_cookie_bytes(<<value:utf8>>)
}

fn has_invalid_cookie_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> False
    <<b, rest:bits>> ->
      case b <= 0x20 || b == 0x7F || b == 0x3B || b == 0x5C {
        True -> True
        False -> has_invalid_cookie_bytes(rest)
      }
    _ -> True
  }
}

/// Looks up a single named cookie, distinguishing absent, single, and duplicate
/// occurrences so shadowed cookies can be rejected safely.
pub fn lookup_single_cookie(
  cookies: List(#(String, String)),
  name: String,
) -> CookieLookup {
  let values =
    cookies
    |> list.filter_map(fn(pair) {
      let #(k, v) = pair
      case k == name {
        True -> Ok(v)
        False -> Error(Nil)
      }
    })
  case values {
    [] -> CookieAbsent
    [value] -> CookiePresent(value)
    _ -> CookieDuplicate
  }
}

/// Always builds `__Host-`-compliant cookie attributes (`Secure; HttpOnly;
/// SameSite=Lax; Path=/`, no `Domain`) regardless of internal proxy scheme.
pub fn host_cookie_attributes(max_age: Option(Int)) -> cookie.Attributes {
  cookie.Attributes(
    max_age: max_age,
    domain: None,
    path: Some("/"),
    secure: True,
    http_only: True,
    same_site: Some(cookie.Lax),
  )
}

/// Composes two sequential `CookieDirectives` where `Keep*` acts as identity
/// and later `Set*`/`Clear*` directives override earlier ones.
pub fn merge_sequential_cookie_directives(
  first: CookieDirectives,
  second: CookieDirectives,
) -> CookieDirectives {
  CookieDirectives(
    flow_cookie: merge_flow_directive(first.flow_cookie, second.flow_cookie),
    session_cookie: merge_session_directive(
      first.session_cookie,
      second.session_cookie,
    ),
  )
}

fn merge_flow_directive(
  first: FlowCookieDirective,
  second: FlowCookieDirective,
) -> FlowCookieDirective {
  case second {
    KeepFlowBrowserCookie -> first
    SetFlowBrowserCookie(_) | ClearFlowBrowserCookie -> second
  }
}

fn merge_session_directive(
  first: SessionCookieDirective,
  second: SessionCookieDirective,
) -> SessionCookieDirective {
  case second {
    KeepSessionCookie -> first
    SetSessionCookie(_) | ClearSessionCookie -> second
  }
}

/// Applies `CookieDirectives` to an HTTP response using `__Host-` attributes.
/// `flow_cookie_ctx` specifies `Some(#(flow_id, should_emit_clear))` so flows
/// where the browser never received the flow cookie can suppress redundant clears.
pub fn apply_cookie_directives(
  resp: Response(String),
  directives: CookieDirectives,
  config: Config,
  flow_cookie_ctx: Option(#(AuthFlowId, Bool)),
  emit_session_clear: Bool,
) -> Response(String) {
  let with_flow = case directives.flow_cookie {
    KeepFlowBrowserCookie -> resp
    SetFlowBrowserCookie(fc) -> {
      let fid = credential.flow_browser_cookie_flow_id(fc)
      case credential.flow_browser_cookie_name(fid) {
        Error(_) -> resp
        Ok(name) -> {
          let value = credential.flow_browser_cookie_to_string(fc)
          response.set_cookie(
            resp,
            name,
            value,
            host_cookie_attributes(Some(config.max_flow_lifetime_seconds)),
          )
        }
      }
    }
    ClearFlowBrowserCookie ->
      case flow_cookie_ctx {
        Some(#(fid, True)) ->
          case credential.flow_browser_cookie_name(fid) {
            Error(_) -> resp
            Ok(name) ->
              response.expire_cookie(resp, name, host_cookie_attributes(None))
          }
        _ -> resp
      }
  }
  case directives.session_cookie {
    KeepSessionCookie -> with_flow
    SetSessionCookie(sc) -> {
      let value = credential.session_cookie_to_string(sc)
      response.set_cookie(
        with_flow,
        credential.session_cookie_name,
        value,
        host_cookie_attributes(Some(config.session_absolute_ttl_seconds)),
      )
    }
    ClearSessionCookie ->
      case emit_session_clear {
        True ->
          response.expire_cookie(
            with_flow,
            credential.session_cookie_name,
            host_cookie_attributes(None),
          )
        False -> with_flow
      }
  }
}

/// Appends URL-encoded query parameters to `base_uri` without re-serializing
/// `base_uri` (preserving custom native schemes and existing query parameters).
pub fn append_query_params(
  base_uri: String,
  params: List(#(String, String)),
) -> String {
  case params {
    [] -> base_uri
    _ -> {
      let encoded = uri.query_to_string(params)
      let sep = case string.contains(base_uri, "?") {
        True ->
          case
            string.ends_with(base_uri, "?") || string.ends_with(base_uri, "&")
          {
            True -> ""
            False -> "&"
          }
        False -> "?"
      }
      base_uri <> sep <> encoded
    }
  }
}

/// Appends URL-encoded query and fragment parameters to `base_uri`.
pub fn append_query_and_fragment(
  base_uri: String,
  query_params: List(#(String, String)),
  fragment_params: List(#(String, String)),
) -> String {
  let with_query = append_query_params(base_uri, query_params)
  case fragment_params {
    [] -> with_query
    _ -> with_query <> "#" <> uri.query_to_string(fragment_params)
  }
}

pub fn build_denial_redirect_url(denial: types.ConsentDenialResult) -> String {
  build_error_redirect_url(
    denial.redirect_uri,
    types.redirect_error_code_to_string(denial.error),
    Some("access denied"),
    denial.state,
    denial.issuer,
  )
}

pub fn build_error_redirect_url(
  redirect_uri: mikoshi_kernel.RedirectUri,
  error_code: String,
  description: Option(String),
  state: Option(String),
  issuer: IssuerUri,
) -> String {
  let base = mikoshi_kernel.redirect_uri_to_string(redirect_uri)
  let with_desc = case description {
    Some(d) if d != "" -> [
      #("error", error_code),
      #("error_description", d),
    ]
    _ -> [#("error", error_code)]
  }
  let with_state = case state {
    Some(s) -> list.append(with_desc, [#("state", s)])
    None -> with_desc
  }
  let params =
    list.append(with_state, [
      #("iss", mikoshi_kernel.issuer_uri_to_string(issuer)),
    ])
  append_query_params(base, params)
}

pub fn with_security_headers(resp: Response(String)) -> Response(String) {
  resp
  |> response.set_header("x-content-type-options", "nosniff")
  |> response.set_header("referrer-policy", "no-referrer")
  |> response.set_header("x-frame-options", "DENY")
}

pub fn with_no_store(resp: Response(String)) -> Response(String) {
  resp
  |> response.set_header("cache-control", "no-store")
  |> response.set_header("pragma", "no-cache")
}

pub fn json_response(status: Int, body: Json) -> Response(String) {
  let resp =
    response.new(status)
    |> response.set_header("content-type", "application/json; charset=utf-8")
    |> response.set_body(json.to_string(body))
    |> with_security_headers
  case status >= 400 {
    True -> with_no_store(resp)
    False -> resp
  }
}

pub fn empty_response(status: Int) -> Response(String) {
  let resp =
    response.new(status)
    |> with_security_headers
    |> with_no_store
  resp
}

/// Builds a `303 See Other` redirect with an empty body so sensitive values in
/// `Location` (`code`, `#csrf_token`) are never echoed in the response body.
pub fn redirect_303(location: String) -> Response(String) {
  response.new(303)
  |> response.set_header("location", location)
  |> response.set_body("")
  |> with_security_headers
  |> with_no_store
}

pub fn oauth_error_json(
  status: Int,
  error_code: String,
  description: String,
  include_basic_www_auth: Bool,
) -> Response(String) {
  let body =
    json.object([
      #("error", json.string(error_code)),
      #("error_description", json.string(description)),
    ])
  let resp = json_response(status, body) |> with_no_store
  case status == 401 && include_basic_www_auth {
    True ->
      response.set_header(
        resp,
        "www-authenticate",
        "Basic realm=\"kukuri\", charset=\"UTF-8\"",
      )
    False -> resp
  }
}

/// Builds an RFC 6750 Bearer OAuth error JSON response with `no-store`,
/// security headers, and an optional explicit `WWW-Authenticate` header.
pub fn bearer_error_json(
  status: Int,
  error_code: String,
  description: String,
  www_authenticate: Option(String),
) -> Response(String) {
  let body =
    json.object([
      #("error", json.string(error_code)),
      #("error_description", json.string(description)),
    ])
  let resp = json_response(status, body) |> with_no_store
  case www_authenticate {
    Some(hdr) -> response.set_header(resp, "www-authenticate", hdr)
    None -> resp
  }
}

pub fn claims_to_json(claims_map: Dict(String, ClaimValue)) -> Json {
  claim_json.claims_to_json(claims_map)
}

pub fn claim_value_to_json(value: ClaimValue) -> Json {
  claim_json.claim_value_to_json(value)
}

pub fn method_not_allowed(allowed_method: String) -> Response(String) {
  oauth_error_json(405, "invalid_request", "method not allowed", False)
  |> response.set_header("allow", allowed_method)
}

pub fn not_found_json() -> Response(String) {
  oauth_error_json(404, "not_found", "endpoint not found", False)
}

pub fn payload_too_large_json() -> Response(String) {
  oauth_error_json(413, "invalid_request", "request body too large", False)
}

pub fn invalid_utf8_or_whitespace(value: String) -> Bool {
  has_ascii_whitespace(<<value:utf8>>)
}

fn has_ascii_whitespace(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> False
    <<b, rest:bits>> ->
      case b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D {
        True -> True
        False -> has_ascii_whitespace(rest)
      }
    _ -> True
  }
}

pub fn decode_form_urlencoded_component(value: String) -> Result(String, Nil) {
  value
  |> string.replace(each: "+", with: " ")
  |> uri.percent_decode
}

/// Validates that `value` is non-empty, at most `max_bytes` UTF-8 bytes, and
/// consists strictly of printable ASCII `0x20..0x7E` (`VSCHAR`), blocking NUL
/// (`0x00`) and control characters before PostgreSQL queries.
pub fn is_valid_vschar_bounded(value: String, max_bytes: Int) -> Bool {
  let bytes = <<value:utf8>>
  let size = bit_array.byte_size(bytes)
  size > 0 && size <= max_bytes && is_vschar_bytes(bytes)
}

fn is_vschar_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<byte, rest:bits>> if byte >= 0x20 && byte <= 0x7E -> is_vschar_bytes(rest)
    _ -> False
  }
}

/// Validates that every byte in `bytes` is a non-whitespace printable ASCII
/// character (`0x21..0x7E`).
pub fn is_non_ws_vchar_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<byte, rest:bits>> if byte >= 0x21 && byte <= 0x7E ->
      is_non_ws_vchar_bytes(rest)
    _ -> False
  }
}

/// Validates that `value` is non-empty, at most `max_bytes` UTF-8 bytes, and
/// contains no C0 (`0x00..0x1F`), DEL (`0x7F`), or C1 (`U+0080..U+009F`)
/// control characters.
pub fn is_valid_non_control_utf8_bounded(
  value: String,
  max_bytes: Int,
) -> Bool {
  let bytes = <<value:utf8>>
  let size = bit_array.byte_size(bytes)
  size > 0 && size <= max_bytes && has_no_control_bytes(bytes)
}

fn has_no_control_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<0xC2, b, _:bits>> if b >= 0x80 && b <= 0x9F -> False
    <<byte, rest:bits>> if byte >= 0x20 && byte != 0x7F ->
      has_no_control_bytes(rest)
    _ -> False
  }
}

/// Marks a response as varying on the `Cookie` request header so shared
/// intermediaries never mix cookie-dependent browser responses.
pub fn with_vary_cookie(resp: Response(String)) -> Response(String) {
  response.set_header(resp, "vary", "Cookie")
}

/// Marks a response as varying on the `Authorization` request header so
/// shared intermediaries never coalesce Bearer-authenticated responses.
pub fn with_vary_authorization(resp: Response(String)) -> Response(String) {
  response.set_header(resp, "vary", "Authorization")
}

/// Validates the Fetch Metadata `Sec-Fetch-Site` header when present.
/// Absent header is allowed (non-browser/legacy clients); duplicate headers
/// and `cross-site` / `same-site` values are rejected. `none` is permitted
/// only when `allow_none_navigation` is `True` (e.g. direct top-level GET).
pub fn verify_sec_fetch_site(
  req: Request(a),
  allow_none_navigation: Bool,
) -> Result(Nil, Nil) {
  case get_single_header(req, "sec-fetch-site") {
    Error(Nil) -> Error(Nil)
    Ok(None) -> Ok(Nil)
    Ok(Some(raw)) ->
      case string.lowercase(string.trim(raw)) {
        "same-origin" -> Ok(Nil)
        "none" if allow_none_navigation -> Ok(Nil)
        _ -> Error(Nil)
      }
  }
}
