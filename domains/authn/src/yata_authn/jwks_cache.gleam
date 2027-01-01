import gleam/dict.{type Dict}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import mikoshi_kernel.{type Timestamp}

pub const default_cache_ttl_seconds = 3600

pub const max_cache_ttl_seconds = 86_400

pub const unknown_kid_refresh_cooldown_seconds = 60

pub const max_stale_grace_seconds = 86_400

pub const fetch_failure_backoff_seconds = 60

/// Parsed RSA public key entry from Google's JWKS endpoint.
pub type CachedJwk {
  CachedJwk(kid: String, n: String, e: String)
}

/// Deterministic state machine for JWKS caching, rotation, single-flight
/// unknown-`kid` cooldown, refresh failure backoff, and stale-grace fallback
/// on upstream outage.
pub opaque type JwksCacheState {
  JwksCacheState(
    keys: Dict(String, CachedJwk),
    fetched_at: Option(Timestamp),
    fresh_until: Option(Timestamp),
    last_unknown_kid_refresh_at: Option(Timestamp),
    last_refresh_failure_at: Option(Timestamp),
  )
}

pub type RefreshReason {
  CacheEmpty
  CacheExpired
  UnknownKid
}

pub type LookupDecision {
  CacheHit(CachedJwk)
  RefreshAndLookup(RefreshReason)
  CooldownActiveRejectUnknownKid
}

pub type JwksLookupError {
  UnknownKidAfterRefresh
  CacheExpiredBeyondGrace
  NoCachedKeyAvailable
}

pub fn empty() -> JwksCacheState {
  JwksCacheState(
    keys: dict.new(),
    fetched_at: None,
    fresh_until: None,
    last_unknown_kid_refresh_at: None,
    last_refresh_failure_at: None,
  )
}

/// Parses an HTTP `Cache-Control` header for `max-age=<N>` seconds.
/// Returns `0` for `no-store` / `no-cache`, clamps `max-age` to
/// `[0, max_cache_ttl_seconds]`, and falls back to `default_cache_ttl_seconds`
/// when absent or malformed.
pub fn parse_cache_control_max_age(header: Option(String)) -> Int {
  case header {
    None -> default_cache_ttl_seconds
    Some(raw) -> {
      let directives =
        raw
        |> string.split(",")
        |> list.map(fn(part) { string.trim(string.lowercase(part)) })
      case list.any(directives, fn(d) { d == "no-store" || d == "no-cache" }) {
        True -> 0
        False -> find_max_age(directives, default_cache_ttl_seconds)
      }
    }
  }
}

fn find_max_age(directives: List(String), fallback: Int) -> Int {
  case directives {
    [] -> fallback
    [first, ..rest] ->
      case string.split_once(first, "=") {
        Ok(#(name, raw_val)) ->
          case string.trim(name) == "max-age" {
            True ->
              case int.parse(string.trim(raw_val)) {
                Ok(n) if n >= 0 -> int.min(n, max_cache_ttl_seconds)
                _ -> fallback
              }
            False -> find_max_age(rest, fallback)
          }
        Error(Nil) -> find_max_age(rest, fallback)
      }
  }
}

/// Decides whether `kid` can be served from cache or requires a JWKS refresh.
pub fn resolve_kid(
  state: JwksCacheState,
  kid: String,
  now: Timestamp,
) -> LookupDecision {
  case state.fetched_at, state.fresh_until {
    None, _ | _, None -> RefreshAndLookup(CacheEmpty)
    Some(fetched_at), Some(fresh_until) ->
      case mikoshi_kernel.timestamp_is_before(now, fresh_until) {
        True ->
          case dict.get(state.keys, kid) {
            Ok(jwk) -> CacheHit(jwk)
            Error(Nil) ->
              case is_unknown_kid_cooldown_active(state, now) {
                True -> CooldownActiveRejectUnknownKid
                False -> RefreshAndLookup(UnknownKid)
              }
          }
        False ->
          case is_refresh_failure_backoff_active(state, now) {
            True ->
              case dict.get(state.keys, kid) {
                Ok(jwk) ->
                  case
                    mikoshi_kernel.timestamp_diff_seconds(now, fetched_at)
                    <= max_stale_grace_seconds
                  {
                    True -> CacheHit(jwk)
                    False -> RefreshAndLookup(CacheExpired)
                  }
                Error(Nil) -> CooldownActiveRejectUnknownKid
              }
            False -> RefreshAndLookup(CacheExpired)
          }
      }
  }
}

fn is_unknown_kid_cooldown_active(
  state: JwksCacheState,
  now: Timestamp,
) -> Bool {
  case state.last_unknown_kid_refresh_at {
    None -> False
    Some(last) ->
      mikoshi_kernel.timestamp_diff_seconds(now, last)
      < unknown_kid_refresh_cooldown_seconds
  }
}

fn is_refresh_failure_backoff_active(
  state: JwksCacheState,
  now: Timestamp,
) -> Bool {
  case state.last_refresh_failure_at {
    None -> False
    Some(last) ->
      mikoshi_kernel.timestamp_diff_seconds(now, last)
      < fetch_failure_backoff_seconds
  }
}

/// Updates cache state after a successful JWKS fetch.
/// Ignores an empty key list so a malformed upstream response cannot wipe
/// previously cached keys.
pub fn apply_fetch_success(
  state: JwksCacheState,
  keys: List(CachedJwk),
  max_age_seconds: Int,
  now: Timestamp,
  reason: RefreshReason,
) -> JwksCacheState {
  case keys {
    [] ->
      JwksCacheState(
        ..state,
        last_refresh_failure_at: Some(now),
        last_unknown_kid_refresh_at: case reason {
          UnknownKid -> Some(now)
          CacheEmpty | CacheExpired -> state.last_unknown_kid_refresh_at
        },
      )
    _ -> {
      let clamped_ttl =
        int.max(0, int.min(max_age_seconds, max_cache_ttl_seconds))
      let fresh_until =
        mikoshi_kernel.timestamp_add_seconds(now, clamped_ttl)
        |> option.from_result
        |> option.unwrap(now)
      let next_keys =
        list.fold(keys, dict.new(), fn(acc, entry) {
          dict.insert(acc, entry.kid, entry)
        })
      let next_unknown_at = case reason {
        UnknownKid -> Some(now)
        CacheEmpty | CacheExpired -> state.last_unknown_kid_refresh_at
      }
      JwksCacheState(
        keys: next_keys,
        fetched_at: Some(now),
        fresh_until: Some(fresh_until),
        last_unknown_kid_refresh_at: next_unknown_at,
        last_refresh_failure_at: None,
      )
    }
  }
}

/// Looks up `kid` inside the freshly fetched cache after `apply_fetch_success`.
pub fn lookup_after_success(
  state: JwksCacheState,
  kid: String,
) -> Result(CachedJwk, JwksLookupError) {
  dict.get(state.keys, kid) |> result_or_unknown()
}

/// Applies a JWKS fetch failure and evaluates stale-grace eligibility:
/// known `kid`s remain usable for up to `max_stale_grace_seconds` (24h) after
/// `fetched_at`; unknown `kid`s are always rejected.
pub fn apply_fetch_failure(
  state: JwksCacheState,
  kid: String,
  now: Timestamp,
  reason: RefreshReason,
) -> #(JwksCacheState, Result(CachedJwk, JwksLookupError)) {
  let next_unknown_at = case reason {
    UnknownKid -> Some(now)
    CacheEmpty | CacheExpired -> state.last_unknown_kid_refresh_at
  }
  let next_failure_at = case reason {
    CacheEmpty | CacheExpired -> Some(now)
    UnknownKid -> state.last_refresh_failure_at
  }
  let next_state =
    JwksCacheState(
      ..state,
      last_unknown_kid_refresh_at: next_unknown_at,
      last_refresh_failure_at: next_failure_at,
    )
  let lookup = case next_state.fetched_at {
    None -> Error(NoCachedKeyAvailable)
    Some(fetched_at) ->
      case dict.get(next_state.keys, kid) {
        Error(Nil) -> Error(UnknownKidAfterRefresh)
        Ok(jwk) ->
          case
            mikoshi_kernel.timestamp_diff_seconds(now, fetched_at)
            <= max_stale_grace_seconds
          {
            True -> Ok(jwk)
            False -> Error(CacheExpiredBeyondGrace)
          }
      }
  }
  #(next_state, lookup)
}

pub fn cached_key_count(state: JwksCacheState) -> Int {
  dict.size(state.keys)
}

pub fn cached_fetched_at(state: JwksCacheState) -> Option(Timestamp) {
  state.fetched_at
}

pub fn cached_fresh_until(state: JwksCacheState) -> Option(Timestamp) {
  state.fresh_until
}

fn result_or_unknown(
  res: Result(CachedJwk, Nil),
) -> Result(CachedJwk, JwksLookupError) {
  case res {
    Ok(jwk) -> Ok(jwk)
    Error(Nil) -> Error(UnknownKidAfterRefresh)
  }
}
