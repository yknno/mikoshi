import gleam/erlang/process.{type Subject}
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/otp/supervision
import yata/google_client
import yata/metrics
import yata/port.{type ClockPort, type GoogleProviderEndpoints}
import yata_authn/jwks_cache

pub type JwksActorMsg {
  LookupKid(
    kid: String,
    reply: Subject(Result(jwks_cache.CachedJwk, jwks_cache.JwksLookupError)),
  )
}

pub type JwksActorHandle {
  JwksActorHandle(subject: Subject(JwksActorMsg))
}

pub type JwksActorState {
  JwksActorState(
    cache: jwks_cache.JwksCacheState,
    endpoints: GoogleProviderEndpoints,
    clock: ClockPort,
    metrics: Option(metrics.MetricsHandle),
  )
}

/// Starts an unsupervised single-flight JWKS cache OTP actor (for tests).
pub fn start_unsupervised(
  endpoints: GoogleProviderEndpoints,
  clock: ClockPort,
  metrics_handle: Option(metrics.MetricsHandle),
) -> Result(JwksActorHandle, actor.StartError) {
  let state =
    JwksActorState(
      cache: jwks_cache.empty(),
      endpoints: endpoints,
      clock: clock,
      metrics: metrics_handle,
    )
  actor.new(state)
  |> actor.on_message(handle_msg)
  |> actor.start
  |> map_started
}

/// Returns a supervision child spec for mounting inside `kukuri`'s supervision tree.
pub fn child_spec(
  name: process.Name(JwksActorMsg),
  endpoints: GoogleProviderEndpoints,
  clock: ClockPort,
  metrics_handle: Option(metrics.MetricsHandle),
) -> supervision.ChildSpecification(Subject(JwksActorMsg)) {
  supervision.worker(fn() {
    let state =
      JwksActorState(
        cache: jwks_cache.empty(),
        endpoints: endpoints,
        clock: clock,
        metrics: metrics_handle,
      )
    actor.new(state)
    |> actor.on_message(handle_msg)
    |> actor.named(name)
    |> actor.start
  })
}

pub fn handle_from_name(name: process.Name(JwksActorMsg)) -> JwksActorHandle {
  JwksActorHandle(subject: process.named_subject(name))
}

pub fn get_key(
  handle: JwksActorHandle,
  kid: String,
) -> Result(jwks_cache.CachedJwk, jwks_cache.JwksLookupError) {
  process.call(handle.subject, 10_000, fn(reply) { LookupKid(kid:, reply:) })
}

/// Single-flight actor loop serializing concurrent cache misses so simultaneous
/// unknown-`kid` or expired-cache requests trigger at most one upstream HTTP fetch.
fn handle_msg(
  state: JwksActorState,
  msg: JwksActorMsg,
) -> actor.Next(JwksActorState, JwksActorMsg) {
  case msg {
    LookupKid(kid:, reply:) -> {
      let now = state.clock.now()
      case jwks_cache.resolve_kid(state.cache, kid, now) {
        jwks_cache.CacheHit(jwk) -> {
          process.send(reply, Ok(jwk))
          actor.continue(state)
        }
        jwks_cache.CooldownActiveRejectUnknownKid -> {
          process.send(reply, Error(jwks_cache.UnknownKidAfterRefresh))
          actor.continue(state)
        }
        jwks_cache.RefreshAndLookup(reason) ->
          case google_client.fetch_jwks(state.endpoints) {
            Ok(fetched) -> {
              record_ok(state.metrics)
              let next_cache =
                jwks_cache.apply_fetch_success(
                  state.cache,
                  fetched.keys,
                  fetched.max_age_seconds,
                  now,
                  reason,
                )
              let lookup = case fetched.keys {
                [] ->
                  jwks_cache.apply_fetch_failure(next_cache, kid, now, reason).1
                _ -> jwks_cache.lookup_after_success(next_cache, kid)
              }
              process.send(reply, lookup)
              actor.continue(JwksActorState(..state, cache: next_cache))
            }
            Error(_) -> {
              record_err(state.metrics)
              let #(next_cache, lookup) =
                jwks_cache.apply_fetch_failure(state.cache, kid, now, reason)
              process.send(reply, lookup)
              actor.continue(JwksActorState(..state, cache: next_cache))
            }
          }
      }
    }
  }
}

fn record_ok(m: Option(metrics.MetricsHandle)) -> Nil {
  case m {
    Some(h) -> metrics.inc_jwks_refresh_ok(h)
    None -> Nil
  }
}

fn record_err(m: Option(metrics.MetricsHandle)) -> Nil {
  case m {
    Some(h) -> metrics.inc_jwks_refresh_err(h)
    None -> Nil
  }
}

fn map_started(
  res: Result(actor.Started(Subject(JwksActorMsg)), actor.StartError),
) -> Result(JwksActorHandle, actor.StartError) {
  case res {
    Ok(started) -> Ok(JwksActorHandle(subject: started.data))
    Error(e) -> Error(e)
  }
}
