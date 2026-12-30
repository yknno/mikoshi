import gleam/int
import gleam/option.{type Option, None, Some}

/// Computes overflow-safe exponential backoff seconds with deterministic half-jitter
/// derived from `jitter_seed`. An optional positive `retry_after_seconds` hint
/// raises the floor without ever exceeding `max_seconds`.
pub fn compute_delay_seconds(
  base_seconds base_seconds: Int,
  max_seconds max_seconds: Int,
  attempt attempt: Int,
  jitter_seed jitter_seed: Int,
  retry_after_seconds retry_after_seconds: Option(Int),
) -> Int {
  let safe_base = int.max(base_seconds, 1)
  let safe_max = int.max(max_seconds, safe_base)
  let steps = int.max(attempt - 1, 0)
  let exp = double_clamped(safe_base, safe_max, steps)
  let half = int.max(exp / 2, 1)
  let span = int.max(exp - half + 1, 1)
  let non_neg_seed = case jitter_seed < 0 {
    True ->
      case int.remainder(jitter_seed, span) {
        Ok(r) ->
          case r < 0 {
            True -> r + span
            False -> r
          }
        Error(_) -> 0
      }
    False ->
      case int.remainder(jitter_seed, span) {
        Ok(r) -> r
        Error(_) -> 0
      }
  }
  let jittered = int.min(safe_max, int.max(1, half + non_neg_seed))
  case retry_after_seconds {
    None -> jittered
    Some(hint) if hint > 0 -> int.min(safe_max, int.max(jittered, hint))
    Some(_) -> jittered
  }
}

fn double_clamped(current: Int, cap: Int, remaining_steps: Int) -> Int {
  case remaining_steps <= 0 || current >= cap {
    True -> int.min(current, cap)
    False ->
      case current > cap / 2 {
        True -> cap
        False -> double_clamped(current * 2, cap, remaining_steps - 1)
      }
  }
}
