import mikoshi_kernel.{type Timestamp}

/// Computes `min(base + ttl_seconds, max_expiry)`. Returns `Error(Nil)` if `ttl_seconds <= 0`.
pub fn clamp_expiry(
  base: Timestamp,
  ttl_seconds: Int,
  max_expiry: Timestamp,
) -> Result(Timestamp, Nil) {
  case ttl_seconds > 0 {
    False -> Error(Nil)
    True ->
      case mikoshi_kernel.timestamp_add_seconds(base, ttl_seconds) {
        Ok(candidate) -> Ok(mikoshi_kernel.timestamp_min(candidate, max_expiry))
        Error(_) -> Error(Nil)
      }
  }
}

pub fn is_expired(expires_at: Timestamp, now: Timestamp) -> Bool {
  mikoshi_kernel.timestamp_is_at_or_after(now, expires_at)
}
