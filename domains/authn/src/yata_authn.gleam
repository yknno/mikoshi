//// Pure external authentication domain (`yata_authn`).
////
//// Holds deterministic OIDC login-attempt state transitions, domain-separated
//// cryptographic derivation specifications, Google ID Token validation, and
//// JWKS cache policy with zero I/O, zero Erlang FFI, and zero organization or
//// account-lifecycle knowledge.

pub const google_provider = "google"
