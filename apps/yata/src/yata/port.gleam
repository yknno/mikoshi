import gleam/bit_array
import gleam/crypto
import gleam/option.{type Option}
import gleam/result
import gleam/time/timestamp
import mikoshi_contracts.{
  type AuthCeremonySpec, type ClaimMaterial, type LoginResolution,
  type VerifiedExternalIdentity,
}
import mikoshi_kernel.{type Subject, type Timestamp}
import mikoshi_kernel/credential.{
  type FlowBrowserCookie, type LoginVerifier, type OnboardingTicket,
}
import yata_authn/attempt

/// Google OIDC endpoint configuration.
/// Defaults strictly to Google's production HTTPS endpoints. Overriding endpoints
/// is permitted ONLY via programmatic Gleam constructor arguments (for Mock Google
/// tests) — NEVER via environment variables.
pub type GoogleProviderEndpoints {
  GoogleProviderEndpoints(
    authorization_url: String,
    token_url: String,
    jwks_url: String,
    verify_tls: Bool,
    timeout_ms: Int,
  )
}

pub fn default_google_endpoints() -> GoogleProviderEndpoints {
  GoogleProviderEndpoints(
    authorization_url: "https://accounts.google.com/o/oauth2/v2/auth",
    token_url: "https://oauth2.googleapis.com/token",
    jwks_url: "https://www.googleapis.com/oauth2/v3/certs",
    verify_tls: True,
    timeout_ms: 5000,
  )
}

pub type YataConfig {
  YataConfig(
    issuer_origin: String,
    base_path: String,
    google_client_id: String,
    google_client_secret: String,
    callback_url: String,
    portal_authorize_url: String,
    endpoints: GoogleProviderEndpoints,
  )
}

pub type OnboardingInspectError {
  OnboardingTicketInvalid
  OnboardingTicketUnavailable(String)
}

pub type OnboardingInspectorPort {
  OnboardingInspectorPort(
    inspect: fn(OnboardingTicket) ->
      Result(AuthCeremonySpec, OnboardingInspectError),
  )
}

pub type AccountResolverPort {
  AccountResolverPort(
    resolve: fn(VerifiedExternalIdentity, Option(OnboardingTicket)) ->
      Result(LoginResolution, String),
  )
}

pub type FlowExtensionInfo {
  FlowExtensionInfo(expires_at: Timestamp, remaining_seconds: Int)
}

pub type CompletedExternalAuth {
  CompletedExternalAuth(
    subject: Subject,
    authenticated_at: Timestamp,
    amr: List(String),
    acr: Option(String),
    claim_material: ClaimMaterial,
  )
}

pub type FlowOpError {
  FlowExpiredOrClosed
  FlowCsrfRejected
  FlowOpFailed(String)
}

pub type LoginFlowPort {
  LoginFlowPort(
    extend_login: fn(FlowBrowserCookie) ->
      Result(FlowExtensionInfo, FlowOpError),
    complete_login: fn(FlowBrowserCookie, CompletedExternalAuth) ->
      Result(LoginVerifier, FlowOpError),
    cancel_login: fn(FlowBrowserCookie) -> Result(String, FlowOpError),
  )
}

pub type ClockPort {
  ClockPort(now: fn() -> Timestamp)
}

pub fn system_clock() -> ClockPort {
  ClockPort(now: fn() {
    let #(sec, _ns) =
      timestamp.system_time() |> timestamp.to_unix_seconds_and_nanoseconds
    let assert Ok(ts) = mikoshi_kernel.timestamp_from_unix_seconds(sec)
    ts
  })
}

pub fn fixed_clock(ts: Timestamp) -> ClockPort {
  ClockPort(now: fn() { ts })
}

pub fn default_attempt_crypto() -> attempt.AttemptCrypto {
  attempt.AttemptCrypto(
    sha256: fn(bytes) { crypto.hash(crypto.Sha256, bytes) },
    hmac_sha256: fn(key, msg) { crypto.hmac(msg, crypto.Sha256, key) },
    base64url_encode: fn(bytes) { bit_array.base64_url_encode(bytes, False) },
    hash_equal: fn(a, b) {
      crypto.secure_compare(
        mikoshi_kernel.token_hash_to_bytes(a),
        mikoshi_kernel.token_hash_to_bytes(b),
      )
    },
  )
}

pub fn random_token_secret() -> String {
  crypto.strong_random_bytes(32)
  |> bit_array.base64_url_encode(False)
}

pub fn random_attempt_id() -> String {
  let suffix =
    crypto.strong_random_bytes(16)
    |> bit_array.base16_encode
    |> lower_ascii
  "att_" <> suffix
}

fn lower_ascii(s: String) -> String {
  lower_bits(<<s:utf8>>, <<>>)
}

fn lower_bits(in: BitArray, acc: BitArray) -> String {
  case in {
    <<>> -> bit_array.to_string(acc) |> result.unwrap("")
    <<b, rest:bits>> if b >= 0x41 && b <= 0x5A -> {
      let lo = b + 32
      lower_bits(rest, <<acc:bits, lo>>)
    }
    <<b, rest:bits>> -> lower_bits(rest, <<acc:bits, b>>)
    _ -> bit_array.to_string(acc) |> result.unwrap("")
  }
}
