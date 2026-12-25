import gleam/option.{type Option}
import gleam/result
import mikoshi_contracts.{
  type ClaimMaterial, type ContractError, type ExternalLoginResult,
}
import mikoshi_kernel.{type AuthFlowId, type Subject, type Timestamp}

/// Inbound external login submission received from the authentication boundary (`yata`).
/// Separates trusted in-process submissions from signed external assertions so an
/// assertion-verifying `AuthnPort` cannot accidentally trust sibling plaintext fields.
pub type ExternalLoginSubmission {
  TrustedDirectLogin(
    subject: Subject,
    authenticated_at: Timestamp,
    amr: List(String),
    acr: Option(String),
    claim_material: ClaimMaterial,
  )
  SignedLoginAssertion(assertion: String)
}

pub type AuthnError {
  UntrustedLoginAssertion(String)
  InvalidAuthnContract(ContractError)
}

/// Dependency-injected trust boundary verifying external authentication results
/// and preserving the authentication side's `authenticated_at` (`auth_time`).
/// Implementations should remain CPU-only/non-blocking (or rely on cached JWKS),
/// and `complete_external_login` invokes `verify_login` outside the DB transaction.
pub type AuthnPort {
  AuthnPort(
    verify_login: fn(AuthFlowId, ExternalLoginSubmission, Timestamp) ->
      Result(ExternalLoginResult, AuthnError),
  )
}

/// Pass-through adapter for tests and trusted in-process wiring only.
/// Preserves `authenticated_at` verbatim and rejects `SignedLoginAssertion`.
/// Production HTTP/RPC adapters MUST inject a signature-verifying `AuthnPort`.
pub fn default_direct_authn() -> AuthnPort {
  trusted_in_process_authn()
}

pub fn trusted_in_process_authn() -> AuthnPort {
  AuthnPort(verify_login: fn(auth_flow_id, submission, _now) {
    case submission {
      TrustedDirectLogin(
        subject:,
        authenticated_at:,
        amr:,
        acr:,
        claim_material:,
      ) ->
        mikoshi_contracts.new_external_login_result(
          auth_flow_id: auth_flow_id,
          subject: subject,
          authenticated_at: authenticated_at,
          amr: amr,
          acr: acr,
          claim_material: claim_material,
        )
        |> result.map_error(InvalidAuthnContract)
      SignedLoginAssertion(_) ->
        Error(UntrustedLoginAssertion("direct_authn_rejects_signed_assertions"))
    }
  })
}
