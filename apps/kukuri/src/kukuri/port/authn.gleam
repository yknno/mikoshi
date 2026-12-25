import gleam/option.{type Option}
import gleam/result
import mikoshi_contracts.{
  type ClaimMaterial, type ContractError, type ExternalLoginResult,
}
import mikoshi_kernel.{type AuthFlowId, type Subject, type Timestamp}

/// Inbound external login submission received from the authentication boundary (`yata`).
pub type ExternalLoginSubmission {
  ExternalLoginSubmission(
    subject: Subject,
    authenticated_at: Timestamp,
    amr: List(String),
    acr: Option(String),
    claim_material: ClaimMaterial,
    assertion: Option(String),
  )
}

pub type AuthnError {
  UntrustedLoginAssertion(String)
  InvalidAuthnContract(ContractError)
}

/// Dependency-injected trust boundary verifying external authentication results
/// and preserving the authentication side's `authenticated_at` (`auth_time`).
pub type AuthnPort {
  AuthnPort(
    verify_login: fn(AuthFlowId, ExternalLoginSubmission, Timestamp) ->
      Result(ExternalLoginResult, AuthnError),
  )
}

/// Default pass-through adapter for tests and trusted in-process wiring.
/// Preserves `submission.authenticated_at` verbatim without overwriting with `now`.
pub fn default_direct_authn() -> AuthnPort {
  AuthnPort(verify_login: fn(auth_flow_id, submission, _now) {
    mikoshi_contracts.new_external_login_result(
      auth_flow_id: auth_flow_id,
      subject: submission.subject,
      authenticated_at: submission.authenticated_at,
      amr: submission.amr,
      acr: submission.acr,
      claim_material: submission.claim_material,
    )
    |> result.map_error(InvalidAuthnContract)
  })
}
