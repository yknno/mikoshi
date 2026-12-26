import kukuri/port/store.{
  Conflict, NotFound as StoreNotFound, Retryable as StoreRetryable,
  StorageFailure,
}
import kukuri/usecase/types.{
  type UsecaseError, Authn, AuthorizationCodeReused, Claim, ClientPolicy,
  ClientSecretRequired, Consent, ConsentNotCovered, Contract, Credential,
  CryptoFailure, Flow, GraceClockSkew, GraceParameterMismatch, Grant,
  GrantClientMismatch, GrantRevoked, InvalidClientSecret, InvalidConfig, Kernel,
  Keyring, NotFound, Refresh, RefreshTokenExpired, RefreshTokenRevoked,
  ReplayDetected, Session, Storage,
}
import kukuri_flow
import kukuri_grant/grant

pub type ErrorCategory {
  Retryable
  ClientError
  ConfigurationError
  InternalError
}

pub type OAuthErrorCode {
  InvalidRequest
  InvalidRequestUri
  InvalidClient
  InvalidGrant
  UnauthorizedClient
  InvalidScope
  InvalidTarget
  AccessDenied
  LoginRequired
  ServerError
  TemporarilyUnavailable
}

pub type EndpointContext {
  ParEndpoint
  AuthorizeEndpoint
  ConsentEndpoint
  TokenEndpoint
  AdminEndpoint
}

pub type MappedError {
  MappedError(
    oauth_code: OAuthErrorCode,
    oauth_code_string: String,
    http_status: Int,
    category: ErrorCategory,
    retryable: Bool,
    safe_description: String,
  )
}

pub fn oauth_code_to_string(code: OAuthErrorCode) -> String {
  case code {
    InvalidRequest -> "invalid_request"
    InvalidRequestUri -> "invalid_request_uri"
    InvalidClient -> "invalid_client"
    InvalidGrant -> "invalid_grant"
    UnauthorizedClient -> "unauthorized_client"
    InvalidScope -> "invalid_scope"
    InvalidTarget -> "invalid_target"
    AccessDenied -> "access_denied"
    LoginRequired -> "login_required"
    ServerError -> "server_error"
    TemporarilyUnavailable -> "temporarily_unavailable"
  }
}

/// Maps any `UsecaseError` to an OAuth/OIDC error code, HTTP status, retryability
/// classification, and safe public description (R-60).
/// Exhaustive over `UsecaseError` (no top-level catch-all) so adding new errors
/// forces an explicit mapping decision.
pub fn map_usecase_error(
  error: UsecaseError,
  endpoint: EndpointContext,
) -> MappedError {
  case error {
    InvalidConfig(_) ->
      mapped(
        ServerError,
        500,
        ConfigurationError,
        False,
        "server configuration error",
      )

    Storage(StorageFailure(_)) | Storage(StoreRetryable(_)) ->
      mapped(
        TemporarilyUnavailable,
        503,
        Retryable,
        True,
        "service temporarily unavailable",
      )

    Storage(StoreNotFound(_)) ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        AdminEndpoint ->
          mapped(InvalidRequest, 404, ClientError, False, "resource not found")
        ParEndpoint | AuthorizeEndpoint | ConsentEndpoint ->
          mapped(InvalidRequest, 400, ClientError, False, "invalid request")
      }

    Storage(Conflict(_)) ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        AdminEndpoint ->
          mapped(InvalidRequest, 409, ClientError, False, "resource conflict")
        ParEndpoint | AuthorizeEndpoint | ConsentEndpoint ->
          mapped(
            TemporarilyUnavailable,
            503,
            Retryable,
            True,
            "request conflicted; please retry",
          )
      }

    CryptoFailure(_) ->
      mapped(ServerError, 500, InternalError, False, "internal server error")

    Authn(_) ->
      case endpoint {
        AuthorizeEndpoint | ConsentEndpoint ->
          mapped(AccessDenied, 401, ClientError, False, "authentication failed")
        ParEndpoint | TokenEndpoint | AdminEndpoint ->
          mapped(
            InvalidClient,
            401,
            ClientError,
            False,
            "authentication failed",
          )
      }

    NotFound("client") | InvalidClientSecret(_) | ClientSecretRequired(_) ->
      uniform_invalid_client(endpoint)

    NotFound("refresh_token") ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        ParEndpoint | AuthorizeEndpoint | ConsentEndpoint | AdminEndpoint ->
          mapped(InvalidRequest, 404, ClientError, False, "resource not found")
      }

    NotFound("auth_flow") ->
      case endpoint {
        AuthorizeEndpoint ->
          mapped(
            InvalidRequestUri,
            400,
            ClientError,
            False,
            "invalid request_uri",
          )
        TokenEndpoint -> uniform_invalid_grant()
        ConsentEndpoint ->
          mapped(AccessDenied, 403, ClientError, False, "invalid consent flow")
        ParEndpoint | AdminEndpoint ->
          mapped(InvalidRequest, 404, ClientError, False, "resource not found")
      }

    NotFound("session") | NotFound("session_cookie") ->
      case endpoint {
        AuthorizeEndpoint | ConsentEndpoint ->
          mapped(
            LoginRequired,
            401,
            ClientError,
            False,
            "authentication required",
          )
        TokenEndpoint -> uniform_invalid_grant()
        ParEndpoint | AdminEndpoint ->
          mapped(InvalidRequest, 404, ClientError, False, "resource not found")
      }

    NotFound("keyring") ->
      case endpoint {
        AdminEndpoint ->
          mapped(InvalidRequest, 404, ClientError, False, "resource not found")
        ParEndpoint | AuthorizeEndpoint | ConsentEndpoint | TokenEndpoint ->
          mapped(
            ServerError,
            500,
            InternalError,
            False,
            "internal server error",
          )
      }

    NotFound("private_key") | NotFound("refresh_token_successor") ->
      mapped(ServerError, 500, InternalError, False, "internal server error")

    NotFound(_) ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        AdminEndpoint ->
          mapped(InvalidRequest, 404, ClientError, False, "resource not found")
        ParEndpoint | AuthorizeEndpoint | ConsentEndpoint ->
          mapped(InvalidRequest, 400, ClientError, False, "invalid request")
      }

    GrantClientMismatch(_, _)
    | GrantRevoked(_)
    | RefreshTokenRevoked
    | RefreshTokenExpired
    | ReplayDetected(_, _)
    | AuthorizationCodeReused(_) -> uniform_invalid_grant()

    GraceParameterMismatch ->
      mapped(
        InvalidRequest,
        400,
        ClientError,
        False,
        "refresh parameters do not match initial request",
      )

    GraceClockSkew ->
      mapped(
        TemporarilyUnavailable,
        503,
        Retryable,
        True,
        "temporary clock skew; please retry",
      )

    ConsentNotCovered ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        AuthorizeEndpoint | ConsentEndpoint ->
          mapped(
            AccessDenied,
            403,
            ClientError,
            False,
            "consent does not cover the requested permissions",
          )
        ParEndpoint | AdminEndpoint ->
          mapped(
            InvalidRequest,
            400,
            ClientError,
            False,
            "invalid consent request",
          )
      }

    Kernel(_) | Credential(_) ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        AuthorizeEndpoint ->
          mapped(
            InvalidRequestUri,
            400,
            ClientError,
            False,
            "invalid authorization request",
          )
        ParEndpoint | ConsentEndpoint | AdminEndpoint ->
          mapped(InvalidRequest, 400, ClientError, False, "invalid request")
      }

    Contract(_) ->
      mapped(ServerError, 500, InternalError, False, "internal server error")

    Keyring(_) ->
      case endpoint {
        AdminEndpoint ->
          mapped(
            InvalidRequest,
            409,
            ClientError,
            False,
            "keyring operation rejected",
          )
        ParEndpoint | AuthorizeEndpoint | ConsentEndpoint | TokenEndpoint ->
          mapped(
            ServerError,
            500,
            InternalError,
            False,
            "internal server error",
          )
      }

    ClientPolicy(_) ->
      mapped(
        UnauthorizedClient,
        400,
        ClientError,
        False,
        "client policy rejected the request",
      )

    Session(_) ->
      case endpoint {
        AuthorizeEndpoint | ConsentEndpoint ->
          mapped(
            LoginRequired,
            401,
            ClientError,
            False,
            "session is no longer active",
          )
        TokenEndpoint -> uniform_invalid_grant()
        ParEndpoint | AdminEndpoint ->
          mapped(InvalidRequest, 400, ClientError, False, "invalid session")
      }

    Consent(_) ->
      mapped(InvalidRequest, 400, ClientError, False, "invalid consent request")

    Grant(err) -> map_grant_error(err)

    Refresh(_) -> uniform_invalid_grant()

    Claim(_) ->
      mapped(ServerError, 500, InternalError, False, "internal server error")

    Flow(err) -> map_flow_error(err, endpoint)
  }
}

fn map_grant_error(err: grant.GrantError) -> MappedError {
  case err {
    grant.EmptyScope
    | grant.OfflineAccessRequiresPrimaryScope
    | grant.InvalidScopeResourceBinding ->
      mapped(InvalidScope, 400, ClientError, False, "invalid scope")
    grant.ResourceRequiresApiScope
    | grant.ResourceNotGranted(_)
    | grant.AmbiguousAudience(_) ->
      mapped(InvalidTarget, 400, ClientError, False, "invalid target resource")
    grant.GrantAlreadyRevoked(_) | grant.GrantIsRevoked(_) ->
      uniform_invalid_grant()
    grant.EmptyGrantSid
    | grant.EmptyGrantAmr
    | grant.EmptyGrantAcr
    | grant.InvalidGrantTimestamps ->
      mapped(ServerError, 500, InternalError, False, "internal server error")
  }
}

fn map_flow_error(
  err: kukuri_flow.FlowError,
  endpoint: EndpointContext,
) -> MappedError {
  case err {
    kukuri_flow.InvalidRequestUri ->
      mapped(
        InvalidRequestUri,
        400,
        ClientError,
        False,
        "invalid or expired request_uri",
      )

    kukuri_flow.ScopePolicyRejected(_)
    | kukuri_flow.EmptyScope
    | kukuri_flow.OfflineAccessRequiresPrimaryScope ->
      mapped(InvalidScope, 400, ClientError, False, "invalid scope")

    kukuri_flow.ResourcePolicyRejected(_)
    | kukuri_flow.ResourceRequiresApiScope ->
      mapped(InvalidTarget, 400, ClientError, False, "invalid target resource")

    kukuri_flow.ParRequiredForConfidentialClient(_) ->
      mapped(
        InvalidRequest,
        400,
        ClientError,
        False,
        "pushed authorization request is required",
      )

    kukuri_flow.RedirectUriNotAllowed(_) ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        ParEndpoint | AuthorizeEndpoint | ConsentEndpoint | AdminEndpoint ->
          mapped(
            InvalidRequest,
            400,
            ClientError,
            False,
            "invalid redirect_uri",
          )
      }

    kukuri_flow.InvalidAuthorizationCode
    | kukuri_flow.AuthorizationCodeExpired
    | kukuri_flow.InvalidPkceVerifier -> uniform_invalid_grant()

    kukuri_flow.SessionNotActiveForCodeExchange ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        AuthorizeEndpoint | ConsentEndpoint ->
          mapped(
            LoginRequired,
            401,
            ClientError,
            False,
            "session is no longer active",
          )
        ParEndpoint | AdminEndpoint ->
          mapped(InvalidRequest, 400, ClientError, False, "invalid session")
      }

    kukuri_flow.ClientMismatch(_, _) ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        AuthorizeEndpoint ->
          mapped(
            InvalidRequestUri,
            400,
            ClientError,
            False,
            "invalid or expired request_uri",
          )
        ParEndpoint | ConsentEndpoint | AdminEndpoint ->
          mapped(InvalidRequest, 400, ClientError, False, "invalid request")
      }

    kukuri_flow.AuthorizationCodeAlreadyIssued ->
      case endpoint {
        ConsentEndpoint ->
          mapped(
            InvalidRequest,
            409,
            ClientError,
            False,
            "authorization code already issued for this request",
          )
        ParEndpoint | AuthorizeEndpoint | TokenEndpoint | AdminEndpoint ->
          uniform_invalid_grant()
      }

    kukuri_flow.LoginCsrfMismatch
    | kukuri_flow.ConsentCookieMismatch
    | kukuri_flow.ConsentCsrfMismatch ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        ParEndpoint | AuthorizeEndpoint | ConsentEndpoint | AdminEndpoint ->
          mapped(
            AccessDenied,
            403,
            ClientError,
            False,
            "invalid request binding",
          )
      }

    kukuri_flow.VerifierExpired
    | kukuri_flow.InvalidVerifier
    | kukuri_flow.FlowIsExpired
    | kukuri_flow.FlowAlreadyTerminated ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        AuthorizeEndpoint | ConsentEndpoint ->
          mapped(
            InvalidRequest,
            400,
            ClientError,
            False,
            "authorization flow is expired or closed",
          )
        ParEndpoint | AdminEndpoint ->
          mapped(InvalidRequest, 400, ClientError, False, "invalid request")
      }

    kukuri_flow.InvalidFlowState(_, _) ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        ConsentEndpoint ->
          mapped(
            InvalidRequest,
            409,
            ClientError,
            False,
            "authorization flow state changed; reload to continue",
          )
        ParEndpoint | AuthorizeEndpoint | AdminEndpoint ->
          mapped(InvalidRequest, 400, ClientError, False, "invalid request")
      }

    kukuri_flow.EmptyPkceChallenge
    | kukuri_flow.EmptyNonce
    | kukuri_flow.InvalidAuthenticationTime
    | kukuri_flow.FutureAuthenticationTime(_, _) ->
      mapped(InvalidRequest, 400, ClientError, False, "invalid request")

    kukuri_flow.InvalidTtlSeconds(_) | kukuri_flow.InvalidFlowTimestamps ->
      mapped(
        ServerError,
        500,
        ConfigurationError,
        False,
        "server configuration error",
      )

    kukuri_flow.AuthFlowIdMismatch(_, _)
    | kukuri_flow.SessionIdMismatch(_, _)
    | kukuri_flow.SubjectMismatch(_, _) ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        ParEndpoint | AuthorizeEndpoint | ConsentEndpoint | AdminEndpoint ->
          mapped(
            AccessDenied,
            403,
            ClientError,
            False,
            "invalid request binding",
          )
      }

    kukuri_flow.InvalidLoginClaims(_) ->
      mapped(ServerError, 500, InternalError, False, "internal server error")
  }
}

fn uniform_invalid_grant() -> MappedError {
  mapped(InvalidGrant, 400, ClientError, False, "invalid grant")
}

fn uniform_invalid_client(endpoint: EndpointContext) -> MappedError {
  case endpoint {
    TokenEndpoint | ParEndpoint ->
      mapped(
        InvalidClient,
        401,
        ClientError,
        False,
        "client authentication failed",
      )
    AuthorizeEndpoint | ConsentEndpoint | AdminEndpoint ->
      mapped(InvalidClient, 400, ClientError, False, "invalid client")
  }
}

fn mapped(
  code: OAuthErrorCode,
  http_status: Int,
  category: ErrorCategory,
  retryable: Bool,
  safe_description: String,
) -> MappedError {
  MappedError(
    oauth_code: code,
    oauth_code_string: oauth_code_to_string(code),
    http_status: http_status,
    category: category,
    retryable: retryable,
    safe_description: safe_description,
  )
}
