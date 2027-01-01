import gleam/option.{type Option, None, Some}
import kukuri/port/store.{
  Conflict, NotFound as StoreNotFound, Retryable as StoreRetryable,
  StorageFailure,
}
import kukuri/usecase/types.{
  type AuthorizationRedirectErrorCode, type CookieDirectives, type UsecaseError,
  Authn, AuthorizationCodeReused, Claim, ClearFlowBrowserCookie,
  ClearSessionCookie, ClientCredentials, ClientPolicy, ClientSecretRequired,
  Consent, ConsentNotCovered, Contract, CookieDirectives, Credential,
  CryptoFailure, Flow, GraceClockSkew, GraceParameterMismatch, Grant,
  GrantClientMismatch, GrantRevoked, InactiveTokenSubject, InvalidClientSecret,
  InvalidConfig, KeepFlowBrowserCookie, KeepSessionCookie, Kernel, Keyring,
  LogoutCsrfRejected, NotFound, RedirectAccessDenied, RedirectInvalidRequest,
  RedirectInvalidScope, RedirectLoginRequired, RedirectServerError,
  RedirectTemporarilyUnavailable, Refresh, RefreshTokenExpired,
  RefreshTokenRevoked, ReplayDetected, Session, Storage, TokenClaimsUnavailable,
  UserInfo, redirect_error_code_to_string,
}
import kukuri_client
import kukuri_flow
import kukuri_grant/consent
import kukuri_grant/grant
import kukuri_keyring
import kukuri_session
import mikoshi_kernel.{type IssuerUri, type RedirectUri}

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
  InvalidToken
  InvalidGrant
  UnauthorizedClient
  InvalidScope
  InsufficientScope
  InvalidTarget
  UnsupportedGrantType
  UnsupportedResponseType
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
  UserInfoEndpoint
  RevokeEndpoint
  LogoutEndpoint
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
    InvalidToken -> "invalid_token"
    InvalidGrant -> "invalid_grant"
    UnauthorizedClient -> "unauthorized_client"
    InvalidScope -> "invalid_scope"
    InsufficientScope -> "insufficient_scope"
    InvalidTarget -> "invalid_target"
    UnsupportedGrantType -> "unsupported_grant_type"
    UnsupportedResponseType -> "unsupported_response_type"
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
  case endpoint {
    RevokeEndpoint -> map_revoke_error(error)
    LogoutEndpoint -> map_logout_error(error)
    UserInfoEndpoint -> map_userinfo_error(error)
    ParEndpoint
    | AuthorizeEndpoint
    | ConsentEndpoint
    | TokenEndpoint
    | AdminEndpoint -> map_oauth_usecase_error(error, endpoint)
  }
}

/// RFC 6750 / OIDC Core 1.0 §5.3.3 error mapping for `GET`/`POST /oauth/userinfo`.
fn map_userinfo_error(error: UsecaseError) -> MappedError {
  case error {
    UserInfo(types.InvalidAccessToken)
    | UserInfo(types.InactiveUserInfoSubject) ->
      mapped(
        InvalidToken,
        401,
        ClientError,
        False,
        "invalid or expired access token",
      )
    UserInfo(types.InsufficientUserInfoScope) ->
      mapped(
        InsufficientScope,
        403,
        ClientError,
        False,
        "openid scope is required",
      )
    UserInfo(types.UserInfoSourceUnavailable(_)) | TokenClaimsUnavailable(_) ->
      mapped(
        TemporarilyUnavailable,
        503,
        Retryable,
        True,
        "service temporarily unavailable",
      )
    InvalidConfig(_) ->
      mapped(
        ServerError,
        500,
        ConfigurationError,
        False,
        "server configuration error",
      )
    Flow(kukuri_flow.InvalidTtlSeconds(_))
    | Flow(kukuri_flow.InvalidFlowTimestamps) ->
      mapped(
        ServerError,
        500,
        ConfigurationError,
        False,
        "server configuration error",
      )
    Storage(StorageFailure(_))
    | Storage(StoreRetryable(_))
    | Storage(Conflict(_)) ->
      mapped(
        TemporarilyUnavailable,
        503,
        Retryable,
        True,
        "service temporarily unavailable",
      )
    GraceClockSkew ->
      mapped(
        TemporarilyUnavailable,
        503,
        Retryable,
        True,
        "temporary clock skew; please retry",
      )
    Storage(StoreNotFound(_))
    | Authn(_)
    | NotFound(_)
    | InvalidClientSecret(_)
    | ClientSecretRequired(_)
    | GrantClientMismatch(_, _)
    | ConsentNotCovered
    | GrantRevoked(_)
    | RefreshTokenRevoked
    | RefreshTokenExpired
    | GraceParameterMismatch
    | ReplayDetected(_, _)
    | AuthorizationCodeReused(_)
    | CryptoFailure(_)
    | Kernel(_)
    | Contract(_)
    | Keyring(_)
    | ClientPolicy(_)
    | ClientCredentials(_)
    | Session(_)
    | Consent(_)
    | Grant(_)
    | Refresh(_)
    | Claim(_)
    | Flow(_)
    | Credential(_)
    | InactiveTokenSubject
    | LogoutCsrfRejected ->
      mapped(ServerError, 500, InternalError, False, "internal server error")
  }
}

/// RFC 7009 §2.2.1 / RFC 6749 §5.2 compliant error mapping for `POST /revoke`.
/// Only emits `invalid_client` (401), `invalid_request` (400),
/// `temporarily_unavailable` (503), or `server_error` (500) — never
/// `invalid_grant`, `403`, or `404`.
fn map_revoke_error(error: UsecaseError) -> MappedError {
  case error {
    InvalidConfig(_) ->
      mapped(
        ServerError,
        500,
        ConfigurationError,
        False,
        "server configuration error",
      )
    Storage(StorageFailure(_))
    | Storage(StoreRetryable(_))
    | Storage(Conflict(_))
    | TokenClaimsUnavailable(_) ->
      mapped(
        TemporarilyUnavailable,
        503,
        Retryable,
        True,
        "service temporarily unavailable",
      )
    GraceClockSkew ->
      mapped(
        TemporarilyUnavailable,
        503,
        Retryable,
        True,
        "temporary clock skew; please retry",
      )
    NotFound("client")
    | InvalidClientSecret(_)
    | ClientSecretRequired(_)
    | Authn(_) ->
      mapped(
        InvalidClient,
        401,
        ClientError,
        False,
        "client authentication failed",
      )
    Kernel(_) | Credential(_) | GraceParameterMismatch | Consent(_) ->
      mapped(InvalidRequest, 400, ClientError, False, "invalid request")
    Flow(kukuri_flow.InvalidTtlSeconds(_))
    | Flow(kukuri_flow.InvalidFlowTimestamps) ->
      mapped(
        ServerError,
        500,
        ConfigurationError,
        False,
        "server configuration error",
      )
    Storage(StoreNotFound(_))
    | NotFound(_)
    | GrantClientMismatch(_, _)
    | ConsentNotCovered
    | GrantRevoked(_)
    | RefreshTokenRevoked
    | RefreshTokenExpired
    | ReplayDetected(_, _)
    | AuthorizationCodeReused(_)
    | CryptoFailure(_)
    | Contract(_)
    | Keyring(_)
    | ClientPolicy(_)
    | Session(_)
    | Grant(_)
    | Refresh(_)
    | Claim(_)
    | Flow(_)
    | ClientCredentials(_)
    | UserInfo(_)
    | InactiveTokenSubject
    | LogoutCsrfRejected ->
      mapped(ServerError, 500, InternalError, False, "internal server error")
  }
}

/// Dedicated error mapping for `POST /logout`.
/// Missing/malformed/wrong-secret/already-terminated cookies are absorbed as
/// `Ok(LogoutResult(ClearSessionCookie))`, so remaining errors are origin/CSRF
/// rejection (`403`), transient storage issues (`503`), or server errors (`500`).
fn map_logout_error(error: UsecaseError) -> MappedError {
  case error {
    LogoutCsrfRejected ->
      mapped(
        AccessDenied,
        403,
        ClientError,
        False,
        "invalid logout request origin",
      )
    InvalidConfig(_) ->
      mapped(
        ServerError,
        500,
        ConfigurationError,
        False,
        "server configuration error",
      )
    Storage(StorageFailure(_))
    | Storage(StoreRetryable(_))
    | Storage(Conflict(_))
    | TokenClaimsUnavailable(_) ->
      mapped(
        TemporarilyUnavailable,
        503,
        Retryable,
        True,
        "service temporarily unavailable",
      )
    GraceClockSkew ->
      mapped(
        TemporarilyUnavailable,
        503,
        Retryable,
        True,
        "temporary clock skew; please retry",
      )
    Flow(kukuri_flow.InvalidTtlSeconds(_))
    | Flow(kukuri_flow.InvalidFlowTimestamps) ->
      mapped(
        ServerError,
        500,
        ConfigurationError,
        False,
        "server configuration error",
      )
    Storage(StoreNotFound(_))
    | Authn(_)
    | NotFound(_)
    | InvalidClientSecret(_)
    | ClientSecretRequired(_)
    | GrantClientMismatch(_, _)
    | ConsentNotCovered
    | GrantRevoked(_)
    | RefreshTokenRevoked
    | RefreshTokenExpired
    | GraceParameterMismatch
    | ReplayDetected(_, _)
    | AuthorizationCodeReused(_)
    | CryptoFailure(_)
    | Kernel(_)
    | Contract(_)
    | Keyring(_)
    | ClientPolicy(_)
    | Session(_)
    | Consent(_)
    | Grant(_)
    | Refresh(_)
    | Claim(_)
    | Flow(_)
    | ClientCredentials(_)
    | UserInfo(_)
    | InactiveTokenSubject
    | Credential(_) ->
      mapped(ServerError, 500, InternalError, False, "internal server error")
  }
}

fn map_oauth_usecase_error(
  error: UsecaseError,
  endpoint: EndpointContext,
) -> MappedError {
  case error {
    LogoutCsrfRejected ->
      mapped(
        AccessDenied,
        403,
        ClientError,
        False,
        "invalid logout request origin",
      )

    InactiveTokenSubject ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        AuthorizeEndpoint | ConsentEndpoint ->
          mapped(
            LoginRequired,
            401,
            ClientError,
            False,
            "authentication required",
          )
        ParEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint
        | AdminEndpoint ->
          mapped(
            ServerError,
            500,
            InternalError,
            False,
            "internal server error",
          )
      }

    InvalidConfig(_) ->
      mapped(
        ServerError,
        500,
        ConfigurationError,
        False,
        "server configuration error",
      )

    Storage(StorageFailure(_))
    | Storage(StoreRetryable(_))
    | TokenClaimsUnavailable(_) ->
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
        ParEndpoint
        | AuthorizeEndpoint
        | ConsentEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint ->
          mapped(InvalidRequest, 400, ClientError, False, "invalid request")
      }

    Storage(Conflict(_)) ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        AdminEndpoint ->
          mapped(InvalidRequest, 409, ClientError, False, "resource conflict")
        ParEndpoint
        | AuthorizeEndpoint
        | ConsentEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint ->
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
        AdminEndpoint ->
          mapped(
            InvalidRequest,
            400,
            ClientError,
            False,
            "invalid external login submission",
          )
        ParEndpoint
        | TokenEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint ->
          mapped(
            InvalidClient,
            401,
            ClientError,
            False,
            "authentication failed",
          )
      }

    NotFound("client") ->
      case endpoint {
        AdminEndpoint ->
          mapped(InvalidRequest, 404, ClientError, False, "resource not found")
        _ -> uniform_invalid_client(endpoint)
      }

    InvalidClientSecret(_) | ClientSecretRequired(_) ->
      uniform_invalid_client(endpoint)

    NotFound("refresh_token") ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        ParEndpoint
        | AuthorizeEndpoint
        | ConsentEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint
        | AdminEndpoint ->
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
        ParEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint
        | AdminEndpoint ->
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
        ParEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint
        | AdminEndpoint ->
          mapped(InvalidRequest, 404, ClientError, False, "resource not found")
      }

    NotFound("keyring") ->
      case endpoint {
        AdminEndpoint ->
          mapped(InvalidRequest, 404, ClientError, False, "resource not found")
        ParEndpoint
        | AuthorizeEndpoint
        | ConsentEndpoint
        | TokenEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint ->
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
        ParEndpoint
        | AuthorizeEndpoint
        | ConsentEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint ->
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
        ParEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint
        | AdminEndpoint ->
          mapped(
            InvalidRequest,
            400,
            ClientError,
            False,
            "invalid consent request",
          )
      }

    Kernel(mikoshi_kernel.NegativeTimestamp(_)) ->
      mapped(ServerError, 500, InternalError, False, "internal server error")

    Kernel(_) ->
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
        ParEndpoint
        | ConsentEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint
        | AdminEndpoint ->
          mapped(InvalidRequest, 400, ClientError, False, "invalid request")
      }

    Credential(_) ->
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
        AdminEndpoint ->
          mapped(
            ServerError,
            500,
            InternalError,
            False,
            "internal server error",
          )
        ParEndpoint
        | ConsentEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint ->
          mapped(InvalidRequest, 400, ClientError, False, "invalid request")
      }

    Contract(_) ->
      mapped(ServerError, 500, InternalError, False, "internal server error")

    Keyring(err) ->
      case endpoint {
        AdminEndpoint ->
          case err {
            kukuri_keyring.KeyNotFound(_) ->
              mapped(
                InvalidRequest,
                404,
                ClientError,
                False,
                "signing key not found",
              )
            kukuri_keyring.EmptyRevocationReason
            | kukuri_keyring.InvalidRetainUntil(_, _)
            | kukuri_keyring.InsufficientRetainWindow(_, _, _) ->
              mapped(
                InvalidRequest,
                400,
                ClientError,
                False,
                "invalid keyring request",
              )
            kukuri_keyring.DuplicateKeyId(_)
            | kukuri_keyring.LastActiveSigningKeyCannotBeRemoved(_)
            | kukuri_keyring.KeyWarmupNotElapsed(_, _, _, _)
            | kukuri_keyring.InvalidKeyTransition(_, _, _) ->
              mapped(
                InvalidRequest,
                409,
                ClientError,
                False,
                "keyring operation rejected",
              )
            kukuri_keyring.EmptyKeyMaterial
            | kukuri_keyring.InvalidRsaPublicKey(_)
            | kukuri_keyring.InvalidKeyPolicySeconds(_)
            | kukuri_keyring.NoActiveSigningKey
            | kukuri_keyring.InvalidKeyTimestamps(_) ->
              mapped(
                ServerError,
                500,
                InternalError,
                False,
                "internal server error",
              )
          }
        ParEndpoint
        | AuthorizeEndpoint
        | ConsentEndpoint
        | TokenEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint ->
          mapped(
            ServerError,
            500,
            InternalError,
            False,
            "internal server error",
          )
      }

    ClientPolicy(err) ->
      case endpoint {
        AdminEndpoint ->
          case err {
            kukuri_client.SecretRotationAlreadyInProgress
            | kukuri_client.SecretRotationNotInProgress
            | kukuri_client.PreviousSecretExpired
            | kukuri_client.CannotRemoveLastSecret
            | kukuri_client.DuplicateSecretId(_)
            | kukuri_client.DuplicateSecretHash
            | kukuri_client.ClientIsNotConfidential(_) ->
              mapped(
                InvalidRequest,
                409,
                ClientError,
                False,
                "client secret state conflict",
              )
            kukuri_client.EmptyRedirectUris
            | kukuri_client.EmptyAllowedScopes
            | kukuri_client.EmptySecretId
            | kukuri_client.InvalidSecretId
            | kukuri_client.OfflineAccessNotAllowedForPublicClient
            | kukuri_client.ScopeNotAllowed(_)
            | kukuri_client.ResourceNotAllowed(_) ->
              mapped(
                InvalidRequest,
                400,
                ClientError,
                False,
                "client policy rejected the request",
              )
            kukuri_client.InvalidRotationWindow
            | kukuri_client.InvalidSecretCount(_) ->
              mapped(
                ServerError,
                500,
                InternalError,
                False,
                "internal server error",
              )
          }
        _ ->
          case err {
            kukuri_client.ScopeNotAllowed(s) ->
              case
                endpoint,
                mikoshi_kernel.scope_to_string(s) == "offline_access"
              {
                TokenEndpoint, True ->
                  mapped(
                    UnauthorizedClient,
                    400,
                    ClientError,
                    False,
                    "client policy rejected the request",
                  )
                _, _ ->
                  mapped(InvalidScope, 400, ClientError, False, "invalid scope")
              }
            kukuri_client.OfflineAccessNotAllowedForPublicClient ->
              mapped(InvalidScope, 400, ClientError, False, "invalid scope")
            kukuri_client.ResourceNotAllowed(_) ->
              mapped(
                InvalidTarget,
                400,
                ClientError,
                False,
                "invalid target resource",
              )
            kukuri_client.InvalidRotationWindow
            | kukuri_client.InvalidSecretCount(_) ->
              mapped(
                ServerError,
                500,
                InternalError,
                False,
                "internal server error",
              )
            kukuri_client.ClientIsNotConfidential(_)
            | kukuri_client.EmptyRedirectUris
            | kukuri_client.EmptyAllowedScopes
            | kukuri_client.EmptySecretId
            | kukuri_client.InvalidSecretId
            | kukuri_client.DuplicateSecretId(_)
            | kukuri_client.DuplicateSecretHash
            | kukuri_client.PreviousSecretExpired
            | kukuri_client.SecretRotationAlreadyInProgress
            | kukuri_client.SecretRotationNotInProgress
            | kukuri_client.CannotRemoveLastSecret ->
              mapped(
                UnauthorizedClient,
                400,
                ClientError,
                False,
                "client policy rejected the request",
              )
          }
      }

    ClientCredentials(err) ->
      case err {
        types.NonApiScopeNotAllowed(_) | types.NoAllowedApiScopes ->
          mapped(InvalidScope, 400, ClientError, False, "invalid scope")
        types.SelfIssuerAudienceNotAllowed(_)
        | types.NoAllowedExternalResource
        | types.AmbiguousExternalResource(_) ->
          mapped(
            InvalidTarget,
            400,
            ClientError,
            False,
            "invalid target resource",
          )
      }

    UserInfo(_) ->
      mapped(ServerError, 500, InternalError, False, "internal server error")

    Session(err) ->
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
        AdminEndpoint ->
          case err {
            kukuri_session.SessionAlreadyTerminated(_) ->
              mapped(
                InvalidRequest,
                409,
                ClientError,
                False,
                "session already terminated",
              )
            _ ->
              mapped(InvalidRequest, 400, ClientError, False, "invalid session")
          }
        ParEndpoint | RevokeEndpoint | UserInfoEndpoint | LogoutEndpoint ->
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
        ParEndpoint
        | AuthorizeEndpoint
        | ConsentEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint
        | AdminEndpoint ->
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
        ParEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint
        | AdminEndpoint ->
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
        ParEndpoint
        | ConsentEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint
        | AdminEndpoint ->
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
        RevokeEndpoint | UserInfoEndpoint | LogoutEndpoint ->
          mapped(InvalidRequest, 400, ClientError, False, "invalid request")
        ParEndpoint | AuthorizeEndpoint | TokenEndpoint | AdminEndpoint ->
          uniform_invalid_grant()
      }

    kukuri_flow.LoginCsrfMismatch
    | kukuri_flow.ConsentCookieMismatch
    | kukuri_flow.ConsentCsrfMismatch ->
      case endpoint {
        TokenEndpoint -> uniform_invalid_grant()
        ParEndpoint
        | AuthorizeEndpoint
        | ConsentEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint
        | AdminEndpoint ->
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
        AuthorizeEndpoint | ConsentEndpoint | AdminEndpoint ->
          mapped(
            InvalidRequest,
            400,
            ClientError,
            False,
            "authorization flow is expired or closed",
          )
        ParEndpoint | RevokeEndpoint | UserInfoEndpoint | LogoutEndpoint ->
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
        AdminEndpoint ->
          mapped(
            InvalidRequest,
            409,
            ClientError,
            False,
            "authorization flow state conflict",
          )
        ParEndpoint
        | AuthorizeEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint ->
          mapped(InvalidRequest, 400, ClientError, False, "invalid request")
      }

    kukuri_flow.EmptyPkceChallenge
    | kukuri_flow.InvalidPkceChallenge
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
        ParEndpoint
        | AuthorizeEndpoint
        | ConsentEndpoint
        | RevokeEndpoint
        | UserInfoEndpoint
        | LogoutEndpoint
        | AdminEndpoint ->
          mapped(
            AccessDenied,
            403,
            ClientError,
            False,
            "invalid request binding",
          )
      }

    kukuri_flow.InvalidLoginClaims(_) ->
      case endpoint {
        AdminEndpoint ->
          mapped(
            InvalidRequest,
            400,
            ClientError,
            False,
            "invalid login claims",
          )
        _ ->
          mapped(
            ServerError,
            500,
            InternalError,
            False,
            "internal server error",
          )
      }
  }
}

fn uniform_invalid_grant() -> MappedError {
  mapped(InvalidGrant, 400, ClientError, False, "invalid grant")
}

fn uniform_invalid_client(endpoint: EndpointContext) -> MappedError {
  case endpoint {
    TokenEndpoint
    | ParEndpoint
    | RevokeEndpoint
    | UserInfoEndpoint
    | LogoutEndpoint ->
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

/// Verified client redirect metadata (only constructed after `client_id` and
/// `redirect_uri` have been validated against the registered client).
pub type AuthorizationRedirectTarget {
  AuthorizationRedirectTarget(
    redirect_uri: RedirectUri,
    state: Option(String),
    issuer: IssuerUri,
  )
}

/// Browser-facing error response separating redirect-safe OAuth errors (with
/// RFC 9207 `iss`) from errors that MUST render directly without redirecting
/// (RFC 6749 §4.1.2.1).
pub type BrowserErrorResponse {
  RedirectErrorToClient(
    redirect_uri: RedirectUri,
    error: AuthorizationRedirectErrorCode,
    error_string: String,
    state: Option(String),
    issuer: IssuerUri,
    safe_description: String,
    cookies: CookieDirectives,
  )
  RenderDirectError(mapped: MappedError, cookies: CookieDirectives)
}

/// Maps a browser-endpoint `UsecaseError` into either a safe client redirect
/// (only when `verified_target` is `Some(_)` AND the error is safe to disclose
/// to the client) or a direct local error response, along with exact cookie
/// clearing directives.
pub fn map_browser_error(
  error: UsecaseError,
  verified_target: Option(AuthorizationRedirectTarget),
  had_session_cookie: Bool,
) -> BrowserErrorResponse {
  map_browser_error_for_endpoint(
    error,
    AuthorizeEndpoint,
    verified_target,
    had_session_cookie,
  )
}

/// Endpoint-aware variant of `map_browser_error` so direct error responses on
/// consent endpoints use `ConsentEndpoint` HTTP statuses and error codes.
pub fn map_browser_error_for_endpoint(
  error: UsecaseError,
  endpoint: EndpointContext,
  verified_target: Option(AuthorizationRedirectTarget),
  had_session_cookie: Bool,
) -> BrowserErrorResponse {
  let session_cookie = case
    had_session_cookie && is_invalid_session_error(error)
  {
    True -> ClearSessionCookie
    False -> KeepSessionCookie
  }
  let direct_flow_cookie = case is_terminal_browser_flow_error(error) {
    True -> ClearFlowBrowserCookie
    False -> KeepFlowBrowserCookie
  }
  let direct_response = fn() {
    RenderDirectError(
      mapped: map_usecase_error(error, endpoint),
      cookies: CookieDirectives(
        flow_cookie: direct_flow_cookie,
        session_cookie: session_cookie,
      ),
    )
  }
  case verified_target {
    None -> direct_response()
    Some(target) ->
      case browser_redirect_error_for(error) {
        None -> direct_response()
        Some(#(code, safe_description)) ->
          RedirectErrorToClient(
            redirect_uri: target.redirect_uri,
            error: code,
            error_string: redirect_error_code_to_string(code),
            state: target.state,
            issuer: target.issuer,
            safe_description: safe_description,
            cookies: CookieDirectives(
              flow_cookie: ClearFlowBrowserCookie,
              session_cookie: session_cookie,
            ),
          )
      }
  }
}

fn is_invalid_session_error(error: UsecaseError) -> Bool {
  case error {
    NotFound("session")
    | Flow(kukuri_flow.SessionNotActiveForCodeExchange)
    | Session(kukuri_session.SessionAlreadyTerminated(_))
    | Session(kukuri_session.SessionExpiredIdle)
    | Session(kukuri_session.SessionExpiredAbsolute) -> True
    Session(kukuri_session.EmptyOidcSid)
    | Session(kukuri_session.OidcSidMatchesCookieHash)
    | Session(kukuri_session.EmptyAmrValue)
    | Session(kukuri_session.EmptyAcrValue)
    | Session(kukuri_session.InvalidAuthenticationTime)
    | Session(kukuri_session.InvalidTimeoutConfig(_, _))
    | Session(kukuri_session.LastSeenBeforeCreated)
    | Session(kukuri_session.TerminatedBeforeCreated) -> False
    _ -> False
  }
}

pub fn is_terminal_browser_flow_error(error: UsecaseError) -> Bool {
  case error {
    ConsentNotCovered
    | NotFound("session")
    | Session(kukuri_session.SessionAlreadyTerminated(_))
    | Session(kukuri_session.SessionExpiredIdle)
    | Session(kukuri_session.SessionExpiredAbsolute)
    | Flow(kukuri_flow.FlowIsExpired)
    | Flow(kukuri_flow.FlowAlreadyTerminated)
    | Flow(kukuri_flow.InvalidVerifier)
    | Flow(kukuri_flow.VerifierExpired)
    | Flow(kukuri_flow.SessionNotActiveForCodeExchange) -> True
    _ -> False
  }
}

/// Returns `Some(#(code, description))` only for errors safe to return to a
/// verified `redirect_uri`; returns `None` for caller-binding, client-auth,
/// CSRF, redirect-URI, and state-mismatch errors that must render locally.
fn browser_redirect_error_for(
  error: UsecaseError,
) -> Option(#(AuthorizationRedirectErrorCode, String)) {
  case error {
    ConsentNotCovered ->
      Some(#(
        RedirectAccessDenied,
        "consent does not cover the requested permissions",
      ))
    Flow(kukuri_flow.SessionNotActiveForCodeExchange) | NotFound("session") ->
      Some(#(RedirectLoginRequired, "authentication required"))
    Session(kukuri_session.SessionAlreadyTerminated(_))
    | Session(kukuri_session.SessionExpiredIdle)
    | Session(kukuri_session.SessionExpiredAbsolute) ->
      Some(#(RedirectLoginRequired, "session is no longer active"))
    Session(kukuri_session.EmptyOidcSid)
    | Session(kukuri_session.OidcSidMatchesCookieHash)
    | Session(kukuri_session.EmptyAmrValue)
    | Session(kukuri_session.EmptyAcrValue)
    | Session(kukuri_session.InvalidAuthenticationTime)
    | Session(kukuri_session.InvalidTimeoutConfig(_, _))
    | Session(kukuri_session.LastSeenBeforeCreated)
    | Session(kukuri_session.TerminatedBeforeCreated)
    | NotFound("session_cookie") ->
      Some(#(RedirectServerError, "internal server error"))
    Flow(kukuri_flow.ScopePolicyRejected(_))
    | Flow(kukuri_flow.EmptyScope)
    | Flow(kukuri_flow.OfflineAccessRequiresPrimaryScope)
    | Grant(grant.EmptyScope)
    | Grant(grant.OfflineAccessRequiresPrimaryScope)
    | Grant(grant.InvalidScopeResourceBinding)
    | Consent(consent.EmptyScope)
    | Consent(consent.OfflineAccessRequiresPrimaryScope)
    | Consent(consent.InvalidScopeResourceBinding)
    | Kernel(mikoshi_kernel.InvalidScope(_)) ->
      Some(#(RedirectInvalidScope, "invalid scope"))
    Flow(kukuri_flow.FlowIsExpired) | Flow(kukuri_flow.FlowAlreadyTerminated) ->
      Some(#(RedirectInvalidRequest, "authorization flow is expired or closed"))
    Flow(kukuri_flow.ResourcePolicyRejected(_))
    | Flow(kukuri_flow.ResourceRequiresApiScope)
    | Flow(kukuri_flow.EmptyPkceChallenge)
    | Flow(kukuri_flow.InvalidPkceChallenge)
    | Flow(kukuri_flow.EmptyNonce)
    | Grant(grant.ResourceRequiresApiScope)
    | Grant(grant.ResourceNotGranted(_))
    | Grant(grant.AmbiguousAudience(_))
    | Consent(consent.ResourceRequiresApiScope)
    | Kernel(mikoshi_kernel.InvalidResourceUri(_)) ->
      Some(#(RedirectInvalidRequest, "invalid request"))
    Storage(StoreRetryable(_))
    | Storage(StorageFailure(_))
    | TokenClaimsUnavailable(_) ->
      Some(#(RedirectTemporarilyUnavailable, "service temporarily unavailable"))
    Storage(Conflict(_)) ->
      Some(#(RedirectTemporarilyUnavailable, "request conflicted; please retry"))
    GraceClockSkew ->
      Some(#(
        RedirectTemporarilyUnavailable,
        "temporary clock skew; please retry",
      ))
    InvalidConfig(_)
    | CryptoFailure(_)
    | Claim(_)
    | Contract(_)
    | Keyring(_)
    | Storage(StoreNotFound(_))
    | Kernel(mikoshi_kernel.InvalidIssuerUri(_))
    | Kernel(mikoshi_kernel.InvalidBackChannelLogoutUri(_))
    | Kernel(mikoshi_kernel.NegativeTimestamp(_))
    | Kernel(mikoshi_kernel.InvalidTokenHashLength(_, _))
    | Kernel(mikoshi_kernel.InvalidTokenHashHex) ->
      Some(#(RedirectServerError, "internal server error"))
    // Untrusted caller, client verification, redirect binding, CSRF, and
    // flow-state mismatch errors MUST render directly without redirecting.
    NotFound("client")
    | NotFound("auth_flow")
    | NotFound(_)
    | InvalidClientSecret(_)
    | ClientSecretRequired(_)
    | LogoutCsrfRejected
    | GrantClientMismatch(_, _)
    | GrantRevoked(_)
    | RefreshTokenRevoked
    | RefreshTokenExpired
    | GraceParameterMismatch
    | ReplayDetected(_, _)
    | AuthorizationCodeReused(_)
    | ClientPolicy(_)
    | ClientCredentials(_)
    | UserInfo(_)
    | InactiveTokenSubject
    | Refresh(_)
    | Grant(grant.GrantAlreadyRevoked(_))
    | Grant(grant.GrantIsRevoked(_))
    | Grant(grant.EmptyGrantSid)
    | Grant(grant.EmptyGrantAmr)
    | Grant(grant.EmptyGrantAcr)
    | Grant(grant.InvalidGrantTimestamps)
    | Consent(consent.InvalidConsentTimestamp)
    | Credential(_)
    | Authn(_)
    | Kernel(mikoshi_kernel.InvalidRedirectUri(_))
    | Kernel(mikoshi_kernel.EmptyIdentifier(_))
    | Flow(kukuri_flow.RedirectUriNotAllowed(_))
    | Flow(kukuri_flow.InvalidRequestUri)
    | Flow(kukuri_flow.ClientMismatch(_, _))
    | Flow(kukuri_flow.ParRequiredForConfidentialClient(_))
    | Flow(kukuri_flow.LoginCsrfMismatch)
    | Flow(kukuri_flow.ConsentCookieMismatch)
    | Flow(kukuri_flow.ConsentCsrfMismatch)
    | Flow(kukuri_flow.AuthFlowIdMismatch(_, _))
    | Flow(kukuri_flow.SessionIdMismatch(_, _))
    | Flow(kukuri_flow.SubjectMismatch(_, _))
    | Flow(kukuri_flow.InvalidVerifier)
    | Flow(kukuri_flow.VerifierExpired)
    | Flow(kukuri_flow.AuthorizationCodeAlreadyIssued)
    | Flow(kukuri_flow.AuthorizationCodeExpired)
    | Flow(kukuri_flow.InvalidAuthorizationCode)
    | Flow(kukuri_flow.InvalidPkceVerifier)
    | Flow(kukuri_flow.InvalidFlowState(_, _))
    | Flow(kukuri_flow.InvalidTtlSeconds(_))
    | Flow(kukuri_flow.InvalidFlowTimestamps)
    | Flow(kukuri_flow.InvalidLoginClaims(_))
    | Flow(kukuri_flow.InvalidAuthenticationTime)
    | Flow(kukuri_flow.FutureAuthenticationTime(_, _)) -> None
  }
}
