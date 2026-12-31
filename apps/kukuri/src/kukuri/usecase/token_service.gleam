import gleam/bit_array
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import kukuri/port/id_token_claims
import kukuri/port/store.{type Repositories}
import kukuri/usecase/types.{
  type ClientCredentialsTokenResponse, type Deps, type TokenResponse,
  type UsecaseError, ClientCredentialsTokenResponse, TokenResponse,
}
import kukuri_client
import kukuri_flow
import kukuri_grant/claims
import kukuri_grant/consent
import kukuri_grant/grant.{type Grant}
import kukuri_grant/refresh.{type RefreshTokenRecord}
import kukuri_keyring
import kukuri_session
import mikoshi_contracts
import mikoshi_kernel.{
  type AuthFlowId, type ClientId, type GrantId, type KeyId, type RedirectUri,
  type RefreshTokenId, type ResourceUri, type Scope, type Timestamp,
  type TokenHash,
}
import mikoshi_kernel/credential.{type RefreshToken}

type SigningKeyRef {
  SigningKeyRef(
    id: KeyId,
    public_key: kukuri_keyring.PublicKeyJwk,
    wrapped_private_key: BitArray,
  )
}

type PrecomputedCodeExchange {
  PrecomputedCodeExchange(
    flow_id: AuthFlowId,
    code_hash: TokenHash,
    grant_id: GrantId,
    access_jti: String,
    id_jti: String,
    rt_secret: String,
    rt_id: RefreshTokenId,
    rt_hash: TokenHash,
  )
}

type CodeExchangeSnapshot {
  CodeSnapReuse
  CodeSnapReady(
    now: Timestamp,
    client: kukuri_client.Client,
    flow: kukuri_flow.AuthFlow,
    session_opt: Option(kukuri_session.Session),
    consent_opt: Option(consent.Consent),
  )
}

type SignedCodeExchange {
  SignedCodeExchange(
    snap_now: Timestamp,
    clamped_auth_time: Timestamp,
    verified_challenge: kukuri_flow.PkceChallenge,
    pkce_matched: Bool,
    signed_oidc_sid: kukuri_session.OidcSid,
    signed_kid: KeyId,
    signed_aud: ResourceUri,
    signed_access_scopes: List(Scope),
    access_token: String,
    id_token: Option(String),
  )
}

type PrecomputedNextRefresh {
  PrecomputedNextRefresh(
    rotation_salt: BitArray,
    next_secret_res: Result(String, String),
    next_rt_hash_res: Result(TokenHash, String),
  )
}

type EvaluatedRefresh {
  EvaluatedRefresh(
    client: kukuri_client.Client,
    grant: Grant,
    grant_tokens: List(RefreshTokenRecord),
    record: RefreshTokenRecord,
    issuer_resource: ResourceUri,
    effective_resources: List(ResourceUri),
    effective_scopes: List(Scope),
    successor_opt: Option(RefreshTokenRecord),
    outcome: refresh.PresentationOutcome,
  )
}

type RefreshSnapshot {
  RefreshSnapCompromised
  RefreshSnapGrace(
    now: Timestamp,
    grant: Grant,
    aud: ResourceUri,
    access_scopes: List(Scope),
    rotation_salt: BitArray,
    successor: RefreshTokenRecord,
    signing_key: SigningKeyRef,
  )
  RefreshSnapRotate(
    now: Timestamp,
    grant: Grant,
    aud: ResourceUri,
    access_scopes: List(Scope),
    signing_key: SigningKeyRef,
  )
}

type RefreshPlan {
  RefreshPlanGrace(
    signed_kid: KeyId,
    signed_aud: ResourceUri,
    signed_access_scopes: List(Scope),
    derived_succ_id: RefreshTokenId,
    derived_succ_rt: RefreshToken,
    access_token: String,
  )
  RefreshPlanRotate(
    signed_kid: KeyId,
    signed_aud: ResourceUri,
    signed_access_scopes: List(Scope),
    next_rt_cred: RefreshToken,
    next_rt_hash: TokenHash,
    access_token: String,
  )
}

type RefreshTxSuccess {
  IssuedTokens(TokenResponse)
  ReplayNeedsPostTxDerivation(
    access_token: String,
    aud: ResourceUri,
    gid: GrantId,
    rt_id: RefreshTokenId,
    rotation_salt: BitArray,
    succ_id: RefreshTokenId,
    succ_expected_hash: TokenHash,
  )
}

fn retry_once_on_signing_key_change(
  op: fn() -> Result(TokenResponse, UsecaseError),
) -> Result(TokenResponse, UsecaseError) {
  case op() {
    Error(types.Storage(store.Retryable("signing_key_changed_during_exchange"))) ->
      op()
    other -> other
  }
}

/// Exchanges a one-time authorization code for tokens using a 3-phase flow so
/// NO hashing, PKCE SHA-256, RNG, key unwrap, or 2048-bit RSA signing ever runs
/// while holding a database transaction or row lock:
/// 1. Phase 0 (pre-tx): pre-hash client secret & code; only generate IDs/JTIs/RT secret when code parses.
/// 2. Phase 1 (`with_read_tx`): consistent snapshot read in strict DAG order (Client -> Flow -> Session -> Consent).
/// 3. Phase 2a (no tx): PKCE S256 verify, policy/consent/audience checks.
/// 4. Phase 2b (`with_read_tx`): fetch active signing key only after request validation succeeds.
/// 5. Phase 2c (no tx): key unwrap & RS256 signing.
/// 6. Phase 3 (`with_tx`): lock in strict 9-node DAG order, re-verify state/key, commit.
/// Retries transparently once if the active signing key changes between Phase 2b and Phase 3.
pub fn exchange_authorization_code(
  deps deps: Deps,
  raw_code raw_code: String,
  pkce_verifier pkce_verifier: String,
  client_id client_id: ClientId,
  redirect_uri redirect_uri: RedirectUri,
  raw_client_secret raw_client_secret: Option(String),
  requested_resource requested_resource: Option(ResourceUri),
) -> Result(TokenResponse, UsecaseError) {
  retry_once_on_signing_key_change(fn() {
    exchange_authorization_code_once(
      deps: deps,
      raw_code: raw_code,
      pkce_verifier: pkce_verifier,
      client_id: client_id,
      redirect_uri: redirect_uri,
      raw_client_secret: raw_client_secret,
      requested_resource: requested_resource,
    )
  })
}

fn exchange_authorization_code_once(
  deps deps: Deps,
  raw_code raw_code: String,
  pkce_verifier pkce_verifier: String,
  client_id client_id: ClientId,
  redirect_uri redirect_uri: RedirectUri,
  raw_client_secret raw_client_secret: Option(String),
  requested_resource requested_resource: Option(ResourceUri),
) -> Result(TokenResponse, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  // Phase 0: Precompute all hashes and random values outside any transaction.
  // Skip ID/JTI/RT generation when `raw_code` fails syntactic parsing, while still
  // running client auth in Phase 1 before returning `InvalidAuthorizationCode`.
  let client_secret_hash =
    types.prehash_client_secret(deps, client_id, raw_client_secret)
  let dummy_hash = types.precompute_dummy_hash(deps)
  let pre_res = case credential.parse_authorization_code(raw_code) {
    Ok(c) -> {
      let secret = credential.authorization_code_secret(c)
      let code_hash = deps.crypto.sha256_hash(<<secret:utf8>>)
      use grant_id <- result.try(
        mikoshi_kernel.new_grant_id("grant-" <> deps.crypto.random_token())
        |> result.map_error(types.Kernel),
      )
      let access_jti = "jti-" <> deps.crypto.random_token()
      let id_jti = "jti-" <> deps.crypto.random_token()
      let rt_secret = deps.crypto.random_token()
      use rt_id <- result.try(
        mikoshi_kernel.new_refresh_token_id("rt-" <> deps.crypto.random_token())
        |> result.map_error(types.Kernel),
      )
      let rt_hash = deps.crypto.refresh_token_hash(rt_secret)
      Ok(PrecomputedCodeExchange(
        flow_id: credential.authorization_code_flow_id(c),
        code_hash: code_hash,
        grant_id: grant_id,
        access_jti: access_jti,
        id_jti: id_jti,
        rt_secret: rt_secret,
        rt_id: rt_id,
        rt_hash: rt_hash,
      ))
    }
    Error(_) -> {
      types.dummy_hash_check(deps, raw_code)
      Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))
    }
  }

  // Phase 1: Snapshot read in strict DAG order (Client -> Flow -> Session -> Consent).
  use snapshot <- result.try(
    types.with_read_tx(deps, fn(repos) {
      let snap_now = deps.clock.now()
      use client <- result.try(types.require_client_with_dummy(
        deps.crypto,
        repos,
        client_id,
        client_secret_hash,
        dummy_hash,
      ))
      use _ <- result.try(types.verify_client_authentication_with_hash(
        deps.crypto,
        client,
        client_secret_hash,
        snap_now,
      ))
      use pre <- result.try(pre_res)
      use flow <- result.try(read_code_flow_for_exchange(
        deps,
        repos,
        pre.flow_id,
        pre.code_hash,
        dummy_hash,
      ))
      case kukuri_flow.flow_state(flow) {
        kukuri_flow.FlowTerminated(reason: kukuri_flow.CodeConsumed(..), ..) ->
          case
            kukuri_flow.consume_authorization_code(
              flow: flow,
              presented_code_hash: pre.code_hash,
              pkce_verifier: pkce_verifier,
              session: None,
              client_id: client_id,
              redirect_uri: redirect_uri,
              grant_id: pre.grant_id,
              now: snap_now,
              hash_equal: deps.crypto.hash_equal,
              pkce_verify: fn(_, _) { False },
            )
            |> result.map_error(map_code_flow_error)
          {
            Ok(kukuri_flow.AuthorizationCodeReused(_)) -> Ok(CodeSnapReuse)
            Ok(kukuri_flow.CodeConsumedAccepted(_)) ->
              Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))
            Error(err) -> Error(err)
          }
        kukuri_flow.AuthorizationCodeIssued(session_id:, auth_context:, ..) -> {
          let owner_matches =
            kukuri_flow.flow_request(flow).client_id == client_id
          use session_opt <- result.try(case owner_matches {
            True ->
              repos.get_session(session_id) |> result.map_error(types.Storage)
            False -> Ok(None)
          })
          use consent_opt <- result.try(case owner_matches {
            True ->
              repos.get_consent(
                kukuri_flow.flow_auth_subject(auth_context),
                client_id,
              )
              |> result.map_error(types.Storage)
            False -> Ok(None)
          })
          Ok(CodeSnapReady(
            now: snap_now,
            client: client,
            flow: flow,
            session_opt: session_opt,
            consent_opt: consent_opt,
          ))
        }
        _ -> Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))
      }
    }),
  )

  use pre <- result.try(pre_res)
  case snapshot {
    CodeSnapReuse ->
      types.with_verdict_tx(deps, fn(repos) {
        let now = deps.clock.now()
        use client <- result.try(types.require_client_with_dummy(
          deps.crypto,
          repos,
          client_id,
          client_secret_hash,
          dummy_hash,
        ))
        use _ <- result.try(types.verify_client_authentication_with_hash(
          deps.crypto,
          client,
          client_secret_hash,
          now,
        ))
        use flow <- result.try(read_code_flow_for_exchange(
          deps,
          repos,
          pre.flow_id,
          pre.code_hash,
          dummy_hash,
        ))
        use outcome <- result.try(
          kukuri_flow.consume_authorization_code(
            flow: flow,
            presented_code_hash: pre.code_hash,
            pkce_verifier: pkce_verifier,
            session: None,
            client_id: client_id,
            redirect_uri: redirect_uri,
            grant_id: pre.grant_id,
            now: now,
            hash_equal: deps.crypto.hash_equal,
            pkce_verify: fn(_, _) { False },
          )
          |> result.map_error(map_code_flow_error),
        )
        case outcome {
          kukuri_flow.AuthorizationCodeReused(grant_id: reused_gid) ->
            types.commit_code_reuse_revocation_penalty(repos, reused_gid, now)
          kukuri_flow.CodeConsumedAccepted(_) ->
            Error(
              types.Storage(store.Retryable("authorization_code_state_changed")),
            )
        }
      })
    CodeSnapReady(now: snap_now, client:, flow:, session_opt:, consent_opt:) -> {
      // Phase 2a: PKCE SHA-256 and pure policy/consent/audience checks outside ANY transaction.
      let verified_challenge = kukuri_flow.flow_request(flow).pkce_challenge
      let pkce_matched =
        deps.crypto.pkce_s256_verify(pkce_verifier, verified_challenge)
      use snap_outcome <- result.try(
        kukuri_flow.consume_authorization_code(
          flow: flow,
          presented_code_hash: pre.code_hash,
          pkce_verifier: pkce_verifier,
          session: session_opt,
          client_id: client_id,
          redirect_uri: redirect_uri,
          grant_id: pre.grant_id,
          now: snap_now,
          hash_equal: deps.crypto.hash_equal,
          pkce_verify: fn(_, _) { pkce_matched },
        )
        |> result.map_error(map_code_flow_error),
      )
      case snap_outcome {
        kukuri_flow.AuthorizationCodeReused(_) ->
          Error(
            types.Storage(store.Retryable("authorization_code_state_changed")),
          )
        kukuri_flow.CodeConsumedAccepted(consumed) -> {
          use _ <- result.try(validate_code_exchange_client_policy(
            client,
            consumed.request,
          ))
          use session <- result.try(case session_opt {
            Some(s) -> Ok(s)
            None -> Error(types.NotFound("session"))
          })
          use _ <- result.try(verify_consent_coverage(
            consent_opt,
            consumed.request,
            snap_now,
          ))
          let clamped_auth_time =
            mikoshi_kernel.timestamp_min(
              kukuri_flow.flow_auth_authenticated_at(consumed.auth_context),
              snap_now,
            )
          let signed_oidc_sid = kukuri_session.session_oidc_sid(session)
          use preview_grant <- result.try(build_exchange_grant(
            deps,
            pre.grant_id,
            client_id,
            consumed,
            signed_oidc_sid,
            clamped_auth_time,
            snap_now,
          ))
          use aud <- result.try(
            grant.resolve_audience(preview_grant, requested_resource)
            |> result.map_error(types.Grant),
          )
          let all_granted_scopes = grant.granted_scopes(preview_grant)
          let access_scopes =
            grant.scopes_for_audience(preview_grant, all_granted_scopes, aud)
          let material_opt =
            kukuri_flow.flow_auth_claim_material(consumed.auth_context)

          // Phase 2b: Fetch active signing key only after all request/client/PKCE/consent checks pass.
          use signing_key <- result.try(
            types.with_read_tx(deps, fn(repos) {
              load_active_signing_key_ref(repos)
            }),
          )

          // Phase 2c: Key unwrap and RS256 signing outside ANY transaction.
          use priv <- result.try(
            deps.key_protector.unwrap_private_key(
              signing_key.id,
              signing_key.wrapped_private_key,
            )
            |> result.map_error(types.CryptoFailure),
          )
          let unwrapped = #(signing_key.id, signing_key.public_key, priv)
          use access_token <- result.try(sign_access_token(
            deps,
            unwrapped,
            preview_grant,
            aud,
            access_scopes,
            pre.access_jti,
            snap_now,
          ))
          use id_token <- result.try(
            case list.any(all_granted_scopes, mikoshi_kernel.is_openid_scope) {
              False -> Ok(None)
              True ->
                sign_id_token(
                  deps,
                  unwrapped,
                  preview_grant,
                  consumed.request.nonce,
                  material_opt,
                  pre.id_jti,
                  snap_now,
                )
                |> result.map(Some)
            },
          )
          let signed =
            SignedCodeExchange(
              snap_now: snap_now,
              clamped_auth_time: clamped_auth_time,
              verified_challenge: verified_challenge,
              pkce_matched: pkce_matched,
              signed_oidc_sid: signed_oidc_sid,
              signed_kid: signing_key.id,
              signed_aud: aud,
              signed_access_scopes: access_scopes,
              access_token: access_token,
              id_token: id_token,
            )

          // Phase 3: Short atomic commit tx (zero crypto, strict 9-node DAG order).
          types.with_verdict_tx(deps, fn(repos) {
            let now = deps.clock.now()
            use tx_client <- result.try(types.require_client_with_dummy(
              deps.crypto,
              repos,
              client_id,
              client_secret_hash,
              dummy_hash,
            ))
            use _ <- result.try(types.verify_client_authentication_with_hash(
              deps.crypto,
              tx_client,
              client_secret_hash,
              now,
            ))
            use tx_flow <- result.try(read_code_flow_for_exchange(
              deps,
              repos,
              pre.flow_id,
              pre.code_hash,
              dummy_hash,
            ))
            use tx_session_opt <- result.try(
              case kukuri_flow.flow_state(tx_flow) {
                kukuri_flow.AuthorizationCodeIssued(session_id:, ..) ->
                  case
                    kukuri_flow.flow_request(tx_flow).client_id == client_id
                  {
                    True ->
                      repos.get_session(session_id)
                      |> result.map_error(types.Storage)
                    False -> Ok(None)
                  }
                _ -> Ok(None)
              },
            )
            use tx_outcome <- result.try(
              kukuri_flow.consume_authorization_code(
                flow: tx_flow,
                presented_code_hash: pre.code_hash,
                pkce_verifier: pkce_verifier,
                session: tx_session_opt,
                client_id: client_id,
                redirect_uri: redirect_uri,
                grant_id: pre.grant_id,
                now: now,
                hash_equal: deps.crypto.hash_equal,
                pkce_verify: fn(_, ch) {
                  ch == signed.verified_challenge && signed.pkce_matched
                },
              )
              |> result.map_error(map_code_flow_error),
            )
            case tx_outcome {
              kukuri_flow.AuthorizationCodeReused(grant_id: reused_gid) ->
                types.commit_code_reuse_revocation_penalty(
                  repos,
                  reused_gid,
                  now,
                )
              kukuri_flow.CodeConsumedAccepted(tx_consumed) -> {
                use _ <- result.try(validate_code_exchange_client_policy(
                  tx_client,
                  tx_consumed.request,
                ))
                use tx_session <- result.try(case tx_session_opt {
                  Some(s) -> Ok(s)
                  None -> Error(types.NotFound("session"))
                })
                let tx_oidc_sid = kukuri_session.session_oidc_sid(tx_session)
                use _ <- result.try(case tx_oidc_sid == signed.signed_oidc_sid {
                  True -> Ok(Nil)
                  False ->
                    Error(
                      types.Storage(store.Retryable(
                        "session_changed_during_exchange",
                      )),
                    )
                })
                let subject =
                  kukuri_flow.flow_auth_subject(tx_consumed.auth_context)
                use tx_consent_opt <- result.try(
                  repos.get_consent(subject, client_id)
                  |> result.map_error(types.Storage),
                )
                use _ <- result.try(verify_consent_coverage(
                  tx_consent_opt,
                  tx_consumed.request,
                  now,
                ))
                let tx_auth_time =
                  mikoshi_kernel.timestamp_min(
                    kukuri_flow.flow_auth_authenticated_at(
                      tx_consumed.auth_context,
                    ),
                    signed.snap_now,
                  )
                use _ <- result.try(
                  case tx_auth_time == signed.clamped_auth_time {
                    True -> Ok(Nil)
                    False ->
                      Error(
                        types.Storage(store.Retryable(
                          "auth_context_changed_during_exchange",
                        )),
                      )
                  },
                )
                let effective_now =
                  mikoshi_kernel.timestamp_max(now, signed.snap_now)
                use new_grant <- result.try(build_exchange_grant(
                  deps,
                  pre.grant_id,
                  client_id,
                  tx_consumed,
                  tx_oidc_sid,
                  tx_auth_time,
                  effective_now,
                ))
                use tx_aud <- result.try(
                  grant.resolve_audience(new_grant, requested_resource)
                  |> result.map_error(types.Grant),
                )
                let tx_access_scopes =
                  grant.scopes_for_audience(
                    new_grant,
                    grant.granted_scopes(new_grant),
                    tx_aud,
                  )
                use _ <- result.try(
                  case
                    tx_aud == signed.signed_aud
                    && tx_access_scopes == signed.signed_access_scopes
                  {
                    True -> Ok(Nil)
                    False ->
                      Error(
                        types.Storage(store.Retryable(
                          "grant_audience_changed_during_exchange",
                        )),
                      )
                  },
                )

                // Strict DAG & FK write order:
                // Session (rank 3, already locked) -> insert Grant (new row, rank 5)
                // -> Flow (rank 2, already locked, FK -> new_grant)
                // -> insert RefreshToken (new row, rank 6) -> verify Keyring (rank 8).
                use _ <- result.try(
                  case kukuri_client.client_backchannel_logout_uri(tx_client) {
                    None -> Ok(Nil)
                    Some(bcl_uri) -> {
                      use updated_sess <- result.try(
                        kukuri_session.register_bcl_target(
                          tx_session,
                          kukuri_session.BackChannelLogoutTarget(
                            client_id: client_id,
                            logout_uri: bcl_uri,
                          ),
                          now,
                        )
                        |> result.map_error(types.Session),
                      )
                      repos.update_session(updated_sess)
                      |> result.map_error(types.Storage)
                    }
                  },
                )
                use _ <- result.try(
                  repos.insert_grant(new_grant)
                  |> result.map_error(types.Storage),
                )
                use _ <- result.try(
                  repos.update_flow(tx_consumed.flow)
                  |> result.map_error(types.Storage),
                )
                use refresh_token <- result.try(
                  case
                    list.any(
                      tx_consumed.request.scopes,
                      mikoshi_kernel.is_offline_access_scope,
                    )
                  {
                    False -> Ok(None)
                    True -> {
                      use rt_cred <- result.try(
                        credential.new_refresh_token(
                          pre.grant_id,
                          pre.rt_id,
                          pre.rt_secret,
                        )
                        |> result.map_error(types.Credential),
                      )
                      use abs_exp <- result.try(
                        mikoshi_kernel.timestamp_add_seconds(
                          effective_now,
                          deps.config.refresh_absolute_ttl_seconds,
                        )
                        |> result.map_error(types.Kernel),
                      )
                      use rt_record <- result.try(
                        refresh.new(
                          id: pre.rt_id,
                          grant_id: pre.grant_id,
                          token_hash: pre.rt_hash,
                          issued_at: effective_now,
                          idle_ttl_seconds: deps.config.refresh_idle_ttl_seconds,
                          absolute_expires_at: abs_exp,
                        )
                        |> result.map_error(types.Refresh),
                      )
                      use _ <- result.try(
                        repos.insert_refresh_token(rt_record)
                        |> result.map_error(types.Storage),
                      )
                      Ok(Some(rt_cred))
                    }
                  },
                )
                use _ <- result.try(verify_active_signing_key_unchanged(
                  repos,
                  signed.signed_kid,
                ))
                Ok(
                  types.CommitOk(TokenResponse(
                    access_token: signed.access_token,
                    id_token: signed.id_token,
                    refresh_token: refresh_token,
                    token_type: "Bearer",
                    expires_in: deps.config.access_token_ttl_seconds,
                    aud: signed.signed_aud,
                  )),
                )
              }
            }
          })
        }
      }
    }
  }
}

fn read_code_flow_for_exchange(
  deps: Deps,
  repos: Repositories,
  flow_id: AuthFlowId,
  code_hash: TokenHash,
  dummy_hash: TokenHash,
) -> Result(kukuri_flow.AuthFlow, UsecaseError) {
  case repos.get_flow(flow_id) {
    Ok(Some(f)) ->
      case kukuri_flow.flow_state(f) {
        kukuri_flow.AuthorizationCodeIssued(code_hash: expected_code_hash, ..)
        | kukuri_flow.FlowTerminated(
            reason: kukuri_flow.CodeConsumed(code_hash: expected_code_hash, ..),
            ..,
          ) ->
          case deps.crypto.hash_equal(code_hash, expected_code_hash) {
            True -> Ok(f)
            False -> Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))
          }
        _ -> {
          types.dummy_compare_with(deps.crypto, code_hash, dummy_hash)
          Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))
        }
      }
    Ok(None) -> {
      types.dummy_compare_with(deps.crypto, code_hash, dummy_hash)
      Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))
    }
    Error(err) -> Error(types.Storage(err))
  }
}

fn map_code_flow_error(err: kukuri_flow.FlowError) -> UsecaseError {
  case err {
    kukuri_flow.InvalidFlowState(..) ->
      types.Flow(kukuri_flow.InvalidAuthorizationCode)
    other -> types.Flow(other)
  }
}

fn validate_code_exchange_client_policy(
  client: kukuri_client.Client,
  req: kukuri_flow.AuthorizationRequest,
) -> Result(Nil, UsecaseError) {
  use _ <- result.try(
    case kukuri_client.is_allowed_redirect_uri(client, req.redirect_uri) {
      True -> Ok(Nil)
      False ->
        Error(types.Flow(kukuri_flow.RedirectUriNotAllowed(req.redirect_uri)))
    },
  )
  use _ <- result.try(
    kukuri_client.validate_requested_scopes(client, req.scopes)
    |> result.map_error(types.ClientPolicy),
  )
  kukuri_client.validate_requested_resources(client, req.resources)
  |> result.map_error(types.ClientPolicy)
}

fn verify_consent_coverage(
  consent_opt: Option(consent.Consent),
  req: kukuri_flow.AuthorizationRequest,
  now: Timestamp,
) -> Result(Nil, UsecaseError) {
  case consent_opt {
    None -> Error(types.ConsentNotCovered)
    Some(stored_consent) ->
      case
        consent.should_skip_consent(
          stored_consent,
          req.scopes,
          req.resources,
          now,
        )
      {
        Ok(True) -> Ok(Nil)
        Ok(False) -> Error(types.ConsentNotCovered)
        Error(err) -> Error(types.Consent(err))
      }
  }
}

fn build_exchange_grant(
  deps: Deps,
  grant_id: GrantId,
  client_id: ClientId,
  consumed: kukuri_flow.CodeConsumptionResult,
  oidc_sid: kukuri_session.OidcSid,
  clamped_auth_time: Timestamp,
  created_at: Timestamp,
) -> Result(Grant, UsecaseError) {
  let sid_str = kukuri_session.oidc_sid_to_string(oidc_sid)
  use auth_context <- result.try(
    grant.new_auth_context(
      sid: sid_str,
      auth_time: clamped_auth_time,
      amr: kukuri_flow.flow_auth_amr(consumed.auth_context),
      acr: kukuri_flow.flow_auth_acr(consumed.auth_context),
    )
    |> result.map_error(types.Grant),
  )
  grant.new(
    id: grant_id,
    subject: kukuri_flow.flow_auth_subject(consumed.auth_context),
    client_id: client_id,
    session_id: consumed.session_id,
    issuer_resource: mikoshi_kernel.issuer_uri_to_resource_uri(
      deps.config.issuer,
    ),
    scopes: consumed.request.scopes,
    resources: consumed.request.resources,
    auth_context: auth_context,
    created_at: created_at,
  )
  |> result.map_error(types.Grant)
}

/// Rotates a refresh token with a 10-second deterministic HMAC successor grace window
/// using a 3-phase flow so NO hashing, HMAC derivation, RNG, key unwrap, or RSA signing
/// executes inside a database transaction. Uses a single deterministic
/// `list_refresh_tokens_by_grant` call per transaction to satisfy the intra-table
/// `RefreshToken` lock order (rank 6).
/// Retries transparently once if the active signing key changes before commit.
pub fn exchange_refresh_token(
  deps deps: Deps,
  raw_refresh_token raw_refresh_token: String,
  client_id client_id: ClientId,
  raw_client_secret raw_client_secret: Option(String),
  requested_scopes requested_scopes: Option(List(Scope)),
  requested_resources requested_resources: Option(List(ResourceUri)),
  requested_aud requested_aud: Option(ResourceUri),
) -> Result(TokenResponse, UsecaseError) {
  retry_once_on_signing_key_change(fn() {
    exchange_refresh_token_once(
      deps: deps,
      raw_refresh_token: raw_refresh_token,
      client_id: client_id,
      raw_client_secret: raw_client_secret,
      requested_scopes: requested_scopes,
      requested_resources: requested_resources,
      requested_aud: requested_aud,
    )
  })
}

fn exchange_refresh_token_once(
  deps deps: Deps,
  raw_refresh_token raw_refresh_token: String,
  client_id client_id: ClientId,
  raw_client_secret raw_client_secret: Option(String),
  requested_scopes requested_scopes: Option(List(Scope)),
  requested_resources requested_resources: Option(List(ResourceUri)),
  requested_aud requested_aud: Option(ResourceUri),
) -> Result(TokenResponse, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  // Phase 0: Precompute hashes, RNG, and RotateNew successor derivation outside any tx.
  let client_secret_hash =
    types.prehash_client_secret(deps, client_id, raw_client_secret)
  let dummy_hash = types.precompute_dummy_hash(deps)
  let access_jti = "jti-" <> deps.crypto.random_token()
  let parsed_rt_res = case credential.parse_refresh_token(raw_refresh_token) {
    Ok(rt) -> {
      let gid = credential.refresh_token_grant_id(rt)
      let rt_id = credential.refresh_token_id(rt)
      let rt_secret = credential.refresh_token_secret(rt)
      let presented_hash = deps.crypto.refresh_token_hash(rt_secret)
      let rotation_salt = deps.crypto.random_bytes(32)
      let next_rt_id_res =
        mikoshi_kernel.new_refresh_token_id("rt-" <> deps.crypto.random_token())
      let ctx = refresh_context(rt_id, gid)
      let next_secret_res =
        deps.crypto.derive_refresh_successor(rt_secret, ctx, rotation_salt)
      let next_rt_hash_res =
        result.map(next_secret_res, deps.crypto.refresh_token_hash)
      Ok(#(
        gid,
        rt_id,
        rt_secret,
        presented_hash,
        next_rt_id_res,
        PrecomputedNextRefresh(
          rotation_salt: rotation_salt,
          next_secret_res: next_secret_res,
          next_rt_hash_res: next_rt_hash_res,
        ),
      ))
    }
    Error(_) -> {
      types.dummy_hash_check(deps, raw_refresh_token)
      Error(types.NotFound("refresh_token"))
    }
  }
  let target_res =
    result.map(parsed_rt_res, fn(t) {
      let #(gid, rt_id, _rt_secret, presented_hash, _next_id_res, _pre) = t
      #(gid, rt_id, presented_hash)
    })

  // Phase 1: Snapshot read in strict DAG order (Client -> Grant -> RefreshToken -> Keyring -> PrivateKey).
  use snapshot <- result.try(
    types.with_read_tx(deps, fn(repos) {
      let snap_now = deps.clock.now()
      use eval <- result.try(load_and_evaluate_refresh(
        deps,
        repos,
        client_id,
        client_secret_hash,
        dummy_hash,
        target_res,
        requested_scopes,
        requested_resources,
        requested_aud,
        snap_now,
      ))
      case eval.outcome {
        refresh.CompromisedReplayDetected(..) -> Ok(RefreshSnapCompromised)
        refresh.ReplayWithinGrace(rotation_salt:, resolved_aud: aud, ..) -> {
          use #(_clean_scopes, access_scopes) <- result.try(
            validate_refresh_permissions_and_scopes(
              eval.client,
              eval.grant,
              eval.issuer_resource,
              eval.effective_scopes,
              eval.effective_resources,
              aud,
            ),
          )
          use succ <- result.try(validate_grace_successor(
            eval.successor_opt,
            grant.grant_id(eval.grant),
            snap_now,
          ))
          use signing_key <- result.try(load_active_signing_key_ref(repos))
          Ok(RefreshSnapGrace(
            now: snap_now,
            grant: eval.grant,
            aud: aud,
            access_scopes: access_scopes,
            rotation_salt: rotation_salt,
            successor: succ,
            signing_key: signing_key,
          ))
        }
        refresh.RotateNew(resolved_aud: aud) -> {
          use #(_clean_scopes, access_scopes) <- result.try(
            validate_refresh_permissions_and_scopes(
              eval.client,
              eval.grant,
              eval.issuer_resource,
              eval.effective_scopes,
              eval.effective_resources,
              aud,
            ),
          )
          use signing_key <- result.try(load_active_signing_key_ref(repos))
          Ok(RefreshSnapRotate(
            now: snap_now,
            grant: eval.grant,
            aud: aud,
            access_scopes: access_scopes,
            signing_key: signing_key,
          ))
        }
        refresh.RejectedRevoked
        | refresh.RejectedSuccessorMissing
        | refresh.RejectedExpired
        | refresh.GraceClockSkew
        | refresh.GraceParameterMismatch(..) ->
          Error(types.Storage(store.Retryable("refresh_token_state_changed")))
      }
    }),
  )

  use #(gid, rt_id, rt_secret, presented_hash, next_rt_id_res, pre) <- result.try(
    parsed_rt_res,
  )
  case snapshot {
    RefreshSnapCompromised ->
      types.with_verdict_tx(deps, fn(repos) {
        let now = deps.clock.now()
        use eval <- result.try(load_and_evaluate_refresh(
          deps,
          repos,
          client_id,
          client_secret_hash,
          dummy_hash,
          Ok(#(gid, rt_id, presented_hash)),
          requested_scopes,
          requested_resources,
          requested_aud,
          now,
        ))
        case eval.outcome {
          refresh.CompromisedReplayDetected(reason:, ..) ->
            types.commit_replay_revocation_penalty(
              repos,
              eval.grant,
              eval.grant_tokens,
              reason,
              now,
            )
          _ ->
            Error(types.Storage(store.Retryable("refresh_token_state_changed")))
        }
      })
    RefreshSnapGrace(
      now: snap_now,
      grant: snap_grant,
      aud: snap_aud,
      access_scopes: snap_access_scopes,
      rotation_salt:,
      successor: snap_succ,
      signing_key:,
    ) -> {
      // Phase 2: Derive successor and sign access token outside ANY transaction.
      use succ_rt <- result.try(derive_and_verify_successor(
        deps,
        gid,
        rt_id,
        rt_secret,
        rotation_salt,
        refresh.refresh_token_id(snap_succ),
        refresh.refresh_token_hash(snap_succ),
      ))
      use priv <- result.try(
        deps.key_protector.unwrap_private_key(
          signing_key.id,
          signing_key.wrapped_private_key,
        )
        |> result.map_error(types.CryptoFailure),
      )
      use access_token <- result.try(sign_access_token(
        deps,
        #(signing_key.id, signing_key.public_key, priv),
        snap_grant,
        snap_aud,
        snap_access_scopes,
        access_jti,
        snap_now,
      ))
      let plan =
        RefreshPlanGrace(
          signed_kid: signing_key.id,
          signed_aud: snap_aud,
          signed_access_scopes: snap_access_scopes,
          derived_succ_id: refresh.refresh_token_id(snap_succ),
          derived_succ_rt: succ_rt,
          access_token: access_token,
        )
      commit_refresh_tx(
        deps,
        client_id,
        client_secret_hash,
        dummy_hash,
        gid,
        rt_id,
        presented_hash,
        requested_scopes,
        requested_resources,
        requested_aud,
        pre.rotation_salt,
        plan,
      )
      |> finalize_refresh_tx(deps, rt_secret, _)
    }
    RefreshSnapRotate(
      now: snap_now,
      grant: snap_grant,
      aud: snap_aud,
      access_scopes: snap_access_scopes,
      signing_key:,
    ) -> {
      // Phase 2: Validate pre-derived RotateNew candidate, unwrap key, and sign outside ANY tx.
      use next_rt_id <- result.try(
        next_rt_id_res |> result.map_error(types.Kernel),
      )
      use next_secret <- result.try(
        pre.next_secret_res |> result.map_error(types.CryptoFailure),
      )
      use next_rt_hash <- result.try(
        pre.next_rt_hash_res |> result.map_error(types.CryptoFailure),
      )
      use next_rt_cred <- result.try(
        credential.new_refresh_token(gid, next_rt_id, next_secret)
        |> result.map_error(types.Credential),
      )
      use priv <- result.try(
        deps.key_protector.unwrap_private_key(
          signing_key.id,
          signing_key.wrapped_private_key,
        )
        |> result.map_error(types.CryptoFailure),
      )
      use access_token <- result.try(sign_access_token(
        deps,
        #(signing_key.id, signing_key.public_key, priv),
        snap_grant,
        snap_aud,
        snap_access_scopes,
        access_jti,
        snap_now,
      ))
      let plan =
        RefreshPlanRotate(
          signed_kid: signing_key.id,
          signed_aud: snap_aud,
          signed_access_scopes: snap_access_scopes,
          next_rt_cred: next_rt_cred,
          next_rt_hash: next_rt_hash,
          access_token: access_token,
        )
      commit_refresh_tx(
        deps,
        client_id,
        client_secret_hash,
        dummy_hash,
        gid,
        rt_id,
        presented_hash,
        requested_scopes,
        requested_resources,
        requested_aud,
        pre.rotation_salt,
        plan,
      )
      |> finalize_refresh_tx(deps, rt_secret, _)
    }
  }
}

fn load_and_evaluate_refresh(
  deps: Deps,
  repos: Repositories,
  client_id: ClientId,
  client_secret_hash: types.PrehashedClientSecret,
  dummy_hash: TokenHash,
  target_res: Result(#(GrantId, RefreshTokenId, TokenHash), UsecaseError),
  requested_scopes: Option(List(Scope)),
  requested_resources: Option(List(ResourceUri)),
  requested_aud: Option(ResourceUri),
  now: Timestamp,
) -> Result(EvaluatedRefresh, UsecaseError) {
  use client <- result.try(types.require_client_with_dummy(
    deps.crypto,
    repos,
    client_id,
    client_secret_hash,
    dummy_hash,
  ))
  use _ <- result.try(types.verify_client_authentication_with_hash(
    deps.crypto,
    client,
    client_secret_hash,
    now,
  ))
  use #(gid, rt_id, presented_hash) <- result.try(target_res)
  use #(g, grant_tokens, record) <- result.try(read_and_verify_refresh_target(
    deps,
    repos,
    gid,
    rt_id,
    presented_hash,
    dummy_hash,
    client_id,
  ))
  let issuer_resource = grant.grant_issuer_resource(g)
  let #(normalized_req_res, effective_resources, effective_scopes) =
    normalize_refresh_request(
      g,
      requested_scopes,
      requested_resources,
      requested_aud,
    )
  let #(successor_status, successor_opt) =
    check_successor_status_in_list(grant_tokens, record)
  use outcome <- result.try(
    refresh.evaluate_presentation_with_grace(
      record: record,
      now: now,
      successor_status: successor_status,
      requested_scopes: effective_scopes,
      requested_resources: effective_resources,
      grace_seconds: deps.config.refresh_grace_seconds,
      resolve_aud: fn() {
        resolve_refresh_audience(g, normalized_req_res, requested_aud)
      },
    ),
  )
  case outcome {
    refresh.RejectedRevoked -> Error(types.RefreshTokenRevoked)
    refresh.RejectedSuccessorMissing ->
      Error(types.NotFound("refresh_token_successor"))
    refresh.RejectedExpired -> Error(types.RefreshTokenExpired)
    refresh.GraceClockSkew -> Error(types.GraceClockSkew)
    refresh.GraceParameterMismatch(..) -> Error(types.GraceParameterMismatch)
    refresh.CompromisedReplayDetected(..)
    | refresh.ReplayWithinGrace(..)
    | refresh.RotateNew(..) ->
      Ok(EvaluatedRefresh(
        client: client,
        grant: g,
        grant_tokens: grant_tokens,
        record: record,
        issuer_resource: issuer_resource,
        effective_resources: effective_resources,
        effective_scopes: effective_scopes,
        successor_opt: successor_opt,
        outcome: outcome,
      ))
  }
}

fn validate_grace_successor(
  successor_opt: Option(RefreshTokenRecord),
  gid: GrantId,
  now: Timestamp,
) -> Result(RefreshTokenRecord, UsecaseError) {
  use succ <- result.try(case successor_opt {
    Some(s) -> Ok(s)
    None -> Error(types.NotFound("refresh_token_successor"))
  })
  use _ <- result.try(case refresh.refresh_token_grant_id(succ) == gid {
    True -> Ok(Nil)
    False -> Error(types.CryptoFailure("refresh successor grant mismatch"))
  })
  use _ <- result.try(
    case
      mikoshi_kernel.timestamp_is_before(
        now,
        refresh.effective_expires_at(succ),
      )
    {
      True -> Ok(Nil)
      False -> Error(types.RefreshTokenExpired)
    },
  )
  Ok(succ)
}

fn commit_refresh_tx(
  deps: Deps,
  client_id: ClientId,
  client_secret_hash: types.PrehashedClientSecret,
  dummy_hash: TokenHash,
  gid: GrantId,
  rt_id: RefreshTokenId,
  presented_hash: TokenHash,
  requested_scopes: Option(List(Scope)),
  requested_resources: Option(List(ResourceUri)),
  requested_aud: Option(ResourceUri),
  new_rotation_salt: BitArray,
  plan: RefreshPlan,
) -> Result(RefreshTxSuccess, UsecaseError) {
  let #(signed_kid, signed_aud, signed_access_scopes, access_token) = case
    plan
  {
    RefreshPlanGrace(
      signed_kid:,
      signed_aud:,
      signed_access_scopes:,
      access_token:,
      ..,
    )
    | RefreshPlanRotate(
        signed_kid:,
        signed_aud:,
        signed_access_scopes:,
        access_token:,
        ..,
      ) -> #(signed_kid, signed_aud, signed_access_scopes, access_token)
  }
  // Phase 3: Short atomic commit tx (zero crypto, strict DAG order Client -> Grant -> RefreshToken -> Keyring).
  types.with_verdict_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use eval <- result.try(load_and_evaluate_refresh(
      deps,
      repos,
      client_id,
      client_secret_hash,
      dummy_hash,
      Ok(#(gid, rt_id, presented_hash)),
      requested_scopes,
      requested_resources,
      requested_aud,
      now,
    ))
    case eval.outcome {
      refresh.CompromisedReplayDetected(reason:, ..) ->
        types.commit_replay_revocation_penalty(
          repos,
          eval.grant,
          eval.grant_tokens,
          reason,
          now,
        )
      refresh.ReplayWithinGrace(rotation_salt:, resolved_aud: aud, ..) -> {
        use #(_clean_scopes, access_scopes) <- result.try(
          validate_refresh_permissions_and_scopes(
            eval.client,
            eval.grant,
            eval.issuer_resource,
            eval.effective_scopes,
            eval.effective_resources,
            aud,
          ),
        )
        use _ <- result.try(
          case aud == signed_aud && access_scopes == signed_access_scopes {
            True -> Ok(Nil)
            False ->
              Error(
                types.Storage(store.Retryable(
                  "refresh_audience_changed_during_exchange",
                )),
              )
          },
        )
        use succ <- result.try(validate_grace_successor(
          eval.successor_opt,
          gid,
          now,
        ))
        use _ <- result.try(verify_active_signing_key_unchanged(
          repos,
          signed_kid,
        ))
        let succ_id = refresh.refresh_token_id(succ)
        case plan {
          RefreshPlanGrace(derived_succ_id:, derived_succ_rt:, ..)
            if derived_succ_id == succ_id
          ->
            Ok(
              types.CommitOk(
                IssuedTokens(TokenResponse(
                  access_token: access_token,
                  id_token: None,
                  refresh_token: Some(derived_succ_rt),
                  token_type: "Bearer",
                  expires_in: deps.config.access_token_ttl_seconds,
                  aud: aud,
                )),
              ),
            )
          _ ->
            Ok(
              types.CommitOk(ReplayNeedsPostTxDerivation(
                access_token: access_token,
                aud: aud,
                gid: gid,
                rt_id: rt_id,
                rotation_salt: rotation_salt,
                succ_id: succ_id,
                succ_expected_hash: refresh.refresh_token_hash(succ),
              )),
            )
        }
      }
      refresh.RotateNew(resolved_aud: aud) ->
        case plan {
          RefreshPlanRotate(next_rt_cred:, next_rt_hash:, ..) -> {
            use #(clean_scopes, access_scopes) <- result.try(
              validate_refresh_permissions_and_scopes(
                eval.client,
                eval.grant,
                eval.issuer_resource,
                eval.effective_scopes,
                eval.effective_resources,
                aud,
              ),
            )
            use _ <- result.try(
              case aud == signed_aud && access_scopes == signed_access_scopes {
                True -> Ok(Nil)
                False ->
                  Error(
                    types.Storage(store.Retryable(
                      "refresh_audience_changed_during_exchange",
                    )),
                  )
              },
            )
            // Forward secrecy: scrub rotation_salt on ancestor Rotated tokens.
            use _ <- result.try(
              list.try_each(eval.grant_tokens, fn(anc) {
                case refresh.refresh_token_state(anc) {
                  refresh.Rotated(rotation_salt: Some(_), ..) ->
                    repos.update_refresh_token(refresh.clear_rotation_salt(anc))
                    |> result.map_error(types.Storage)
                  _ -> Ok(Nil)
                }
              }),
            )
            let effective_rotated_at =
              mikoshi_kernel.timestamp_max(
                now,
                refresh.refresh_token_issued_at(eval.record),
              )
            let next_rt_id = credential.refresh_token_id(next_rt_cred)
            use next_record <- result.try(
              refresh.new(
                id: next_rt_id,
                grant_id: gid,
                token_hash: next_rt_hash,
                issued_at: effective_rotated_at,
                idle_ttl_seconds: deps.config.refresh_idle_ttl_seconds,
                absolute_expires_at: refresh.refresh_token_absolute_expires_at(
                  eval.record,
                ),
              )
              |> result.map_error(types.Refresh),
            )
            use rotated_current <- result.try(
              refresh.mark_rotated(
                record: eval.record,
                rotated_at: effective_rotated_at,
                successor_id: next_rt_id,
                rotation_salt: new_rotation_salt,
                requested_scopes: clean_scopes,
                requested_resources: eval.effective_resources,
                resolved_aud: aud,
              )
              |> result.map_error(types.Refresh),
            )
            let to_persist_current = case
              deps.config.refresh_grace_seconds <= 0
            {
              True -> refresh.clear_rotation_salt(rotated_current)
              False -> rotated_current
            }
            use _ <- result.try(
              repos.insert_refresh_token(next_record)
              |> result.map_error(types.Storage),
            )
            use _ <- result.try(
              repos.update_refresh_token(to_persist_current)
              |> result.map_error(types.Storage),
            )
            use _ <- result.try(verify_active_signing_key_unchanged(
              repos,
              signed_kid,
            ))
            Ok(
              types.CommitOk(
                IssuedTokens(TokenResponse(
                  access_token: access_token,
                  id_token: None,
                  refresh_token: Some(next_rt_cred),
                  token_type: "Bearer",
                  expires_in: deps.config.access_token_ttl_seconds,
                  aud: aud,
                )),
              ),
            )
          }
          RefreshPlanGrace(..) ->
            Error(types.Storage(store.Retryable("refresh_token_state_changed")))
        }
      refresh.RejectedRevoked
      | refresh.RejectedSuccessorMissing
      | refresh.RejectedExpired
      | refresh.GraceClockSkew
      | refresh.GraceParameterMismatch(..) ->
        Error(types.Storage(store.Retryable("refresh_token_state_changed")))
    }
  })
}

fn finalize_refresh_tx(
  deps: Deps,
  rt_secret: String,
  tx_result: Result(RefreshTxSuccess, UsecaseError),
) -> Result(TokenResponse, UsecaseError) {
  case tx_result {
    Ok(IssuedTokens(resp)) -> Ok(resp)
    Ok(ReplayNeedsPostTxDerivation(
      access_token:,
      aud:,
      gid:,
      rt_id:,
      rotation_salt:,
      succ_id:,
      succ_expected_hash:,
    )) -> {
      use succ_rt <- result.try(derive_and_verify_successor(
        deps,
        gid,
        rt_id,
        rt_secret,
        rotation_salt,
        succ_id,
        succ_expected_hash,
      ))
      Ok(TokenResponse(
        access_token: access_token,
        id_token: None,
        refresh_token: Some(succ_rt),
        token_type: "Bearer",
        expires_in: deps.config.access_token_ttl_seconds,
        aud: aud,
      ))
    }
    Error(err) -> Error(err)
  }
}

fn derive_and_verify_successor(
  deps: Deps,
  gid: GrantId,
  rt_id: RefreshTokenId,
  rt_secret: String,
  rotation_salt: BitArray,
  succ_id: RefreshTokenId,
  succ_expected_hash: TokenHash,
) -> Result(RefreshToken, UsecaseError) {
  let ctx = refresh_context(rt_id, gid)
  use derived_secret <- result.try(
    deps.crypto.derive_refresh_successor(rt_secret, ctx, rotation_salt)
    |> result.map_error(types.CryptoFailure),
  )
  let derived_hash = deps.crypto.refresh_token_hash(derived_secret)
  use _ <- result.try(
    case deps.crypto.hash_equal(derived_hash, succ_expected_hash) {
      True -> Ok(Nil)
      False ->
        Error(types.CryptoFailure("derived refresh successor hash mismatch"))
    },
  )
  credential.new_refresh_token(gid, succ_id, derived_secret)
  |> result.map_error(types.Credential)
}

fn read_and_verify_refresh_target(
  deps: Deps,
  repos: Repositories,
  gid: GrantId,
  rt_id: RefreshTokenId,
  presented_hash: TokenHash,
  dummy_hash: TokenHash,
  client_id: ClientId,
) -> Result(
  #(Grant, List(RefreshTokenRecord), RefreshTokenRecord),
  UsecaseError,
) {
  // Lock/read Grant FIRST (rank 5), then ALL RefreshTokens of that grant in
  // deterministic `ORDER BY id COLLATE "C"` order via one call (rank 6).
  use g <- result.try(case repos.get_grant(gid) {
    Ok(Some(grant_rec)) -> Ok(grant_rec)
    Ok(None) -> {
      types.dummy_compare_with(deps.crypto, presented_hash, dummy_hash)
      Error(types.NotFound("refresh_token"))
    }
    Error(err) -> Error(types.Storage(err))
  })
  use grant_tokens <- result.try(
    repos.list_refresh_tokens_by_grant(gid) |> result.map_error(types.Storage),
  )
  use record <- result.try(
    case
      list.find(grant_tokens, fn(rt) { refresh.refresh_token_id(rt) == rt_id })
    {
      Ok(rt_rec) -> Ok(rt_rec)
      Error(Nil) -> {
        types.dummy_compare_with(deps.crypto, presented_hash, dummy_hash)
        Error(types.NotFound("refresh_token"))
      }
    },
  )
  let hash_ok =
    deps.crypto.hash_equal(presented_hash, refresh.refresh_token_hash(record))
  let grant_ok = refresh.refresh_token_grant_id(record) == gid
  use _ <- result.try(case grant_ok && hash_ok {
    True -> Ok(Nil)
    False -> Error(types.NotFound("refresh_token"))
  })
  // Critical: verify owning client BEFORE active/replay evaluation to prevent cross-client theft/DoS.
  let expected_client = grant.grant_client_id(g)
  use _ <- result.try(case expected_client == client_id {
    True -> Ok(Nil)
    False ->
      Error(types.GrantClientMismatch(
        expected: expected_client,
        actual: client_id,
      ))
  })
  use _ <- result.try(case grant.is_active(g) {
    True -> Ok(Nil)
    False -> Error(types.GrantRevoked(gid))
  })
  Ok(#(g, grant_tokens, record))
}

fn normalize_refresh_request(
  g: Grant,
  requested_scopes: Option(List(Scope)),
  requested_resources: Option(List(ResourceUri)),
  requested_aud: Option(ResourceUri),
) -> #(Option(List(ResourceUri)), List(ResourceUri), List(Scope)) {
  let issuer_resource = grant.grant_issuer_resource(g)
  let is_self_only_grant = grant.granted_resources(g) == []
  let normalized_requested_resources = case requested_resources {
    None -> None
    Some([]) -> None
    Some(resources) ->
      Some(
        resources
        |> list.unique
        |> list.sort(mikoshi_kernel.resource_uri_compare),
      )
  }
  let effective_resources = case normalized_requested_resources {
    Some(resources) ->
      case resources == [issuer_resource] && is_self_only_grant {
        True -> []
        False -> resources
      }
    None ->
      case requested_aud {
        Some(aud_uri) ->
          case aud_uri == issuer_resource && is_self_only_grant {
            True -> []
            False -> [aud_uri]
          }
        None -> grant.granted_resources(g)
      }
  }
  let effective_scopes = case requested_scopes {
    Some(scopes) -> scopes
    None -> grant.granted_scopes_for_resources(g, effective_resources)
  }
  #(normalized_requested_resources, effective_resources, effective_scopes)
}

fn validate_refresh_permissions_and_scopes(
  client: kukuri_client.Client,
  g: Grant,
  issuer_resource: ResourceUri,
  effective_scopes: List(Scope),
  effective_resources: List(ResourceUri),
  aud: ResourceUri,
) -> Result(#(List(Scope), List(Scope)), UsecaseError) {
  use clean_scopes <- result.try(
    grant.normalize_scopes(effective_scopes)
    |> result.map_error(types.Grant),
  )
  let has_offline_grant =
    list.any(grant.granted_scopes(g), mikoshi_kernel.is_offline_access_scope)
  use _ <- result.try(case has_offline_grant {
    True -> Ok(Nil)
    False -> Error(types.ConsentNotCovered)
  })
  use _ <- result.try(validate_refresh_client_policy(
    client,
    issuer_resource,
    clean_scopes,
    effective_resources,
    aud,
  ))
  use allowed_resources <- result.try(
    grant.allows_scope_resource(g, clean_scopes, effective_resources)
    |> result.map_error(types.Grant),
  )
  use allowed_aud <- result.try(
    grant.allows_scope_for_audience(g, clean_scopes, aud)
    |> result.map_error(types.Grant),
  )
  use _ <- result.try(case allowed_resources && allowed_aud {
    True -> Ok(Nil)
    False -> Error(types.ConsentNotCovered)
  })
  let access_scopes = grant.scopes_for_audience(g, clean_scopes, aud)
  case access_scopes {
    [] -> Error(types.ConsentNotCovered)
    _ -> Ok(#(clean_scopes, access_scopes))
  }
}

fn resolve_refresh_audience(
  g: Grant,
  clean_req_resources: Option(List(ResourceUri)),
  requested_aud: Option(ResourceUri),
) -> Result(ResourceUri, UsecaseError) {
  case requested_aud {
    Some(aud_uri) -> {
      use resolved <- result.try(
        grant.resolve_audience(g, Some(aud_uri))
        |> result.map_error(types.Grant),
      )
      case clean_req_resources {
        Some([_, ..] as rs) ->
          case list.contains(rs, aud_uri) {
            True -> Ok(resolved)
            False -> Error(types.ConsentNotCovered)
          }
        _ -> Ok(resolved)
      }
    }
    None ->
      case clean_req_resources {
        None | Some([]) ->
          grant.resolve_audience(g, None)
          |> result.map_error(types.Grant)
        Some([single]) ->
          grant.resolve_audience(g, Some(single))
          |> result.map_error(types.Grant)
        Some(multiple) -> {
          use _ <- result.try(
            list.try_each(multiple, fn(r) {
              grant.resolve_audience(g, Some(r)) |> result.replace(Nil)
            })
            |> result.map_error(types.Grant),
          )
          Error(types.Grant(grant.AmbiguousAudience(multiple)))
        }
      }
  }
}

fn validate_refresh_client_policy(
  client: kukuri_client.Client,
  issuer_resource: ResourceUri,
  clean_scopes: List(Scope),
  effective_resources: List(ResourceUri),
  aud: ResourceUri,
) -> Result(Nil, UsecaseError) {
  let assert Ok(offline_scope) = mikoshi_kernel.new_scope("offline_access")
  use _ <- result.try(
    kukuri_client.validate_requested_scopes(client, [
      offline_scope,
      ..clean_scopes
    ])
    |> result.map_error(types.ClientPolicy),
  )
  let external_resources =
    [aud, ..effective_resources]
    |> list.filter(fn(r) { r != issuer_resource })
    |> list.unique
  kukuri_client.validate_requested_resources(client, external_resources)
  |> result.map_error(types.ClientPolicy)
}

fn check_successor_status_in_list(
  grant_tokens: List(RefreshTokenRecord),
  record: RefreshTokenRecord,
) -> #(refresh.SuccessorStatus, Option(RefreshTokenRecord)) {
  case refresh.refresh_token_state(record) {
    refresh.Rotated(successor_id:, ..) ->
      case
        list.find(grant_tokens, fn(rt) {
          refresh.refresh_token_id(rt) == successor_id
        })
      {
        Ok(succ) ->
          case refresh.refresh_token_state(succ) {
            refresh.Unused -> #(refresh.SuccessorUnused, Some(succ))
            refresh.Rotated(..) -> #(refresh.SuccessorUsed, Some(succ))
            refresh.Revoked(..) -> #(refresh.SuccessorRevoked, Some(succ))
          }
        Error(Nil) -> #(refresh.SuccessorMissing, None)
      }
    refresh.Unused | refresh.Revoked(..) -> #(refresh.SuccessorUnused, None)
  }
}

fn refresh_context(rt_id: RefreshTokenId, grant_id: GrantId) -> BitArray {
  let rt_bytes = <<mikoshi_kernel.refresh_token_id_to_string(rt_id):utf8>>
  let grant_bytes = <<mikoshi_kernel.grant_id_to_string(grant_id):utf8>>
  <<
    bit_array.byte_size(rt_bytes):32-big,
    rt_bytes:bits,
    bit_array.byte_size(grant_bytes):32-big,
    grant_bytes:bits,
  >>
}

fn load_active_signing_key_ref(
  repos: Repositories,
) -> Result(SigningKeyRef, UsecaseError) {
  use ring <- result.try(types.require_present(repos.get_keyring(), "keyring"))
  use active <- result.try(
    kukuri_keyring.signing_key(ring) |> result.map_error(types.Keyring),
  )
  use wrapped <- result.try(types.require_present(
    repos.get_private_key(active.id),
    "private_key",
  ))
  Ok(SigningKeyRef(
    id: active.id,
    public_key: active.public_key,
    wrapped_private_key: wrapped,
  ))
}

fn verify_active_signing_key_unchanged(
  repos: Repositories,
  expected_kid: KeyId,
) -> Result(Nil, UsecaseError) {
  use ring <- result.try(types.require_present(repos.get_keyring(), "keyring"))
  use active <- result.try(
    kukuri_keyring.signing_key(ring) |> result.map_error(types.Keyring),
  )
  case active.id == expected_kid {
    True -> Ok(Nil)
    False ->
      Error(
        types.Storage(store.Retryable("signing_key_changed_during_exchange")),
      )
  }
}

fn sign_access_token(
  deps: Deps,
  signing_key: #(KeyId, kukuri_keyring.PublicKeyJwk, BitArray),
  g: Grant,
  aud: ResourceUri,
  scopes: List(Scope),
  jti: String,
  now: Timestamp,
) -> Result(String, UsecaseError) {
  let #(kid, pub_key, priv) = signing_key
  use exp <- result.try(
    mikoshi_kernel.timestamp_add_seconds(
      now,
      deps.config.access_token_ttl_seconds,
    )
    |> result.map_error(types.Kernel),
  )
  let token_claims =
    claims.AccessTokenClaims(
      iss: deps.config.issuer,
      sub: grant.grant_subject(g),
      aud: aud,
      iat: now,
      exp: exp,
      jti: jti,
      client_id: grant.grant_client_id(g),
      scopes: scopes,
    )
  use claim_map <- result.try(
    claims.build_access_token_claims(token_claims)
    |> result.map_error(types.Claim),
  )
  deps.crypto.sign_rs256_jws(
    kid,
    pub_key,
    claims.AccessTokenJwt,
    priv,
    claim_map,
  )
  |> result.map_error(types.CryptoFailure)
}

fn sign_id_token(
  deps: Deps,
  signing_key: #(KeyId, kukuri_keyring.PublicKeyJwk, BitArray),
  g: Grant,
  nonce: Option(String),
  material_opt: Option(mikoshi_contracts.ClaimMaterial),
  jti: String,
  now: Timestamp,
) -> Result(String, UsecaseError) {
  let #(kid, pub_key, priv) = signing_key
  use exp <- result.try(
    mikoshi_kernel.timestamp_add_seconds(now, deps.config.id_token_ttl_seconds)
    |> result.map_error(types.Kernel),
  )
  let token_claims =
    claims.id_token_claims_from_grant(
      grant: g,
      iss: deps.config.issuer,
      iat: now,
      exp: exp,
      jti: jti,
      nonce: nonce,
    )
  use custom_claims <- result.try(
    deps.id_token_claims.resolve_claims(g, material_opt)
    |> result.map_error(map_id_token_claims_error),
  )
  use claim_map <- result.try(
    claims.build_id_token_claims(
      token_claims,
      grant.granted_scopes(g),
      custom_claims,
    )
    |> result.map_error(types.Claim),
  )
  deps.crypto.sign_rs256_jws(kid, pub_key, claims.IdTokenJwt, priv, claim_map)
  |> result.map_error(types.CryptoFailure)
}

fn map_id_token_claims_error(
  err: id_token_claims.IdTokenClaimsError,
) -> UsecaseError {
  case err {
    id_token_claims.SubjectInactive -> types.InactiveTokenSubject
    id_token_claims.TemporarilyUnavailable(reason) ->
      types.TokenClaimsUnavailable(reason)
    id_token_claims.InvalidClaims(claim_err) -> types.Claim(claim_err)
  }
}

/// RFC 7009 token revocation endpoint usecase.
/// Authenticates the calling client first, pre-hashes credentials outside any
/// transaction with fixed-size dummy inputs (preventing CPU amplification DoS),
/// verifies ownership in a non-locking read snapshot (preventing cross-client
/// grant lock contention and write TX overhead for stateless/unknown tokens),
/// and enters a write transaction only when revoking an owned grant/RT family.
pub fn revoke_token(
  deps deps: Deps,
  raw_token raw_token: String,
  token_type_hint _token_type_hint: Option(String),
  client_id client_id: ClientId,
  raw_client_secret raw_client_secret: Option(String),
) -> Result(Nil, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let client_secret_hash =
    types.prehash_client_secret(deps, client_id, raw_client_secret)
  let dummy_hash = types.precompute_dummy_hash(deps)
  let is_blank_token = string.trim(raw_token) == ""
  let dummy_rt_secret = "kukuri-dummy-rt-secret-0123456789abcdef0123"
  let #(parsed_rt, fallback_rt_hash) = case is_blank_token {
    True -> #(None, deps.crypto.refresh_token_hash(dummy_rt_secret))
    False ->
      case credential.parse_refresh_token(raw_token) {
        Ok(rt) -> {
          let gid = credential.refresh_token_grant_id(rt)
          let rt_id = credential.refresh_token_id(rt)
          let rt_secret = credential.refresh_token_secret(rt)
          let presented_hash = deps.crypto.refresh_token_hash(rt_secret)
          #(Some(#(gid, rt_id, presented_hash)), presented_hash)
        }
        Error(_) -> #(None, deps.crypto.refresh_token_hash(dummy_rt_secret))
      }
  }
  use pending_target <- result.try(
    types.with_read_tx(deps, fn(repos) {
      let snap_now = deps.clock.now()
      use client_opt <- result.try(
        repos.get_client(client_id) |> result.map_error(types.Storage),
      )
      use client <- result.try(case client_opt {
        Some(c) -> Ok(c)
        None -> {
          types.dummy_compare_client_secret(
            deps.crypto,
            client_secret_hash,
            dummy_hash,
          )
          Error(types.NotFound("client"))
        }
      })
      use _ <- result.try(types.verify_client_authentication_with_hash(
        deps.crypto,
        client,
        client_secret_hash,
        snap_now,
      ))
      use _ <- result.try(case is_blank_token {
        True ->
          Error(types.Credential(credential.InvalidCredentialFormat("token")))
        False -> Ok(Nil)
      })
      case parsed_rt {
        None -> {
          types.dummy_compare_with(deps.crypto, fallback_rt_hash, dummy_hash)
          Ok(None)
        }
        Some(#(gid, rt_id, presented_hash)) -> {
          use grant_opt <- result.try(
            repos.get_grant(gid) |> result.map_error(types.Storage),
          )
          case grant_opt {
            None -> {
              types.dummy_compare_with(deps.crypto, presented_hash, dummy_hash)
              Ok(None)
            }
            Some(g) ->
              case grant.grant_client_id(g) != client_id {
                True -> {
                  types.dummy_compare_with(
                    deps.crypto,
                    presented_hash,
                    dummy_hash,
                  )
                  Ok(None)
                }
                False -> {
                  use grant_tokens <- result.try(
                    repos.list_refresh_tokens_by_grant(gid)
                    |> result.map_error(types.Storage),
                  )
                  case
                    list.find(grant_tokens, fn(rt) {
                      refresh.refresh_token_id(rt) == rt_id
                    })
                  {
                    Error(Nil) -> {
                      types.dummy_compare_with(
                        deps.crypto,
                        presented_hash,
                        dummy_hash,
                      )
                      Ok(None)
                    }
                    Ok(rec) ->
                      case
                        deps.crypto.hash_equal(
                          presented_hash,
                          refresh.refresh_token_hash(rec),
                        )
                      {
                        False -> Ok(None)
                        True -> {
                          let all_revoked =
                            !grant.is_active(g)
                            && list.all(grant_tokens, fn(rt) {
                              case refresh.refresh_token_state(rt) {
                                refresh.Revoked(..) -> True
                                refresh.Unused | refresh.Rotated(..) -> False
                              }
                            })
                          case all_revoked {
                            True -> Ok(None)
                            False -> Ok(Some(#(gid, rt_id, presented_hash)))
                          }
                        }
                      }
                  }
                }
              }
          }
        }
      }
    }),
  )
  case pending_target {
    None -> Ok(Nil)
    Some(#(gid, rt_id, presented_hash)) ->
      types.with_optional_grant_revocation_tx(deps, fn(repos) {
        let now = deps.clock.now()
        use client_opt <- result.try(
          repos.get_client(client_id) |> result.map_error(types.Storage),
        )
        use client <- result.try(case client_opt {
          Some(c) -> Ok(c)
          None -> {
            types.dummy_compare_client_secret(
              deps.crypto,
              client_secret_hash,
              dummy_hash,
            )
            Error(types.NotFound("client"))
          }
        })
        use _ <- result.try(types.verify_client_authentication_with_hash(
          deps.crypto,
          client,
          client_secret_hash,
          now,
        ))
        use grant_opt <- result.try(
          repos.get_grant(gid) |> result.map_error(types.Storage),
        )
        case grant_opt {
          None -> Ok(types.NoMatchingGrantToRevokeTx(Nil))
          Some(g) ->
            case grant.grant_client_id(g) != client_id {
              True -> Ok(types.NoMatchingGrantToRevokeTx(Nil))
              False -> {
                use grant_tokens <- result.try(
                  repos.list_refresh_tokens_by_grant(gid)
                  |> result.map_error(types.Storage),
                )
                case
                  list.find(grant_tokens, fn(rt) {
                    refresh.refresh_token_id(rt) == rt_id
                  })
                {
                  Error(Nil) -> Ok(types.NoMatchingGrantToRevokeTx(Nil))
                  Ok(rec) ->
                    case
                      deps.crypto.hash_equal(
                        presented_hash,
                        refresh.refresh_token_hash(rec),
                      )
                    {
                      False -> Ok(types.NoMatchingGrantToRevokeTx(Nil))
                      True -> {
                        use receipt <- result.try(
                          types.persist_revoked_grant_with_loaded_tokens(
                            repos,
                            g,
                            grant_tokens,
                            now,
                            grant.UserRevoked,
                          ),
                        )
                        Ok(types.GrantRevokedTx(receipt: receipt, value: Nil))
                      }
                    }
                }
              }
            }
        }
      })
  }
}

/// Runs client authentication and R-64 compromised-replay detection before an
/// HTTP adapter returns a `400 invalid_scope` / `400 invalid_target` error on a
/// refresh request with malformed `scope` or `resource` parameters.
pub fn guard_refresh_before_param_error(
  deps deps: Deps,
  raw_refresh_token raw_refresh_token: String,
  client_id client_id: ClientId,
  raw_client_secret raw_client_secret: Option(String),
) -> Result(Nil, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let client_secret_hash =
    types.prehash_client_secret(deps, client_id, raw_client_secret)
  let dummy_hash = types.precompute_dummy_hash(deps)
  let parsed_rt = case credential.parse_refresh_token(raw_refresh_token) {
    Ok(rt) -> {
      let gid = credential.refresh_token_grant_id(rt)
      let rt_id = credential.refresh_token_id(rt)
      let rt_secret = credential.refresh_token_secret(rt)
      let presented_hash = deps.crypto.refresh_token_hash(rt_secret)
      Some(#(gid, rt_id, presented_hash))
    }
    Error(_) -> {
      types.dummy_hash_check_with(deps.crypto, raw_refresh_token, dummy_hash)
      None
    }
  }
  use replay_target <- result.try(
    types.with_read_tx(deps, fn(repos) {
      let snap_now = deps.clock.now()
      use client_opt <- result.try(
        repos.get_client(client_id) |> result.map_error(types.Storage),
      )
      use client <- result.try(case client_opt {
        Some(c) -> Ok(c)
        None -> {
          types.dummy_compare_client_secret(
            deps.crypto,
            client_secret_hash,
            dummy_hash,
          )
          Error(types.NotFound("client"))
        }
      })
      use _ <- result.try(types.verify_client_authentication_with_hash(
        deps.crypto,
        client,
        client_secret_hash,
        snap_now,
      ))
      case parsed_rt {
        None -> Ok(None)
        Some(#(gid, rt_id, presented_hash)) ->
          case
            read_and_verify_refresh_target(
              deps,
              repos,
              gid,
              rt_id,
              presented_hash,
              dummy_hash,
              client_id,
            )
          {
            Error(types.Storage(err)) -> Error(types.Storage(err))
            Error(_) -> Ok(None)
            Ok(#(g, grant_tokens, record)) -> {
              let #(successor_status, _succ_opt) =
                check_successor_status_in_list(grant_tokens, record)
              case
                refresh.evaluate_presentation_with_grace(
                  record: record,
                  now: snap_now,
                  successor_status: successor_status,
                  requested_scopes: grant.granted_scopes(g),
                  requested_resources: grant.granted_resources(g),
                  grace_seconds: deps.config.refresh_grace_seconds,
                  resolve_aud: fn() { Ok(grant.grant_issuer_resource(g)) },
                )
              {
                Ok(refresh.CompromisedReplayDetected(..)) ->
                  Ok(Some(#(gid, rt_id, presented_hash)))
                _ -> Ok(None)
              }
            }
          }
      }
    }),
  )
  case replay_target {
    None -> Ok(Nil)
    Some(#(gid, rt_id, presented_hash)) ->
      types.with_verdict_tx(deps, fn(repos) {
        let now = deps.clock.now()
        use client <- result.try(types.require_client_with_dummy(
          deps.crypto,
          repos,
          client_id,
          client_secret_hash,
          dummy_hash,
        ))
        use _ <- result.try(types.verify_client_authentication_with_hash(
          deps.crypto,
          client,
          client_secret_hash,
          now,
        ))
        use #(g, grant_tokens, record) <- result.try(
          read_and_verify_refresh_target(
            deps,
            repos,
            gid,
            rt_id,
            presented_hash,
            dummy_hash,
            client_id,
          ),
        )
        let #(successor_status, _succ_opt) =
          check_successor_status_in_list(grant_tokens, record)
        use outcome <- result.try(
          refresh.evaluate_presentation_with_grace(
            record: record,
            now: now,
            successor_status: successor_status,
            requested_scopes: grant.granted_scopes(g),
            requested_resources: grant.granted_resources(g),
            grace_seconds: deps.config.refresh_grace_seconds,
            resolve_aud: fn() { Ok(grant.grant_issuer_resource(g)) },
          )
          |> result.map_error(types.Refresh),
        )
        case outcome {
          refresh.CompromisedReplayDetected(reason: latest_reason, ..) ->
            types.commit_replay_revocation_penalty(
              repos,
              g,
              grant_tokens,
              latest_reason,
              now,
            )
          refresh.GraceClockSkew -> Error(types.GraceClockSkew)
          refresh.RejectedRevoked -> Error(types.RefreshTokenRevoked)
          refresh.RejectedExpired -> Error(types.RefreshTokenExpired)
          refresh.RejectedSuccessorMissing ->
            Error(types.NotFound("refresh_token_successor"))
          refresh.ReplayWithinGrace(..)
          | refresh.RotateNew(..)
          | refresh.GraceParameterMismatch(..) -> Ok(types.CommitOk(Nil))
        }
      })
  }
}

/// Authenticates a client in constant time and verifies that its profile is
/// `ConfidentialClient` (returning `ClientPolicy(ClientIsNotConfidential(_))`
/// for `PublicClient`). Used by `POST /oauth/token` (`grant_type=client_credentials`)
/// before surfacing syntactic parameter errors so anti-oracle ordering holds.
pub fn authenticate_confidential_client_only(
  deps: Deps,
  client_id: ClientId,
  raw_client_secret: Option(String),
) -> Result(Nil, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let client_secret_hash =
    types.prehash_client_secret(deps, client_id, raw_client_secret)
  let dummy_hash = types.precompute_dummy_hash(deps)
  types.with_read_tx(deps, fn(repos) {
    let now = deps.clock.now()
    use client <- result.try(load_and_verify_confidential_client(
      deps,
      repos,
      client_id,
      client_secret_hash,
      dummy_hash,
      now,
    ))
    let _ = client
    Ok(Nil)
  })
}

/// Issues a stateless RFC 9068 `at+jwt` Access Token for an authenticated
/// `ConfidentialClient` (`grant_type=client_credentials`, RFC 6749 §4.4).
/// Performs zero DB writes and zero crypto inside the read-only snapshot.
pub fn issue_client_credentials_token(
  deps deps: Deps,
  client_id client_id: ClientId,
  raw_client_secret raw_client_secret: Option(String),
  requested_scopes requested_scopes: Option(List(Scope)),
  requested_resource requested_resource: Option(ResourceUri),
) -> Result(ClientCredentialsTokenResponse, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  // Phase 0: Pre-hash client secret and dummy digest outside any transaction.
  let client_secret_hash =
    types.prehash_client_secret(deps, client_id, raw_client_secret)
  let dummy_hash = types.precompute_dummy_hash(deps)
  // Phase 1: Consistent read-only snapshot in DAG order Client (1) -> Keyring (8) -> PrivateKey (9).
  use #(now, scopes, aud, signing_key) <- result.try(
    types.with_read_tx(deps, fn(repos) {
      let now = deps.clock.now()
      use client <- result.try(load_and_verify_confidential_client(
        deps,
        repos,
        client_id,
        client_secret_hash,
        dummy_hash,
        now,
      ))
      use scopes <- result.try(resolve_client_credentials_scopes(
        client,
        requested_scopes,
      ))
      use aud <- result.try(resolve_client_credentials_audience(
        deps.config.issuer,
        client,
        requested_resource,
      ))
      use signing_key <- result.try(load_active_signing_key_ref(repos))
      Ok(#(now, scopes, aud, signing_key))
    }),
  )
  // Phase 2: Generate JTI, unwrap private key, and sign RS256 at+jwt outside any transaction.
  let access_jti = "jti-" <> deps.crypto.random_token()
  use priv <- result.try(
    deps.key_protector.unwrap_private_key(
      signing_key.id,
      signing_key.wrapped_private_key,
    )
    |> result.map_error(types.CryptoFailure),
  )
  use subject <- result.try(
    mikoshi_kernel.new_subject(mikoshi_kernel.client_id_to_string(client_id))
    |> result.map_error(types.Kernel),
  )
  use exp <- result.try(
    mikoshi_kernel.timestamp_add_seconds(
      now,
      deps.config.access_token_ttl_seconds,
    )
    |> result.map_error(types.Kernel),
  )
  let token_claims =
    claims.AccessTokenClaims(
      iss: deps.config.issuer,
      sub: subject,
      aud: aud,
      iat: now,
      exp: exp,
      jti: access_jti,
      client_id: client_id,
      scopes: scopes,
    )
  use claim_map <- result.try(
    claims.build_access_token_claims(token_claims)
    |> result.map_error(types.Claim),
  )
  use access_token <- result.try(
    deps.crypto.sign_rs256_jws(
      signing_key.id,
      signing_key.public_key,
      claims.AccessTokenJwt,
      priv,
      claim_map,
    )
    |> result.map_error(types.CryptoFailure),
  )
  Ok(ClientCredentialsTokenResponse(
    access_token: access_token,
    token_type: "Bearer",
    expires_in: deps.config.access_token_ttl_seconds,
    aud: aud,
    scopes: scopes,
  ))
}

fn load_and_verify_confidential_client(
  deps: Deps,
  repos: Repositories,
  client_id: ClientId,
  client_secret_hash: types.PrehashedClientSecret,
  dummy_hash: TokenHash,
  now: Timestamp,
) -> Result(kukuri_client.Client, UsecaseError) {
  use client_opt <- result.try(
    repos.get_client(client_id) |> result.map_error(types.Storage),
  )
  use client <- result.try(case client_opt {
    Some(c) -> Ok(c)
    None -> {
      types.dummy_compare_client_secret(
        deps.crypto,
        client_secret_hash,
        dummy_hash,
      )
      Error(types.NotFound("client"))
    }
  })
  use _ <- result.try(types.verify_client_authentication_with_hash(
    deps.crypto,
    client,
    client_secret_hash,
    now,
  ))
  case kukuri_client.is_confidential(client) {
    True -> Ok(client)
    False ->
      Error(
        types.ClientPolicy(kukuri_client.ClientIsNotConfidential(client_id)),
      )
  }
}

fn resolve_client_credentials_scopes(
  client: kukuri_client.Client,
  requested_scopes: Option(List(Scope)),
) -> Result(List(Scope), UsecaseError) {
  case requested_scopes {
    Some(raw_scopes) -> {
      use clean_scopes <- result.try(
        grant.normalize_scopes(raw_scopes)
        |> result.replace_error(types.ClientCredentials(
          types.NoAllowedApiScopes,
        )),
      )
      use _ <- result.try(
        case
          list.find(clean_scopes, fn(s) { !mikoshi_kernel.is_api_scope(s) })
        {
          Ok(non_api) ->
            Error(types.ClientCredentials(types.NonApiScopeNotAllowed(non_api)))
          Error(Nil) -> Ok(Nil)
        },
      )
      use _ <- result.try(
        kukuri_client.validate_requested_scopes(client, clean_scopes)
        |> result.map_error(types.ClientPolicy),
      )
      Ok(clean_scopes)
    }
    None -> {
      let api_scopes =
        kukuri_client.client_allowed_scopes(client)
        |> list.filter(mikoshi_kernel.is_api_scope)
      case api_scopes {
        [] -> Error(types.ClientCredentials(types.NoAllowedApiScopes))
        _ -> Ok(api_scopes)
      }
    }
  }
}

fn resolve_client_credentials_audience(
  issuer: mikoshi_kernel.IssuerUri,
  client: kukuri_client.Client,
  requested_resource: Option(ResourceUri),
) -> Result(ResourceUri, UsecaseError) {
  let external_allowed =
    kukuri_client.client_allowed_resources(client)
    |> list.filter(fn(r) { !is_same_canonical_issuer_uri(r, issuer) })
  case requested_resource {
    Some(res) ->
      case is_same_canonical_issuer_uri(res, issuer) {
        True ->
          Error(
            types.ClientCredentials(types.SelfIssuerAudienceNotAllowed(res)),
          )
        False ->
          case list.contains(external_allowed, res) {
            True -> Ok(res)
            False ->
              Error(types.ClientPolicy(kukuri_client.ResourceNotAllowed(res)))
          }
      }
    None ->
      case external_allowed {
        [only] -> Ok(only)
        [] -> Error(types.ClientCredentials(types.NoAllowedExternalResource))
        multiple ->
          Error(
            types.ClientCredentials(types.AmbiguousExternalResource(multiple)),
          )
      }
  }
}

fn is_same_canonical_issuer_uri(
  res: ResourceUri,
  issuer: mikoshi_kernel.IssuerUri,
) -> Bool {
  let raw_res = mikoshi_kernel.resource_uri_to_string(res)
  let raw_iss = mikoshi_kernel.issuer_uri_to_string(issuer)
  case uri.parse(raw_res), uri.parse(raw_iss) {
    Ok(u_res), Ok(u_iss) -> canonical_uri_key(u_res) == canonical_uri_key(u_iss)
    _, _ -> raw_res == raw_iss
  }
}

fn canonical_uri_key(
  parsed: uri.Uri,
) -> #(
  Option(String),
  Option(String),
  Option(String),
  Option(Int),
  String,
  Option(String),
) {
  let scheme = option.map(parsed.scheme, string.lowercase)
  let host = option.map(parsed.host, string.lowercase)
  let port = case scheme, parsed.port {
    Some("https"), Some(443) -> None
    Some("http"), Some(80) -> None
    _, other -> other
  }
  let path = case string.ends_with(parsed.path, "/") {
    True -> string.drop_end(parsed.path, 1)
    False -> parsed.path
  }
  #(scheme, parsed.userinfo, host, port, path, parsed.query)
}
