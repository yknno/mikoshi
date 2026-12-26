import gleam/bit_array
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import kukuri/port/store.{type Repositories}
import kukuri/usecase/types.{
  type Deps, type TokenResponse, type UsecaseError, TokenResponse,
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
  type ClientId, type GrantId, type RedirectUri, type RefreshTokenId,
  type ResourceUri, type Scope, type Timestamp,
}
import mikoshi_kernel/credential

type RefreshTxOutcome {
  IssuedTokens(TokenResponse)
  CommittedReplayRevocation(grant_id: GrantId, reason: String)
}

type CodeExchangeTxOutcome {
  CodeExchangeIssued(TokenResponse)
  CommittedCodeReuseRevocation(grant_id: GrantId)
}

pub fn exchange_authorization_code(
  deps deps: Deps,
  raw_code raw_code: String,
  pkce_verifier pkce_verifier: String,
  client_id client_id: ClientId,
  redirect_uri redirect_uri: RedirectUri,
  raw_client_secret raw_client_secret: Option(String),
  requested_resource requested_resource: Option(ResourceUri),
) -> Result(TokenResponse, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let tx_result =
    types.with_tx(deps, fn(repos) {
      let now = deps.clock.now()
      use client <- result.try(types.require_client(repos, client_id))
      use _ <- result.try(types.verify_client_authentication(
        deps.crypto,
        client,
        raw_client_secret,
        now,
      ))
      use parsed_code <- result.try(
        case credential.parse_authorization_code(raw_code) {
          Ok(c) -> Ok(c)
          Error(_) -> {
            types.dummy_hash_check(deps, raw_code)
            Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))
          }
        },
      )
      let flow_id = credential.authorization_code_flow_id(parsed_code)
      let code_secret = credential.authorization_code_secret(parsed_code)
      let code_hash = deps.crypto.sha256_hash(<<code_secret:utf8>>)
      use flow <- result.try(case repos.get_flow(flow_id) {
        Ok(Some(f)) ->
          case kukuri_flow.flow_state(f) {
            kukuri_flow.AuthorizationCodeIssued(
              code_hash: expected_code_hash,
              ..,
            )
            | kukuri_flow.FlowTerminated(
                reason: kukuri_flow.CodeConsumed(
                  code_hash: expected_code_hash,
                  ..,
                ),
                ..,
              ) ->
              case deps.crypto.hash_equal(code_hash, expected_code_hash) {
                True -> Ok(f)
                False -> Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))
              }
            _ -> {
              types.dummy_compare_hash(deps, code_hash)
              Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))
            }
          }
        Ok(None) -> {
          types.dummy_compare_hash(deps, code_hash)
          Error(types.Flow(kukuri_flow.InvalidAuthorizationCode))
        }
        Error(err) -> Error(types.Storage(err))
      })
      use grant_id <- result.try(
        mikoshi_kernel.new_grant_id("grant-" <> deps.crypto.random_token())
        |> result.map_error(types.Kernel),
      )
      use session_opt <- result.try(case kukuri_flow.flow_state(flow) {
        kukuri_flow.AuthorizationCodeIssued(session_id:, ..) ->
          case kukuri_flow.flow_request(flow).client_id == client_id {
            True ->
              repos.get_session(session_id) |> result.map_error(types.Storage)
            False -> Ok(None)
          }
        _ -> Ok(None)
      })
      use outcome <- result.try(
        kukuri_flow.consume_authorization_code(
          flow: flow,
          presented_code_hash: code_hash,
          pkce_verifier: pkce_verifier,
          session: session_opt,
          client_id: client_id,
          redirect_uri: redirect_uri,
          grant_id: grant_id,
          now: now,
          hash_equal: deps.crypto.hash_equal,
          pkce_verify: deps.crypto.pkce_s256_verify,
        )
        |> result.map_error(fn(err) {
          case err {
            kukuri_flow.InvalidFlowState(..) ->
              types.Flow(kukuri_flow.InvalidAuthorizationCode)
            other -> types.Flow(other)
          }
        }),
      )
      case outcome {
        kukuri_flow.AuthorizationCodeReused(grant_id: reused_gid) -> {
          use grant_opt <- result.try(
            repos.get_grant(reused_gid) |> result.map_error(types.Storage),
          )
          use _ <- result.try(case grant_opt {
            Some(g) ->
              case grant.is_active(g) {
                True -> {
                  use revoked <- result.try(
                    grant.revoke(g, now, grant.CodeReuseDetected)
                    |> result.map_error(types.Grant),
                  )
                  repos.update_grant(revoked) |> result.map_error(types.Storage)
                }
                False -> Ok(Nil)
              }
            None -> Ok(Nil)
          })
          use _ <- result.try(types.revoke_grant_refresh_tokens(
            repos,
            reused_gid,
            now,
            refresh.RevokedByGrantRevocation,
          ))
          Ok(CommittedCodeReuseRevocation(grant_id: reused_gid))
        }
        kukuri_flow.CodeConsumedAccepted(consumed) -> {
          use _ <- result.try(
            case
              kukuri_client.is_allowed_redirect_uri(
                client,
                consumed.request.redirect_uri,
              )
            {
              True -> Ok(Nil)
              False ->
                Error(
                  types.Flow(kukuri_flow.RedirectUriNotAllowed(
                    consumed.request.redirect_uri,
                  )),
                )
            },
          )
          use _ <- result.try(
            kukuri_client.validate_requested_scopes(
              client,
              consumed.request.scopes,
            )
            |> result.map_error(types.ClientPolicy),
          )
          use _ <- result.try(
            kukuri_client.validate_requested_resources(
              client,
              consumed.request.resources,
            )
            |> result.map_error(types.ClientPolicy),
          )
          use session <- result.try(case session_opt {
            Some(s) -> Ok(s)
            None -> Error(types.NotFound("session"))
          })

          let subject =
            mikoshi_contracts.external_login_subject(consumed.login_result)
          use consent_opt <- result.try(
            repos.get_consent(subject, client_id)
            |> result.map_error(types.Storage),
          )
          use _ <- result.try(case consent_opt {
            None -> Error(types.ConsentNotCovered)
            Some(stored_consent) ->
              case
                consent.should_skip_consent(
                  stored_consent,
                  consumed.request.scopes,
                  consumed.request.resources,
                  now,
                )
              {
                Ok(True) -> Ok(Nil)
                Ok(False) -> Error(types.ConsentNotCovered)
                Error(err) -> Error(types.Consent(err))
              }
          })
          let sid_str =
            kukuri_session.oidc_sid_to_string(kukuri_session.session_oidc_sid(
              session,
            ))
          let clamped_auth_time =
            mikoshi_kernel.timestamp_min(
              mikoshi_contracts.external_login_authenticated_at(
                consumed.login_result,
              ),
              now,
            )
          use auth_context <- result.try(
            grant.new_auth_context(
              sid: sid_str,
              auth_time: clamped_auth_time,
              amr: mikoshi_contracts.external_login_amr(consumed.login_result),
              acr: mikoshi_contracts.external_login_acr(consumed.login_result),
            )
            |> result.map_error(types.Grant),
          )
          use new_grant <- result.try(
            grant.new(
              id: grant_id,
              subject: subject,
              client_id: client_id,
              session_id: consumed.session_id,
              issuer_resource: mikoshi_kernel.issuer_uri_to_resource_uri(
                deps.config.issuer,
              ),
              scopes: consumed.request.scopes,
              resources: consumed.request.resources,
              auth_context: auth_context,
              created_at: now,
            )
            |> result.map_error(types.Grant),
          )
          // Insert brand-new grant BEFORE update_flow(CodeConsumed(grant_id:))
          // to satisfy immediate PostgreSQL FK on flows.consumed_grant_id -> grants(id).
          use _ <- result.try(
            repos.insert_grant(new_grant) |> result.map_error(types.Storage),
          )
          // Keep Flow -> Session update order matching the global locking DAG.
          use _ <- result.try(
            repos.update_flow(consumed.flow) |> result.map_error(types.Storage),
          )

          // Register client BCL target on the session if configured.
          use _ <- result.try(
            case kukuri_client.client_backchannel_logout_uri(client) {
              None -> Ok(Nil)
              Some(bcl_uri) -> {
                use updated_sess <- result.try(
                  kukuri_session.register_bcl_target(
                    session,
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

          use aud <- result.try(
            grant.resolve_audience(new_grant, requested_resource)
            |> result.map_error(types.Grant),
          )
          let all_granted_scopes = grant.granted_scopes(new_grant)
          let access_scopes =
            grant.scopes_for_audience(new_grant, all_granted_scopes, aud)
          let material =
            mikoshi_contracts.external_login_claim_material(
              consumed.login_result,
            )
          use signing_key <- result.try(load_active_signing_key(deps, repos))
          use access_token <- result.try(sign_access_token(
            deps,
            signing_key,
            new_grant,
            aud,
            access_scopes,
            now,
          ))
          use id_token <- result.try(
            case list.any(all_granted_scopes, mikoshi_kernel.is_openid_scope) {
              False -> Ok(None)
              True ->
                sign_id_token(
                  deps,
                  signing_key,
                  new_grant,
                  consumed.request.nonce,
                  material,
                  now,
                )
                |> result.map(Some)
            },
          )

          use refresh_token <- result.try(
            case
              list.any(
                consumed.request.scopes,
                mikoshi_kernel.is_offline_access_scope,
              )
            {
              False -> Ok(None)
              True -> {
                let rt_secret = deps.crypto.random_token()
                use rt_id <- result.try(
                  mikoshi_kernel.new_refresh_token_id(
                    "rt-" <> deps.crypto.random_token(),
                  )
                  |> result.map_error(types.Kernel),
                )
                use rt_cred <- result.try(
                  credential.new_refresh_token(grant_id, rt_id, rt_secret)
                  |> result.map_error(types.Credential),
                )
                use abs_exp <- result.try(
                  mikoshi_kernel.timestamp_add_seconds(
                    now,
                    deps.config.refresh_absolute_ttl_seconds,
                  )
                  |> result.map_error(types.Kernel),
                )
                use rt_record <- result.try(
                  refresh.new(
                    id: rt_id,
                    grant_id: grant_id,
                    token_hash: deps.crypto.refresh_token_hash(rt_secret),
                    issued_at: now,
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

          Ok(
            CodeExchangeIssued(TokenResponse(
              access_token: access_token,
              id_token: id_token,
              refresh_token: refresh_token,
              token_type: "Bearer",
              expires_in: deps.config.access_token_ttl_seconds,
              aud: aud,
            )),
          )
        }
      }
    })

  case tx_result {
    Ok(CodeExchangeIssued(resp)) -> Ok(resp)
    Ok(CommittedCodeReuseRevocation(grant_id:)) ->
      Error(types.AuthorizationCodeReused(grant_id: grant_id))
    Error(err) -> Error(err)
  }
}

/// Rotates a refresh token with a 10-second deterministic HMAC successor grace window.
/// Reads/locks `Grant` before `RefreshToken` (top-down order) and verifies both
/// `grant_id` binding and constant-time secret hash BEFORE inspecting client
/// mismatch or grant revocation (anti-oracle). On compromised replay detection,
/// the grant and tokens are revoked and **committed** before returning
/// `Error(ReplayDetected(...))`.
pub fn exchange_refresh_token(
  deps deps: Deps,
  raw_refresh_token raw_refresh_token: String,
  client_id client_id: ClientId,
  raw_client_secret raw_client_secret: Option(String),
  requested_scopes requested_scopes: Option(List(Scope)),
  requested_resources requested_resources: Option(List(ResourceUri)),
  requested_aud requested_aud: Option(ResourceUri),
) -> Result(TokenResponse, UsecaseError) {
  use _ <- result.try(types.ensure_valid_config(deps))
  let tx_result =
    types.with_tx(deps, fn(repos) {
      let now = deps.clock.now()
      use client <- result.try(types.require_client(repos, client_id))
      use _ <- result.try(types.verify_client_authentication(
        deps.crypto,
        client,
        raw_client_secret,
        now,
      ))
      use parsed_rt <- result.try(
        case credential.parse_refresh_token(raw_refresh_token) {
          Ok(rt) -> Ok(rt)
          Error(_) -> {
            types.dummy_hash_check(deps, raw_refresh_token)
            Error(types.NotFound("refresh_token"))
          }
        },
      )
      let gid = credential.refresh_token_grant_id(parsed_rt)
      let rt_id = credential.refresh_token_id(parsed_rt)
      let rt_secret = credential.refresh_token_secret(parsed_rt)
      let presented_hash = deps.crypto.refresh_token_hash(rt_secret)
      // Lock/read Grant FIRST, RefreshToken SECOND to prevent deadlocks with cascade revocation.
      use g <- result.try(case repos.get_grant(gid) {
        Ok(Some(grant_rec)) -> Ok(grant_rec)
        Ok(None) -> {
          types.dummy_compare_hash(deps, presented_hash)
          Error(types.NotFound("refresh_token"))
        }
        Error(err) -> Error(types.Storage(err))
      })
      use record <- result.try(case repos.get_refresh_token(rt_id) {
        Ok(Some(rt_rec)) -> Ok(rt_rec)
        Ok(None) -> {
          types.dummy_compare_hash(deps, presented_hash)
          Error(types.NotFound("refresh_token"))
        }
        Error(err) -> Error(types.Storage(err))
      })
      let hash_ok =
        deps.crypto.hash_equal(
          presented_hash,
          refresh.refresh_token_hash(record),
        )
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

      use #(successor_status, successor_opt) <- result.try(
        check_successor_status(repos, record),
      )
      use outcome <- result.try(
        refresh.evaluate_presentation_with_grace(
          record: record,
          now: now,
          successor_status: successor_status,
          requested_scopes: effective_scopes,
          requested_resources: effective_resources,
          grace_seconds: deps.config.refresh_grace_seconds,
          resolve_aud: fn() {
            resolve_refresh_audience(
              g,
              normalized_requested_resources,
              requested_aud,
            )
          },
        ),
      )
      case outcome {
        refresh.RejectedRevoked -> Error(types.RefreshTokenRevoked)
        refresh.RejectedSuccessorMissing ->
          Error(types.NotFound("refresh_token_successor"))
        refresh.RejectedExpired -> Error(types.RefreshTokenExpired)
        refresh.GraceClockSkew -> Error(types.GraceClockSkew)
        refresh.GraceParameterMismatch(..) ->
          Error(types.GraceParameterMismatch)
        refresh.CompromisedReplayDetected(grant_id:, reason:) -> {
          use revoked_grant <- result.try(
            grant.revoke(g, now, grant.ReplayDetected)
            |> result.map_error(types.Grant),
          )
          use _ <- result.try(
            repos.update_grant(revoked_grant) |> result.map_error(types.Storage),
          )
          use _ <- result.try(types.revoke_grant_refresh_tokens(
            repos,
            grant_id,
            now,
            refresh.RevokedByReplayDetection,
          ))
          Ok(CommittedReplayRevocation(grant_id: grant_id, reason: reason))
        }
        refresh.ReplayWithinGrace(rotation_salt:, resolved_aud: aud, ..) -> {
          use #(_clean_scopes, access_scopes) <- result.try(
            validate_refresh_permissions_and_scopes(
              client,
              g,
              issuer_resource,
              effective_scopes,
              effective_resources,
              aud,
            ),
          )
          use succ <- result.try(case successor_opt {
            Some(s) -> Ok(s)
            None -> Error(types.NotFound("refresh_token_successor"))
          })
          use _ <- result.try(case refresh.refresh_token_grant_id(succ) == gid {
            True -> Ok(Nil)
            False ->
              Error(types.CryptoFailure("refresh successor grant mismatch"))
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
          let ctx = refresh_context(refresh.refresh_token_id(record), gid)
          use derived_secret <- result.try(
            deps.crypto.derive_refresh_successor(rt_secret, ctx, rotation_salt)
            |> result.map_error(types.CryptoFailure),
          )
          let derived_hash = deps.crypto.refresh_token_hash(derived_secret)
          use _ <- result.try(
            case
              deps.crypto.hash_equal(
                derived_hash,
                refresh.refresh_token_hash(succ),
              )
            {
              True -> Ok(Nil)
              False ->
                Error(types.CryptoFailure(
                  "derived refresh successor hash mismatch",
                ))
            },
          )
          use succ_rt <- result.try(
            credential.new_refresh_token(
              gid,
              refresh.refresh_token_id(succ),
              derived_secret,
            )
            |> result.map_error(types.Credential),
          )
          use signing_key <- result.try(load_active_signing_key(deps, repos))
          use access_token <- result.try(sign_access_token(
            deps,
            signing_key,
            g,
            aud,
            access_scopes,
            now,
          ))
          Ok(
            IssuedTokens(TokenResponse(
              access_token: access_token,
              id_token: None,
              refresh_token: Some(succ_rt),
              token_type: "Bearer",
              expires_in: deps.config.access_token_ttl_seconds,
              aud: aud,
            )),
          )
        }
        refresh.RotateNew(resolved_aud: aud) -> {
          use #(clean_scopes, access_scopes) <- result.try(
            validate_refresh_permissions_and_scopes(
              client,
              g,
              issuer_resource,
              effective_scopes,
              effective_resources,
              aud,
            ),
          )
          // Forward secrecy: scrub rotation_salt on ancestor Rotated tokens once
          // their successor is rotated to a new token.
          use grant_tokens <- result.try(
            repos.list_refresh_tokens_by_grant(gid)
            |> result.map_error(types.Storage),
          )
          use _ <- result.try(
            list.try_each(grant_tokens, fn(anc) {
              case refresh.refresh_token_state(anc) {
                refresh.Rotated(rotation_salt: Some(_), ..) ->
                  repos.update_refresh_token(refresh.clear_rotation_salt(anc))
                  |> result.map_error(types.Storage)
                _ -> Ok(Nil)
              }
            }),
          )
          // `from_stored` + `evaluate_presentation` guarantee
          // `max(now, issued_at) < idle_expires_at <= absolute_expires_at`.
          let effective_rotated_at =
            mikoshi_kernel.timestamp_max(
              now,
              refresh.refresh_token_issued_at(record),
            )
          let rotation_salt = deps.crypto.random_bytes(32)
          let ctx = refresh_context(refresh.refresh_token_id(record), gid)
          use next_secret <- result.try(
            deps.crypto.derive_refresh_successor(rt_secret, ctx, rotation_salt)
            |> result.map_error(types.CryptoFailure),
          )
          use next_rt_id <- result.try(
            mikoshi_kernel.new_refresh_token_id(
              "rt-" <> deps.crypto.random_token(),
            )
            |> result.map_error(types.Kernel),
          )
          use next_rt <- result.try(
            credential.new_refresh_token(gid, next_rt_id, next_secret)
            |> result.map_error(types.Credential),
          )
          use next_record <- result.try(
            refresh.new(
              id: next_rt_id,
              grant_id: gid,
              token_hash: deps.crypto.refresh_token_hash(next_secret),
              issued_at: effective_rotated_at,
              idle_ttl_seconds: deps.config.refresh_idle_ttl_seconds,
              absolute_expires_at: refresh.refresh_token_absolute_expires_at(
                record,
              ),
            )
            |> result.map_error(types.Refresh),
          )
          use rotated_current <- result.try(
            refresh.mark_rotated(
              record: record,
              rotated_at: effective_rotated_at,
              successor_id: next_rt_id,
              rotation_salt: rotation_salt,
              requested_scopes: clean_scopes,
              requested_resources: effective_resources,
              resolved_aud: aud,
            )
            |> result.map_error(types.Refresh),
          )
          let to_persist_current = case deps.config.refresh_grace_seconds <= 0 {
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

          use signing_key <- result.try(load_active_signing_key(deps, repos))
          use access_token <- result.try(sign_access_token(
            deps,
            signing_key,
            g,
            aud,
            access_scopes,
            now,
          ))
          Ok(
            IssuedTokens(TokenResponse(
              access_token: access_token,
              id_token: None,
              refresh_token: Some(next_rt),
              token_type: "Bearer",
              expires_in: deps.config.access_token_ttl_seconds,
              aud: aud,
            )),
          )
        }
      }
    })

  case tx_result {
    Ok(IssuedTokens(resp)) -> Ok(resp)
    Ok(CommittedReplayRevocation(grant_id:, reason:)) ->
      Error(types.ReplayDetected(grant_id: grant_id, reason: reason))
    Error(err) -> Error(err)
  }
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

fn check_successor_status(
  repos: Repositories,
  record: RefreshTokenRecord,
) -> Result(
  #(refresh.SuccessorStatus, Option(RefreshTokenRecord)),
  UsecaseError,
) {
  case refresh.refresh_token_state(record) {
    refresh.Rotated(successor_id:, ..) -> {
      use succ_opt <- result.try(
        repos.get_refresh_token(successor_id) |> result.map_error(types.Storage),
      )
      case succ_opt {
        Some(succ) ->
          case refresh.refresh_token_state(succ) {
            refresh.Unused -> Ok(#(refresh.SuccessorUnused, Some(succ)))
            refresh.Rotated(..) -> Ok(#(refresh.SuccessorUsed, Some(succ)))
            refresh.Revoked(..) -> Ok(#(refresh.SuccessorRevoked, Some(succ)))
          }
        None -> Ok(#(refresh.SuccessorMissing, None))
      }
    }
    refresh.Unused | refresh.Revoked(..) -> Ok(#(refresh.SuccessorUnused, None))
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

fn load_active_signing_key(
  deps: Deps,
  repos: Repositories,
) -> Result(
  #(mikoshi_kernel.KeyId, kukuri_keyring.PublicKeyJwk, BitArray),
  UsecaseError,
) {
  use ring <- result.try(types.require_present(repos.get_keyring(), "keyring"))
  use active <- result.try(
    kukuri_keyring.signing_key(ring)
    |> result.map_error(types.Keyring),
  )
  use wrapped <- result.try(types.require_present(
    repos.get_private_key(active.id),
    "private_key",
  ))
  use priv <- result.try(
    deps.key_protector.unwrap_private_key(active.id, wrapped)
    |> result.map_error(types.CryptoFailure),
  )
  Ok(#(active.id, active.public_key, priv))
}

fn sign_access_token(
  deps: Deps,
  signing_key: #(mikoshi_kernel.KeyId, kukuri_keyring.PublicKeyJwk, BitArray),
  g: Grant,
  aud: ResourceUri,
  scopes: List(Scope),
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
      jti: "jti-" <> deps.crypto.random_token(),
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
  signing_key: #(mikoshi_kernel.KeyId, kukuri_keyring.PublicKeyJwk, BitArray),
  g: Grant,
  nonce: Option(String),
  material: mikoshi_contracts.ClaimMaterial,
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
      jti: "jti-" <> deps.crypto.random_token(),
      nonce: nonce,
    )
  use custom_claims <- result.try(
    deps.id_token_claims.resolve_claims(g, material)
    |> result.map_error(types.Claim),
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
