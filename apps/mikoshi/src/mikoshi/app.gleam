import gleam/erlang/process
import gleam/http/request
import gleam/http/response
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/static_supervisor
import gleam/result
import gleam/set
import gleam/string
import gleam/uri
import kukuri/app as kukuri_app
import kukuri/bcl/transport as bcl_transport
import kukuri/config as kukuri_config
import kukuri/port/authn
import kukuri/port/bcl_client
import kukuri/port/id_token_claims
import kukuri/port/store as kukuri_store
import kukuri/port/userinfo_claims
import kukuri/postgres/schema as kukuri_pg_schema
import kukuri/postgres/store as kukuri_pg_store
import kukuri/runtime
import kukuri/usecase/admin_service
import kukuri/usecase/authorize_service
import kukuri/usecase/types as kukuri_types
import kukuri_client
import kukuri_flow
import kukuri_grant/claims as grant_claims
import kukuri_grant/grant
import kukuri_session
import mikoshi/config.{type MikoshiConfig}
import mikoshi/http/internal_api
import mikoshi/http/mitama_api
import mikoshi/http/ui
import mikoshi_contracts
import mikoshi_kernel
import mitama/metrics as mitama_metrics
import mitama/port as mitama_port
import mitama/postgres/repo as mitama_repo
import mitama/postgres/schema as mitama_schema
import mitama/service as mitama_service
import mitama_account/account
import pog
import yata/http as yata_http
import yata/jwks_actor
import yata/metrics as yata_metrics
import yata/passkey as yata_passkey
import yata/port as yata_port
import yata/postgres/schema as yata_schema
import yata/postgres/store as yata_store
import yata_authn/webauthn

pub type RunningMikoshi {
  RunningMikoshi(
    kukuri_app: kukuri_app.RunningApp,
    mitama_deps: mitama_service.MitamaDeps,
  )
}

pub type AllMigrationStatus {
  AllMigrationStatus(
    kukuri: kukuri_pg_schema.SchemaMigrationStatus,
    mitama: mitama_schema.MitamaMigrationStatus,
    yata: yata_schema.YataMigrationStatus,
  )
}

/// Runs migrations sequentially for `kukuri` (incl. `kagura`), `mitama`, and `yata`.
pub fn run_all_migrations(
  db: kukuri_config.DatabaseConfig,
) -> Result(Nil, String) {
  kukuri_app.with_database_connection(db, fn(conn) {
    use _ <- result.try(
      kukuri_pg_schema.migrate(conn)
      |> result.map_error(kukuri_app.MigrationFailed),
    )
    use _ <- result.try(
      mitama_schema.migrate(conn)
      |> result.map_error(fn(e) {
        kukuri_app.ExtensionInitFailed(
          "mitama_migration_failed:" <> string.inspect(e),
        )
      }),
    )
    yata_schema.migrate(conn)
    |> result.map_error(fn(e) {
      kukuri_app.ExtensionInitFailed("yata_migration_failed:" <> e)
    })
  })
  |> result.map_error(kukuri_app.format_start_error)
}

/// Reads migration status across `kukuri` (incl. `kagura`), `mitama`, and `yata`.
pub fn all_migration_status(
  db: kukuri_config.DatabaseConfig,
) -> Result(AllMigrationStatus, String) {
  kukuri_app.with_database_connection(db, fn(conn) {
    use k_status <- result.try(
      kukuri_pg_schema.migration_status(conn)
      |> result.map_error(kukuri_app.MigrationFailed),
    )
    use m_status <- result.try(
      mitama_schema.migration_status(conn)
      |> result.map_error(fn(e) {
        kukuri_app.ExtensionInitFailed(
          "mitama_migration_status_failed:" <> string.inspect(e),
        )
      }),
    )
    use y_status <- result.try(
      yata_schema.migration_status(conn)
      |> result.map_error(fn(e) {
        kukuri_app.ExtensionInitFailed("yata_migration_status_failed:" <> e)
      }),
    )
    Ok(AllMigrationStatus(kukuri: k_status, mitama: m_status, yata: y_status))
  })
  |> result.map_error(kukuri_app.format_start_error)
}

/// Deletes stale `yata_passkey_credentials` rows older than the grace window
/// that no longer have an active (`unlinked_at IS NULL`) `mitama` identity.
/// Runs inside the periodic maintenance hook as a safety net for cross-tx failures.
pub fn reconcile_orphaned_passkeys(
  conn: pog.Connection,
  now: mikoshi_kernel.Timestamp,
) -> Result(Int, String) {
  reconcile_orphaned_passkeys_with_limits(conn, now, 200, 50)
}

/// Paginated variant of `reconcile_orphaned_passkeys` bounded by `batch_size`
/// and `max_batches` per sweep so active rows cannot starve later orphans.
pub fn reconcile_orphaned_passkeys_with_limits(
  conn: pog.Connection,
  now: mikoshi_kernel.Timestamp,
  batch_size: Int,
  max_batches: Int,
) -> Result(Int, String) {
  let clamped_batch = int.max(1, int.min(500, batch_size))
  let cutoff_sec =
    int.max(
      0,
      mikoshi_kernel.timestamp_to_unix_seconds(now)
        - yata_passkey.orphan_grace_seconds,
    )
  use cutoff_ts <- result.try(
    mikoshi_kernel.timestamp_from_unix_seconds(cutoff_sec)
    |> result.replace_error("invalid_orphan_cutoff_timestamp"),
  )
  reconcile_orphans_loop(conn, cutoff_ts, None, clamped_batch, max_batches, 0)
}

fn reconcile_orphans_loop(
  conn: pog.Connection,
  cutoff_ts: mikoshi_kernel.Timestamp,
  cursor: Option(#(Int, String)),
  batch_size: Int,
  remaining_batches: Int,
  deleted_total: Int,
) -> Result(Int, String) {
  case remaining_batches <= 0 {
    True -> Ok(deleted_total)
    False -> {
      use page <- result.try(
        yata_passkey.list_credentials_created_before(
          conn,
          cutoff_ts,
          cursor,
          batch_size,
        )
        |> result.map_error(fn(e) {
          "list_orphan_passkeys_failed:" <> string.inspect(e)
        }),
      )
      case page {
        [] -> Ok(deleted_total)
        _ -> {
          let candidates = list.map(page, fn(row) { row.0 })
          use active_subs <- result.try(
            mitama_repo.list_active_provider_subs_in(
              conn,
              mitama_port.classify_pg_error,
              webauthn.passkey_provider,
              candidates,
            )
            |> result.map_error(fn(e) {
              "list_active_passkeys_failed:" <> string.inspect(e)
            }),
          )
          let active_set = set.from_list(active_subs)
          let orphans =
            list.filter(candidates, fn(cid) { !set.contains(active_set, cid) })
          use deleted <- result.try(
            yata_passkey.delete_credentials_created_before(
              conn,
              orphans,
              cutoff_ts,
            )
            |> result.map_error(fn(e) {
              "delete_orphan_passkeys_failed:" <> string.inspect(e)
            }),
          )
          let next_total = deleted_total + deleted
          case list.length(page) < batch_size, list.last(page) {
            True, _ | _, Error(Nil) -> Ok(next_total)
            False, Ok(#(last_id, last_created_at)) ->
              reconcile_orphans_loop(
                conn,
                cutoff_ts,
                Some(#(last_created_at, last_id)),
                batch_size,
                remaining_batches - 1,
                next_total,
              )
          }
        }
      }
    }
  }
}

/// Starts `kukuri`, `mitama`, and `yata` inside a single BEAM supervision tree
/// with zero horizontal imports among the three apps:
/// - Migrations run sequentially: `kukuri` (incl. `kagura`) -> `mitama` -> `yata`.
/// - `mitama`'s `TxRunner` wraps `kukuri/postgres/store.run_composed_write_tx`
///   so deactivations and `withdraw_subject_with_repos` share one PG transaction.
/// - `IdTokenClaimsPort` and `UserInfoClaimsPort` both check `mitama.load_active_subject_claims`.
pub fn start(cfg: MikoshiConfig) -> Result(RunningMikoshi, String) {
  use yata_cfg <- result.try(config.derive_yata_config(cfg))
  let mitama_deps_box = process.new_subject()
  let start_res =
    kukuri_app.start_composed(
      cfg.kukuri,
      build_composition_fn(cfg, yata_cfg, mitama_deps_box),
    )
  case start_res {
    Error(err) -> Error(kukuri_app.format_start_error(err))
    Ok(running) ->
      case process.receive(mitama_deps_box, within: 1000) {
        Ok(mitama_deps) ->
          Ok(RunningMikoshi(kukuri_app: running, mitama_deps: mitama_deps))
        Error(Nil) -> Error("missing_mitama_deps")
      }
  }
}

/// Starts `mikoshi` and waits for `SIGTERM` (or unexpected supervisor/notifier exit).
pub fn start_and_await_shutdown(
  cfg: MikoshiConfig,
  on_ready: fn(RunningMikoshi) -> Nil,
) -> Result(String, String) {
  use yata_cfg <- result.try(config.derive_yata_config(cfg))
  let mitama_deps_box = process.new_subject()
  kukuri_app.start_composed_and_await_shutdown(
    cfg.kukuri,
    build_composition_fn(cfg, yata_cfg, mitama_deps_box),
    fn(running) {
      case process.receive(mitama_deps_box, within: 1000) {
        Ok(mitama_deps) ->
          on_ready(RunningMikoshi(kukuri_app: running, mitama_deps: mitama_deps))
        Error(Nil) -> Nil
      }
    },
  )
  |> result.map_error(fn(err) {
    case err {
      kukuri_app.StartupFailed(e) -> kukuri_app.format_start_error(e)
      kukuri_app.ShutdownWaitFailed(m) -> m
    }
  })
}

fn build_composition_fn(
  cfg: MikoshiConfig,
  yata_cfg: yata_port.YataConfig,
  mitama_deps_box: process.Subject(mitama_service.MitamaDeps),
) -> fn(kukuri_app.AppCompositionContext) ->
  Result(kukuri_app.AppComposition, String) {
  fn(ctx: kukuri_app.AppCompositionContext) {
    use _ <- result.try(case cfg.kukuri.database.auto_migrate {
      False -> Ok(Nil)
      True -> {
        use _ <- result.try(
          mitama_schema.migrate(ctx.conn)
          |> result.replace_error("mitama_migration_failed"),
        )
        yata_schema.migrate(ctx.conn)
        |> result.replace_error("yata_migration_failed")
      }
    })
    use _ <- result.try(ensure_portal_client_seeded(cfg, ctx.store))
    use bcl_t <- result.try(case cfg.kukuri.bcl_worker {
      Some(_) ->
        bcl_transport.erlang_https_transport()
        |> result.map_error(fn(r) { "bcl_transport_init_failed:" <> r })
      None ->
        Ok(
          bcl_client.BclTransportPort(send_pinned_https: fn(_) {
            Error(bcl_client.ConnectionFailed("bcl_worker_disabled"))
          }),
        )
    })

    let mitama_metrics_name = process.new_name("mikoshi_mitama_metrics")
    let mitama_metrics_handle =
      mitama_metrics.MetricsHandle(process.named_subject(mitama_metrics_name))
    let mitama_deps =
      build_mitama_deps(
        ctx.conn,
        ctx.composed_store,
        Some(mitama_metrics_handle),
      )
    process.send(mitama_deps_box, mitama_deps)

    let jwks_name = process.new_name("mikoshi_yata_jwks")
    let metrics_name = process.new_name("mikoshi_yata_metrics")
    let jwks_handle = jwks_actor.handle_from_name(jwks_name)
    let metrics_handle =
      yata_metrics.MetricsHandle(process.named_subject(metrics_name))
    let clock = yata_port.system_clock()
    let passkey_deps =
      yata_passkey.PasskeyDeps(
        conn: ctx.conn,
        issuer_origin: yata_cfg.issuer_origin,
        clock: clock,
        crypto: yata_port.default_attempt_crypto(),
        metrics: Some(metrics_handle),
      )

    let id_token_port =
      id_token_claims.oidc_id_token_claims_with_active_user_loader(fn(sub) {
        case mitama_service.load_active_subject_claims(mitama_deps, sub) {
          Ok(mat) -> Ok(mat)
          Error(mikoshi_contracts.SubjectInactive) ->
            Error(id_token_claims.SubjectInactive)
          Error(mikoshi_contracts.ClaimsTemporarilyUnavailable(msg)) ->
            Error(id_token_claims.TemporarilyUnavailable(msg))
          Error(mikoshi_contracts.MalformedSubjectClaims(msg)) ->
            Error(
              id_token_claims.InvalidClaims(grant_claims.InvalidIdTokenClaim(
                msg,
              )),
            )
        }
      })
    let userinfo_port =
      userinfo_claims.oidc_userinfo_claims_with_active_user_loader(fn(sub) {
        case mitama_service.load_active_subject_claims(mitama_deps, sub) {
          Ok(mat) -> Ok(mat)
          Error(mikoshi_contracts.SubjectInactive) ->
            Error(userinfo_claims.SubjectInactive)
          Error(mikoshi_contracts.ClaimsTemporarilyUnavailable(msg)) ->
            Error(userinfo_claims.TemporarilyUnavailable(msg))
          Error(mikoshi_contracts.MalformedSubjectClaims(msg)) ->
            Error(
              userinfo_claims.InvalidClaims(grant_claims.InvalidUserClaimValue(
                "subject_claims",
                msg,
              )),
            )
        }
      })
    let ports =
      kukuri_app.AppPorts(
        authn: authn.trusted_in_process_authn(),
        id_token_claims: id_token_port,
        userinfo_claims: userinfo_port,
        dns: bcl_transport.erlang_dns_resolver(),
        bcl_transport: bcl_t,
      )

    let ext =
      runtime.RuntimeExtensions(
        wrap_public_handler: Some(fn(kukuri_deps, next) {
          let flow_port = build_login_flow_port(kukuri_deps)
          let yata_deps =
            yata_http.YataHttpDeps(
              config: yata_cfg,
              conn: ctx.conn,
              jwks: jwks_handle,
              inspector: yata_port.OnboardingInspectorPort(inspect: fn(tk) {
                case mitama_service.inspect_onboarding_ticket(mitama_deps, tk) {
                  Ok(spec) -> Ok(spec)
                  Error(mitama_service.TicketStorageError(_)) ->
                    Error(yata_port.OnboardingTicketUnavailable("storage"))
                  Error(_) -> Error(yata_port.OnboardingTicketInvalid)
                }
              }),
              resolver: yata_port.AccountResolverPort(
                resolve: fn(identity, ticket_opt) {
                  mitama_service.resolve_external_login(
                    mitama_deps,
                    identity,
                    ticket_opt,
                  )
                  |> result.replace_error("resolver_storage_error")
                },
              ),
              flow: flow_port,
              clock: clock,
              crypto: yata_port.default_attempt_crypto(),
              metrics: Some(metrics_handle),
            )
          fn(req) {
            case
              ui.try_handle(
                yata_cfg.base_path,
                cfg.portal_client_id,
                cfg.portal_redirect_uri,
                mikoshi_kernel.resource_uri_to_string(cfg.mitama_resource_uri),
                req,
              )
            {
              Some(resp) -> resp
              None ->
                case yata_http.try_handle(yata_deps, req) {
                  Some(resp) -> resp
                  None ->
                    case
                      mitama_api.try_handle(
                        yata_cfg.base_path,
                        kukuri_deps,
                        mitama_deps,
                        passkey_deps,
                        cfg.mitama_resource_uri,
                        req,
                      )
                    {
                      Some(resp) -> resp
                      None -> next(req)
                    }
                }
            }
          }
        }),
        wrap_internal_handler: Some(fn(_kukuri_deps, next) {
          fn(req: request.Request(String)) {
            case blocked_kukuri_internal_route(req.path, yata_cfg.base_path) {
              Some(desc) ->
                response.new(404)
                |> response.set_header(
                  "content-type",
                  "application/json; charset=utf-8",
                )
                |> response.set_header("cache-control", "no-store")
                |> response.set_header("x-content-type-options", "nosniff")
                |> response.set_body(
                  json.to_string(
                    json.object([
                      #("error", json.string("not_found")),
                      #("error_description", json.string(desc)),
                    ]),
                  ),
                )
              None ->
                case
                  internal_api.try_handle(
                    yata_cfg.base_path,
                    mitama_deps,
                    passkey_deps,
                    cfg.operator_bearer_token,
                    req,
                  )
                {
                  Some(resp) -> resp
                  None -> next(req)
                }
            }
          }
        }),
        has_extra_children: True,
        configure_supervisor: fn(sup) {
          sup
          |> static_supervisor.add(yata_metrics.child_spec(metrics_name))
          |> static_supervisor.add(mitama_metrics.child_spec(
            mitama_metrics_name,
          ))
          |> static_supervisor.add(jwks_actor.child_spec(
            jwks_name,
            yata_cfg.endpoints,
            clock,
            Some(metrics_handle),
          ))
        },
        extra_maintenance_hook: Some(fn(now) {
          use _ <- result.try(
            yata_store.purge_expired(ctx.conn, now)
            |> result.map_error(fn(e) {
              "yata_purge_failed:" <> string.inspect(e)
            }),
          )
          use _ <- result.try(
            mitama_repo.expire_all_elapsed_pending_invitations(
              ctx.conn,
              mitama_port.classify_pg_error,
              now,
            )
            |> result.map(fn(_) { Nil })
            |> result.map_error(fn(e) {
              "mitama_expire_invites_failed:" <> string.inspect(e)
            }),
          )
          reconcile_orphaned_passkeys(ctx.conn, now)
          |> result.map(fn(_) { Nil })
        }),
      )
    Ok(kukuri_app.AppComposition(
      ports: ports,
      runtime_extensions: ext,
      extra_metrics_renderer: Some(fn() {
        yata_metrics.render_prometheus(metrics_handle)
        <> mitama_metrics.render_prometheus(mitama_metrics_handle)
      }),
    ))
  }
}

fn ensure_portal_client_seeded(
  cfg: MikoshiConfig,
  store: kukuri_store.Store,
) -> Result(Nil, String) {
  use portal_cid <- result.try(
    mikoshi_kernel.new_client_id(cfg.portal_client_id)
    |> result.replace_error("invalid_portal_client_id"),
  )
  use portal_redir <- result.try(
    mikoshi_kernel.new_redirect_uri(cfg.portal_redirect_uri)
    |> result.replace_error("invalid_portal_redirect_uri"),
  )
  use s_openid <- result.try(
    mikoshi_kernel.new_scope("openid") |> result.replace_error("invalid_scope"),
  )
  use s_profile <- result.try(
    mikoshi_kernel.new_scope("profile") |> result.replace_error("invalid_scope"),
  )
  use s_email <- result.try(
    mikoshi_kernel.new_scope("email") |> result.replace_error("invalid_scope"),
  )
  use s_portal <- result.try(
    mikoshi_kernel.new_scope("mitama:portal")
    |> result.replace_error("invalid_scope"),
  )
  let tx_res =
    store.run_transaction(fn(repos) {
      case repos.get_client_for_update(portal_cid) {
        Error(_) -> Error(kukuri_store.AbortTransaction)
        Ok(Some(_)) -> Ok(Nil)
        Ok(None) ->
          case
            kukuri_client.new_client(
              id: portal_cid,
              redirect_uris: [portal_redir],
              allowed_scopes: [s_openid, s_profile, s_email, s_portal],
              allowed_resources: [cfg.mitama_resource_uri],
              profile: kukuri_client.PublicClient,
              backchannel_logout_uri: None,
            )
          {
            Error(_) -> Error(kukuri_store.AbortTransaction)
            Ok(client) ->
              repos.insert_client(client)
              |> result.replace_error(kukuri_store.AbortTransaction)
          }
      }
    })
  case tx_res {
    Ok(Nil) -> Ok(Nil)
    Error(_) -> Error("portal_client_seed_failed")
  }
}

fn blocked_kukuri_internal_route(
  path: String,
  base_path: String,
) -> Option(String) {
  let rel = case base_path {
    "" -> path
    prefix ->
      case string.starts_with(path, prefix <> "/") {
        True -> string.drop_start(path, string.length(prefix))
        False -> path
      }
  }
  let segments =
    rel
    |> string.split("/")
    |> list.filter(fn(s) { s != "" })
  case segments {
    ["internal", "login", ..] ->
      Some("external login completion endpoint is disabled in mikoshi")
    ["internal", "subjects", "withdraw"] ->
      Some(
        "direct kukuri subject withdrawal is disabled in mikoshi; use /internal/mitama/accounts/:subject/suspend",
      )
    _ -> None
  }
}

pub fn listener_ports(running: RunningMikoshi) -> kukuri_app.ListenerPorts {
  kukuri_app.listener_ports(running.kukuri_app)
}

pub fn shutdown(running: RunningMikoshi) -> Nil {
  kukuri_app.shutdown_with_options(running.kukuri_app, 0, 2000)
}

/// Bridges `mitama/port.TxRunner` directly onto `kukuri`'s `ComposedStore`
/// so `revoke_subject` executes `withdraw_subject_with_repos` inside the
/// exact same PostgreSQL transaction and timestamp as `mitama`'s row updates.
fn build_mitama_deps(
  conn: pog.Connection,
  composed: kukuri_pg_store.ComposedStore,
  metrics_opt: Option(mitama_metrics.MetricsHandle),
) -> mitama_service.MitamaDeps {
  let tx_runner =
    mitama_port.TxRunner(
      run_write: fn(cb) {
        let res =
          kukuri_pg_store.run_composed_write_tx(
            composed,
            fn(tx_conn, repos, kukuri_classify) {
              let mitama_classify = fn(qerr) {
                let err = mitama_port.classify_pg_error(qerr)
                case err {
                  mitama_port.Retryable(_) -> {
                    let _ = kukuri_classify(qerr)
                    err
                  }
                  _ -> err
                }
              }
              let revoke_subject = fn(pending) {
                case
                  admin_service.withdraw_subject_with_repos(
                    repos,
                    account.pending_deactivation_subject(pending),
                    account.pending_deactivation_timestamp(pending),
                    kukuri_session.AdminRevoked,
                    grant.AdminRevoked,
                  )
                {
                  Ok(_) -> Ok(account.acknowledge_subject_revocation(pending))
                  Error(err) ->
                    Error(mitama_port.StorageFailure(
                      "withdraw_subject_failed:" <> kukuri_err_label(err),
                    ))
                }
              }
              let ctx =
                mitama_port.WriteTxContext(
                  conn: tx_conn,
                  revoke_subject: revoke_subject,
                  classify_error: mitama_classify,
                )
              case cb(ctx) {
                Ok(Nil) -> Ok(Nil)
                Error(mitama_port.AbortTransaction) ->
                  Error(kukuri_pg_store.AbortBusiness(Nil))
              }
            },
          )
        case res {
          Ok(Nil) -> Ok(Nil)
          Error(kukuri_pg_store.ComposedTxAborted(Nil)) ->
            Error(mitama_port.AbortedByCallback)
          Error(kukuri_pg_store.ComposedTxStoreError(se)) ->
            Error(mitama_port.TransactionStoreError(map_kukuri_store_error(se)))
        }
      },
      run_read: fn(cb) {
        let tx_res =
          pog.transaction(conn, fn(tx_conn) {
            case
              pog.query(
                "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY",
              )
              |> pog.execute(tx_conn)
            {
              Error(_) -> Error(mitama_port.AbortTransaction)
              Ok(_) ->
                cb(mitama_port.ReadTxContext(
                  conn: tx_conn,
                  classify_error: mitama_port.classify_pg_error,
                ))
            }
          })
        case tx_res {
          Ok(Nil) -> Ok(Nil)
          Error(pog.TransactionRolledBack(mitama_port.AbortTransaction)) ->
            Error(mitama_port.AbortedByCallback)
          Error(pog.TransactionQueryError(qerr)) ->
            Error(
              mitama_port.TransactionStoreError(mitama_port.classify_pg_error(
                qerr,
              )),
            )
        }
      },
    )
  mitama_service.MitamaDeps(
    tx: tx_runner,
    clock: mitama_port.system_clock(),
    crypto: mitama_port.default_crypto(),
    metrics: metrics_opt,
  )
}

fn build_login_flow_port(deps: kukuri_types.Deps) -> yata_port.LoginFlowPort {
  yata_port.LoginFlowPort(
    extend_login: fn(cookie) {
      case authorize_service.extend_login_ttl(deps, cookie) {
        Ok(ext) ->
          Ok(yata_port.FlowExtensionInfo(
            expires_at: ext.expires_at,
            remaining_seconds: ext.remaining_seconds,
          ))
        Error(err) -> Error(map_flow_error(err))
      }
    },
    complete_login: fn(cookie, auth) {
      let submission =
        authn.TrustedDirectLogin(
          subject: auth.subject,
          authenticated_at: auth.authenticated_at,
          amr: auth.amr,
          acr: auth.acr,
          claim_material: auth.claim_material,
        )
      case
        authorize_service.complete_external_login_with_cookie(
          deps,
          cookie,
          submission,
        )
      {
        Ok(done) -> Ok(done.verifier)
        Error(err) -> Error(map_flow_error(err))
      }
    },
    cancel_login: fn(cookie) {
      case authorize_service.cancel_login(deps, cookie) {
        Ok(denial) -> Ok(build_denial_redirect(denial))
        Error(err) -> Error(map_flow_error(err))
      }
    },
  )
}

fn build_denial_redirect(denial: kukuri_types.ConsentDenialResult) -> String {
  let base = mikoshi_kernel.redirect_uri_to_string(denial.redirect_uri)
  let base_params = [
    #("error", kukuri_types.redirect_error_code_to_string(denial.error)),
    #("iss", mikoshi_kernel.issuer_uri_to_string(denial.issuer)),
  ]
  let params = case denial.state {
    Some(s) -> [#("state", s), ..base_params]
    None -> base_params
  }
  let sep = case string.contains(base, "?") {
    True -> "&"
    False -> "?"
  }
  base <> sep <> uri.query_to_string(params)
}

fn map_flow_error(err: kukuri_types.UsecaseError) -> yata_port.FlowOpError {
  case err {
    kukuri_types.Flow(kukuri_flow.LoginCsrfMismatch) ->
      yata_port.FlowCsrfRejected
    kukuri_types.Flow(kukuri_flow.FlowIsExpired)
    | kukuri_types.Flow(kukuri_flow.FlowAlreadyTerminated)
    | kukuri_types.NotFound(_) -> yata_port.FlowExpiredOrClosed
    _ -> yata_port.FlowOpFailed("flow_error")
  }
}

fn map_kukuri_store_error(
  err: kukuri_store.StoreError,
) -> mitama_port.StoreError {
  case err {
    kukuri_store.NotFound(m) -> mitama_port.NotFound(m)
    kukuri_store.Conflict(m) -> mitama_port.Conflict(m)
    kukuri_store.Retryable(m) -> mitama_port.Retryable(m)
    kukuri_store.StorageFailure(m) -> mitama_port.StorageFailure(m)
  }
}

fn kukuri_err_label(err: kukuri_types.UsecaseError) -> String {
  case err {
    kukuri_types.Storage(se) ->
      case se {
        kukuri_store.Retryable(m) -> "retryable:" <> m
        kukuri_store.Conflict(m) -> "conflict:" <> m
        kukuri_store.NotFound(m) -> "not_found:" <> m
        kukuri_store.StorageFailure(m) -> "storage:" <> m
      }
    _ -> "usecase_error"
  }
}
