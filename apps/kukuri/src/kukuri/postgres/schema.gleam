import gleam/list
import kagura
import kagura/postgres/schema as kagura_schema
import kukuri/internal/postgres/codec
import kukuri/port/store.{type StoreError, StorageFailure}
import pog

/// Returns the ordered PostgreSQL 18 DDL statements (one SQL statement per
/// element, no trailing semicolons) so `pog`'s extended query protocol can
/// execute each command cleanly in sequence.
pub fn ddl_statements() -> List(String) {
  [
    // 1. clients (rank 1)
    "CREATE TABLE IF NOT EXISTS clients (
      id TEXT COLLATE \"C\" PRIMARY KEY,
      redirect_uris TEXT[] NOT NULL CHECK (cardinality(redirect_uris) >= 1),
      allowed_scopes TEXT[] NOT NULL CHECK (cardinality(allowed_scopes) >= 1),
      allowed_resources TEXT[] NOT NULL,
      backchannel_logout_uri TEXT,
      client_kind TEXT NOT NULL CHECK (client_kind IN ('public', 'confidential')),
      current_secret_id TEXT,
      current_secret_hash BYTEA CHECK (current_secret_hash IS NULL OR octet_length(current_secret_hash) = 32),
      current_secret_created_at BIGINT CHECK (current_secret_created_at IS NULL OR current_secret_created_at >= 0),
      previous_secret_id TEXT,
      previous_secret_hash BYTEA CHECK (previous_secret_hash IS NULL OR octet_length(previous_secret_hash) = 32),
      previous_secret_created_at BIGINT CHECK (previous_secret_created_at IS NULL OR previous_secret_created_at >= 0),
      rotation_started_at BIGINT CHECK (rotation_started_at IS NULL OR rotation_started_at >= 0),
      previous_secret_expires_at BIGINT CHECK (previous_secret_expires_at IS NULL OR previous_secret_expires_at >= 0),
      CONSTRAINT clients_secrets_chk CHECK (
        (
          client_kind = 'public'
          AND current_secret_id IS NULL
          AND current_secret_hash IS NULL
          AND current_secret_created_at IS NULL
          AND previous_secret_id IS NULL
          AND previous_secret_hash IS NULL
          AND previous_secret_created_at IS NULL
          AND rotation_started_at IS NULL
          AND previous_secret_expires_at IS NULL
        )
        OR (
          client_kind = 'confidential'
          AND current_secret_id IS NOT NULL
          AND current_secret_hash IS NOT NULL
          AND current_secret_created_at IS NOT NULL
          AND (
            (
              previous_secret_id IS NULL
              AND previous_secret_hash IS NULL
              AND previous_secret_created_at IS NULL
              AND rotation_started_at IS NULL
              AND previous_secret_expires_at IS NULL
            )
            OR (
              previous_secret_id IS NOT NULL
              AND previous_secret_hash IS NOT NULL
              AND previous_secret_created_at IS NOT NULL
              AND rotation_started_at IS NOT NULL
              AND previous_secret_expires_at IS NOT NULL
              AND previous_secret_expires_at > rotation_started_at
            )
          )
        )
      )
    )",
    // 2. sessions (rank 3)
    "CREATE TABLE IF NOT EXISTS sessions (
      id TEXT COLLATE \"C\" PRIMARY KEY,
      oidc_sid TEXT NOT NULL,
      subject TEXT COLLATE \"C\" NOT NULL,
      cookie_hash BYTEA NOT NULL CHECK (octet_length(cookie_hash) = 32),
      authenticated_at BIGINT NOT NULL CHECK (authenticated_at > 0),
      amr TEXT[] NOT NULL,
      acr TEXT,
      created_at BIGINT NOT NULL CHECK (created_at >= 0),
      last_seen_at BIGINT NOT NULL,
      idle_timeout_seconds INTEGER NOT NULL CHECK (idle_timeout_seconds > 0),
      absolute_timeout_seconds INTEGER NOT NULL CHECK (absolute_timeout_seconds >= idle_timeout_seconds),
      effective_expires_at BIGINT GENERATED ALWAYS AS (
        LEAST(last_seen_at + idle_timeout_seconds, created_at + absolute_timeout_seconds)
      ) STORED,
      status TEXT NOT NULL CHECK (status IN ('active', 'terminated')),
      terminated_at BIGINT CHECK (terminated_at IS NULL OR terminated_at >= created_at),
      termination_reason TEXT CHECK (
        termination_reason IS NULL
        OR termination_reason IN ('user_logout', 'switched_account', 'admin_revoked', 'idle_expired', 'absolute_expired')
      ),
      bcl_targets_json JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(bcl_targets_json) = 'array'),
      CONSTRAINT sessions_timestamps_chk CHECK (last_seen_at >= created_at AND authenticated_at <= last_seen_at),
      CONSTRAINT sessions_status_chk CHECK (
        (status = 'active' AND terminated_at IS NULL AND termination_reason IS NULL)
        OR (status = 'terminated' AND terminated_at IS NOT NULL AND termination_reason IS NOT NULL)
      )
    )",
    "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'sessions_timestamps_chk' AND conrelid = 'sessions'::regclass) THEN ALTER TABLE sessions ADD CONSTRAINT sessions_timestamps_chk CHECK (last_seen_at >= created_at AND authenticated_at <= last_seen_at); END IF; END $$",
    "CREATE INDEX IF NOT EXISTS sessions_subject_idx ON sessions (subject, id)",
    "CREATE INDEX IF NOT EXISTS sessions_active_expiry_idx ON sessions (effective_expires_at, id) WHERE status = 'active'",
    "CREATE INDEX IF NOT EXISTS sessions_terminated_at_idx ON sessions (terminated_at) WHERE status = 'terminated'",
    // 3. consents (rank 4)
    "CREATE TABLE IF NOT EXISTS consents (
      subject TEXT COLLATE \"C\" NOT NULL,
      client_id TEXT COLLATE \"C\" NOT NULL REFERENCES clients(id) ON DELETE RESTRICT,
      issuer_resource TEXT NOT NULL,
      permissions_json JSONB NOT NULL,
      granted_at BIGINT NOT NULL CHECK (granted_at >= 0),
      updated_at BIGINT NOT NULL CHECK (updated_at >= granted_at),
      expires_at BIGINT CHECK (expires_at IS NULL OR expires_at > updated_at),
      PRIMARY KEY (subject, client_id)
    )",
    "CREATE INDEX IF NOT EXISTS consents_client_id_idx ON consents (client_id)",
    "CREATE INDEX IF NOT EXISTS consents_expires_at_idx ON consents (expires_at) WHERE expires_at IS NOT NULL",
    // 4. grants (rank 5)
    "CREATE TABLE IF NOT EXISTS grants (
      id TEXT COLLATE \"C\" PRIMARY KEY,
      subject TEXT COLLATE \"C\" NOT NULL,
      client_id TEXT COLLATE \"C\" NOT NULL REFERENCES clients(id) ON DELETE RESTRICT,
      session_id TEXT COLLATE \"C\" NOT NULL REFERENCES sessions(id) ON DELETE RESTRICT,
      issuer_resource TEXT NOT NULL,
      permissions_json JSONB NOT NULL,
      auth_sid TEXT NOT NULL,
      auth_time BIGINT NOT NULL CHECK (auth_time > 0),
      auth_amr TEXT[] NOT NULL,
      auth_acr TEXT,
      created_at BIGINT NOT NULL CHECK (created_at >= 0 AND auth_time <= created_at),
      status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
      revoked_at BIGINT CHECK (revoked_at IS NULL OR revoked_at >= created_at),
      revocation_reason TEXT CHECK (
        revocation_reason IS NULL
        OR revocation_reason IN ('user_revoked', 'replay_detected', 'code_reuse_detected', 'admin_revoked', 'session_terminated')
      ),
      CONSTRAINT grants_status_chk CHECK (
        (status = 'active' AND revoked_at IS NULL AND revocation_reason IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL AND revocation_reason IS NOT NULL)
      )
    )",
    "CREATE INDEX IF NOT EXISTS grants_session_id_idx ON grants (session_id, id)",
    "CREATE INDEX IF NOT EXISTS grants_subject_client_idx ON grants (subject, client_id, id)",
    "CREATE INDEX IF NOT EXISTS grants_client_id_idx ON grants (client_id)",
    "CREATE INDEX IF NOT EXISTS grants_revoked_at_idx ON grants (revoked_at) WHERE status = 'revoked'",
    // 5. flows (rank 2; references clients, sessions, and grants)
    "CREATE TABLE IF NOT EXISTS flows (
      id TEXT COLLATE \"C\" PRIMARY KEY,
      client_id TEXT COLLATE \"C\" NOT NULL REFERENCES clients(id) ON DELETE RESTRICT,
      redirect_uri TEXT NOT NULL,
      scopes TEXT[] NOT NULL CHECK (cardinality(scopes) >= 1),
      resources TEXT[] NOT NULL,
      state_param TEXT,
      nonce TEXT,
      pkce_challenge TEXT NOT NULL,
      created_at BIGINT NOT NULL CHECK (created_at >= 0),
      flow_state TEXT NOT NULL CHECK (
        flow_state IN (
          'par_staged',
          'awaiting_external_login',
          'login_completed_pending_return',
          'login_cancelled_pending_return',
          'awaiting_external_consent',
          'consent_satisfied',
          'authorization_code_issued',
          'flow_terminated'
        )
      ),
      request_uri_hash BYTEA CHECK (request_uri_hash IS NULL OR octet_length(request_uri_hash) = 32),
      browser_cookie_hash BYTEA CHECK (browser_cookie_hash IS NULL OR octet_length(browser_cookie_hash) = 32),
      verifier_hash BYTEA CHECK (verifier_hash IS NULL OR octet_length(verifier_hash) = 32),
      consent_csrf_hash BYTEA CHECK (consent_csrf_hash IS NULL OR octet_length(consent_csrf_hash) = 32),
      code_hash BYTEA CHECK (code_hash IS NULL OR octet_length(code_hash) = 32),
      expires_at BIGINT CHECK (expires_at IS NULL OR expires_at >= 0),
      session_id TEXT COLLATE \"C\" REFERENCES sessions(id) ON DELETE RESTRICT,
      auth_context_kind TEXT CHECK (
        auth_context_kind IS NULL
        OR auth_context_kind IN ('fresh_external_login', 'reused_active_session')
      ),
      auth_subject TEXT COLLATE \"C\",
      authenticated_at BIGINT CHECK (authenticated_at IS NULL OR authenticated_at > 0),
      amr TEXT[],
      acr TEXT,
      claim_schema_version INTEGER,
      claim_material_json JSONB,
      terminated_at BIGINT CHECK (terminated_at IS NULL OR terminated_at >= 0),
      termination_reason TEXT CHECK (
        termination_reason IS NULL
        OR termination_reason IN (
          'code_consumed',
          'flow_expired',
          'verifier_expired',
          'invalid_verifier',
          'user_denied_consent',
          'cancelled'
        )
      ),
      consumed_grant_id TEXT COLLATE \"C\" REFERENCES grants(id) ON DELETE RESTRICT,
      CONSTRAINT flows_auth_ctx_chk CHECK (
        (
          auth_context_kind IS NULL
          AND auth_subject IS NULL
          AND authenticated_at IS NULL
          AND amr IS NULL
          AND acr IS NULL
          AND claim_schema_version IS NULL
          AND claim_material_json IS NULL
        )
        OR (
          auth_context_kind = 'fresh_external_login'
          AND auth_subject IS NOT NULL
          AND authenticated_at IS NOT NULL
          AND amr IS NOT NULL
          AND claim_schema_version IS NOT NULL
          AND claim_material_json IS NOT NULL
        )
        OR (
          auth_context_kind = 'reused_active_session'
          AND auth_subject IS NOT NULL
          AND authenticated_at IS NOT NULL
          AND amr IS NOT NULL
          AND claim_schema_version IS NULL
          AND claim_material_json IS NULL
        )
      ),
      CONSTRAINT flows_state_chk CHECK (
        (
          flow_state = 'par_staged'
          AND request_uri_hash IS NOT NULL
          AND expires_at IS NOT NULL
          AND browser_cookie_hash IS NULL
          AND verifier_hash IS NULL
          AND consent_csrf_hash IS NULL
          AND code_hash IS NULL
          AND session_id IS NULL
          AND auth_context_kind IS NULL
          AND terminated_at IS NULL
          AND termination_reason IS NULL
          AND consumed_grant_id IS NULL
        )
        OR (
          flow_state = 'awaiting_external_login'
          AND browser_cookie_hash IS NOT NULL
          AND expires_at IS NOT NULL
          AND request_uri_hash IS NULL
          AND verifier_hash IS NULL
          AND consent_csrf_hash IS NULL
          AND code_hash IS NULL
          AND session_id IS NULL
          AND auth_context_kind IS NULL
          AND terminated_at IS NULL
          AND termination_reason IS NULL
          AND consumed_grant_id IS NULL
        )
        OR (
          flow_state = 'login_completed_pending_return'
          AND browser_cookie_hash IS NOT NULL
          AND verifier_hash IS NOT NULL
          AND expires_at IS NOT NULL
          AND auth_context_kind = 'fresh_external_login'
          AND request_uri_hash IS NULL
          AND consent_csrf_hash IS NULL
          AND code_hash IS NULL
          AND session_id IS NULL
          AND terminated_at IS NULL
          AND termination_reason IS NULL
          AND consumed_grant_id IS NULL
        )
        OR (
          flow_state = 'login_cancelled_pending_return'
          AND browser_cookie_hash IS NOT NULL
          AND verifier_hash IS NOT NULL
          AND expires_at IS NOT NULL
          AND request_uri_hash IS NULL
          AND consent_csrf_hash IS NULL
          AND code_hash IS NULL
          AND session_id IS NULL
          AND auth_context_kind IS NULL
          AND terminated_at IS NULL
          AND termination_reason IS NULL
          AND consumed_grant_id IS NULL
        )
        OR (
          flow_state IN ('awaiting_external_consent', 'consent_satisfied')
          AND browser_cookie_hash IS NOT NULL
          AND consent_csrf_hash IS NOT NULL
          AND expires_at IS NOT NULL
          AND session_id IS NOT NULL
          AND auth_context_kind IS NOT NULL
          AND request_uri_hash IS NULL
          AND verifier_hash IS NULL
          AND code_hash IS NULL
          AND terminated_at IS NULL
          AND termination_reason IS NULL
          AND consumed_grant_id IS NULL
        )
        OR (
          flow_state = 'authorization_code_issued'
          AND browser_cookie_hash IS NOT NULL
          AND code_hash IS NOT NULL
          AND expires_at IS NOT NULL
          AND session_id IS NOT NULL
          AND auth_context_kind IS NOT NULL
          AND request_uri_hash IS NULL
          AND verifier_hash IS NULL
          AND consent_csrf_hash IS NULL
          AND terminated_at IS NULL
          AND termination_reason IS NULL
          AND consumed_grant_id IS NULL
        )
        OR (
          flow_state = 'flow_terminated'
          AND terminated_at IS NOT NULL
          AND termination_reason IS NOT NULL
          AND request_uri_hash IS NULL
          AND browser_cookie_hash IS NULL
          AND verifier_hash IS NULL
          AND consent_csrf_hash IS NULL
          AND expires_at IS NULL
          AND session_id IS NULL
          AND auth_context_kind IS NULL
          AND (
            (termination_reason = 'code_consumed' AND code_hash IS NOT NULL AND consumed_grant_id IS NOT NULL)
            OR (termination_reason <> 'code_consumed' AND code_hash IS NULL AND consumed_grant_id IS NULL)
          )
        )
      )
    )",
    "DO $$
    BEGIN
      IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'flows'::regclass
          AND conname = 'flows_flow_state_check'
          AND pg_get_constraintdef(oid) NOT LIKE '%login_cancelled_pending_return%'
      ) THEN
        ALTER TABLE flows DROP CONSTRAINT flows_flow_state_check;
        ALTER TABLE flows ADD CONSTRAINT flows_flow_state_check CHECK (
          flow_state IN (
            'par_staged',
            'awaiting_external_login',
            'login_completed_pending_return',
            'login_cancelled_pending_return',
            'awaiting_external_consent',
            'consent_satisfied',
            'authorization_code_issued',
            'flow_terminated'
          )
        );
      END IF;
      IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'flows'::regclass
          AND conname = 'flows_state_chk'
          AND pg_get_constraintdef(oid) NOT LIKE '%login_cancelled_pending_return%'
      ) THEN
        ALTER TABLE flows DROP CONSTRAINT flows_state_chk;
        ALTER TABLE flows ADD CONSTRAINT flows_state_chk CHECK (
          (
            flow_state = 'par_staged'
            AND request_uri_hash IS NOT NULL
            AND expires_at IS NOT NULL
            AND browser_cookie_hash IS NULL
            AND verifier_hash IS NULL
            AND consent_csrf_hash IS NULL
            AND code_hash IS NULL
            AND session_id IS NULL
            AND auth_context_kind IS NULL
            AND terminated_at IS NULL
            AND termination_reason IS NULL
            AND consumed_grant_id IS NULL
          )
          OR (
            flow_state = 'awaiting_external_login'
            AND browser_cookie_hash IS NOT NULL
            AND expires_at IS NOT NULL
            AND request_uri_hash IS NULL
            AND verifier_hash IS NULL
            AND consent_csrf_hash IS NULL
            AND code_hash IS NULL
            AND session_id IS NULL
            AND auth_context_kind IS NULL
            AND terminated_at IS NULL
            AND termination_reason IS NULL
            AND consumed_grant_id IS NULL
          )
          OR (
            flow_state = 'login_completed_pending_return'
            AND browser_cookie_hash IS NOT NULL
            AND verifier_hash IS NOT NULL
            AND expires_at IS NOT NULL
            AND auth_context_kind = 'fresh_external_login'
            AND request_uri_hash IS NULL
            AND consent_csrf_hash IS NULL
            AND code_hash IS NULL
            AND session_id IS NULL
            AND terminated_at IS NULL
            AND termination_reason IS NULL
            AND consumed_grant_id IS NULL
          )
          OR (
            flow_state = 'login_cancelled_pending_return'
            AND browser_cookie_hash IS NOT NULL
            AND verifier_hash IS NOT NULL
            AND expires_at IS NOT NULL
            AND request_uri_hash IS NULL
            AND consent_csrf_hash IS NULL
            AND code_hash IS NULL
            AND session_id IS NULL
            AND auth_context_kind IS NULL
            AND terminated_at IS NULL
            AND termination_reason IS NULL
            AND consumed_grant_id IS NULL
          )
          OR (
            flow_state IN ('awaiting_external_consent', 'consent_satisfied')
            AND browser_cookie_hash IS NOT NULL
            AND consent_csrf_hash IS NOT NULL
            AND expires_at IS NOT NULL
            AND session_id IS NOT NULL
            AND auth_context_kind IS NOT NULL
            AND request_uri_hash IS NULL
            AND verifier_hash IS NULL
            AND code_hash IS NULL
            AND terminated_at IS NULL
            AND termination_reason IS NULL
            AND consumed_grant_id IS NULL
          )
          OR (
            flow_state = 'authorization_code_issued'
            AND browser_cookie_hash IS NOT NULL
            AND code_hash IS NOT NULL
            AND expires_at IS NOT NULL
            AND session_id IS NOT NULL
            AND auth_context_kind IS NOT NULL
            AND request_uri_hash IS NULL
            AND verifier_hash IS NULL
            AND consent_csrf_hash IS NULL
            AND terminated_at IS NULL
            AND termination_reason IS NULL
            AND consumed_grant_id IS NULL
          )
          OR (
            flow_state = 'flow_terminated'
            AND terminated_at IS NOT NULL
            AND termination_reason IS NOT NULL
            AND request_uri_hash IS NULL
            AND browser_cookie_hash IS NULL
            AND verifier_hash IS NULL
            AND consent_csrf_hash IS NULL
            AND expires_at IS NULL
            AND session_id IS NULL
            AND auth_context_kind IS NULL
            AND (
              (termination_reason = 'code_consumed' AND code_hash IS NOT NULL AND consumed_grant_id IS NOT NULL)
              OR (termination_reason <> 'code_consumed' AND code_hash IS NULL AND consumed_grant_id IS NULL)
            )
          )
        );
      END IF;
    END $$;",
    "CREATE INDEX IF NOT EXISTS flows_client_id_idx ON flows (client_id)",
    "CREATE INDEX IF NOT EXISTS flows_session_id_idx ON flows (session_id) WHERE session_id IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS flows_consumed_grant_id_idx ON flows (consumed_grant_id) WHERE consumed_grant_id IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS flows_purge_expires_idx ON flows (expires_at) WHERE flow_state <> 'flow_terminated'",
    "CREATE INDEX IF NOT EXISTS flows_purge_terminated_idx ON flows (terminated_at) WHERE flow_state = 'flow_terminated'",
    // 6. refresh_tokens (rank 6; prior_successor_id intentionally carries NO FK)
    "CREATE TABLE IF NOT EXISTS refresh_tokens (
      id TEXT COLLATE \"C\" PRIMARY KEY,
      grant_id TEXT COLLATE \"C\" NOT NULL REFERENCES grants(id) ON DELETE RESTRICT,
      token_hash BYTEA NOT NULL CHECK (octet_length(token_hash) = 32),
      issued_at BIGINT NOT NULL CHECK (issued_at >= 0),
      idle_expires_at BIGINT NOT NULL CHECK (idle_expires_at > issued_at),
      absolute_expires_at BIGINT NOT NULL CHECK (absolute_expires_at >= idle_expires_at),
      state TEXT NOT NULL CHECK (state IN ('unused', 'rotated', 'revoked')),
      rotated_at BIGINT,
      successor_id TEXT COLLATE \"C\" REFERENCES refresh_tokens(id) ON DELETE RESTRICT,
      rotation_salt BYTEA CHECK (rotation_salt IS NULL OR octet_length(rotation_salt) = 32),
      requested_scopes TEXT[],
      requested_resources TEXT[],
      resolved_aud TEXT,
      revoked_at BIGINT,
      revocation_reason TEXT CHECK (
        revocation_reason IS NULL
        OR revocation_reason IN ('replay_detected', 'grant_revocation', 'session_termination', 'admin', 'user')
      ),
      prior_rotated_at BIGINT,
      prior_successor_id TEXT COLLATE \"C\",
      CONSTRAINT refresh_tokens_state_chk CHECK (
        (
          state = 'unused'
          AND rotated_at IS NULL
          AND successor_id IS NULL
          AND rotation_salt IS NULL
          AND requested_scopes IS NULL
          AND requested_resources IS NULL
          AND resolved_aud IS NULL
          AND revoked_at IS NULL
          AND revocation_reason IS NULL
          AND prior_rotated_at IS NULL
          AND prior_successor_id IS NULL
        )
        OR (
          state = 'rotated'
          AND rotated_at IS NOT NULL
          AND rotated_at >= issued_at
          AND rotated_at < idle_expires_at
          AND successor_id IS NOT NULL
          AND successor_id <> id
          AND requested_scopes IS NOT NULL
          AND cardinality(requested_scopes) >= 1
          AND requested_resources IS NOT NULL
          AND resolved_aud IS NOT NULL
          AND revoked_at IS NULL
          AND revocation_reason IS NULL
          AND prior_rotated_at IS NULL
          AND prior_successor_id IS NULL
        )
        OR (
          state = 'revoked'
          AND revoked_at IS NOT NULL
          AND revoked_at >= issued_at
          AND revocation_reason IS NOT NULL
          AND rotated_at IS NULL
          AND successor_id IS NULL
          AND rotation_salt IS NULL
          AND requested_scopes IS NULL
          AND requested_resources IS NULL
          AND resolved_aud IS NULL
          AND (
            (prior_rotated_at IS NULL AND prior_successor_id IS NULL)
            OR (
              prior_rotated_at IS NOT NULL
              AND prior_successor_id IS NOT NULL
              AND prior_successor_id <> id
              AND prior_rotated_at >= issued_at
              AND prior_rotated_at < idle_expires_at
              AND revoked_at >= prior_rotated_at
            )
          )
        )
      )
    )",
    "CREATE INDEX IF NOT EXISTS refresh_tokens_grant_id_idx ON refresh_tokens (grant_id, id)",
    "CREATE INDEX IF NOT EXISTS refresh_tokens_successor_id_idx ON refresh_tokens (successor_id) WHERE successor_id IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS refresh_tokens_abs_exp_idx ON refresh_tokens (absolute_expires_at)",
    "CREATE INDEX IF NOT EXISTS refresh_tokens_revoked_at_idx ON refresh_tokens (revoked_at) WHERE state = 'revoked'",
    "CREATE INDEX IF NOT EXISTS refresh_tokens_rotation_salt_idx ON refresh_tokens (rotated_at) WHERE state = 'rotated' AND rotation_salt IS NOT NULL",
    // 7. keyring_meta & keyring_keys (rank 8)
    "CREATE TABLE IF NOT EXISTS keyring_meta (
      id BOOLEAN PRIMARY KEY CHECK (id = TRUE),
      updated_at BIGINT NOT NULL DEFAULT 0 CHECK (updated_at >= 0)
    )",
    "CREATE TABLE IF NOT EXISTS keyring_keys (
      id TEXT COLLATE \"C\" PRIMARY KEY,
      keyring_id BOOLEAN NOT NULL DEFAULT TRUE REFERENCES keyring_meta(id) ON DELETE CASCADE,
      public_key_n TEXT NOT NULL,
      public_key_e TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('publish_only', 'active_signing', 'retired', 'revoked_compromised')),
      published_at BIGINT NOT NULL CHECK (published_at >= 0),
      activated_at BIGINT,
      retired_at BIGINT,
      retain_until BIGINT,
      revoked_at BIGINT,
      revocation_reason TEXT,
      CONSTRAINT keyring_keys_status_chk CHECK (
        (
          status = 'publish_only'
          AND activated_at IS NULL
          AND retired_at IS NULL
          AND retain_until IS NULL
          AND revoked_at IS NULL
          AND revocation_reason IS NULL
        )
        OR (
          status = 'active_signing'
          AND activated_at IS NOT NULL
          AND activated_at >= published_at
          AND retired_at IS NULL
          AND retain_until IS NULL
          AND revoked_at IS NULL
          AND revocation_reason IS NULL
        )
        OR (
          status = 'retired'
          AND activated_at IS NOT NULL
          AND retired_at IS NOT NULL
          AND retain_until IS NOT NULL
          AND activated_at >= published_at
          AND retired_at >= activated_at
          AND retain_until >= retired_at
          AND revoked_at IS NULL
          AND revocation_reason IS NULL
        )
        OR (
          status = 'revoked_compromised'
          AND revoked_at IS NOT NULL
          AND revoked_at >= published_at
          AND revocation_reason IS NOT NULL
          AND length(revocation_reason) > 0
        )
      )
    )",
    // 9. private_keys (rank 9)
    "CREATE TABLE IF NOT EXISTS private_keys (
      key_id TEXT COLLATE \"C\" PRIMARY KEY,
      wrapped_private_key BYTEA NOT NULL CHECK (octet_length(wrapped_private_key) > 0)
    )",
  ]
}

/// Applies all schema DDL statements idempotently against `conn` (including `kagura`).
pub fn migrate(conn: pog.Connection) -> Result(Nil, StoreError) {
  let run_kukuri =
    list.try_each(ddl_statements(), fn(sql) {
      case pog.query(sql) |> pog.timeout(15_000) |> pog.execute(conn) {
        Ok(_) -> Ok(Nil)
        Error(err) -> Error(StorageFailure(codec.format_query_error(err)))
      }
    })
  case run_kukuri {
    Error(err) -> Error(err)
    Ok(Nil) ->
      case kagura_schema.migrate(conn) {
        Ok(Nil) -> Ok(Nil)
        Error(kagura.BackendFailure(msg))
        | Error(kagura.BackendRetryable(msg)) -> Error(StorageFailure(msg))
        Error(_) -> Error(StorageFailure("kagura_migration_failed"))
      }
  }
}

/// Truncates all kukuri and kagura tables (intended for test isolation).
pub fn truncate_all(conn: pog.Connection) -> Result(Nil, StoreError) {
  let sql =
    "TRUNCATE TABLE refresh_tokens, flows, grants, consents, sessions, private_keys, keyring_keys, keyring_meta, clients RESTART IDENTITY CASCADE"
  case pog.query(sql) |> pog.timeout(15_000) |> pog.execute(conn) {
    Error(err) -> Error(StorageFailure(codec.format_query_error(err)))
    Ok(_) ->
      case kagura_schema.truncate_all(conn) {
        Ok(Nil) -> Ok(Nil)
        Error(kagura.BackendFailure(msg))
        | Error(kagura.BackendRetryable(msg)) -> Error(StorageFailure(msg))
        Error(_) -> Error(StorageFailure("kagura_truncate_failed"))
      }
  }
}
