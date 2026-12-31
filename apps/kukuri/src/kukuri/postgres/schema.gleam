import gleam/bit_array
import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/set
import kagura
import kagura/postgres as kagura_pg
import kagura/postgres/schema as kagura_schema
import kukuri/internal/postgres/codec
import kukuri/port/store.{type StoreError, Retryable, StorageFailure}
import pog

/// Disjoint from `kukuri` purge advisory lock `(1_801_545_586, 2)`.
const migrate_advisory_lock_class = 1_801_545_586

const migrate_advisory_lock_obj = 3

const migrate_advisory_lock_timeout_ms = 30_000

const migrate_tx_timeout_ms = 120_000

const status_tx_timeout_ms = 20_000

const statement_timeout_ms = 15_000

/// A single versioned, ordered `kukuri` schema migration step.
pub type Migration {
  Migration(version: Int, name: String, statements: List(String))
}

/// Metadata recorded in `kukuri_schema_migrations` for an applied migration.
pub type AppliedMigration {
  AppliedMigration(version: Int, name: String, applied_at_unix: Int)
}

/// Combined read-only migration status for both `kukuri` and `kagura`.
pub type SchemaMigrationStatus {
  SchemaMigrationStatus(
    kukuri_applied: List(AppliedMigration),
    kukuri_pending: List(Migration),
    kagura_applied: List(kagura_schema.AppliedMigration),
    kagura_pending: List(kagura_schema.Migration),
  )
}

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
    "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'sessions_timestamps_chk' AND conrelid = to_regclass(format('%I.sessions', current_schema()))) THEN ALTER TABLE sessions ADD CONSTRAINT sessions_timestamps_chk CHECK (last_seen_at >= created_at AND authenticated_at <= last_seen_at); END IF; END $$",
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
        WHERE conrelid = to_regclass(format('%I.flows', current_schema()))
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
        WHERE conrelid = to_regclass(format('%I.flows', current_schema()))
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
    END $$",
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

/// Ordered, versioned `kukuri` schema migrations.
pub fn migrations() -> List(Migration) {
  [
    Migration(
      version: 1,
      name: "initial_kukuri_schema",
      statements: ddl_statements(),
    ),
  ]
}

/// Applies all pending `kukuri` migrations transactionally under the dedicated
/// 2-argument advisory lock `(1_801_545_586, 3)`, then applies `kagura`
/// migrations sequentially in a second transaction so advisory locks are never
/// held simultaneously. `kukuri` migrations must therefore stay compatible with
/// the previous `kagura` schema version if the second phase fails transiently.
/// Uses server-side `SET LOCAL lock_timeout` / `SET LOCAL statement_timeout`
/// because `pog.timeout` is ignored inside `pog.transaction`.
pub fn migrate(conn: pog.Connection) -> Result(Nil, StoreError) {
  let known = migrations()
  use _ <- result.try(validate_migrations(known))
  let run_kukuri = case
    kagura_pg.transaction_with_timeout(conn, migrate_tx_timeout_ms, fn(tx) {
      use _ <- result.try(exec_sql(
        tx,
        "SET LOCAL lock_timeout = '"
          <> int.to_string(migrate_advisory_lock_timeout_ms)
          <> "ms'",
      ))
      use _ <- result.try(exec_sql(
        tx,
        "SET LOCAL statement_timeout = '"
          <> int.to_string(migrate_advisory_lock_timeout_ms + 5000)
          <> "ms'",
      ))
      use _ <- result.try(require_current_schema(tx))
      use _ <- result.try(
        case
          pog.query(
            "SELECT 1 FROM pg_advisory_xact_lock($1::integer, $2::integer)",
          )
          |> pog.parameter(pog.int(migrate_advisory_lock_class))
          |> pog.parameter(pog.int(migrate_advisory_lock_obj))
          |> pog.returning(decode.at([0], decode.int))
          |> pog.execute(tx)
        {
          Ok(_) -> Ok(Nil)
          Error(err) -> Error(map_query_error(err))
        },
      )
      use _ <- result.try(exec_sql(
        tx,
        "SET LOCAL lock_timeout = '"
          <> int.to_string(statement_timeout_ms)
          <> "ms'",
      ))
      use _ <- result.try(exec_sql(
        tx,
        "SET LOCAL statement_timeout = '"
          <> int.to_string(statement_timeout_ms)
          <> "ms'",
      ))
      use _ <- result.try(exec_sql(
        tx,
        "CREATE TABLE IF NOT EXISTS kukuri_schema_migrations (
          version INTEGER PRIMARY KEY CHECK (version >= 1),
          name TEXT NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 128),
          applied_at BIGINT NOT NULL CHECK (applied_at >= 0)
        )",
      ))
      use applied <- result.try(query_applied_migrations(tx))
      use _ <- result.try(validate_applied_names(applied, known))
      let pending = pending_migrations(applied, known)
      list.try_each(pending, fn(migration) { apply_migration(tx, migration) })
    })
  {
    Ok(Nil) -> Ok(Nil)
    Error(pog.TransactionRolledBack(err)) -> Error(err)
    Error(pog.TransactionQueryError(err)) -> Error(map_query_error(err))
  }
  case run_kukuri {
    Error(err) -> Error(err)
    Ok(Nil) ->
      case kagura_schema.migrate(conn) {
        Ok(Nil) -> Ok(Nil)
        Error(kagura.BackendRetryable(msg)) -> Error(Retryable(msg))
        Error(kagura.BackendFailure(msg)) -> Error(StorageFailure(msg))
        Error(_) -> Error(StorageFailure("kagura_migration_failed"))
      }
  }
}

/// Read-only inspection of both `kukuri_schema_migrations` and
/// `kagura_schema_migrations` in `current_schema()`. Runs inside a `READ ONLY`
/// transaction with server-side `statement_timeout`. Does not create tables or
/// acquire advisory locks.
pub fn migration_status(
  conn: pog.Connection,
) -> Result(SchemaMigrationStatus, StoreError) {
  let known = migrations()
  use _ <- result.try(validate_migrations(known))
  use #(kukuri_applied, kukuri_pending) <- result.try(
    case
      kagura_pg.transaction_with_timeout(conn, status_tx_timeout_ms, fn(tx) {
        use _ <- result.try(exec_sql(tx, "SET TRANSACTION READ ONLY"))
        use _ <- result.try(exec_sql(
          tx,
          "SET LOCAL statement_timeout = '"
            <> int.to_string(statement_timeout_ms)
            <> "ms'",
        ))
        use _ <- result.try(require_current_schema(tx))
        use exists <- result.try(
          case
            pog.query(
              "SELECT to_regclass(format('%I.kukuri_schema_migrations', current_schema())) IS NOT NULL",
            )
            |> pog.returning(decode.at([0], decode.bool))
            |> pog.execute(tx)
          {
            Ok(pog.Returned(rows: [present, ..], ..)) -> Ok(present)
            Ok(pog.Returned(rows: [], ..)) -> Ok(False)
            Error(err) -> Error(map_query_error(err))
          },
        )
        case exists {
          False -> Ok(#([], known))
          True -> {
            use applied <- result.try(query_applied_migrations(tx))
            use _ <- result.try(validate_applied_names(applied, known))
            Ok(#(applied, pending_migrations(applied, known)))
          }
        }
      })
    {
      Ok(pair) -> Ok(pair)
      Error(pog.TransactionRolledBack(err)) -> Error(err)
      Error(pog.TransactionQueryError(err)) -> Error(map_query_error(err))
    },
  )
  use kagura_status <- result.try(case kagura_schema.migration_status(conn) {
    Ok(status) -> Ok(status)
    Error(kagura.BackendRetryable(msg)) -> Error(Retryable(msg))
    Error(kagura.BackendFailure(msg)) -> Error(StorageFailure(msg))
    Error(_) -> Error(StorageFailure("kagura_migration_status_failed"))
  })
  Ok(SchemaMigrationStatus(
    kukuri_applied: kukuri_applied,
    kukuri_pending: kukuri_pending,
    kagura_applied: kagura_status.applied,
    kagura_pending: kagura_status.pending,
  ))
}

fn require_current_schema(tx: pog.Connection) -> Result(Nil, StoreError) {
  case
    pog.query("SELECT current_schema()")
    |> pog.returning(decode.at([0], decode.optional(decode.string)))
    |> pog.execute(tx)
  {
    Ok(pog.Returned(rows: [Some(_), ..], ..)) -> Ok(Nil)
    Ok(pog.Returned(rows: [None, ..], ..)) | Ok(pog.Returned(rows: [], ..)) ->
      Error(StorageFailure("empty_search_path"))
    Error(err) -> Error(map_query_error(err))
  }
}

fn validate_migrations(known: List(Migration)) -> Result(Nil, StoreError) {
  list.try_fold(known, set.new(), fn(seen, m) {
    let name_bytes = bit_array.byte_size(<<m.name:utf8>>)
    case
      m.version >= 1,
      name_bytes >= 1 && name_bytes <= 128,
      set.contains(seen, m.version)
    {
      False, _, _ -> Error(StorageFailure("invalid_migration_version"))
      _, False, _ -> Error(StorageFailure("invalid_migration_name"))
      _, _, True ->
        Error(StorageFailure(
          "duplicate_migration_version:v" <> int.to_string(m.version),
        ))
      True, True, False -> Ok(set.insert(seen, m.version))
    }
  })
  |> result.replace(Nil)
}

fn exec_sql(tx: pog.Connection, sql: String) -> Result(Nil, StoreError) {
  case pog.query(sql) |> pog.execute(tx) {
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(map_query_error(err))
  }
}

fn map_query_error(err: pog.QueryError) -> StoreError {
  case err {
    pog.PostgresqlError(code: "40001", ..) -> Retryable("serialization_failure")
    pog.PostgresqlError(code: "40P01", ..) -> Retryable("deadlock_detected")
    pog.PostgresqlError(code: "55P03", ..)
    | pog.PostgresqlError(code: "57014", ..)
    | pog.PostgresqlError(code: "57P03", ..)
    | pog.PostgresqlError(code: "57P01", ..)
    | pog.PostgresqlError(code: "57P02", ..)
    | pog.PostgresqlError(code: "08000", ..)
    | pog.PostgresqlError(code: "08003", ..)
    | pog.PostgresqlError(code: "08006", ..) ->
      Retryable("pg_transient:" <> err.code)
    pog.QueryTimeout -> Retryable("query_timeout")
    pog.ConnectionUnavailable -> Retryable("connection_unavailable")
    _ -> StorageFailure(codec.format_query_error(err))
  }
}

fn query_applied_migrations(
  conn: pog.Connection,
) -> Result(List(AppliedMigration), StoreError) {
  let row_decoder = {
    use version <- decode.field(0, decode.int)
    use name <- decode.field(1, decode.string)
    use applied_at_unix <- decode.field(2, decode.int)
    decode.success(AppliedMigration(
      version: version,
      name: name,
      applied_at_unix: applied_at_unix,
    ))
  }
  case
    pog.query(
      "SELECT version, name, applied_at FROM kukuri_schema_migrations ORDER BY version ASC",
    )
    |> pog.returning(row_decoder)
    |> pog.execute(conn)
  {
    Ok(pog.Returned(rows:, ..)) -> Ok(rows)
    Error(err) -> Error(map_query_error(err))
  }
}

fn validate_applied_names(
  applied: List(AppliedMigration),
  known: List(Migration),
) -> Result(Nil, StoreError) {
  list.try_each(applied, fn(row) {
    case list.find(known, fn(m) { m.version == row.version }) {
      Error(Nil) -> Ok(Nil)
      Ok(expected) ->
        case expected.name == row.name {
          True -> Ok(Nil)
          False ->
            Error(StorageFailure(
              "migration_name_mismatch:v" <> int.to_string(row.version),
            ))
        }
    }
  })
}

fn pending_migrations(
  applied: List(AppliedMigration),
  known: List(Migration),
) -> List(Migration) {
  known
  |> list.filter(fn(m) {
    !list.any(applied, fn(row) { row.version == m.version })
  })
  |> list.sort(fn(a, b) { int.compare(a.version, b.version) })
}

fn apply_migration(
  tx: pog.Connection,
  migration: Migration,
) -> Result(Nil, StoreError) {
  use _ <- result.try(
    list.try_each(migration.statements, fn(sql) { exec_sql(tx, sql) }),
  )
  case
    pog.query(
      "INSERT INTO kukuri_schema_migrations (version, name, applied_at)
       VALUES ($1::integer, $2::text, EXTRACT(EPOCH FROM clock_timestamp())::BIGINT)",
    )
    |> pog.parameter(pog.int(migration.version))
    |> pog.parameter(pog.text(migration.name))
    |> pog.execute(tx)
  {
    Ok(_) -> Ok(Nil)
    Error(err) -> Error(map_query_error(err))
  }
}

/// Truncates all kukuri and kagura tables (intended for test isolation).
/// Intentionally preserves `kukuri_schema_migrations` and `kagura_schema_migrations`.
pub fn truncate_all(conn: pog.Connection) -> Result(Nil, StoreError) {
  let sql =
    "TRUNCATE TABLE refresh_tokens, flows, grants, consents, sessions, private_keys, keyring_keys, keyring_meta, clients RESTART IDENTITY CASCADE"
  case
    pog.query(sql) |> pog.timeout(statement_timeout_ms) |> pog.execute(conn)
  {
    Error(err) -> Error(map_query_error(err))
    Ok(_) ->
      case kagura_schema.truncate_all(conn) {
        Ok(Nil) -> Ok(Nil)
        Error(kagura.BackendRetryable(msg)) -> Error(Retryable(msg))
        Error(kagura.BackendFailure(msg)) -> Error(StorageFailure(msg))
        Error(_) -> Error(StorageFailure("kagura_truncate_failed"))
      }
  }
}
