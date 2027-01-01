import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/result
import gleam/time/timestamp
import mitama/port.{type StoreError, Retryable, StorageFailure}
import pog

/// Disjoint from `kukuri` `(1_801_545_586, 3)` and `mitama` purge `(1_835_627_617, 2)`.
const migrate_advisory_lock_class = 1_835_627_617

const migrate_advisory_lock_obj = 3

const purge_advisory_lock_obj = 2

const statement_timeout_ms = 15_000

const ddl_lock_timeout_ms = 15_000

pub type Migration {
  Migration(version: Int, name: String, statements: List(String))
}

pub type AppliedMigration {
  AppliedMigration(version: Int, name: String, applied_at_unix: Int)
}

pub type MitamaMigrationStatus {
  MitamaMigrationStatus(
    applied_versions: List(Int),
    pending_versions: List(Int),
    current_version: Int,
    target_version: Int,
  )
}

pub fn migrations() -> List(Migration) {
  [
    Migration(
      version: 1,
      name: "initial_mitama_schema",
      statements: v1_ddl_statements(),
    ),
    Migration(
      version: 2,
      name: "suspended_by_and_expired_invitation_state",
      statements: v2_ddl_statements(),
    ),
    Migration(
      version: 3,
      name: "operator_identity_blocks_and_orthogonal_suspensions",
      statements: v3_ddl_statements(),
    ),
    Migration(
      version: 4,
      name: "organization_lifecycle_suspension_and_dissolution",
      statements: v4_ddl_statements(),
    ),
    Migration(
      version: 5,
      name: "audit_event_query_indexes",
      statements: v5_ddl_statements(),
    ),
  ]
}

pub fn v5_ddl_statements() -> List(String) {
  [
    "CREATE INDEX IF NOT EXISTS mitama_audit_events_org_id_idx ON mitama_audit_events (org_id, id DESC) WHERE org_id IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS mitama_audit_events_target_sub_idx ON mitama_audit_events (target_subject, id DESC) WHERE target_subject IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS mitama_audit_events_action_id_idx ON mitama_audit_events (action, id DESC)",
  ]
}

pub fn v4_ddl_statements() -> List(String) {
  [
    "ALTER TABLE mitama_organizations ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active'",
    "ALTER TABLE mitama_organizations ADD COLUMN IF NOT EXISTS suspended_at BIGINT",
    "ALTER TABLE mitama_organizations ADD COLUMN IF NOT EXISTS suspension_reason TEXT",
    "ALTER TABLE mitama_organizations ADD COLUMN IF NOT EXISTS dissolved_by TEXT",
    "ALTER TABLE mitama_organizations ADD COLUMN IF NOT EXISTS dissolution_reason TEXT",
    "UPDATE mitama_organizations SET status = 'dissolved', dissolved_by = 'owner' WHERE dissolved_at IS NOT NULL AND status = 'active'",
    "ALTER TABLE mitama_organizations DROP CONSTRAINT IF EXISTS mitama_organizations_status_chk",
    "ALTER TABLE mitama_organizations ADD CONSTRAINT mitama_organizations_status_chk CHECK (
      (
        status = 'active'
        AND suspended_at IS NULL
        AND suspension_reason IS NULL
        AND dissolved_at IS NULL
        AND dissolved_by IS NULL
        AND dissolution_reason IS NULL
      )
      OR (
        status = 'suspended'
        AND suspended_at IS NOT NULL
        AND suspended_at >= created_at
        AND suspension_reason IS NOT NULL
        AND octet_length(suspension_reason) BETWEEN 1 AND 512
        AND dissolved_at IS NULL
        AND dissolved_by IS NULL
        AND dissolution_reason IS NULL
      )
      OR (
        status = 'dissolved'
        AND dissolved_at IS NOT NULL
        AND suspended_at IS NULL
        AND suspension_reason IS NULL
        AND (
          (dissolved_by = 'owner' AND dissolution_reason IS NULL)
          OR (
            dissolved_by = 'operator'
            AND dissolution_reason IS NOT NULL
            AND octet_length(dissolution_reason) BETWEEN 1 AND 512
          )
        )
      )
    )",
  ]
}

pub fn v3_ddl_statements() -> List(String) {
  [
    "ALTER TABLE mitama_accounts ADD COLUMN IF NOT EXISTS org_suspended_at BIGINT",
    "ALTER TABLE mitama_accounts ADD COLUMN IF NOT EXISTS org_suspension_reason TEXT",
    "ALTER TABLE mitama_accounts ADD COLUMN IF NOT EXISTS operator_suspended_at BIGINT",
    "ALTER TABLE mitama_accounts ADD COLUMN IF NOT EXISTS operator_suspension_reason TEXT",
    "UPDATE mitama_accounts SET org_suspended_at = suspended_at, org_suspension_reason = suspension_reason WHERE status = 'suspended' AND suspended_by = 'org' AND org_suspended_at IS NULL",
    "UPDATE mitama_accounts SET operator_suspended_at = suspended_at, operator_suspension_reason = suspension_reason WHERE status = 'suspended' AND suspended_by = 'operator' AND operator_suspended_at IS NULL",
    "UPDATE mitama_accounts SET suspended_at = NULL, suspension_reason = NULL, suspended_by = NULL WHERE status = 'terminated' AND (suspended_at IS NOT NULL OR suspension_reason IS NOT NULL OR suspended_by IS NOT NULL)",
    "ALTER TABLE mitama_accounts DROP CONSTRAINT IF EXISTS mitama_accounts_status_chk",
    "ALTER TABLE mitama_accounts DROP CONSTRAINT IF EXISTS mitama_accounts_suspended_by_check",
    "ALTER TABLE mitama_accounts DROP CONSTRAINT IF EXISTS mitama_accounts_suspended_by_chk",
    "ALTER TABLE mitama_accounts ADD CONSTRAINT mitama_accounts_suspended_by_chk CHECK (suspended_by IS NULL OR suspended_by IN ('org', 'operator', 'both'))",
    "ALTER TABLE mitama_accounts ADD CONSTRAINT mitama_accounts_status_chk CHECK (
      (
        status = 'active'
        AND suspended_at IS NULL AND suspension_reason IS NULL AND suspended_by IS NULL
        AND org_suspended_at IS NULL AND org_suspension_reason IS NULL
        AND operator_suspended_at IS NULL AND operator_suspension_reason IS NULL
        AND terminated_at IS NULL AND termination_kind IS NULL
      )
      OR (
        status = 'suspended'
        AND suspended_at IS NOT NULL AND suspension_reason IS NOT NULL
        AND terminated_at IS NULL AND termination_kind IS NULL
        AND (
          (suspended_by = 'org' AND org_suspended_at IS NOT NULL AND org_suspension_reason IS NOT NULL AND operator_suspended_at IS NULL AND operator_suspension_reason IS NULL)
          OR (suspended_by = 'operator' AND operator_suspended_at IS NOT NULL AND operator_suspension_reason IS NOT NULL AND org_suspended_at IS NULL AND org_suspension_reason IS NULL)
          OR (suspended_by = 'both' AND org_suspended_at IS NOT NULL AND org_suspension_reason IS NOT NULL AND operator_suspended_at IS NOT NULL AND operator_suspension_reason IS NOT NULL)
        )
      )
      OR (
        status = 'terminated'
        AND terminated_at IS NOT NULL AND termination_kind IS NOT NULL
        AND suspended_at IS NULL AND suspension_reason IS NULL AND suspended_by IS NULL
        AND org_suspended_at IS NULL AND org_suspension_reason IS NULL
        AND (
          (operator_suspended_at IS NULL AND operator_suspension_reason IS NULL)
          OR (operator_suspended_at IS NOT NULL AND operator_suspension_reason IS NOT NULL)
        )
      )
    )",
    "CREATE TABLE IF NOT EXISTS mitama_operator_identity_blocks (
      provider TEXT COLLATE \"C\" NOT NULL CHECK (octet_length(provider) BETWEEN 1 AND 64),
      provider_sub TEXT COLLATE \"C\" NOT NULL CHECK (octet_length(provider_sub) BETWEEN 1 AND 255),
      source_subject TEXT COLLATE \"C\" NOT NULL REFERENCES mitama_accounts(subject) ON DELETE RESTRICT,
      blocked_at BIGINT NOT NULL CHECK (blocked_at >= 0),
      reason TEXT NOT NULL CHECK (octet_length(reason) BETWEEN 1 AND 512),
      PRIMARY KEY (provider, provider_sub, source_subject)
    )",
    "CREATE INDEX IF NOT EXISTS mitama_op_id_blocks_source_idx ON mitama_operator_identity_blocks (source_subject)",
    "INSERT INTO mitama_operator_identity_blocks (provider, provider_sub, source_subject, blocked_at, reason)
     SELECT DISTINCT
       e.provider,
       e.provider_sub,
       a.subject,
       a.operator_suspended_at,
       CASE
         WHEN octet_length(btrim(a.operator_suspension_reason)) BETWEEN 1 AND 512
           THEN btrim(a.operator_suspension_reason)
         WHEN octet_length(btrim(a.operator_suspension_reason)) > 512
           THEN left(btrim(a.operator_suspension_reason), 128)
         ELSE 'operator_suspended_v2_backfill'
       END
     FROM mitama_accounts a
     JOIN mitama_external_identities e ON e.subject = a.subject
     WHERE a.operator_suspended_at IS NOT NULL
     ON CONFLICT (provider, provider_sub, source_subject) DO NOTHING",
    "UPDATE mitama_invitations i
     SET state = 'revoked', resolved_at = a.operator_suspended_at
     FROM mitama_accounts a
     WHERE i.target_kind = 'bind_managed'
       AND i.target_subject = a.subject
       AND i.state = 'pending'
       AND a.operator_suspended_at IS NOT NULL",
    "ALTER TABLE mitama_invitations ADD COLUMN IF NOT EXISTS seq BIGINT GENERATED ALWAYS AS IDENTITY",
    "CREATE INDEX IF NOT EXISTS mitama_invitations_bind_target_seq_idx ON mitama_invitations (target_subject, created_at DESC, seq DESC) WHERE target_kind = 'bind_managed'",
  ]
}

pub fn v2_ddl_statements() -> List(String) {
  [
    "ALTER TABLE mitama_accounts ADD COLUMN IF NOT EXISTS suspended_by TEXT CHECK (suspended_by IS NULL OR suspended_by IN ('org', 'operator'))",
    "UPDATE mitama_accounts SET suspended_by = 'org' WHERE status = 'suspended' AND suspended_by IS NULL",
    "ALTER TABLE mitama_accounts DROP CONSTRAINT IF EXISTS mitama_accounts_status_chk",
    "ALTER TABLE mitama_accounts ADD CONSTRAINT mitama_accounts_status_chk CHECK (
      (status = 'active' AND suspended_at IS NULL AND suspension_reason IS NULL AND suspended_by IS NULL AND terminated_at IS NULL AND termination_kind IS NULL)
      OR (status = 'suspended' AND suspended_at IS NOT NULL AND suspension_reason IS NOT NULL AND suspended_by IS NOT NULL AND terminated_at IS NULL AND termination_kind IS NULL)
      OR (status = 'terminated' AND terminated_at IS NOT NULL AND termination_kind IS NOT NULL)
    )",
    "ALTER TABLE mitama_invitations DROP CONSTRAINT IF EXISTS mitama_invitations_state_check",
    "ALTER TABLE mitama_invitations DROP CONSTRAINT IF EXISTS mitama_invitations_state_chk",
    "ALTER TABLE mitama_invitations ADD CONSTRAINT mitama_invitations_state_chk CHECK (state IN ('pending', 'accepted', 'revoked', 'expired'))",
  ]
}

/// Exact PostgreSQL 18 schema from Spec v3 §3.1 (zero Google-specific columns).
pub fn v1_ddl_statements() -> List(String) {
  [
    // M1: organizations
    "CREATE TABLE IF NOT EXISTS mitama_organizations (
      id TEXT COLLATE \"C\" PRIMARY KEY,
      name TEXT NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 256),
      created_at BIGINT NOT NULL CHECK (created_at >= 0),
      dissolved_at BIGINT CHECK (dissolved_at IS NULL OR dissolved_at >= created_at)
    )",
    // M2: engagements
    "CREATE TABLE IF NOT EXISTS mitama_engagements (
      id TEXT COLLATE \"C\" PRIMARY KEY,
      host_org_id TEXT COLLATE \"C\" NOT NULL REFERENCES mitama_organizations(id) ON DELETE RESTRICT,
      partner_kind TEXT NOT NULL CHECK (partner_kind IN ('org', 'individual')),
      partner_org_id TEXT COLLATE \"C\" REFERENCES mitama_organizations(id) ON DELETE RESTRICT,
      label TEXT NOT NULL CHECK (octet_length(label) BETWEEN 1 AND 256),
      ends_at BIGINT,
      created_at BIGINT NOT NULL CHECK (created_at >= 0),
      ended_at BIGINT CHECK (ended_at IS NULL OR ended_at >= created_at),
      UNIQUE (id, host_org_id),
      CONSTRAINT mitama_engagements_partner_chk CHECK (
        (partner_kind = 'org' AND partner_org_id IS NOT NULL AND partner_org_id <> host_org_id)
        OR (partner_kind = 'individual' AND partner_org_id IS NULL)
      )
    )",
    "CREATE INDEX IF NOT EXISTS mitama_engagements_host_org_idx ON mitama_engagements (host_org_id, id)",
    // M3: accounts
    "CREATE TABLE IF NOT EXISTS mitama_accounts (
      subject TEXT COLLATE \"C\" PRIMARY KEY,
      owner_org_id TEXT COLLATE \"C\" REFERENCES mitama_organizations(id) ON DELETE RESTRICT,
      status TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'terminated')),
      termination_kind TEXT CHECK (termination_kind IS NULL OR termination_kind IN ('reclaimed', 'withdrawn')),
      display_name TEXT,
      given_name TEXT,
      family_name TEXT,
      picture_url TEXT,
      locale TEXT,
      profile_updated_at BIGINT NOT NULL CHECK (profile_updated_at >= 0),
      created_at BIGINT NOT NULL CHECK (created_at >= 0),
      suspended_at BIGINT,
      suspension_reason TEXT,
      terminated_at BIGINT,
      UNIQUE (subject, owner_org_id),
      CONSTRAINT mitama_accounts_status_chk CHECK (
        (status = 'active' AND suspended_at IS NULL AND suspension_reason IS NULL AND terminated_at IS NULL AND termination_kind IS NULL)
        OR (status = 'suspended' AND suspended_at IS NOT NULL AND suspension_reason IS NOT NULL AND terminated_at IS NULL AND termination_kind IS NULL)
        OR (status = 'terminated' AND terminated_at IS NOT NULL AND termination_kind IS NOT NULL)
      ),
      CONSTRAINT mitama_accounts_term_kind_chk CHECK (
        termination_kind IS NULL
        OR (owner_org_id IS NOT NULL AND termination_kind = 'reclaimed')
        OR (owner_org_id IS NULL AND termination_kind = 'withdrawn')
      )
    )",
    "CREATE INDEX IF NOT EXISTS mitama_accounts_owner_org_idx ON mitama_accounts (owner_org_id, status, subject) WHERE owner_org_id IS NOT NULL",
    // M4: external_identities
    "CREATE TABLE IF NOT EXISTS mitama_external_identities (
      id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      subject TEXT COLLATE \"C\" NOT NULL REFERENCES mitama_accounts(subject) ON DELETE RESTRICT,
      provider TEXT COLLATE \"C\" NOT NULL CHECK (octet_length(provider) BETWEEN 1 AND 64),
      provider_sub TEXT COLLATE \"C\" NOT NULL CHECK (octet_length(provider_sub) BETWEEN 1 AND 255),
      email TEXT,
      normalized_email TEXT COLLATE \"C\",
      email_verified BOOLEAN NOT NULL,
      linked_at BIGINT NOT NULL CHECK (linked_at >= 0),
      last_login_at BIGINT NOT NULL CHECK (last_login_at >= linked_at),
      unlinked_at BIGINT CHECK (unlinked_at IS NULL OR unlinked_at >= linked_at),
      unlink_reason TEXT,
      CONSTRAINT mitama_ext_id_verified_norm_chk CHECK (
        (email_verified = TRUE AND email IS NOT NULL AND normalized_email IS NOT NULL)
        OR (email_verified = FALSE AND normalized_email IS NULL)
      )
    )",
    "CREATE UNIQUE INDEX IF NOT EXISTS mitama_identities_active_uniq ON mitama_external_identities (provider, provider_sub) WHERE unlinked_at IS NULL",
    "CREATE INDEX IF NOT EXISTS mitama_identities_subject_active_idx ON mitama_external_identities (subject, id) WHERE unlinked_at IS NULL",
    "CREATE INDEX IF NOT EXISTS mitama_identities_active_email_idx ON mitama_external_identities (normalized_email) WHERE unlinked_at IS NULL AND normalized_email IS NOT NULL",
    // M5: memberships
    "CREATE TABLE IF NOT EXISTS mitama_memberships (
      id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      org_id TEXT COLLATE \"C\" NOT NULL REFERENCES mitama_organizations(id) ON DELETE RESTRICT,
      subject TEXT COLLATE \"C\" NOT NULL REFERENCES mitama_accounts(subject) ON DELETE RESTRICT,
      basis TEXT NOT NULL CHECK (basis IN ('home', 'direct', 'under_engagement')),
      engagement_id TEXT COLLATE \"C\",
      role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
      home_org_id TEXT COLLATE \"C\" GENERATED ALWAYS AS (
        CASE WHEN basis = 'home' THEN org_id END
      ) STORED,
      created_at BIGINT NOT NULL CHECK (created_at >= 0),
      ended_at BIGINT CHECK (ended_at IS NULL OR ended_at >= created_at),
      FOREIGN KEY (subject, home_org_id)
        REFERENCES mitama_accounts (subject, owner_org_id) ON DELETE RESTRICT,
      FOREIGN KEY (engagement_id, org_id)
        REFERENCES mitama_engagements (id, host_org_id) ON DELETE RESTRICT,
      CONSTRAINT mitama_memberships_basis_chk CHECK (
        (basis IN ('home', 'direct') AND engagement_id IS NULL)
        OR (basis = 'under_engagement' AND engagement_id IS NOT NULL AND role = 'member')
      )
    )",
    "CREATE UNIQUE INDEX IF NOT EXISTS mitama_memberships_active_uniq ON mitama_memberships (org_id, subject) WHERE ended_at IS NULL",
    "CREATE INDEX IF NOT EXISTS mitama_memberships_subject_active_idx ON mitama_memberships (subject, org_id) WHERE ended_at IS NULL",
    // M6: invitations
    "CREATE TABLE IF NOT EXISTS mitama_invitations (
      id TEXT COLLATE \"C\" PRIMARY KEY,
      org_id TEXT COLLATE \"C\" NOT NULL REFERENCES mitama_organizations(id) ON DELETE RESTRICT,
      target_kind TEXT NOT NULL CHECK (target_kind IN ('bind_managed', 'join_direct', 'join_under_engagement')),
      target_subject TEXT COLLATE \"C\",
      engagement_id TEXT COLLATE \"C\",
      normalized_email TEXT COLLATE \"C\" NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
      token_hash BYTEA NOT NULL CHECK (octet_length(token_hash) = 32),
      expires_at BIGINT NOT NULL CHECK (expires_at >= 0),
      state TEXT NOT NULL CHECK (state IN ('pending', 'accepted', 'revoked')),
      invited_by TEXT COLLATE \"C\",
      accepted_by TEXT COLLATE \"C\" REFERENCES mitama_accounts(subject) ON DELETE RESTRICT,
      created_at BIGINT NOT NULL CHECK (created_at >= 0),
      resolved_at BIGINT,
      FOREIGN KEY (target_subject, org_id)
        REFERENCES mitama_accounts (subject, owner_org_id) ON DELETE RESTRICT,
      FOREIGN KEY (engagement_id, org_id)
        REFERENCES mitama_engagements (id, host_org_id) ON DELETE RESTRICT,
      CONSTRAINT mitama_invitations_kind_chk CHECK (
        (target_kind = 'bind_managed' AND target_subject IS NOT NULL AND engagement_id IS NULL)
        OR (target_kind = 'join_direct' AND target_subject IS NULL AND engagement_id IS NULL)
        OR (target_kind = 'join_under_engagement' AND target_subject IS NULL AND engagement_id IS NOT NULL AND role = 'member')
      )
    )",
    "CREATE UNIQUE INDEX IF NOT EXISTS mitama_invitations_pending_email_uniq ON mitama_invitations (org_id, normalized_email) WHERE state = 'pending'",
    "CREATE UNIQUE INDEX IF NOT EXISTS mitama_invitations_pending_subject_uniq ON mitama_invitations (target_subject) WHERE state = 'pending' AND target_subject IS NOT NULL",
    // check_access allowlist
    "CREATE TABLE IF NOT EXISTS mitama_access_check_clients (
      client_id TEXT COLLATE \"C\" NOT NULL,
      org_id TEXT COLLATE \"C\" NOT NULL REFERENCES mitama_organizations(id) ON DELETE CASCADE,
      created_at BIGINT NOT NULL CHECK (created_at >= 0),
      PRIMARY KEY (client_id, org_id)
    )",
    // Append-only audit events
    "CREATE TABLE IF NOT EXISTS mitama_audit_events (
      id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      occurred_at BIGINT NOT NULL CHECK (occurred_at >= 0),
      actor_kind TEXT NOT NULL CHECK (actor_kind IN ('subject', 'operator', 'system')),
      actor_id TEXT COLLATE \"C\",
      action TEXT COLLATE \"C\" NOT NULL,
      org_id TEXT COLLATE \"C\",
      target_subject TEXT COLLATE \"C\",
      detail_json JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(detail_json) = 'object')
    )",
  ]
}

pub fn migrate(conn: pog.Connection) -> Result(Nil, StoreError) {
  let tx_res =
    pog.transaction(conn, fn(tx) {
      use _ <- result.try(exec_simple(
        tx,
        "SELECT set_config('statement_timeout', '"
          <> int.to_string(statement_timeout_ms)
          <> "', true)",
      ))
      use _ <- result.try(exec_simple(
        tx,
        "SELECT set_config('lock_timeout', '"
          <> int.to_string(ddl_lock_timeout_ms)
          <> "', true)",
      ))
      use _ <- result.try(acquire_xact_lock(
        tx,
        migrate_advisory_lock_class,
        migrate_advisory_lock_obj,
      ))
      use _ <- result.try(exec_simple(
        tx,
        "CREATE TABLE IF NOT EXISTS mitama_schema_migrations (
          version INTEGER PRIMARY KEY CHECK (version >= 1),
          name TEXT NOT NULL,
          applied_at BIGINT NOT NULL CHECK (applied_at >= 0)
        )",
      ))
      use applied <- result.try(list_applied_tx(tx))
      let applied_versions = list.map(applied, fn(a) { a.version })
      let #(now_sec, _ns) =
        timestamp.system_time() |> timestamp.to_unix_seconds_and_nanoseconds
      list.try_each(migrations(), fn(m) {
        case list.contains(applied_versions, m.version) {
          True -> Ok(Nil)
          False -> {
            use _ <- result.try(
              list.try_each(m.statements, fn(stmt) { exec_simple(tx, stmt) }),
            )
            pog.query(
              "INSERT INTO mitama_schema_migrations (version, name, applied_at) VALUES ($1, $2, $3)",
            )
            |> pog.parameter(pog.int(m.version))
            |> pog.parameter(pog.text(m.name))
            |> pog.parameter(pog.int(now_sec))
            |> pog.execute(tx)
            |> result.map(fn(_) { Nil })
            |> result.map_error(port.classify_pg_error)
          }
        }
      })
    })
  case tx_res {
    Ok(Nil) -> Ok(Nil)
    Error(pog.TransactionRolledBack(err)) -> Error(err)
    Error(pog.TransactionQueryError(qerr)) ->
      Error(port.classify_pg_error(qerr))
  }
}

pub fn migration_status(
  conn: pog.Connection,
) -> Result(MitamaMigrationStatus, StoreError) {
  let all_versions = list.map(migrations(), fn(m) { m.version })
  let target =
    list.fold(all_versions, 0, fn(acc, v) {
      case v > acc {
        True -> v
        False -> acc
      }
    })
  use exists <- result.try(
    pog.query("SELECT to_regclass('mitama_schema_migrations') IS NOT NULL")
    |> pog.returning({
      use b <- decode.field(0, decode.bool)
      decode.success(b)
    })
    |> pog.execute(conn)
    |> result.map_error(port.classify_pg_error)
    |> result.try(fn(r) {
      case r.rows {
        [b] -> Ok(b)
        _ -> Error(StorageFailure("regclass_query_failed"))
      }
    }),
  )
  use applied <- result.try(case exists {
    False -> Ok([])
    True -> list_applied_tx(conn)
  })
  let applied_versions = list.map(applied, fn(a) { a.version })
  let pending_versions =
    list.filter(all_versions, fn(v) { !list.contains(applied_versions, v) })
  let current =
    list.fold(applied_versions, 0, fn(acc, v) {
      case v > acc {
        True -> v
        False -> acc
      }
    })
  Ok(MitamaMigrationStatus(
    applied_versions: applied_versions,
    pending_versions: pending_versions,
    current_version: current,
    target_version: target,
  ))
}

pub fn purge_advisory_lock_key() -> #(Int, Int) {
  #(migrate_advisory_lock_class, purge_advisory_lock_obj)
}

pub fn truncate_all(conn: pog.Connection) -> Result(Nil, StoreError) {
  pog.query(
    "TRUNCATE TABLE mitama_audit_events, mitama_operator_identity_blocks, mitama_access_check_clients, mitama_invitations, mitama_memberships, mitama_external_identities, mitama_accounts, mitama_engagements, mitama_organizations RESTART IDENTITY CASCADE",
  )
  |> pog.execute(conn)
  |> result.map(fn(_) { Nil })
  |> result.map_error(port.classify_pg_error)
}

fn list_applied_tx(
  tx: pog.Connection,
) -> Result(List(AppliedMigration), StoreError) {
  pog.query(
    "SELECT version, name, applied_at FROM mitama_schema_migrations ORDER BY version ASC",
  )
  |> pog.returning({
    use version <- decode.field(0, decode.int)
    use name <- decode.field(1, decode.string)
    use applied_at <- decode.field(2, decode.int)
    decode.success(AppliedMigration(
      version: version,
      name: name,
      applied_at_unix: applied_at,
    ))
  })
  |> pog.execute(tx)
  |> result.map(fn(r) { r.rows })
  |> result.map_error(port.classify_pg_error)
}

fn acquire_xact_lock(
  tx: pog.Connection,
  class_id: Int,
  obj_id: Int,
) -> Result(Nil, StoreError) {
  pog.query("SELECT pg_advisory_xact_lock($1, $2)::text")
  |> pog.parameter(pog.int(class_id))
  |> pog.parameter(pog.int(obj_id))
  |> pog.execute(tx)
  |> result.map(fn(_) { Nil })
  |> result.map_error(fn(qerr) {
    case port.classify_pg_error(qerr) {
      Retryable(r) -> Retryable(r)
      StorageFailure(s) -> StorageFailure(s)
      other -> other
    }
  })
}

fn exec_simple(tx: pog.Connection, sql: String) -> Result(Nil, StoreError) {
  pog.query(sql)
  |> pog.execute(tx)
  |> result.map(fn(_) { Nil })
  |> result.map_error(port.classify_pg_error)
}
