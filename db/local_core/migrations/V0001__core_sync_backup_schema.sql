-- LocalCore Migration V0001: Meta registry, Core/SyncOps/BackupOps tables, 6 _internal_* tables, RLS enable+force

CREATE TABLE IF NOT EXISTS meta.__schema_migrations (
    version text PRIMARY KEY,
    file_name text NOT NULL,
    sha256 text NOT NULL CHECK (char_length(sha256) = 64),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- =========================================================
-- CORE DOMAIN TABLES
-- =========================================================
CREATE TABLE IF NOT EXISTS core.workspaces (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED')),
    active_primary_node_id uuid,
    active_primary_epoch bigint NOT NULL DEFAULT 0 CHECK (active_primary_epoch >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS core.users (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    username text NOT NULL,
    display_name text NOT NULL,
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED', 'LOCKED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (workspace_id, username)
);

CREATE TABLE IF NOT EXISTS core.user_sessions (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    user_id uuid NOT NULL REFERENCES core.users(id),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED')),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS core.roles (
    id uuid PRIMARY KEY,
    workspace_id uuid REFERENCES core.workspaces(id),
    code text NOT NULL,
    display_name text NOT NULL,
    is_system boolean NOT NULL DEFAULT false,
    UNIQUE (workspace_id, code)
);

CREATE TABLE IF NOT EXISTS core.permissions (
    id uuid PRIMARY KEY,
    code text NOT NULL UNIQUE,
    description text NOT NULL
);

CREATE TABLE IF NOT EXISTS core.role_permissions (
    role_id uuid NOT NULL REFERENCES core.roles(id),
    permission_id uuid NOT NULL REFERENCES core.permissions(id),
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS core.workspace_memberships (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    user_id uuid NOT NULL REFERENCES core.users(id),
    role_id uuid NOT NULL REFERENCES core.roles(id),
    is_active boolean NOT NULL DEFAULT true,
    UNIQUE (workspace_id, user_id, role_id)
);

CREATE TABLE IF NOT EXISTS core.companies (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    code text NOT NULL,
    title text NOT NULL,
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'CLOSED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (workspace_id, code)
);

CREATE TABLE IF NOT EXISTS core.company_memberships (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    company_id uuid NOT NULL REFERENCES core.companies(id),
    user_id uuid NOT NULL REFERENCES core.users(id),
    role_id uuid NOT NULL REFERENCES core.roles(id),
    is_active boolean NOT NULL DEFAULT true,
    UNIQUE (workspace_id, company_id, user_id)
);

CREATE TABLE IF NOT EXISTS core.audit_access_grants (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    company_id uuid NOT NULL REFERENCES core.companies(id),
    auditor_user_id uuid NOT NULL REFERENCES core.users(id),
    expires_at timestamptz NOT NULL,
    is_revoked boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS core.staging_items (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    company_id uuid NOT NULL REFERENCES core.companies(id),
    payload_summary text NOT NULL,
    status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS core.resource_access_logs (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    company_id uuid,
    actor_user_id uuid,
    action_code text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS core.accounts (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    company_id uuid NOT NULL REFERENCES core.companies(id),
    code text NOT NULL,
    title text NOT NULL,
    balance_amount numeric(20, 4) NOT NULL DEFAULT 0,
    UNIQUE (company_id, code)
);

CREATE TABLE IF NOT EXISTS core.fiscal_periods (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    company_id uuid NOT NULL REFERENCES core.companies(id),
    title text NOT NULL,
    start_date date NOT NULL,
    end_date date NOT NULL,
    is_closed boolean NOT NULL DEFAULT false,
    CHECK (end_date >= start_date)
);

CREATE TABLE IF NOT EXISTS core.journal_entries (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    company_id uuid NOT NULL REFERENCES core.companies(id),
    fiscal_period_id uuid NOT NULL REFERENCES core.fiscal_periods(id),
    entry_number bigint NOT NULL,
    description text NOT NULL,
    debit_total numeric(20, 4) NOT NULL DEFAULT 0,
    credit_total numeric(20, 4) NOT NULL DEFAULT 0,
    CHECK (debit_total = credit_total),
    UNIQUE (company_id, fiscal_period_id, entry_number)
);

CREATE TABLE IF NOT EXISTS core.audit_logs (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    company_id uuid,
    actor_type text NOT NULL,
    event_code text NOT NULL,
    details text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS core.external_audit_anchors (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    anchor_hash bytea NOT NULL CHECK (octet_length(anchor_hash) = 32),
    anchored_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- =========================================================
-- CORE 3 TECHNICAL _internal_* TABLES
-- =========================================================
CREATE TABLE IF NOT EXISTS core._internal_security_seal_keys (
    key_id text PRIMARY KEY,
    key_secret bytea NOT NULL CHECK (octet_length(key_secret) >= 32),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'VERIFY_ONLY', 'REVOKED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz
);

CREATE TABLE IF NOT EXISTS core._internal_system_job_keys (
    key_id text PRIMARY KEY,
    allowed_job_type text NOT NULL CHECK (allowed_job_type IN (
        'SYNC_OUTBOX_DISPATCH',
        'SYNC_INBOX_APPLY',
        'BACKUP_ORCHESTRATION',
        'AUDIT_ANCHOR_EXPORT',
        'SESSION_CLEANUP',
        'RETENTION_PURGE'
    )),
    key_secret bytea NOT NULL CHECK (octet_length(key_secret) >= 32),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'VERIFY_ONLY', 'REVOKED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz
);

CREATE TABLE IF NOT EXISTS core._internal_used_nonces (
    nonce_id text PRIMARY KEY,
    scope_code text NOT NULL,
    workspace_id uuid,
    expires_at timestamptz NOT NULL,
    used_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- =========================================================
-- SYNC_OPS TABLES & 3 TECHNICAL _internal_* TABLES
-- =========================================================
CREATE TABLE IF NOT EXISTS sync_ops.sync_nodes (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    node_code text NOT NULL,
    cert_serial text NOT NULL,
    status text NOT NULL DEFAULT 'STANDBY' CHECK (status IN ('PRIMARY', 'STANDBY', 'RETIRED')),
    primary_epoch bigint NOT NULL DEFAULT 0 CHECK (primary_epoch >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (workspace_id, node_code)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_sync_nodes_single_active_primary
    ON sync_ops.sync_nodes (workspace_id)
    WHERE status = 'PRIMARY';

CREATE TABLE IF NOT EXISTS sync_ops.sync_outbox_events (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    origin_node_id uuid NOT NULL REFERENCES sync_ops.sync_nodes(id),
    primary_epoch bigint NOT NULL CHECK (primary_epoch >= 0),
    event_type text NOT NULL,
    payload_json text NOT NULL,
    status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'DISPATCHED', 'FAILED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS sync_ops.sync_inbox_receipts (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    node_id uuid NOT NULL REFERENCES sync_ops.sync_nodes(id),
    primary_epoch bigint NOT NULL CHECK (primary_epoch >= 0),
    source_event_id uuid NOT NULL,
    receipt_status text NOT NULL DEFAULT 'RECEIVED' CHECK (receipt_status IN ('RECEIVED', 'APPLIED', 'REJECTED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (workspace_id, source_event_id)
);

CREATE TABLE IF NOT EXISTS sync_ops._internal_node_secrets (
    node_id uuid PRIMARY KEY REFERENCES sync_ops.sync_nodes(id),
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    hmac_secret bytea NOT NULL CHECK (octet_length(hmac_secret) >= 32),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'VERIFY_ONLY', 'REVOKED')),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS sync_ops._internal_ingress_seal_keys (
    key_id text PRIMARY KEY,
    key_secret bytea NOT NULL CHECK (octet_length(key_secret) >= 32),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'VERIFY_ONLY', 'REVOKED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz
);

CREATE TABLE IF NOT EXISTS sync_ops._internal_sync_used_nonces (
    nonce_id text PRIMARY KEY,
    workspace_id uuid NOT NULL,
    node_id uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- =========================================================
-- BACKUP_OPS TABLES
-- =========================================================
CREATE TABLE IF NOT EXISTS backup_ops.backup_policies (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    retention_days integer NOT NULL CHECK (retention_days > 0),
    schedule_cron text NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_ops.backup_jobs (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    policy_id uuid NOT NULL REFERENCES backup_ops.backup_policies(id),
    status text NOT NULL CHECK (status IN ('QUEUED', 'RUNNING', 'SUCCEEDED', 'FAILED')),
    started_at timestamptz,
    completed_at timestamptz
);

CREATE TABLE IF NOT EXISTS backup_ops.backup_chain_manifests (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    job_id uuid NOT NULL REFERENCES backup_ops.backup_jobs(id),
    manifest_sha256 bytea NOT NULL CHECK (octet_length(manifest_sha256) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS backup_ops.backup_restore_tests (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES core.workspaces(id),
    manifest_id uuid NOT NULL REFERENCES backup_ops.backup_chain_manifests(id),
    verified boolean NOT NULL DEFAULT false,
    tested_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- =========================================================
-- ENABLE + FORCE RLS ON ALL DOMAIN, BACKUP, SYNC & INTERNAL TABLES
-- =========================================================
DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'core.workspaces',
        'core.users',
        'core.user_sessions',
        'core.roles',
        'core.permissions',
        'core.role_permissions',
        'core.workspace_memberships',
        'core.companies',
        'core.company_memberships',
        'core.audit_access_grants',
        'core.staging_items',
        'core.resource_access_logs',
        'core.accounts',
        'core.fiscal_periods',
        'core.journal_entries',
        'core.audit_logs',
        'core.external_audit_anchors',
        'core._internal_security_seal_keys',
        'core._internal_system_job_keys',
        'core._internal_used_nonces',
        'sync_ops.sync_nodes',
        'sync_ops.sync_outbox_events',
        'sync_ops.sync_inbox_receipts',
        'sync_ops._internal_node_secrets',
        'sync_ops._internal_ingress_seal_keys',
        'sync_ops._internal_sync_used_nonces',
        'backup_ops.backup_policies',
        'backup_ops.backup_jobs',
        'backup_ops.backup_chain_manifests',
        'backup_ops.backup_restore_tests'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format(
            'CREATE POLICY p_migration_maintenance ON %s FOR ALL TO schema_migrator USING (current_setting(''app.migration_mode'', true) = ''ON'') WITH CHECK (current_setting(''app.migration_mode'', true) = ''ON'')',
            tbl
        );
    END LOOP;
END
$$;
