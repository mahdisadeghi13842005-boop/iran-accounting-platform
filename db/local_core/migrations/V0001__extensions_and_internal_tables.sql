-- LocalCore Migration V0001: ADR-DB-001 (sslinfo), meta registry, and 6 technical _internal_* tables
-- Zero top-level transaction control statements.

CREATE EXTENSION IF NOT EXISTS sslinfo SCHEMA extensions;

CREATE TABLE IF NOT EXISTS meta.__schema_migrations (
    version text PRIMARY KEY,
    file_name text NOT NULL,
    sha256 text NOT NULL CHECK (char_length(sha256) = 64),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- =========================================================
-- CORE: 3 TECHNICAL _internal_* TABLES
-- (core._internal_tx_seal_keys holds APP_TX_SEAL and TX_SEAL_SOURCE_LOCK)
-- =========================================================
CREATE TABLE IF NOT EXISTS core._internal_tx_seal_keys (
    key_id text PRIMARY KEY,
    key_domain text NOT NULL DEFAULT 'APP_TX_SEAL' CHECK (key_domain IN (
        'APP_TX_SEAL',
        'TX_SEAL_SOURCE_LOCK'
    )),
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
-- SYNC_OPS: 3 TECHNICAL _internal_* TABLES
-- =========================================================
CREATE TABLE IF NOT EXISTS sync_ops._internal_node_secrets (
    node_id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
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
