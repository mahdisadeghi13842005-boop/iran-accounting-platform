-- CloudEdge Migration V0001: ADR-DB-001 sslinfo, Edge meta registry, E1..E8 entities, 5 _internal_* tables, ENABLE + FORCE RLS

CREATE EXTENSION IF NOT EXISTS sslinfo SCHEMA extensions;

CREATE TABLE IF NOT EXISTS edge_meta.__edge_schema_migrations (
    version text PRIMARY KEY,
    file_name text NOT NULL,
    sha256 text NOT NULL CHECK (char_length(sha256) = 64),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- =========================================================
-- E1..E4: edge_identity
-- =========================================================
-- E1
CREATE TABLE IF NOT EXISTS edge_identity.portal_workspaces (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED')),
    active_primary_node_id uuid,
    active_primary_epoch bigint NOT NULL DEFAULT 0 CHECK (active_primary_epoch >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- E2
CREATE TABLE IF NOT EXISTS edge_identity.portal_users (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES edge_identity.portal_workspaces(id),
    email text NOT NULL,
    display_name text NOT NULL,
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (workspace_id, email)
);

-- E3
CREATE TABLE IF NOT EXISTS edge_identity.portal_roles (
    id uuid PRIMARY KEY,
    workspace_id uuid REFERENCES edge_identity.portal_workspaces(id),
    code text NOT NULL,
    display_name text NOT NULL,
    is_system boolean NOT NULL DEFAULT false,
    UNIQUE (workspace_id, code)
);

-- E4: Strictly blocked from direct access by runtime/ingestor
CREATE TABLE IF NOT EXISTS edge_identity.portal_user_credentials (
    user_id uuid PRIMARY KEY REFERENCES edge_identity.portal_users(id),
    workspace_id uuid NOT NULL REFERENCES edge_identity.portal_workspaces(id),
    password_hash text NOT NULL,
    mfa_secret_ref text,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- =========================================================
-- 5 TECHNICAL _internal_* TABLES IN edge_identity
-- =========================================================
CREATE TABLE IF NOT EXISTS edge_identity._internal_edge_seal_keys (
    key_id text PRIMARY KEY,
    key_secret bytea NOT NULL CHECK (octet_length(key_secret) >= 32),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'VERIFY_ONLY', 'REVOKED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS edge_identity._internal_edge_node_secrets (
    node_id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES edge_identity.portal_workspaces(id),
    cert_serial text NOT NULL,
    hmac_secret bytea NOT NULL CHECK (octet_length(hmac_secret) >= 32),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'VERIFY_ONLY', 'REVOKED')),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS edge_identity._internal_edge_promotion_pubkeys (
    key_id text PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES edge_identity.portal_workspaces(id),
    spki_der bytea NOT NULL CHECK (octet_length(spki_der) = 422),
    key_fingerprint_sha256 bytea GENERATED ALWAYS AS (pg_catalog.sha256(spki_der)) STORED,
    modulus_n_hex text NOT NULL CHECK (char_length(modulus_n_hex) = 768),
    exponent_e integer NOT NULL DEFAULT 65537 CHECK (exponent_e = 65537),
    status text NOT NULL DEFAULT 'PENDING_VERIFICATION' CHECK (status IN ('PENDING_VERIFICATION', 'ACTIVE', 'VERIFY_ONLY', 'REVOKED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS edge_identity._internal_edge_used_nonces (
    nonce_id text PRIMARY KEY,
    workspace_id uuid NOT NULL,
    node_id uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS edge_identity._internal_edge_p0_promotion_ledger (
    event_id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES edge_identity.portal_workspaces(id),
    target_node_id uuid NOT NULL,
    target_epoch bigint NOT NULL CHECK (target_epoch > 0),
    payload_sha256 bytea NOT NULL CHECK (octet_length(payload_sha256) = 32),
    status text NOT NULL DEFAULT 'VERIFIED_READY' CHECK (status IN ('VERIFIED_READY', 'APPLIED')),
    recorded_by_pid integer NOT NULL,
    recorded_by_virtualxid text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    applied_at timestamptz,
    applied_by_virtualxid text,
    UNIQUE (workspace_id, target_epoch)
);

-- =========================================================
-- E5..E6: edge_projection
-- =========================================================
-- E5
CREATE TABLE IF NOT EXISTS edge_projection.company_projections (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES edge_identity.portal_workspaces(id),
    company_code text NOT NULL,
    title text NOT NULL,
    source_epoch bigint NOT NULL CHECK (source_epoch >= 0),
    projected_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (workspace_id, company_code)
);

-- E6
CREATE TABLE IF NOT EXISTS edge_projection.report_snapshots (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES edge_identity.portal_workspaces(id),
    company_projection_id uuid NOT NULL REFERENCES edge_projection.company_projections(id),
    report_code text NOT NULL,
    total_amount numeric(20, 4) NOT NULL DEFAULT 0,
    source_epoch bigint NOT NULL CHECK (source_epoch >= 0),
    generated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- =========================================================
-- E7..E8: edge_staging (independent lifecycle columns)
-- =========================================================
-- E7
CREATE TABLE IF NOT EXISTS edge_staging.client_document_uploads (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES edge_identity.portal_workspaces(id),
    uploaded_by_user_id uuid NOT NULL REFERENCES edge_identity.portal_users(id),
    document_name text NOT NULL,
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    sync_status text NOT NULL DEFAULT 'PENDING_SYNC' CHECK (sync_status IN ('PENDING_SYNC', 'RECEIPT_CONFIRMED', 'PURGEABLE')),
    local_receipt_id uuid,
    receipt_confirmed_at timestamptz,
    retention_expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- E8
CREATE TABLE IF NOT EXISTS edge_staging.outbound_portal_notifications (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES edge_identity.portal_workspaces(id),
    recipient_user_id uuid NOT NULL REFERENCES edge_identity.portal_users(id),
    subject text NOT NULL,
    delivery_status text NOT NULL DEFAULT 'PENDING' CHECK (delivery_status IN ('PENDING', 'CONFIRMED', 'PURGEABLE')),
    local_receipt_id uuid,
    confirmed_at timestamptz,
    purge_after timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- =========================================================
-- ENABLE + FORCE RLS + p_migration_maintenance ON ALL 13 TABLES
-- =========================================================
DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'edge_identity.portal_workspaces',
        'edge_identity.portal_users',
        'edge_identity.portal_roles',
        'edge_identity.portal_user_credentials',
        'edge_identity._internal_edge_seal_keys',
        'edge_identity._internal_edge_node_secrets',
        'edge_identity._internal_edge_promotion_pubkeys',
        'edge_identity._internal_edge_used_nonces',
        'edge_identity._internal_edge_p0_promotion_ledger',
        'edge_projection.company_projections',
        'edge_projection.report_snapshots',
        'edge_staging.client_document_uploads',
        'edge_staging.outbound_portal_notifications'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format(
            'CREATE POLICY p_migration_maintenance ON %s FOR ALL TO edge_schema_migrator USING (current_setting(''app.migration_mode'', true) = ''ON'') WITH CHECK (current_setting(''app.migration_mode'', true) = ''ON'')',
            tbl
        );
    END LOOP;
END
$$;
