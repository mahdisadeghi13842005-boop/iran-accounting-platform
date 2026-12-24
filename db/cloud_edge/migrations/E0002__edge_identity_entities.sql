-- CloudEdge Migration E0002 (R1.9): Identity entities E1..E5 (5 tables)
-- Strict RESTRICT FK actions. Zero top-level transaction control statements.

-- =========================================================
-- E5: edge_sync_epoch_state (created first to anchor workspace FKs without forward refs)
-- =========================================================
CREATE TABLE IF NOT EXISTS edge_identity.edge_sync_epoch_state (
    workspace_id uuid PRIMARY KEY,
    active_primary_node_id uuid,
    active_primary_epoch bigint NOT NULL DEFAULT 0 CHECK (active_primary_epoch >= 0),
    workspace_status text NOT NULL DEFAULT 'ACTIVE' CHECK (workspace_status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED')),
    last_promotion_event_id uuid,
    bootstrapped_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Wire deferred FKs from E0001 _internal_* tables to E5
ALTER TABLE edge_identity._internal_edge_node_secrets
    ADD CONSTRAINT fk_ens_ws FOREIGN KEY (workspace_id)
        REFERENCES edge_identity.edge_sync_epoch_state(workspace_id) ON DELETE RESTRICT ON UPDATE RESTRICT;

ALTER TABLE edge_identity._internal_edge_promotion_pubkeys
    ADD CONSTRAINT fk_epp_ws FOREIGN KEY (workspace_id)
        REFERENCES edge_identity.edge_sync_epoch_state(workspace_id) ON DELETE RESTRICT ON UPDATE RESTRICT;

ALTER TABLE edge_identity._internal_edge_p0_promotion_ledger
    ADD CONSTRAINT fk_ep0_ws FOREIGN KEY (workspace_id)
        REFERENCES edge_identity.edge_sync_epoch_state(workspace_id) ON DELETE RESTRICT ON UPDATE RESTRICT;

-- =========================================================
-- E1: portal_roles (closed 7-permission catalog & 3VL-safe CHECKs)
-- =========================================================
CREATE TABLE IF NOT EXISTS edge_identity.portal_roles (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    role_code text NOT NULL,
    display_name_fa text NOT NULL,
    actor_scope text NOT NULL,
    allowed_permissions text[] NOT NULL,
    role_version bigint NOT NULL DEFAULT 1 CHECK (role_version >= 1),
    is_system boolean NOT NULL DEFAULT false,
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_e1_actor_scope CHECK (actor_scope IN ('COMPANY_PORTAL', 'EXTERNAL_AUDIT')),
    CONSTRAINT ck_e1_perms_shape CHECK (
        COALESCE(pg_catalog.array_ndims(allowed_permissions), 0) = 1
        AND pg_catalog.cardinality(allowed_permissions) BETWEEN 1 AND 7
        AND pg_catalog.array_position(allowed_permissions, NULL) IS NULL
    ),
    CONSTRAINT ck_e1_perms_catalog CHECK (
        allowed_permissions <@ ARRAY[
            'projection.view',
            'projection.export_pdf',
            'projection.export_excel',
            'document.download',
            'upload.create',
            'upload.view_own',
            'audit.view_granted_fy'
        ]::text[]
    ),
    CONSTRAINT ck_e1_perms_scope_rules CHECK (
        CASE
            WHEN actor_scope = 'EXTERNAL_AUDIT' THEN
                NOT ('upload.create' = ANY(allowed_permissions))
                AND NOT ('upload.view_own' = ANY(allowed_permissions))
                AND ('audit.view_granted_fy' = ANY(allowed_permissions))
            WHEN actor_scope = 'COMPANY_PORTAL' THEN
                NOT ('audit.view_granted_fy' = ANY(allowed_permissions))
            ELSE false
        END
    ),
    CONSTRAINT uq_e1_ws_id UNIQUE (workspace_id, id),
    CONSTRAINT uq_e1_ws_code UNIQUE (workspace_id, role_code),
    CONSTRAINT uq_e1_ws_id_scope UNIQUE (workspace_id, id, actor_scope),
    CONSTRAINT fk_e1_ws FOREIGN KEY (workspace_id)
        REFERENCES edge_identity.edge_sync_epoch_state(workspace_id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- =========================================================
-- E2: portal_user_credentials (EXACTLY 16 columns: 4 immutable + 6 authz + 1 authz_version + 5 metadata)
-- =========================================================
CREATE TABLE IF NOT EXISTS edge_identity.portal_user_credentials (
    -- 4 immutable identity columns
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    local_user_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- 6 authority-affecting columns
    email_normalized text NOT NULL,
    password_hash text NOT NULL,
    mfa_enabled boolean NOT NULL DEFAULT false,
    mfa_secret_encrypted bytea,
    role_id uuid NOT NULL,
    account_status text NOT NULL DEFAULT 'ACTIVE' CHECK (account_status IN ('ACTIVE', 'LOCKED', 'SUSPENDED', 'REVOKED')),
    -- 1 version column
    authz_version bigint NOT NULL DEFAULT 1 CHECK (authz_version >= 1),
    -- 5 operational metadata columns
    display_name_fa text NOT NULL,
    failed_login_count integer NOT NULL DEFAULT 0 CHECK (failed_login_count >= 0),
    locked_until timestamptz,
    last_login_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- AH-CANON-EMAIL-V2 (Accountant Hub internal identity policy — Choice B: ASCII-only lowercase + Unicode NFC; NOT an RFC 6531 mandate)
    -- Rejects C0 (U+0001..U+001F), DEL/C1 (U+007F..U+009F), and ALL 66 Unicode noncharacters across all 17 planes.
    CONSTRAINT ck_e2_email_normalized CHECK (
        email_normalized !~ U&'[\0001-\001F\007F-\009F\FDD0-\FDEF\FFFE\FFFF\+01FFFE-\+01FFFF\+02FFFE-\+02FFFF\+03FFFE-\+03FFFF\+04FFFE-\+04FFFF\+05FFFE-\+05FFFF\+06FFFE-\+06FFFF\+07FFFE-\+07FFFF\+08FFFE-\+08FFFF\+09FFFE-\+09FFFF\+0AFFFE-\+0AFFFF\+0BFFFE-\+0BFFFF\+0CFFFE-\+0CFFFF\+0DFFFE-\+0DFFFF\+0EFFFE-\+0EFFFF\+0FFFFE-\+0FFFFF\+10FFFE-\+10FFFF]'
        AND email_normalized = normalize(pg_catalog.lower(pg_catalog.btrim(email_normalized, ' ') COLLATE pg_catalog."C"), NFC)
        AND pg_catalog.strpos(email_normalized, '@') > 1
    ),
    CONSTRAINT uq_e2_ws_id UNIQUE (workspace_id, id),
    CONSTRAINT uq_e2_ws_email UNIQUE (workspace_id, email_normalized),
    CONSTRAINT uq_e2_ws_local_user UNIQUE (workspace_id, local_user_id),
    CONSTRAINT fk_e2_ws FOREIGN KEY (workspace_id)
        REFERENCES edge_identity.edge_sync_epoch_state(workspace_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_e2_role FOREIGN KEY (workspace_id, role_id)
        REFERENCES edge_identity.portal_roles(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- =========================================================
-- E3: portal_sessions
-- =========================================================
CREATE TABLE IF NOT EXISTS edge_identity.portal_sessions (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    user_credential_id uuid NOT NULL,
    company_id uuid,
    role_id uuid NOT NULL,
    actor_scope text NOT NULL CHECK (actor_scope IN ('COMPANY_PORTAL', 'EXTERNAL_AUDIT')),
    issued_user_authz_version bigint NOT NULL CHECK (issued_user_authz_version >= 1),
    token_sha256 bytea NOT NULL CHECK (octet_length(token_sha256) = 32),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'EXPIRED', 'REVOKED')),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revocation_reason text,
    CONSTRAINT ck_e3_revoked_consistency CHECK (
        (status = 'REVOKED' AND revoked_at IS NOT NULL)
        OR (status <> 'REVOKED' AND revoked_at IS NULL)
    ),
    CONSTRAINT uq_e3_ws_id UNIQUE (workspace_id, id),
    CONSTRAINT fk_e3_ws FOREIGN KEY (workspace_id)
        REFERENCES edge_identity.edge_sync_epoch_state(workspace_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_e3_user FOREIGN KEY (workspace_id, user_credential_id)
        REFERENCES edge_identity.portal_user_credentials(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_e3_role_scope FOREIGN KEY (workspace_id, role_id, actor_scope)
        REFERENCES edge_identity.portal_roles(workspace_id, id, actor_scope) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- =========================================================
-- E4: edge_authorization_snapshots (unified permission CHECKs matching E1)
-- =========================================================
CREATE TABLE IF NOT EXISTS edge_identity.edge_authorization_snapshots (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    user_credential_id uuid NOT NULL,
    company_id uuid NOT NULL,
    actor_scope text NOT NULL,
    expected_role_id uuid NOT NULL,
    expected_role_version bigint NOT NULL CHECK (expected_role_version >= 1),
    expected_user_authz_version bigint NOT NULL CHECK (expected_user_authz_version >= 1),
    source_grant_id uuid,
    allowed_fiscal_year_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
    effective_permissions text[] NOT NULL,
    source_epoch bigint NOT NULL CHECK (source_epoch >= 0),
    is_active boolean NOT NULL DEFAULT true,
    synced_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    CONSTRAINT ck_e4_actor_scope CHECK (actor_scope IN ('COMPANY_PORTAL', 'EXTERNAL_AUDIT')),
    CONSTRAINT ck_e4_perms_shape CHECK (
        COALESCE(pg_catalog.array_ndims(effective_permissions), 0) = 1
        AND pg_catalog.cardinality(effective_permissions) BETWEEN 1 AND 7
        AND pg_catalog.array_position(effective_permissions, NULL) IS NULL
    ),
    CONSTRAINT ck_e4_perms_catalog CHECK (
        effective_permissions <@ ARRAY[
            'projection.view',
            'projection.export_pdf',
            'projection.export_excel',
            'document.download',
            'upload.create',
            'upload.view_own',
            'audit.view_granted_fy'
        ]::text[]
    ),
    CONSTRAINT ck_e4_perms_scope_rules CHECK (
        CASE
            WHEN actor_scope = 'EXTERNAL_AUDIT' THEN
                NOT ('upload.create' = ANY(effective_permissions))
                AND NOT ('upload.view_own' = ANY(effective_permissions))
                AND ('audit.view_granted_fy' = ANY(effective_permissions))
            WHEN actor_scope = 'COMPANY_PORTAL' THEN
                NOT ('audit.view_granted_fy' = ANY(effective_permissions))
            ELSE false
        END
    ),
    CONSTRAINT ck_e4_audit_grant_req CHECK (
        actor_scope <> 'EXTERNAL_AUDIT' OR source_grant_id IS NOT NULL
    ),
    CONSTRAINT uq_e4_ws_user_comp UNIQUE (workspace_id, user_credential_id, company_id),
    CONSTRAINT fk_e4_ws FOREIGN KEY (workspace_id)
        REFERENCES edge_identity.edge_sync_epoch_state(workspace_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_e4_user FOREIGN KEY (workspace_id, user_credential_id)
        REFERENCES edge_identity.portal_user_credentials(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_e4_role_scope FOREIGN KEY (workspace_id, expected_role_id, actor_scope)
        REFERENCES edge_identity.portal_roles(workspace_id, id, actor_scope) ON DELETE RESTRICT ON UPDATE RESTRICT
);
