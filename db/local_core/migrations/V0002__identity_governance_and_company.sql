-- LocalCore Migration V0002: Identity, Governance & Company (#1-#13 | 13 tables: S:2, W:6, C:5)
-- Zero top-level transaction control statements. Strict RESTRICT FK actions.

-- #1 currencies (S)
CREATE TABLE IF NOT EXISTS core.currencies (
    iso_code text PRIMARY KEY CHECK (iso_code ~ '^[A-Z]{3}$'),
    title_fa text NOT NULL,
    decimal_places smallint NOT NULL CHECK (decimal_places BETWEEN 0 AND 4),
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_currencies_iso_decimals UNIQUE (iso_code, decimal_places)
);

-- #2 permissions (S)
CREATE TABLE IF NOT EXISTS core.permissions (
    id uuid PRIMARY KEY,
    code text NOT NULL UNIQUE,
    description text NOT NULL,
    module_name text NOT NULL DEFAULT 'CORE'
);

-- #3 workspaces (W)
CREATE TABLE IF NOT EXISTS core.workspaces (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED')),
    active_primary_node_id uuid,
    active_primary_epoch bigint NOT NULL DEFAULT 0 CHECK (active_primary_epoch >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- #4 users (W)
CREATE TABLE IF NOT EXISTS core.users (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    username text NOT NULL,
    display_name text NOT NULL,
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED', 'LOCKED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_users_ws_id UNIQUE (workspace_id, id),
    CONSTRAINT uq_users_ws_username UNIQUE (workspace_id, username),
    CONSTRAINT fk_users_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #5 user_sessions (W)
CREATE TABLE IF NOT EXISTS core.user_sessions (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    user_id uuid NOT NULL,
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED')),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_sessions_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_sessions_user FOREIGN KEY (workspace_id, user_id)
        REFERENCES core.users(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #6 roles (W)
CREATE TABLE IF NOT EXISTS core.roles (
    id uuid PRIMARY KEY,
    workspace_id uuid,
    code text NOT NULL,
    display_name text NOT NULL,
    is_system boolean NOT NULL DEFAULT false,
    CONSTRAINT uq_roles_ws_code UNIQUE (workspace_id, code),
    CONSTRAINT fk_roles_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #7 role_permissions (W)
CREATE TABLE IF NOT EXISTS core.role_permissions (
    role_id uuid NOT NULL,
    permission_id uuid NOT NULL,
    PRIMARY KEY (role_id, permission_id),
    CONSTRAINT fk_rp_role FOREIGN KEY (role_id)
        REFERENCES core.roles(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_rp_perm FOREIGN KEY (permission_id)
        REFERENCES core.permissions(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #8 workspace_memberships (W)
CREATE TABLE IF NOT EXISTS core.workspace_memberships (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role_id uuid NOT NULL,
    is_active boolean NOT NULL DEFAULT true,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_wm_ws_user UNIQUE (workspace_id, user_id),
    CONSTRAINT fk_wm_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_wm_user FOREIGN KEY (workspace_id, user_id)
        REFERENCES core.users(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_wm_role FOREIGN KEY (role_id)
        REFERENCES core.roles(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #9 companies (C) — merges 1:1 company_settings & company_audit_profiles columns
CREATE TABLE IF NOT EXISTS core.companies (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    code text NOT NULL,
    title text NOT NULL,
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'CLOSED')),
    base_currency_code text NOT NULL DEFAULT 'IRR',
    enabled_phase2_dimensions text[] NOT NULL DEFAULT '{}'::text[],
    -- merged 1:1 company_settings
    fiscal_calendar_type text NOT NULL DEFAULT 'JALALI' CHECK (fiscal_calendar_type IN ('JALALI', 'GREGORIAN')),
    rounding_scale smallint NOT NULL DEFAULT 0 CHECK (rounding_scale BETWEEN 0 AND 4),
    allow_backdated_draft boolean NOT NULL DEFAULT true,
    -- merged 1:1 company_audit_profiles
    statutory_audit_required boolean NOT NULL DEFAULT false,
    external_auditor_firm text,
    retention_years smallint NOT NULL DEFAULT 10 CHECK (retention_years >= 1),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_companies_ws_id UNIQUE (workspace_id, id),
    CONSTRAINT uq_companies_ws_code UNIQUE (workspace_id, code),
    CONSTRAINT fk_companies_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_companies_base_currency FOREIGN KEY (base_currency_code)
        REFERENCES core.currencies(iso_code) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #10 company_memberships (C) — strict hierarchy FK to #8 workspace_memberships
CREATE TABLE IF NOT EXISTS core.company_memberships (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role_id uuid NOT NULL,
    is_active boolean NOT NULL DEFAULT true,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_cm_ws_comp_user UNIQUE (workspace_id, company_id, user_id),
    CONSTRAINT fk_cm_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cm_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cm_workspace_membership FOREIGN KEY (workspace_id, user_id)
        REFERENCES core.workspace_memberships(workspace_id, user_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cm_role FOREIGN KEY (role_id)
        REFERENCES core.roles(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #11 approval_policies (C)
CREATE TABLE IF NOT EXISTS core.approval_policies (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    policy_code text NOT NULL,
    target_entity text NOT NULL CHECK (target_entity IN ('JOURNAL_ENTRY', 'CLOSING_REOPEN', 'PERIOD_UNLOCK', 'FX_REVALUATION', 'TAX_RETURN')),
    min_approvers smallint NOT NULL DEFAULT 1 CHECK (min_approvers >= 1),
    is_active boolean NOT NULL DEFAULT true,
    CONSTRAINT uq_approval_policies_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_approval_policies_comp_code UNIQUE (company_id, policy_code),
    CONSTRAINT fk_ap_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #12 approval_requests (C)
CREATE TABLE IF NOT EXISTS core.approval_requests (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    target_entity text NOT NULL,
    target_entity_id uuid NOT NULL,
    requested_by_user_id uuid NOT NULL,
    approved_by_user_id uuid,
    status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')),
    reason text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    decided_at timestamptz,
    CONSTRAINT uq_approval_requests_comp_id UNIQUE (company_id, id),
    CONSTRAINT fk_ar_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_ar_policy FOREIGN KEY (company_id, policy_id)
        REFERENCES core.approval_policies(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_ar_requester FOREIGN KEY (workspace_id, requested_by_user_id)
        REFERENCES core.users(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_ar_approver FOREIGN KEY (workspace_id, approved_by_user_id)
        REFERENCES core.users(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #13 audit_access_grants (C)
CREATE TABLE IF NOT EXISTS core.audit_access_grants (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    auditor_user_id uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    is_revoked boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_aag_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_aag_auditor FOREIGN KEY (workspace_id, auditor_user_id)
        REFERENCES core.users(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);
