-- LocalCore Migration V0004: Fiscal Calendar & 4-Level COA (#24-#31 | 8 tables: S:2, C:4, C-FY:2)
-- Zero top-level transaction control statements. Strict RESTRICT FK actions.

-- #24 standard_coa_templates (S)
CREATE TABLE IF NOT EXISTS core.standard_coa_templates (
    id uuid PRIMARY KEY,
    template_code text NOT NULL UNIQUE,
    title_fa text NOT NULL,
    standard_version text NOT NULL DEFAULT 'IR-1404',
    is_active boolean NOT NULL DEFAULT true
);

-- #25 standard_coa_template_nodes (S)
CREATE TABLE IF NOT EXISTS core.standard_coa_template_nodes (
    id uuid PRIMARY KEY,
    template_id uuid NOT NULL,
    parent_node_id uuid,
    code text NOT NULL,
    title_fa text NOT NULL,
    level_no smallint NOT NULL CHECK (level_no BETWEEN 1 AND 4),
    normal_balance text NOT NULL CHECK (normal_balance IN ('DEBIT', 'CREDIT')),
    CONSTRAINT uq_scoa_nodes_tpl_id UNIQUE (template_id, id),
    CONSTRAINT uq_scoa_nodes_tpl_code UNIQUE (template_id, code),
    CONSTRAINT fk_scoa_tpl FOREIGN KEY (template_id)
        REFERENCES core.standard_coa_templates(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_scoa_parent FOREIGN KEY (template_id, parent_node_id)
        REFERENCES core.standard_coa_template_nodes(template_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #26 fiscal_years (C) — EXCLUDE gist prevents overlapping date ranges per company
CREATE TABLE IF NOT EXISTS core.fiscal_years (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    code text NOT NULL,
    title text NOT NULL,
    start_date date NOT NULL,
    end_date date NOT NULL,
    status text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'SOFT_LOCKED', 'CLOSED')),
    CONSTRAINT ck_fy_dates CHECK (end_date >= start_date),
    CONSTRAINT uq_fy_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_fy_comp_code UNIQUE (company_id, code),
    CONSTRAINT fk_fy_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT ex_fy_no_overlap EXCLUDE USING gist (
        company_id extensions.gist_uuid_ops WITH =,
        daterange(start_date, end_date, '[]') WITH &&
    )
);

-- #27 fiscal_periods (C-FY)
CREATE TABLE IF NOT EXISTS core.fiscal_periods (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    period_no smallint NOT NULL CHECK (period_no BETWEEN 1 AND 13),
    title text NOT NULL,
    start_date date NOT NULL,
    end_date date NOT NULL,
    is_closed boolean NOT NULL DEFAULT false,
    CONSTRAINT ck_fp_dates CHECK (end_date >= start_date),
    CONSTRAINT uq_fp_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_fp_comp_fy_id UNIQUE (company_id, fiscal_year_id, id),
    CONSTRAINT uq_fp_fy_no UNIQUE (company_id, fiscal_year_id, period_no),
    CONSTRAINT fk_fp_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_fp_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT ex_fp_no_overlap EXCLUDE USING gist (
        company_id extensions.gist_uuid_ops WITH =,
        fiscal_year_id extensions.gist_uuid_ops WITH =,
        daterange(start_date, end_date, '[]') WITH &&
    )
);

-- #28 period_lock_history (C-FY)
CREATE TABLE IF NOT EXISTS core.period_lock_history (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    fiscal_period_id uuid NOT NULL,
    action_type text NOT NULL CHECK (action_type IN ('LOCK', 'UNLOCK', 'SOFT_LOCK')),
    actor_user_id uuid NOT NULL,
    reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_plh_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_plh_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_plh_fp FOREIGN KEY (company_id, fiscal_year_id, fiscal_period_id)
        REFERENCES core.fiscal_periods(company_id, fiscal_year_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_plh_actor FOREIGN KEY (workspace_id, actor_user_id)
        REFERENCES core.users(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #29 account_groups (C) — Level 1
CREATE TABLE IF NOT EXISTS core.account_groups (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    code text NOT NULL,
    title text NOT NULL,
    group_nature text NOT NULL CHECK (group_nature IN ('ASSET', 'LIABILITY', 'EQUITY', 'REVENUE', 'EXPENSE', 'MEMO')),
    normal_balance text NOT NULL CHECK (normal_balance IN ('DEBIT', 'CREDIT')),
    CONSTRAINT uq_ag_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_ag_comp_code UNIQUE (company_id, code),
    CONSTRAINT fk_ag_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #30 accounts (C) — Levels 2, 3, 4; merges 1:1 account_balance_controls & account_template_mappings
CREATE TABLE IF NOT EXISTS core.accounts (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    account_group_id uuid NOT NULL,
    parent_account_id uuid,
    code text NOT NULL,
    title text NOT NULL,
    level_no smallint NOT NULL CHECK (level_no IN (2, 3, 4)),
    account_level_type text GENERATED ALWAYS AS (
        CASE level_no
            WHEN 2 THEN 'GENERAL_KOL'
            WHEN 3 THEN 'SUBSIDIARY_MOEIN'
            WHEN 4 THEN 'FIXED_TAFZILI'
        END
    ) STORED,
    parent_level_no smallint GENERATED ALWAYS AS (
        CASE WHEN level_no IN (3, 4) THEN (level_no - 1)::smallint ELSE NULL END
    ) STORED,
    is_postable boolean NOT NULL DEFAULT false,
    is_active boolean NOT NULL DEFAULT true,
    normal_balance text NOT NULL CHECK (normal_balance IN ('DEBIT', 'CREDIT')),
    balance_amount numeric(20, 4) NOT NULL DEFAULT 0,
    -- merged 1:1 account_balance_controls
    control_balance_side text NOT NULL DEFAULT 'ANY' CHECK (control_balance_side IN ('ANY', 'DEBIT_ONLY', 'CREDIT_ONLY')),
    allow_negative_balance boolean NOT NULL DEFAULT true,
    -- merged 1:1 account_template_mappings
    standard_template_node_id uuid,
    CONSTRAINT ck_accounts_level_parent_null CHECK (
        (level_no = 2 AND parent_account_id IS NULL)
        OR (level_no IN (3, 4) AND parent_account_id IS NOT NULL)
    ),
    CONSTRAINT ck_accounts_level2_not_postable CHECK (
        level_no <> 2 OR is_postable = false
    ),
    CONSTRAINT uq_accounts_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_accounts_comp_code UNIQUE (company_id, code),
    CONSTRAINT uq_accounts_comp_id_level UNIQUE (company_id, id, level_no),
    CONSTRAINT uq_accounts_company_id_level_postable UNIQUE (company_id, id, level_no, is_postable),
    CONSTRAINT fk_accounts_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_accounts_group FOREIGN KEY (company_id, account_group_id)
        REFERENCES core.account_groups(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_accounts_parent_strict_level FOREIGN KEY (company_id, parent_account_id, parent_level_no)
        REFERENCES core.accounts(company_id, id, level_no) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_accounts_tpl_node FOREIGN KEY (standard_template_node_id)
        REFERENCES core.standard_coa_template_nodes(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #31 account_dimension_rules (C) — strictly postable leaf accounts (level 3 or 4)
CREATE TABLE IF NOT EXISTS core.account_dimension_rules (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    account_id uuid NOT NULL,
    account_level_no smallint NOT NULL CHECK (account_level_no IN (3, 4)),
    account_is_postable boolean GENERATED ALWAYS AS (true) STORED,
    slot_no smallint NOT NULL CHECK (slot_no BETWEEN 1 AND 6),
    dimension_type text NOT NULL CHECK (dimension_type IN ('PARTY', 'BANK_ACCOUNT', 'CASHBOX', 'COST_CENTER', 'PROJECT', 'CONTRACT', 'INVENTORY_ITEM')),
    is_required boolean NOT NULL DEFAULT false,
    CONSTRAINT uq_adr_acc_slot UNIQUE (company_id, account_id, slot_no),
    CONSTRAINT uq_adr_acc_type UNIQUE (company_id, account_id, dimension_type),
    CONSTRAINT fk_adr_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_adr_postable_leaf_level FOREIGN KEY (company_id, account_id, account_level_no, account_is_postable)
        REFERENCES core.accounts(company_id, id, level_no, is_postable) ON DELETE RESTRICT ON UPDATE RESTRICT
);
