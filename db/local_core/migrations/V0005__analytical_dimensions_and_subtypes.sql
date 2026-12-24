-- LocalCore Migration V0005: Analytical Dimensions & Subtypes (#32-#42 | 11 tables: C:11)
-- Zero top-level transaction control statements. Strict RESTRICT FK actions.

-- #32 analytical_dimensions (C) — Supertype
CREATE TABLE IF NOT EXISTS core.analytical_dimensions (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    dimension_type text NOT NULL CHECK (dimension_type IN ('PARTY', 'BANK_ACCOUNT', 'CASHBOX', 'COST_CENTER', 'PROJECT', 'CONTRACT', 'INVENTORY_ITEM')),
    code text NOT NULL,
    title text NOT NULL,
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_ad_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_ad_comp_id_type UNIQUE (company_id, id, dimension_type),
    CONSTRAINT uq_ad_comp_type_code UNIQUE (company_id, dimension_type, code),
    CONSTRAINT fk_ad_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #33 parties (C)
CREATE TABLE IF NOT EXISTS core.parties (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    dimension_type text GENERATED ALWAYS AS ('PARTY') STORED,
    party_kind text NOT NULL CHECK (party_kind IN ('NATURAL', 'LEGAL', 'GOVERNMENT')),
    legal_name text NOT NULL,
    is_customer boolean NOT NULL DEFAULT false,
    is_vendor boolean NOT NULL DEFAULT false,
    CONSTRAINT uq_parties_comp_id UNIQUE (company_id, id),
    CONSTRAINT fk_parties_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_parties_dim FOREIGN KEY (company_id, id, dimension_type)
        REFERENCES core.analytical_dimensions(company_id, id, dimension_type) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #34 party_pii_profiles (C)
CREATE TABLE IF NOT EXISTS core.party_pii_profiles (
    party_id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    national_id_encrypted bytea,
    economic_code text,
    phone_encrypted bytea,
    address_encrypted bytea,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_ppii_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_ppii_party FOREIGN KEY (company_id, party_id)
        REFERENCES core.parties(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #35 party_bank_accounts (C)
CREATE TABLE IF NOT EXISTS core.party_bank_accounts (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    party_id uuid NOT NULL,
    bank_name text NOT NULL,
    iban text NOT NULL,
    account_number text,
    is_default boolean NOT NULL DEFAULT false,
    CONSTRAINT uq_pba_comp_iban UNIQUE (company_id, party_id, iban),
    CONSTRAINT fk_pba_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_pba_party FOREIGN KEY (company_id, party_id)
        REFERENCES core.parties(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #36 bank_accounts (C)
CREATE TABLE IF NOT EXISTS core.bank_accounts (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    dimension_type text GENERATED ALWAYS AS ('BANK_ACCOUNT') STORED,
    bank_name text NOT NULL,
    branch_code text,
    account_number text NOT NULL,
    iban text,
    currency_code text NOT NULL DEFAULT 'IRR',
    CONSTRAINT uq_ba_comp_id UNIQUE (company_id, id),
    CONSTRAINT fk_ba_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_ba_dim FOREIGN KEY (company_id, id, dimension_type)
        REFERENCES core.analytical_dimensions(company_id, id, dimension_type) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_ba_currency FOREIGN KEY (currency_code)
        REFERENCES core.currencies(iso_code) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #37 cashboxes (C)
CREATE TABLE IF NOT EXISTS core.cashboxes (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    dimension_type text GENERATED ALWAYS AS ('CASHBOX') STORED,
    title text NOT NULL,
    currency_code text NOT NULL DEFAULT 'IRR',
    CONSTRAINT uq_cb_comp_id UNIQUE (company_id, id),
    CONSTRAINT fk_cb_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cb_dim FOREIGN KEY (company_id, id, dimension_type)
        REFERENCES core.analytical_dimensions(company_id, id, dimension_type) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cb_currency FOREIGN KEY (currency_code)
        REFERENCES core.currencies(iso_code) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #38 cashbox_custodian_history (C) — EXCLUDE gist prevents overlapping custody
CREATE TABLE IF NOT EXISTS core.cashbox_custodian_history (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    cashbox_id uuid NOT NULL,
    custodian_user_id uuid NOT NULL,
    effective_from date NOT NULL,
    effective_to date,
    CONSTRAINT ck_cch_dates CHECK (effective_to IS NULL OR effective_to >= effective_from),
    CONSTRAINT fk_cch_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cch_cashbox FOREIGN KEY (company_id, cashbox_id)
        REFERENCES core.cashboxes(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cch_user FOREIGN KEY (workspace_id, custodian_user_id)
        REFERENCES core.users(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT ex_cch_no_overlap EXCLUDE USING gist (
        company_id extensions.gist_uuid_ops WITH =,
        cashbox_id extensions.gist_uuid_ops WITH =,
        daterange(effective_from, COALESCE(effective_to, '9999-12-31'::date), '[]') WITH &&
    )
);

-- #39 cost_centers (C)
CREATE TABLE IF NOT EXISTS core.cost_centers (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    dimension_type text GENERATED ALWAYS AS ('COST_CENTER') STORED,
    parent_cost_center_id uuid,
    title text NOT NULL,
    CONSTRAINT uq_cc_comp_id UNIQUE (company_id, id),
    CONSTRAINT fk_cc_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cc_dim FOREIGN KEY (company_id, id, dimension_type)
        REFERENCES core.analytical_dimensions(company_id, id, dimension_type) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cc_parent FOREIGN KEY (company_id, parent_cost_center_id)
        REFERENCES core.cost_centers(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #40 projects (C)
CREATE TABLE IF NOT EXISTS core.projects (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    dimension_type text GENERATED ALWAYS AS ('PROJECT') STORED,
    title text NOT NULL,
    start_date date,
    end_date date,
    CONSTRAINT uq_proj_comp_id UNIQUE (company_id, id),
    CONSTRAINT fk_proj_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_proj_dim FOREIGN KEY (company_id, id, dimension_type)
        REFERENCES core.analytical_dimensions(company_id, id, dimension_type) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #41 contracts (C, Phase-2)
CREATE TABLE IF NOT EXISTS core.contracts (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    dimension_type text GENERATED ALWAYS AS ('CONTRACT') STORED,
    party_id uuid,
    contract_no text NOT NULL,
    title text NOT NULL,
    CONSTRAINT uq_contracts_comp_id UNIQUE (company_id, id),
    CONSTRAINT fk_contracts_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_contracts_dim FOREIGN KEY (company_id, id, dimension_type)
        REFERENCES core.analytical_dimensions(company_id, id, dimension_type) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_contracts_party FOREIGN KEY (company_id, party_id)
        REFERENCES core.parties(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #42 inventory_items (C, Phase-2)
CREATE TABLE IF NOT EXISTS core.inventory_items (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    dimension_type text GENERATED ALWAYS AS ('INVENTORY_ITEM') STORED,
    sku text NOT NULL,
    title text NOT NULL,
    unit_name text NOT NULL,
    CONSTRAINT uq_inv_comp_id UNIQUE (company_id, id),
    CONSTRAINT fk_inv_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_inv_dim FOREIGN KEY (company_id, id, dimension_type)
        REFERENCES core.analytical_dimensions(company_id, id, dimension_type) ON DELETE RESTRICT ON UPDATE RESTRICT
);
