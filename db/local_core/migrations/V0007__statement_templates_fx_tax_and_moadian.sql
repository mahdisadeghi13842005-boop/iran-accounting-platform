-- LocalCore Migration V0007: Statement Templates, FX, Tax & Moadian (#52-#65 | 14 tables: S:1, C:7, C-FY:6)
-- Includes P1.1 (fx_revaluation_lines currency decimal precision CFK).
-- Zero top-level transaction control statements. Strict RESTRICT FK actions.

-- #52 statutory_report_templates (S)
CREATE TABLE IF NOT EXISTS core.statutory_report_templates (
    id uuid PRIMARY KEY,
    template_code text NOT NULL UNIQUE,
    title_fa text NOT NULL,
    authority_name text NOT NULL,
    version_tag text NOT NULL,
    is_active boolean NOT NULL DEFAULT true
);

-- #53 financial_statement_templates (C)
CREATE TABLE IF NOT EXISTS core.financial_statement_templates (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    template_code text NOT NULL,
    title text NOT NULL,
    statement_type text NOT NULL CHECK (statement_type IN ('BALANCE_SHEET', 'INCOME_STATEMENT', 'CHANGES_IN_EQUITY')),
    CONSTRAINT uq_fst_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_fst_comp_code UNIQUE (company_id, template_code),
    CONSTRAINT fk_fst_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #54 financial_statement_template_versions (C) — EXCLUDE gist on PUBLISHED
CREATE TABLE IF NOT EXISTS core.financial_statement_template_versions (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    template_id uuid NOT NULL,
    version_no integer NOT NULL CHECK (version_no >= 1),
    effective_from date NOT NULL,
    effective_to date,
    status text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'PUBLISHED', 'ARCHIVED')),
    published_at timestamptz,
    CONSTRAINT ck_fstv_dates CHECK (effective_to IS NULL OR effective_to >= effective_from),
    CONSTRAINT uq_fstv_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_fstv_tpl_ver UNIQUE (company_id, template_id, version_no),
    CONSTRAINT fk_fstv_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_fstv_tpl FOREIGN KEY (company_id, template_id)
        REFERENCES core.financial_statement_templates(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT ex_fstv_published_no_overlap EXCLUDE USING gist (
        company_id extensions.gist_uuid_ops WITH =,
        template_id extensions.gist_uuid_ops WITH =,
        daterange(effective_from, COALESCE(effective_to, '9999-12-31'::date), '[]') WITH &&
    ) WHERE (status = 'PUBLISHED')
);

-- #55 financial_statement_lines (C)
CREATE TABLE IF NOT EXISTS core.financial_statement_lines (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    template_version_id uuid NOT NULL,
    line_code text NOT NULL,
    title text NOT NULL,
    sort_order integer NOT NULL,
    formula_expression text,
    CONSTRAINT uq_fsl_ver_line UNIQUE (company_id, template_version_id, line_code),
    CONSTRAINT fk_fsl_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_fsl_ver FOREIGN KEY (company_id, template_version_id)
        REFERENCES core.financial_statement_template_versions(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #56 cashflow_statement_templates (C)
CREATE TABLE IF NOT EXISTS core.cashflow_statement_templates (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    template_code text NOT NULL,
    title text NOT NULL,
    CONSTRAINT uq_cfst_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_cfst_comp_code UNIQUE (company_id, template_code),
    CONSTRAINT fk_cfst_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #57 cashflow_statement_template_versions (C) — EXCLUDE gist on PUBLISHED
CREATE TABLE IF NOT EXISTS core.cashflow_statement_template_versions (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    template_id uuid NOT NULL,
    version_no integer NOT NULL CHECK (version_no >= 1),
    effective_from date NOT NULL,
    effective_to date,
    status text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'PUBLISHED', 'ARCHIVED')),
    lines_definition_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    published_at timestamptz,
    CONSTRAINT ck_cfstv_dates CHECK (effective_to IS NULL OR effective_to >= effective_from),
    CONSTRAINT uq_cfstv_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_cfstv_tpl_ver UNIQUE (company_id, template_id, version_no),
    CONSTRAINT fk_cfstv_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cfstv_tpl FOREIGN KEY (company_id, template_id)
        REFERENCES core.cashflow_statement_templates(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT ex_cfstv_published_no_overlap EXCLUDE USING gist (
        company_id extensions.gist_uuid_ops WITH =,
        template_id extensions.gist_uuid_ops WITH =,
        daterange(effective_from, COALESCE(effective_to, '9999-12-31'::date), '[]') WITH &&
    ) WHERE (status = 'PUBLISHED')
);

-- #58 exchange_rates (C) — EXCLUDE gist
CREATE TABLE IF NOT EXISTS core.exchange_rates (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    from_currency_code text NOT NULL,
    to_currency_code text NOT NULL,
    rate numeric(20, 8) NOT NULL CHECK (rate > 0),
    effective_from date NOT NULL,
    effective_to date NOT NULL,
    CONSTRAINT ck_er_diff_currency CHECK (from_currency_code <> to_currency_code),
    CONSTRAINT ck_er_dates CHECK (effective_to >= effective_from),
    CONSTRAINT fk_er_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_er_from_curr FOREIGN KEY (from_currency_code)
        REFERENCES core.currencies(iso_code) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_er_to_curr FOREIGN KEY (to_currency_code)
        REFERENCES core.currencies(iso_code) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT ex_er_no_overlap EXCLUDE USING gist (
        company_id extensions.gist_uuid_ops WITH =,
        from_currency_code extensions.gist_text_ops WITH =,
        to_currency_code extensions.gist_text_ops WITH =,
        daterange(effective_from, effective_to, '[]') WITH &&
    )
);

-- #59 fx_revaluation_runs (C-FY)
CREATE TABLE IF NOT EXISTS core.fx_revaluation_runs (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    run_date date NOT NULL,
    status text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'POSTED')),
    journal_entry_id uuid,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_fxr_comp_fy_id UNIQUE (company_id, fiscal_year_id, id),
    CONSTRAINT fk_fxr_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_fxr_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_fxr_je FOREIGN KEY (company_id, fiscal_year_id, journal_entry_id)
        REFERENCES core.journal_entries(company_id, fiscal_year_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #60 fx_revaluation_lines (C-FY) — P1.1: CFK(currency_code, currency_decimal_places) -> currencies
CREATE TABLE IF NOT EXISTS core.fx_revaluation_lines (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    revaluation_run_id uuid NOT NULL,
    account_id uuid NOT NULL,
    currency_code text NOT NULL,
    currency_decimal_places smallint NOT NULL,
    foreign_balance numeric(20, 4) NOT NULL,
    closing_rate numeric(20, 8) NOT NULL CHECK (closing_rate > 0),
    gain_loss_base_amount numeric(20, 4) NOT NULL,
    CONSTRAINT fk_fxrl_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_fxrl_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_fxrl_run FOREIGN KEY (company_id, fiscal_year_id, revaluation_run_id)
        REFERENCES core.fx_revaluation_runs(company_id, fiscal_year_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_fxrl_account FOREIGN KEY (company_id, account_id)
        REFERENCES core.accounts(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_fxrl_currency_decimals FOREIGN KEY (currency_code, currency_decimal_places)
        REFERENCES core.currencies(iso_code, decimal_places) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #61 tax_rules (C) — EXCLUDE gist
CREATE TABLE IF NOT EXISTS core.tax_rules (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    rule_code text NOT NULL,
    tax_kind text NOT NULL CHECK (tax_kind IN ('VAT', 'WITHHOLDING', 'CORPORATE_INCOME')),
    rate_percent numeric(7, 4) NOT NULL CHECK (rate_percent >= 0 AND rate_percent <= 100),
    effective_from date NOT NULL,
    effective_to date NOT NULL,
    CONSTRAINT ck_tr_dates CHECK (effective_to >= effective_from),
    CONSTRAINT uq_tr_comp_id UNIQUE (company_id, id),
    CONSTRAINT fk_tr_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT ex_tr_no_overlap EXCLUDE USING gist (
        company_id extensions.gist_uuid_ops WITH =,
        rule_code extensions.gist_text_ops WITH =,
        daterange(effective_from, effective_to, '[]') WITH &&
    )
);

-- #62 tax_transactions (C-FY)
CREATE TABLE IF NOT EXISTS core.tax_transactions (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    tax_rule_id uuid NOT NULL,
    journal_entry_id uuid,
    taxable_amount numeric(20, 4) NOT NULL CHECK (taxable_amount >= 0),
    tax_amount numeric(20, 4) NOT NULL CHECK (tax_amount >= 0),
    status text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'POSTED')),
    tx_date date NOT NULL,
    CONSTRAINT uq_tt_comp_fy_id UNIQUE (company_id, fiscal_year_id, id),
    CONSTRAINT fk_tt_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_tt_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_tt_rule FOREIGN KEY (company_id, tax_rule_id)
        REFERENCES core.tax_rules(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_tt_je FOREIGN KEY (company_id, fiscal_year_id, journal_entry_id)
        REFERENCES core.journal_entries(company_id, fiscal_year_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #63 moadian_invoices (C-FY)
CREATE TABLE IF NOT EXISTS core.moadian_invoices (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    tax_id_code text NOT NULL,
    invoice_type smallint NOT NULL CHECK (invoice_type IN (1, 2, 3)),
    party_id uuid,
    total_amount numeric(20, 4) NOT NULL CHECK (total_amount >= 0),
    vat_amount numeric(20, 4) NOT NULL DEFAULT 0 CHECK (vat_amount >= 0),
    status text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'SUBMITTED', 'ACCEPTED', 'REJECTED')),
    issued_at timestamptz NOT NULL,
    CONSTRAINT uq_mi_comp_tax_id UNIQUE (company_id, tax_id_code),
    CONSTRAINT uq_mi_comp_fy_id UNIQUE (company_id, fiscal_year_id, id),
    CONSTRAINT fk_mi_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_mi_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_mi_party FOREIGN KEY (company_id, party_id)
        REFERENCES core.parties(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #64 moadian_invoice_items (C-FY)
CREATE TABLE IF NOT EXISTS core.moadian_invoice_items (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    invoice_id uuid NOT NULL,
    line_no integer NOT NULL CHECK (line_no >= 1),
    service_code text NOT NULL,
    quantity numeric(20, 4) NOT NULL CHECK (quantity > 0),
    unit_price numeric(20, 4) NOT NULL CHECK (unit_price >= 0),
    vat_rate numeric(7, 4) NOT NULL DEFAULT 0 CHECK (vat_rate >= 0 AND vat_rate <= 100),
    CONSTRAINT uq_mii_inv_line UNIQUE (company_id, invoice_id, line_no),
    CONSTRAINT fk_mii_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_mii_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_mii_invoice FOREIGN KEY (company_id, fiscal_year_id, invoice_id)
        REFERENCES core.moadian_invoices(company_id, fiscal_year_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #65 tax_returns (C-FY)
CREATE TABLE IF NOT EXISTS core.tax_returns (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    fiscal_period_id uuid,
    return_kind text NOT NULL CHECK (return_kind IN ('VAT_QUARTERLY', 'INCOME_ANNUAL', 'WITHHOLDING_MONTHLY')),
    total_payable numeric(20, 4) NOT NULL DEFAULT 0,
    status text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'FILED', 'ASSESSED')),
    filed_at timestamptz,
    CONSTRAINT fk_tret_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_tret_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_tret_fp FOREIGN KEY (company_id, fiscal_year_id, fiscal_period_id)
        REFERENCES core.fiscal_periods(company_id, fiscal_year_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);
