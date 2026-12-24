-- LocalCore Migration V0006: Ledger, Templates & Source Versions (#43-#51 | 9 tables: C:3, C-FY:6)
-- Includes P0.1 (journal_entries reversal model) & P0.5 (source_transaction_accounting_versions linear chain).
-- Zero top-level transaction control statements. Strict RESTRICT FK actions.

-- #43 voucher_templates (C)
CREATE TABLE IF NOT EXISTS core.voucher_templates (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    template_code text NOT NULL,
    title text NOT NULL,
    is_active boolean NOT NULL DEFAULT true,
    CONSTRAINT uq_vt_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_vt_comp_code UNIQUE (company_id, template_code),
    CONSTRAINT fk_vt_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #44 voucher_template_lines (C)
CREATE TABLE IF NOT EXISTS core.voucher_template_lines (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    template_id uuid NOT NULL,
    line_no integer NOT NULL CHECK (line_no >= 1),
    account_id uuid NOT NULL,
    default_side text NOT NULL CHECK (default_side IN ('DEBIT', 'CREDIT')),
    description text,
    CONSTRAINT uq_vtl_tpl_line UNIQUE (company_id, template_id, line_no),
    CONSTRAINT fk_vtl_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_vtl_tpl FOREIGN KEY (company_id, template_id)
        REFERENCES core.voucher_templates(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_vtl_acc FOREIGN KEY (company_id, account_id)
        REFERENCES core.accounts(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #45 recurring_voucher_schedules (C)
CREATE TABLE IF NOT EXISTS core.recurring_voucher_schedules (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    template_id uuid NOT NULL,
    schedule_cron text NOT NULL,
    next_run_date date NOT NULL,
    is_active boolean NOT NULL DEFAULT true,
    CONSTRAINT fk_rvs_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_rvs_tpl FOREIGN KEY (company_id, template_id)
        REFERENCES core.voucher_templates(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #46 journal_number_counters (C-FY)
CREATE TABLE IF NOT EXISTS core.journal_number_counters (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    counter_scope text NOT NULL DEFAULT 'GENERAL',
    last_number bigint NOT NULL DEFAULT 0 CHECK (last_number >= 0),
    CONSTRAINT uq_jnc_scope UNIQUE (company_id, fiscal_year_id, counter_scope),
    CONSTRAINT fk_jnc_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_jnc_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #47 journal_entries (C-FY) — P0.1: status strictly DRAFT/PENDING_APPROVAL/POSTED (NO REVERSED!)
CREATE TABLE IF NOT EXISTS core.journal_entries (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    fiscal_period_id uuid NOT NULL,
    entry_number bigint NOT NULL CHECK (entry_number >= 1),
    entry_date date NOT NULL DEFAULT CURRENT_DATE,
    description text NOT NULL,
    status text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'PENDING_APPROVAL', 'POSTED')),
    entry_kind text NOT NULL DEFAULT 'REGULAR' CHECK (entry_kind IN ('REGULAR', 'OPENING', 'CLOSING', 'REVERSAL', 'FX_REVAL', 'TAX')),
    reversal_of_entry_id uuid,
    source_tx_key text,
    source_tx_version_no integer CHECK (source_tx_version_no IS NULL OR source_tx_version_no >= 1),
    debit_total numeric(20, 4) NOT NULL DEFAULT 0 CHECK (debit_total >= 0),
    credit_total numeric(20, 4) NOT NULL DEFAULT 0 CHECK (credit_total >= 0),
    posted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_je_balanced_totals CHECK (debit_total = credit_total),
    CONSTRAINT ck_je_reversal_not_self CHECK (reversal_of_entry_id IS NULL OR reversal_of_entry_id <> id),
    CONSTRAINT ck_je_reversal_kind_match CHECK (
        (reversal_of_entry_id IS NULL AND entry_kind <> 'REVERSAL')
        OR (reversal_of_entry_id IS NOT NULL AND entry_kind = 'REVERSAL')
    ),
    CONSTRAINT uq_je_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_je_comp_fy_id UNIQUE (company_id, fiscal_year_id, id),
    CONSTRAINT uq_je_comp_period_no UNIQUE (company_id, fiscal_period_id, entry_number),
    CONSTRAINT fk_je_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_je_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_je_period FOREIGN KEY (company_id, fiscal_year_id, fiscal_period_id)
        REFERENCES core.fiscal_periods(company_id, fiscal_year_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    -- Cross-FY reversal allowed within same company!
    CONSTRAINT fk_je_reversal_same_company FOREIGN KEY (company_id, reversal_of_entry_id)
        REFERENCES core.journal_entries(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_je_single_posted_reversal
    ON core.journal_entries (company_id, reversal_of_entry_id)
    WHERE reversal_of_entry_id IS NOT NULL AND status = 'POSTED';

CREATE UNIQUE INDEX IF NOT EXISTS uq_je_single_inflight_reversal
    ON core.journal_entries (company_id, reversal_of_entry_id)
    WHERE reversal_of_entry_id IS NOT NULL AND status IN ('DRAFT', 'PENDING_APPROVAL');

-- #48 journal_lines (C-FY)
CREATE TABLE IF NOT EXISTS core.journal_lines (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    journal_entry_id uuid NOT NULL,
    line_no integer NOT NULL CHECK (line_no >= 1),
    account_id uuid NOT NULL,
    currency_code text,
    exchange_rate numeric(20, 8),
    tx_debit_amount numeric(20, 4) NOT NULL DEFAULT 0 CHECK (tx_debit_amount >= 0),
    tx_credit_amount numeric(20, 4) NOT NULL DEFAULT 0 CHECK (tx_credit_amount >= 0),
    debit_amount numeric(20, 4) NOT NULL DEFAULT 0 CHECK (debit_amount >= 0),
    credit_amount numeric(20, 4) NOT NULL DEFAULT 0 CHECK (credit_amount >= 0),
    description text,
    dimensions_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    CONSTRAINT ck_jl_one_side CHECK (
        (debit_amount > 0 AND credit_amount = 0)
        OR (credit_amount > 0 AND debit_amount = 0)
        OR (debit_amount = 0 AND credit_amount = 0)
    ),
    CONSTRAINT uq_jl_comp_fy_je_id UNIQUE (company_id, fiscal_year_id, journal_entry_id, id),
    CONSTRAINT uq_jl_entry_lineno UNIQUE (company_id, journal_entry_id, line_no),
    CONSTRAINT fk_jl_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_jl_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_jl_je FOREIGN KEY (company_id, fiscal_year_id, journal_entry_id)
        REFERENCES core.journal_entries(company_id, fiscal_year_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_jl_account FOREIGN KEY (company_id, account_id)
        REFERENCES core.accounts(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_jl_currency FOREIGN KEY (currency_code)
        REFERENCES core.currencies(iso_code) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #49 source_transaction_accounting_versions (C-FY) — P0.5 linear version chain + single root
CREATE TABLE IF NOT EXISTS core.source_transaction_accounting_versions (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    source_domain text NOT NULL CHECK (source_domain IN (
        'JOURNAL_ENTRY',
        'FX_REVALUATION',
        'TAX_TRANSACTION',
        'MOADIAN_INVOICE',
        'CASHFLOW_EVENT',
        'BANK_RECONCILIATION',
        'CLOSING_RUN'
    )),
    source_entity_id uuid NOT NULL,
    version_no integer NOT NULL CHECK (version_no >= 1),
    prev_version_no integer GENERATED ALWAYS AS (
        CASE WHEN version_no > 1 THEN version_no - 1 ELSE NULL END
    ) STORED,
    supersedes_version_id uuid,
    payload_sha256 bytea NOT NULL CHECK (octet_length(payload_sha256) = 32),
    recorded_by_user_id uuid,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_stav_root_consistency CHECK (
        (version_no = 1 AND supersedes_version_id IS NULL)
        OR (version_no > 1 AND supersedes_version_id IS NOT NULL)
    ),
    CONSTRAINT uq_stav_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_stav_chain_key UNIQUE (company_id, fiscal_year_id, source_domain, source_entity_id, version_no, id),
    CONSTRAINT uq_stav_source_verno UNIQUE (company_id, fiscal_year_id, source_domain, source_entity_id, version_no),
    CONSTRAINT fk_stav_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_stav_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_stav_continuity FOREIGN KEY (
        company_id, fiscal_year_id, source_domain, source_entity_id, prev_version_no, supersedes_version_id
    ) REFERENCES core.source_transaction_accounting_versions (
        company_id, fiscal_year_id, source_domain, source_entity_id, version_no, id
    ) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_stav_user FOREIGN KEY (workspace_id, recorded_by_user_id)
        REFERENCES core.users(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- Prevents branching off an already superseded version
CREATE UNIQUE INDEX IF NOT EXISTS uq_stav_linear_no_branch
    ON core.source_transaction_accounting_versions (company_id, fiscal_year_id, source_domain, source_entity_id, supersedes_version_id)
    WHERE supersedes_version_id IS NOT NULL;

-- Strictly single root per (company_id, fiscal_year_id, source_domain, source_entity_id)
CREATE UNIQUE INDEX IF NOT EXISTS uq_stav_single_root
    ON core.source_transaction_accounting_versions (company_id, fiscal_year_id, source_domain, source_entity_id)
    WHERE supersedes_version_id IS NULL;

-- #50 journal_reconciliation_groups (C-FY)
CREATE TABLE IF NOT EXISTS core.journal_reconciliation_groups (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    group_code text NOT NULL,
    account_id uuid NOT NULL,
    status text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'RECONCILED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_jrg_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_jrg_comp_fy_code UNIQUE (company_id, fiscal_year_id, group_code),
    CONSTRAINT fk_jrg_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_jrg_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_jrg_account FOREIGN KEY (company_id, account_id)
        REFERENCES core.accounts(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #51 journal_reconciliation_allocations (C-FY)
CREATE TABLE IF NOT EXISTS core.journal_reconciliation_allocations (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    group_id uuid NOT NULL,
    journal_entry_id uuid NOT NULL,
    journal_line_id uuid NOT NULL,
    allocated_amount numeric(20, 4) NOT NULL CHECK (allocated_amount > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_jra_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_jra_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_jra_group FOREIGN KEY (company_id, group_id)
        REFERENCES core.journal_reconciliation_groups(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_jra_line FOREIGN KEY (company_id, fiscal_year_id, journal_entry_id, journal_line_id)
        REFERENCES core.journal_lines(company_id, fiscal_year_id, journal_entry_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);
