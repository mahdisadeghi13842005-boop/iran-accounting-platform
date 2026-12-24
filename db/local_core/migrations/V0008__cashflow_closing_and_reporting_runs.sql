-- LocalCore Migration V0008: Cashflow, Closing & Reporting Runs (#66-#73 | 8 tables: C-FY:8)
-- Includes P0.2 (cashflow dual-currency & amendment), P0.3 (closing_snapshot_lines canonical hash),
-- P0.4 (report_runs 8-way mapping), P1.3 (closing_runs reopen/supersede), and R1.3 3VL-safe report_run_lines.
-- Zero top-level transaction control statements. Strict RESTRICT FK actions.

-- Helper function for P0.3: canonicalizes closing dimensions strictly to {'slot','type','id','code'}
CREATE OR REPLACE FUNCTION core.canonicalize_closing_dimensions(p_dims jsonb)
RETURNS jsonb
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    v_elem jsonb;
    v_key text;
    v_slot integer;
    v_prev_slot integer := 0;
    v_type text;
    v_id_text text;
    v_code text;
    v_result jsonb := '[]'::jsonb;
BEGIN
    IF p_dims IS NULL THEN
        RETURN '[]'::jsonb;
    END IF;
    IF pg_catalog.jsonb_typeof(p_dims) <> 'array' THEN
        RAISE EXCEPTION 'AH_CLOSING_DIM_NOT_ARRAY' USING ERRCODE = '22023';
    END IF;
    IF pg_catalog.jsonb_array_length(p_dims) = 0 THEN
        RETURN '[]'::jsonb;
    END IF;

    FOR v_elem IN SELECT pg_catalog.jsonb_array_elements(p_dims)
    LOOP
        IF pg_catalog.jsonb_typeof(v_elem) <> 'object' THEN
            RAISE EXCEPTION 'AH_CLOSING_DIM_ELEMENT_NOT_OBJECT' USING ERRCODE = '22023';
        END IF;

        -- Closed allowlist: strictly {'slot','type','id','code'}
        FOR v_key IN SELECT pg_catalog.jsonb_object_keys(v_elem)
        LOOP
            IF v_key NOT IN ('slot', 'type', 'id', 'code') THEN
                RAISE EXCEPTION 'AH_CLOSING_DIM_EXTRA_FIELD_FORBIDDEN: %', v_key USING ERRCODE = '22023';
            END IF;
        END LOOP;

        IF NOT (v_elem ? 'slot' AND v_elem ? 'type' AND v_elem ? 'id' AND v_elem ? 'code') THEN
            RAISE EXCEPTION 'AH_CLOSING_DIM_MISSING_REQUIRED_FIELD' USING ERRCODE = '22023';
        END IF;

        IF pg_catalog.jsonb_typeof(v_elem->'slot') <> 'number' THEN
            RAISE EXCEPTION 'AH_CLOSING_DIM_INVALID_SLOT' USING ERRCODE = '22023';
        END IF;
        v_slot := (v_elem->>'slot')::integer;
        IF v_slot < 1 OR v_slot > 6 OR v_slot <= v_prev_slot THEN
            RAISE EXCEPTION 'AH_CLOSING_DIM_SLOT_NOT_STRICTLY_ASCENDING: %', v_slot USING ERRCODE = '22023';
        END IF;
        v_prev_slot := v_slot;

        v_type := v_elem->>'type';
        IF v_type IS NULL OR v_type NOT IN ('PARTY', 'BANK_ACCOUNT', 'CASHBOX', 'COST_CENTER', 'PROJECT', 'CONTRACT', 'INVENTORY_ITEM') THEN
            RAISE EXCEPTION 'AH_CLOSING_DIM_INVALID_TYPE: %', v_type USING ERRCODE = '22023';
        END IF;

        v_id_text := v_elem->>'id';
        IF v_id_text IS NULL OR v_id_text !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
            RAISE EXCEPTION 'AH_CLOSING_DIM_INVALID_UUID: %', v_id_text USING ERRCODE = '22023';
        END IF;

        v_code := v_elem->>'code';
        IF v_code IS NULL OR pg_catalog.btrim(v_code) = '' THEN
            RAISE EXCEPTION 'AH_CLOSING_DIM_EMPTY_CODE' USING ERRCODE = '22023';
        END IF;

        -- Hash key excludes display 'code' so renaming code keeps dimension_hash stable!
        v_result := v_result || pg_catalog.jsonb_build_array(
            pg_catalog.jsonb_build_object(
                'slot', v_slot,
                'type', v_type,
                'id', pg_catalog.lower(v_id_text)
            )
        );
    END LOOP;

    RETURN v_result;
END;
$$;

-- Deterministic IMMUTABLE SHA-256 helper for closing_snapshot_lines.dimension_hash STORED column
CREATE OR REPLACE FUNCTION core.closing_dimensions_sha256(p_dims jsonb)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
    SELECT pg_catalog.sha256(
        pg_catalog.convert_to(core.canonicalize_closing_dimensions(p_dims)::text, 'UTF8')
    );
$$;

-- #66 cashflow_events (C-FY) — P0.2: dual-currency, 9-col CFK same-entry amendment, 5 explicit CHECKs
CREATE TABLE IF NOT EXISTS core.cashflow_events (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    journal_entry_id uuid NOT NULL,
    journal_line_id uuid NOT NULL,
    event_kind text NOT NULL,
    supersedes_event_id uuid,
    cf_section_type text NOT NULL,
    cf_line_code text NOT NULL,
    direction text NOT NULL,
    currency_code text NOT NULL,
    base_currency_code text NOT NULL,
    exchange_rate numeric(20, 8) NOT NULL,
    tx_amount numeric(20, 4) NOT NULL,
    base_amount numeric(20, 4) NOT NULL,
    status text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'POSTED')),
    event_date date NOT NULL DEFAULT CURRENT_DATE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- 5 explicit CHECK constraints (P0.2)
    CONSTRAINT ck_cf_events_kind CHECK (event_kind IN ('ORIGINAL', 'AMENDMENT')),
    CONSTRAINT ck_cf_events_section CHECK (cf_section_type IN ('OPERATING', 'INVESTING', 'FINANCING')),
    CONSTRAINT ck_cf_events_direction CHECK (direction IN ('INFLOW', 'OUTFLOW')),
    CONSTRAINT ck_cf_events_amounts_positive CHECK (tx_amount > 0 AND base_amount > 0 AND exchange_rate > 0),
    CONSTRAINT ck_cf_events_amendment_link CHECK (
        (event_kind = 'ORIGINAL' AND supersedes_event_id IS NULL)
        OR (event_kind = 'AMENDMENT' AND supersedes_event_id IS NOT NULL AND supersedes_event_id <> id)
    ),
    -- Base-currency normalization check
    CONSTRAINT ck_cf_events_base_currency_norm CHECK (
        currency_code <> base_currency_code
        OR (exchange_rate = 1 AND tx_amount = base_amount)
    ),
    CONSTRAINT uq_cf_events_comp_fy_id UNIQUE (company_id, fiscal_year_id, id),
    CONSTRAINT uq_cf_events_alloc_key UNIQUE (company_id, fiscal_year_id, id, currency_code, base_currency_code),
    CONSTRAINT uq_cf_events_same_entry_key UNIQUE (
        company_id, fiscal_year_id, journal_entry_id, journal_line_id,
        currency_code, base_currency_code, direction, cf_section_type, id
    ),
    CONSTRAINT fk_cf_events_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cf_events_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cf_events_je FOREIGN KEY (company_id, fiscal_year_id, journal_entry_id)
        REFERENCES core.journal_entries(company_id, fiscal_year_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cf_events_jl FOREIGN KEY (company_id, fiscal_year_id, journal_entry_id, journal_line_id)
        REFERENCES core.journal_lines(company_id, fiscal_year_id, journal_entry_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cf_events_currency FOREIGN KEY (currency_code)
        REFERENCES core.currencies(iso_code) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cf_events_base_currency FOREIGN KEY (base_currency_code)
        REFERENCES core.currencies(iso_code) ON DELETE RESTRICT ON UPDATE RESTRICT,
    -- 9-column CFK guaranteeing AMENDMENT stays strictly on same entry/line/currency/direction/section
    CONSTRAINT fk_cf_events_supersedes_same_entry FOREIGN KEY (
        company_id, fiscal_year_id, journal_entry_id, journal_line_id,
        currency_code, base_currency_code, direction, cf_section_type, supersedes_event_id
    ) REFERENCES core.cashflow_events (
        company_id, fiscal_year_id, journal_entry_id, journal_line_id,
        currency_code, base_currency_code, direction, cf_section_type, id
    ) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_cf_events_single_posted_amendment
    ON core.cashflow_events (company_id, supersedes_event_id)
    WHERE event_kind = 'AMENDMENT' AND status = 'POSTED';

-- #67 cashflow_event_allocations (C-FY) — dual-currency + 5-col CFK to cashflow_events
CREATE TABLE IF NOT EXISTS core.cashflow_event_allocations (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    cashflow_event_id uuid NOT NULL,
    currency_code text NOT NULL,
    base_currency_code text NOT NULL,
    allocation_label text NOT NULL,
    tx_amount numeric(20, 4) NOT NULL CHECK (tx_amount > 0),
    base_amount numeric(20, 4) NOT NULL CHECK (base_amount > 0),
    CONSTRAINT fk_cfea_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cfea_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cfea_event FOREIGN KEY (company_id, fiscal_year_id, cashflow_event_id, currency_code, base_currency_code)
        REFERENCES core.cashflow_events(company_id, fiscal_year_id, id, currency_code, base_currency_code) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cfea_currency FOREIGN KEY (currency_code)
        REFERENCES core.currencies(iso_code) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cfea_base_currency FOREIGN KEY (base_currency_code)
        REFERENCES core.currencies(iso_code) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #68 bank_reconciliations (C-FY)
CREATE TABLE IF NOT EXISTS core.bank_reconciliations (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    bank_account_id uuid NOT NULL,
    statement_date date NOT NULL,
    statement_ending_balance numeric(20, 4) NOT NULL,
    book_ending_balance numeric(20, 4) NOT NULL,
    status text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'FINALIZED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_br_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_br_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_br_bank FOREIGN KEY (company_id, bank_account_id)
        REFERENCES core.bank_accounts(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #69 closing_runs (C-FY) — P1.3: run_seq, supersedes_closing_run_id, reopen_approval_request_id, SUPERSEDED
CREATE TABLE IF NOT EXISTS core.closing_runs (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    run_seq integer NOT NULL CHECK (run_seq >= 1),
    supersedes_closing_run_id uuid,
    reopen_approval_request_id uuid,
    status text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'IN_PROGRESS', 'FINALIZED', 'SUPERSEDED', 'FAILED')),
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    finalized_at timestamptz,
    CONSTRAINT ck_cr_reopen_consistency CHECK (
        (run_seq = 1 AND supersedes_closing_run_id IS NULL)
        OR (run_seq > 1 AND supersedes_closing_run_id IS NOT NULL AND reopen_approval_request_id IS NOT NULL)
    ),
    CONSTRAINT uq_cr_comp_fy_id UNIQUE (company_id, fiscal_year_id, id),
    CONSTRAINT uq_cr_comp_fy_seq UNIQUE (company_id, fiscal_year_id, run_seq),
    CONSTRAINT fk_cr_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cr_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cr_supersedes FOREIGN KEY (company_id, fiscal_year_id, supersedes_closing_run_id)
        REFERENCES core.closing_runs(company_id, fiscal_year_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_cr_approval FOREIGN KEY (company_id, reopen_approval_request_id)
        REFERENCES core.approval_requests(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_cr_single_active
    ON core.closing_runs (company_id, fiscal_year_id)
    WHERE status IN ('DRAFT', 'IN_PROGRESS');

CREATE UNIQUE INDEX IF NOT EXISTS uq_cr_single_finalized
    ON core.closing_runs (company_id, fiscal_year_id)
    WHERE status = 'FINALIZED';

-- #70 closing_run_steps (C-FY)
CREATE TABLE IF NOT EXISTS core.closing_run_steps (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    closing_run_id uuid NOT NULL,
    step_no integer NOT NULL CHECK (step_no >= 1),
    step_code text NOT NULL,
    status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'SUCCEEDED', 'FAILED')),
    executed_at timestamptz,
    CONSTRAINT uq_crs_run_step UNIQUE (company_id, closing_run_id, step_no),
    CONSTRAINT fk_crs_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_crs_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_crs_run FOREIGN KEY (company_id, fiscal_year_id, closing_run_id)
        REFERENCES core.closing_runs(company_id, fiscal_year_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #71 closing_snapshot_lines (C-FY) — P0.3: canonical dimension_hash STORED from (slot, type, id)
CREATE TABLE IF NOT EXISTS core.closing_snapshot_lines (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    closing_run_id uuid NOT NULL,
    account_id uuid NOT NULL,
    dimensions_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    dimension_hash bytea GENERATED ALWAYS AS (
        core.closing_dimensions_sha256(dimensions_json)
    ) STORED,
    debit_balance numeric(20, 4) NOT NULL DEFAULT 0 CHECK (debit_balance >= 0),
    credit_balance numeric(20, 4) NOT NULL DEFAULT 0 CHECK (credit_balance >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_csl_run_acc_dimhash UNIQUE (company_id, closing_run_id, account_id, dimension_hash),
    CONSTRAINT fk_csl_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_csl_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_csl_run FOREIGN KEY (company_id, fiscal_year_id, closing_run_id)
        REFERENCES core.closing_runs(company_id, fiscal_year_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_csl_account FOREIGN KEY (company_id, account_id)
        REFERENCES core.accounts(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #72 report_runs (C-FY) — P0.4: 8-way report_code mapping + 3 target UQs + UQ(company_id, id, report_code)
CREATE TABLE IF NOT EXISTS core.report_runs (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    report_code text NOT NULL CHECK (report_code IN (
        'TRIAL_BALANCE',
        'GENERAL_LEDGER',
        'SUBSIDIARY_LEDGER',
        'BALANCE_SHEET',
        'INCOME_STATEMENT',
        'CHANGES_IN_EQUITY',
        'CASH_FLOW_STATEMENT',
        'TAX_SUMMARY'
    )),
    fs_template_version_id uuid,
    cf_template_version_id uuid,
    as_of_date date NOT NULL,
    status text NOT NULL DEFAULT 'COMPLETED' CHECK (status IN ('RUNNING', 'COMPLETED', 'FAILED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_rr_template_exclusivity CHECK (
        NOT (fs_template_version_id IS NOT NULL AND cf_template_version_id IS NOT NULL)
    ),
    CONSTRAINT ck_rr_report_code_template_map CHECK (
        (report_code IN ('BALANCE_SHEET', 'INCOME_STATEMENT', 'CHANGES_IN_EQUITY') AND fs_template_version_id IS NOT NULL AND cf_template_version_id IS NULL)
        OR (report_code = 'CASH_FLOW_STATEMENT' AND cf_template_version_id IS NOT NULL AND fs_template_version_id IS NULL)
        OR (report_code IN ('TRIAL_BALANCE', 'GENERAL_LEDGER', 'SUBSIDIARY_LEDGER', 'TAX_SUMMARY') AND fs_template_version_id IS NULL AND cf_template_version_id IS NULL)
    ),
    CONSTRAINT uq_rr_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_rr_comp_id_code UNIQUE (company_id, id, report_code),
    CONSTRAINT uq_rr_comp_id_fsver UNIQUE (company_id, id, fs_template_version_id),
    CONSTRAINT uq_rr_comp_id_cfver UNIQUE (company_id, id, cf_template_version_id),
    CONSTRAINT uq_rr_comp_fy_id_code UNIQUE (company_id, fiscal_year_id, id, report_code),
    CONSTRAINT fk_rr_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_rr_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_rr_fs_ver FOREIGN KEY (company_id, fs_template_version_id)
        REFERENCES core.financial_statement_template_versions(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_rr_cf_ver FOREIGN KEY (company_id, cf_template_version_id)
        REFERENCES core.cashflow_statement_template_versions(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #73 report_run_lines (C-FY) — R1.3: 3 header-version CFKs + strict 3VL-safe CHECK
CREATE TABLE IF NOT EXISTS core.report_run_lines (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid NOT NULL,
    report_run_id uuid NOT NULL,
    report_code text NOT NULL,
    line_no integer NOT NULL CHECK (line_no >= 1),
    fs_template_version_id uuid,
    fs_line_code text,
    cf_template_version_id uuid,
    cf_line_code text,
    cf_section_type text,
    line_code text NOT NULL,
    line_label text NOT NULL,
    amount numeric(20, 4) NOT NULL DEFAULT 0,
    CONSTRAINT ck_rrl_3vl_safe_mode CHECK (
        CASE
            WHEN report_code IN ('BALANCE_SHEET', 'INCOME_STATEMENT', 'CHANGES_IN_EQUITY') THEN
                fs_template_version_id IS NOT NULL
                AND fs_line_code IS NOT NULL
                AND cf_template_version_id IS NULL
                AND cf_line_code IS NULL
                AND cf_section_type IS NULL
                AND line_code IS NOT NULL
            WHEN report_code = 'CASH_FLOW_STATEMENT' THEN
                cf_template_version_id IS NOT NULL
                AND cf_line_code IS NOT NULL
                AND cf_section_type IS NOT NULL
                AND cf_section_type IN ('OPERATING', 'INVESTING', 'FINANCING')
                AND fs_template_version_id IS NULL
                AND fs_line_code IS NULL
                AND line_code IS NOT NULL
            WHEN report_code IN ('TRIAL_BALANCE', 'GENERAL_LEDGER', 'SUBSIDIARY_LEDGER', 'TAX_SUMMARY') THEN
                fs_template_version_id IS NULL
                AND fs_line_code IS NULL
                AND cf_template_version_id IS NULL
                AND cf_line_code IS NULL
                AND cf_section_type IS NULL
                AND line_code IS NOT NULL
            ELSE false
        END
    ),
    CONSTRAINT fk_rrl_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_rrl_fy FOREIGN KEY (company_id, fiscal_year_id)
        REFERENCES core.fiscal_years(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    -- 3 header-matching CFKs
    CONSTRAINT fk_rrl_header_code FOREIGN KEY (company_id, fiscal_year_id, report_run_id, report_code)
        REFERENCES core.report_runs(company_id, fiscal_year_id, id, report_code) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_rrl_header_fsver FOREIGN KEY (company_id, report_run_id, fs_template_version_id)
        REFERENCES core.report_runs(company_id, id, fs_template_version_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_rrl_header_cfver FOREIGN KEY (company_id, report_run_id, cf_template_version_id)
        REFERENCES core.report_runs(company_id, id, cf_template_version_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_rrl_fs_line FOREIGN KEY (company_id, fs_template_version_id, fs_line_code)
        REFERENCES core.financial_statement_lines(company_id, template_version_id, line_code) ON DELETE RESTRICT ON UPDATE RESTRICT
);
