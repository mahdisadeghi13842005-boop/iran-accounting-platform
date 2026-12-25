-- LocalCore Incremental Migration V0011: APPROVED Security Remediation Only
-- Baseline V0001..V0010 remain 100% UNCHANGED.
-- Covers: SQL-DRIFT-02C, 03A2/03B1/03B2, 05A, 05B (and 01E), 04D1, 04B, 04C, 04E1,
--         02D, 07A, 07B1 (and 04A), 07B2, and splitting FOR ALL policies outside p_migration_maintenance.
-- Does NOT guess or implement ANY DESIGN PENDING item (01C/02B, 01D, DEC-LOCAL-TXCTX-01, 04D2, 04E2, 01F/04E3, 05C, 05D, 06E1).
-- Zero top-level transaction control statements.

-- =========================================================
-- 1. Extend AH-CANON-V1 domain allowlist with SYNC_AGENT_SEAL (SQL-DRIFT-05A)
-- =========================================================
CREATE OR REPLACE FUNCTION app_security.build_canon_v1(p_domain text, p_fields bytea[])
RETURNS bytea
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, app_security
AS $$
DECLARE
    v_out bytea;
    v_item bytea;
BEGIN
    IF p_domain IS NULL OR p_domain NOT IN (
        'APP_TX_SEAL',
        'SYS_JOB_SEAL',
        'SYS_JOB_PROOF',
        'SYNC_NODE_PROOF',
        'SYNC_INGRESS_SEAL',
        'SYNC_AGENT_SEAL',
        'EDGE_TX_SEAL',
        'EDGE_INGRESS_PROOF',
        'EDGE_PROMOTION_EVENT',
        'EDGE_PROMOTION_SEAL',
        'AUDIT_ANCHOR_PAYLOAD',
        'TX_SEAL_SOURCE_LOCK'
    ) THEN
        RAISE EXCEPTION 'AH_INVALID_CANON_DOMAIN: %', p_domain USING ERRCODE = '22023';
    END IF;

    v_out := pg_catalog.convert_to('AH-SIG', 'UTF8')
          || app_security.uint32_be(1)
          || app_security.canon_field_text(p_domain);

    IF p_fields IS NOT NULL THEN
        FOREACH v_item IN ARRAY p_fields
        LOOP
            v_out := v_out || v_item;
            IF pg_catalog.octet_length(v_out) > 16384 THEN
                RAISE EXCEPTION 'AH_CANON_LENGTH_OVERFLOW: message exceeds 16384 bytes' USING ERRCODE = '22001';
            END IF;
        END LOOP;
    END IF;

    IF pg_catalog.octet_length(v_out) > 16384 THEN
        RAISE EXCEPTION 'AH_CANON_LENGTH_OVERFLOW: message exceeds 16384 bytes' USING ERRCODE = '22001';
    END IF;

    RETURN v_out;
END;
$$;

-- =========================================================
-- 2. SQL-DRIFT-03A2 / 03B1 / 03B2: Reject EXTERNAL_AUDIT, strict GUC seal check, verified_is_auditor()
-- =========================================================
CREATE OR REPLACE FUNCTION app_security.set_tx_context(
    p_workspace_id uuid,
    p_user_id uuid,
    p_session_id uuid,
    p_company_id uuid,
    p_role_code text,
    p_key_id text,
    p_issued_at timestamptz,
    p_ttl_seconds integer,
    p_is_auditor boolean DEFAULT false
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, app_security, core, pg_temp
AS $$
DECLARE
    v_secret bytea;
    v_vxid text;
    v_now timestamptz;
    v_exp timestamptz;
    v_msg bytea;
    v_mac bytea;
    v_ws_status text;
    v_sess_status text;
    v_sess_exp timestamptz;
BEGIN
    IF pg_catalog.current_setting('transaction_isolation', true) <> 'read committed' THEN
        RAISE EXCEPTION 'AH_INVALID_ISOLATION_LEVEL: must be read committed' USING ERRCODE = '25001';
    END IF;
    PERFORM app_security.assert_timeout_policy();

    -- SQL-DRIFT-03A2: EXTERNAL_AUDIT context is strictly forbidden in LocalCore; p_is_auditor must be non-NULL
    IF p_is_auditor IS NULL THEN
        RAISE EXCEPTION 'AH_INVALID_AUDITOR_FLAG' USING ERRCODE = '22023';
    END IF;
    IF p_workspace_id IS NULL OR p_user_id IS NULL OR p_session_id IS NULL OR NULLIF(p_role_code, '') IS NULL OR NULLIF(p_key_id, '') IS NULL THEN
        RAISE EXCEPTION 'AH_CONTEXT_FIELD_REQUIRED' USING ERRCODE = '22023';
    END IF;
    IF pg_catalog.upper(p_role_code) = 'EXTERNAL_AUDIT' THEN
        RAISE EXCEPTION 'AH_EXTERNAL_AUDIT_FORBIDDEN_IN_LOCALCORE' USING ERRCODE = '42501';
    END IF;

    IF p_ttl_seconds IS NULL OR p_ttl_seconds <= 0 THEN
        RAISE EXCEPTION 'AH_INVALID_TTL' USING ERRCODE = '22023';
    END IF;
    IF p_ttl_seconds > 120 THEN
        RAISE EXCEPTION 'AH_TTL_EXCEEDS_MAX' USING ERRCODE = '22023';
    END IF;

    v_now := pg_catalog.clock_timestamp();
    IF p_issued_at > v_now + interval '15 seconds' OR p_issued_at < v_now - interval '15 seconds' THEN
        RAISE EXCEPTION 'AH_CLOCK_SKEW_VIOLATION' USING ERRCODE = '22023';
    END IF;
    v_exp := p_issued_at + pg_catalog.make_interval(secs => p_ttl_seconds);
    IF v_exp <= v_now THEN
        RAISE EXCEPTION 'AH_CONTEXT_EXPIRED' USING ERRCODE = '28000';
    END IF;

    SELECT k.key_secret INTO v_secret
    FROM core._internal_tx_seal_keys k
    WHERE k.key_id = p_key_id
      AND k.key_domain = 'APP_TX_SEAL'
      AND k.status = 'ACTIVE';

    IF v_secret IS NULL THEN
        RAISE EXCEPTION 'AH_SEAL_KEY_NOT_ACTIVE' USING ERRCODE = '28000';
    END IF;

    SELECT w.status INTO v_ws_status
    FROM core.workspaces w
    WHERE w.id = p_workspace_id;

    IF v_ws_status IS DISTINCT FROM 'ACTIVE' THEN
        RAISE EXCEPTION 'AH_WORKSPACE_NOT_ACTIVE' USING ERRCODE = '42501';
    END IF;

    SELECT s.status, s.expires_at INTO v_sess_status, v_sess_exp
    FROM core.user_sessions s
    WHERE s.id = p_session_id
      AND s.workspace_id = p_workspace_id
      AND s.user_id = p_user_id;

    IF v_sess_status IS DISTINCT FROM 'ACTIVE' OR v_sess_exp <= v_now THEN
        RAISE EXCEPTION 'AH_SESSION_INVALID' USING ERRCODE = '28000';
    END IF;

    v_vxid := app_security.current_virtualxid();
    v_msg := app_security.build_canon_v1('APP_TX_SEAL', ARRAY[
        app_security.canon_field_uuid(p_workspace_id),
        app_security.canon_field_uuid(p_user_id),
        app_security.canon_field_uuid(p_session_id),
        app_security.canon_field_uuid(p_company_id),
        app_security.canon_field_text(p_role_code),
        app_security.canon_field_text(CASE WHEN p_is_auditor THEN '1' ELSE '0' END),
        app_security.canon_field_text(v_vxid),
        app_security.canon_field_timestamptz(p_issued_at),
        app_security.canon_field_int64(p_ttl_seconds::bigint),
        app_security.canon_field_text(p_key_id)
    ]);
    v_mac := extensions.hmac(v_msg, v_secret, 'sha256');

    PERFORM pg_catalog.set_config('app.ctx_mode', 'USER', true);
    PERFORM pg_catalog.set_config('app.workspace_id', p_workspace_id::text, true);
    PERFORM pg_catalog.set_config('app.user_id', p_user_id::text, true);
    PERFORM pg_catalog.set_config('app.session_id', p_session_id::text, true);
    PERFORM pg_catalog.set_config('app.company_id', COALESCE(p_company_id::text, ''), true);
    PERFORM pg_catalog.set_config('app.role_code', p_role_code, true);
    PERFORM pg_catalog.set_config('app.is_auditor', CASE WHEN p_is_auditor THEN 'true' ELSE 'false' END, true);
    PERFORM pg_catalog.set_config('app.seal_key_id', p_key_id, true);
    PERFORM pg_catalog.set_config('app.seal_issued_at', pg_catalog.to_char(p_issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), true);
    PERFORM pg_catalog.set_config('app.seal_ttl_seconds', p_ttl_seconds::text, true);
    PERFORM pg_catalog.set_config('app.seal_vxid', v_vxid, true);
    PERFORM pg_catalog.set_config('app.seal_mac', pg_catalog.encode(v_mac, 'hex'), true);
END;
$$;

CREATE OR REPLACE FUNCTION app_security.verify_user_seal_workspace()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, app_security, core, pg_temp
AS $$
DECLARE
    v_mode text;
    v_ws text;
    v_uid text;
    v_sid text;
    v_cid text;
    v_role text;
    v_aud text;
    v_kid text;
    v_iat_str text;
    v_ttl_str text;
    v_vxid text;
    v_mac_hex text;
    v_secret bytea;
    v_iat timestamptz;
    v_ttl integer;
    v_now timestamptz;
    v_msg bytea;
    v_expected bytea;
BEGIN
    v_mode := pg_catalog.current_setting('app.ctx_mode', true);
    IF v_mode IS DISTINCT FROM 'USER' THEN
        RETURN NULL;
    END IF;
    v_ws := NULLIF(pg_catalog.current_setting('app.workspace_id', true), '');
    v_uid := NULLIF(pg_catalog.current_setting('app.user_id', true), '');
    v_sid := NULLIF(pg_catalog.current_setting('app.session_id', true), '');
    v_cid := NULLIF(pg_catalog.current_setting('app.company_id', true), '');
    v_role := NULLIF(pg_catalog.current_setting('app.role_code', true), '');
    v_aud := NULLIF(pg_catalog.current_setting('app.is_auditor', true), '');
    v_kid := NULLIF(pg_catalog.current_setting('app.seal_key_id', true), '');
    v_iat_str := NULLIF(pg_catalog.current_setting('app.seal_issued_at', true), '');
    v_ttl_str := NULLIF(pg_catalog.current_setting('app.seal_ttl_seconds', true), '');
    v_vxid := NULLIF(pg_catalog.current_setting('app.seal_vxid', true), '');
    v_mac_hex := NULLIF(pg_catalog.current_setting('app.seal_mac', true), '');

    -- SQL-DRIFT-03B2: Every identity/authz GUC must be present and strictly canonical (no fallback for v_aud!)
    IF v_ws IS NULL OR v_uid IS NULL OR v_sid IS NULL OR v_role IS NULL
       OR v_aud IS NULL OR v_aud NOT IN ('true', 'false')
       OR v_kid IS NULL OR v_iat_str IS NULL OR v_ttl_str IS NULL
       OR v_vxid IS NULL OR v_mac_hex IS NULL THEN
        RETURN NULL;
    END IF;
    IF pg_catalog.upper(v_role) = 'EXTERNAL_AUDIT' THEN
        RETURN NULL;
    END IF;
    IF v_vxid IS DISTINCT FROM app_security.current_virtualxid() THEN
        RETURN NULL;
    END IF;
    v_iat := v_iat_str::timestamptz;
    v_ttl := v_ttl_str::integer;
    v_now := pg_catalog.clock_timestamp();
    IF v_ttl <= 0 OR v_ttl > 120 OR v_iat + pg_catalog.make_interval(secs => v_ttl) <= v_now THEN
        RETURN NULL;
    END IF;

    SELECT k.key_secret INTO v_secret
    FROM core._internal_tx_seal_keys k
    WHERE k.key_id = v_kid
      AND k.key_domain = 'APP_TX_SEAL'
      AND k.status IN ('ACTIVE', 'VERIFY_ONLY');
    IF v_secret IS NULL THEN
        RETURN NULL;
    END IF;

    v_msg := app_security.build_canon_v1('APP_TX_SEAL', ARRAY[
        app_security.canon_field_uuid(v_ws::uuid),
        app_security.canon_field_uuid(v_uid::uuid),
        app_security.canon_field_uuid(v_sid::uuid),
        app_security.canon_field_uuid(v_cid::uuid),
        app_security.canon_field_text(v_role),
        app_security.canon_field_text(CASE WHEN v_aud = 'true' THEN '1' ELSE '0' END),
        app_security.canon_field_text(v_vxid),
        app_security.canon_field_timestamptz(v_iat),
        app_security.canon_field_int64(v_ttl::bigint),
        app_security.canon_field_text(v_kid)
    ]);
    v_expected := extensions.hmac(v_msg, v_secret, 'sha256');
    IF NOT app_security.secure_bytea_equals(pg_catalog.decode(v_mac_hex, 'hex'), v_expected) THEN
        RETURN NULL;
    END IF;

    RETURN v_ws::uuid;
EXCEPTION WHEN OTHERS THEN
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION app_security.verified_is_auditor()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, app_security, pg_temp
AS $$
    SELECT CASE
        WHEN app_security.verify_user_seal_workspace() IS NULL THEN NULL::boolean
        WHEN pg_catalog.current_setting('app.is_auditor', true) = 'true' THEN true
        WHEN pg_catalog.current_setting('app.is_auditor', true) = 'false' THEN false
        ELSE NULL::boolean
    END;
$$;

-- SQL-DRIFT-04E1: Permission lookup helper (SECURITY DEFINER, zero RLS recursion)
CREATE OR REPLACE FUNCTION app_security.user_has_permission(p_permission_code text)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, core, app_security, pg_temp
AS $$
    SELECT p_permission_code IS NOT NULL AND EXISTS (
        SELECT 1
        FROM core.company_memberships cm
        JOIN core.workspace_memberships wm
          ON wm.workspace_id = cm.workspace_id
         AND wm.user_id = cm.user_id
         AND wm.is_active = true
        JOIN core.roles r
          ON r.id = cm.role_id
         AND (r.workspace_id = cm.workspace_id OR r.workspace_id IS NULL)
        JOIN core.role_permissions rp
          ON rp.role_id = r.id
        JOIN core.permissions p
          ON p.id = rp.permission_id
        WHERE cm.workspace_id = app_security.verify_user_seal_workspace()
          AND cm.company_id = app_security.verified_company_id()
          AND cm.user_id = app_security.verified_user_id()
          AND cm.is_active = true
          AND p.code = p_permission_code
    );
$$;

-- =========================================================
-- 3. SQL-DRIFT-02C: Authenticate SYSTEM_JOB HMAC BEFORE touching domain tables (no Pre-HMAC oracle!)
-- =========================================================
CREATE OR REPLACE FUNCTION app_security.set_system_job_tx_context(
    p_job_type text,
    p_workspace_id uuid,
    p_company_id uuid,
    p_key_id text,
    p_nonce_id text,
    p_issued_at timestamptz,
    p_ttl_seconds integer,
    p_proof_mac bytea
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, app_security, core, pg_temp
AS $$
DECLARE
    v_secret bytea;
    v_allowed text;
    v_status text;
    v_now timestamptz;
    v_proof_msg bytea;
    v_expected_proof bytea;
    v_ws_status text;
    v_comp_status text;
    v_vxid text;
    v_seal_msg bytea;
    v_seal_mac bytea;
BEGIN
    IF p_job_type IS NULL OR p_job_type NOT IN (
        'SYNC_OUTBOX_DISPATCH',
        'SYNC_INBOX_APPLY',
        'BACKUP_ORCHESTRATION',
        'AUDIT_ANCHOR_EXPORT',
        'SESSION_CLEANUP',
        'RETENTION_PURGE'
    ) THEN
        RAISE EXCEPTION 'AH_INVALID_JOB_TYPE' USING ERRCODE = '22023';
    END IF;

    IF p_ttl_seconds IS NULL OR p_ttl_seconds <= 0 THEN
        RAISE EXCEPTION 'AH_INVALID_TTL' USING ERRCODE = '22023';
    END IF;
    IF p_ttl_seconds > 120 THEN
        RAISE EXCEPTION 'AH_TTL_EXCEEDS_MAX' USING ERRCODE = '22023';
    END IF;

    v_now := pg_catalog.clock_timestamp();
    IF p_issued_at > v_now + interval '15 seconds' OR p_issued_at < v_now - interval '15 seconds' THEN
        RAISE EXCEPTION 'AH_CLOCK_SKEW_VIOLATION' USING ERRCODE = '22023';
    END IF;

    SELECT k.key_secret, k.allowed_job_type, k.status
    INTO v_secret, v_allowed, v_status
    FROM core._internal_system_job_keys k
    WHERE k.key_id = p_key_id;

    IF v_secret IS NULL OR v_status IS DISTINCT FROM 'ACTIVE' THEN
        RAISE EXCEPTION 'AH_JOB_KEY_REVOKED_OR_MISSING' USING ERRCODE = '28000';
    END IF;
    IF v_allowed IS DISTINCT FROM p_job_type THEN
        RAISE EXCEPTION 'AH_JOB_KEY_SCOPE_MISMATCH' USING ERRCODE = '42501';
    END IF;

    -- SQL-DRIFT-02C: Verify proof HMAC STRICTLY BEFORE querying core.workspaces / core.companies or inserting nonce!
    v_proof_msg := app_security.build_canon_v1('SYS_JOB_PROOF', ARRAY[
        app_security.canon_field_text(p_job_type),
        app_security.canon_field_uuid(p_workspace_id),
        app_security.canon_field_uuid(p_company_id),
        app_security.canon_field_text(p_key_id),
        app_security.canon_field_text(p_nonce_id),
        app_security.canon_field_timestamptz(p_issued_at),
        app_security.canon_field_int64(p_ttl_seconds::bigint)
    ]);
    v_expected_proof := extensions.hmac(v_proof_msg, v_secret, 'sha256');
    IF NOT app_security.secure_bytea_equals(p_proof_mac, v_expected_proof) THEN
        RAISE EXCEPTION 'AH_INVALID_JOB_PROOF' USING ERRCODE = '28000';
    END IF;

    IF p_workspace_id IS NOT NULL THEN
        SELECT w.status INTO v_ws_status FROM core.workspaces w WHERE w.id = p_workspace_id;
        IF v_ws_status IS DISTINCT FROM 'ACTIVE' THEN
            RAISE EXCEPTION 'AH_WORKSPACE_SUSPENDED' USING ERRCODE = '42501';
        END IF;
    END IF;
    IF p_company_id IS NOT NULL THEN
        SELECT c.status INTO v_comp_status FROM core.companies c
        WHERE c.id = p_company_id AND c.workspace_id = p_workspace_id;
        IF v_comp_status IS DISTINCT FROM 'ACTIVE' THEN
            RAISE EXCEPTION 'AH_COMPANY_SUSPENDED' USING ERRCODE = '42501';
        END IF;
    END IF;

    INSERT INTO core._internal_used_nonces (nonce_id, scope_code, workspace_id, expires_at, used_at)
    VALUES (p_nonce_id, p_job_type, p_workspace_id, v_now + pg_catalog.make_interval(secs => p_ttl_seconds), v_now);

    v_vxid := app_security.current_virtualxid();
    v_seal_msg := app_security.build_canon_v1('SYS_JOB_SEAL', ARRAY[
        app_security.canon_field_text(p_job_type),
        app_security.canon_field_uuid(p_workspace_id),
        app_security.canon_field_uuid(p_company_id),
        app_security.canon_field_text(v_vxid),
        app_security.canon_field_timestamptz(p_issued_at),
        app_security.canon_field_int64(p_ttl_seconds::bigint),
        app_security.canon_field_text(p_key_id)
    ]);
    v_seal_mac := extensions.hmac(v_seal_msg, v_secret, 'sha256');

    PERFORM pg_catalog.set_config('app.ctx_mode', 'SYSTEM_JOB', true);
    PERFORM pg_catalog.set_config('app.job_type', p_job_type, true);
    PERFORM pg_catalog.set_config('app.workspace_id', COALESCE(p_workspace_id::text, ''), true);
    PERFORM pg_catalog.set_config('app.company_id', COALESCE(p_company_id::text, ''), true);
    PERFORM pg_catalog.set_config('app.seal_key_id', p_key_id, true);
    PERFORM pg_catalog.set_config('app.seal_issued_at', pg_catalog.to_char(p_issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), true);
    PERFORM pg_catalog.set_config('app.seal_ttl_seconds', p_ttl_seconds::text, true);
    PERFORM pg_catalog.set_config('app.seal_vxid', v_vxid, true);
    PERFORM pg_catalog.set_config('app.seal_mac', pg_catalog.encode(v_seal_mac, 'hex'), true);
END;
$$;

-- =========================================================
-- 4. SQL-DRIFT-07A: Remove postgres bypass from core.guard_source_tx_lock_seal()
-- =========================================================
CREATE OR REPLACE FUNCTION core.guard_source_tx_lock_seal()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, app_security, core, pg_temp
AS $$
DECLARE
    v_domain text;
    v_entity_id uuid;
    v_company_id uuid;
    v_keys integer[];
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'schema_migrator' THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
    END IF;

    v_company_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.company_id ELSE NEW.company_id END;

    CASE TG_TABLE_NAME
        WHEN 'journal_entries' THEN
            v_domain := 'JOURNAL_ENTRY';
            v_entity_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.id ELSE NEW.id END;
        WHEN 'journal_lines' THEN
            v_domain := 'JOURNAL_ENTRY';
            v_entity_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.journal_entry_id ELSE NEW.journal_entry_id END;
        WHEN 'fx_revaluation_runs' THEN
            v_domain := 'FX_REVALUATION';
            v_entity_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.id ELSE NEW.id END;
        WHEN 'fx_revaluation_lines' THEN
            v_domain := 'FX_REVALUATION';
            v_entity_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.revaluation_run_id ELSE NEW.revaluation_run_id END;
        WHEN 'tax_transactions' THEN
            v_domain := 'TAX_TRANSACTION';
            v_entity_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.id ELSE NEW.id END;
        WHEN 'moadian_invoices' THEN
            v_domain := 'MOADIAN_INVOICE';
            v_entity_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.id ELSE NEW.id END;
        WHEN 'cashflow_events' THEN
            v_domain := 'CASHFLOW_EVENT';
            v_entity_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.id ELSE NEW.id END;
        WHEN 'cashflow_event_allocations' THEN
            v_domain := 'CASHFLOW_EVENT';
            v_entity_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.cashflow_event_id ELSE NEW.cashflow_event_id END;
        WHEN 'bank_reconciliations' THEN
            v_domain := 'BANK_RECONCILIATION';
            v_entity_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.id ELSE NEW.id END;
        WHEN 'closing_runs' THEN
            v_domain := 'CLOSING_RUN';
            v_entity_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.id ELSE NEW.id END;
        WHEN 'closing_snapshot_lines' THEN
            v_domain := 'CLOSING_RUN';
            v_entity_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.closing_run_id ELSE NEW.closing_run_id END;
        WHEN 'source_transaction_accounting_versions' THEN
            v_domain := CASE WHEN TG_OP = 'DELETE' THEN OLD.source_domain ELSE NEW.source_domain END;
            v_entity_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.source_entity_id ELSE NEW.source_entity_id END;
        ELSE
            RAISE EXCEPTION 'AH_UNKNOWN_P05_TABLE: %', TG_TABLE_NAME USING ERRCODE = 'P0001';
    END CASE;

    v_keys := core.source_tx_lock_keys(v_company_id, v_domain, v_entity_id);
    IF NOT app_security.verify_source_tx_lock_seal(v_keys[1], v_keys[2]) THEN
        RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SEAL_REQUIRED: % on % (key %:%)', TG_OP, TG_TABLE_NAME, v_keys[1], v_keys[2]
            USING ERRCODE = '55P03';
    END IF;

    IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END;
$$;

-- =========================================================
-- 5. SQL-DRIFT-03B1: Enforce verified_is_auditor() IS FALSE in ALL 9 existing P0.5 Gateways
-- =========================================================
CREATE OR REPLACE FUNCTION core.gateway_upsert_source_tx_version(
    p_id uuid, p_company_id uuid, p_fiscal_year_id uuid, p_source_domain text,
    p_source_entity_id uuid, p_version_no integer, p_supersedes_version_id uuid, p_payload_json text
)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, core, app_security, extensions, pg_temp AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_uid uuid := app_security.verified_user_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id OR app_security.verified_is_auditor() IS NOT FALSE THEN
        RAISE EXCEPTION 'AH_GATEWAY_AUTHZ_DENIED' USING ERRCODE = '42501';
    END IF;
    v_keys := core.source_tx_lock_keys(p_company_id, p_source_domain, p_source_entity_id);
    IF NOT app_security.verify_source_tx_lock_seal(v_keys[1], v_keys[2]) THEN
        RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SEAL_REQUIRED' USING ERRCODE = '55P03';
    END IF;
    INSERT INTO core.source_transaction_accounting_versions (
        id, workspace_id, company_id, fiscal_year_id, source_domain, source_entity_id,
        version_no, supersedes_version_id, payload_sha256, recorded_by_user_id
    ) VALUES (
        p_id, v_ws, p_company_id, p_fiscal_year_id, p_source_domain, p_source_entity_id,
        p_version_no, p_supersedes_version_id, core.compute_source_payload_sha256(p_payload_json), v_uid
    );
END;
$$;

CREATE OR REPLACE FUNCTION core.gateway_insert_journal_entry(
    p_id uuid, p_company_id uuid, p_fiscal_year_id uuid, p_fiscal_period_id uuid,
    p_entry_number bigint, p_entry_date date, p_description text, p_status text,
    p_entry_kind text, p_reversal_of_entry_id uuid, p_debit_total numeric(20, 4), p_credit_total numeric(20, 4)
)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, core, app_security, pg_temp AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id OR app_security.verified_is_auditor() IS NOT FALSE THEN
        RAISE EXCEPTION 'AH_GATEWAY_AUTHZ_DENIED' USING ERRCODE = '42501';
    END IF;
    v_keys := core.source_tx_lock_keys(p_company_id, 'JOURNAL_ENTRY', p_id);
    IF NOT app_security.verify_source_tx_lock_seal(v_keys[1], v_keys[2]) THEN
        RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SEAL_REQUIRED' USING ERRCODE = '55P03';
    END IF;
    INSERT INTO core.journal_entries (
        id, workspace_id, company_id, fiscal_year_id, fiscal_period_id, entry_number, entry_date,
        description, status, entry_kind, reversal_of_entry_id, debit_total, credit_total, posted_at
    ) VALUES (
        p_id, v_ws, p_company_id, p_fiscal_year_id, p_fiscal_period_id, p_entry_number, p_entry_date,
        p_description, p_status, p_entry_kind, p_reversal_of_entry_id, p_debit_total, p_credit_total,
        CASE WHEN p_status = 'POSTED' THEN pg_catalog.clock_timestamp() ELSE NULL END
    );
END;
$$;

CREATE OR REPLACE FUNCTION core.gateway_insert_journal_line(
    p_id uuid, p_company_id uuid, p_fiscal_year_id uuid, p_journal_entry_id uuid,
    p_line_no integer, p_account_id uuid, p_debit_amount numeric(20, 4), p_credit_amount numeric(20, 4),
    p_currency_code text DEFAULT NULL, p_exchange_rate numeric(20, 8) DEFAULT NULL, p_dimensions_json jsonb DEFAULT '[]'::jsonb
)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, core, app_security, pg_temp AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id OR app_security.verified_is_auditor() IS NOT FALSE THEN
        RAISE EXCEPTION 'AH_GATEWAY_AUTHZ_DENIED' USING ERRCODE = '42501';
    END IF;
    v_keys := core.source_tx_lock_keys(p_company_id, 'JOURNAL_ENTRY', p_journal_entry_id);
    IF NOT app_security.verify_source_tx_lock_seal(v_keys[1], v_keys[2]) THEN
        RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SEAL_REQUIRED' USING ERRCODE = '55P03';
    END IF;
    INSERT INTO core.journal_lines (
        id, workspace_id, company_id, fiscal_year_id, journal_entry_id, line_no, account_id,
        currency_code, exchange_rate, debit_amount, credit_amount, tx_debit_amount, tx_credit_amount, dimensions_json
    ) VALUES (
        p_id, v_ws, p_company_id, p_fiscal_year_id, p_journal_entry_id, p_line_no, p_account_id,
        p_currency_code, p_exchange_rate, p_debit_amount, p_credit_amount, p_debit_amount, p_credit_amount, p_dimensions_json
    );
END;
$$;

CREATE OR REPLACE FUNCTION core.gateway_update_journal_entry_status(
    p_company_id uuid, p_journal_entry_id uuid, p_new_status text
)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, core, app_security, pg_temp AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id OR app_security.verified_is_auditor() IS NOT FALSE THEN
        RAISE EXCEPTION 'AH_GATEWAY_AUTHZ_DENIED' USING ERRCODE = '42501';
    END IF;
    v_keys := core.source_tx_lock_keys(p_company_id, 'JOURNAL_ENTRY', p_journal_entry_id);
    IF NOT app_security.verify_source_tx_lock_seal(v_keys[1], v_keys[2]) THEN
        RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SEAL_REQUIRED' USING ERRCODE = '55P03';
    END IF;
    UPDATE core.journal_entries
    SET status = p_new_status,
        posted_at = CASE WHEN p_new_status = 'POSTED' THEN pg_catalog.clock_timestamp() ELSE posted_at END
    WHERE workspace_id = v_ws AND company_id = p_company_id AND id = p_journal_entry_id;
END;
$$;

CREATE OR REPLACE FUNCTION core.gateway_insert_cashflow_event(
    p_id uuid, p_company_id uuid, p_fiscal_year_id uuid, p_journal_entry_id uuid,
    p_journal_line_id uuid, p_event_kind text, p_supersedes_event_id uuid, p_cf_section_type text,
    p_cf_line_code text, p_direction text, p_currency_code text, p_base_currency_code text,
    p_exchange_rate numeric(20, 8), p_tx_amount numeric(20, 4), p_base_amount numeric(20, 4), p_status text
)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, core, app_security, pg_temp AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id OR app_security.verified_is_auditor() IS NOT FALSE THEN
        RAISE EXCEPTION 'AH_GATEWAY_AUTHZ_DENIED' USING ERRCODE = '42501';
    END IF;
    v_keys := core.source_tx_lock_keys(p_company_id, 'CASHFLOW_EVENT', p_id);
    IF NOT app_security.verify_source_tx_lock_seal(v_keys[1], v_keys[2]) THEN
        RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SEAL_REQUIRED' USING ERRCODE = '55P03';
    END IF;
    INSERT INTO core.cashflow_events (
        id, workspace_id, company_id, fiscal_year_id, journal_entry_id, journal_line_id,
        event_kind, supersedes_event_id, cf_section_type, cf_line_code, direction,
        currency_code, base_currency_code, exchange_rate, tx_amount, base_amount, status
    ) VALUES (
        p_id, v_ws, p_company_id, p_fiscal_year_id, p_journal_entry_id, p_journal_line_id,
        p_event_kind, p_supersedes_event_id, p_cf_section_type, p_cf_line_code, p_direction,
        p_currency_code, p_base_currency_code, p_exchange_rate, p_tx_amount, p_base_amount, p_status
    );
END;
$$;

CREATE OR REPLACE FUNCTION core.gateway_insert_cashflow_allocation(
    p_id uuid, p_company_id uuid, p_fiscal_year_id uuid, p_cashflow_event_id uuid,
    p_currency_code text, p_base_currency_code text, p_allocation_label text,
    p_tx_amount numeric(20, 4), p_base_amount numeric(20, 4)
)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, core, app_security, pg_temp AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id OR app_security.verified_is_auditor() IS NOT FALSE THEN
        RAISE EXCEPTION 'AH_GATEWAY_AUTHZ_DENIED' USING ERRCODE = '42501';
    END IF;
    v_keys := core.source_tx_lock_keys(p_company_id, 'CASHFLOW_EVENT', p_cashflow_event_id);
    IF NOT app_security.verify_source_tx_lock_seal(v_keys[1], v_keys[2]) THEN
        RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SEAL_REQUIRED' USING ERRCODE = '55P03';
    END IF;
    INSERT INTO core.cashflow_event_allocations (
        id, workspace_id, company_id, fiscal_year_id, cashflow_event_id,
        currency_code, base_currency_code, allocation_label, tx_amount, base_amount
    ) VALUES (
        p_id, v_ws, p_company_id, p_fiscal_year_id, p_cashflow_event_id,
        p_currency_code, p_base_currency_code, p_allocation_label, p_tx_amount, p_base_amount
    );
END;
$$;

CREATE OR REPLACE FUNCTION core.gateway_insert_closing_run(
    p_id uuid, p_company_id uuid, p_fiscal_year_id uuid, p_run_seq integer,
    p_supersedes_closing_run_id uuid, p_reopen_approval_request_id uuid, p_status text
)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, core, app_security, pg_temp AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id OR app_security.verified_is_auditor() IS NOT FALSE THEN
        RAISE EXCEPTION 'AH_GATEWAY_AUTHZ_DENIED' USING ERRCODE = '42501';
    END IF;
    v_keys := core.source_tx_lock_keys(p_company_id, 'CLOSING_RUN', p_id);
    IF NOT app_security.verify_source_tx_lock_seal(v_keys[1], v_keys[2]) THEN
        RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SEAL_REQUIRED' USING ERRCODE = '55P03';
    END IF;
    INSERT INTO core.closing_runs (
        id, workspace_id, company_id, fiscal_year_id, run_seq,
        supersedes_closing_run_id, reopen_approval_request_id, status
    ) VALUES (
        p_id, v_ws, p_company_id, p_fiscal_year_id, p_run_seq,
        p_supersedes_closing_run_id, p_reopen_approval_request_id, p_status
    );
END;
$$;

CREATE OR REPLACE FUNCTION core.gateway_update_closing_run_status(
    p_company_id uuid, p_closing_run_id uuid, p_new_status text
)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, core, app_security, pg_temp AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id OR app_security.verified_is_auditor() IS NOT FALSE THEN
        RAISE EXCEPTION 'AH_GATEWAY_AUTHZ_DENIED' USING ERRCODE = '42501';
    END IF;
    v_keys := core.source_tx_lock_keys(p_company_id, 'CLOSING_RUN', p_closing_run_id);
    IF NOT app_security.verify_source_tx_lock_seal(v_keys[1], v_keys[2]) THEN
        RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SEAL_REQUIRED' USING ERRCODE = '55P03';
    END IF;
    UPDATE core.closing_runs
    SET status = p_new_status,
        finalized_at = CASE WHEN p_new_status = 'FINALIZED' THEN pg_catalog.clock_timestamp() ELSE finalized_at END
    WHERE workspace_id = v_ws AND company_id = p_company_id AND id = p_closing_run_id;
END;
$$;

CREATE OR REPLACE FUNCTION core.gateway_insert_closing_snapshot_line(
    p_id uuid, p_company_id uuid, p_fiscal_year_id uuid, p_closing_run_id uuid,
    p_account_id uuid, p_dimensions_json jsonb, p_debit_balance numeric(20, 4), p_credit_balance numeric(20, 4)
)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, core, app_security, pg_temp AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id OR app_security.verified_is_auditor() IS NOT FALSE THEN
        RAISE EXCEPTION 'AH_GATEWAY_AUTHZ_DENIED' USING ERRCODE = '42501';
    END IF;
    v_keys := core.source_tx_lock_keys(p_company_id, 'CLOSING_RUN', p_closing_run_id);
    IF NOT app_security.verify_source_tx_lock_seal(v_keys[1], v_keys[2]) THEN
        RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SEAL_REQUIRED' USING ERRCODE = '55P03';
    END IF;
    INSERT INTO core.closing_snapshot_lines (
        id, workspace_id, company_id, fiscal_year_id, closing_run_id, account_id,
        dimensions_json, debit_balance, credit_balance
    ) VALUES (
        p_id, v_ws, p_company_id, p_fiscal_year_id, p_closing_run_id, p_account_id,
        p_dimensions_json, p_debit_balance, p_credit_balance
    );
END;
$$;

-- =========================================================
-- 6. SQL-DRIFT-05A: Independent HMAC-sealed SYNC_AGENT context + TTL + shared 4301 lock
-- =========================================================
CREATE OR REPLACE FUNCTION sync_ops.set_sync_agent_tx_context(
    p_nonce_id text,
    p_issued_at timestamptz,
    p_ttl_seconds integer,
    p_proof_mac bytea,
    p_cert_serial text,
    p_ingress_key_id text DEFAULT 'ingress-v1'
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, app_security, sync_ops, pg_temp
AS $$
DECLARE
    v_ws uuid;
    v_nid uuid;
    v_norm_serial text;
    v_node_secret bytea;
    v_node_status text;
    v_node_serial text;
    v_node_epoch bigint;
    v_ingress_secret bytea;
    v_now timestamptz;
    v_proof_msg bytea;
    v_expected_proof bytea;
    v_vxid text;
    v_seal_msg bytea;
    v_seal_mac bytea;
    v_agent_msg bytea;
    v_agent_mac bytea;
    v_live_epoch bigint;
BEGIN
    v_ws := sync_ops.mtls_verified_workspace_id();
    v_nid := sync_ops.mtls_verified_node_id();
    IF v_ws IS NULL OR v_nid IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;

    IF p_ttl_seconds IS NULL OR p_ttl_seconds <= 0 OR p_ttl_seconds > 120 THEN
        RAISE EXCEPTION 'AH_INVALID_TTL' USING ERRCODE = '22023';
    END IF;
    v_norm_serial := app_security.normalize_cert_serial(p_cert_serial);

    v_now := pg_catalog.clock_timestamp();
    IF p_issued_at > v_now + interval '15 seconds' OR p_issued_at < v_now - interval '15 seconds' THEN
        RAISE EXCEPTION 'AH_CLOCK_SKEW_VIOLATION' USING ERRCODE = '22023';
    END IF;
    IF p_issued_at + pg_catalog.make_interval(secs => p_ttl_seconds) <= v_now THEN
        RAISE EXCEPTION 'AH_CONTEXT_EXPIRED' USING ERRCODE = '28000';
    END IF;

    SELECT k.key_secret INTO v_ingress_secret
    FROM sync_ops._internal_ingress_seal_keys k
    WHERE k.key_id = p_ingress_key_id
      AND k.status = 'ACTIVE';
    IF v_ingress_secret IS NULL THEN
        RAISE EXCEPTION 'AH_INGRESS_KEY_NOT_ACTIVE' USING ERRCODE = '28000';
    END IF;

    v_vxid := app_security.current_virtualxid();
    v_seal_msg := app_security.build_canon_v1('SYNC_INGRESS_SEAL', ARRAY[
        app_security.canon_field_uuid(v_ws),
        app_security.canon_field_uuid(v_nid),
        app_security.canon_field_text(v_vxid),
        app_security.canon_field_text(p_ingress_key_id)
    ]);
    v_seal_mac := extensions.hmac(v_seal_msg, v_ingress_secret, 'sha256');

    BEGIN
        PERFORM pg_catalog.set_config('app.ingress_ws_id', v_ws::text, true);
        PERFORM pg_catalog.set_config('app.ingress_node_id', v_nid::text, true);
        PERFORM pg_catalog.set_config('app.ingress_key_id', p_ingress_key_id, true);
        PERFORM pg_catalog.set_config('app.ingress_vxid', v_vxid, true);
        PERFORM pg_catalog.set_config('app.ingress_mac', pg_catalog.encode(v_seal_mac, 'hex'), true);

        SELECT ns.hmac_secret, n.status, n.cert_serial, n.primary_epoch
        INTO v_node_secret, v_node_status, v_node_serial, v_node_epoch
        FROM sync_ops._internal_node_secrets ns
        JOIN sync_ops.sync_nodes n ON n.id = ns.node_id AND n.workspace_id = ns.workspace_id
        WHERE ns.workspace_id = v_ws
          AND ns.node_id = v_nid
          AND ns.status IN ('ACTIVE', 'VERIFY_ONLY');

        PERFORM sync_ops.clear_ingress_seal();
    EXCEPTION WHEN OTHERS THEN
        PERFORM sync_ops.clear_ingress_seal();
        RAISE;
    END;

    IF v_node_secret IS NULL OR v_node_status = 'RETIRED' THEN
        RAISE EXCEPTION 'AH_SYNC_NODE_RETIRED_OR_UNKNOWN' USING ERRCODE = '28000';
    END IF;
    IF pg_catalog.upper(v_node_serial) IS DISTINCT FROM v_norm_serial THEN
        RAISE EXCEPTION 'AH_SYNC_CERT_SERIAL_MISMATCH' USING ERRCODE = '28000';
    END IF;

    v_proof_msg := app_security.build_canon_v1('SYNC_NODE_PROOF', ARRAY[
        app_security.canon_field_uuid(v_ws),
        app_security.canon_field_uuid(v_nid),
        app_security.canon_field_text(v_norm_serial),
        app_security.canon_field_text(p_nonce_id),
        app_security.canon_field_timestamptz(p_issued_at),
        app_security.canon_field_int64(p_ttl_seconds::bigint)
    ]);
    v_expected_proof := extensions.hmac(v_proof_msg, v_node_secret, 'sha256');
    IF NOT app_security.secure_bytea_equals(p_proof_mac, v_expected_proof) THEN
        RAISE EXCEPTION 'AH_INVALID_SYNC_HMAC' USING ERRCODE = '28000';
    END IF;

    INSERT INTO sync_ops._internal_sync_used_nonces (nonce_id, workspace_id, node_id, expires_at, used_at)
    VALUES (p_nonce_id, v_ws, v_nid, v_now + pg_catalog.make_interval(secs => p_ttl_seconds), v_now);

    -- Shared transaction-scoped lock 4301 held until COMMIT/ROLLBACK
    PERFORM pg_catalog.pg_advisory_xact_lock_shared(4301, app_security.workspace_lock_key(v_ws));

    BEGIN
        PERFORM pg_catalog.set_config('app.ingress_ws_id', v_ws::text, true);
        PERFORM pg_catalog.set_config('app.ingress_node_id', v_nid::text, true);
        PERFORM pg_catalog.set_config('app.ingress_key_id', p_ingress_key_id, true);
        PERFORM pg_catalog.set_config('app.ingress_vxid', v_vxid, true);
        PERFORM pg_catalog.set_config('app.ingress_mac', pg_catalog.encode(v_seal_mac, 'hex'), true);

        SELECT n.status, n.primary_epoch
        INTO v_node_status, v_live_epoch
        FROM sync_ops.sync_nodes n
        WHERE n.workspace_id = v_ws AND n.id = v_nid;

        PERFORM sync_ops.clear_ingress_seal();
    EXCEPTION WHEN OTHERS THEN
        PERFORM sync_ops.clear_ingress_seal();
        RAISE;
    END;

    IF v_node_status IS DISTINCT FROM 'PRIMARY' THEN
        RAISE EXCEPTION 'AH_NODE_NOT_PRIMARY' USING ERRCODE = '42501';
    END IF;

    -- Independent domain-separated SYNC_AGENT_SEAL HMAC bound to vxid, workspace, node, epoch, iat, ttl, key_id
    v_agent_msg := app_security.build_canon_v1('SYNC_AGENT_SEAL', ARRAY[
        app_security.canon_field_uuid(v_ws),
        app_security.canon_field_uuid(v_nid),
        app_security.canon_field_int64(v_live_epoch),
        app_security.canon_field_text(v_vxid),
        app_security.canon_field_timestamptz(p_issued_at),
        app_security.canon_field_int64(p_ttl_seconds::bigint),
        app_security.canon_field_text(p_ingress_key_id)
    ]);
    v_agent_mac := extensions.hmac(v_agent_msg, v_ingress_secret, 'sha256');

    PERFORM pg_catalog.set_config('app.ctx_mode', 'SYNC_AGENT', true);
    PERFORM pg_catalog.set_config('app.sync_ws_id', v_ws::text, true);
    PERFORM pg_catalog.set_config('app.sync_node_id', v_nid::text, true);
    PERFORM pg_catalog.set_config('app.sync_epoch', v_live_epoch::text, true);
    PERFORM pg_catalog.set_config('app.sync_key_id', p_ingress_key_id, true);
    PERFORM pg_catalog.set_config('app.seal_vxid', v_vxid, true);
    PERFORM pg_catalog.set_config('app.seal_issued_at', pg_catalog.to_char(p_issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), true);
    PERFORM pg_catalog.set_config('app.seal_ttl_seconds', p_ttl_seconds::text, true);
    PERFORM pg_catalog.set_config('app.sync_mac', pg_catalog.encode(v_agent_mac, 'hex'), true);

    RETURN v_live_epoch;
END;
$$;

CREATE OR REPLACE FUNCTION sync_ops.verified_sync_workspace_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, app_security, sync_ops, pg_temp
AS $$
DECLARE
    v_ws uuid;
    v_nid uuid;
    v_ctx_ws text;
    v_ctx_nid text;
    v_ctx_ep text;
    v_kid text;
    v_vxid text;
    v_iat_str text;
    v_ttl_str text;
    v_mac_hex text;
    v_secret bytea;
    v_msg bytea;
    v_iat timestamptz;
    v_ttl integer;
BEGIN
    IF pg_catalog.current_setting('app.ctx_mode', true) IS DISTINCT FROM 'SYNC_AGENT' THEN
        RETURN NULL;
    END IF;
    v_ctx_ws := NULLIF(pg_catalog.current_setting('app.sync_ws_id', true), '');
    v_ctx_nid := NULLIF(pg_catalog.current_setting('app.sync_node_id', true), '');
    v_ctx_ep := NULLIF(pg_catalog.current_setting('app.sync_epoch', true), '');
    v_kid := NULLIF(pg_catalog.current_setting('app.sync_key_id', true), '');
    v_vxid := NULLIF(pg_catalog.current_setting('app.seal_vxid', true), '');
    v_iat_str := NULLIF(pg_catalog.current_setting('app.seal_issued_at', true), '');
    v_ttl_str := NULLIF(pg_catalog.current_setting('app.seal_ttl_seconds', true), '');
    v_mac_hex := NULLIF(pg_catalog.current_setting('app.sync_mac', true), '');

    IF v_ctx_ws IS NULL OR v_ctx_nid IS NULL OR v_ctx_ep IS NULL OR v_kid IS NULL
       OR v_vxid IS NULL OR v_iat_str IS NULL OR v_ttl_str IS NULL OR v_mac_hex IS NULL THEN
        RETURN NULL;
    END IF;
    IF v_vxid IS DISTINCT FROM app_security.current_virtualxid() THEN
        RETURN NULL;
    END IF;

    v_iat := v_iat_str::timestamptz;
    v_ttl := v_ttl_str::integer;
    IF v_ttl <= 0 OR v_ttl > 120 OR v_iat + pg_catalog.make_interval(secs => v_ttl) <= pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;

    v_ws := sync_ops.mtls_verified_workspace_id();
    v_nid := sync_ops.mtls_verified_node_id();
    IF v_ws IS NULL OR v_nid IS NULL OR v_ctx_ws IS DISTINCT FROM v_ws::text OR v_ctx_nid IS DISTINCT FROM v_nid::text THEN
        RETURN NULL;
    END IF;

    SELECT k.key_secret INTO v_secret
    FROM sync_ops._internal_ingress_seal_keys k
    WHERE k.key_id = v_kid AND k.status IN ('ACTIVE', 'VERIFY_ONLY');
    IF v_secret IS NULL THEN
        RETURN NULL;
    END IF;

    v_msg := app_security.build_canon_v1('SYNC_AGENT_SEAL', ARRAY[
        app_security.canon_field_uuid(v_ws),
        app_security.canon_field_uuid(v_nid),
        app_security.canon_field_int64(v_ctx_ep::bigint),
        app_security.canon_field_text(v_vxid),
        app_security.canon_field_timestamptz(v_iat),
        app_security.canon_field_int64(v_ttl::bigint),
        app_security.canon_field_text(v_kid)
    ]);
    IF NOT app_security.secure_bytea_equals(pg_catalog.decode(v_mac_hex, 'hex'), extensions.hmac(v_msg, v_secret, 'sha256')) THEN
        RETURN NULL;
    END IF;

    RETURN v_ws;
EXCEPTION WHEN OTHERS THEN
    RETURN NULL;
END;
$$;

-- =========================================================
-- 7. SQL-DRIFT-02D: Harden 3 Governance Functions (fencing, secret revocation, ordered 4301 lock)
-- =========================================================
CREATE OR REPLACE FUNCTION sync_ops.register_sync_node(
    p_workspace_id uuid,
    p_node_id uuid,
    p_node_code text,
    p_cert_serial text,
    p_make_primary boolean DEFAULT false
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, app_security, sync_ops, pg_temp
AS $$
DECLARE
    v_norm_serial text;
    v_next_epoch bigint := 0;
    v_ws_seal uuid;
BEGIN
    IF p_workspace_id IS NULL OR p_node_id IS NULL OR NULLIF(p_node_code, '') IS NULL THEN
        RAISE EXCEPTION 'AH_GOVERNANCE_INVALID_ARG' USING ERRCODE = '22023';
    END IF;

    IF session_user <> 'schema_migrator' THEN
        v_ws_seal := app_security.verify_user_seal_workspace();
        IF v_ws_seal IS DISTINCT FROM p_workspace_id OR app_security.verified_is_auditor() IS NOT FALSE THEN
            RAISE EXCEPTION 'AH_GOVERNANCE_AUTHZ_DENIED' USING ERRCODE = '42501';
        END IF;
        PERFORM app_security.assert_live_session_and_authz(NULL);
    END IF;

    v_norm_serial := app_security.normalize_cert_serial(p_cert_serial);
    PERFORM pg_catalog.pg_advisory_xact_lock(4301, app_security.workspace_lock_key(p_workspace_id));

    IF p_make_primary THEN
        SELECT COALESCE(MAX(n.primary_epoch), 0) + 1
        INTO v_next_epoch
        FROM sync_ops.sync_nodes n
        WHERE n.workspace_id = p_workspace_id;

        UPDATE sync_ops.sync_nodes
        SET status = 'STANDBY'
        WHERE workspace_id = p_workspace_id AND status = 'PRIMARY';
    END IF;

    INSERT INTO sync_ops.sync_nodes (id, workspace_id, node_code, cert_serial, status, primary_epoch)
    VALUES (
        p_node_id,
        p_workspace_id,
        p_node_code,
        v_norm_serial,
        CASE WHEN p_make_primary THEN 'PRIMARY' ELSE 'STANDBY' END,
        v_next_epoch
    );

    RETURN v_next_epoch;
END;
$$;

CREATE OR REPLACE FUNCTION sync_ops.promote_primary_node(
    p_workspace_id uuid,
    p_node_id uuid
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, app_security, sync_ops, pg_temp
AS $$
DECLARE
    v_next_epoch bigint;
    v_status text;
    v_ws_seal uuid;
BEGIN
    IF p_workspace_id IS NULL OR p_node_id IS NULL THEN
        RAISE EXCEPTION 'AH_GOVERNANCE_INVALID_ARG' USING ERRCODE = '22023';
    END IF;

    IF session_user <> 'schema_migrator' THEN
        v_ws_seal := app_security.verify_user_seal_workspace();
        IF v_ws_seal IS DISTINCT FROM p_workspace_id OR app_security.verified_is_auditor() IS NOT FALSE THEN
            RAISE EXCEPTION 'AH_GOVERNANCE_AUTHZ_DENIED' USING ERRCODE = '42501';
        END IF;
        PERFORM app_security.assert_live_session_and_authz(NULL);
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(4301, app_security.workspace_lock_key(p_workspace_id));

    SELECT n.status INTO v_status
    FROM sync_ops.sync_nodes n
    WHERE n.workspace_id = p_workspace_id AND n.id = p_node_id;

    IF v_status IS NULL OR v_status = 'RETIRED' THEN
        RAISE EXCEPTION 'AH_CANNOT_PROMOTE_NODE' USING ERRCODE = '22023';
    END IF;

    SELECT COALESCE(MAX(n.primary_epoch), 0) + 1
    INTO v_next_epoch
    FROM sync_ops.sync_nodes n
    WHERE n.workspace_id = p_workspace_id;

    UPDATE sync_ops.sync_nodes
    SET status = 'STANDBY'
    WHERE workspace_id = p_workspace_id AND status = 'PRIMARY' AND id <> p_node_id;

    UPDATE sync_ops.sync_nodes
    SET status = 'PRIMARY', primary_epoch = v_next_epoch
    WHERE workspace_id = p_workspace_id AND id = p_node_id;

    RETURN v_next_epoch;
END;
$$;

CREATE OR REPLACE FUNCTION sync_ops.retire_sync_node(
    p_workspace_id uuid,
    p_node_id uuid
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, app_security, sync_ops, pg_temp
AS $$
DECLARE
    v_ws_seal uuid;
BEGIN
    IF p_workspace_id IS NULL OR p_node_id IS NULL THEN
        RAISE EXCEPTION 'AH_GOVERNANCE_INVALID_ARG' USING ERRCODE = '22023';
    END IF;

    IF session_user <> 'schema_migrator' THEN
        v_ws_seal := app_security.verify_user_seal_workspace();
        IF v_ws_seal IS DISTINCT FROM p_workspace_id OR app_security.verified_is_auditor() IS NOT FALSE THEN
            RAISE EXCEPTION 'AH_GOVERNANCE_AUTHZ_DENIED' USING ERRCODE = '42501';
        END IF;
        PERFORM app_security.assert_live_session_and_authz(NULL);
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(4301, app_security.workspace_lock_key(p_workspace_id));

    UPDATE sync_ops.sync_nodes
    SET status = 'RETIRED'
    WHERE workspace_id = p_workspace_id AND id = p_node_id;

    -- Atomically revoke node HMAC secret upon retirement
    UPDATE sync_ops._internal_node_secrets
    SET status = 'REVOKED'
    WHERE workspace_id = p_workspace_id AND node_id = p_node_id AND status <> 'REVOKED';
END;
$$;

-- =========================================================
-- 8. SQL-DRIFT-07B1 / 04A (#74, #76) & SQL-DRIFT-07B2 (#75) Immutability & Retention Purge
-- =========================================================
CREATE OR REPLACE FUNCTION core.guard_audit_logs_immutable()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'AH_AUDIT_LOG_TRUNCATE_FORBIDDEN' USING ERRCODE = '42501';
    END IF;
    RAISE EXCEPTION 'AH_AUDIT_LOG_IMMUTABLE: % forbidden on core.audit_logs', TG_OP USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable_row ON core.audit_logs;
CREATE TRIGGER trg_audit_logs_immutable_row
    BEFORE UPDATE OR DELETE ON core.audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_audit_logs_immutable();

DROP TRIGGER IF EXISTS trg_audit_logs_immutable_truncate ON core.audit_logs;
CREATE TRIGGER trg_audit_logs_immutable_truncate
    BEFORE TRUNCATE ON core.audit_logs
    FOR EACH STATEMENT
    EXECUTE FUNCTION core.guard_audit_logs_immutable();

CREATE OR REPLACE FUNCTION core.guard_audit_anchors_immutable()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'AH_AUDIT_ANCHOR_TRUNCATE_FORBIDDEN' USING ERRCODE = '42501';
    END IF;
    RAISE EXCEPTION 'AH_AUDIT_ANCHOR_IMMUTABLE: % forbidden on core.external_audit_anchors', TG_OP USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_anchors_immutable_row ON core.external_audit_anchors;
CREATE TRIGGER trg_audit_anchors_immutable_row
    BEFORE UPDATE OR DELETE ON core.external_audit_anchors
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_audit_anchors_immutable();

DROP TRIGGER IF EXISTS trg_audit_anchors_immutable_truncate ON core.external_audit_anchors;
CREATE TRIGGER trg_audit_anchors_immutable_truncate
    BEFORE TRUNCATE ON core.external_audit_anchors
    FOR EACH STATEMENT
    EXECUTE FUNCTION core.guard_audit_anchors_immutable();

CREATE OR REPLACE FUNCTION core.guard_ral_immutable_and_retention()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core, pg_temp
AS $$
DECLARE
    v_retention_years integer;
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'AH_RAL_TRUNCATE_FORBIDDEN' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'AH_RAL_UPDATE_FORBIDDEN' USING ERRCODE = '42501';
    END IF;
    -- TG_OP = 'DELETE'
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'schema_migrator' THEN
        RETURN OLD;
    END IF;
    SELECT COALESCE(c.retention_years, 10)
    INTO v_retention_years
    FROM core.companies c
    WHERE c.workspace_id = OLD.workspace_id AND c.id = OLD.company_id;
    IF v_retention_years IS NULL THEN
        v_retention_years := 10;
    END IF;
    IF OLD.occurred_at + pg_catalog.make_interval(years => v_retention_years) > pg_catalog.clock_timestamp() THEN
        RAISE EXCEPTION 'AH_RAL_RETENTION_NOT_EXPIRED' USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS trg_ral_block_update ON core.resource_access_logs;
CREATE TRIGGER trg_ral_block_update
    BEFORE UPDATE ON core.resource_access_logs
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_ral_immutable_and_retention();

DROP TRIGGER IF EXISTS trg_ral_block_premature_delete ON core.resource_access_logs;
CREATE TRIGGER trg_ral_block_premature_delete
    BEFORE DELETE ON core.resource_access_logs
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_ral_immutable_and_retention();

DROP TRIGGER IF EXISTS trg_ral_block_truncate ON core.resource_access_logs;
CREATE TRIGGER trg_ral_block_truncate
    BEFORE TRUNCATE ON core.resource_access_logs
    FOR EACH STATEMENT
    EXECUTE FUNCTION core.guard_ral_immutable_and_retention();

-- Single definer DELETE path for expired resource_access_logs (#75)
CREATE OR REPLACE FUNCTION app_security.purge_expired_resource_access_logs(
    p_workspace_id uuid,
    p_limit integer DEFAULT 1000
)
RETURNS integer
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, core, app_security, pg_temp
AS $$
DECLARE
    v_job_ws uuid := app_security.verify_system_job('RETENTION_PURGE');
    v_deleted integer := 0;
BEGIN
    IF v_job_ws IS NULL OR v_job_ws IS DISTINCT FROM p_workspace_id THEN
        RAISE EXCEPTION 'AH_RETENTION_PURGE_AUTHZ_DENIED' USING ERRCODE = '42501';
    END IF;
    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 10000 THEN
        RAISE EXCEPTION 'AH_INVALID_PURGE_LIMIT' USING ERRCODE = '22023';
    END IF;

    WITH doomed AS (
        SELECT r.id
        FROM core.resource_access_logs r
        LEFT JOIN core.companies c
          ON c.workspace_id = r.workspace_id AND c.id = r.company_id
        WHERE r.workspace_id = v_job_ws
          AND r.occurred_at + pg_catalog.make_interval(years => COALESCE(c.retention_years, 10)) <= pg_catalog.clock_timestamp()
        ORDER BY r.occurred_at ASC
        LIMIT p_limit
    )
    DELETE FROM core.resource_access_logs r
    USING doomed d
    WHERE r.id = d.id AND r.workspace_id = v_job_ws;

    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END;
$$;

-- =========================================================
-- 9. Split ALL FOR ALL policies outside p_migration_maintenance + SQL-DRIFT-04B/04C/04D1/04E1/05B/07B2
-- =========================================================

-- 9a. core._internal_used_nonces: split p_used_nonces_definer_all
DROP POLICY IF EXISTS p_used_nonces_definer_all ON core._internal_used_nonces;
CREATE POLICY p_used_nonces_definer_select ON core._internal_used_nonces FOR SELECT TO app_security_definer USING (true);
CREATE POLICY p_used_nonces_definer_insert ON core._internal_used_nonces FOR INSERT TO app_security_definer WITH CHECK (true);
CREATE POLICY p_used_nonces_definer_update ON core._internal_used_nonces FOR UPDATE TO app_security_definer USING (true) WITH CHECK (true);
CREATE POLICY p_used_nonces_definer_delete ON core._internal_used_nonces FOR DELETE TO app_security_definer USING (true);

-- 9b. sync_ops._internal_sync_used_nonces: split p_sync_nonces_ingress_all
DROP POLICY IF EXISTS p_sync_nonces_ingress_all ON sync_ops._internal_sync_used_nonces;
CREATE POLICY p_sync_nonces_ingress_select ON sync_ops._internal_sync_used_nonces
    FOR SELECT TO sync_ingress_definer USING (workspace_id = sync_ops.mtls_verified_workspace_id());
CREATE POLICY p_sync_nonces_ingress_insert ON sync_ops._internal_sync_used_nonces
    FOR INSERT TO sync_ingress_definer WITH CHECK (workspace_id = sync_ops.mtls_verified_workspace_id());
CREATE POLICY p_sync_nonces_ingress_update ON sync_ops._internal_sync_used_nonces
    FOR UPDATE TO sync_ingress_definer
    USING (workspace_id = sync_ops.mtls_verified_workspace_id())
    WITH CHECK (workspace_id = sync_ops.mtls_verified_workspace_id());
CREATE POLICY p_sync_nonces_ingress_delete ON sync_ops._internal_sync_used_nonces
    FOR DELETE TO sync_ingress_definer USING (workspace_id = sync_ops.mtls_verified_workspace_id());

-- 9c. sync_ops.sync_nodes & _internal_node_secrets: split p_sync_nodes_governance_all (SQL-DRIFT-02D)
DROP POLICY IF EXISTS p_sync_nodes_governance_all ON sync_ops.sync_nodes;
CREATE POLICY p_sync_nodes_governance_select ON sync_ops.sync_nodes FOR SELECT TO sync_governance_definer USING (true);
CREATE POLICY p_sync_nodes_governance_insert ON sync_ops.sync_nodes FOR INSERT TO sync_governance_definer WITH CHECK (true);
CREATE POLICY p_sync_nodes_governance_update ON sync_ops.sync_nodes FOR UPDATE TO sync_governance_definer USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS p_node_secrets_governance_select ON sync_ops._internal_node_secrets;
CREATE POLICY p_node_secrets_governance_select ON sync_ops._internal_node_secrets
    FOR SELECT TO sync_governance_definer USING (true);
DROP POLICY IF EXISTS p_node_secrets_governance_update ON sync_ops._internal_node_secrets;
CREATE POLICY p_node_secrets_governance_update ON sync_ops._internal_node_secrets
    FOR UPDATE TO sync_governance_definer USING (true) WITH CHECK (true);

-- 9d. SQL-DRIFT-05B: Outbox/Inbox policies — drop direct INSERT for sync_agent_db; split FOR ALL system_job policies
DROP POLICY IF EXISTS p_sync_outbox_agent_insert ON sync_ops.sync_outbox_events;
DROP POLICY IF EXISTS p_sync_outbox_agent_update ON sync_ops.sync_outbox_events;
CREATE POLICY p_sync_outbox_agent_update ON sync_ops.sync_outbox_events
    FOR UPDATE TO sync_agent_db
    USING (
        workspace_id = sync_ops.verified_sync_workspace_id()
        AND primary_epoch = sync_ops.verified_sync_epoch()
        AND status <> 'DISPATCHED'
    )
    WITH CHECK (
        workspace_id = sync_ops.verified_sync_workspace_id()
        AND primary_epoch = sync_ops.verified_sync_epoch()
    );

DROP POLICY IF EXISTS p_sync_inbox_agent_update ON sync_ops.sync_inbox_receipts;
CREATE POLICY p_sync_inbox_agent_update ON sync_ops.sync_inbox_receipts
    FOR UPDATE TO sync_agent_db
    USING (
        workspace_id = sync_ops.verified_sync_workspace_id()
        AND node_id = sync_ops.verified_sync_node_id()
        AND primary_epoch = sync_ops.verified_sync_epoch()
        AND receipt_status <> 'APPLIED'
    )
    WITH CHECK (
        workspace_id = sync_ops.verified_sync_workspace_id()
        AND node_id = sync_ops.verified_sync_node_id()
        AND primary_epoch = sync_ops.verified_sync_epoch()
    );

DROP POLICY IF EXISTS p_sysjob_outbox_dispatch ON sync_ops.sync_outbox_events;
CREATE POLICY p_sysjob_outbox_select ON sync_ops.sync_outbox_events
    FOR SELECT TO app_runtime USING (workspace_id = app_security.verify_system_job('SYNC_OUTBOX_DISPATCH'));
CREATE POLICY p_sysjob_outbox_insert ON sync_ops.sync_outbox_events
    FOR INSERT TO app_runtime WITH CHECK (workspace_id = app_security.verify_system_job('SYNC_OUTBOX_DISPATCH'));
CREATE POLICY p_sysjob_outbox_update ON sync_ops.sync_outbox_events
    FOR UPDATE TO app_runtime
    USING (workspace_id = app_security.verify_system_job('SYNC_OUTBOX_DISPATCH'))
    WITH CHECK (workspace_id = app_security.verify_system_job('SYNC_OUTBOX_DISPATCH'));

DROP POLICY IF EXISTS p_sysjob_inbox_apply ON sync_ops.sync_inbox_receipts;
CREATE POLICY p_sysjob_inbox_select ON sync_ops.sync_inbox_receipts
    FOR SELECT TO app_runtime USING (workspace_id = app_security.verify_system_job('SYNC_INBOX_APPLY'));
CREATE POLICY p_sysjob_inbox_insert ON sync_ops.sync_inbox_receipts
    FOR INSERT TO app_runtime WITH CHECK (workspace_id = app_security.verify_system_job('SYNC_INBOX_APPLY'));
CREATE POLICY p_sysjob_inbox_update ON sync_ops.sync_inbox_receipts
    FOR UPDATE TO app_runtime
    USING (workspace_id = app_security.verify_system_job('SYNC_INBOX_APPLY'))
    WITH CHECK (workspace_id = app_security.verify_system_job('SYNC_INBOX_APPLY'));

DROP POLICY IF EXISTS p_sysjob_backup_orch ON backup_ops.backup_jobs;
CREATE POLICY p_sysjob_backup_select ON backup_ops.backup_jobs
    FOR SELECT TO app_runtime USING (workspace_id = app_security.verify_system_job('BACKUP_ORCHESTRATION'));
CREATE POLICY p_sysjob_backup_insert ON backup_ops.backup_jobs
    FOR INSERT TO app_runtime WITH CHECK (workspace_id = app_security.verify_system_job('BACKUP_ORCHESTRATION'));
CREATE POLICY p_sysjob_backup_update ON backup_ops.backup_jobs
    FOR UPDATE TO app_runtime
    USING (workspace_id = app_security.verify_system_job('BACKUP_ORCHESTRATION'))
    WITH CHECK (workspace_id = app_security.verify_system_job('BACKUP_ORCHESTRATION'));

-- 9e. SQL-DRIFT-04B: core.workspace_memberships — split FOR ALL, NO DELETE policy, fail-closed auditor check
DROP POLICY IF EXISTS p_wm_runtime_all ON core.workspace_memberships;
CREATE POLICY p_wm_runtime_select ON core.workspace_memberships
    FOR SELECT TO app_runtime USING (workspace_id = app_security.verify_user_seal_workspace());
CREATE POLICY p_wm_runtime_insert ON core.workspace_memberships
    FOR INSERT TO app_runtime
    WITH CHECK (workspace_id = app_security.verify_user_seal_workspace() AND app_security.verified_is_auditor() IS FALSE);
CREATE POLICY p_wm_runtime_update ON core.workspace_memberships
    FOR UPDATE TO app_runtime
    USING (workspace_id = app_security.verify_user_seal_workspace() AND app_security.verified_is_auditor() IS FALSE)
    WITH CHECK (workspace_id = app_security.verify_user_seal_workspace() AND app_security.verified_is_auditor() IS FALSE);

-- 9f. SQL-DRIFT-04C: core.user_sessions — strictly Function-Only for app_runtime
DROP POLICY IF EXISTS p_sessions_runtime_select ON core.user_sessions;
DROP POLICY IF EXISTS p_sysjob_session_cleanup ON core.user_sessions;

-- 9g. SQL-DRIFT-07B2: core.resource_access_logs — split FOR ALL, single Definer DELETE path
DROP POLICY IF EXISTS p_ral_runtime_all ON core.resource_access_logs;
DROP POLICY IF EXISTS p_sysjob_retention_purge ON core.resource_access_logs;
CREATE POLICY p_ral_runtime_select ON core.resource_access_logs
    FOR SELECT TO app_runtime
    USING (
        workspace_id = app_security.verify_user_seal_workspace()
        AND (company_id IS NULL OR app_security.verified_company_id() IS NULL OR company_id = app_security.verified_company_id())
    );
CREATE POLICY p_ral_runtime_insert ON core.resource_access_logs
    FOR INSERT TO app_runtime
    WITH CHECK (
        workspace_id = app_security.verify_user_seal_workspace()
        AND (company_id IS NULL OR company_id = app_security.verified_company_id())
        AND app_security.verified_is_auditor() IS FALSE
    );
CREATE POLICY p_ral_definer_select ON core.resource_access_logs
    FOR SELECT TO app_security_definer
    USING (workspace_id = app_security.verify_system_job('RETENTION_PURGE'));
CREATE POLICY p_ral_definer_delete ON core.resource_access_logs
    FOR DELETE TO app_security_definer
    USING (workspace_id = app_security.verify_system_job('RETENTION_PURGE'));

-- 9h. SQL-DRIFT-04E1: Cross-workspace scoped core.role_permissions + pii.view_raw gate on core.party_pii_profiles
DROP POLICY IF EXISTS p_role_perms_runtime_select ON core.role_permissions;
CREATE POLICY p_role_perms_runtime_select ON core.role_permissions
    FOR SELECT TO app_runtime
    USING (
        EXISTS (
            SELECT 1 FROM core.roles r
            WHERE r.id = core.role_permissions.role_id
              AND (r.workspace_id = app_security.verify_user_seal_workspace()
                   OR (r.workspace_id IS NULL AND app_security.verify_user_seal_workspace() IS NOT NULL))
        )
    );

-- Definer helper SELECT policies for app_security.user_has_permission()
DROP POLICY IF EXISTS p_wm_definer_select ON core.workspace_memberships;
CREATE POLICY p_wm_definer_select ON core.workspace_memberships FOR SELECT TO app_security_definer USING (true);
DROP POLICY IF EXISTS p_roles_definer_select ON core.roles;
CREATE POLICY p_roles_definer_select ON core.roles FOR SELECT TO app_security_definer USING (true);
DROP POLICY IF EXISTS p_role_perms_definer_select ON core.role_permissions;
CREATE POLICY p_role_perms_definer_select ON core.role_permissions FOR SELECT TO app_security_definer USING (true);
DROP POLICY IF EXISTS p_perms_definer_select ON core.permissions;
CREATE POLICY p_perms_definer_select ON core.permissions FOR SELECT TO app_security_definer USING (true);

DROP POLICY IF EXISTS p_runtime_select ON core.party_pii_profiles;
CREATE POLICY p_runtime_select ON core.party_pii_profiles
    FOR SELECT TO app_runtime
    USING (
        workspace_id = app_security.verify_user_seal_workspace()
        AND company_id = app_security.verified_company_id()
        AND app_security.user_has_permission('pii.view_raw')
    );

-- 9i. SQL-DRIFT-03B1: Tighten p_runtime_write / p_runtime_update on all Class C/C-FY runtime tables to use verified_is_auditor() IS FALSE
--     AND SQL-DRIFT-04D1: DROP p_runtime_delete on the exact 40 unique non-04D2 tables!
DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'core.company_memberships',
        'core.approval_policies',
        'core.approval_requests',
        'core.audit_access_grants',
        'core.engagement_projects',
        'core.practice_tasks',
        'core.task_comments',
        'core.statutory_deadlines',
        'core.document_folders',
        'core.documents',
        'core.document_versions',
        'core.document_links',
        'core.staging_items',
        'core.staging_item_events',
        'core.fiscal_years',
        'core.fiscal_periods',
        'core.period_lock_history',
        'core.account_groups',
        'core.accounts',
        'core.account_dimension_rules',
        'core.analytical_dimensions',
        'core.parties',
        'core.party_pii_profiles',
        'core.party_bank_accounts',
        'core.bank_accounts',
        'core.cashboxes',
        'core.cashbox_custodian_history',
        'core.cost_centers',
        'core.projects',
        'core.contracts',
        'core.inventory_items',
        'core.voucher_templates',
        'core.voucher_template_lines',
        'core.recurring_voucher_schedules',
        'core.journal_number_counters',
        'core.journal_reconciliation_groups',
        'core.journal_reconciliation_allocations',
        'core.financial_statement_templates',
        'core.financial_statement_template_versions',
        'core.financial_statement_lines',
        'core.cashflow_statement_templates',
        'core.cashflow_statement_template_versions',
        'core.exchange_rates',
        'core.tax_rules',
        'core.moadian_invoice_items',
        'core.tax_returns',
        'core.closing_run_steps',
        'core.report_runs',
        'core.report_run_lines'
    ]
    LOOP
        EXECUTE format('DROP POLICY IF EXISTS p_runtime_write ON %s', tbl);
        EXECUTE format(
            'CREATE POLICY p_runtime_write ON %s FOR INSERT TO app_runtime WITH CHECK (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id() AND app_security.verified_is_auditor() IS FALSE)',
            tbl
        );
        EXECUTE format('DROP POLICY IF EXISTS p_runtime_update ON %s', tbl);
        EXECUTE format(
            'CREATE POLICY p_runtime_update ON %s FOR UPDATE TO app_runtime USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id() AND app_security.verified_is_auditor() IS FALSE) WITH CHECK (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id() AND app_security.verified_is_auditor() IS FALSE)',
            tbl
        );
    END LOOP;

    -- SQL-DRIFT-04D1: EXACTLY 40 unique tables matching official AH-DB-DRIFT-REGISTER-0.1
    -- Excludes exact 9 DESIGN-PENDING tables of SQL-DRIFT-04D2:
    --   core.engagement_projects, core.practice_tasks, core.task_comments, core.statutory_deadlines,
    --   core.document_folders, core.documents, core.document_links, core.staging_items, core.voucher_template_lines
    FOREACH tbl IN ARRAY ARRAY[
        -- P0.5 children (2)
        'core.moadian_invoice_items',
        'core.closing_run_steps',
        -- Calendar / lock / counters / reconciliation (6)
        'core.fiscal_years',
        'core.fiscal_periods',
        'core.period_lock_history',
        'core.journal_number_counters',
        'core.journal_reconciliation_groups',
        'core.journal_reconciliation_allocations',
        -- Financial statements / tax / FX / reports / templates (12)
        'core.financial_statement_templates',
        'core.financial_statement_template_versions',
        'core.financial_statement_lines',
        'core.cashflow_statement_templates',
        'core.cashflow_statement_template_versions',
        'core.exchange_rates',
        'core.tax_rules',
        'core.tax_returns',
        'core.report_runs',
        'core.report_run_lines',
        'core.voucher_templates',
        'core.recurring_voucher_schedules',
        -- COA / dimensions / parties / cashboxes (14)
        'core.account_groups',
        'core.accounts',
        'core.account_dimension_rules',
        'core.analytical_dimensions',
        'core.parties',
        'core.party_pii_profiles',
        'core.party_bank_accounts',
        'core.bank_accounts',
        'core.cashboxes',
        'core.cashbox_custodian_history',
        'core.cost_centers',
        'core.projects',
        'core.contracts',
        'core.inventory_items',
        -- Governance / approvals / audit grants / events / document versions (6)
        'core.company_memberships',
        'core.approval_policies',
        'core.approval_requests',
        'core.audit_access_grants',
        'core.staging_item_events',
        'core.document_versions'
    ]
    LOOP
        EXECUTE format('DROP POLICY IF EXISTS p_runtime_delete ON %s', tbl);
    END LOOP;
END
$$;
