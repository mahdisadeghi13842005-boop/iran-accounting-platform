-- LocalCore Migration V0010: Security functions, AH-CANON-V1, Option-A 51-char mTLS,
-- ADR-DB-002 source tx lock protocol, P0.1..P0.6 & P1.1..P1.7 triggers, and RLS on all 83+6 tables.
-- Zero top-level transaction control statements.

-- =========================================================
-- 1. INTERNAL HELPERS & AH-CANON-V1 ENCODER (app_security)
-- =========================================================

CREATE OR REPLACE FUNCTION app_security.current_virtualxid()
RETURNS text
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
    SELECT l.virtualtransaction
    FROM pg_catalog.pg_locks l
    WHERE l.pid = pg_catalog.pg_backend_pid()
      AND l.locktype = 'virtualxid'
      AND l.granted
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION app_security.workspace_lock_key(p_workspace_id uuid)
RETURNS integer
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
    SELECT ((('x' || pg_catalog.substr(pg_catalog.md5(p_workspace_id::text), 1, 8))::bit(32)::integer) & 2147483647);
$$;

CREATE OR REPLACE FUNCTION app_security.uint32_be(p_val bigint)
RETURNS bytea
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
BEGIN
    IF p_val IS NULL OR p_val < 0 OR p_val > 4294967295 THEN
        RAISE EXCEPTION 'AH_CANON_OID_OUT_OF_RANGE: %', p_val USING ERRCODE = '22003';
    END IF;
    RETURN pg_catalog.decode(pg_catalog.lpad(pg_catalog.to_hex(p_val), 8, '0'), 'hex');
END;
$$;

CREATE OR REPLACE FUNCTION app_security.int64_be(p_val bigint)
RETURNS bytea
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    v_hex text;
BEGIN
    IF p_val IS NULL THEN
        RAISE EXCEPTION 'AH_CANON_NULL_INT64' USING ERRCODE = '22004';
    END IF;
    v_hex := pg_catalog.to_hex(p_val);
    IF pg_catalog.length(v_hex) < 16 THEN
        v_hex := pg_catalog.lpad(v_hex, 16, '0');
    END IF;
    RETURN pg_catalog.decode(v_hex, 'hex');
END;
$$;

CREATE OR REPLACE FUNCTION app_security.canon_field_bytes(p_bytes bytea)
RETURNS bytea
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    v_len integer;
BEGIN
    IF p_bytes IS NULL THEN
        RETURN '\xffffffff'::bytea;
    END IF;
    v_len := pg_catalog.octet_length(p_bytes);
    IF v_len > 4096 THEN
        RAISE EXCEPTION 'AH_CANON_LENGTH_OVERFLOW: field length % exceeds 4096', v_len USING ERRCODE = '22001';
    END IF;
    RETURN app_security.uint32_be(v_len::bigint) || p_bytes;
END;
$$;

CREATE OR REPLACE FUNCTION app_security.canon_field_text(p_text text)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, app_security
AS $$
    SELECT CASE
        WHEN p_text IS NULL THEN '\xffffffff'::bytea
        ELSE app_security.canon_field_bytes(pg_catalog.convert_to(p_text, 'UTF8'))
    END;
$$;

CREATE OR REPLACE FUNCTION app_security.canon_field_uuid(p_uuid uuid)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, app_security
AS $$
    SELECT CASE
        WHEN p_uuid IS NULL THEN '\xffffffff'::bytea
        ELSE app_security.canon_field_bytes(pg_catalog.convert_to(pg_catalog.lower(p_uuid::text), 'UTF8'))
    END;
$$;

CREATE OR REPLACE FUNCTION app_security.canon_field_timestamptz(p_ts timestamptz)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, app_security
AS $$
    SELECT CASE
        WHEN p_ts IS NULL THEN '\xffffffff'::bytea
        ELSE app_security.canon_field_bytes(
            pg_catalog.convert_to(
                pg_catalog.to_char(p_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                'UTF8'
            )
        )
    END;
$$;

CREATE OR REPLACE FUNCTION app_security.canon_field_oid_uint32(p_oid bigint)
RETURNS bytea
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, app_security
AS $$
BEGIN
    IF p_oid IS NULL THEN
        RETURN '\xffffffff'::bytea;
    END IF;
    IF p_oid < 1 OR p_oid > 4294967295 THEN
        RAISE EXCEPTION 'AH_CANON_OID_OUT_OF_RANGE: %', p_oid USING ERRCODE = '22003';
    END IF;
    RETURN app_security.canon_field_bytes(app_security.uint32_be(p_oid));
END;
$$;

CREATE OR REPLACE FUNCTION app_security.canon_field_int64(p_val bigint)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, app_security
AS $$
    SELECT CASE
        WHEN p_val IS NULL THEN '\xffffffff'::bytea
        ELSE app_security.canon_field_bytes(app_security.int64_be(p_val))
    END;
$$;

CREATE OR REPLACE FUNCTION app_security.normalize_cert_serial(p_serial text)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
BEGIN
    IF p_serial IS NULL OR p_serial !~ '^[0-9A-Fa-f]{16,40}$' THEN
        RAISE EXCEPTION 'AH_INVALID_CERT_SERIAL_FORMAT' USING ERRCODE = '22023';
    END IF;
    RETURN pg_catalog.upper(p_serial);
END;
$$;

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

CREATE OR REPLACE FUNCTION app_security.secure_bytea_equals(p_a bytea, p_b bytea)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, extensions
AS $$
DECLARE
    v_key bytea;
    v_ha bytea;
    v_hb bytea;
    v_diff integer := 0;
    i integer;
BEGIN
    IF p_a IS NULL OR p_b IS NULL THEN
        RETURN false;
    END IF;
    IF pg_catalog.octet_length(p_a) <> 32 OR pg_catalog.octet_length(p_b) <> 32 THEN
        RETURN false;
    END IF;
    v_key := extensions.gen_random_bytes(32);
    v_ha := extensions.hmac(p_a, v_key, 'sha256');
    v_hb := extensions.hmac(p_b, v_key, 'sha256');
    FOR i IN 0..31 LOOP
        v_diff := v_diff | (pg_catalog.get_byte(v_ha, i) # pg_catalog.get_byte(v_hb, i));
    END LOOP;
    RETURN v_diff = 0;
END;
$$;

-- =========================================================
-- 2. TIMEOUT POLICY & CONTEXT SEALS
-- =========================================================

CREATE OR REPLACE FUNCTION app_security.parse_interval_ms(p_setting text)
RETURNS bigint
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    v_raw text;
    v_val numeric;
BEGIN
    v_raw := pg_catalog.current_setting(p_setting, true);
    IF v_raw IS NULL OR v_raw = '' OR v_raw = '0' THEN
        RETURN 0;
    END IF;
    IF v_raw ~ '^[0-9]+ms$' THEN
        RETURN pg_catalog.replace(v_raw, 'ms', '')::bigint;
    ELSIF v_raw ~ '^[0-9]+s$' THEN
        RETURN pg_catalog.replace(v_raw, 's', '')::bigint * 1000;
    ELSIF v_raw ~ '^[0-9]+min$' THEN
        RETURN pg_catalog.replace(v_raw, 'min', '')::bigint * 60000;
    ELSIF v_raw ~ '^[0-9]+h$' THEN
        RETURN pg_catalog.replace(v_raw, 'h', '')::bigint * 3600000;
    ELSIF v_raw ~ '^[0-9]+$' THEN
        RETURN v_raw::bigint;
    ELSE
        v_val := EXTRACT(EPOCH FROM v_raw::interval) * 1000;
        RETURN v_val::bigint;
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION app_security.assert_timeout_policy()
RETURNS void
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, app_security
AS $$
DECLARE
    v_tx_ms bigint;
    v_stmt_ms bigint;
    v_idle_ms bigint;
    v_lock_ms bigint;
BEGIN
    v_tx_ms := app_security.parse_interval_ms('transaction_timeout');
    v_stmt_ms := app_security.parse_interval_ms('statement_timeout');
    v_idle_ms := app_security.parse_interval_ms('idle_in_transaction_session_timeout');
    v_lock_ms := app_security.parse_interval_ms('lock_timeout');

    IF v_tx_ms <= 0 OR v_tx_ms > 90000 THEN
        RAISE EXCEPTION 'AH_TIMEOUT_POLICY_VIOLATION: transaction_timeout=%ms', v_tx_ms USING ERRCODE = '22023';
    END IF;
    IF v_stmt_ms <= 0 OR v_stmt_ms > 20000 THEN
        RAISE EXCEPTION 'AH_TIMEOUT_POLICY_VIOLATION: statement_timeout=%ms', v_stmt_ms USING ERRCODE = '22023';
    END IF;
    IF v_idle_ms <= 0 OR v_idle_ms > 15000 THEN
        RAISE EXCEPTION 'AH_TIMEOUT_POLICY_VIOLATION: idle_in_transaction_session_timeout=%ms', v_idle_ms USING ERRCODE = '22023';
    END IF;
    IF v_lock_ms <= 0 OR v_lock_ms > 5000 THEN
        RAISE EXCEPTION 'AH_TIMEOUT_POLICY_VIOLATION: lock_timeout=%ms', v_lock_ms USING ERRCODE = '22023';
    END IF;
END;
$$;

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
SET search_path = pg_catalog, extensions, app_security, core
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
SET search_path = pg_catalog, extensions, app_security, core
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
    v_ws := pg_catalog.current_setting('app.workspace_id', true);
    v_uid := pg_catalog.current_setting('app.user_id', true);
    v_sid := pg_catalog.current_setting('app.session_id', true);
    v_cid := NULLIF(pg_catalog.current_setting('app.company_id', true), '');
    v_role := pg_catalog.current_setting('app.role_code', true);
    v_aud := pg_catalog.current_setting('app.is_auditor', true);
    v_kid := pg_catalog.current_setting('app.seal_key_id', true);
    v_iat_str := pg_catalog.current_setting('app.seal_issued_at', true);
    v_ttl_str := pg_catalog.current_setting('app.seal_ttl_seconds', true);
    v_vxid := pg_catalog.current_setting('app.seal_vxid', true);
    v_mac_hex := pg_catalog.current_setting('app.seal_mac', true);

    IF v_ws IS NULL OR v_ws = '' OR v_kid IS NULL OR v_kid = '' OR v_mac_hex IS NULL OR v_mac_hex = '' THEN
        RETURN NULL;
    END IF;
    IF v_vxid IS DISTINCT FROM app_security.current_virtualxid() THEN
        RETURN NULL;
    END IF;
    v_iat := v_iat_str::timestamptz;
    v_ttl := v_ttl_str::integer;
    v_now := pg_catalog.clock_timestamp();
    IF v_ttl <= 0 OR v_iat + pg_catalog.make_interval(secs => v_ttl) <= v_now THEN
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

CREATE OR REPLACE FUNCTION app_security.verified_company_id()
RETURNS uuid
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, app_security
AS $$
    SELECT CASE
        WHEN app_security.verify_user_seal_workspace() IS NULL THEN NULL
        ELSE NULLIF(pg_catalog.current_setting('app.company_id', true), '')::uuid
    END;
$$;

CREATE OR REPLACE FUNCTION app_security.verified_user_id()
RETURNS uuid
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, app_security
AS $$
    SELECT CASE
        WHEN app_security.verify_user_seal_workspace() IS NULL THEN NULL
        ELSE NULLIF(pg_catalog.current_setting('app.user_id', true), '')::uuid
    END;
$$;

CREATE OR REPLACE FUNCTION app_security.assert_live_session_and_authz(p_required_company_id uuid DEFAULT NULL)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, app_security, core
AS $$
DECLARE
    v_ws uuid;
    v_uid uuid;
    v_sid uuid;
    v_cid uuid;
    v_is_aud boolean;
    v_sess_status text;
    v_sess_exp timestamptz;
    v_now timestamptz;
    v_has_membership boolean;
    v_has_audit_grant boolean;
    v_ws_status text;
    v_comp_status text;
BEGIN
    IF pg_catalog.current_setting('transaction_isolation', true) <> 'read committed' THEN
        RAISE EXCEPTION 'AH_INVALID_ISOLATION_LEVEL: must be read committed' USING ERRCODE = '25001';
    END IF;
    PERFORM app_security.assert_timeout_policy();

    v_ws := app_security.verify_user_seal_workspace();
    IF v_ws IS NULL THEN
        RAISE EXCEPTION 'AH_CONTEXT_SEAL_INVALID' USING ERRCODE = '28000';
    END IF;

    v_uid := pg_catalog.current_setting('app.user_id', true)::uuid;
    v_sid := pg_catalog.current_setting('app.session_id', true)::uuid;
    v_cid := COALESCE(p_required_company_id, NULLIF(pg_catalog.current_setting('app.company_id', true), '')::uuid);
    v_is_aud := pg_catalog.current_setting('app.is_auditor', true) = 'true';

    -- Advisory lock key 4302 serializes live session validation against revocation
    PERFORM pg_catalog.pg_advisory_xact_lock_shared(4302, app_security.workspace_lock_key(v_sid));

    v_now := pg_catalog.clock_timestamp();

    SELECT w.status INTO v_ws_status FROM core.workspaces w WHERE w.id = v_ws;
    IF v_ws_status IS DISTINCT FROM 'ACTIVE' THEN
        RAISE EXCEPTION 'AH_WORKSPACE_SUSPENDED' USING ERRCODE = '42501';
    END IF;

    SELECT s.status, s.expires_at INTO v_sess_status, v_sess_exp
    FROM core.user_sessions s
    WHERE s.id = v_sid AND s.workspace_id = v_ws AND s.user_id = v_uid;

    IF v_sess_status IS DISTINCT FROM 'ACTIVE' THEN
        RAISE EXCEPTION 'AH_SESSION_REVOKED' USING ERRCODE = '28000';
    END IF;
    IF v_sess_exp <= v_now THEN
        RAISE EXCEPTION 'AH_SESSION_EXPIRED' USING ERRCODE = '28000';
    END IF;
    IF v_sess_exp < v_now + interval '20 seconds' THEN
        RAISE EXCEPTION 'AH_SESSION_HEADROOM_INSUFFICIENT' USING ERRCODE = '28000';
    END IF;

    IF v_cid IS NOT NULL THEN
        SELECT c.status INTO v_comp_status
        FROM core.companies c
        WHERE c.id = v_cid AND c.workspace_id = v_ws;
        IF v_comp_status IS DISTINCT FROM 'ACTIVE' THEN
            RAISE EXCEPTION 'AH_COMPANY_NOT_ACCESSIBLE' USING ERRCODE = '42501';
        END IF;

        IF v_is_aud THEN
            SELECT EXISTS (
                SELECT 1 FROM core.audit_access_grants g
                WHERE g.workspace_id = v_ws
                  AND g.company_id = v_cid
                  AND g.auditor_user_id = v_uid
                  AND NOT g.is_revoked
                  AND g.expires_at > v_now
            ) INTO v_has_audit_grant;
            IF NOT v_has_audit_grant THEN
                RAISE EXCEPTION 'AH_AUDIT_GRANT_INVALID' USING ERRCODE = '42501';
            END IF;
        ELSE
            SELECT EXISTS (
                SELECT 1 FROM core.company_memberships m
                WHERE m.workspace_id = v_ws
                  AND m.company_id = v_cid
                  AND m.user_id = v_uid
                  AND m.is_active
            ) INTO v_has_membership;
            IF NOT v_has_membership THEN
                RAISE EXCEPTION 'AH_COMPANY_MEMBERSHIP_REQUIRED' USING ERRCODE = '42501';
            END IF;
        END IF;
    END IF;

    RETURN true;
END;
$$;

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
SET search_path = pg_catalog, extensions, app_security, core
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

CREATE OR REPLACE FUNCTION app_security.verify_system_job(p_expected_job_type text)
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, app_security, core
AS $$
DECLARE
    v_mode text;
    v_jt text;
    v_ws text;
    v_cid text;
    v_kid text;
    v_iat_str text;
    v_ttl_str text;
    v_vxid text;
    v_mac_hex text;
    v_secret bytea;
    v_iat timestamptz;
    v_ttl integer;
    v_msg bytea;
    v_expected bytea;
BEGIN
    v_mode := pg_catalog.current_setting('app.ctx_mode', true);
    IF v_mode IS DISTINCT FROM 'SYSTEM_JOB' THEN
        RETURN NULL;
    END IF;
    v_jt := pg_catalog.current_setting('app.job_type', true);
    IF v_jt IS DISTINCT FROM p_expected_job_type THEN
        RETURN NULL;
    END IF;
    v_ws := NULLIF(pg_catalog.current_setting('app.workspace_id', true), '');
    v_cid := NULLIF(pg_catalog.current_setting('app.company_id', true), '');
    v_kid := pg_catalog.current_setting('app.seal_key_id', true);
    v_iat_str := pg_catalog.current_setting('app.seal_issued_at', true);
    v_ttl_str := pg_catalog.current_setting('app.seal_ttl_seconds', true);
    v_vxid := pg_catalog.current_setting('app.seal_vxid', true);
    v_mac_hex := pg_catalog.current_setting('app.seal_mac', true);

    IF v_kid IS NULL OR v_mac_hex IS NULL OR v_vxid IS DISTINCT FROM app_security.current_virtualxid() THEN
        RETURN NULL;
    END IF;
    v_iat := v_iat_str::timestamptz;
    v_ttl := v_ttl_str::integer;
    IF v_ttl <= 0 OR v_iat + pg_catalog.make_interval(secs => v_ttl) <= pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;

    SELECT k.key_secret INTO v_secret
    FROM core._internal_system_job_keys k
    WHERE k.key_id = v_kid
      AND k.allowed_job_type = p_expected_job_type
      AND k.status IN ('ACTIVE', 'VERIFY_ONLY');
    IF v_secret IS NULL THEN
        RETURN NULL;
    END IF;

    v_msg := app_security.build_canon_v1('SYS_JOB_SEAL', ARRAY[
        app_security.canon_field_text(v_jt),
        app_security.canon_field_uuid(v_ws::uuid),
        app_security.canon_field_uuid(v_cid::uuid),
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

-- =========================================================
-- 3. ADR-DB-002 & P0.5 SOURCE TRANSACTION LOCK PROTOCOL (4303)
-- =========================================================

CREATE OR REPLACE FUNCTION core.source_tx_lock_keys(
    p_company_id uuid,
    p_source_domain text,
    p_source_entity_id uuid
)
RETURNS integer[]
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
    SELECT ARRAY[
        4303,
        ((('x' || pg_catalog.substr(pg_catalog.md5(p_company_id::text || '|' || p_source_domain || '|' || p_source_entity_id::text), 1, 8))::bit(32)::integer) & 2147483647)
    ];
$$;

CREATE OR REPLACE FUNCTION core.compute_source_payload_sha256(p_payload text)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
    SELECT pg_catalog.sha256(pg_catalog.convert_to(COALESCE(p_payload, ''), 'UTF8'));
$$;

CREATE OR REPLACE FUNCTION app_security.acquire_and_seal_source_tx_lock(
    p_lock_keys integer[][],
    p_key_id text DEFAULT 'source-lock-v1'
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, app_security, core
AS $$
DECLARE
    v_n integer;
    v_i integer;
    v_pairs text[] := '{}'::text[];
    v_sorted text[];
    v_canon text;
    v_existing_keys text;
    v_existing_vxid text;
    v_existing_mac text;
    v_cur_vxid text;
    v_secret bytea;
    v_msg bytea;
    v_mac bytea;
    v_k1 integer;
    v_k2 integer;
    v_bad_lock text;
    v_pair text;
    v_all_subset boolean := true;
BEGIN
    IF p_lock_keys IS NULL OR pg_catalog.array_length(p_lock_keys, 1) IS NULL OR pg_catalog.array_length(p_lock_keys, 1) = 0 THEN
        RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_KEYS_EMPTY' USING ERRCODE = '22023';
    END IF;

    v_n := pg_catalog.array_length(p_lock_keys, 1);
    FOR v_i IN 1..v_n LOOP
        v_k1 := p_lock_keys[v_i][1];
        v_k2 := p_lock_keys[v_i][2];
        IF v_k1 IS NULL OR v_k2 IS NULL OR v_k1 <> 4303 THEN
            RAISE EXCEPTION 'AH_INVALID_SOURCE_TX_LOCK_KEY' USING ERRCODE = '22023';
        END IF;
        v_pairs := v_pairs || (v_k1::text || ':' || v_k2::text);
    END LOOP;

    SELECT pg_catalog.array_agg(DISTINCT p ORDER BY p ASC)
    INTO v_sorted
    FROM pg_catalog.unnest(v_pairs) AS p;

    v_canon := pg_catalog.array_to_string(v_sorted, ',');
    v_cur_vxid := app_security.current_virtualxid();

    -- Load TX_SEAL_SOURCE_LOCK key (read-only at runtime)
    SELECT k.key_secret INTO v_secret
    FROM core._internal_tx_seal_keys k
    WHERE k.key_id = p_key_id
      AND k.key_domain = 'TX_SEAL_SOURCE_LOCK'
      AND k.status = 'ACTIVE';
    IF v_secret IS NULL THEN
        RAISE EXCEPTION 'AH_SOURCE_LOCK_KEY_NOT_ACTIVE' USING ERRCODE = '28000';
    END IF;

    -- Check if already sealed in this virtualxid
    v_existing_keys := NULLIF(pg_catalog.current_setting('ah_sl.keys', true), '');
    v_existing_vxid := NULLIF(pg_catalog.current_setting('ah_sl.vxid', true), '');
    v_existing_mac := NULLIF(pg_catalog.current_setting('ah_sl.mac', true), '');

    IF v_existing_keys IS NOT NULL AND v_existing_vxid = v_cur_vxid AND v_existing_mac IS NOT NULL THEN
        -- Verify existing seal authenticity first
        v_msg := app_security.build_canon_v1('TX_SEAL_SOURCE_LOCK', ARRAY[
            app_security.canon_field_text(v_existing_keys),
            app_security.canon_field_text(v_existing_vxid),
            app_security.canon_field_text(p_key_id)
        ]);
        IF NOT app_security.secure_bytea_equals(pg_catalog.decode(v_existing_mac, 'hex'), extensions.hmac(v_msg, v_secret, 'sha256')) THEN
            RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SEAL_TAMPERED' USING ERRCODE = '42501';
        END IF;

        -- Idempotent re-entry ONLY if every requested key is already in sealed set
        FOREACH v_pair IN ARRAY v_sorted LOOP
            IF NOT (v_pair = ANY(pg_catalog.string_to_array(v_existing_keys, ','))) THEN
                v_all_subset := false;
                EXIT;
            END IF;
        END LOOP;

        IF NOT v_all_subset THEN
            RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SET_ALREADY_SEALED: cannot add new lock keys after seal'
                USING ERRCODE = '55P03';
        END IF;

        RETURN;
    END IF;

    -- Pre-existing lock audit (P05-CONC-05): closed allowlist only!
    -- Allowed: AccessShareLock on relations (excluding no row/table write locks),
    --          advisory locks strictly in classid 4301/4302,
    --          or locks strictly on the 2 nonce tables (NOT _internal_tx_seal_keys!).
    SELECT l.locktype || ':' || l.mode || ':' || COALESCE(c.relname, l.classid::text)
    INTO v_bad_lock
    FROM pg_catalog.pg_locks l
    LEFT JOIN pg_catalog.pg_class c ON c.oid = l.relation
    LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE l.pid = pg_catalog.pg_backend_pid()
      AND l.granted
      AND (
          (l.locktype = 'relation'
           AND l.mode <> 'AccessShareLock'
           AND NOT (COALESCE(n.nspname || '.' || c.relname, '') IN ('core._internal_used_nonces', 'sync_ops._internal_sync_used_nonces')))
          OR (l.locktype IN ('transactionid', 'tuple'))
          OR (l.locktype = 'advisory' AND l.classid NOT IN (4301::oid, 4302::oid))
      )
    LIMIT 1;

    IF v_bad_lock IS NOT NULL THEN
        RAISE EXCEPTION 'AH_PREEXISTING_LOCK_VIOLATION: %', v_bad_lock
            USING ERRCODE = '55P03';
    END IF;

    -- Acquire all advisory locks in strictly ascending (classid, objid) order
    FOR v_k1, v_k2 IN
        SELECT (pg_catalog.split_part(p, ':', 1))::integer, (pg_catalog.split_part(p, ':', 2))::integer
        FROM pg_catalog.unnest(v_sorted) AS p
        ORDER BY (pg_catalog.split_part(p, ':', 1))::integer ASC, (pg_catalog.split_part(p, ':', 2))::integer ASC
    LOOP
        PERFORM pg_catalog.pg_advisory_xact_lock(v_k1, v_k2);
    END LOOP;

    v_msg := app_security.build_canon_v1('TX_SEAL_SOURCE_LOCK', ARRAY[
        app_security.canon_field_text(v_canon),
        app_security.canon_field_text(v_cur_vxid),
        app_security.canon_field_text(p_key_id)
    ]);
    v_mac := extensions.hmac(v_msg, v_secret, 'sha256');

    PERFORM pg_catalog.set_config('ah_sl.keys', v_canon, true);
    PERFORM pg_catalog.set_config('ah_sl.key_id', p_key_id, true);
    PERFORM pg_catalog.set_config('ah_sl.vxid', v_cur_vxid, true);
    PERFORM pg_catalog.set_config('ah_sl.mac', pg_catalog.encode(v_mac, 'hex'), true);
END;
$$;

CREATE OR REPLACE FUNCTION app_security.verify_source_tx_lock_seal(
    p_classid integer,
    p_objid integer
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, app_security, core
AS $$
DECLARE
    v_keys text;
    v_kid text;
    v_vxid text;
    v_mac_hex text;
    v_secret bytea;
    v_msg bytea;
    v_expected bytea;
    v_pair text;
    v_has_lock boolean;
BEGIN
    v_keys := NULLIF(pg_catalog.current_setting('ah_sl.keys', true), '');
    v_kid := NULLIF(pg_catalog.current_setting('ah_sl.key_id', true), '');
    v_vxid := NULLIF(pg_catalog.current_setting('ah_sl.vxid', true), '');
    v_mac_hex := NULLIF(pg_catalog.current_setting('ah_sl.mac', true), '');

    IF v_keys IS NULL OR v_kid IS NULL OR v_mac_hex IS NULL THEN
        RETURN false;
    END IF;
    IF v_vxid IS DISTINCT FROM app_security.current_virtualxid() THEN
        RETURN false;
    END IF;

    v_pair := p_classid::text || ':' || p_objid::text;
    IF NOT (v_pair = ANY(pg_catalog.string_to_array(v_keys, ','))) THEN
        RETURN false;
    END IF;

    SELECT k.key_secret INTO v_secret
    FROM core._internal_tx_seal_keys k
    WHERE k.key_id = v_kid
      AND k.key_domain = 'TX_SEAL_SOURCE_LOCK'
      AND k.status IN ('ACTIVE', 'VERIFY_ONLY');
    IF v_secret IS NULL THEN
        RETURN false;
    END IF;

    v_msg := app_security.build_canon_v1('TX_SEAL_SOURCE_LOCK', ARRAY[
        app_security.canon_field_text(v_keys),
        app_security.canon_field_text(v_vxid),
        app_security.canon_field_text(v_kid)
    ]);
    v_expected := extensions.hmac(v_msg, v_secret, 'sha256');
    IF NOT app_security.secure_bytea_equals(pg_catalog.decode(v_mac_hex, 'hex'), v_expected) THEN
        RETURN false;
    END IF;

    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_locks l
        WHERE l.pid = pg_catalog.pg_backend_pid()
          AND l.locktype = 'advisory'
          AND l.classid = p_classid::oid
          AND l.objid = (p_objid::bigint & 4294967295)::oid
          AND l.mode = 'ExclusiveLock'
          AND l.granted
    ) INTO v_has_lock;

    RETURN v_has_lock;
EXCEPTION WHEN OTHERS THEN
    RETURN false;
END;
$$;

-- Non-blocking guard trigger attached to all 12 P0.5 tables
CREATE OR REPLACE FUNCTION core.guard_source_tx_lock_seal()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, app_security, core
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
    -- Allow superuser fixture seeding during integration test setup
    IF session_user = 'postgres' AND current_user = 'postgres' THEN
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

-- Controlled write gateways owned by core_source_tx_definer (ADR-DB-002)
CREATE OR REPLACE FUNCTION core.gateway_upsert_source_tx_version(
    p_id uuid,
    p_company_id uuid,
    p_fiscal_year_id uuid,
    p_source_domain text,
    p_source_entity_id uuid,
    p_version_no integer,
    p_supersedes_version_id uuid,
    p_payload_json text
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, core, app_security, extensions
AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_uid uuid := app_security.verified_user_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id THEN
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
    p_id uuid,
    p_company_id uuid,
    p_fiscal_year_id uuid,
    p_fiscal_period_id uuid,
    p_entry_number bigint,
    p_entry_date date,
    p_description text,
    p_status text,
    p_entry_kind text,
    p_reversal_of_entry_id uuid,
    p_debit_total numeric(20, 4),
    p_credit_total numeric(20, 4)
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, core, app_security
AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id THEN
        RAISE EXCEPTION 'AH_GATEWAY_AUTHZ_DENIED' USING ERRCODE = '42501';
    END IF;
    v_keys := core.source_tx_lock_keys(p_company_id, 'JOURNAL_ENTRY', p_id);
    IF NOT app_security.verify_source_tx_lock_seal(v_keys[1], v_keys[2]) THEN
        RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SEAL_REQUIRED' USING ERRCODE = '55P03';
    END IF;

    INSERT INTO core.journal_entries (
        id, workspace_id, company_id, fiscal_year_id, fiscal_period_id, entry_number, entry_date,
        description, status, entry_kind, reversal_of_entry_id, debit_total, credit_total,
        posted_at
    ) VALUES (
        p_id, v_ws, p_company_id, p_fiscal_year_id, p_fiscal_period_id, p_entry_number, p_entry_date,
        p_description, p_status, p_entry_kind, p_reversal_of_entry_id, p_debit_total, p_credit_total,
        CASE WHEN p_status = 'POSTED' THEN pg_catalog.clock_timestamp() ELSE NULL END
    );
END;
$$;

CREATE OR REPLACE FUNCTION core.gateway_insert_journal_line(
    p_id uuid,
    p_company_id uuid,
    p_fiscal_year_id uuid,
    p_journal_entry_id uuid,
    p_line_no integer,
    p_account_id uuid,
    p_debit_amount numeric(20, 4),
    p_credit_amount numeric(20, 4),
    p_currency_code text DEFAULT NULL,
    p_exchange_rate numeric(20, 8) DEFAULT NULL,
    p_dimensions_json jsonb DEFAULT '[]'::jsonb
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, core, app_security
AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id THEN
        RAISE EXCEPTION 'AH_GATEWAY_AUTHZ_DENIED' USING ERRCODE = '42501';
    END IF;
    v_keys := core.source_tx_lock_keys(p_company_id, 'JOURNAL_ENTRY', p_journal_entry_id);
    IF NOT app_security.verify_source_tx_lock_seal(v_keys[1], v_keys[2]) THEN
        RAISE EXCEPTION 'AH_SOURCE_TX_LOCK_SEAL_REQUIRED' USING ERRCODE = '55P03';
    END IF;

    INSERT INTO core.journal_lines (
        id, workspace_id, company_id, fiscal_year_id, journal_entry_id, line_no, account_id,
        currency_code, exchange_rate, debit_amount, credit_amount,
        tx_debit_amount, tx_credit_amount, dimensions_json
    ) VALUES (
        p_id, v_ws, p_company_id, p_fiscal_year_id, p_journal_entry_id, p_line_no, p_account_id,
        p_currency_code, p_exchange_rate, p_debit_amount, p_credit_amount,
        p_debit_amount, p_credit_amount, p_dimensions_json
    );
END;
$$;

CREATE OR REPLACE FUNCTION core.gateway_update_journal_entry_status(
    p_company_id uuid,
    p_journal_entry_id uuid,
    p_new_status text
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, core, app_security
AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id THEN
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
    p_id uuid,
    p_company_id uuid,
    p_fiscal_year_id uuid,
    p_journal_entry_id uuid,
    p_journal_line_id uuid,
    p_event_kind text,
    p_supersedes_event_id uuid,
    p_cf_section_type text,
    p_cf_line_code text,
    p_direction text,
    p_currency_code text,
    p_base_currency_code text,
    p_exchange_rate numeric(20, 8),
    p_tx_amount numeric(20, 4),
    p_base_amount numeric(20, 4),
    p_status text
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, core, app_security
AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id THEN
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
    p_id uuid,
    p_company_id uuid,
    p_fiscal_year_id uuid,
    p_cashflow_event_id uuid,
    p_currency_code text,
    p_base_currency_code text,
    p_allocation_label text,
    p_tx_amount numeric(20, 4),
    p_base_amount numeric(20, 4)
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, core, app_security
AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id THEN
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
    p_id uuid,
    p_company_id uuid,
    p_fiscal_year_id uuid,
    p_run_seq integer,
    p_supersedes_closing_run_id uuid,
    p_reopen_approval_request_id uuid,
    p_status text
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, core, app_security
AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id THEN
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
    p_company_id uuid,
    p_closing_run_id uuid,
    p_new_status text
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, core, app_security
AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id THEN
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
    p_id uuid,
    p_company_id uuid,
    p_fiscal_year_id uuid,
    p_closing_run_id uuid,
    p_account_id uuid,
    p_dimensions_json jsonb,
    p_debit_balance numeric(20, 4),
    p_credit_balance numeric(20, 4)
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, core, app_security
AS $$
DECLARE
    v_ws uuid := app_security.verify_user_seal_workspace();
    v_cid uuid := app_security.verified_company_id();
    v_keys integer[];
BEGIN
    IF v_ws IS NULL OR v_cid IS DISTINCT FROM p_company_id THEN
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
-- 4. SYNC_OPS: OPTION A 51-CHAR mTLS CN, INGRESS SEAL & GOVERNANCE
-- =========================================================

CREATE OR REPLACE FUNCTION sync_ops.decode_b64url_uuid(p_b64url text)
RETURNS uuid
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    v_bytes bytea;
    v_hex text;
    v_uuid uuid;
    v_roundtrip text;
BEGIN
    IF p_b64url IS NULL OR pg_catalog.char_length(p_b64url) <> 22 OR p_b64url !~ '^[A-Za-z0-9_-]{21}[AQgw]$' THEN
        RETURN NULL;
    END IF;
    v_bytes := pg_catalog.decode(pg_catalog.translate(p_b64url, '-_', '+/') || '==', 'base64');
    IF pg_catalog.octet_length(v_bytes) <> 16 THEN
        RETURN NULL;
    END IF;
    v_hex := pg_catalog.encode(v_bytes, 'hex');
    v_uuid := (
        pg_catalog.substr(v_hex, 1, 8) || '-' ||
        pg_catalog.substr(v_hex, 9, 4) || '-' ||
        pg_catalog.substr(v_hex, 13, 4) || '-' ||
        pg_catalog.substr(v_hex, 17, 4) || '-' ||
        pg_catalog.substr(v_hex, 21, 12)
    )::uuid;
    v_roundtrip := pg_catalog.rtrim(
        pg_catalog.translate(
            pg_catalog.replace(pg_catalog.encode(pg_catalog.uuid_send(v_uuid), 'base64'), E'\n', ''),
            '+/', '-_'
        ),
        '='
    );
    IF v_roundtrip IS DISTINCT FROM p_b64url THEN
        RETURN NULL;
    END IF;
    RETURN v_uuid;
EXCEPTION WHEN OTHERS THEN
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION sync_ops.mtls_verified_cn()
RETURNS text
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, extensions
AS $$
DECLARE
    v_ssl boolean;
    v_ver text;
    v_cn text;
BEGIN
    v_ssl := extensions.ssl_is_used();
    v_ver := extensions.ssl_version();

    IF NOT COALESCE(v_ssl, false) OR v_ver IS DISTINCT FROM 'TLSv1.3' THEN
        RETURN NULL;
    END IF;

    v_cn := extensions.ssl_client_dn_field('commonName');
    IF v_cn IS NULL OR pg_catalog.char_length(v_cn) <> 51 OR v_cn !~ '^ah-sn:([A-Za-z0-9_-]{21}[AQgw]):([A-Za-z0-9_-]{21}[AQgw])$' THEN
        RETURN NULL;
    END IF;
    RETURN v_cn;
END;
$$;

CREATE OR REPLACE FUNCTION sync_ops.mtls_verified_workspace_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, sync_ops
AS $$
DECLARE
    v_cn text;
BEGIN
    v_cn := sync_ops.mtls_verified_cn();
    IF v_cn IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN sync_ops.decode_b64url_uuid(pg_catalog.split_part(v_cn, ':', 2));
END;
$$;

CREATE OR REPLACE FUNCTION sync_ops.mtls_verified_node_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, sync_ops
AS $$
DECLARE
    v_cn text;
BEGIN
    v_cn := sync_ops.mtls_verified_cn();
    IF v_cn IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN sync_ops.decode_b64url_uuid(pg_catalog.split_part(v_cn, ':', 3));
END;
$$;

CREATE OR REPLACE FUNCTION sync_ops.verify_ingress_seal_workspace()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, app_security, sync_ops
AS $$
DECLARE
    v_ws text;
    v_nid text;
    v_kid text;
    v_vxid text;
    v_mac_hex text;
    v_secret bytea;
    v_msg bytea;
    v_expected bytea;
BEGIN
    v_ws := NULLIF(pg_catalog.current_setting('app.ingress_ws_id', true), '');
    v_nid := NULLIF(pg_catalog.current_setting('app.ingress_node_id', true), '');
    v_kid := NULLIF(pg_catalog.current_setting('app.ingress_key_id', true), '');
    v_vxid := NULLIF(pg_catalog.current_setting('app.ingress_vxid', true), '');
    v_mac_hex := NULLIF(pg_catalog.current_setting('app.ingress_mac', true), '');

    IF v_ws IS NULL OR v_nid IS NULL OR v_kid IS NULL OR v_mac_hex IS NULL THEN
        RETURN NULL;
    END IF;
    IF v_vxid IS DISTINCT FROM app_security.current_virtualxid() THEN
        RETURN NULL;
    END IF;

    SELECT k.key_secret INTO v_secret
    FROM sync_ops._internal_ingress_seal_keys k
    WHERE k.key_id = v_kid
      AND k.status IN ('ACTIVE', 'VERIFY_ONLY');
    IF v_secret IS NULL THEN
        RETURN NULL;
    END IF;

    v_msg := app_security.build_canon_v1('SYNC_INGRESS_SEAL', ARRAY[
        app_security.canon_field_uuid(v_ws::uuid),
        app_security.canon_field_uuid(v_nid::uuid),
        app_security.canon_field_text(v_vxid),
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

CREATE OR REPLACE FUNCTION sync_ops.clear_ingress_seal()
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
    PERFORM pg_catalog.set_config('app.ingress_ws_id', '', true);
    PERFORM pg_catalog.set_config('app.ingress_node_id', '', true);
    PERFORM pg_catalog.set_config('app.ingress_key_id', '', true);
    PERFORM pg_catalog.set_config('app.ingress_vxid', '', true);
    PERFORM pg_catalog.set_config('app.ingress_mac', '', true);
END;
$$;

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
SET search_path = pg_catalog, extensions, app_security, sync_ops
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

    PERFORM pg_catalog.set_config('app.ctx_mode', 'SYNC_AGENT', true);
    PERFORM pg_catalog.set_config('app.sync_ws_id', v_ws::text, true);
    PERFORM pg_catalog.set_config('app.sync_node_id', v_nid::text, true);
    PERFORM pg_catalog.set_config('app.sync_epoch', v_live_epoch::text, true);
    PERFORM pg_catalog.set_config('app.seal_vxid', v_vxid, true);
    PERFORM pg_catalog.set_config('app.seal_issued_at', pg_catalog.to_char(p_issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), true);
    PERFORM pg_catalog.set_config('app.seal_ttl_seconds', p_ttl_seconds::text, true);

    RETURN v_live_epoch;
END;
$$;

CREATE OR REPLACE FUNCTION sync_ops.verified_sync_workspace_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, app_security, sync_ops
AS $$
DECLARE
    v_ws uuid;
    v_ctx_ws text;
    v_vxid text;
BEGIN
    IF pg_catalog.current_setting('app.ctx_mode', true) IS DISTINCT FROM 'SYNC_AGENT' THEN
        RETURN NULL;
    END IF;
    v_vxid := pg_catalog.current_setting('app.seal_vxid', true);
    IF v_vxid IS DISTINCT FROM app_security.current_virtualxid() THEN
        RETURN NULL;
    END IF;
    v_ws := sync_ops.mtls_verified_workspace_id();
    v_ctx_ws := pg_catalog.current_setting('app.sync_ws_id', true);
    IF v_ws IS NULL OR v_ctx_ws IS DISTINCT FROM v_ws::text THEN
        RETURN NULL;
    END IF;
    RETURN v_ws;
END;
$$;

CREATE OR REPLACE FUNCTION sync_ops.verified_sync_node_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, sync_ops
AS $$
DECLARE
    v_nid uuid;
BEGIN
    IF sync_ops.verified_sync_workspace_id() IS NULL THEN
        RETURN NULL;
    END IF;
    v_nid := sync_ops.mtls_verified_node_id();
    IF v_nid IS NULL OR pg_catalog.current_setting('app.sync_node_id', true) IS DISTINCT FROM v_nid::text THEN
        RETURN NULL;
    END IF;
    RETURN v_nid;
END;
$$;

CREATE OR REPLACE FUNCTION sync_ops.verified_sync_epoch()
RETURNS bigint
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, sync_ops
AS $$
    SELECT CASE
        WHEN sync_ops.verified_sync_workspace_id() IS NULL THEN NULL
        ELSE NULLIF(pg_catalog.current_setting('app.sync_epoch', true), '')::bigint
    END;
$$;

CREATE OR REPLACE FUNCTION sync_ops.guard_primary_epoch_lock()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, app_security
AS $$
DECLARE
    v_lock_key integer;
    v_has_lock boolean;
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'schema_migrator' THEN
        RETURN NEW;
    END IF;

    IF TG_OP = 'INSERT' OR NEW.status IS DISTINCT FROM OLD.status OR NEW.primary_epoch IS DISTINCT FROM OLD.primary_epoch THEN
        v_lock_key := app_security.workspace_lock_key(NEW.workspace_id);
        SELECT EXISTS (
            SELECT 1 FROM pg_catalog.pg_locks l
            WHERE l.pid = pg_catalog.pg_backend_pid()
              AND l.locktype = 'advisory'
              AND l.classid = 4301::oid
              AND l.objid = (v_lock_key::oid)
              AND l.mode = 'ExclusiveLock'
              AND l.granted
        ) INTO v_has_lock;

        IF NOT v_has_lock THEN
            RAISE EXCEPTION 'AH_LOCK_PROTOCOL_VIOLATION: exclusive advisory lock (4301, %) required before sync_nodes status/epoch mutation', v_lock_key
                USING ERRCODE = '55P03';
        END IF;
    END IF;

    NEW.updated_at := pg_catalog.clock_timestamp();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_sync_nodes_guard_primary_epoch ON sync_ops.sync_nodes;
CREATE TRIGGER trg_sync_nodes_guard_primary_epoch
    BEFORE INSERT OR UPDATE ON sync_ops.sync_nodes
    FOR EACH ROW
    EXECUTE FUNCTION sync_ops.guard_primary_epoch_lock();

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
SET search_path = pg_catalog, app_security, sync_ops
AS $$
DECLARE
    v_norm_serial text;
    v_next_epoch bigint := 0;
BEGIN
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
SET search_path = pg_catalog, app_security, sync_ops
AS $$
DECLARE
    v_next_epoch bigint;
    v_status text;
BEGIN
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
SET search_path = pg_catalog, app_security, sync_ops
AS $$
BEGIN
    PERFORM pg_catalog.pg_advisory_xact_lock(4301, app_security.workspace_lock_key(p_workspace_id));

    UPDATE sync_ops.sync_nodes
    SET status = 'RETIRED'
    WHERE workspace_id = p_workspace_id AND id = p_node_id;
END;
$$;

-- =========================================================
-- 5. DOMAIN TRIGGERS: P0.1, P0.2, P0.3, P0.4, P0.5, P1.3, P1.4, P1-05, P1-06 (R1.4), P1-07
-- =========================================================

-- P0.1: Reversal guard (READ COMMITTED + FOR UPDATE on source entry + POSTED immutability)
CREATE OR REPLACE FUNCTION core.guard_journal_entries_reversal()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
DECLARE
    v_src_status text;
    v_src_date date;
    v_src_rev uuid;
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'schema_migrator' THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
    END IF;

    IF TG_OP = 'DELETE' THEN
        IF OLD.status = 'POSTED' THEN
            RAISE EXCEPTION 'AH_POSTED_ENTRY_IMMUTABLE' USING ERRCODE = '42501';
        END IF;
        RETURN OLD;
    END IF;

    IF TG_OP = 'UPDATE' AND OLD.status = 'POSTED' THEN
        RAISE EXCEPTION 'AH_POSTED_ENTRY_IMMUTABLE' USING ERRCODE = '42501';
    END IF;

    IF NEW.reversal_of_entry_id IS NOT NULL THEN
        IF pg_catalog.current_setting('transaction_isolation', true) <> 'read committed' THEN
            RAISE EXCEPTION 'AH_INVALID_ISOLATION_LEVEL: reversal requires read committed' USING ERRCODE = '25001';
        END IF;

        SELECT je.status, je.entry_date, je.reversal_of_entry_id
        INTO v_src_status, v_src_date, v_src_rev
        FROM core.journal_entries je
        WHERE je.company_id = NEW.company_id
          AND je.id = NEW.reversal_of_entry_id
        FOR UPDATE;

        IF NOT FOUND OR v_src_status <> 'POSTED' THEN
            RAISE EXCEPTION 'AH_REVERSAL_SOURCE_MUST_BE_POSTED' USING ERRCODE = '22023';
        END IF;
        IF v_src_rev IS NOT NULL THEN
            RAISE EXCEPTION 'AH_CANNOT_REVERSE_A_REVERSAL' USING ERRCODE = '22023';
        END IF;
        IF NEW.entry_date < v_src_date THEN
            RAISE EXCEPTION 'AH_REVERSAL_DATE_BEFORE_SOURCE' USING ERRCODE = '22023';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_journal_entries_guard_reversal ON core.journal_entries;
CREATE TRIGGER trg_journal_entries_guard_reversal
    BEFORE INSERT OR UPDATE OR DELETE ON core.journal_entries
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_journal_entries_reversal();

-- P0.2: Cashflow event currency normalization & POSTED-only guard
CREATE OR REPLACE FUNCTION core.guard_cashflow_events_before()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
DECLARE
    v_je_status text;
    v_jl_curr text;
    v_base_curr text;
    v_expected_curr text;
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'schema_migrator' THEN
        RETURN NEW;
    END IF;

    SELECT c.base_currency_code INTO v_base_curr
    FROM core.companies c
    WHERE c.id = NEW.company_id;

    SELECT je.status INTO v_je_status
    FROM core.journal_entries je
    WHERE je.company_id = NEW.company_id AND je.id = NEW.journal_entry_id;

    SELECT jl.currency_code INTO v_jl_curr
    FROM core.journal_lines jl
    WHERE jl.company_id = NEW.company_id AND jl.id = NEW.journal_line_id;

    v_expected_curr := COALESCE(v_jl_curr, v_base_curr);
    IF NEW.base_currency_code IS DISTINCT FROM v_base_curr THEN
        RAISE EXCEPTION 'AH_CF_BASE_CURRENCY_MISMATCH' USING ERRCODE = '22023';
    END IF;
    IF NEW.currency_code IS DISTINCT FROM v_expected_curr THEN
        RAISE EXCEPTION 'AH_CF_LINE_CURRENCY_MISMATCH' USING ERRCODE = '22023';
    END IF;
    -- Base-currency rate=1 and tx=base enforced directly by declarative CHECK ck_cf_events_base_currency_norm (23514)
    IF NEW.status = 'POSTED' AND v_je_status IS DISTINCT FROM 'POSTED' THEN
        RAISE EXCEPTION 'AH_CF_REQUIRES_POSTED_ENTRY' USING ERRCODE = '22023';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_cashflow_events_before ON core.cashflow_events;
CREATE TRIGGER trg_cashflow_events_before
    BEFORE INSERT OR UPDATE ON core.cashflow_events
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_cashflow_events_before();

-- P0.2: Deferred dual-currency allocation reconciliation (active set excludes superseded AMENDMENTs)
CREATE OR REPLACE FUNCTION core.assert_cashflow_event_sum_for_id(p_ev_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
DECLARE
    v_ev_status text;
    v_tx_amt numeric(20, 4);
    v_base_amt numeric(20, 4);
    v_sum_tx numeric(20, 4);
    v_sum_base numeric(20, 4);
    v_is_superseded boolean;
BEGIN
    SELECT e.status, e.tx_amount, e.base_amount,
           EXISTS (
               SELECT 1 FROM core.cashflow_events a
               WHERE a.company_id = e.company_id
                 AND a.supersedes_event_id = e.id
                 AND a.event_kind = 'AMENDMENT'
                 AND a.status = 'POSTED'
           )
    INTO v_ev_status, v_tx_amt, v_base_amt, v_is_superseded
    FROM core.cashflow_events e
    WHERE e.id = p_ev_id;

    IF NOT FOUND OR v_ev_status <> 'POSTED' OR v_is_superseded THEN
        RETURN;
    END IF;

    SELECT COALESCE(SUM(al.tx_amount), 0), COALESCE(SUM(al.base_amount), 0)
    INTO v_sum_tx, v_sum_base
    FROM core.cashflow_event_allocations al
    WHERE al.cashflow_event_id = p_ev_id;

    IF v_sum_tx <> v_tx_amt OR v_sum_base <> v_base_amt THEN
        RAISE EXCEPTION 'AH_CF_ALLOCATION_MISMATCH: expected tx=% base=%, got tx=% base=%',
            v_tx_amt, v_base_amt, v_sum_tx, v_sum_base
            USING ERRCODE = '23514';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION core.assert_cashflow_events_alloc_deferred()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
BEGIN
    PERFORM core.assert_cashflow_event_sum_for_id(NEW.id);
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION core.assert_cashflow_allocations_match_deferred()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM core.assert_cashflow_event_sum_for_id(OLD.cashflow_event_id);
        RETURN OLD;
    END IF;
    PERFORM core.assert_cashflow_event_sum_for_id(NEW.cashflow_event_id);
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_cf_events_alloc_match ON core.cashflow_events;
CREATE CONSTRAINT TRIGGER trg_cf_events_alloc_match
    AFTER INSERT OR UPDATE ON core.cashflow_events
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION core.assert_cashflow_events_alloc_deferred();

DROP TRIGGER IF EXISTS trg_cf_alloc_match ON core.cashflow_event_allocations;
CREATE CONSTRAINT TRIGGER trg_cf_alloc_match
    AFTER INSERT OR UPDATE OR DELETE ON core.cashflow_event_allocations
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION core.assert_cashflow_allocations_match_deferred();

-- P0.3: closing_snapshot_lines dimension validation, immutability & TRUNCATE block
CREATE OR REPLACE FUNCTION core.validate_closing_snapshot_dimensions()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
DECLARE
    v_elem jsonb;
    v_dim_id uuid;
    v_dim_type text;
    v_dim_code text;
    v_db_type text;
    v_db_code text;
BEGIN
    PERFORM core.canonicalize_closing_dimensions(NEW.dimensions_json);

    IF NEW.dimensions_json IS NOT NULL AND pg_catalog.jsonb_array_length(NEW.dimensions_json) > 0 THEN
        FOR v_elem IN SELECT pg_catalog.jsonb_array_elements(NEW.dimensions_json)
        LOOP
            v_dim_id := (v_elem->>'id')::uuid;
            v_dim_type := v_elem->>'type';
            v_dim_code := v_elem->>'code';

            SELECT ad.dimension_type, ad.code
            INTO v_db_type, v_db_code
            FROM core.analytical_dimensions ad
            WHERE ad.company_id = NEW.company_id AND ad.id = v_dim_id;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'AH_CLOSING_DIM_NOT_FOUND: %', v_dim_id USING ERRCODE = '22023';
            END IF;
            IF v_db_type IS DISTINCT FROM v_dim_type THEN
                RAISE EXCEPTION 'AH_CLOSING_DIM_TYPE_MISMATCH: %', v_dim_id USING ERRCODE = '22023';
            END IF;
            IF v_db_code IS DISTINCT FROM v_dim_code THEN
                RAISE EXCEPTION 'AH_CLOSING_DIM_CODE_MISMATCH: expected %, got %', v_db_code, v_dim_code USING ERRCODE = '22023';
            END IF;
        END LOOP;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_csl_validate_dims ON core.closing_snapshot_lines;
CREATE TRIGGER trg_csl_validate_dims
    BEFORE INSERT ON core.closing_snapshot_lines
    FOR EACH ROW
    EXECUTE FUNCTION core.validate_closing_snapshot_dimensions();

CREATE OR REPLACE FUNCTION core.guard_closing_snapshot_immutable()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
BEGIN
    RAISE EXCEPTION 'AH_CLOSING_SNAPSHOT_IMMUTABLE: % forbidden on closing_snapshot_lines', TG_OP
        USING ERRCODE = 'P0001';
END;
$$;

DROP TRIGGER IF EXISTS trg_csl_immutable_row ON core.closing_snapshot_lines;
CREATE TRIGGER trg_csl_immutable_row
    BEFORE UPDATE OR DELETE ON core.closing_snapshot_lines
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_closing_snapshot_immutable();

DROP TRIGGER IF EXISTS trg_csl_immutable_truncate ON core.closing_snapshot_lines;
CREATE TRIGGER trg_csl_immutable_truncate
    BEFORE TRUNCATE ON core.closing_snapshot_lines
    FOR EACH STATEMENT
    EXECUTE FUNCTION core.guard_closing_snapshot_immutable();

-- P0.3: GL match gate before closing_runs transitions to FINALIZED
CREATE OR REPLACE FUNCTION core.guard_closing_run_finalize()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
DECLARE
    v_snap_dr numeric(20, 4);
    v_snap_cr numeric(20, 4);
    v_gl_dr numeric(20, 4);
    v_gl_cr numeric(20, 4);
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'schema_migrator' THEN
        RETURN NEW;
    END IF;
    IF NEW.status = 'FINALIZED' AND (TG_OP = 'INSERT' OR OLD.status IS DISTINCT FROM 'FINALIZED') THEN
        SELECT COALESCE(SUM(debit_balance), 0), COALESCE(SUM(credit_balance), 0)
        INTO v_snap_dr, v_snap_cr
        FROM core.closing_snapshot_lines
        WHERE company_id = NEW.company_id AND closing_run_id = NEW.id;

        SELECT COALESCE(SUM(jl.debit_amount), 0), COALESCE(SUM(jl.credit_amount), 0)
        INTO v_gl_dr, v_gl_cr
        FROM core.journal_lines jl
        JOIN core.journal_entries je ON je.id = jl.journal_entry_id AND je.company_id = jl.company_id
        WHERE je.company_id = NEW.company_id
          AND je.fiscal_year_id = NEW.fiscal_year_id
          AND je.status = 'POSTED';

        IF v_snap_dr <> v_gl_dr OR v_snap_cr <> v_gl_cr THEN
            RAISE EXCEPTION 'AH_CLOSING_GL_MISMATCH: snapshot=(%,%) gl=(%,%)',
                v_snap_dr, v_snap_cr, v_gl_dr, v_gl_cr
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_closing_runs_finalize_gate ON core.closing_runs;
CREATE TRIGGER trg_closing_runs_finalize_gate
    BEFORE INSERT OR UPDATE ON core.closing_runs
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_closing_run_finalize();

-- P0.4: Block mutation of PUBLISHED statement template versions
CREATE OR REPLACE FUNCTION core.guard_published_template_immutable()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'schema_migrator' THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
    END IF;
    IF OLD.status = 'PUBLISHED' THEN
        RAISE EXCEPTION 'AH_PUBLISHED_TEMPLATE_IMMUTABLE' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END;
$$;

DROP TRIGGER IF EXISTS trg_fstv_published_immutable ON core.financial_statement_template_versions;
CREATE TRIGGER trg_fstv_published_immutable
    BEFORE UPDATE OR DELETE ON core.financial_statement_template_versions
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_published_template_immutable();

DROP TRIGGER IF EXISTS trg_cfstv_published_immutable ON core.cashflow_statement_template_versions;
CREATE TRIGGER trg_cfstv_published_immutable
    BEFORE UPDATE OR DELETE ON core.cashflow_statement_template_versions
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_published_template_immutable();

-- Attach P0.5 non-blocking lock seal trigger to ALL 12 P0.5 tables
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'journal_entries',
        'journal_lines',
        'fx_revaluation_runs',
        'fx_revaluation_lines',
        'tax_transactions',
        'moadian_invoices',
        'cashflow_events',
        'cashflow_event_allocations',
        'bank_reconciliations',
        'closing_runs',
        'closing_snapshot_lines',
        'source_transaction_accounting_versions'
    ]
    LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS trg_p05_guard_lock_seal ON core.%I', t);
        EXECUTE format(
            'CREATE TRIGGER trg_p05_guard_lock_seal BEFORE INSERT OR UPDATE OR DELETE ON core.%I FOR EACH ROW EXECUTE FUNCTION core.guard_source_tx_lock_seal()',
            t
        );
    END LOOP;
END
$$;

-- P1-05 (R1.2/R1.3 Fix 3): Membership hierarchy #8 -> #10 with lock 4302 & two deferred constraint triggers
CREATE OR REPLACE FUNCTION core.propagate_workspace_membership_deactivation()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, core, app_security
AS $$
BEGIN
    IF OLD.is_active AND NOT NEW.is_active THEN
        UPDATE core.company_memberships
        SET is_active = false, updated_at = pg_catalog.clock_timestamp()
        WHERE workspace_id = NEW.workspace_id
          AND user_id = NEW.user_id
          AND is_active;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION core.lock_membership_hierarchy_before()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, app_security
AS $$
BEGIN
    PERFORM pg_catalog.pg_advisory_xact_lock(4302, app_security.workspace_lock_key(NEW.user_id));
    NEW.updated_at := pg_catalog.clock_timestamp();
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION core.assert_membership_hierarchy_deferred()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
DECLARE
    v_has_bad boolean;
BEGIN
    SELECT EXISTS (
        SELECT 1
        FROM core.company_memberships cm
        JOIN core.workspace_memberships wm
          ON wm.workspace_id = cm.workspace_id AND wm.user_id = cm.user_id
        WHERE cm.workspace_id = NEW.workspace_id
          AND cm.user_id = NEW.user_id
          AND cm.is_active
          AND NOT wm.is_active
    ) INTO v_has_bad;

    IF v_has_bad THEN
        RAISE EXCEPTION 'AH_MEMBERSHIP_HIERARCHY_VIOLATION: active company membership requires active workspace membership'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_wm_lock_before ON core.workspace_memberships;
CREATE TRIGGER trg_wm_lock_before
    BEFORE INSERT OR UPDATE ON core.workspace_memberships
    FOR EACH ROW
    EXECUTE FUNCTION core.lock_membership_hierarchy_before();

DROP TRIGGER IF EXISTS trg_wm_propagate_after ON core.workspace_memberships;
CREATE TRIGGER trg_wm_propagate_after
    AFTER UPDATE OF is_active ON core.workspace_memberships
    FOR EACH ROW
    EXECUTE FUNCTION core.propagate_workspace_membership_deactivation();

DROP TRIGGER IF EXISTS trg_wm_hierarchy_deferred ON core.workspace_memberships;
CREATE CONSTRAINT TRIGGER trg_wm_hierarchy_deferred
    AFTER INSERT OR UPDATE ON core.workspace_memberships
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION core.assert_membership_hierarchy_deferred();

DROP TRIGGER IF EXISTS trg_cm_lock_before ON core.company_memberships;
CREATE TRIGGER trg_cm_lock_before
    BEFORE INSERT OR UPDATE ON core.company_memberships
    FOR EACH ROW
    EXECUTE FUNCTION core.lock_membership_hierarchy_before();

DROP TRIGGER IF EXISTS trg_cm_hierarchy_deferred ON core.company_memberships;
CREATE CONSTRAINT TRIGGER trg_cm_hierarchy_deferred
    AFTER INSERT OR UPDATE ON core.company_memberships
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION core.assert_membership_hierarchy_deferred();

-- P1.4 & P1-06 (R1.3/R1.4 Fix 4): Leaf-Only Posting, MVP gate, and exact 3-step R1.4 pattern
CREATE OR REPLACE FUNCTION core.guard_accounts_leaf_invariant()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
DECLARE
    v_has_children boolean;
    v_has_posted boolean;
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'schema_migrator' THEN
        RETURN NEW;
    END IF;

    -- Inserting a child under a level-3 account requires parent NOT be postable
    IF NEW.parent_account_id IS NOT NULL THEN
        PERFORM 1 FROM core.accounts a WHERE a.company_id = NEW.company_id AND a.id = NEW.parent_account_id FOR UPDATE;
        IF EXISTS (SELECT 1 FROM core.accounts a WHERE a.company_id = NEW.company_id AND a.id = NEW.parent_account_id AND a.is_postable) THEN
            RAISE EXCEPTION 'AH_PARENT_ACCOUNT_IS_POSTABLE' USING ERRCODE = '23514';
        END IF;
    END IF;

    IF TG_OP = 'UPDATE' AND NEW.is_postable AND NOT OLD.is_postable THEN
        SELECT EXISTS (
            SELECT 1 FROM core.accounts c WHERE c.company_id = NEW.company_id AND c.parent_account_id = NEW.id
        ) INTO v_has_children;
        IF v_has_children THEN
            RAISE EXCEPTION 'AH_NON_LEAF_ACCOUNT_CANNOT_BE_POSTABLE' USING ERRCODE = '23514';
        END IF;
    END IF;

    IF TG_OP = 'UPDATE' AND OLD.is_postable AND NOT NEW.is_postable THEN
        SELECT EXISTS (
            SELECT 1 FROM core.journal_lines jl
            JOIN core.journal_entries je ON je.id = jl.journal_entry_id AND je.company_id = jl.company_id
            WHERE jl.company_id = NEW.company_id AND jl.account_id = NEW.id AND je.status = 'POSTED'
        ) INTO v_has_posted;
        IF v_has_posted THEN
            RAISE EXCEPTION 'AH_POSTED_ACCOUNT_CANNOT_BECOME_NON_POSTABLE' USING ERRCODE = '23514';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_accounts_leaf_invariant ON core.accounts;
CREATE TRIGGER trg_accounts_leaf_invariant
    BEFORE INSERT OR UPDATE ON core.accounts
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_accounts_leaf_invariant();

CREATE OR REPLACE FUNCTION core.guard_adr_mvp_dimension_gate()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
DECLARE
    v_enabled text[];
BEGIN
    IF NEW.dimension_type IN ('CONTRACT', 'INVENTORY_ITEM') THEN
        SELECT c.enabled_phase2_dimensions INTO v_enabled
        FROM core.companies c WHERE c.id = NEW.company_id;
        IF NOT (NEW.dimension_type = ANY(COALESCE(v_enabled, '{}'::text[]))) THEN
            RAISE EXCEPTION 'AH_DIMENSION_TYPE_DISABLED_IN_MVP: %', NEW.dimension_type
                USING ERRCODE = '22023';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_adr_mvp_gate ON core.account_dimension_rules;
CREATE TRIGGER trg_adr_mvp_gate
    BEFORE INSERT OR UPDATE ON core.account_dimension_rules
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_adr_mvp_dimension_gate();

CREATE OR REPLACE FUNCTION core.guard_journal_lines_leaf_and_dims()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
DECLARE
    v_acc record;
    v_elem jsonb;
    v_dtype text;
    v_enabled text[];
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'schema_migrator' THEN
        RETURN NEW;
    END IF;

    SELECT a.id, a.level_no, a.is_postable, a.is_active
    INTO v_acc
    FROM core.accounts a
    WHERE a.company_id = NEW.company_id AND a.id = NEW.account_id
    FOR SHARE;

    IF NOT FOUND OR NOT v_acc.is_active OR NOT v_acc.is_postable OR v_acc.level_no NOT IN (3, 4) THEN
        RAISE EXCEPTION 'AH_JOURNAL_LINE_REQUIRES_ACTIVE_POSTABLE_LEAF_ACCOUNT' USING ERRCODE = '23514';
    END IF;

    IF EXISTS (SELECT 1 FROM core.accounts ch WHERE ch.company_id = NEW.company_id AND ch.parent_account_id = NEW.account_id) THEN
        RAISE EXCEPTION 'AH_NON_LEAF_ACCOUNT_POSTING_FORBIDDEN' USING ERRCODE = '23514';
    END IF;

    IF NEW.dimensions_json IS NOT NULL AND pg_catalog.jsonb_array_length(NEW.dimensions_json) > 0 THEN
        SELECT c.enabled_phase2_dimensions INTO v_enabled FROM core.companies c WHERE c.id = NEW.company_id;
        FOR v_elem IN SELECT pg_catalog.jsonb_array_elements(NEW.dimensions_json)
        LOOP
            v_dtype := v_elem->>'type';
            IF v_dtype IN ('CONTRACT', 'INVENTORY_ITEM') AND NOT (v_dtype = ANY(COALESCE(v_enabled, '{}'::text[]))) THEN
                RAISE EXCEPTION 'AH_DIMENSION_TYPE_DISABLED_IN_MVP: %', v_dtype USING ERRCODE = '22023';
            END IF;
        END LOOP;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_jl_leaf_and_dims ON core.journal_lines;
CREATE TRIGGER trg_jl_leaf_and_dims
    BEFORE INSERT OR UPDATE ON core.journal_lines
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_journal_lines_leaf_and_dims();

-- Exact 3-step R1.4 pattern in deferred POSTED balance & leaf re-validation trigger
CREATE OR REPLACE FUNCTION core.assert_journal_entry_balance_and_leaf_deferred()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
DECLARE
    v_account_ids uuid[];
    v_line_count bigint;
    v_sum_dr numeric(20, 4);
    v_sum_cr numeric(20, 4);
    v_bad_account uuid;
    v_missing_dim text;
BEGIN
    IF NEW.status <> 'POSTED' THEN
        RETURN NEW;
    END IF;

    -- Step 1: Collect DISTINCT account IDs in ascending order
    SELECT pg_catalog.array_agg(DISTINCT jl.account_id ORDER BY jl.account_id ASC)
    INTO v_account_ids
    FROM core.journal_lines jl
    WHERE jl.company_id = NEW.company_id AND jl.journal_entry_id = NEW.id;

    IF v_account_ids IS NULL OR pg_catalog.array_length(v_account_ids, 1) IS NULL THEN
        RAISE EXCEPTION 'AH_POSTED_ENTRY_REQUIRES_LINES' USING ERRCODE = '23514';
    END IF;

    -- Step 2: Lock all referenced accounts in strictly ascending order with FOR SHARE OF a
    PERFORM a.id
    FROM core.accounts a
    WHERE a.company_id = NEW.company_id
      AND a.id = ANY(v_account_ids)
    ORDER BY a.id ASC
    FOR SHARE OF a;

    -- Step 3: Separate SELECT re-validating all 4 conditions under shared account locks
    SELECT count(*), COALESCE(SUM(jl.debit_amount), 0), COALESCE(SUM(jl.credit_amount), 0)
    INTO v_line_count, v_sum_dr, v_sum_cr
    FROM core.journal_lines jl
    WHERE jl.company_id = NEW.company_id AND jl.journal_entry_id = NEW.id;

    IF v_line_count = 0 OR v_sum_dr <> v_sum_cr OR v_sum_dr <> NEW.debit_total OR v_sum_cr <> NEW.credit_total THEN
        RAISE EXCEPTION 'AH_POSTED_ENTRY_UNBALANCED: header=(%,%) lines=(%,%)',
            NEW.debit_total, NEW.credit_total, v_sum_dr, v_sum_cr
            USING ERRCODE = '23514';
    END IF;

    SELECT a.id INTO v_bad_account
    FROM core.accounts a
    WHERE a.company_id = NEW.company_id
      AND a.id = ANY(v_account_ids)
      AND (
          NOT a.is_active
          OR NOT a.is_postable
          OR a.level_no NOT IN (3, 4)
          OR EXISTS (SELECT 1 FROM core.accounts ch WHERE ch.company_id = a.company_id AND ch.parent_account_id = a.id)
      )
    LIMIT 1;

    IF v_bad_account IS NOT NULL THEN
        RAISE EXCEPTION 'AH_POSTED_ENTRY_INVALID_LEAF_ACCOUNT: %', v_bad_account USING ERRCODE = '23514';
    END IF;

    SELECT adr.dimension_type INTO v_missing_dim
    FROM core.journal_lines jl
    JOIN core.account_dimension_rules adr
      ON adr.company_id = jl.company_id AND adr.account_id = jl.account_id AND adr.is_required
    WHERE jl.company_id = NEW.company_id
      AND jl.journal_entry_id = NEW.id
      AND NOT EXISTS (
          SELECT 1 FROM pg_catalog.jsonb_array_elements(COALESCE(jl.dimensions_json, '[]'::jsonb)) elem
          WHERE elem->>'type' = adr.dimension_type
      )
    LIMIT 1;

    IF v_missing_dim IS NOT NULL THEN
        RAISE EXCEPTION 'AH_REQUIRED_DIMENSION_MISSING: %', v_missing_dim USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_journal_entries_balance_deferred ON core.journal_entries;
CREATE CONSTRAINT TRIGGER trg_journal_entries_balance_deferred
    AFTER INSERT OR UPDATE ON core.journal_entries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION core.assert_journal_entry_balance_and_leaf_deferred();

-- P1-07: Validate (cf_line_code, cf_section_type) exists in template lines_definition_json
CREATE OR REPLACE FUNCTION core.guard_report_run_lines_cf_def()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, core
AS $$
DECLARE
    v_def jsonb;
    v_exists boolean;
BEGIN
    IF NEW.report_code = 'CASH_FLOW_STATEMENT'
       AND NEW.cf_template_version_id IS NOT NULL
       AND NEW.cf_line_code IS NOT NULL
       AND NEW.cf_section_type IS NOT NULL THEN
        SELECT v.lines_definition_json INTO v_def
        FROM core.cashflow_statement_template_versions v
        WHERE v.company_id = NEW.company_id AND v.id = NEW.cf_template_version_id;

        SELECT EXISTS (
            SELECT 1 FROM pg_catalog.jsonb_array_elements(COALESCE(v_def, '[]'::jsonb)) elem
            WHERE elem->>'line_code' = NEW.cf_line_code
              AND elem->>'section_type' = NEW.cf_section_type
        ) INTO v_exists;

        IF NOT v_exists THEN
            RAISE EXCEPTION 'AH_CF_LINE_NOT_IN_TEMPLATE: (%, %)', NEW.cf_line_code, NEW.cf_section_type
                USING ERRCODE = '22023';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_rrl_cf_def ON core.report_run_lines;
CREATE TRIGGER trg_rrl_cf_def
    BEFORE INSERT OR UPDATE ON core.report_run_lines
    FOR EACH ROW
    EXECUTE FUNCTION core.guard_report_run_lines_cf_def();

-- =========================================================
-- 6. ENABLE + FORCE RLS & p_migration_maintenance ON ALL 83 + 6 = 89 TABLES
--    (#71 closing_snapshot_lines gets FOR SELECT and FOR INSERT ONLY for schema_migrator!)
-- =========================================================
DO $$
DECLARE
    tbl text;
BEGIN
    -- All 82 domain tables (excluding #71 closing_snapshot_lines) + 6 _internal_* tables
    FOREACH tbl IN ARRAY ARRAY[
        -- core _internal_* (3)
        'core._internal_tx_seal_keys',
        'core._internal_system_job_keys',
        'core._internal_used_nonces',
        -- sync_ops _internal_* (3)
        'sync_ops._internal_node_secrets',
        'sync_ops._internal_ingress_seal_keys',
        'sync_ops._internal_sync_used_nonces',
        -- S (5)
        'core.currencies',
        'core.permissions',
        'core.standard_coa_templates',
        'core.standard_coa_template_nodes',
        'core.statutory_report_templates',
        -- W (7)
        'core.workspaces',
        'core.users',
        'core.user_sessions',
        'core.roles',
        'core.role_permissions',
        'core.workspace_memberships',
        'core.external_audit_anchors',
        -- W-C (2)
        'core.audit_logs',
        'core.resource_access_logs',
        -- C (40)
        'core.companies',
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
        'core.financial_statement_templates',
        'core.financial_statement_template_versions',
        'core.financial_statement_lines',
        'core.cashflow_statement_templates',
        'core.cashflow_statement_template_versions',
        'core.exchange_rates',
        'core.tax_rules',
        -- C-FY (21 here; #71 closing_snapshot_lines handled right below)
        'core.fiscal_periods',
        'core.period_lock_history',
        'core.journal_number_counters',
        'core.journal_entries',
        'core.journal_lines',
        'core.source_transaction_accounting_versions',
        'core.journal_reconciliation_groups',
        'core.journal_reconciliation_allocations',
        'core.fx_revaluation_runs',
        'core.fx_revaluation_lines',
        'core.tax_transactions',
        'core.moadian_invoices',
        'core.moadian_invoice_items',
        'core.tax_returns',
        'core.cashflow_events',
        'core.cashflow_event_allocations',
        'core.bank_reconciliations',
        'core.closing_runs',
        'core.closing_run_steps',
        'core.report_runs',
        'core.report_run_lines',
        -- I (7)
        'sync_ops.sync_nodes',
        'sync_ops.sync_outbox_events',
        'sync_ops.sync_inbox_receipts',
        'backup_ops.backup_policies',
        'backup_ops.backup_jobs',
        'backup_ops.backup_chain_manifests',
        'backup_ops.backup_restore_tests'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format(
            'CREATE POLICY p_migration_maintenance ON %s FOR ALL TO schema_migrator USING (current_setting(''app.migration_mode'', true) = ''ON'') WITH CHECK (current_setting(''app.migration_mode'', true) = ''ON'')',
            tbl
        );
    END LOOP;

    -- #71 closing_snapshot_lines: strict INSERT/SELECT-only maintenance policy (ZERO UPDATE/DELETE policy!)
    ALTER TABLE core.closing_snapshot_lines ENABLE ROW LEVEL SECURITY;
    ALTER TABLE core.closing_snapshot_lines FORCE ROW LEVEL SECURITY;
    CREATE POLICY p_csl_migration_select ON core.closing_snapshot_lines
        FOR SELECT TO schema_migrator
        USING (current_setting('app.migration_mode', true) = 'ON');
    CREATE POLICY p_csl_migration_insert ON core.closing_snapshot_lines
        FOR INSERT TO schema_migrator
        WITH CHECK (current_setting('app.migration_mode', true) = 'ON');
END
$$;

-- =========================================================
-- 7. SCOPED RLS POLICIES (DEFINERS, app_runtime, core_source_tx_definer, SYSTEM_JOB, sync_agent_db)
-- =========================================================

-- app_security_definer policies
CREATE POLICY p_seal_keys_definer_select ON core._internal_tx_seal_keys
    FOR SELECT TO app_security_definer USING (true);
CREATE POLICY p_job_keys_definer_select ON core._internal_system_job_keys
    FOR SELECT TO app_security_definer USING (true);
CREATE POLICY p_used_nonces_definer_all ON core._internal_used_nonces
    FOR ALL TO app_security_definer USING (true) WITH CHECK (true);

CREATE POLICY p_workspaces_definer_select ON core.workspaces FOR SELECT TO app_security_definer USING (true);
CREATE POLICY p_sessions_definer_select ON core.user_sessions FOR SELECT TO app_security_definer USING (true);
CREATE POLICY p_companies_definer_select ON core.companies FOR SELECT TO app_security_definer USING (true);
CREATE POLICY p_audit_grants_definer_select ON core.audit_access_grants FOR SELECT TO app_security_definer USING (true);
CREATE POLICY p_company_members_definer_select ON core.company_memberships FOR SELECT TO app_security_definer USING (true);
CREATE POLICY p_company_members_definer_update ON core.company_memberships
    FOR UPDATE TO app_security_definer
    USING (workspace_id = app_security.verify_user_seal_workspace())
    WITH CHECK (workspace_id = app_security.verify_user_seal_workspace());

-- sync_ingress_definer policies
CREATE POLICY p_ingress_keys_definer_select ON sync_ops._internal_ingress_seal_keys
    FOR SELECT TO sync_ingress_definer USING (true);
CREATE POLICY p_node_secrets_ingress_select ON sync_ops._internal_node_secrets
    FOR SELECT TO sync_ingress_definer USING (workspace_id = sync_ops.verify_ingress_seal_workspace());
CREATE POLICY p_sync_nodes_ingress_select ON sync_ops.sync_nodes
    FOR SELECT TO sync_ingress_definer USING (workspace_id = sync_ops.verify_ingress_seal_workspace());
CREATE POLICY p_sync_nonces_ingress_all ON sync_ops._internal_sync_used_nonces
    FOR ALL TO sync_ingress_definer
    USING (workspace_id = sync_ops.mtls_verified_workspace_id())
    WITH CHECK (workspace_id = sync_ops.mtls_verified_workspace_id());

-- sync_governance_definer policies
CREATE POLICY p_sync_nodes_governance_all ON sync_ops.sync_nodes
    FOR ALL TO sync_governance_definer USING (true) WITH CHECK (true);

-- Class S (5): readable only with valid USER seal (Fail-Closed!)
DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'core.currencies',
        'core.permissions',
        'core.standard_coa_templates',
        'core.standard_coa_template_nodes',
        'core.statutory_report_templates'
    ]
    LOOP
        EXECUTE format(
            'CREATE POLICY p_runtime_select ON %s FOR SELECT TO app_runtime USING (app_security.verify_user_seal_workspace() IS NOT NULL)',
            tbl
        );
    END LOOP;
END
$$;

-- Class W (7): strictly workspace-scoped
CREATE POLICY p_workspaces_runtime_select ON core.workspaces
    FOR SELECT TO app_runtime USING (id = app_security.verify_user_seal_workspace());
CREATE POLICY p_users_runtime_select ON core.users
    FOR SELECT TO app_runtime USING (workspace_id = app_security.verify_user_seal_workspace());
CREATE POLICY p_sessions_runtime_select ON core.user_sessions
    FOR SELECT TO app_runtime USING (workspace_id = app_security.verify_user_seal_workspace());
CREATE POLICY p_roles_runtime_select ON core.roles
    FOR SELECT TO app_runtime USING (workspace_id = app_security.verify_user_seal_workspace() OR (workspace_id IS NULL AND app_security.verify_user_seal_workspace() IS NOT NULL));
CREATE POLICY p_role_perms_runtime_select ON core.role_permissions
    FOR SELECT TO app_runtime USING (app_security.verify_user_seal_workspace() IS NOT NULL);
CREATE POLICY p_wm_runtime_all ON core.workspace_memberships
    FOR ALL TO app_runtime
    USING (workspace_id = app_security.verify_user_seal_workspace())
    WITH CHECK (workspace_id = app_security.verify_user_seal_workspace());
CREATE POLICY p_audit_anchors_runtime_select ON core.external_audit_anchors
    FOR SELECT TO app_runtime USING (workspace_id = app_security.verify_user_seal_workspace());

-- Class W-C (2): workspace + optional company
CREATE POLICY p_audit_logs_runtime_select ON core.audit_logs
    FOR SELECT TO app_runtime
    USING (
        workspace_id = app_security.verify_user_seal_workspace()
        AND (company_id IS NULL OR app_security.verified_company_id() IS NULL OR company_id = app_security.verified_company_id())
    );
CREATE POLICY p_ral_runtime_all ON core.resource_access_logs
    FOR ALL TO app_runtime
    USING (
        workspace_id = app_security.verify_user_seal_workspace()
        AND (company_id IS NULL OR app_security.verified_company_id() IS NULL OR company_id = app_security.verified_company_id())
    )
    WITH CHECK (
        workspace_id = app_security.verify_user_seal_workspace()
        AND (company_id IS NULL OR app_security.verified_company_id() IS NULL OR company_id = app_security.verified_company_id())
    );

-- core.companies (C)
CREATE POLICY p_companies_runtime_select ON core.companies
    FOR SELECT TO app_runtime
    USING (
        workspace_id = app_security.verify_user_seal_workspace()
        AND (app_security.verified_company_id() IS NULL OR id = app_security.verified_company_id())
    );

-- All remaining Class C & C-FY tables for app_runtime (Fail-Closed on missing company_id!)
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
        EXECUTE format(
            'CREATE POLICY p_runtime_select ON %s FOR SELECT TO app_runtime USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id())',
            tbl
        );
        EXECUTE format(
            'CREATE POLICY p_runtime_write ON %s FOR INSERT TO app_runtime WITH CHECK (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id() AND current_setting(''app.is_auditor'', true) IS DISTINCT FROM ''true'')',
            tbl
        );
        EXECUTE format(
            'CREATE POLICY p_runtime_update ON %s FOR UPDATE TO app_runtime USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id() AND current_setting(''app.is_auditor'', true) IS DISTINCT FROM ''true'') WITH CHECK (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id() AND current_setting(''app.is_auditor'', true) IS DISTINCT FROM ''true'')',
            tbl
        );
        EXECUTE format(
            'CREATE POLICY p_runtime_delete ON %s FOR DELETE TO app_runtime USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id() AND current_setting(''app.is_auditor'', true) IS DISTINCT FROM ''true'')',
            tbl
        );
    END LOOP;
END
$$;

-- 12 P0.5 tables: SELECT-only for app_runtime; write strictly via core_source_tx_definer gateways!
DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'core.journal_entries',
        'core.journal_lines',
        'core.fx_revaluation_runs',
        'core.fx_revaluation_lines',
        'core.tax_transactions',
        'core.moadian_invoices',
        'core.cashflow_events',
        'core.cashflow_event_allocations',
        'core.bank_reconciliations',
        'core.closing_runs',
        'core.closing_snapshot_lines',
        'core.source_transaction_accounting_versions'
    ]
    LOOP
        EXECUTE format(
            'CREATE POLICY p_runtime_select ON %s FOR SELECT TO app_runtime USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id())',
            tbl
        );
        EXECUTE format(
            'CREATE POLICY p_srctx_select ON %s FOR SELECT TO core_source_tx_definer USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id())',
            tbl
        );
        EXECUTE format(
            'CREATE POLICY p_srctx_insert ON %s FOR INSERT TO core_source_tx_definer WITH CHECK (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id())',
            tbl
        );
        IF tbl <> 'core.closing_snapshot_lines' THEN
            EXECUTE format(
                'CREATE POLICY p_srctx_update ON %s FOR UPDATE TO core_source_tx_definer USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id()) WITH CHECK (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id())',
                tbl
            );
        END IF;
    END LOOP;
END
$$;

-- Supporting SELECT policies for core_source_tx_definer (needed by FK/trigger checks under FORCE RLS)
CREATE POLICY p_srctx_companies_sel ON core.companies FOR SELECT TO core_source_tx_definer USING (workspace_id = app_security.verify_user_seal_workspace());
CREATE POLICY p_srctx_fy_sel ON core.fiscal_years FOR SELECT TO core_source_tx_definer USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id());
CREATE POLICY p_srctx_fp_sel ON core.fiscal_periods FOR SELECT TO core_source_tx_definer USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id());
CREATE POLICY p_srctx_acc_sel ON core.accounts FOR SELECT TO core_source_tx_definer USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id());
-- Enables R1.4 FOR SHARE row lock under FORCE RLS while WITH CHECK (false) blocks ANY actual UPDATE
CREATE POLICY p_srctx_acc_for_share ON core.accounts FOR UPDATE TO core_source_tx_definer
    USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id())
    WITH CHECK (false);
CREATE POLICY p_srctx_adr_sel ON core.account_dimension_rules FOR SELECT TO core_source_tx_definer USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id());
CREATE POLICY p_srctx_ad_sel ON core.analytical_dimensions FOR SELECT TO core_source_tx_definer USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id());
CREATE POLICY p_srctx_curr_sel ON core.currencies FOR SELECT TO core_source_tx_definer USING (app_security.verify_user_seal_workspace() IS NOT NULL);
CREATE POLICY p_srctx_ar_sel ON core.approval_requests FOR SELECT TO core_source_tx_definer USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id());

-- 6 distinct SYSTEM_JOB policies for app_runtime
CREATE POLICY p_sysjob_outbox_dispatch ON sync_ops.sync_outbox_events
    FOR ALL TO app_runtime
    USING (workspace_id = app_security.verify_system_job('SYNC_OUTBOX_DISPATCH'))
    WITH CHECK (workspace_id = app_security.verify_system_job('SYNC_OUTBOX_DISPATCH'));
CREATE POLICY p_sysjob_inbox_apply ON sync_ops.sync_inbox_receipts
    FOR ALL TO app_runtime
    USING (workspace_id = app_security.verify_system_job('SYNC_INBOX_APPLY'))
    WITH CHECK (workspace_id = app_security.verify_system_job('SYNC_INBOX_APPLY'));
CREATE POLICY p_sysjob_backup_orch ON backup_ops.backup_jobs
    FOR ALL TO app_runtime
    USING (workspace_id = app_security.verify_system_job('BACKUP_ORCHESTRATION'))
    WITH CHECK (workspace_id = app_security.verify_system_job('BACKUP_ORCHESTRATION'));
CREATE POLICY p_sysjob_audit_anchor ON core.external_audit_anchors
    FOR INSERT TO app_runtime
    WITH CHECK (workspace_id = app_security.verify_system_job('AUDIT_ANCHOR_EXPORT'));
CREATE POLICY p_sysjob_session_cleanup ON core.user_sessions
    FOR DELETE TO app_runtime
    USING (workspace_id = app_security.verify_system_job('SESSION_CLEANUP'));
CREATE POLICY p_sysjob_retention_purge ON core.resource_access_logs
    FOR DELETE TO app_runtime
    USING (workspace_id = app_security.verify_system_job('RETENTION_PURGE'));

-- 7 INDEPENDENT RLS POLICIES FOR sync_agent_db
CREATE POLICY p_sync_nodes_agent_select ON sync_ops.sync_nodes
    FOR SELECT TO sync_agent_db
    USING (workspace_id = sync_ops.verified_sync_workspace_id() AND id = sync_ops.verified_sync_node_id());
CREATE POLICY p_sync_outbox_agent_select ON sync_ops.sync_outbox_events
    FOR SELECT TO sync_agent_db
    USING (workspace_id = sync_ops.verified_sync_workspace_id() AND primary_epoch = sync_ops.verified_sync_epoch());
CREATE POLICY p_sync_outbox_agent_insert ON sync_ops.sync_outbox_events
    FOR INSERT TO sync_agent_db
    WITH CHECK (workspace_id = sync_ops.verified_sync_workspace_id() AND primary_epoch = sync_ops.verified_sync_epoch());
CREATE POLICY p_sync_outbox_agent_update ON sync_ops.sync_outbox_events
    FOR UPDATE TO sync_agent_db
    USING (workspace_id = sync_ops.verified_sync_workspace_id() AND primary_epoch = sync_ops.verified_sync_epoch())
    WITH CHECK (workspace_id = sync_ops.verified_sync_workspace_id() AND primary_epoch = sync_ops.verified_sync_epoch());
CREATE POLICY p_sync_inbox_agent_select ON sync_ops.sync_inbox_receipts
    FOR SELECT TO sync_agent_db
    USING (workspace_id = sync_ops.verified_sync_workspace_id());
CREATE POLICY p_sync_inbox_agent_insert ON sync_ops.sync_inbox_receipts
    FOR INSERT TO sync_agent_db
    WITH CHECK (workspace_id = sync_ops.verified_sync_workspace_id() AND node_id = sync_ops.verified_sync_node_id() AND primary_epoch = sync_ops.verified_sync_epoch());
CREATE POLICY p_sync_inbox_agent_update ON sync_ops.sync_inbox_receipts
    FOR UPDATE TO sync_agent_db
    USING (workspace_id = sync_ops.verified_sync_workspace_id() AND node_id = sync_ops.verified_sync_node_id() AND primary_epoch = sync_ops.verified_sync_epoch())
    WITH CHECK (workspace_id = sync_ops.verified_sync_workspace_id() AND node_id = sync_ops.verified_sync_node_id() AND primary_epoch = sync_ops.verified_sync_epoch());
