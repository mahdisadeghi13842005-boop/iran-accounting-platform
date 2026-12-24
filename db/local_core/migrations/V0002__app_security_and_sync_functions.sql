-- LocalCore Migration V0002: AH-CANON-V1, secure_bytea_equals, context/authz seals, sync governance & 7 RLS policies
-- Zero top-level transaction control statements (BEGIN/COMMIT/ROLLBACK/START TRANSACTION).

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
        'AUDIT_ANCHOR_PAYLOAD'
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

-- Constant-time 32-byte comparison using Double-HMAC Blinding + 32-iteration XOR loop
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
-- 2. TIMEOUT POLICY & READ COMMITTED ASSERTIONS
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

-- =========================================================
-- 3. APP TX CONTEXT & SYSTEM JOB CONTEXT (app_security)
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
    FROM core._internal_security_seal_keys k
    WHERE k.key_id = p_key_id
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
    FROM core._internal_security_seal_keys k
    WHERE k.key_id = v_kid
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

    -- Check key existence, allowed_job_type, and ACTIVE status BEFORE consuming nonce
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

    -- Check Workspace & Company status BEFORE consuming nonce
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

    -- Verify HMAC proof BEFORE consuming nonce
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

    -- Consume nonce only AFTER all checks & HMAC passed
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
-- 4. SYNC_OPS: mTLS PARSING, INGRESS SEAL, 7-STEP CONTEXT & GOVERNANCE
-- =========================================================

CREATE OR REPLACE FUNCTION sync_ops.mtls_verified_cn()
RETURNS text
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    v_ssl boolean;
    v_ver text;
    v_dn text;
    v_cn text;
BEGIN
    SELECT s.ssl, s.version, s.client_dn
    INTO v_ssl, v_ver, v_dn
    FROM pg_catalog.pg_stat_ssl s
    WHERE s.pid = pg_catalog.pg_backend_pid();

    IF NOT COALESCE(v_ssl, false) OR v_ver IS DISTINCT FROM 'TLSv1.3' OR v_dn IS NULL THEN
        RETURN NULL;
    END IF;

    v_cn := pg_catalog.substring(v_dn FROM 'CN=([^,/]+)');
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
    v_ws text;
BEGIN
    v_cn := sync_ops.mtls_verified_cn();
    IF v_cn IS NULL OR v_cn !~ '^ah-sync-node:[0-9a-f-]{36}:[0-9a-f-]{36}$' THEN
        RETURN NULL;
    END IF;
    v_ws := pg_catalog.split_part(v_cn, ':', 2);
    RETURN v_ws::uuid;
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
    v_nid text;
BEGIN
    v_cn := sync_ops.mtls_verified_cn();
    IF v_cn IS NULL OR v_cn !~ '^ah-sync-node:[0-9a-f-]{36}:[0-9a-f-]{36}$' THEN
        RETURN NULL;
    END IF;
    v_nid := pg_catalog.split_part(v_cn, ':', 3);
    RETURN v_nid::uuid;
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
    -- Step 1: Verify live TLSv1.3 mTLS certificate CN
    v_ws := sync_ops.mtls_verified_workspace_id();
    v_nid := sync_ops.mtls_verified_node_id();
    IF v_ws IS NULL OR v_nid IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;

    -- Validate TTL & strict cert_serial format before any normalization/nonce
    IF p_ttl_seconds IS NULL OR p_ttl_seconds <= 0 OR p_ttl_seconds > 120 THEN
        RAISE EXCEPTION 'AH_INVALID_TTL' USING ERRCODE = '22023';
    END IF;
    v_norm_serial := app_security.normalize_cert_serial(p_cert_serial);

    -- Step 2: Check time window with clock_timestamp()
    v_now := pg_catalog.clock_timestamp();
    IF p_issued_at > v_now + interval '15 seconds' OR p_issued_at < v_now - interval '15 seconds' THEN
        RAISE EXCEPTION 'AH_CLOCK_SKEW_VIOLATION' USING ERRCODE = '22023';
    END IF;

    -- Step 3: Load node secret & status using ephemeral Ingress seal inside implicit savepoint block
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

    -- Step 4: Verify node HMAC proof strictly BEFORE consuming Nonce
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

    -- Step 5: Consume Nonce (only after mTLS + node status + time window + HMAC passed)
    INSERT INTO sync_ops._internal_sync_used_nonces (nonce_id, workspace_id, node_id, expires_at, used_at)
    VALUES (p_nonce_id, v_ws, v_nid, v_now + pg_catalog.make_interval(secs => p_ttl_seconds), v_now);

    -- Step 6: Acquire workspace-level SHARED advisory lock (key 4301)
    PERFORM pg_catalog.pg_advisory_xact_lock_shared(4301, app_security.workspace_lock_key(v_ws));

    -- Step 7: Re-read live status & epoch under lock inside ephemeral Ingress seal savepoint block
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

-- Defensive non-blocking lock protocol trigger on sync_ops.sync_nodes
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
            SELECT 1
            FROM pg_catalog.pg_locks l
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

-- Sync Governance Definer Functions (all take exclusive advisory lock 4301 BEFORE DML)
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
-- 5. RLS POLICIES (app_runtime, app_security_definer, SYSTEM_JOB, sync_agent_db, sync_ingress_definer, sync_governance_definer)
-- =========================================================

-- Definer policies on _internal_* tables (FORCE RLS stays ON; ZERO BYPASSRLS)
CREATE POLICY p_seal_keys_definer_select ON core._internal_security_seal_keys
    FOR SELECT TO app_security_definer USING (true);

CREATE POLICY p_job_keys_definer_select ON core._internal_system_job_keys
    FOR SELECT TO app_security_definer USING (true);

CREATE POLICY p_used_nonces_definer_all ON core._internal_used_nonces
    FOR ALL TO app_security_definer USING (true) WITH CHECK (true);

CREATE POLICY p_workspaces_definer_select ON core.workspaces
    FOR SELECT TO app_security_definer USING (true);
CREATE POLICY p_sessions_definer_select ON core.user_sessions
    FOR SELECT TO app_security_definer USING (true);
CREATE POLICY p_companies_definer_select ON core.companies
    FOR SELECT TO app_security_definer USING (true);
CREATE POLICY p_company_members_definer_select ON core.company_memberships
    FOR SELECT TO app_security_definer USING (true);
CREATE POLICY p_audit_grants_definer_select ON core.audit_access_grants
    FOR SELECT TO app_security_definer USING (true);

-- Ingress definer policies strictly scoped to verified ingress seal workspace
CREATE POLICY p_ingress_keys_definer_select ON sync_ops._internal_ingress_seal_keys
    FOR SELECT TO sync_ingress_definer USING (true);

CREATE POLICY p_node_secrets_ingress_select ON sync_ops._internal_node_secrets
    FOR SELECT TO sync_ingress_definer
    USING (workspace_id = sync_ops.verify_ingress_seal_workspace());

CREATE POLICY p_sync_nodes_ingress_select ON sync_ops.sync_nodes
    FOR SELECT TO sync_ingress_definer
    USING (workspace_id = sync_ops.verify_ingress_seal_workspace());

CREATE POLICY p_sync_nonces_ingress_all ON sync_ops._internal_sync_used_nonces
    FOR ALL TO sync_ingress_definer
    USING (workspace_id = sync_ops.mtls_verified_workspace_id())
    WITH CHECK (workspace_id = sync_ops.mtls_verified_workspace_id());

-- Governance definer policies on sync_ops.sync_nodes
CREATE POLICY p_sync_nodes_governance_all ON sync_ops.sync_nodes
    FOR ALL TO sync_governance_definer USING (true) WITH CHECK (true);

-- App runtime workspace/company scoped policies (Fail-Closed when seal missing/invalid)
CREATE POLICY p_workspaces_runtime_select ON core.workspaces
    FOR SELECT TO app_runtime USING (id = app_security.verify_user_seal_workspace());

CREATE POLICY p_users_runtime_select ON core.users
    FOR SELECT TO app_runtime USING (workspace_id = app_security.verify_user_seal_workspace());

CREATE POLICY p_sessions_runtime_select ON core.user_sessions
    FOR SELECT TO app_runtime USING (workspace_id = app_security.verify_user_seal_workspace());

CREATE POLICY p_companies_runtime_select ON core.companies
    FOR SELECT TO app_runtime
    USING (
        workspace_id = app_security.verify_user_seal_workspace()
        AND (
            app_security.verified_company_id() IS NULL
            OR id = app_security.verified_company_id()
        )
    );

CREATE POLICY p_accounts_runtime_select ON core.accounts
    FOR SELECT TO app_runtime
    USING (
        workspace_id = app_security.verify_user_seal_workspace()
        AND company_id = app_security.verified_company_id()
    );

CREATE POLICY p_accounts_runtime_write ON core.accounts
    FOR INSERT TO app_runtime
    WITH CHECK (
        workspace_id = app_security.verify_user_seal_workspace()
        AND company_id = app_security.verified_company_id()
        AND pg_catalog.current_setting('app.is_auditor', true) IS DISTINCT FROM 'true'
    );

CREATE POLICY p_accounts_runtime_update ON core.accounts
    FOR UPDATE TO app_runtime
    USING (
        workspace_id = app_security.verify_user_seal_workspace()
        AND company_id = app_security.verified_company_id()
        AND pg_catalog.current_setting('app.is_auditor', true) IS DISTINCT FROM 'true'
    )
    WITH CHECK (
        workspace_id = app_security.verify_user_seal_workspace()
        AND company_id = app_security.verified_company_id()
        AND pg_catalog.current_setting('app.is_auditor', true) IS DISTINCT FROM 'true'
    );

CREATE POLICY p_accounts_runtime_delete ON core.accounts
    FOR DELETE TO app_runtime
    USING (
        workspace_id = app_security.verify_user_seal_workspace()
        AND company_id = app_security.verified_company_id()
        AND pg_catalog.current_setting('app.is_auditor', true) IS DISTINCT FROM 'true'
    );

CREATE POLICY p_journal_entries_runtime_all ON core.journal_entries
    FOR ALL TO app_runtime
    USING (
        workspace_id = app_security.verify_user_seal_workspace()
        AND company_id = app_security.verified_company_id()
    )
    WITH CHECK (
        workspace_id = app_security.verify_user_seal_workspace()
        AND company_id = app_security.verified_company_id()
    );

CREATE POLICY p_staging_items_runtime_all ON core.staging_items
    FOR ALL TO app_runtime
    USING (
        workspace_id = app_security.verify_user_seal_workspace()
        AND company_id = app_security.verified_company_id()
    )
    WITH CHECK (
        workspace_id = app_security.verify_user_seal_workspace()
        AND company_id = app_security.verified_company_id()
    );

CREATE POLICY p_audit_logs_runtime_select ON core.audit_logs
    FOR SELECT TO app_runtime
    USING (workspace_id = app_security.verify_user_seal_workspace());

CREATE POLICY p_audit_anchors_runtime_select ON core.external_audit_anchors
    FOR SELECT TO app_runtime
    USING (workspace_id = app_security.verify_user_seal_workspace());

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

-- =========================================================
-- 7 INDEPENDENT RLS POLICIES FOR sync_agent_db
-- =========================================================
-- 1. sync_nodes: Node-Bound SELECT
CREATE POLICY p_sync_nodes_agent_select ON sync_ops.sync_nodes
    FOR SELECT TO sync_agent_db
    USING (
        workspace_id = sync_ops.verified_sync_workspace_id()
        AND id = sync_ops.verified_sync_node_id()
    );

-- 2. sync_outbox_events: Workspace-Wide Epoch-Gated SELECT
CREATE POLICY p_sync_outbox_agent_select ON sync_ops.sync_outbox_events
    FOR SELECT TO sync_agent_db
    USING (
        workspace_id = sync_ops.verified_sync_workspace_id()
        AND primary_epoch = sync_ops.verified_sync_epoch()
    );

-- 3. sync_outbox_events: Workspace-Wide Epoch-Gated INSERT
CREATE POLICY p_sync_outbox_agent_insert ON sync_ops.sync_outbox_events
    FOR INSERT TO sync_agent_db
    WITH CHECK (
        workspace_id = sync_ops.verified_sync_workspace_id()
        AND primary_epoch = sync_ops.verified_sync_epoch()
    );

-- 4. sync_outbox_events: Workspace-Wide Epoch-Gated UPDATE
CREATE POLICY p_sync_outbox_agent_update ON sync_ops.sync_outbox_events
    FOR UPDATE TO sync_agent_db
    USING (
        workspace_id = sync_ops.verified_sync_workspace_id()
        AND primary_epoch = sync_ops.verified_sync_epoch()
    )
    WITH CHECK (
        workspace_id = sync_ops.verified_sync_workspace_id()
        AND primary_epoch = sync_ops.verified_sync_epoch()
    );

-- 5. sync_inbox_receipts: Workspace-Wide SELECT
CREATE POLICY p_sync_inbox_agent_select ON sync_ops.sync_inbox_receipts
    FOR SELECT TO sync_agent_db
    USING (workspace_id = sync_ops.verified_sync_workspace_id());

-- 6. sync_inbox_receipts: Node+Epoch-Bound INSERT
CREATE POLICY p_sync_inbox_agent_insert ON sync_ops.sync_inbox_receipts
    FOR INSERT TO sync_agent_db
    WITH CHECK (
        workspace_id = sync_ops.verified_sync_workspace_id()
        AND node_id = sync_ops.verified_sync_node_id()
        AND primary_epoch = sync_ops.verified_sync_epoch()
    );

-- 7. sync_inbox_receipts: Node+Epoch-Bound UPDATE
CREATE POLICY p_sync_inbox_agent_update ON sync_ops.sync_inbox_receipts
    FOR UPDATE TO sync_agent_db
    USING (
        workspace_id = sync_ops.verified_sync_workspace_id()
        AND node_id = sync_ops.verified_sync_node_id()
        AND primary_epoch = sync_ops.verified_sync_epoch()
    )
    WITH CHECK (
        workspace_id = sync_ops.verified_sync_workspace_id()
        AND node_id = sync_ops.verified_sync_node_id()
        AND primary_epoch = sync_ops.verified_sync_epoch()
    );
