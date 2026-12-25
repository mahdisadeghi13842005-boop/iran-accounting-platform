-- CloudEdge Incremental Migration E0005: APPROVED Security Remediation Only
-- Baseline E0001..E0004 remain 100% UNCHANGED.
-- Covers: EDGE-DRIFT-01A..E, 02A, 02B, 03C, 03D1, 04C, 04B (Fencing ONLY — HMAC/Nonce ADR OPEN), 06A (E4), 06B (E6 Option 1).
-- Explicitly DOES NOT activate GATED items EDGE-DRIFT-04D or EDGE-DRIFT-06C (awaiting 04B ADR for _internal_edge_node_secrets).
-- Explicitly writes session_user WITHOUT pg_catalog. prefix in all policies.
-- Zero top-level transaction control statements.

-- =========================================================
-- 1. EDGE-DRIFT-03D1: HMAC-sealed AUTH_ATTEMPT context (replaces raw GUC)
-- =========================================================
CREATE OR REPLACE FUNCTION edge_security.verified_auth_attempt_workspace_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, edge_security, edge_identity, pg_temp
AS $$
DECLARE
    v_ws text;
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
    IF pg_catalog.current_setting('edge.ctx_mode', true) IS DISTINCT FROM 'AUTH_ATTEMPT' THEN
        RETURN NULL;
    END IF;
    v_ws := NULLIF(pg_catalog.current_setting('edge.auth_ws_id', true), '');
    v_kid := NULLIF(pg_catalog.current_setting('edge.auth_key_id', true), '');
    v_vxid := NULLIF(pg_catalog.current_setting('edge.auth_vxid', true), '');
    v_iat_str := NULLIF(pg_catalog.current_setting('edge.auth_issued_at', true), '');
    v_ttl_str := NULLIF(pg_catalog.current_setting('edge.auth_ttl_seconds', true), '');
    v_mac_hex := NULLIF(pg_catalog.current_setting('edge.auth_mac', true), '');

    IF v_ws IS NULL OR v_kid IS NULL OR v_vxid IS NULL OR v_iat_str IS NULL OR v_ttl_str IS NULL OR v_mac_hex IS NULL THEN
        RETURN NULL;
    END IF;
    IF v_vxid IS DISTINCT FROM edge_security.current_virtualxid() THEN
        RETURN NULL;
    END IF;

    v_iat := v_iat_str::timestamptz;
    v_ttl := v_ttl_str::integer;
    IF v_ttl <= 0 OR v_ttl > 60 OR v_iat + pg_catalog.make_interval(secs => v_ttl) <= pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;

    SELECT k.key_secret INTO v_secret
    FROM edge_identity._internal_edge_seal_keys k
    WHERE k.key_id = v_kid
      AND k.key_domain = 'GATEWAY_WS_ASSERTION_V2'
      AND k.status IN ('ACTIVE', 'VERIFY_ONLY');
    IF v_secret IS NULL THEN
        RETURN NULL;
    END IF;

    v_msg := edge_security.build_canon_v1('EDGE_AUTH_ATTEMPT_SEAL', ARRAY[
        edge_security.canon_field_uuid(v_ws::uuid),
        edge_security.canon_field_text(v_vxid),
        edge_security.canon_field_timestamptz(v_iat),
        edge_security.canon_field_int64(v_ttl::bigint),
        edge_security.canon_field_text(v_kid)
    ]);
    IF NOT edge_security.secure_bytea_equals(pg_catalog.decode(v_mac_hex, 'hex'), extensions.hmac(v_msg, v_secret, 'sha256')) THEN
        RETURN NULL;
    END IF;
    RETURN v_ws::uuid;
EXCEPTION WHEN OTHERS THEN
    RETURN NULL;
END;
$$;

-- Helper to clear all AUTH_ATTEMPT GUCs cleanly
CREATE OR REPLACE FUNCTION edge_security.clear_auth_attempt_seal()
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    PERFORM pg_catalog.set_config('edge.ctx_mode', '', true);
    PERFORM pg_catalog.set_config('edge.auth_ws_id', '', true);
    PERFORM pg_catalog.set_config('edge.auth_key_id', '', true);
    PERFORM pg_catalog.set_config('edge.auth_vxid', '', true);
    PERFORM pg_catalog.set_config('edge.auth_issued_at', '', true);
    PERFORM pg_catalog.set_config('edge.auth_ttl_seconds', '', true);
    PERFORM pg_catalog.set_config('edge.auth_mac', '', true);
END;
$$;

-- Update authenticate_portal_user to mint HMAC-sealed AUTH_ATTEMPT and clear in ALL exit/EXCEPTION paths
CREATE OR REPLACE FUNCTION edge_security.authenticate_portal_user(
    p_workspace_id uuid,
    p_email text,
    p_password_hash_input text,
    p_company_id uuid,
    p_assertion_key_id text,
    p_assertion_nonce text,
    p_assertion_issued_at timestamptz,
    p_assertion_expires_at timestamptz,
    p_assertion_mac bytea,
    p_session_token_sha256 bytea
)
RETURNS TABLE (
    ok boolean,
    reason_code text,
    session_id uuid,
    user_credential_id uuid,
    authz_version bigint
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, edge_security, edge_identity, pg_temp
AS $$
DECLARE
    v_secret bytea;
    v_now timestamptz;
    v_email_norm text;
    v_email_sha bytea;
    v_msg bytea;
    v_expected bytea;
    v_vxid text;
    v_auth_msg bytea;
    v_auth_mac bytea;
    v_cred record;
    v_snap record;
    v_role record;
    v_sess_id uuid;
    v_eff_perms text[];
    v_new_fails integer;
    v_new_status text;
BEGIN
    IF p_workspace_id IS NULL OR p_email IS NULL OR p_assertion_nonce IS NULL OR p_assertion_mac IS NULL THEN
        RAISE EXCEPTION 'AH_ASSERTION_MISSING_REQUIRED_FIELD' USING ERRCODE = '22023';
    END IF;

    v_now := pg_catalog.clock_timestamp();
    IF p_assertion_expires_at <= p_assertion_issued_at
       OR (p_assertion_expires_at - p_assertion_issued_at) > interval '30 seconds' THEN
        RAISE EXCEPTION 'AH_ASSERTION_TTL_INVALID' USING ERRCODE = '22023';
    END IF;
    IF p_assertion_expires_at <= v_now OR p_assertion_issued_at > v_now + interval '15 seconds' THEN
        RAISE EXCEPTION 'AH_ASSERTION_EXPIRED_OR_SKEWED' USING ERRCODE = '28000';
    END IF;

    SELECT k.key_secret INTO v_secret
    FROM edge_identity._internal_edge_seal_keys k
    WHERE k.key_id = p_assertion_key_id
      AND k.key_domain = 'GATEWAY_WS_ASSERTION_V2'
      AND k.status = 'ACTIVE';
    IF v_secret IS NULL THEN
        RAISE EXCEPTION 'AH_ASSERTION_KEY_INVALID' USING ERRCODE = '28000';
    END IF;

    v_email_norm := edge_security.normalize_portal_email(p_email);
    v_email_sha := pg_catalog.sha256(pg_catalog.convert_to(v_email_norm, 'UTF8'));

    v_msg := edge_security.build_canon_v1('EDGE_INGRESS_PROOF', ARRAY[
        edge_security.canon_field_text('GATEWAY_WS_ASSERTION_V2'),
        edge_security.canon_field_uuid(p_workspace_id),
        edge_security.canon_field_bytes(v_email_sha),
        edge_security.canon_field_text(p_assertion_nonce),
        edge_security.canon_field_timestamptz(p_assertion_issued_at),
        edge_security.canon_field_timestamptz(p_assertion_expires_at),
        edge_security.canon_field_text(p_assertion_key_id)
    ]);
    v_expected := extensions.hmac(v_msg, v_secret, 'sha256');
    IF NOT edge_security.secure_bytea_equals(p_assertion_mac, v_expected) THEN
        RAISE EXCEPTION 'AH_ASSERTION_HMAC_INVALID' USING ERRCODE = '28000';
    END IF;

    -- Commit-Always nonce consumption in outer TX
    BEGIN
        INSERT INTO edge_identity._internal_edge_used_nonces (nonce_id, scope_code, workspace_id, node_id, expires_at, used_at)
        VALUES (p_assertion_nonce, 'GATEWAY_WS_ASSERTION_V2', p_workspace_id, NULL, p_assertion_expires_at, v_now);
    EXCEPTION WHEN unique_violation THEN
        RAISE EXCEPTION 'AH_ASSERTION_NONCE_REPLAYED' USING ERRCODE = '28000';
    END;

    v_vxid := edge_security.current_virtualxid();
    v_auth_msg := edge_security.build_canon_v1('EDGE_AUTH_ATTEMPT_SEAL', ARRAY[
        edge_security.canon_field_uuid(p_workspace_id),
        edge_security.canon_field_text(v_vxid),
        edge_security.canon_field_timestamptz(v_now),
        edge_security.canon_field_int64(30::bigint),
        edge_security.canon_field_text(p_assertion_key_id)
    ]);
    v_auth_mac := extensions.hmac(v_auth_msg, v_secret, 'sha256');

    BEGIN
        PERFORM pg_catalog.set_config('edge.ctx_mode', 'AUTH_ATTEMPT', true);
        PERFORM pg_catalog.set_config('edge.auth_ws_id', p_workspace_id::text, true);
        PERFORM pg_catalog.set_config('edge.auth_key_id', p_assertion_key_id, true);
        PERFORM pg_catalog.set_config('edge.auth_vxid', v_vxid, true);
        PERFORM pg_catalog.set_config('edge.auth_issued_at', pg_catalog.to_char(v_now AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), true);
        PERFORM pg_catalog.set_config('edge.auth_ttl_seconds', '30', true);
        PERFORM pg_catalog.set_config('edge.auth_mac', pg_catalog.encode(v_auth_mac, 'hex'), true);

        SELECT c.* INTO v_cred
        FROM edge_identity.portal_user_credentials c
        WHERE c.workspace_id = p_workspace_id
          AND c.email_normalized = v_email_norm
        FOR UPDATE;

        IF NOT FOUND THEN
            PERFORM edge_security.clear_auth_attempt_seal();
            RETURN QUERY SELECT false, 'AUTH_FAILED'::text, NULL::uuid, NULL::uuid, NULL::bigint;
            RETURN;
        END IF;

        IF v_cred.account_status <> 'ACTIVE' THEN
            PERFORM edge_security.clear_auth_attempt_seal();
            RETURN QUERY SELECT false, ('ACCOUNT_' || v_cred.account_status)::text, NULL::uuid, v_cred.id, v_cred.authz_version;
            RETURN;
        END IF;

        IF NOT edge_security.secure_bytea_equals(
            pg_catalog.sha256(pg_catalog.convert_to(COALESCE(p_password_hash_input, ''), 'UTF8')),
            pg_catalog.sha256(pg_catalog.convert_to(v_cred.password_hash, 'UTF8'))
        ) THEN
            v_new_fails := v_cred.failed_login_count + 1;
            IF v_new_fails >= 5 THEN
                v_new_status := 'LOCKED';
                UPDATE edge_identity.portal_user_credentials
                SET failed_login_count = v_new_fails,
                    account_status = v_new_status,
                    locked_until = v_now + interval '15 minutes',
                    authz_version = v_cred.authz_version + 1,
                    updated_at = v_now
                WHERE workspace_id = p_workspace_id AND id = v_cred.id;
            ELSE
                UPDATE edge_identity.portal_user_credentials
                SET failed_login_count = v_new_fails,
                    updated_at = v_now
                WHERE workspace_id = p_workspace_id AND id = v_cred.id;
            END IF;
            PERFORM edge_security.clear_auth_attempt_seal();
            RETURN QUERY SELECT false, 'AUTH_FAILED'::text, NULL::uuid, v_cred.id, v_cred.authz_version;
            RETURN;
        END IF;

        SELECT s.* INTO v_snap
        FROM edge_identity.edge_authorization_snapshots s
        WHERE s.workspace_id = p_workspace_id
          AND s.user_credential_id = v_cred.id
          AND s.company_id = p_company_id
          AND s.is_active
          AND s.revoked_at IS NULL
          AND s.expected_user_authz_version = v_cred.authz_version;

        IF NOT FOUND THEN
            PERFORM edge_security.clear_auth_attempt_seal();
            RETURN QUERY SELECT false, 'AUTHZ_SNAPSHOT_STALE_OR_MISSING'::text, NULL::uuid, v_cred.id, v_cred.authz_version;
            RETURN;
        END IF;

        SELECT r.* INTO v_role
        FROM edge_identity.portal_roles r
        WHERE r.workspace_id = p_workspace_id
          AND r.id = v_snap.expected_role_id
          AND r.role_version = v_snap.expected_role_version
          AND r.is_active;

        IF NOT FOUND THEN
            PERFORM edge_security.clear_auth_attempt_seal();
            RETURN QUERY SELECT false, 'ROLE_VERSION_MISMATCH'::text, NULL::uuid, v_cred.id, v_cred.authz_version;
            RETURN;
        END IF;

        SELECT pg_catalog.array_agg(p) INTO v_eff_perms
        FROM (
            SELECT x AS p FROM pg_catalog.unnest(v_role.allowed_permissions) x
            INTERSECT
            SELECT y AS p FROM pg_catalog.unnest(v_snap.effective_permissions) y
        ) sub;

        IF v_eff_perms IS NULL OR pg_catalog.cardinality(v_eff_perms) = 0 THEN
            PERFORM edge_security.clear_auth_attempt_seal();
            RETURN QUERY SELECT false, 'EMPTY_EFFECTIVE_PERMISSIONS'::text, NULL::uuid, v_cred.id, v_cred.authz_version;
            RETURN;
        END IF;

        UPDATE edge_identity.portal_user_credentials
        SET failed_login_count = 0, last_login_at = v_now, updated_at = v_now
        WHERE workspace_id = p_workspace_id AND id = v_cred.id;

        v_sess_id := pg_catalog.gen_random_uuid();
        INSERT INTO edge_identity.portal_sessions (
            id, workspace_id, user_credential_id, company_id, role_id, actor_scope,
            issued_user_authz_version, token_sha256, status, issued_at, expires_at
        ) VALUES (
            v_sess_id, p_workspace_id, v_cred.id, p_company_id, v_role.id, v_role.actor_scope,
            v_cred.authz_version, p_session_token_sha256, 'ACTIVE', v_now, v_now + interval '8 hours'
        );

        PERFORM edge_security.clear_auth_attempt_seal();
        RETURN QUERY SELECT true, 'OK'::text, v_sess_id, v_cred.id, v_cred.authz_version;
        RETURN;
    EXCEPTION WHEN OTHERS THEN
        PERFORM edge_security.clear_auth_attempt_seal();
        RETURN QUERY SELECT false, ('SUBTX_ERROR:' || SQLSTATE)::text, NULL::uuid, NULL::uuid, NULL::bigint;
        RETURN;
    END;
END;
$$;

-- =========================================================
-- 2. EDGE-DRIFT-04C: Live validation of E1..E5, E1∩E4, and session ownership in set_edge_portal_tx_context
-- =========================================================
CREATE OR REPLACE FUNCTION edge_security.set_edge_portal_tx_context(
    p_workspace_id uuid,
    p_user_id uuid,
    p_company_id uuid,
    p_session_id uuid,
    p_actor_scope text,
    p_key_id text,
    p_issued_at timestamptz,
    p_ttl_seconds integer
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, edge_security, edge_identity, pg_temp
AS $$
DECLARE
    v_secret bytea;
    v_vxid text;
    v_now timestamptz;
    v_msg bytea;
    v_mac bytea;
    v_ws_status text;
    v_sess record;
    v_cred record;
    v_snap record;
    v_role record;
    v_eff_cnt integer;
BEGIN
    IF p_workspace_id IS NULL OR p_user_id IS NULL OR p_company_id IS NULL OR p_session_id IS NULL
       OR NULLIF(p_actor_scope, '') IS NULL OR NULLIF(p_key_id, '') IS NULL THEN
        RAISE EXCEPTION 'AH_PORTAL_CONTEXT_FIELD_REQUIRED' USING ERRCODE = '22023';
    END IF;
    IF p_ttl_seconds IS NULL OR p_ttl_seconds <= 0 OR p_ttl_seconds > 120 THEN
        RAISE EXCEPTION 'AH_INVALID_TTL' USING ERRCODE = '22023';
    END IF;
    v_now := pg_catalog.clock_timestamp();
    IF p_issued_at > v_now + interval '15 seconds' OR p_issued_at < v_now - interval '15 seconds' THEN
        RAISE EXCEPTION 'AH_CLOCK_SKEW_VIOLATION' USING ERRCODE = '22023';
    END IF;
    IF p_issued_at + pg_catalog.make_interval(secs => p_ttl_seconds) <= v_now THEN
        RAISE EXCEPTION 'AH_CONTEXT_EXPIRED' USING ERRCODE = '28000';
    END IF;

    SELECT k.key_secret INTO v_secret
    FROM edge_identity._internal_edge_seal_keys k
    WHERE k.key_id = p_key_id AND k.key_domain = 'EDGE_TX_SEAL' AND k.status = 'ACTIVE';
    IF v_secret IS NULL THEN
        RAISE EXCEPTION 'AH_EDGE_SEAL_KEY_INVALID' USING ERRCODE = '28000';
    END IF;

    -- Mint seal FIRST so RLS policies on E1..E5 authorize this SECURITY DEFINER lookup cleanly
    v_vxid := edge_security.current_virtualxid();
    v_msg := edge_security.build_canon_v1('EDGE_TX_SEAL', ARRAY[
        edge_security.canon_field_uuid(p_workspace_id),
        edge_security.canon_field_uuid(p_user_id),
        edge_security.canon_field_uuid(p_company_id),
        edge_security.canon_field_uuid(p_session_id),
        edge_security.canon_field_text(p_actor_scope),
        edge_security.canon_field_text(v_vxid),
        edge_security.canon_field_timestamptz(p_issued_at),
        edge_security.canon_field_int64(p_ttl_seconds::bigint),
        edge_security.canon_field_text(p_key_id)
    ]);
    v_mac := extensions.hmac(v_msg, v_secret, 'sha256');

    PERFORM pg_catalog.set_config('edge.ctx_mode', 'PORTAL', true);
    PERFORM pg_catalog.set_config('edge.workspace_id', p_workspace_id::text, true);
    PERFORM pg_catalog.set_config('edge.user_id', p_user_id::text, true);
    PERFORM pg_catalog.set_config('edge.company_id', p_company_id::text, true);
    PERFORM pg_catalog.set_config('edge.session_id', p_session_id::text, true);
    PERFORM pg_catalog.set_config('edge.actor_scope', p_actor_scope, true);
    PERFORM pg_catalog.set_config('edge.seal_key_id', p_key_id, true);
    PERFORM pg_catalog.set_config('edge.seal_vxid', v_vxid, true);
    PERFORM pg_catalog.set_config('edge.seal_issued_at', pg_catalog.to_char(p_issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), true);
    PERFORM pg_catalog.set_config('edge.seal_ttl_seconds', p_ttl_seconds::text, true);
    PERFORM pg_catalog.set_config('edge.seal_mac', pg_catalog.encode(v_mac, 'hex'), true);

    BEGIN
        -- Live E5 validation: Workspace must be ACTIVE
        SELECT w.workspace_status INTO v_ws_status
        FROM edge_identity.edge_sync_epoch_state w
        WHERE w.workspace_id = p_workspace_id;
        IF v_ws_status IS DISTINCT FROM 'ACTIVE' THEN
            RAISE EXCEPTION 'AH_WORKSPACE_NOT_ACTIVE' USING ERRCODE = '42501';
        END IF;

        -- Live E3 validation: Session ownership, company_id, actor_scope, ACTIVE, not revoked, not expired
        SELECT s.* INTO v_sess
        FROM edge_identity.portal_sessions s
        WHERE s.workspace_id = p_workspace_id
          AND s.id = p_session_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'AH_SESSION_NOT_FOUND' USING ERRCODE = '28000';
        END IF;
        IF v_sess.user_credential_id IS DISTINCT FROM p_user_id THEN
            RAISE EXCEPTION 'AH_SESSION_OWNER_MISMATCH' USING ERRCODE = '42501';
        END IF;
        IF v_sess.company_id IS DISTINCT FROM p_company_id THEN
            RAISE EXCEPTION 'AH_SESSION_COMPANY_MISMATCH' USING ERRCODE = '42501';
        END IF;
        IF v_sess.actor_scope IS DISTINCT FROM p_actor_scope THEN
            RAISE EXCEPTION 'AH_SESSION_ACTOR_SCOPE_MISMATCH' USING ERRCODE = '42501';
        END IF;
        IF v_sess.status = 'REVOKED' OR v_sess.revoked_at IS NOT NULL THEN
            RAISE EXCEPTION 'AH_SESSION_REVOKED' USING ERRCODE = '28000';
        END IF;
        IF v_sess.status <> 'ACTIVE' OR v_sess.expires_at <= v_now THEN
            RAISE EXCEPTION 'AH_SESSION_EXPIRED' USING ERRCODE = '28000';
        END IF;

        -- Live E2 validation: distinguish SUSPENDED vs LOCKED vs REVOKED; match authz_version
        SELECT c.* INTO v_cred
        FROM edge_identity.portal_user_credentials c
        WHERE c.workspace_id = p_workspace_id AND c.id = p_user_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'AH_USER_NOT_FOUND' USING ERRCODE = '28000';
        END IF;
        IF v_cred.account_status = 'SUSPENDED' THEN
            RAISE EXCEPTION 'AH_ACCOUNT_SUSPENDED' USING ERRCODE = '42501';
        ELSIF v_cred.account_status = 'LOCKED' THEN
            RAISE EXCEPTION 'AH_ACCOUNT_LOCKED' USING ERRCODE = '42501';
        ELSIF v_cred.account_status <> 'ACTIVE' THEN
            RAISE EXCEPTION 'AH_ACCOUNT_NOT_ACTIVE' USING ERRCODE = '42501';
        END IF;
        IF v_cred.authz_version IS DISTINCT FROM v_sess.issued_user_authz_version THEN
            RAISE EXCEPTION 'AH_SESSION_AUTHZ_VERSION_STALE' USING ERRCODE = '28000';
        END IF;

        -- Live E4 validation
        SELECT sn.* INTO v_snap
        FROM edge_identity.edge_authorization_snapshots sn
        WHERE sn.workspace_id = p_workspace_id
          AND sn.user_credential_id = p_user_id
          AND sn.company_id = p_company_id
          AND sn.actor_scope = p_actor_scope
          AND sn.expected_role_id = v_sess.role_id
          AND sn.expected_user_authz_version = v_cred.authz_version
          AND sn.is_active = true
          AND sn.revoked_at IS NULL;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'AH_AUTHZ_SNAPSHOT_STALE_OR_MISSING' USING ERRCODE = '42501';
        END IF;

        -- Live E1 validation
        SELECT r.* INTO v_role
        FROM edge_identity.portal_roles r
        WHERE r.workspace_id = p_workspace_id
          AND r.id = v_sess.role_id
          AND r.role_version = v_snap.expected_role_version
          AND r.actor_scope = p_actor_scope
          AND r.is_active = true;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'AH_ROLE_INACTIVE_OR_VERSION_MISMATCH' USING ERRCODE = '42501';
        END IF;

        -- Live E1 ∩ E4 non-empty effective permissions
        SELECT count(*) INTO v_eff_cnt
        FROM (
            SELECT x FROM pg_catalog.unnest(v_role.allowed_permissions) x
            INTERSECT
            SELECT y FROM pg_catalog.unnest(v_snap.effective_permissions) y
        ) sub;
        IF v_eff_cnt = 0 THEN
            RAISE EXCEPTION 'AH_EMPTY_EFFECTIVE_PERMISSIONS' USING ERRCODE = '42501';
        END IF;
    EXCEPTION WHEN OTHERS THEN
        PERFORM pg_catalog.set_config('edge.ctx_mode', '', true);
        PERFORM pg_catalog.set_config('edge.workspace_id', '', true);
        PERFORM pg_catalog.set_config('edge.user_id', '', true);
        PERFORM pg_catalog.set_config('edge.company_id', '', true);
        PERFORM pg_catalog.set_config('edge.session_id', '', true);
        PERFORM pg_catalog.set_config('edge.actor_scope', '', true);
        PERFORM pg_catalog.set_config('edge.seal_key_id', '', true);
        PERFORM pg_catalog.set_config('edge.seal_vxid', '', true);
        PERFORM pg_catalog.set_config('edge.seal_issued_at', '', true);
        PERFORM pg_catalog.set_config('edge.seal_ttl_seconds', '', true);
        PERFORM pg_catalog.set_config('edge.seal_mac', '', true);
        RAISE;
    END;
END;
$$;

-- =========================================================
-- 3. EDGE-DRIFT-02B: Fix IDOR in portal_update_user_credential
-- =========================================================
CREATE OR REPLACE FUNCTION edge_security.portal_update_user_credential(
    p_user_credential_id uuid,
    p_new_password_hash text DEFAULT NULL,
    p_new_mfa_enabled boolean DEFAULT NULL,
    p_new_display_name_fa text DEFAULT NULL,
    p_new_email text DEFAULT NULL,
    p_bump_authz_version boolean DEFAULT true
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_identity, pg_temp
AS $$
DECLARE
    v_ws uuid := edge_security.verified_portal_workspace_id();
    v_uid uuid := edge_security.verified_portal_user_id();
    v_cur record;
    v_new_ver bigint;
BEGIN
    IF v_ws IS NULL OR v_uid IS NULL THEN
        RAISE EXCEPTION 'AH_PORTAL_CONTEXT_REQUIRED' USING ERRCODE = '42501';
    END IF;
    -- EDGE-DRIFT-02B: Strictly prevent User A from mutating User B's credential
    IF p_user_credential_id IS DISTINCT FROM v_uid THEN
        RAISE EXCEPTION 'AH_IDOR_FORBIDDEN' USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_cur FROM edge_identity.portal_user_credentials
    WHERE workspace_id = v_ws AND id = v_uid FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AH_USER_NOT_FOUND' USING ERRCODE = '22023';
    END IF;
    v_new_ver := CASE WHEN p_bump_authz_version THEN v_cur.authz_version + 1 ELSE v_cur.authz_version END;
    UPDATE edge_identity.portal_user_credentials
    SET password_hash = COALESCE(p_new_password_hash, password_hash),
        mfa_enabled = COALESCE(p_new_mfa_enabled, mfa_enabled),
        display_name_fa = COALESCE(p_new_display_name_fa, display_name_fa),
        email_normalized = CASE WHEN p_new_email IS NOT NULL THEN edge_security.normalize_portal_email(p_new_email) ELSE email_normalized END,
        authz_version = v_new_ver,
        updated_at = pg_catalog.clock_timestamp()
    WHERE workspace_id = v_ws AND id = v_uid;
    RETURN v_new_ver;
END;
$$;

-- =========================================================
-- 4. EDGE-DRIFT-04B: Live E5 Fencing Helper (active_primary_node_id, workspace ACTIVE, FOR SHARE race guard)
--    NOTE: _internal_edge_node_secrets HMAC/Nonce ADR decision remains OPEN (DESIGN PENDING).
-- =========================================================
CREATE OR REPLACE FUNCTION edge_security.lock_and_verify_active_sync_primary(
    p_workspace_id uuid,
    p_node_id uuid,
    p_expected_epoch bigint DEFAULT NULL
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_identity, pg_temp
AS $$
DECLARE
    v_state record;
BEGIN
    IF p_workspace_id IS NULL OR p_node_id IS NULL THEN
        RAISE EXCEPTION 'AH_SYNC_FENCING_CONTEXT_REQUIRED' USING ERRCODE = '28000';
    END IF;

    -- Acquire FOR SHARE row lock on E5 to serialize against concurrent P0 Promotion (FOR UPDATE / UPDATE)
    SELECT w.workspace_status, w.active_primary_node_id, w.active_primary_epoch
    INTO v_state
    FROM edge_identity.edge_sync_epoch_state w
    WHERE w.workspace_id = p_workspace_id
    FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'AH_WORKSPACE_NOT_FOUND' USING ERRCODE = '42501';
    END IF;
    IF v_state.workspace_status IS DISTINCT FROM 'ACTIVE' THEN
        RAISE EXCEPTION 'AH_WORKSPACE_NOT_ACTIVE: %', v_state.workspace_status USING ERRCODE = '42501';
    END IF;
    IF v_state.active_primary_node_id IS DISTINCT FROM p_node_id THEN
        RAISE EXCEPTION 'AH_SYNC_NODE_FENCED_NOT_PRIMARY' USING ERRCODE = '42501';
    END IF;
    IF p_expected_epoch IS NOT NULL AND p_expected_epoch IS DISTINCT FROM v_state.active_primary_epoch THEN
        RAISE EXCEPTION 'AH_STALE_OR_FUTURE_SYNC_EPOCH: expected %, got %', v_state.active_primary_epoch, p_expected_epoch
            USING ERRCODE = '42501';
    END IF;

    RETURN v_state.active_primary_epoch;
END;
$$;

-- EDGE-DRIFT-02A: Move Sync E2 update path strictly under edge_security_definer (zero E2 access for edge_sync_definer!)
CREATE OR REPLACE FUNCTION edge_identity.sync_update_user_authz_state(
    p_user_credential_id uuid,
    p_new_role_id uuid DEFAULT NULL,
    p_new_account_status text DEFAULT NULL,
    p_new_email text DEFAULT NULL,
    p_bump_authz_version boolean DEFAULT true
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_identity, pg_temp
AS $$
DECLARE
    v_ws uuid := edge_security.mtls_verified_workspace_id();
    v_nid uuid := edge_security.mtls_verified_node_id();
    v_cur record;
    v_new_ver bigint;
BEGIN
    IF v_ws IS NULL OR v_nid IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;
    PERFORM edge_security.lock_and_verify_active_sync_primary(v_ws, v_nid, NULL);

    SELECT * INTO v_cur FROM edge_identity.portal_user_credentials
    WHERE workspace_id = v_ws AND id = p_user_credential_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AH_USER_NOT_FOUND' USING ERRCODE = '22023';
    END IF;
    v_new_ver := CASE WHEN p_bump_authz_version THEN v_cur.authz_version + 1 ELSE v_cur.authz_version END;
    UPDATE edge_identity.portal_user_credentials
    SET role_id = COALESCE(p_new_role_id, role_id),
        account_status = COALESCE(p_new_account_status, account_status),
        email_normalized = CASE WHEN p_new_email IS NOT NULL THEN edge_security.normalize_portal_email(p_new_email) ELSE email_normalized END,
        authz_version = v_new_ver,
        updated_at = pg_catalog.clock_timestamp()
    WHERE workspace_id = v_ws AND id = p_user_credential_id;
    RETURN v_new_ver;
END;
$$;

-- Apply live Fencing to E7 & E8 sync functions (note: E8 purge_eligible remains GATED on 04B ADR)
CREATE OR REPLACE FUNCTION edge_staging.lease_next_upload_buffer(
    p_lease_seconds integer DEFAULT 60
)
RETURNS TABLE (
    upload_id uuid,
    pull_lease_id uuid,
    pull_lease_expires_at timestamptz,
    pull_attempt_count integer
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_staging, pg_temp
AS $$
DECLARE
    v_ws uuid := edge_security.mtls_verified_workspace_id();
    v_nid uuid := edge_security.mtls_verified_node_id();
    v_now timestamptz := pg_catalog.clock_timestamp();
    v_target uuid;
    v_lease uuid := pg_catalog.gen_random_uuid();
    v_exp timestamptz;
    v_att integer;
BEGIN
    IF v_ws IS NULL OR v_nid IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;
    PERFORM edge_security.lock_and_verify_active_sync_primary(v_ws, v_nid, NULL);

    IF p_lease_seconds IS NULL OR p_lease_seconds <= 0 OR p_lease_seconds > 300 THEN
        RAISE EXCEPTION 'AH_INVALID_LEASE_TTL' USING ERRCODE = '22023';
    END IF;

    SELECT b.id INTO v_target
    FROM edge_staging.portal_upload_buffers b
    WHERE b.workspace_id = v_ws
      AND (
          b.sync_status = 'PENDING_SYNC'
          OR (b.sync_status = 'LEASED' AND b.pull_lease_expires_at <= v_now)
      )
    ORDER BY b.created_at ASC, b.id ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1;

    IF v_target IS NULL THEN
        RETURN;
    END IF;

    v_exp := v_now + pg_catalog.make_interval(secs => p_lease_seconds);
    UPDATE edge_staging.portal_upload_buffers b
    SET sync_status = 'LEASED',
        pulled_by_node_id = v_nid,
        pull_lease_id = v_lease,
        pull_leased_at = v_now,
        pull_lease_expires_at = v_exp,
        pull_attempt_count = b.pull_attempt_count + 1
    WHERE b.id = v_target AND b.workspace_id = v_ws
    RETURNING b.pull_attempt_count INTO v_att;

    RETURN QUERY SELECT v_target, v_lease, v_exp, v_att;
END;
$$;

CREATE OR REPLACE FUNCTION edge_staging.release_upload_buffer_lease(
    p_upload_id uuid,
    p_lease_id uuid
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_staging, pg_temp
AS $$
DECLARE
    v_ws uuid := edge_security.mtls_verified_workspace_id();
    v_nid uuid := edge_security.mtls_verified_node_id();
    v_rec record;
BEGIN
    IF v_ws IS NULL OR v_nid IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;
    PERFORM edge_security.lock_and_verify_active_sync_primary(v_ws, v_nid, NULL);

    SELECT * INTO v_rec FROM edge_staging.portal_upload_buffers b
    WHERE b.workspace_id = v_ws AND b.id = p_upload_id FOR UPDATE;
    IF NOT FOUND OR v_rec.sync_status <> 'LEASED' THEN
        RAISE EXCEPTION 'AH_E7_NOT_LEASED' USING ERRCODE = '23514';
    END IF;
    IF v_rec.pulled_by_node_id IS DISTINCT FROM v_nid OR v_rec.pull_lease_id IS DISTINCT FROM p_lease_id THEN
        RAISE EXCEPTION 'AH_E7_RELEASE_NOT_OWNER' USING ERRCODE = '42501';
    END IF;
    UPDATE edge_staging.portal_upload_buffers
    SET sync_status = 'PENDING_SYNC',
        pulled_by_node_id = NULL,
        pull_lease_id = NULL,
        pull_leased_at = NULL,
        pull_lease_expires_at = NULL
    WHERE workspace_id = v_ws AND id = p_upload_id;
END;
$$;

CREATE OR REPLACE FUNCTION edge_staging.confirm_upload_buffer_receipt(
    p_upload_id uuid,
    p_lease_id uuid,
    p_local_receipt_id uuid,
    p_retention_expires_at timestamptz
)
RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_staging, pg_temp
AS $$
DECLARE
    v_ws uuid := edge_security.mtls_verified_workspace_id();
    v_nid uuid := edge_security.mtls_verified_node_id();
    v_now timestamptz := pg_catalog.clock_timestamp();
    v_rec record;
BEGIN
    IF v_ws IS NULL OR v_nid IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;
    PERFORM edge_security.lock_and_verify_active_sync_primary(v_ws, v_nid, NULL);

    SELECT * INTO v_rec FROM edge_staging.portal_upload_buffers b
    WHERE b.workspace_id = v_ws AND b.id = p_upload_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AH_E7_NOT_FOUND' USING ERRCODE = '22023';
    END IF;

    IF v_rec.sync_status IN ('RECEIPT_CONFIRMED', 'PURGE_ELIGIBLE') THEN
        IF v_rec.pulled_by_node_id = v_nid
           AND v_rec.pull_lease_id = p_lease_id
           AND v_rec.local_receipt_id = p_local_receipt_id THEN
            RETURN 'IDEMPOTENT_OK';
        END IF;
        RAISE EXCEPTION 'AH_E7_IDEMPOTENCY_CONFLICT' USING ERRCODE = '23505';
    END IF;

    IF v_rec.sync_status <> 'LEASED' THEN
        RAISE EXCEPTION 'AH_E7_NOT_LEASED' USING ERRCODE = '23514';
    END IF;
    IF v_rec.pulled_by_node_id IS DISTINCT FROM v_nid OR v_rec.pull_lease_id IS DISTINCT FROM p_lease_id THEN
        RAISE EXCEPTION 'AH_E7_LEASE_OWNER_MISMATCH' USING ERRCODE = '42501';
    END IF;

    UPDATE edge_staging.portal_upload_buffers
    SET sync_status = 'RECEIPT_CONFIRMED',
        local_receipt_id = p_local_receipt_id,
        receipt_confirmed_at = v_now,
        retention_expires_at = p_retention_expires_at
    WHERE workspace_id = v_ws AND id = p_upload_id;

    RETURN 'CONFIRMED';
END;
$$;

CREATE OR REPLACE FUNCTION edge_staging.mark_upload_buffer_purge_eligible(p_upload_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_staging, pg_temp
AS $$
DECLARE
    v_ws uuid := edge_security.mtls_verified_workspace_id();
    v_nid uuid := edge_security.mtls_verified_node_id();
BEGIN
    IF v_ws IS NULL OR v_nid IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;
    PERFORM edge_security.lock_and_verify_active_sync_primary(v_ws, v_nid, NULL);

    UPDATE edge_staging.portal_upload_buffers
    SET sync_status = 'PURGE_ELIGIBLE'
    WHERE workspace_id = v_ws AND id = p_upload_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AH_E7_NOT_FOUND' USING ERRCODE = '22023';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION edge_staging.confirm_audit_outbox_receipt(
    p_outbox_id uuid,
    p_local_receipt_id uuid,
    p_purge_after timestamptz
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_staging, pg_temp
AS $$
DECLARE
    v_ws uuid := edge_security.mtls_verified_workspace_id();
    v_nid uuid := edge_security.mtls_verified_node_id();
BEGIN
    IF v_ws IS NULL OR v_nid IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;
    PERFORM edge_security.lock_and_verify_active_sync_primary(v_ws, v_nid, NULL);

    UPDATE edge_staging.edge_audit_event_outbox
    SET delivery_status = 'DELIVERED',
        local_receipt_id = p_local_receipt_id,
        confirmed_at = pg_catalog.clock_timestamp(),
        purge_after = p_purge_after
    WHERE workspace_id = v_ws AND id = p_outbox_id;
END;
$$;

-- EDGE-DRIFT-04B: BEFORE UPDATE trigger on E8 (blocks overwriting confirmed receipt & requires active primary Fencing)
CREATE OR REPLACE FUNCTION edge_staging.guard_e8_receipt_and_fencing()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, edge_security, pg_temp
AS $$
DECLARE
    v_ws uuid;
    v_nid uuid;
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'edge_schema_migrator' THEN
        RETURN NEW;
    END IF;

    IF OLD.delivery_status IN ('DELIVERED', 'PURGE_ELIGIBLE') OR OLD.local_receipt_id IS NOT NULL THEN
        RAISE EXCEPTION 'AH_E8_RECEIPT_IMMUTABLE' USING ERRCODE = '42501';
    END IF;

    v_ws := edge_security.mtls_verified_workspace_id();
    v_nid := edge_security.mtls_verified_node_id();
    IF v_ws IS DISTINCT FROM OLD.workspace_id OR v_nid IS NULL THEN
        RAISE EXCEPTION 'AH_E8_SYNC_FENCING_REQUIRED' USING ERRCODE = '42501';
    END IF;
    PERFORM edge_security.lock_and_verify_active_sync_primary(v_ws, v_nid, NULL);
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_e8_guard_receipt_and_fencing ON edge_staging.edge_audit_event_outbox;
CREATE TRIGGER trg_e8_guard_receipt_and_fencing
    BEFORE UPDATE ON edge_staging.edge_audit_event_outbox
    FOR EACH ROW
    EXECUTE FUNCTION edge_staging.guard_e8_receipt_and_fencing();

-- =========================================================
-- 5. EDGE-DRIFT-03C: E3 One-Way Revocation Constraint & Trigger
-- =========================================================
CREATE OR REPLACE FUNCTION edge_identity.guard_e3_one_way_revocation()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'edge_schema_migrator' THEN
        RETURN NEW;
    END IF;

    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
       OR NEW.user_credential_id IS DISTINCT FROM OLD.user_credential_id
       OR NEW.company_id IS DISTINCT FROM OLD.company_id
       OR NEW.role_id IS DISTINCT FROM OLD.role_id
       OR NEW.actor_scope IS DISTINCT FROM OLD.actor_scope
       OR NEW.issued_user_authz_version IS DISTINCT FROM OLD.issued_user_authz_version
       OR NEW.token_sha256 IS DISTINCT FROM OLD.token_sha256
       OR NEW.issued_at IS DISTINCT FROM OLD.issued_at THEN
        RAISE EXCEPTION 'AH_E3_IDENTITY_COLUMN_IMMUTABLE' USING ERRCODE = '23514';
    END IF;

    IF OLD.status = 'REVOKED' AND NEW.status IS DISTINCT FROM 'REVOKED' THEN
        RAISE EXCEPTION 'AH_E3_REVOCATION_IRREVERSIBLE' USING ERRCODE = '42501';
    END IF;
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'AH_E3_REVOKED_AT_IMMUTABLE' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_e3_one_way_revocation ON edge_identity.portal_sessions;
CREATE TRIGGER trg_e3_one_way_revocation
    BEFORE UPDATE ON edge_identity.portal_sessions
    FOR EACH ROW
    EXECUTE FUNCTION edge_identity.guard_e3_one_way_revocation();

-- =========================================================
-- 6. EDGE-DRIFT-06A: E4 CHECKs (allowed_fiscal_year_ids, is_active/revoked_at) + Trigger (no dup UUID, 4 identity cols immutable)
-- =========================================================
ALTER TABLE edge_identity.edge_authorization_snapshots
    DROP CONSTRAINT IF EXISTS ck_e4_allowed_fy_shape,
    ADD CONSTRAINT ck_e4_allowed_fy_shape CHECK (
        pg_catalog.cardinality(allowed_fiscal_year_ids) = 0
        OR (
            COALESCE(pg_catalog.array_ndims(allowed_fiscal_year_ids), 0) = 1
            AND pg_catalog.array_position(allowed_fiscal_year_ids, NULL) IS NULL
        )
    );

ALTER TABLE edge_identity.edge_authorization_snapshots
    DROP CONSTRAINT IF EXISTS ck_e4_active_revoked_consistency,
    ADD CONSTRAINT ck_e4_active_revoked_consistency CHECK (
        (is_active = true AND revoked_at IS NULL)
        OR (is_active = false AND revoked_at IS NOT NULL)
    );

CREATE OR REPLACE FUNCTION edge_identity.trg_fn_validate_e4_perms_and_grant()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, edge_identity, pg_temp
AS $$
DECLARE
    v_fy_len integer;
    v_fy_distinct integer;
BEGIN
    PERFORM edge_identity.assert_valid_portal_permission_array(NEW.effective_permissions, NEW.actor_scope);

    v_fy_len := pg_catalog.cardinality(NEW.allowed_fiscal_year_ids);
    IF v_fy_len > 0 THEN
        SELECT pg_catalog.count(DISTINCT x) INTO v_fy_distinct
        FROM pg_catalog.unnest(NEW.allowed_fiscal_year_ids) AS x;
        IF v_fy_distinct <> v_fy_len THEN
            RAISE EXCEPTION 'AH_E4_DUPLICATE_FISCAL_YEAR_ID' USING ERRCODE = '23514';
        END IF;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'edge_schema_migrator' THEN
            RETURN NEW;
        END IF;
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
           OR NEW.user_credential_id IS DISTINCT FROM OLD.user_credential_id
           OR NEW.company_id IS DISTINCT FROM OLD.company_id THEN
            RAISE EXCEPTION 'AH_E4_IDENTITY_COLUMN_IMMUTABLE' USING ERRCODE = '23514';
        END IF;
        IF NEW.source_grant_id IS DISTINCT FROM OLD.source_grant_id THEN
            RAISE EXCEPTION 'AH_E4_SOURCE_GRANT_IMMUTABLE' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

-- =========================================================
-- 7. EDGE-DRIFT-06B: E6 Option 1 (is_active, superseded_at, partial unique index, immutability, atomic supersede)
-- =========================================================
ALTER TABLE edge_projection.read_only_projection_snapshots
    ADD COLUMN IF NOT EXISTS is_active boolean NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS superseded_at timestamptz;

ALTER TABLE edge_projection.read_only_projection_snapshots
    DROP CONSTRAINT IF EXISTS ck_e6_active_superseded_consistency,
    ADD CONSTRAINT ck_e6_active_superseded_consistency CHECK (
        (is_active = true AND superseded_at IS NULL)
        OR (is_active = false AND superseded_at IS NOT NULL)
    );

DROP INDEX IF EXISTS edge_projection.uq_e6_source_report_run;
CREATE UNIQUE INDEX IF NOT EXISTS uq_e6_source_report_run_active
    ON edge_projection.read_only_projection_snapshots (workspace_id, company_id, source_report_run_id)
    WHERE source_report_run_id IS NOT NULL AND is_active = true;

CREATE OR REPLACE FUNCTION edge_projection.guard_e6_immutable_and_supersede()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'edge_schema_migrator' THEN
        RETURN NEW;
    END IF;

    -- All content/identity columns are strictly immutable
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
       OR NEW.company_id IS DISTINCT FROM OLD.company_id
       OR NEW.fiscal_year_id IS DISTINCT FROM OLD.fiscal_year_id
       OR NEW.projection_type IS DISTINCT FROM OLD.projection_type
       OR NEW.report_code IS DISTINCT FROM OLD.report_code
       OR NEW.source_report_run_id IS DISTINCT FROM OLD.source_report_run_id
       OR NEW.title_fa IS DISTINCT FROM OLD.title_fa
       OR NEW.payload_json IS DISTINCT FROM OLD.payload_json
       OR NEW.content_sha256 IS DISTINCT FROM OLD.content_sha256
       OR NEW.source_epoch IS DISTINCT FROM OLD.source_epoch
       OR NEW.generated_at IS DISTINCT FROM OLD.generated_at THEN
        RAISE EXCEPTION 'AH_E6_CONTENT_IMMUTABLE' USING ERRCODE = '42501';
    END IF;

    -- Reactivation forbidden (one-way true -> false)
    IF NOT OLD.is_active AND NEW.is_active THEN
        RAISE EXCEPTION 'AH_E6_REACTIVATION_FORBIDDEN' USING ERRCODE = '42501';
    END IF;
    IF OLD.superseded_at IS NOT NULL AND NEW.superseded_at IS DISTINCT FROM OLD.superseded_at THEN
        RAISE EXCEPTION 'AH_E6_SUPERSEDED_AT_IMMUTABLE' USING ERRCODE = '42501';
    END IF;
    -- Supersede allowed strictly via edge_sync_definer
    IF OLD.is_active AND NOT NEW.is_active AND current_user <> 'edge_sync_definer' THEN
        RAISE EXCEPTION 'AH_E6_SUPERSEDE_DEFINER_ONLY' USING ERRCODE = '42501';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_e6_immutable_and_supersede ON edge_projection.read_only_projection_snapshots;
CREATE TRIGGER trg_e6_immutable_and_supersede
    BEFORE UPDATE ON edge_projection.read_only_projection_snapshots
    FOR EACH ROW
    EXECUTE FUNCTION edge_projection.guard_e6_immutable_and_supersede();

-- Atomic Pattern: Lock & Fencing -> Supersede-Old -> Insert-New -> Commit (strictly edge_sync_definer!)
CREATE OR REPLACE FUNCTION edge_projection.upsert_projection_snapshot(
    p_id uuid,
    p_company_id uuid,
    p_fiscal_year_id uuid,
    p_projection_type text,
    p_report_code text,
    p_source_report_run_id uuid,
    p_title_fa text,
    p_payload_json jsonb,
    p_source_epoch bigint
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_identity, edge_projection, pg_temp
AS $$
DECLARE
    v_ws uuid := edge_security.mtls_verified_workspace_id();
    v_nid uuid := edge_security.mtls_verified_node_id();
    v_now timestamptz := pg_catalog.clock_timestamp();
BEGIN
    IF v_ws IS NULL OR v_nid IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;

    -- 1. Lock & Fencing check (FOR SHARE on E5; rejects stale epoch, standby, retired, suspended workspace, concurrent promotion)
    PERFORM edge_security.lock_and_verify_active_sync_primary(v_ws, v_nid, p_source_epoch);

    -- Serialize concurrent supersede on the same (workspace, company, source_report_run_id)
    IF p_source_report_run_id IS NOT NULL THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(
            4305,
            ((('x' || pg_catalog.substr(pg_catalog.md5(v_ws::text || '|' || p_company_id::text || '|' || p_source_report_run_id::text), 1, 8))::bit(32)::integer) & 2147483647)
        );

        -- 2. Supersede active previous version atomically
        UPDATE edge_projection.read_only_projection_snapshots
        SET is_active = false,
            superseded_at = v_now
        WHERE workspace_id = v_ws
          AND company_id = p_company_id
          AND source_report_run_id = p_source_report_run_id
          AND is_active = true;
    ELSE
        -- Supersede by exact snapshot id if already active
        UPDATE edge_projection.read_only_projection_snapshots
        SET is_active = false,
            superseded_at = v_now
        WHERE workspace_id = v_ws
          AND id = p_id
          AND is_active = true;
    END IF;

    -- 3. Insert new immutable active version
    INSERT INTO edge_projection.read_only_projection_snapshots (
        id, workspace_id, company_id, fiscal_year_id, projection_type, report_code,
        source_report_run_id, title_fa, payload_json, content_sha256, source_epoch,
        is_active, superseded_at
    ) VALUES (
        p_id, v_ws, p_company_id, p_fiscal_year_id, p_projection_type, p_report_code,
        p_source_report_run_id, p_title_fa, p_payload_json,
        pg_catalog.sha256(pg_catalog.convert_to(p_payload_json::text, 'UTF8')), p_source_epoch,
        true, NULL
    );
END;
$$;

-- =========================================================
-- 8. Explicit Policy Matrix (NO pg_catalog. prefix on session_user, ZERO FOR ALL outside p_migration_maintenance)
-- =========================================================

-- 8a. edge_identity._internal_edge_used_nonces: split p_edge_nonces_secdef_all
DROP POLICY IF EXISTS p_edge_nonces_secdef_all ON edge_identity._internal_edge_used_nonces;
CREATE POLICY p_edge_nonces_secdef_select ON edge_identity._internal_edge_used_nonces
    AS PERMISSIVE FOR SELECT TO edge_security_definer USING (true);
CREATE POLICY p_edge_nonces_secdef_insert ON edge_identity._internal_edge_used_nonces
    AS PERMISSIVE FOR INSERT TO edge_security_definer WITH CHECK (true);

-- 8b. EDGE-DRIFT-01A..E: Remove direct edge_portal_runtime policies on E1, E3, E4, E5, and UPDATE/DELETE on E7
DROP POLICY IF EXISTS p_e1_portal_all ON edge_identity.portal_roles;
DROP POLICY IF EXISTS p_e3_portal_sel ON edge_identity.portal_sessions;
DROP POLICY IF EXISTS p_e4_portal_sel ON edge_identity.edge_authorization_snapshots;
DROP POLICY IF EXISTS p_e5_portal_sel ON edge_identity.edge_sync_epoch_state;
DROP POLICY IF EXISTS p_e7_portal_upd ON edge_staging.portal_upload_buffers;
DROP POLICY IF EXISTS p_e7_portal_del ON edge_staging.portal_upload_buffers;

-- 8c. EDGE-DRIFT-02A: Remove edge_sync_definer policies on E2 completely
DROP POLICY IF EXISTS p_e2_syncdef_sel ON edge_identity.portal_user_credentials;
DROP POLICY IF EXISTS p_e2_syncdef_upd ON edge_identity.portal_user_credentials;

-- 8d. EDGE-DRIFT-03C: Explicit session_user matrix on E2, E3, E4 (NO pg_catalog. prefix!)
DROP POLICY IF EXISTS p_e2_secdef_sel_auth ON edge_identity.portal_user_credentials;
DROP POLICY IF EXISTS p_e2_secdef_upd_auth ON edge_identity.portal_user_credentials;
DROP POLICY IF EXISTS p_e2_secdef_sel_portal ON edge_identity.portal_user_credentials;
DROP POLICY IF EXISTS p_e2_secdef_upd_portal ON edge_identity.portal_user_credentials;
DROP POLICY IF EXISTS p_e2_secdef_sel_sync ON edge_identity.portal_user_credentials;
DROP POLICY IF EXISTS p_e2_secdef_upd_sync ON edge_identity.portal_user_credentials;

CREATE POLICY p_e2_secdef_sel_auth ON edge_identity.portal_user_credentials
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_auth_attempt_workspace_id());
CREATE POLICY p_e2_secdef_upd_auth ON edge_identity.portal_user_credentials
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_auth_attempt_workspace_id())
    WITH CHECK (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_auth_attempt_workspace_id());
CREATE POLICY p_e2_secdef_sel_portal ON edge_identity.portal_user_credentials
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_portal_workspace_id());
CREATE POLICY p_e2_secdef_upd_portal ON edge_identity.portal_user_credentials
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_portal_workspace_id())
    WITH CHECK (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_portal_workspace_id());
CREATE POLICY p_e2_secdef_sel_sync ON edge_identity.portal_user_credentials
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id());
CREATE POLICY p_e2_secdef_upd_sync ON edge_identity.portal_user_credentials
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id());

DROP POLICY IF EXISTS p_e3_secdef_sel_auth ON edge_identity.portal_sessions;
DROP POLICY IF EXISTS p_e3_secdef_sel_portal ON edge_identity.portal_sessions;
DROP POLICY IF EXISTS p_e3_secdef_sel_sync ON edge_identity.portal_sessions;
DROP POLICY IF EXISTS p_e3_secdef_ins_auth ON edge_identity.portal_sessions;
DROP POLICY IF EXISTS p_e3_secdef_upd_auth ON edge_identity.portal_sessions;
DROP POLICY IF EXISTS p_e3_secdef_upd_portal ON edge_identity.portal_sessions;
DROP POLICY IF EXISTS p_e3_secdef_upd_sync ON edge_identity.portal_sessions;

CREATE POLICY p_e3_secdef_sel_auth ON edge_identity.portal_sessions
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_auth_attempt_workspace_id());
CREATE POLICY p_e3_secdef_sel_portal ON edge_identity.portal_sessions
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_portal_workspace_id());
CREATE POLICY p_e3_secdef_sel_sync ON edge_identity.portal_sessions
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id());
CREATE POLICY p_e3_secdef_ins_auth ON edge_identity.portal_sessions
    AS PERMISSIVE FOR INSERT TO edge_security_definer
    WITH CHECK (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_auth_attempt_workspace_id());
CREATE POLICY p_e3_secdef_upd_auth ON edge_identity.portal_sessions
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_auth_attempt_workspace_id())
    WITH CHECK (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_auth_attempt_workspace_id());
CREATE POLICY p_e3_secdef_upd_portal ON edge_identity.portal_sessions
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_portal_workspace_id())
    WITH CHECK (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_portal_workspace_id());
CREATE POLICY p_e3_secdef_upd_sync ON edge_identity.portal_sessions
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id());

DROP POLICY IF EXISTS p_e4_secdef_sel ON edge_identity.edge_authorization_snapshots;
DROP POLICY IF EXISTS p_e4_secdef_upd ON edge_identity.edge_authorization_snapshots;
CREATE POLICY p_e4_secdef_sel_portal ON edge_identity.edge_authorization_snapshots
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (session_user = 'edge_portal_runtime' AND workspace_id = COALESCE(edge_security.verified_auth_attempt_workspace_id(), edge_security.verified_portal_workspace_id()));
CREATE POLICY p_e4_secdef_sel_sync ON edge_identity.edge_authorization_snapshots
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id());
CREATE POLICY p_e4_secdef_upd_portal ON edge_identity.edge_authorization_snapshots
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (session_user = 'edge_portal_runtime' AND workspace_id = COALESCE(edge_security.verified_auth_attempt_workspace_id(), edge_security.verified_portal_workspace_id()))
    WITH CHECK (session_user = 'edge_portal_runtime' AND workspace_id = COALESCE(edge_security.verified_auth_attempt_workspace_id(), edge_security.verified_portal_workspace_id()));
CREATE POLICY p_e4_secdef_upd_sync ON edge_identity.edge_authorization_snapshots
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id());

-- Split p_e4_syncdef_all into SELECT/INSERT/UPDATE
DROP POLICY IF EXISTS p_e4_syncdef_all ON edge_identity.edge_authorization_snapshots;
DROP POLICY IF EXISTS p_e4_syncdef_sel ON edge_identity.edge_authorization_snapshots;
CREATE POLICY p_e4_syncdef_sel ON edge_identity.edge_authorization_snapshots
    AS PERMISSIVE FOR SELECT TO edge_sync_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id());
CREATE POLICY p_e4_syncdef_ins ON edge_identity.edge_authorization_snapshots
    AS PERMISSIVE FOR INSERT TO edge_sync_definer
    WITH CHECK (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id());
CREATE POLICY p_e4_syncdef_upd ON edge_identity.edge_authorization_snapshots
    AS PERMISSIVE FOR UPDATE TO edge_sync_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id());

-- Allow edge_security_definer to read AND acquire FOR SHARE lock on E5 for live Fencing & set_edge_portal_tx_context
-- (WITH CHECK (false) ensures zero actual UPDATEs are ever permitted!)
DROP POLICY IF EXISTS p_e5_secdef_select ON edge_identity.edge_sync_epoch_state;
CREATE POLICY p_e5_secdef_select ON edge_identity.edge_sync_epoch_state
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (
        (session_user = 'edge_portal_runtime' AND workspace_id = edge_security.verified_portal_workspace_id())
        OR (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id())
    );
DROP POLICY IF EXISTS p_e5_secdef_for_share ON edge_identity.edge_sync_epoch_state;
CREATE POLICY p_e5_secdef_for_share ON edge_identity.edge_sync_epoch_state
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (false);

-- Split p_e6_syncdef_all into SELECT/INSERT/UPDATE & restrict portal E6 SELECT to is_active = true
DROP POLICY IF EXISTS p_e6_syncdef_all ON edge_projection.read_only_projection_snapshots;
CREATE POLICY p_e6_syncdef_sel ON edge_projection.read_only_projection_snapshots
    AS PERMISSIVE FOR SELECT TO edge_sync_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id());
CREATE POLICY p_e6_syncdef_ins ON edge_projection.read_only_projection_snapshots
    AS PERMISSIVE FOR INSERT TO edge_sync_definer
    WITH CHECK (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id());
CREATE POLICY p_e6_syncdef_upd ON edge_projection.read_only_projection_snapshots
    AS PERMISSIVE FOR UPDATE TO edge_sync_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id());

DROP POLICY IF EXISTS p_e6_portal_sel ON edge_projection.read_only_projection_snapshots;
CREATE POLICY p_e6_portal_sel ON edge_projection.read_only_projection_snapshots
    AS PERMISSIVE FOR SELECT TO edge_portal_runtime
    USING (
        is_active = true
        AND workspace_id = edge_security.verified_portal_workspace_id()
        AND company_id = edge_security.verified_portal_company_id()
        AND edge_security.portal_has_effective_permission('projection.view')
        AND edge_security.portal_allows_fiscal_year(fiscal_year_id)
    );
