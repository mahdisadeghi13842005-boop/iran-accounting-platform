-- CloudEdge Migration E0004 (R1.9): Security functions, AH-CANON-V1, native RSA-3072 PSS,
-- GATEWAY_WS_ASSERTION_V2 + Commit-Always authenticate_portal_user, E1/E4 permission guard,
-- E2 authz_version + cascade revoke (AUTH_ATTEMPT/PORTAL/SYNC), E7 lease fencing state machine,
-- E8 3-layer polymorphic outbox, E5/E7/E8 DELETE+TRUNCATE guards, TX-1/TX-2 promotion, and FORCE RLS.
-- Zero top-level transaction control statements.

-- =========================================================
-- 1. HELPERS, AH-CANON-V1 & CONSTANT-TIME COMPARE
-- =========================================================

CREATE OR REPLACE FUNCTION edge_security.current_virtualxid()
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

CREATE OR REPLACE FUNCTION edge_security.uint32_be(p_val bigint)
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

CREATE OR REPLACE FUNCTION edge_security.int64_be(p_val bigint)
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

CREATE OR REPLACE FUNCTION edge_security.canon_field_bytes(p_bytes bytea)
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
        RAISE EXCEPTION 'AH_CANON_LENGTH_OVERFLOW: %', v_len USING ERRCODE = '22001';
    END IF;
    RETURN edge_security.uint32_be(v_len::bigint) || p_bytes;
END;
$$;

CREATE OR REPLACE FUNCTION edge_security.canon_field_text(p_text text)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, edge_security
AS $$
    SELECT CASE
        WHEN p_text IS NULL THEN '\xffffffff'::bytea
        ELSE edge_security.canon_field_bytes(pg_catalog.convert_to(p_text, 'UTF8'))
    END;
$$;

CREATE OR REPLACE FUNCTION edge_security.canon_field_uuid(p_uuid uuid)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, edge_security
AS $$
    SELECT CASE
        WHEN p_uuid IS NULL THEN '\xffffffff'::bytea
        ELSE edge_security.canon_field_bytes(pg_catalog.convert_to(pg_catalog.lower(p_uuid::text), 'UTF8'))
    END;
$$;

CREATE OR REPLACE FUNCTION edge_security.canon_field_timestamptz(p_ts timestamptz)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, edge_security
AS $$
    SELECT CASE
        WHEN p_ts IS NULL THEN '\xffffffff'::bytea
        ELSE edge_security.canon_field_bytes(
            pg_catalog.convert_to(
                pg_catalog.to_char(p_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                'UTF8'
            )
        )
    END;
$$;

CREATE OR REPLACE FUNCTION edge_security.canon_field_int64(p_val bigint)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, edge_security
AS $$
    SELECT CASE
        WHEN p_val IS NULL THEN '\xffffffff'::bytea
        ELSE edge_security.canon_field_bytes(edge_security.int64_be(p_val))
    END;
$$;

CREATE OR REPLACE FUNCTION edge_security.build_canon_v1(p_domain text, p_fields bytea[])
RETURNS bytea
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, edge_security
AS $$
DECLARE
    v_out bytea;
    v_item bytea;
BEGIN
    v_out := pg_catalog.convert_to('AH-SIG', 'UTF8')
          || edge_security.uint32_be(1)
          || edge_security.canon_field_text(p_domain);

    IF p_fields IS NOT NULL THEN
        FOREACH v_item IN ARRAY p_fields LOOP
            v_out := v_out || v_item;
            IF pg_catalog.octet_length(v_out) > 16384 THEN
                RAISE EXCEPTION 'AH_CANON_LENGTH_OVERFLOW' USING ERRCODE = '22001';
            END IF;
        END LOOP;
    END IF;
    RETURN v_out;
END;
$$;

-- AH-CANON-EMAIL-V2 (Accountant Hub internal identity policy — Choice B: ASCII-only lowercase + Unicode NFC; NOT an RFC 6531 mandate)
CREATE OR REPLACE FUNCTION edge_security.normalize_portal_email(p_email text)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    v_email_norm text;
BEGIN
    IF p_email IS NULL OR p_email = '' THEN
        RAISE EXCEPTION 'AH_PORTAL_EMAIL_INVALID_CODEPOINT' USING ERRCODE = '22023';
    END IF;
    IF p_email ~ U&'[\0001-\001F\007F-\009F\FDD0-\FDEF\FFFE\FFFF\+01FFFE-\+01FFFF\+02FFFE-\+02FFFF\+03FFFE-\+03FFFF\+04FFFE-\+04FFFF\+05FFFE-\+05FFFF\+06FFFE-\+06FFFF\+07FFFE-\+07FFFF\+08FFFE-\+08FFFF\+09FFFE-\+09FFFF\+0AFFFE-\+0AFFFF\+0BFFFE-\+0BFFFF\+0CFFFE-\+0CFFFF\+0DFFFE-\+0DFFFF\+0EFFFE-\+0EFFFF\+0FFFFE-\+0FFFFF\+10FFFE-\+10FFFF]' THEN
        RAISE EXCEPTION 'AH_PORTAL_EMAIL_INVALID_CODEPOINT' USING ERRCODE = '22023';
    END IF;
    -- Exact AH-CANON-EMAIL-V2 formula (NO pg_catalog. prefix on normalize)
    v_email_norm := normalize(pg_catalog.lower(pg_catalog.btrim(p_email, ' ') COLLATE pg_catalog."C"), NFC);
    IF v_email_norm ~ U&'[\0001-\001F\007F-\009F\FDD0-\FDEF\FFFE\FFFF\+01FFFE-\+01FFFF\+02FFFE-\+02FFFF\+03FFFE-\+03FFFF\+04FFFE-\+04FFFF\+05FFFE-\+05FFFF\+06FFFE-\+06FFFF\+07FFFE-\+07FFFF\+08FFFE-\+08FFFF\+09FFFE-\+09FFFF\+0AFFFE-\+0AFFFF\+0BFFFE-\+0BFFFF\+0CFFFE-\+0CFFFF\+0DFFFE-\+0DFFFF\+0EFFFE-\+0EFFFF\+0FFFFE-\+0FFFFF\+10FFFE-\+10FFFF]' THEN
        RAISE EXCEPTION 'AH_PORTAL_EMAIL_INVALID_CODEPOINT' USING ERRCODE = '22023';
    END IF;
    IF pg_catalog.strpos(v_email_norm, '@') <= 1 THEN
        RAISE EXCEPTION 'AH_PORTAL_EMAIL_INVALID_FORMAT' USING ERRCODE = '22023';
    END IF;
    RETURN v_email_norm;
END;
$$;

CREATE OR REPLACE FUNCTION edge_security.secure_bytea_equals(p_a bytea, p_b bytea)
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
-- 2. NATIVE RSA-3072 RSASSA-PSS-SHA256 VERIFIER
-- =========================================================

CREATE OR REPLACE FUNCTION edge_security.bytea_to_numeric(p_bytes bytea)
RETURNS numeric
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    v_len integer;
    v_num numeric := 0;
    v_chunk bigint;
    i integer := 0;
BEGIN
    v_len := pg_catalog.octet_length(p_bytes);
    WHILE i + 4 <= v_len LOOP
        v_chunk := (pg_catalog.get_byte(p_bytes, i)::bigint << 24)
                 | (pg_catalog.get_byte(p_bytes, i + 1)::bigint << 16)
                 | (pg_catalog.get_byte(p_bytes, i + 2)::bigint << 8)
                 | pg_catalog.get_byte(p_bytes, i + 3)::bigint;
        v_num := v_num * 4294967296::numeric + v_chunk::numeric;
        i := i + 4;
    END LOOP;
    WHILE i < v_len LOOP
        v_num := v_num * 256::numeric + pg_catalog.get_byte(p_bytes, i)::numeric;
        i := i + 1;
    END LOOP;
    RETURN v_num;
END;
$$;

CREATE OR REPLACE FUNCTION edge_security.numeric_to_bytea(p_num numeric, p_len integer)
RETURNS bytea
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    v_n numeric := p_num;
    v_rem bigint;
    v_hex text := '';
    v_chunks integer;
    i integer;
BEGIN
    v_chunks := p_len / 4;
    FOR i IN 1..v_chunks LOOP
        v_rem := pg_catalog.mod(v_n, 4294967296::numeric)::bigint;
        v_n := pg_catalog.div(v_n, 4294967296::numeric);
        v_hex := pg_catalog.lpad(pg_catalog.to_hex(v_rem), 8, '0') || v_hex;
    END LOOP;
    RETURN pg_catalog.decode(v_hex, 'hex');
END;
$$;

CREATE OR REPLACE FUNCTION edge_security.mgf1_sha256(p_seed bytea, p_mask_len integer)
RETURNS bytea
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, edge_security
AS $$
DECLARE
    v_out bytea := ''::bytea;
    v_counter integer := 0;
BEGIN
    WHILE pg_catalog.octet_length(v_out) < p_mask_len LOOP
        v_out := v_out || pg_catalog.sha256(p_seed || edge_security.uint32_be(v_counter::bigint));
        v_counter := v_counter + 1;
    END LOOP;
    RETURN substring(v_out FROM 1 FOR p_mask_len);
END;
$$;

CREATE OR REPLACE FUNCTION edge_security.verify_rsassa_pss_sha256(
    p_modulus_n_hex text,
    p_signature bytea,
    p_message bytea
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security
AS $$
DECLARE
    v_n_bytes bytea;
    v_n numeric;
    v_s numeric;
    v_m numeric;
    v_em bytea;
    v_masked_db bytea;
    v_h bytea;
    v_db_mask bytea;
    v_b integer;
    v_salt_hex text := '';
    v_salt bytea;
    v_mhash bytea;
    v_mprime bytea;
    v_hprime bytea;
    i integer;
BEGIN
    IF p_modulus_n_hex IS NULL OR pg_catalog.char_length(p_modulus_n_hex) <> 768 OR p_modulus_n_hex !~ '^[0-9A-Fa-f]+$' THEN
        RETURN false;
    END IF;
    IF p_signature IS NULL OR pg_catalog.octet_length(p_signature) <> 384 THEN
        RETURN false;
    END IF;
    IF p_message IS NULL THEN
        RETURN false;
    END IF;

    v_n_bytes := pg_catalog.decode(p_modulus_n_hex, 'hex');
    v_n := edge_security.bytea_to_numeric(v_n_bytes);
    v_s := edge_security.bytea_to_numeric(p_signature);
    IF v_s < 0 OR v_s >= v_n THEN
        RETURN false;
    END IF;

    v_m := v_s;
    FOR i IN 1..16 LOOP
        v_m := pg_catalog.mod(v_m * v_m, v_n);
    END LOOP;
    v_m := pg_catalog.mod(v_m * v_s, v_n);

    v_em := edge_security.numeric_to_bytea(v_m, 384);
    IF pg_catalog.get_byte(v_em, 383) <> 188 OR (pg_catalog.get_byte(v_em, 0) & 128) <> 0 THEN
        RETURN false;
    END IF;

    v_masked_db := substring(v_em FROM 1 FOR 351);
    v_h := substring(v_em FROM 352 FOR 32);
    v_db_mask := edge_security.mgf1_sha256(v_h, 351);

    IF ((pg_catalog.get_byte(v_masked_db, 0) # pg_catalog.get_byte(v_db_mask, 0)) & 127) <> 0 THEN
        RETURN false;
    END IF;
    FOR i IN 1..317 LOOP
        IF (pg_catalog.get_byte(v_masked_db, i) # pg_catalog.get_byte(v_db_mask, i)) <> 0 THEN
            RETURN false;
        END IF;
    END LOOP;
    IF (pg_catalog.get_byte(v_masked_db, 318) # pg_catalog.get_byte(v_db_mask, 318)) <> 1 THEN
        RETURN false;
    END IF;

    FOR i IN 319..350 LOOP
        v_b := pg_catalog.get_byte(v_masked_db, i) # pg_catalog.get_byte(v_db_mask, i);
        v_salt_hex := v_salt_hex || pg_catalog.lpad(pg_catalog.to_hex(v_b), 2, '0');
    END LOOP;
    v_salt := pg_catalog.decode(v_salt_hex, 'hex');

    v_mhash := pg_catalog.sha256(p_message);
    v_mprime := '\x0000000000000000'::bytea || v_mhash || v_salt;
    v_hprime := pg_catalog.sha256(v_mprime);

    RETURN edge_security.secure_bytea_equals(v_h, v_hprime);
END;
$$;

-- =========================================================
-- 3. OPTION A 51-CHAR mTLS CN DECODING
-- =========================================================

CREATE OR REPLACE FUNCTION edge_security.decode_b64url_uuid(p_b64url text)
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

CREATE OR REPLACE FUNCTION edge_security.mtls_verified_cn()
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

CREATE OR REPLACE FUNCTION edge_security.mtls_verified_workspace_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security
AS $$
DECLARE
    v_cn text := edge_security.mtls_verified_cn();
BEGIN
    IF v_cn IS NULL THEN RETURN NULL; END IF;
    RETURN edge_security.decode_b64url_uuid(pg_catalog.split_part(v_cn, ':', 2));
END;
$$;

CREATE OR REPLACE FUNCTION edge_security.mtls_verified_node_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security
AS $$
DECLARE
    v_cn text := edge_security.mtls_verified_cn();
BEGIN
    IF v_cn IS NULL THEN RETURN NULL; END IF;
    RETURN edge_security.decode_b64url_uuid(pg_catalog.split_part(v_cn, ':', 3));
END;
$$;

-- =========================================================
-- 4. UNIFIED PERMISSION ARRAY VALIDATOR (E1 & E4)
-- =========================================================

CREATE OR REPLACE FUNCTION edge_identity.assert_valid_portal_permission_array(
    p_perms text[],
    p_actor_scope text
)
RETURNS void
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    v_n integer;
    v_distinct integer;
BEGIN
    IF p_actor_scope IS NULL OR p_actor_scope NOT IN ('COMPANY_PORTAL', 'EXTERNAL_AUDIT') THEN
        RAISE EXCEPTION 'AH_PORTAL_INVALID_ACTOR_SCOPE' USING ERRCODE = '23514';
    END IF;
    IF p_perms IS NULL OR COALESCE(pg_catalog.array_ndims(p_perms), 0) <> 1 THEN
        RAISE EXCEPTION 'AH_PORTAL_PERMS_MUST_BE_1D_ARRAY' USING ERRCODE = '23514';
    END IF;
    v_n := pg_catalog.cardinality(p_perms);
    IF v_n < 1 OR v_n > 7 THEN
        RAISE EXCEPTION 'AH_PORTAL_PERMS_CARDINALITY_INVALID: %', v_n USING ERRCODE = '23514';
    END IF;
    IF pg_catalog.array_position(p_perms, NULL) IS NOT NULL THEN
        RAISE EXCEPTION 'AH_PORTAL_PERMS_NULL_FORBIDDEN' USING ERRCODE = '23514';
    END IF;

    SELECT pg_catalog.count(DISTINCT x) INTO v_distinct FROM pg_catalog.unnest(p_perms) AS x;
    IF v_distinct <> v_n THEN
        RAISE EXCEPTION 'AH_PORTAL_PERMS_DUPLICATE_FORBIDDEN' USING ERRCODE = '23514';
    END IF;

    IF NOT (p_perms <@ ARRAY[
        'projection.view',
        'projection.export_pdf',
        'projection.export_excel',
        'document.download',
        'upload.create',
        'upload.view_own',
        'audit.view_granted_fy'
    ]::text[]) THEN
        RAISE EXCEPTION 'AH_PORTAL_PERMS_OUT_OF_CATALOG' USING ERRCODE = '23514';
    END IF;

    IF p_actor_scope = 'EXTERNAL_AUDIT' THEN
        IF 'upload.create' = ANY(p_perms) OR 'upload.view_own' = ANY(p_perms) THEN
            RAISE EXCEPTION 'AH_AUDIT_UPLOAD_PERMISSION_FORBIDDEN' USING ERRCODE = '23514';
        END IF;
        IF NOT ('audit.view_granted_fy' = ANY(p_perms)) THEN
            RAISE EXCEPTION 'AH_AUDIT_PERMISSION_REQUIRED' USING ERRCODE = '23514';
        END IF;
    ELSIF 'audit.view_granted_fy' = ANY(p_perms) THEN
        RAISE EXCEPTION 'AH_PORTAL_AUDIT_PERMISSION_FORBIDDEN' USING ERRCODE = '23514';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION edge_identity.trg_fn_validate_e1_perms()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, edge_identity
AS $$
BEGIN
    PERFORM edge_identity.assert_valid_portal_permission_array(NEW.allowed_permissions, NEW.actor_scope);
    NEW.updated_at := pg_catalog.clock_timestamp();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_e1_validate_perms ON edge_identity.portal_roles;
CREATE TRIGGER trg_e1_validate_perms
    BEFORE INSERT OR UPDATE ON edge_identity.portal_roles
    FOR EACH ROW
    EXECUTE FUNCTION edge_identity.trg_fn_validate_e1_perms();

CREATE OR REPLACE FUNCTION edge_identity.trg_fn_validate_e4_perms_and_grant()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, edge_identity
AS $$
BEGIN
    PERFORM edge_identity.assert_valid_portal_permission_array(NEW.effective_permissions, NEW.actor_scope);
    IF TG_OP = 'UPDATE' AND NEW.source_grant_id IS DISTINCT FROM OLD.source_grant_id THEN
        RAISE EXCEPTION 'AH_E4_SOURCE_GRANT_IMMUTABLE' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_e4_validate_perms ON edge_identity.edge_authorization_snapshots;
CREATE TRIGGER trg_e4_validate_perms
    BEFORE INSERT OR UPDATE ON edge_identity.edge_authorization_snapshots
    FOR EACH ROW
    EXECUTE FUNCTION edge_identity.trg_fn_validate_e4_perms_and_grant();

-- =========================================================
-- 5. PORTAL CONTEXT SEALS (PORTAL, AUTH_ATTEMPT)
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
SET search_path = pg_catalog, extensions, edge_security, edge_identity
AS $$
DECLARE
    v_secret bytea;
    v_vxid text;
    v_now timestamptz;
    v_msg bytea;
    v_mac bytea;
BEGIN
    IF p_ttl_seconds IS NULL OR p_ttl_seconds <= 0 OR p_ttl_seconds > 120 THEN
        RAISE EXCEPTION 'AH_INVALID_TTL' USING ERRCODE = '22023';
    END IF;
    v_now := pg_catalog.clock_timestamp();
    IF p_issued_at > v_now + interval '15 seconds' OR p_issued_at < v_now - interval '15 seconds' THEN
        RAISE EXCEPTION 'AH_CLOCK_SKEW_VIOLATION' USING ERRCODE = '22023';
    END IF;

    SELECT k.key_secret INTO v_secret
    FROM edge_identity._internal_edge_seal_keys k
    WHERE k.key_id = p_key_id AND k.key_domain = 'EDGE_TX_SEAL' AND k.status = 'ACTIVE';
    IF v_secret IS NULL THEN
        RAISE EXCEPTION 'AH_EDGE_SEAL_KEY_INVALID' USING ERRCODE = '28000';
    END IF;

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
    PERFORM pg_catalog.set_config('edge.user_id', COALESCE(p_user_id::text, ''), true);
    PERFORM pg_catalog.set_config('edge.company_id', COALESCE(p_company_id::text, ''), true);
    PERFORM pg_catalog.set_config('edge.session_id', COALESCE(p_session_id::text, ''), true);
    PERFORM pg_catalog.set_config('edge.actor_scope', COALESCE(p_actor_scope, ''), true);
    PERFORM pg_catalog.set_config('edge.seal_key_id', p_key_id, true);
    PERFORM pg_catalog.set_config('edge.seal_vxid', v_vxid, true);
    PERFORM pg_catalog.set_config('edge.seal_issued_at', pg_catalog.to_char(p_issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), true);
    PERFORM pg_catalog.set_config('edge.seal_ttl_seconds', p_ttl_seconds::text, true);
    PERFORM pg_catalog.set_config('edge.seal_mac', pg_catalog.encode(v_mac, 'hex'), true);
END;
$$;

CREATE OR REPLACE FUNCTION edge_security.verified_portal_workspace_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, edge_security, edge_identity
AS $$
DECLARE
    v_ws text;
    v_uid text;
    v_cid text;
    v_sid text;
    v_scope text;
    v_kid text;
    v_vxid text;
    v_iat_str text;
    v_ttl_str text;
    v_mac_hex text;
    v_secret bytea;
    v_msg bytea;
    v_expected bytea;
BEGIN
    IF pg_catalog.current_setting('edge.ctx_mode', true) IS DISTINCT FROM 'PORTAL' THEN
        RETURN NULL;
    END IF;
    v_ws := NULLIF(pg_catalog.current_setting('edge.workspace_id', true), '');
    v_uid := NULLIF(pg_catalog.current_setting('edge.user_id', true), '');
    v_cid := NULLIF(pg_catalog.current_setting('edge.company_id', true), '');
    v_sid := NULLIF(pg_catalog.current_setting('edge.session_id', true), '');
    v_scope := NULLIF(pg_catalog.current_setting('edge.actor_scope', true), '');
    v_kid := NULLIF(pg_catalog.current_setting('edge.seal_key_id', true), '');
    v_vxid := NULLIF(pg_catalog.current_setting('edge.seal_vxid', true), '');
    v_iat_str := NULLIF(pg_catalog.current_setting('edge.seal_issued_at', true), '');
    v_ttl_str := NULLIF(pg_catalog.current_setting('edge.seal_ttl_seconds', true), '');
    v_mac_hex := NULLIF(pg_catalog.current_setting('edge.seal_mac', true), '');

    IF v_ws IS NULL OR v_kid IS NULL OR v_mac_hex IS NULL OR v_vxid IS DISTINCT FROM edge_security.current_virtualxid() THEN
        RETURN NULL;
    END IF;
    IF v_iat_str::timestamptz + pg_catalog.make_interval(secs => v_ttl_str::integer) <= pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;

    SELECT k.key_secret INTO v_secret
    FROM edge_identity._internal_edge_seal_keys k
    WHERE k.key_id = v_kid AND k.key_domain = 'EDGE_TX_SEAL' AND k.status IN ('ACTIVE', 'VERIFY_ONLY');
    IF v_secret IS NULL THEN
        RETURN NULL;
    END IF;

    v_msg := edge_security.build_canon_v1('EDGE_TX_SEAL', ARRAY[
        edge_security.canon_field_uuid(v_ws::uuid),
        edge_security.canon_field_uuid(v_uid::uuid),
        edge_security.canon_field_uuid(v_cid::uuid),
        edge_security.canon_field_uuid(v_sid::uuid),
        edge_security.canon_field_text(v_scope),
        edge_security.canon_field_text(v_vxid),
        edge_security.canon_field_timestamptz(v_iat_str::timestamptz),
        edge_security.canon_field_int64(v_ttl_str::bigint),
        edge_security.canon_field_text(v_kid)
    ]);
    v_expected := extensions.hmac(v_msg, v_secret, 'sha256');
    IF NOT edge_security.secure_bytea_equals(pg_catalog.decode(v_mac_hex, 'hex'), v_expected) THEN
        RETURN NULL;
    END IF;
    RETURN v_ws::uuid;
EXCEPTION WHEN OTHERS THEN
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION edge_security.verified_portal_company_id()
RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, edge_security
AS $$
    SELECT CASE WHEN edge_security.verified_portal_workspace_id() IS NULL THEN NULL
                ELSE NULLIF(pg_catalog.current_setting('edge.company_id', true), '')::uuid END;
$$;

CREATE OR REPLACE FUNCTION edge_security.verified_portal_user_id()
RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, edge_security
AS $$
    SELECT CASE WHEN edge_security.verified_portal_workspace_id() IS NULL THEN NULL
                ELSE NULLIF(pg_catalog.current_setting('edge.user_id', true), '')::uuid END;
$$;

CREATE OR REPLACE FUNCTION edge_security.verified_portal_session_id()
RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, edge_security
AS $$
    SELECT CASE WHEN edge_security.verified_portal_workspace_id() IS NULL THEN NULL
                ELSE NULLIF(pg_catalog.current_setting('edge.session_id', true), '')::uuid END;
$$;

CREATE OR REPLACE FUNCTION edge_security.verified_portal_actor_scope()
RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, edge_security
AS $$
    SELECT CASE WHEN edge_security.verified_portal_workspace_id() IS NULL THEN NULL
                ELSE NULLIF(pg_catalog.current_setting('edge.actor_scope', true), '') END;
$$;

-- Effective E1 intersect E4 permission & fiscal-year helpers (SECURITY DEFINER, zero recursion)
CREATE OR REPLACE FUNCTION edge_security.portal_has_effective_permission(p_perm text)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_identity
AS $$
    SELECT p_perm IS NOT NULL AND EXISTS (
        SELECT 1
        FROM edge_identity.portal_sessions s
        JOIN edge_identity.portal_roles r
          ON r.workspace_id = s.workspace_id
         AND r.id = s.role_id
        JOIN edge_identity.edge_authorization_snapshots sn
          ON sn.workspace_id = s.workspace_id
         AND sn.company_id = s.company_id
         AND sn.user_credential_id = s.user_credential_id
         AND sn.actor_scope = s.actor_scope
         AND sn.expected_role_id = s.role_id
         AND sn.expected_role_version = r.role_version
         AND sn.expected_user_authz_version = s.issued_user_authz_version
         AND sn.is_active = true
         AND sn.revoked_at IS NULL
        WHERE s.workspace_id = edge_security.verified_portal_workspace_id()
          AND s.company_id = edge_security.verified_portal_company_id()
          AND s.user_credential_id = edge_security.verified_portal_user_id()
          AND s.id = edge_security.verified_portal_session_id()
          AND s.actor_scope = edge_security.verified_portal_actor_scope()
          AND s.status = 'ACTIVE'
          AND s.revoked_at IS NULL
          AND s.expires_at > pg_catalog.clock_timestamp()
          AND p_perm = ANY(r.allowed_permissions)
          AND p_perm = ANY(sn.effective_permissions)
    );
$$;

CREATE OR REPLACE FUNCTION edge_security.portal_allows_fiscal_year(p_fiscal_year_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_identity
AS $$
    SELECT CASE
        WHEN p_fiscal_year_id IS NULL THEN true
        ELSE EXISTS (
            SELECT 1
            FROM edge_identity.portal_sessions s
            JOIN edge_identity.portal_roles r
              ON r.workspace_id = s.workspace_id
             AND r.id = s.role_id
            JOIN edge_identity.edge_authorization_snapshots sn
              ON sn.workspace_id = s.workspace_id
             AND sn.company_id = s.company_id
             AND sn.user_credential_id = s.user_credential_id
             AND sn.actor_scope = s.actor_scope
             AND sn.expected_role_id = s.role_id
             AND sn.expected_role_version = r.role_version
             AND sn.expected_user_authz_version = s.issued_user_authz_version
             AND sn.is_active = true
             AND sn.revoked_at IS NULL
            WHERE s.workspace_id = edge_security.verified_portal_workspace_id()
              AND s.company_id = edge_security.verified_portal_company_id()
              AND s.user_credential_id = edge_security.verified_portal_user_id()
              AND s.id = edge_security.verified_portal_session_id()
              AND s.actor_scope = edge_security.verified_portal_actor_scope()
              AND s.status = 'ACTIVE'
              AND s.revoked_at IS NULL
              AND s.expires_at > pg_catalog.clock_timestamp()
              AND p_fiscal_year_id = ANY(sn.allowed_fiscal_year_ids)
        )
    END;
$$;

-- Verified workspace for AUTH_ATTEMPT ephemeral context (used by E2/E3 FORCE RLS policies)
CREATE OR REPLACE FUNCTION edge_security.verified_auth_attempt_workspace_id()
RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT CASE
        WHEN pg_catalog.current_setting('edge.ctx_mode', true) = 'AUTH_ATTEMPT'
         AND pg_catalog.current_setting('edge.auth_vxid', true) = (
             SELECT l.virtualtransaction FROM pg_catalog.pg_locks l
             WHERE l.pid = pg_catalog.pg_backend_pid() AND l.locktype = 'virtualxid' AND l.granted LIMIT 1
         )
        THEN NULLIF(pg_catalog.current_setting('edge.auth_ws_id', true), '')::uuid
        ELSE NULL
    END;
$$;

-- =========================================================
-- 6. GATEWAY_WS_ASSERTION_V2 + COMMIT-ALWAYS authenticate_portal_user
-- =========================================================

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
SET search_path = pg_catalog, extensions, edge_security, edge_identity
AS $$
DECLARE
    v_secret bytea;
    v_now timestamptz;
    v_email_norm text;
    v_email_sha bytea;
    v_msg bytea;
    v_expected bytea;
    v_vxid text;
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

    -- AH-CANON-EMAIL-V2: Reject C0/C1 & all 66 Unicode noncharacters across 17 planes, then ASCII-only lowercase + NFC (NO pg_catalog. prefix on normalize)
    IF p_email IS NULL OR p_email = '' THEN
        RAISE EXCEPTION 'AH_PORTAL_EMAIL_INVALID_CODEPOINT' USING ERRCODE = '22023';
    END IF;
    IF p_email ~ U&'[\0001-\001F\007F-\009F\FDD0-\FDEF\FFFE\FFFF\+01FFFE-\+01FFFF\+02FFFE-\+02FFFF\+03FFFE-\+03FFFF\+04FFFE-\+04FFFF\+05FFFE-\+05FFFF\+06FFFE-\+06FFFF\+07FFFE-\+07FFFF\+08FFFE-\+08FFFF\+09FFFE-\+09FFFF\+0AFFFE-\+0AFFFF\+0BFFFE-\+0BFFFF\+0CFFFE-\+0CFFFF\+0DFFFE-\+0DFFFF\+0EFFFE-\+0EFFFF\+0FFFFE-\+0FFFFF\+10FFFE-\+10FFFF]' THEN
        RAISE EXCEPTION 'AH_PORTAL_EMAIL_INVALID_CODEPOINT' USING ERRCODE = '22023';
    END IF;
    v_email_norm := normalize(pg_catalog.lower(pg_catalog.btrim(p_email, ' ') COLLATE pg_catalog."C"), NFC);
    IF v_email_norm ~ U&'[\0001-\001F\007F-\009F\FDD0-\FDEF\FFFE\FFFF\+01FFFE-\+01FFFF\+02FFFE-\+02FFFF\+03FFFE-\+03FFFF\+04FFFE-\+04FFFF\+05FFFE-\+05FFFF\+06FFFE-\+06FFFF\+07FFFE-\+07FFFF\+08FFFE-\+08FFFF\+09FFFE-\+09FFFF\+0AFFFE-\+0AFFFF\+0BFFFE-\+0BFFFF\+0CFFFE-\+0CFFFF\+0DFFFE-\+0DFFFF\+0EFFFE-\+0EFFFF\+0FFFFE-\+0FFFFF\+10FFFE-\+10FFFF]' THEN
        RAISE EXCEPTION 'AH_PORTAL_EMAIL_INVALID_CODEPOINT' USING ERRCODE = '22023';
    END IF;
    IF pg_catalog.strpos(v_email_norm, '@') <= 1 THEN
        RAISE EXCEPTION 'AH_PORTAL_EMAIL_INVALID_FORMAT' USING ERRCODE = '22023';
    END IF;
    v_email_sha := pg_catalog.sha256(pg_catalog.convert_to(v_email_norm, 'UTF8'));

    -- 7 non-NULL canonical fields under AH-CANON-V1 domain GATEWAY_WS_ASSERTION_V2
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

    -- Outer TX Commit-Always nonce consumption (persists even if auth fails inside subtransaction!)
    BEGIN
        INSERT INTO edge_identity._internal_edge_used_nonces (nonce_id, scope_code, workspace_id, node_id, expires_at, used_at)
        VALUES (p_assertion_nonce, 'GATEWAY_WS_ASSERTION_V2', p_workspace_id, NULL, p_assertion_expires_at, v_now);
    EXCEPTION WHEN unique_violation THEN
        RAISE EXCEPTION 'AH_ASSERTION_NONCE_REPLAYED' USING ERRCODE = '28000';
    END;

    -- Subtransaction for authentication logic (nonce stays committed on AUTH_FAILED)
    v_vxid := edge_security.current_virtualxid();
    BEGIN
        PERFORM pg_catalog.set_config('edge.ctx_mode', 'AUTH_ATTEMPT', true);
        PERFORM pg_catalog.set_config('edge.auth_ws_id', p_workspace_id::text, true);
        PERFORM pg_catalog.set_config('edge.auth_vxid', v_vxid, true);

        SELECT c.* INTO v_cred
        FROM edge_identity.portal_user_credentials c
        WHERE c.workspace_id = p_workspace_id
          AND c.email_normalized = v_email_norm
        FOR UPDATE;

        IF NOT FOUND THEN
            PERFORM pg_catalog.set_config('edge.ctx_mode', '', true);
            RETURN QUERY SELECT false, 'AUTH_FAILED'::text, NULL::uuid, NULL::uuid, NULL::bigint;
            RETURN;
        END IF;

        IF v_cred.account_status <> 'ACTIVE' THEN
            PERFORM pg_catalog.set_config('edge.ctx_mode', '', true);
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
            PERFORM pg_catalog.set_config('edge.ctx_mode', '', true);
            RETURN QUERY SELECT false, 'AUTH_FAILED'::text, NULL::uuid, v_cred.id, v_cred.authz_version;
            RETURN;
        END IF;

        -- Validate E1 & E4 active authorization intersection
        SELECT s.* INTO v_snap
        FROM edge_identity.edge_authorization_snapshots s
        WHERE s.workspace_id = p_workspace_id
          AND s.user_credential_id = v_cred.id
          AND s.company_id = p_company_id
          AND s.is_active
          AND s.expected_user_authz_version = v_cred.authz_version;

        IF NOT FOUND THEN
            PERFORM pg_catalog.set_config('edge.ctx_mode', '', true);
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
            PERFORM pg_catalog.set_config('edge.ctx_mode', '', true);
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
            PERFORM pg_catalog.set_config('edge.ctx_mode', '', true);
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

        PERFORM pg_catalog.set_config('edge.ctx_mode', '', true);
        PERFORM pg_catalog.set_config('edge.auth_ws_id', '', true);
        PERFORM pg_catalog.set_config('edge.auth_vxid', '', true);
        RETURN QUERY SELECT true, 'OK'::text, v_sess_id, v_cred.id, v_cred.authz_version;
        RETURN;
    EXCEPTION WHEN OTHERS THEN
        PERFORM pg_catalog.set_config('edge.ctx_mode', '', true);
        PERFORM pg_catalog.set_config('edge.auth_ws_id', '', true);
        PERFORM pg_catalog.set_config('edge.auth_vxid', '', true);
        RETURN QUERY SELECT false, ('SUBTX_ERROR:' || SQLSTATE)::text, NULL::uuid, NULL::uuid, NULL::bigint;
        RETURN;
    END;
END;
$$;

-- Controlled Portal/Sync update gateways for E2 (to test all 7 authz_version paths under FORCE RLS without SET ROLE)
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
SET search_path = pg_catalog, edge_security, edge_identity
AS $$
DECLARE
    v_ws uuid := edge_security.verified_portal_workspace_id();
    v_cur record;
    v_new_ver bigint;
BEGIN
    IF v_ws IS NULL THEN
        RAISE EXCEPTION 'AH_PORTAL_CONTEXT_REQUIRED' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_cur FROM edge_identity.portal_user_credentials
    WHERE workspace_id = v_ws AND id = p_user_credential_id FOR UPDATE;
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
    WHERE workspace_id = v_ws AND id = p_user_credential_id;
    RETURN v_new_ver;
END;
$$;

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
SET search_path = pg_catalog, edge_security, edge_identity
AS $$
DECLARE
    v_ws uuid := edge_security.mtls_verified_workspace_id();
    v_cur record;
    v_new_ver bigint;
BEGIN
    IF v_ws IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;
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

-- =========================================================
-- 7. E2 CONTROLLED UPDATE & CASCADE REVOKE TRIGGERS
-- =========================================================

CREATE OR REPLACE FUNCTION edge_identity.guard_e2_controlled_updates()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    v_authz_changed boolean;
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'edge_schema_migrator' THEN
        RETURN NEW;
    END IF;

    -- 4 immutable identity columns
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
       OR NEW.local_user_id IS DISTINCT FROM OLD.local_user_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'AH_E2_IDENTITY_COLUMN_IMMUTABLE' USING ERRCODE = '23514';
    END IF;

    v_authz_changed := (
        NEW.email_normalized IS DISTINCT FROM OLD.email_normalized
        OR NEW.password_hash IS DISTINCT FROM OLD.password_hash
        OR NEW.mfa_enabled IS DISTINCT FROM OLD.mfa_enabled
        OR NEW.mfa_secret_encrypted IS DISTINCT FROM OLD.mfa_secret_encrypted
        OR NEW.role_id IS DISTINCT FROM OLD.role_id
        OR NEW.account_status IS DISTINCT FROM OLD.account_status
    );

    IF v_authz_changed AND NEW.authz_version IS DISTINCT FROM (OLD.authz_version + 1) THEN
        RAISE EXCEPTION 'AH_AUTHZ_VERSION_MUST_INCREMENT: expected %, got %', OLD.authz_version + 1, NEW.authz_version
            USING ERRCODE = '23514';
    END IF;

    NEW.updated_at := pg_catalog.clock_timestamp();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_e2_guard_controlled_updates ON edge_identity.portal_user_credentials;
CREATE TRIGGER trg_e2_guard_controlled_updates
    BEFORE UPDATE ON edge_identity.portal_user_credentials
    FOR EACH ROW
    EXECUTE FUNCTION edge_identity.guard_e2_controlled_updates();

CREATE OR REPLACE FUNCTION edge_identity.cascade_revoke_active_sessions()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_identity
AS $$
BEGIN
    IF NEW.authz_version > OLD.authz_version THEN
        UPDATE edge_identity.portal_sessions
        SET status = 'REVOKED',
            revoked_at = pg_catalog.clock_timestamp(),
            revocation_reason = 'AUTHZ_VERSION_BUMP'
        WHERE workspace_id = NEW.workspace_id
          AND user_credential_id = NEW.id
          AND status = 'ACTIVE';

        UPDATE edge_identity.edge_authorization_snapshots
        SET is_active = false,
            revoked_at = pg_catalog.clock_timestamp()
        WHERE workspace_id = NEW.workspace_id
          AND user_credential_id = NEW.id
          AND is_active;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_e2_cascade_revoke_active_sessions ON edge_identity.portal_user_credentials;
CREATE TRIGGER trg_e2_cascade_revoke_active_sessions
    AFTER UPDATE OF authz_version ON edge_identity.portal_user_credentials
    FOR EACH ROW
    EXECUTE FUNCTION edge_identity.cascade_revoke_active_sessions();

-- =========================================================
-- 8. E5 PROMOTION SEAL, TX-1, TX-2 & DEFERRED CONSTRAINT TRIGGER
-- =========================================================

CREATE OR REPLACE FUNCTION edge_security.set_edge_promotion_tx_context(
    p_workspace_id uuid,
    p_event_id uuid,
    p_target_node_id uuid,
    p_target_epoch bigint,
    p_key_id text DEFAULT 'edge-promo-seal-v1'
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, edge_security, edge_identity
AS $$
DECLARE
    v_secret bytea;
    v_vxid text;
    v_msg bytea;
    v_mac bytea;
BEGIN
    SELECT k.key_secret INTO v_secret
    FROM edge_identity._internal_edge_seal_keys k
    WHERE k.key_id = p_key_id AND k.key_domain = 'EDGE_PROMOTION_SEAL' AND k.status = 'ACTIVE';
    IF v_secret IS NULL THEN
        RAISE EXCEPTION 'AH_EDGE_SEAL_KEY_INVALID' USING ERRCODE = '28000';
    END IF;

    v_vxid := edge_security.current_virtualxid();
    v_msg := edge_security.build_canon_v1('EDGE_PROMOTION_SEAL', ARRAY[
        edge_security.canon_field_uuid(p_workspace_id),
        edge_security.canon_field_uuid(p_event_id),
        edge_security.canon_field_uuid(p_target_node_id),
        edge_security.canon_field_int64(p_target_epoch),
        edge_security.canon_field_text(v_vxid),
        edge_security.canon_field_text(p_key_id)
    ]);
    v_mac := extensions.hmac(v_msg, v_secret, 'sha256');

    PERFORM pg_catalog.set_config('edge.promo_ws_id', p_workspace_id::text, true);
    PERFORM pg_catalog.set_config('edge.promo_event_id', p_event_id::text, true);
    PERFORM pg_catalog.set_config('edge.promo_node_id', p_target_node_id::text, true);
    PERFORM pg_catalog.set_config('edge.promo_epoch', p_target_epoch::text, true);
    PERFORM pg_catalog.set_config('edge.promo_key_id', p_key_id, true);
    PERFORM pg_catalog.set_config('edge.promo_vxid', v_vxid, true);
    PERFORM pg_catalog.set_config('edge.promo_mac', pg_catalog.encode(v_mac, 'hex'), true);
END;
$$;

CREATE OR REPLACE FUNCTION edge_security.clear_edge_promotion_tx_context()
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
    PERFORM pg_catalog.set_config('edge.promo_ws_id', '', true);
    PERFORM pg_catalog.set_config('edge.promo_event_id', '', true);
    PERFORM pg_catalog.set_config('edge.promo_node_id', '', true);
    PERFORM pg_catalog.set_config('edge.promo_epoch', '', true);
    PERFORM pg_catalog.set_config('edge.promo_key_id', '', true);
    PERFORM pg_catalog.set_config('edge.promo_vxid', '', true);
    PERFORM pg_catalog.set_config('edge.promo_mac', '', true);
END;
$$;

CREATE OR REPLACE FUNCTION edge_security.verify_edge_promotion_tx_workspace()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, extensions, edge_security, edge_identity
AS $$
DECLARE
    v_ws text := NULLIF(pg_catalog.current_setting('edge.promo_ws_id', true), '');
    v_ev text := NULLIF(pg_catalog.current_setting('edge.promo_event_id', true), '');
    v_nid text := NULLIF(pg_catalog.current_setting('edge.promo_node_id', true), '');
    v_ep text := NULLIF(pg_catalog.current_setting('edge.promo_epoch', true), '');
    v_kid text := NULLIF(pg_catalog.current_setting('edge.promo_key_id', true), '');
    v_vxid text := NULLIF(pg_catalog.current_setting('edge.promo_vxid', true), '');
    v_mac_hex text := NULLIF(pg_catalog.current_setting('edge.promo_mac', true), '');
    v_secret bytea;
    v_msg bytea;
BEGIN
    IF v_ws IS NULL OR v_ev IS NULL OR v_mac_hex IS NULL OR v_vxid IS DISTINCT FROM edge_security.current_virtualxid() THEN
        RETURN NULL;
    END IF;
    SELECT k.key_secret INTO v_secret
    FROM edge_identity._internal_edge_seal_keys k
    WHERE k.key_id = v_kid AND k.key_domain = 'EDGE_PROMOTION_SEAL' AND k.status = 'ACTIVE';
    IF v_secret IS NULL THEN
        RETURN NULL;
    END IF;
    v_msg := edge_security.build_canon_v1('EDGE_PROMOTION_SEAL', ARRAY[
        edge_security.canon_field_uuid(v_ws::uuid),
        edge_security.canon_field_uuid(v_ev::uuid),
        edge_security.canon_field_uuid(v_nid::uuid),
        edge_security.canon_field_int64(v_ep::bigint),
        edge_security.canon_field_text(v_vxid),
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

CREATE OR REPLACE FUNCTION edge_security.record_verified_p0_promotion_event(
    p_event_id uuid,
    p_workspace_id uuid,
    p_target_node_id uuid,
    p_target_epoch bigint,
    p_pubkey_id text,
    p_issued_at timestamptz,
    p_signature bytea
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_identity
AS $$
DECLARE
    v_mtls_ws uuid := edge_security.mtls_verified_workspace_id();
    v_mod_hex text;
    v_msg bytea;
BEGIN
    IF v_mtls_ws IS NULL OR v_mtls_ws IS DISTINCT FROM p_workspace_id THEN
        RAISE EXCEPTION 'AH_MTLS_WORKSPACE_MISMATCH' USING ERRCODE = '42501';
    END IF;
    SELECT pk.modulus_n_hex INTO v_mod_hex
    FROM edge_identity._internal_edge_promotion_pubkeys pk
    WHERE pk.key_id = p_pubkey_id AND pk.workspace_id = p_workspace_id AND pk.status IN ('ACTIVE', 'VERIFY_ONLY');
    IF v_mod_hex IS NULL THEN
        RAISE EXCEPTION 'AH_PROMOTION_PUBKEY_NOT_ACTIVE' USING ERRCODE = '28000';
    END IF;
    v_msg := edge_security.build_canon_v1('EDGE_PROMOTION_EVENT', ARRAY[
        edge_security.canon_field_uuid(p_event_id),
        edge_security.canon_field_uuid(p_workspace_id),
        edge_security.canon_field_uuid(p_target_node_id),
        edge_security.canon_field_int64(p_target_epoch),
        edge_security.canon_field_timestamptz(p_issued_at),
        edge_security.canon_field_text(p_pubkey_id)
    ]);
    IF NOT edge_security.verify_rsassa_pss_sha256(v_mod_hex, p_signature, v_msg) THEN
        RAISE EXCEPTION 'AH_INVALID_PROMOTION_SIGNATURE' USING ERRCODE = '28000';
    END IF;
    INSERT INTO edge_identity._internal_edge_p0_promotion_ledger (
        event_id, workspace_id, target_node_id, target_epoch, payload_sha256,
        status, recorded_by_pid, recorded_by_virtualxid, recorded_at
    ) VALUES (
        p_event_id, p_workspace_id, p_target_node_id, p_target_epoch, pg_catalog.sha256(v_msg),
        'VERIFIED_READY', pg_catalog.pg_backend_pid(), edge_security.current_virtualxid(), pg_catalog.clock_timestamp()
    );
END;
$$;

CREATE OR REPLACE FUNCTION edge_identity.assert_p0_promotion_completed_at_commit()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_identity
AS $$
DECLARE
    v_ws_epoch bigint;
    v_ws_node uuid;
BEGIN
    IF NEW.status = 'APPLIED' THEN
        SELECT w.active_primary_epoch, w.active_primary_node_id
        INTO v_ws_epoch, v_ws_node
        FROM edge_identity.edge_sync_epoch_state w
        WHERE w.workspace_id = NEW.workspace_id;

        IF v_ws_epoch IS NULL OR v_ws_epoch < NEW.target_epoch
           OR (v_ws_epoch = NEW.target_epoch AND v_ws_node IS DISTINCT FROM NEW.target_node_id) THEN
            RAISE EXCEPTION 'AH_INCOMPLETE_P0_PROMOTION_COMMIT: ledger APPLIED but E5 epoch/node mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF pg_catalog.current_setting('edge.promo_event_id', true) = NEW.event_id::text THEN
        RAISE EXCEPTION 'AH_INCOMPLETE_P0_PROMOTION_COMMIT: ledger remained VERIFIED_READY at COMMIT'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_p0_ledger_enforce_atomic_promotion_commit ON edge_identity._internal_edge_p0_promotion_ledger;
CREATE CONSTRAINT TRIGGER trg_p0_ledger_enforce_atomic_promotion_commit
    AFTER INSERT OR UPDATE ON edge_identity._internal_edge_p0_promotion_ledger
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION edge_identity.assert_p0_promotion_completed_at_commit();

CREATE OR REPLACE FUNCTION edge_identity.guard_e5_epoch_update()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, edge_security
AS $$
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'edge_schema_migrator' THEN
        RETURN NEW;
    END IF;
    IF NEW.workspace_id IS DISTINCT FROM OLD.workspace_id OR NEW.bootstrapped_at IS DISTINCT FROM OLD.bootstrapped_at THEN
        RAISE EXCEPTION 'AH_E5_IMMUTABLE_IDENTITY' USING ERRCODE = '42501';
    END IF;
    IF NEW.active_primary_epoch IS DISTINCT FROM OLD.active_primary_epoch
       OR NEW.active_primary_node_id IS DISTINCT FROM OLD.active_primary_node_id
       OR NEW.last_promotion_event_id IS DISTINCT FROM OLD.last_promotion_event_id THEN
        IF edge_security.verify_edge_promotion_tx_workspace() IS DISTINCT FROM NEW.workspace_id THEN
            RAISE EXCEPTION 'AH_PROMOTION_SEAL_REQUIRED' USING ERRCODE = '42501';
        END IF;
    END IF;
    NEW.updated_at := pg_catalog.clock_timestamp();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_e5_guard_epoch ON edge_identity.edge_sync_epoch_state;
CREATE TRIGGER trg_e5_guard_epoch
    BEFORE UPDATE ON edge_identity.edge_sync_epoch_state
    FOR EACH ROW
    EXECUTE FUNCTION edge_identity.guard_e5_epoch_update();

CREATE OR REPLACE FUNCTION edge_identity.execute_p0_promotion(p_event_id uuid)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_identity
AS $$
DECLARE
    v_mtls_ws uuid := edge_security.mtls_verified_workspace_id();
    v_cur_vxid text;
    v_rec record;
BEGIN
    IF v_mtls_ws IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;
    SELECT l.* INTO v_rec
    FROM edge_identity._internal_edge_p0_promotion_ledger l
    WHERE l.event_id = p_event_id AND l.workspace_id = v_mtls_ws
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AH_PROMOTION_EVENT_NOT_FOUND' USING ERRCODE = '22023';
    END IF;
    IF v_rec.status IS DISTINCT FROM 'VERIFIED_READY' THEN
        RAISE EXCEPTION 'AH_PROMOTION_EVENT_ALREADY_APPLIED' USING ERRCODE = '23505';
    END IF;
    v_cur_vxid := edge_security.current_virtualxid();
    IF v_rec.recorded_by_pid = pg_catalog.pg_backend_pid() AND v_rec.recorded_by_virtualxid = v_cur_vxid THEN
        RAISE EXCEPTION 'AH_P0_MUST_BE_COMMITTED_IN_PRIOR_TX' USING ERRCODE = '25001';
    END IF;

    PERFORM edge_security.set_edge_promotion_tx_context(v_rec.workspace_id, v_rec.event_id, v_rec.target_node_id, v_rec.target_epoch);

    UPDATE edge_identity.edge_sync_epoch_state
    SET active_primary_node_id = v_rec.target_node_id,
        active_primary_epoch = v_rec.target_epoch,
        last_promotion_event_id = v_rec.event_id
    WHERE workspace_id = v_rec.workspace_id
      AND active_primary_epoch < v_rec.target_epoch;
    IF NOT FOUND THEN
        PERFORM edge_security.clear_edge_promotion_tx_context();
        RAISE EXCEPTION 'AH_STALE_PROMOTION_EPOCH' USING ERRCODE = '22023';
    END IF;

    UPDATE edge_identity._internal_edge_p0_promotion_ledger
    SET status = 'APPLIED',
        applied_at = pg_catalog.clock_timestamp(),
        applied_by_virtualxid = v_cur_vxid
    WHERE event_id = v_rec.event_id;

    PERFORM edge_security.clear_edge_promotion_tx_context();
    RETURN v_rec.target_epoch;
EXCEPTION WHEN OTHERS THEN
    PERFORM edge_security.clear_edge_promotion_tx_context();
    RAISE;
END;
$$;

-- =========================================================
-- 9. E7 LEASE STATE MACHINE, TEMPORAL FENCING & 4-TUPLE IDEMPOTENCY
-- =========================================================

CREATE OR REPLACE FUNCTION edge_staging.guard_e7_state_machine()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
DECLARE
    v_now timestamptz := pg_catalog.clock_timestamp();
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'edge_schema_migrator' THEN
        RETURN NEW;
    END IF;

    -- All 12 identity/content columns are strictly immutable
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
       OR NEW.company_id IS DISTINCT FROM OLD.company_id
       OR NEW.uploaded_by_user_id IS DISTINCT FROM OLD.uploaded_by_user_id
       OR NEW.document_name IS DISTINCT FROM OLD.document_name
       OR NEW.mime_type IS DISTINCT FROM OLD.mime_type
       OR NEW.byte_size IS DISTINCT FROM OLD.byte_size
       OR NEW.content_sha256 IS DISTINCT FROM OLD.content_sha256
       OR NEW.storage_object_key IS DISTINCT FROM OLD.storage_object_key
       OR NEW.upload_category IS DISTINCT FROM OLD.upload_category
       OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'AH_E7_IDENTITY_CONTENT_IMMUTABLE' USING ERRCODE = '23514';
    END IF;

    -- State machine & pull_attempt_count rules
    IF OLD.sync_status = 'PENDING_SYNC' AND NEW.sync_status = 'LEASED' THEN
        IF NEW.pull_attempt_count <> OLD.pull_attempt_count + 1 THEN
            RAISE EXCEPTION 'AH_E7_ATTEMPT_COUNT_INVALID' USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.sync_status = 'LEASED' AND NEW.sync_status = 'LEASED' THEN
        -- Reclaim of expired lease only
        IF OLD.pull_lease_expires_at > v_now THEN
            RAISE EXCEPTION 'AH_E7_ACTIVE_LEASE_CANNOT_BE_STOLEN' USING ERRCODE = '23514';
        END IF;
        IF NEW.pull_attempt_count <> OLD.pull_attempt_count + 1 THEN
            RAISE EXCEPTION 'AH_E7_ATTEMPT_COUNT_INVALID' USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.sync_status = 'LEASED' AND NEW.sync_status = 'PENDING_SYNC' THEN
        -- Owner release preserves pull_attempt_count
        IF NEW.pull_attempt_count <> OLD.pull_attempt_count THEN
            RAISE EXCEPTION 'AH_E7_ATTEMPT_COUNT_IMMUTABLE_ON_RELEASE' USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.sync_status = 'LEASED' AND NEW.sync_status = 'RECEIPT_CONFIRMED' THEN
        -- Strict temporal fencing on transition into RECEIPT_CONFIRMED!
        IF OLD.pull_lease_expires_at <= v_now THEN
            RAISE EXCEPTION 'AH_LEASE_EXPIRED_BEFORE_CONFIRM' USING ERRCODE = '23514';
        END IF;
        IF NEW.pulled_by_node_id IS DISTINCT FROM OLD.pulled_by_node_id
           OR NEW.pull_lease_id IS DISTINCT FROM OLD.pull_lease_id
           OR NEW.pull_leased_at IS DISTINCT FROM OLD.pull_leased_at
           OR NEW.pull_lease_expires_at IS DISTINCT FROM OLD.pull_lease_expires_at
           OR NEW.pull_attempt_count <> OLD.pull_attempt_count THEN
            RAISE EXCEPTION 'AH_E7_LEASE_FENCING_MISMATCH' USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.sync_status = 'RECEIPT_CONFIRMED' AND NEW.sync_status = 'PURGE_ELIGIBLE' THEN
        -- All 8 lease/receipt columns must remain identical
        IF NEW.pulled_by_node_id IS DISTINCT FROM OLD.pulled_by_node_id
           OR NEW.pull_lease_id IS DISTINCT FROM OLD.pull_lease_id
           OR NEW.pull_leased_at IS DISTINCT FROM OLD.pull_leased_at
           OR NEW.pull_lease_expires_at IS DISTINCT FROM OLD.pull_lease_expires_at
           OR NEW.pull_attempt_count IS DISTINCT FROM OLD.pull_attempt_count
           OR NEW.local_receipt_id IS DISTINCT FROM OLD.local_receipt_id
           OR NEW.receipt_confirmed_at IS DISTINCT FROM OLD.receipt_confirmed_at
           OR NEW.retention_expires_at IS DISTINCT FROM OLD.retention_expires_at THEN
            RAISE EXCEPTION 'AH_E7_CONFIRMED_COLS_IMMUTABLE' USING ERRCODE = '23514';
        END IF;
        IF OLD.retention_expires_at > v_now THEN
            RAISE EXCEPTION 'AH_E7_RETENTION_NOT_EXPIRED' USING ERRCODE = '23514';
        END IF;
    ELSE
        RAISE EXCEPTION 'AH_E7_INVALID_STATE_TRANSITION: % -> %', OLD.sync_status, NEW.sync_status
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_e7_state_machine ON edge_staging.portal_upload_buffers;
CREATE TRIGGER trg_e7_state_machine
    BEFORE UPDATE ON edge_staging.portal_upload_buffers
    FOR EACH ROW
    EXECUTE FUNCTION edge_staging.guard_e7_state_machine();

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
SET search_path = pg_catalog, edge_security, edge_staging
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
SET search_path = pg_catalog, edge_security, edge_staging
AS $$
DECLARE
    v_ws uuid := edge_security.mtls_verified_workspace_id();
    v_nid uuid := edge_security.mtls_verified_node_id();
    v_rec record;
BEGIN
    IF v_ws IS NULL OR v_nid IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;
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
SET search_path = pg_catalog, edge_security, edge_staging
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
    SELECT * INTO v_rec FROM edge_staging.portal_upload_buffers b
    WHERE b.workspace_id = v_ws AND b.id = p_upload_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AH_E7_NOT_FOUND' USING ERRCODE = '22023';
    END IF;

    -- 4-tuple idempotency: (workspace_id, pulled_by_node_id, pull_lease_id, local_receipt_id)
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
SET search_path = pg_catalog, edge_security, edge_staging
AS $$
DECLARE
    v_ws uuid := edge_security.mtls_verified_workspace_id();
BEGIN
    IF v_ws IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;
    UPDATE edge_staging.portal_upload_buffers
    SET sync_status = 'PURGE_ELIGIBLE'
    WHERE workspace_id = v_ws AND id = p_upload_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AH_E7_NOT_FOUND' USING ERRCODE = '22023';
    END IF;
END;
$$;

-- =========================================================
-- 10. E8 THREE-LAYER OUTBOX TRIGGER + TWO SECURITY INVOKER GATEWAYS (NO RETURNING)
-- =========================================================

CREATE OR REPLACE FUNCTION edge_staging.enforce_e8_identity_and_validate_resource()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, edge_security, edge_projection, edge_staging
AS $$
DECLARE
    v_ws uuid := edge_security.verified_portal_workspace_id();
    v_cid uuid := edge_security.verified_portal_company_id();
    v_uid uuid := edge_security.verified_portal_user_id();
    v_sid uuid := edge_security.verified_portal_session_id();
    v_scope text := edge_security.verified_portal_actor_scope();
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'edge_schema_migrator' THEN
        RETURN NEW;
    END IF;

    IF v_ws IS NULL OR v_cid IS NULL OR v_uid IS NULL OR v_sid IS NULL THEN
        RAISE EXCEPTION 'AH_E8_PORTAL_CONTEXT_REQUIRED' USING ERRCODE = '42501';
    END IF;

    -- Strict IS DISTINCT FROM match on all 4 identity columns + actor_scope
    IF NEW.workspace_id IS DISTINCT FROM v_ws
       OR NEW.company_id IS DISTINCT FROM v_cid
       OR NEW.actor_user_id IS DISTINCT FROM v_uid
       OR NEW.actor_session_id IS DISTINCT FROM v_sid
       OR NEW.actor_scope IS DISTINCT FROM v_scope THEN
        RAISE EXCEPTION 'AH_E8_IDENTITY_SPOOF_BLOCKED' USING ERRCODE = '42501';
    END IF;

    -- Enforce E1 intersect E4 permission checks for export/download audit events
    IF NEW.event_code IN ('EXPORT_PDF', 'PROJECTION_EXPORT_PDF') THEN
        IF NOT edge_security.portal_has_effective_permission('projection.export_pdf') THEN
            RAISE EXCEPTION 'AH_E8_PERMISSION_DENIED' USING ERRCODE = '42501';
        END IF;
    ELSIF NEW.event_code IN ('EXPORT_EXCEL', 'PROJECTION_EXPORT_EXCEL') THEN
        IF NOT edge_security.portal_has_effective_permission('projection.export_excel') THEN
            RAISE EXCEPTION 'AH_E8_PERMISSION_DENIED' USING ERRCODE = '42501';
        END IF;
    ELSIF NEW.event_code IN ('DOWNLOAD_DOC', 'DOCUMENT_DOWNLOAD') THEN
        IF NOT edge_security.portal_has_effective_permission('document.download') THEN
            RAISE EXCEPTION 'AH_E8_PERMISSION_DENIED' USING ERRCODE = '42501';
        END IF;
    ELSIF NEW.event_code = 'PROJECTION_EXPORTED' THEN
        IF NOT (edge_security.portal_has_effective_permission('projection.export_pdf')
                OR edge_security.portal_has_effective_permission('projection.export_excel')) THEN
            RAISE EXCEPTION 'AH_E8_PERMISSION_DENIED' USING ERRCODE = '42501';
        END IF;
    END IF;

    -- Validate polymorphic resource exists under FORCE RLS
    IF NEW.source_resource_type = 'REPORT_RUN' THEN
        IF NOT EXISTS (
            SELECT 1 FROM edge_projection.read_only_projection_snapshots s
            WHERE s.workspace_id = v_ws AND s.company_id = v_cid AND s.source_report_run_id = NEW.source_report_run_id
        ) THEN
            RAISE EXCEPTION 'AH_E8_REPORT_RUN_NOT_FOUND' USING ERRCODE = '22023';
        END IF;
    ELSIF NEW.source_resource_type = 'PROJECTION_SNAPSHOT' THEN
        IF NOT EXISTS (
            SELECT 1 FROM edge_projection.read_only_projection_snapshots s
            WHERE s.workspace_id = v_ws AND s.company_id = v_cid AND s.id = NEW.projection_snapshot_id
        ) THEN
            RAISE EXCEPTION 'AH_E8_SNAPSHOT_NOT_FOUND' USING ERRCODE = '22023';
        END IF;
    ELSIF NEW.source_resource_type = 'UPLOAD_BUFFER' THEN
        IF NOT EXISTS (
            SELECT 1 FROM edge_staging.portal_upload_buffers b
            WHERE b.workspace_id = v_ws AND b.company_id = v_cid AND b.id = NEW.upload_buffer_id
        ) THEN
            RAISE EXCEPTION 'AH_E8_UPLOAD_BUFFER_NOT_FOUND' USING ERRCODE = '22023';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_e8_enforce_identity_and_validate_resource ON edge_staging.edge_audit_event_outbox;
CREATE TRIGGER trg_e8_enforce_identity_and_validate_resource
    BEFORE INSERT ON edge_staging.edge_audit_event_outbox
    FOR EACH ROW
    EXECUTE FUNCTION edge_staging.enforce_e8_identity_and_validate_resource();

-- Gateway 1: fetch_projection_for_export (SECURITY INVOKER, NO RETURNING on E8!)
CREATE OR REPLACE FUNCTION edge_projection.fetch_projection_for_export(
    p_snapshot_id uuid,
    p_event_code text DEFAULT 'PROJECTION_EXPORTED'
)
RETURNS TABLE (
    id uuid,
    projection_type text,
    report_code text,
    title_fa text,
    payload_json jsonb
)
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, edge_security, edge_projection, edge_staging
AS $$
DECLARE
    v_ws uuid := edge_security.verified_portal_workspace_id();
    v_cid uuid := edge_security.verified_portal_company_id();
    v_uid uuid := edge_security.verified_portal_user_id();
    v_sid uuid := edge_security.verified_portal_session_id();
    v_scope text := edge_security.verified_portal_actor_scope();
    v_snap record;
BEGIN
    IF v_ws IS NULL OR v_cid IS NULL OR v_uid IS NULL OR v_sid IS NULL THEN
        RAISE EXCEPTION 'AH_PORTAL_CONTEXT_REQUIRED' USING ERRCODE = '42501';
    END IF;
    IF p_event_code IN ('EXPORT_PDF', 'PROJECTION_EXPORT_PDF') THEN
        IF NOT edge_security.portal_has_effective_permission('projection.export_pdf') THEN
            RAISE EXCEPTION 'AH_PORTAL_PERMISSION_DENIED' USING ERRCODE = '42501';
        END IF;
    ELSIF p_event_code IN ('EXPORT_EXCEL', 'PROJECTION_EXPORT_EXCEL') THEN
        IF NOT edge_security.portal_has_effective_permission('projection.export_excel') THEN
            RAISE EXCEPTION 'AH_PORTAL_PERMISSION_DENIED' USING ERRCODE = '42501';
        END IF;
    ELSIF p_event_code IN ('DOWNLOAD_DOC', 'DOCUMENT_DOWNLOAD') THEN
        IF NOT edge_security.portal_has_effective_permission('document.download') THEN
            RAISE EXCEPTION 'AH_PORTAL_PERMISSION_DENIED' USING ERRCODE = '42501';
        END IF;
    ELSIF p_event_code = 'PROJECTION_EXPORTED' THEN
        IF NOT (edge_security.portal_has_effective_permission('projection.export_pdf')
                OR edge_security.portal_has_effective_permission('projection.export_excel')) THEN
            RAISE EXCEPTION 'AH_PORTAL_PERMISSION_DENIED' USING ERRCODE = '42501';
        END IF;
    ELSE
        RAISE EXCEPTION 'AH_PORTAL_UNSUPPORTED_EXPORT_EVENT' USING ERRCODE = '22023';
    END IF;
    SELECT s.* INTO v_snap
    FROM edge_projection.read_only_projection_snapshots s
    WHERE s.workspace_id = v_ws AND s.company_id = v_cid AND s.id = p_snapshot_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AH_PROJECTION_NOT_FOUND' USING ERRCODE = '22023';
    END IF;

    INSERT INTO edge_staging.edge_audit_event_outbox (
        workspace_id, company_id, actor_user_id, actor_session_id, actor_scope,
        event_code, source_resource_type, source_report_run_id, projection_snapshot_id, upload_buffer_id
    ) VALUES (
        v_ws, v_cid, v_uid, v_sid, v_scope,
        p_event_code,
        CASE WHEN v_snap.projection_type = 'REPORT_RUN_SNAPSHOT' THEN 'REPORT_RUN' ELSE 'PROJECTION_SNAPSHOT' END,
        CASE WHEN v_snap.projection_type = 'REPORT_RUN_SNAPSHOT' THEN v_snap.source_report_run_id ELSE NULL END,
        CASE WHEN v_snap.projection_type = 'REPORT_RUN_SNAPSHOT' THEN NULL ELSE v_snap.id END,
        NULL
    );

    RETURN QUERY SELECT v_snap.id, v_snap.projection_type, v_snap.report_code, v_snap.title_fa, v_snap.payload_json;
END;
$$;

-- Gateway 2: record_portal_view_audit (SECURITY INVOKER, NO RETURNING on E8!)
CREATE OR REPLACE FUNCTION edge_staging.record_portal_view_audit(
    p_source_resource_type text,
    p_resource_id uuid,
    p_event_code text
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, edge_security, edge_staging
AS $$
DECLARE
    v_ws uuid := edge_security.verified_portal_workspace_id();
    v_cid uuid := edge_security.verified_portal_company_id();
    v_uid uuid := edge_security.verified_portal_user_id();
    v_sid uuid := edge_security.verified_portal_session_id();
    v_scope text := edge_security.verified_portal_actor_scope();
BEGIN
    IF v_ws IS NULL OR v_cid IS NULL OR v_uid IS NULL OR v_sid IS NULL THEN
        RAISE EXCEPTION 'AH_PORTAL_CONTEXT_REQUIRED' USING ERRCODE = '42501';
    END IF;
    INSERT INTO edge_staging.edge_audit_event_outbox (
        workspace_id, company_id, actor_user_id, actor_session_id, actor_scope,
        event_code, source_resource_type, source_report_run_id, projection_snapshot_id, upload_buffer_id
    ) VALUES (
        v_ws, v_cid, v_uid, v_sid, v_scope,
        p_event_code, p_source_resource_type,
        CASE WHEN p_source_resource_type = 'REPORT_RUN' THEN p_resource_id ELSE NULL END,
        CASE WHEN p_source_resource_type = 'PROJECTION_SNAPSHOT' THEN p_resource_id ELSE NULL END,
        CASE WHEN p_source_resource_type = 'UPLOAD_BUFFER' THEN p_resource_id ELSE NULL END
    );
END;
$$;

-- Controlled sync writer for E6 projection snapshots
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
SET search_path = pg_catalog, edge_security, edge_identity, edge_projection
AS $$
DECLARE
    v_ws uuid := edge_security.mtls_verified_workspace_id();
    v_active_epoch bigint;
BEGIN
    IF v_ws IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;
    SELECT w.active_primary_epoch INTO v_active_epoch FROM edge_identity.edge_sync_epoch_state w WHERE w.workspace_id = v_ws;
    IF p_source_epoch < COALESCE(v_active_epoch, 0) THEN
        RAISE EXCEPTION 'AH_STALE_SYNC_EPOCH' USING ERRCODE = '42501';
    END IF;
    INSERT INTO edge_projection.read_only_projection_snapshots (
        id, workspace_id, company_id, fiscal_year_id, projection_type, report_code,
        source_report_run_id, title_fa, payload_json, content_sha256, source_epoch
    ) VALUES (
        p_id, v_ws, p_company_id, p_fiscal_year_id, p_projection_type, p_report_code,
        p_source_report_run_id, p_title_fa, p_payload_json,
        pg_catalog.sha256(pg_catalog.convert_to(p_payload_json::text, 'UTF8')), p_source_epoch
    )
    ON CONFLICT (id) DO UPDATE
    SET title_fa = EXCLUDED.title_fa,
        payload_json = EXCLUDED.payload_json,
        content_sha256 = EXCLUDED.content_sha256,
        source_epoch = EXCLUDED.source_epoch,
        generated_at = pg_catalog.clock_timestamp()
    WHERE edge_projection.read_only_projection_snapshots.workspace_id = v_ws
      AND edge_projection.read_only_projection_snapshots.source_epoch <= EXCLUDED.source_epoch;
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
SET search_path = pg_catalog, edge_security, edge_staging
AS $$
DECLARE
    v_ws uuid := edge_security.mtls_verified_workspace_id();
BEGIN
    IF v_ws IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;
    UPDATE edge_staging.edge_audit_event_outbox
    SET delivery_status = 'DELIVERED',
        local_receipt_id = p_local_receipt_id,
        confirmed_at = pg_catalog.clock_timestamp(),
        purge_after = p_purge_after
    WHERE workspace_id = v_ws AND id = p_outbox_id;
END;
$$;

-- =========================================================
-- 11. SEPARATE BEFORE DELETE AND BEFORE TRUNCATE TRIGGERS ON E5, E7, E8 & E1 IMMUTABILITY
-- =========================================================

CREATE OR REPLACE FUNCTION edge_identity.guard_e1_system_role_immutable()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'edge_schema_migrator' THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
    END IF;
    IF OLD.is_system THEN
        RAISE EXCEPTION 'AH_SYSTEM_ROLE_IMMUTABLE' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END;
$$;

DROP TRIGGER IF EXISTS trg_e1_immutable_system ON edge_identity.portal_roles;
CREATE TRIGGER trg_e1_immutable_system
    BEFORE UPDATE OR DELETE ON edge_identity.portal_roles
    FOR EACH ROW
    EXECUTE FUNCTION edge_identity.guard_e1_system_role_immutable();

-- E5 DELETE + TRUNCATE
CREATE OR REPLACE FUNCTION edge_identity.guard_e5_block_delete()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'AH_E5_DELETE_FORBIDDEN' USING ERRCODE = '42501';
END; $$;

CREATE OR REPLACE FUNCTION edge_identity.guard_e5_block_truncate()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'AH_E5_TRUNCATE_FORBIDDEN' USING ERRCODE = '42501';
END; $$;

DROP TRIGGER IF EXISTS trg_e5_block_delete ON edge_identity.edge_sync_epoch_state;
CREATE TRIGGER trg_e5_block_delete BEFORE DELETE ON edge_identity.edge_sync_epoch_state FOR EACH ROW EXECUTE FUNCTION edge_identity.guard_e5_block_delete();
DROP TRIGGER IF EXISTS trg_e5_block_truncate ON edge_identity.edge_sync_epoch_state;
CREATE TRIGGER trg_e5_block_truncate BEFORE TRUNCATE ON edge_identity.edge_sync_epoch_state FOR EACH STATEMENT EXECUTE FUNCTION edge_identity.guard_e5_block_truncate();

-- E7 DELETE + TRUNCATE
CREATE OR REPLACE FUNCTION edge_staging.guard_e7_block_premature_delete()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'edge_schema_migrator' THEN
        RETURN OLD;
    END IF;
    IF OLD.sync_status <> 'PURGE_ELIGIBLE' OR OLD.local_receipt_id IS NULL OR OLD.receipt_confirmed_at IS NULL
       OR OLD.retention_expires_at IS NULL OR OLD.retention_expires_at > pg_catalog.clock_timestamp() THEN
        RAISE EXCEPTION 'AH_E7_DELETE_BLOCKED_BEFORE_RECEIPT_OR_RETENTION' USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
END; $$;

CREATE OR REPLACE FUNCTION edge_staging.guard_e7_block_truncate()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'AH_E7_TRUNCATE_FORBIDDEN' USING ERRCODE = '42501';
END; $$;

DROP TRIGGER IF EXISTS trg_e7_block_delete ON edge_staging.portal_upload_buffers;
CREATE TRIGGER trg_e7_block_delete BEFORE DELETE ON edge_staging.portal_upload_buffers FOR EACH ROW EXECUTE FUNCTION edge_staging.guard_e7_block_premature_delete();
DROP TRIGGER IF EXISTS trg_e7_block_truncate ON edge_staging.portal_upload_buffers;
CREATE TRIGGER trg_e7_block_truncate BEFORE TRUNCATE ON edge_staging.portal_upload_buffers FOR EACH STATEMENT EXECUTE FUNCTION edge_staging.guard_e7_block_truncate();

-- E8 DELETE + TRUNCATE
CREATE OR REPLACE FUNCTION edge_staging.guard_e8_block_premature_delete()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'edge_schema_migrator' THEN
        RETURN OLD;
    END IF;
    IF OLD.delivery_status <> 'PURGE_ELIGIBLE' OR OLD.local_receipt_id IS NULL OR OLD.confirmed_at IS NULL
       OR OLD.purge_after IS NULL OR OLD.purge_after > pg_catalog.clock_timestamp() THEN
        RAISE EXCEPTION 'AH_E8_DELETE_BLOCKED_BEFORE_CONFIRM_OR_PURGE' USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
END; $$;

CREATE OR REPLACE FUNCTION edge_staging.guard_e8_block_truncate()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'AH_E8_TRUNCATE_FORBIDDEN' USING ERRCODE = '42501';
END; $$;

DROP TRIGGER IF EXISTS trg_e8_block_delete ON edge_staging.edge_audit_event_outbox;
CREATE TRIGGER trg_e8_block_delete BEFORE DELETE ON edge_staging.edge_audit_event_outbox FOR EACH ROW EXECUTE FUNCTION edge_staging.guard_e8_block_premature_delete();
DROP TRIGGER IF EXISTS trg_e8_block_truncate ON edge_staging.edge_audit_event_outbox;
CREATE TRIGGER trg_e8_block_truncate BEFORE TRUNCATE ON edge_staging.edge_audit_event_outbox FOR EACH STATEMENT EXECUTE FUNCTION edge_staging.guard_e8_block_truncate();

-- =========================================================
-- 12. ENABLE + FORCE RLS & SCOPED POLICIES ON ALL 13 TABLES
-- =========================================================

DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'edge_identity._internal_edge_seal_keys',
        'edge_identity._internal_edge_node_secrets',
        'edge_identity._internal_edge_promotion_pubkeys',
        'edge_identity._internal_edge_used_nonces',
        'edge_identity._internal_edge_p0_promotion_ledger',
        'edge_identity.edge_sync_epoch_state',
        'edge_identity.portal_roles',
        'edge_identity.portal_user_credentials',
        'edge_identity.portal_sessions',
        'edge_identity.edge_authorization_snapshots',
        'edge_projection.read_only_projection_snapshots',
        'edge_staging.portal_upload_buffers',
        'edge_staging.edge_audit_event_outbox'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format(
            'CREATE POLICY p_migration_maintenance ON %s FOR ALL TO edge_schema_migrator USING (current_setting(''app.migration_mode'', true) = ''ON'') WITH CHECK (current_setting(''app.migration_mode'', true) = ''ON'')',
            tbl
        );
    END LOOP;
END
$$;

-- edge_security_definer policies (AS PERMISSIVE explicitly declared for E2 & E3 across all 3 paths!)
CREATE POLICY p_edge_seal_keys_secdef_sel ON edge_identity._internal_edge_seal_keys
    AS PERMISSIVE FOR SELECT TO edge_security_definer USING (true);
CREATE POLICY p_edge_promo_pubkeys_secdef_sel ON edge_identity._internal_edge_promotion_pubkeys
    AS PERMISSIVE FOR SELECT TO edge_security_definer USING (true);
CREATE POLICY p_edge_nonces_secdef_all ON edge_identity._internal_edge_used_nonces
    AS PERMISSIVE FOR ALL TO edge_security_definer USING (true) WITH CHECK (true);
CREATE POLICY p_edge_p0_ledger_secdef_ins ON edge_identity._internal_edge_p0_promotion_ledger
    AS PERMISSIVE FOR INSERT TO edge_security_definer
    WITH CHECK (workspace_id = edge_security.mtls_verified_workspace_id());

-- E1/E4 SELECT for authenticate_portal_user
CREATE POLICY p_e1_secdef_sel ON edge_identity.portal_roles
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (workspace_id = COALESCE(edge_security.verified_auth_attempt_workspace_id(), edge_security.verified_portal_workspace_id()));
CREATE POLICY p_e4_secdef_sel ON edge_identity.edge_authorization_snapshots
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (workspace_id = COALESCE(edge_security.verified_auth_attempt_workspace_id(), edge_security.verified_portal_workspace_id(), edge_security.mtls_verified_workspace_id()));
CREATE POLICY p_e4_secdef_upd ON edge_identity.edge_authorization_snapshots
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (workspace_id = COALESCE(edge_security.verified_auth_attempt_workspace_id(), edge_security.verified_portal_workspace_id(), edge_security.mtls_verified_workspace_id()))
    WITH CHECK (workspace_id = COALESCE(edge_security.verified_auth_attempt_workspace_id(), edge_security.verified_portal_workspace_id(), edge_security.mtls_verified_workspace_id()));

-- E2 explicit AS PERMISSIVE policies for edge_security_definer (AUTH_ATTEMPT & PORTAL)
CREATE POLICY p_e2_secdef_sel_auth ON edge_identity.portal_user_credentials
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (workspace_id = edge_security.verified_auth_attempt_workspace_id());
CREATE POLICY p_e2_secdef_upd_auth ON edge_identity.portal_user_credentials
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (workspace_id = edge_security.verified_auth_attempt_workspace_id())
    WITH CHECK (workspace_id = edge_security.verified_auth_attempt_workspace_id());
CREATE POLICY p_e2_secdef_sel_portal ON edge_identity.portal_user_credentials
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (workspace_id = edge_security.verified_portal_workspace_id());
CREATE POLICY p_e2_secdef_upd_portal ON edge_identity.portal_user_credentials
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (workspace_id = edge_security.verified_portal_workspace_id())
    WITH CHECK (workspace_id = edge_security.verified_portal_workspace_id());
CREATE POLICY p_e2_secdef_sel_sync ON edge_identity.portal_user_credentials
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id());

-- E3 explicit AS PERMISSIVE policies for edge_security_definer (ALL 3 paths: AUTH_ATTEMPT, PORTAL, SYNC)
CREATE POLICY p_e3_secdef_sel_auth ON edge_identity.portal_sessions
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (workspace_id = edge_security.verified_auth_attempt_workspace_id());
CREATE POLICY p_e3_secdef_sel_portal ON edge_identity.portal_sessions
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (workspace_id = edge_security.verified_portal_workspace_id());
CREATE POLICY p_e3_secdef_sel_sync ON edge_identity.portal_sessions
    AS PERMISSIVE FOR SELECT TO edge_security_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id());
CREATE POLICY p_e3_secdef_ins_auth ON edge_identity.portal_sessions
    AS PERMISSIVE FOR INSERT TO edge_security_definer
    WITH CHECK (workspace_id = edge_security.verified_auth_attempt_workspace_id());
CREATE POLICY p_e3_secdef_upd_auth ON edge_identity.portal_sessions
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (workspace_id = edge_security.verified_auth_attempt_workspace_id())
    WITH CHECK (workspace_id = edge_security.verified_auth_attempt_workspace_id());
CREATE POLICY p_e3_secdef_upd_portal ON edge_identity.portal_sessions
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (workspace_id = edge_security.verified_portal_workspace_id())
    WITH CHECK (workspace_id = edge_security.verified_portal_workspace_id());
CREATE POLICY p_e3_secdef_upd_sync ON edge_identity.portal_sessions
    AS PERMISSIVE FOR UPDATE TO edge_security_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (workspace_id = edge_security.mtls_verified_workspace_id());

-- edge_sync_definer policies (strictly mTLS workspace-scoped!)
CREATE POLICY p_edge_p0_ledger_syncdef_select_ready ON edge_identity._internal_edge_p0_promotion_ledger
    AS PERMISSIVE FOR SELECT TO edge_sync_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id() AND status = 'VERIFIED_READY');
CREATE POLICY p_edge_p0_ledger_syncdef_select_applied ON edge_identity._internal_edge_p0_promotion_ledger
    AS PERMISSIVE FOR SELECT TO edge_sync_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id() AND status = 'APPLIED');
CREATE POLICY p_edge_p0_ledger_syncdef_update ON edge_identity._internal_edge_p0_promotion_ledger
    AS PERMISSIVE FOR UPDATE TO edge_sync_definer
    USING (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (session_user = 'edge_sync_ingestor' AND workspace_id = edge_security.mtls_verified_workspace_id());

CREATE POLICY p_e5_syncdef_select ON edge_identity.edge_sync_epoch_state
    AS PERMISSIVE FOR SELECT TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id());
CREATE POLICY p_e5_syncdef_update ON edge_identity.edge_sync_epoch_state
    AS PERMISSIVE FOR UPDATE TO edge_sync_definer
    USING (workspace_id = edge_security.verify_edge_promotion_tx_workspace())
    WITH CHECK (workspace_id = edge_security.verify_edge_promotion_tx_workspace());

CREATE POLICY p_e2_syncdef_sel ON edge_identity.portal_user_credentials
    AS PERMISSIVE FOR SELECT TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id());
CREATE POLICY p_e2_syncdef_upd ON edge_identity.portal_user_credentials
    AS PERMISSIVE FOR UPDATE TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (workspace_id = edge_security.mtls_verified_workspace_id());

CREATE POLICY p_e4_syncdef_sel ON edge_identity.edge_authorization_snapshots
    AS PERMISSIVE FOR SELECT TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id());
CREATE POLICY p_e4_syncdef_all ON edge_identity.edge_authorization_snapshots
    AS PERMISSIVE FOR ALL TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (workspace_id = edge_security.mtls_verified_workspace_id());

CREATE POLICY p_e6_syncdef_all ON edge_projection.read_only_projection_snapshots
    AS PERMISSIVE FOR ALL TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (workspace_id = edge_security.mtls_verified_workspace_id());

CREATE POLICY p_e7_syncdef_sel ON edge_staging.portal_upload_buffers
    AS PERMISSIVE FOR SELECT TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id());
CREATE POLICY p_e7_syncdef_upd ON edge_staging.portal_upload_buffers
    AS PERMISSIVE FOR UPDATE TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (workspace_id = edge_security.mtls_verified_workspace_id());

CREATE POLICY p_e8_syncdef_sel ON edge_staging.edge_audit_event_outbox
    AS PERMISSIVE FOR SELECT TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id());
CREATE POLICY p_e8_syncdef_upd ON edge_staging.edge_audit_event_outbox
    AS PERMISSIVE FOR UPDATE TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (workspace_id = edge_security.mtls_verified_workspace_id());

-- edge_portal_runtime policies (ZERO direct access to E2 or any _internal_*!)
CREATE POLICY p_e5_portal_sel ON edge_identity.edge_sync_epoch_state
    AS PERMISSIVE FOR SELECT TO edge_portal_runtime
    USING (workspace_id = edge_security.verified_portal_workspace_id());
CREATE POLICY p_e1_portal_all ON edge_identity.portal_roles
    AS PERMISSIVE FOR ALL TO edge_portal_runtime
    USING (workspace_id = edge_security.verified_portal_workspace_id())
    WITH CHECK (workspace_id = edge_security.verified_portal_workspace_id());
CREATE POLICY p_e3_portal_sel ON edge_identity.portal_sessions
    AS PERMISSIVE FOR SELECT TO edge_portal_runtime
    USING (workspace_id = edge_security.verified_portal_workspace_id());
CREATE POLICY p_e4_portal_sel ON edge_identity.edge_authorization_snapshots
    AS PERMISSIVE FOR SELECT TO edge_portal_runtime
    USING (workspace_id = edge_security.verified_portal_workspace_id() AND company_id = edge_security.verified_portal_company_id());
CREATE POLICY p_e6_portal_sel ON edge_projection.read_only_projection_snapshots
    AS PERMISSIVE FOR SELECT TO edge_portal_runtime
    USING (
        workspace_id = edge_security.verified_portal_workspace_id()
        AND company_id = edge_security.verified_portal_company_id()
        AND edge_security.portal_has_effective_permission('projection.view')
        AND edge_security.portal_allows_fiscal_year(fiscal_year_id)
    );
CREATE POLICY p_e7_portal_sel ON edge_staging.portal_upload_buffers
    AS PERMISSIVE FOR SELECT TO edge_portal_runtime
    USING (
        workspace_id = edge_security.verified_portal_workspace_id()
        AND company_id = edge_security.verified_portal_company_id()
        AND uploaded_by_user_id = edge_security.verified_portal_user_id()
        AND edge_security.portal_has_effective_permission('upload.view_own')
    );
CREATE POLICY p_e7_portal_ins ON edge_staging.portal_upload_buffers
    AS PERMISSIVE FOR INSERT TO edge_portal_runtime
    WITH CHECK (
        workspace_id = edge_security.verified_portal_workspace_id()
        AND company_id = edge_security.verified_portal_company_id()
        AND uploaded_by_user_id = edge_security.verified_portal_user_id()
        AND edge_security.portal_has_effective_permission('upload.create')
    );
CREATE POLICY p_e7_portal_upd ON edge_staging.portal_upload_buffers
    AS PERMISSIVE FOR UPDATE TO edge_portal_runtime
    USING (
        workspace_id = edge_security.verified_portal_workspace_id()
        AND company_id = edge_security.verified_portal_company_id()
        AND uploaded_by_user_id = edge_security.verified_portal_user_id()
        AND (edge_security.portal_has_effective_permission('upload.create')
             OR edge_security.portal_has_effective_permission('upload.view_own'))
    )
    WITH CHECK (
        workspace_id = edge_security.verified_portal_workspace_id()
        AND company_id = edge_security.verified_portal_company_id()
        AND uploaded_by_user_id = edge_security.verified_portal_user_id()
        AND (edge_security.portal_has_effective_permission('upload.create')
             OR edge_security.portal_has_effective_permission('upload.view_own'))
    );
CREATE POLICY p_e7_portal_del ON edge_staging.portal_upload_buffers
    AS PERMISSIVE FOR DELETE TO edge_portal_runtime
    USING (
        workspace_id = edge_security.verified_portal_workspace_id()
        AND company_id = edge_security.verified_portal_company_id()
        AND uploaded_by_user_id = edge_security.verified_portal_user_id()
        AND edge_security.portal_has_effective_permission('upload.view_own')
    );

-- E8: strict INSERT-only policy for edge_portal_runtime (zero SELECT!)
CREATE POLICY p_e8_portal_runtime_insert ON edge_staging.edge_audit_event_outbox
    AS PERMISSIVE FOR INSERT TO edge_portal_runtime
    WITH CHECK (
        workspace_id = edge_security.verified_portal_workspace_id()
        AND company_id = edge_security.verified_portal_company_id()
        AND actor_user_id = edge_security.verified_portal_user_id()
        AND actor_session_id = edge_security.verified_portal_session_id()
        AND actor_scope = edge_security.verified_portal_actor_scope()
    );
