-- CloudEdge Migration V0002: edge_security functions, native RSA-3072 RSASSA-PSS-SHA256,
-- strict two-transaction P0 promotion gateway, deferred constraint trigger, E3/E7/E8 guards & RLS policies.
-- Zero top-level transaction control statements.

-- =========================================================
-- 1. HELPERS, AH-CANON-V1 & CONSTANT-TIME COMPARE (edge_security)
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
        RAISE EXCEPTION 'AH_CANON_LENGTH_OVERFLOW: field length % exceeds 4096', v_len USING ERRCODE = '22001';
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
        FOREACH v_item IN ARRAY p_fields
        LOOP
            v_out := v_out || v_item;
            IF pg_catalog.octet_length(v_out) > 16384 THEN
                RAISE EXCEPTION 'AH_CANON_LENGTH_OVERFLOW' USING ERRCODE = '22001';
            END IF;
        END LOOP;
    END IF;
    RETURN v_out;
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
-- 2. NATIVE RSA-3072 RSASSA-PSS-SHA256 VERIFIER (PURE NUMERIC + pg_catalog.sha256)
--    RFC 8017: e = 65537, emBits = 3071, emLen = 384, hLen = 32, sLen = 32, trailer = 0xBC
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
    v_db_bytes integer[];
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

    -- Modular exponentiation: s^65537 mod n (16 squarings + 1 multiply)
    v_m := v_s;
    FOR i IN 1..16 LOOP
        v_m := pg_catalog.mod(v_m * v_m, v_n);
    END LOOP;
    v_m := pg_catalog.mod(v_m * v_s, v_n);

    v_em := edge_security.numeric_to_bytea(v_m, 384);

    -- Check trailer 0xBC (byte 383) and top bit of byte 0 is 0 (emBits = 3071)
    IF pg_catalog.get_byte(v_em, 383) <> 188 THEN
        RETURN false;
    END IF;
    IF (pg_catalog.get_byte(v_em, 0) & 128) <> 0 THEN
        RETURN false;
    END IF;

    v_masked_db := substring(v_em FROM 1 FOR 351);
    v_h := substring(v_em FROM 352 FOR 32);
    v_db_mask := edge_security.mgf1_sha256(v_h, 351);

    -- Byte 0: mask off leftmost 1 bit (0x7F)
    v_b := (pg_catalog.get_byte(v_masked_db, 0) # pg_catalog.get_byte(v_db_mask, 0)) & 127;
    IF v_b <> 0 THEN
        RETURN false;
    END IF;

    -- Bytes 1..317 must all be 0x00
    FOR i IN 1..317 LOOP
        IF (pg_catalog.get_byte(v_masked_db, i) # pg_catalog.get_byte(v_db_mask, i)) <> 0 THEN
            RETURN false;
        END IF;
    END LOOP;

    -- Byte 318 must be 0x01
    IF (pg_catalog.get_byte(v_masked_db, 318) # pg_catalog.get_byte(v_db_mask, 318)) <> 1 THEN
        RETURN false;
    END IF;

    -- Extract 32-byte salt (bytes 319..350)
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
-- 3. mTLS IDENTITY & CONTEXT SEALS (edge_security)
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
    v_cn text;
BEGIN
    v_cn := edge_security.mtls_verified_cn();
    IF v_cn IS NULL THEN
        RETURN NULL;
    END IF;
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
    v_cn text;
BEGIN
    v_cn := edge_security.mtls_verified_cn();
    IF v_cn IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN edge_security.decode_b64url_uuid(pg_catalog.split_part(v_cn, ':', 3));
END;
$$;

-- Security-invoker views for T-13g-rls1..4 audit naming while keeping exact 14 base tables in cloud_edge_db
CREATE OR REPLACE VIEW edge_identity.edge_sync_epoch_state
    WITH (security_invoker = true) AS
    SELECT id AS workspace_id, active_primary_node_id, active_primary_epoch, status, updated_at
    FROM edge_identity.portal_workspaces;

CREATE OR REPLACE VIEW edge_projection.edge_authorization_snapshots
    WITH (security_invoker = true) AS
    SELECT id, workspace_id, company_projection_id, report_code, total_amount, source_epoch, generated_at
    FROM edge_projection.report_snapshots;

CREATE OR REPLACE FUNCTION edge_security.set_edge_portal_tx_context(
    p_workspace_id uuid,
    p_user_id uuid,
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
    WHERE k.key_id = p_key_id AND k.status = 'ACTIVE';
    IF v_secret IS NULL THEN
        RAISE EXCEPTION 'AH_EDGE_SEAL_KEY_INVALID' USING ERRCODE = '28000';
    END IF;

    v_vxid := edge_security.current_virtualxid();
    v_msg := edge_security.build_canon_v1('EDGE_TX_SEAL', ARRAY[
        edge_security.canon_field_uuid(p_workspace_id),
        edge_security.canon_field_uuid(p_user_id),
        edge_security.canon_field_text(v_vxid),
        edge_security.canon_field_timestamptz(p_issued_at),
        edge_security.canon_field_int64(p_ttl_seconds::bigint),
        edge_security.canon_field_text(p_key_id)
    ]);
    v_mac := extensions.hmac(v_msg, v_secret, 'sha256');

    PERFORM pg_catalog.set_config('edge.ctx_mode', 'PORTAL', true);
    PERFORM pg_catalog.set_config('edge.workspace_id', p_workspace_id::text, true);
    PERFORM pg_catalog.set_config('edge.user_id', p_user_id::text, true);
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
    WHERE k.key_id = v_kid AND k.status IN ('ACTIVE', 'VERIFY_ONLY');
    IF v_secret IS NULL THEN
        RETURN NULL;
    END IF;

    v_msg := edge_security.build_canon_v1('EDGE_TX_SEAL', ARRAY[
        edge_security.canon_field_uuid(v_ws::uuid),
        edge_security.canon_field_uuid(v_uid::uuid),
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

-- Internal Promotion TX seal (EXECUTE revoked from edge_sync_ingestor; granted SOLELY to edge_sync_definer!)
CREATE OR REPLACE FUNCTION edge_security.set_edge_promotion_tx_context(
    p_workspace_id uuid,
    p_event_id uuid,
    p_target_node_id uuid,
    p_target_epoch bigint,
    p_key_id text DEFAULT 'edge-seal-v1'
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
    WHERE k.key_id = p_key_id AND k.status = 'ACTIVE';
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
    v_ws text;
    v_ev text;
    v_nid text;
    v_ep text;
    v_kid text;
    v_vxid text;
    v_mac_hex text;
    v_secret bytea;
    v_msg bytea;
    v_expected bytea;
BEGIN
    v_ws := NULLIF(pg_catalog.current_setting('edge.promo_ws_id', true), '');
    v_ev := NULLIF(pg_catalog.current_setting('edge.promo_event_id', true), '');
    v_nid := NULLIF(pg_catalog.current_setting('edge.promo_node_id', true), '');
    v_ep := NULLIF(pg_catalog.current_setting('edge.promo_epoch', true), '');
    v_kid := NULLIF(pg_catalog.current_setting('edge.promo_key_id', true), '');
    v_vxid := NULLIF(pg_catalog.current_setting('edge.promo_vxid', true), '');
    v_mac_hex := NULLIF(pg_catalog.current_setting('edge.promo_mac', true), '');

    IF v_ws IS NULL OR v_ev IS NULL OR v_mac_hex IS NULL OR v_vxid IS DISTINCT FROM edge_security.current_virtualxid() THEN
        RETURN NULL;
    END IF;

    SELECT k.key_secret INTO v_secret
    FROM edge_identity._internal_edge_seal_keys k
    WHERE k.key_id = v_kid AND k.status = 'ACTIVE';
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
    v_expected := extensions.hmac(v_msg, v_secret, 'sha256');
    IF NOT edge_security.secure_bytea_equals(pg_catalog.decode(v_mac_hex, 'hex'), v_expected) THEN
        RETURN NULL;
    END IF;

    RETURN v_ws::uuid;
EXCEPTION WHEN OTHERS THEN
    RETURN NULL;
END;
$$;

-- =========================================================
-- 4. STRICT TWO-TRANSACTION P0 PROMOTION PROTOCOL
-- =========================================================

-- TX-1: Verify RSA-3072 RSASSA-PSS-SHA256 & record VERIFIED_READY event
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
    v_mtls_ws uuid;
    v_mod_hex text;
    v_msg bytea;
    v_vxid text;
BEGIN
    v_mtls_ws := edge_security.mtls_verified_workspace_id();
    IF v_mtls_ws IS NULL OR v_mtls_ws IS DISTINCT FROM p_workspace_id THEN
        RAISE EXCEPTION 'AH_MTLS_WORKSPACE_MISMATCH' USING ERRCODE = '42501';
    END IF;

    SELECT pk.modulus_n_hex INTO v_mod_hex
    FROM edge_identity._internal_edge_promotion_pubkeys pk
    WHERE pk.key_id = p_pubkey_id
      AND pk.workspace_id = p_workspace_id
      AND pk.status IN ('ACTIVE', 'VERIFY_ONLY');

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

    v_vxid := edge_security.current_virtualxid();

    INSERT INTO edge_identity._internal_edge_p0_promotion_ledger (
        event_id, workspace_id, target_node_id, target_epoch,
        payload_sha256, status, recorded_by_pid, recorded_by_virtualxid, recorded_at
    ) VALUES (
        p_event_id, p_workspace_id, p_target_node_id, p_target_epoch,
        pg_catalog.sha256(v_msg), 'VERIFIED_READY', pg_catalog.pg_backend_pid(), v_vxid, pg_catalog.clock_timestamp()
    );
END;
$$;

-- Layer 2 Deferred Constraint Trigger: rejects incomplete P0 promotion at COMMIT with 23514 AH_INCOMPLETE_P0_PROMOTION_COMMIT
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
        FROM edge_identity.portal_workspaces w
        WHERE w.id = NEW.workspace_id;

        IF v_ws_epoch IS NULL OR v_ws_epoch < NEW.target_epoch OR (v_ws_epoch = NEW.target_epoch AND v_ws_node IS DISTINCT FROM NEW.target_node_id) THEN
            RAISE EXCEPTION 'AH_INCOMPLETE_P0_PROMOTION_COMMIT: ledger APPLIED but workspace epoch/node mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF pg_catalog.current_setting('edge.promo_event_id', true) = NEW.event_id::text THEN
        RAISE EXCEPTION 'AH_INCOMPLETE_P0_PROMOTION_COMMIT: promotion started but ledger remained VERIFIED_READY at COMMIT'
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

-- Guard trigger blocking workspace epoch updates outside execute_p0_promotion seal
CREATE OR REPLACE FUNCTION edge_identity.guard_workspace_epoch_update()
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

    IF NEW.active_primary_epoch IS DISTINCT FROM OLD.active_primary_epoch
       OR NEW.active_primary_node_id IS DISTINCT FROM OLD.active_primary_node_id THEN
        IF edge_security.verify_edge_promotion_tx_workspace() IS DISTINCT FROM NEW.id THEN
            RAISE EXCEPTION 'AH_PROMOTION_SEAL_REQUIRED' USING ERRCODE = '42501';
        END IF;
    END IF;
    NEW.updated_at := pg_catalog.clock_timestamp();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_portal_workspaces_guard_epoch ON edge_identity.portal_workspaces;
CREATE TRIGGER trg_portal_workspaces_guard_epoch
    BEFORE UPDATE ON edge_identity.portal_workspaces
    FOR EACH ROW
    EXECUTE FUNCTION edge_identity.guard_workspace_epoch_update();

-- TX-2: Single Atomic Gateway (owner: edge_sync_definer; EXECUTE strictly to edge_sync_ingestor)
CREATE OR REPLACE FUNCTION edge_identity.execute_p0_promotion(
    p_event_id uuid
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, edge_security, edge_identity
AS $$
DECLARE
    v_mtls_ws uuid;
    v_cur_vxid text;
    v_rec record;
BEGIN
    v_mtls_ws := edge_security.mtls_verified_workspace_id();
    IF v_mtls_ws IS NULL THEN
        RAISE EXCEPTION 'AH_MTLS_IDENTITY_REQUIRED' USING ERRCODE = '28000';
    END IF;

    SELECT l.event_id, l.workspace_id, l.target_node_id, l.target_epoch, l.status, l.recorded_by_pid, l.recorded_by_virtualxid
    INTO v_rec
    FROM edge_identity._internal_edge_p0_promotion_ledger l
    WHERE l.event_id = p_event_id
      AND l.workspace_id = v_mtls_ws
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

    -- Internally acquire promotion seal (edge_sync_ingestor cannot call this directly)
    PERFORM edge_security.set_edge_promotion_tx_context(
        v_rec.workspace_id, v_rec.event_id, v_rec.target_node_id, v_rec.target_epoch
    );

    UPDATE edge_identity.portal_workspaces
    SET active_primary_node_id = v_rec.target_node_id,
        active_primary_epoch = v_rec.target_epoch
    WHERE id = v_rec.workspace_id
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

    -- Always clear ephemeral promotion seal before returning
    PERFORM edge_security.clear_edge_promotion_tx_context();

    RETURN v_rec.target_epoch;
EXCEPTION WHEN OTHERS THEN
    PERFORM edge_security.clear_edge_promotion_tx_context();
    RAISE;
END;
$$;

-- Remaining 4 controlled edge_sync_definer functions (total 5 with execute_p0_promotion)
CREATE OR REPLACE FUNCTION edge_projection.upsert_company_projection(
    p_id uuid,
    p_company_code text,
    p_title text,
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
    SELECT w.active_primary_epoch INTO v_active_epoch FROM edge_identity.portal_workspaces w WHERE w.id = v_ws;
    IF p_source_epoch < COALESCE(v_active_epoch, 0) THEN
        RAISE EXCEPTION 'AH_STALE_SYNC_EPOCH' USING ERRCODE = '42501';
    END IF;
    INSERT INTO edge_projection.company_projections (id, workspace_id, company_code, title, source_epoch, projected_at)
    VALUES (p_id, v_ws, p_company_code, p_title, p_source_epoch, pg_catalog.clock_timestamp())
    ON CONFLICT (workspace_id, company_code) DO UPDATE
    SET title = EXCLUDED.title,
        source_epoch = EXCLUDED.source_epoch,
        projected_at = EXCLUDED.projected_at
    WHERE edge_projection.company_projections.source_epoch <= EXCLUDED.source_epoch;
END;
$$;

CREATE OR REPLACE FUNCTION edge_projection.upsert_report_snapshot(
    p_id uuid,
    p_company_projection_id uuid,
    p_report_code text,
    p_total_amount numeric(20, 4),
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
    SELECT w.active_primary_epoch INTO v_active_epoch FROM edge_identity.portal_workspaces w WHERE w.id = v_ws;
    IF p_source_epoch < COALESCE(v_active_epoch, 0) THEN
        RAISE EXCEPTION 'AH_STALE_SYNC_EPOCH' USING ERRCODE = '42501';
    END IF;
    INSERT INTO edge_projection.report_snapshots (id, workspace_id, company_projection_id, report_code, total_amount, source_epoch, generated_at)
    VALUES (p_id, v_ws, p_company_projection_id, p_report_code, p_total_amount, p_source_epoch, pg_catalog.clock_timestamp())
    ON CONFLICT (id) DO UPDATE
    SET total_amount = EXCLUDED.total_amount,
        source_epoch = EXCLUDED.source_epoch,
        generated_at = EXCLUDED.generated_at
    WHERE edge_projection.report_snapshots.workspace_id = v_ws;
END;
$$;

CREATE OR REPLACE FUNCTION edge_staging.confirm_document_upload_receipt(
    p_upload_id uuid,
    p_receipt_id uuid,
    p_retention_expires_at timestamptz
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
    UPDATE edge_staging.client_document_uploads
    SET sync_status = 'RECEIPT_CONFIRMED',
        local_receipt_id = p_receipt_id,
        receipt_confirmed_at = pg_catalog.clock_timestamp(),
        retention_expires_at = p_retention_expires_at
    WHERE id = p_upload_id AND workspace_id = v_ws;
END;
$$;

CREATE OR REPLACE FUNCTION edge_staging.enqueue_or_confirm_notification(
    p_notification_id uuid,
    p_receipt_id uuid,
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
    UPDATE edge_staging.outbound_portal_notifications
    SET delivery_status = 'CONFIRMED',
        local_receipt_id = p_receipt_id,
        confirmed_at = pg_catalog.clock_timestamp(),
        purge_after = p_purge_after
    WHERE id = p_notification_id AND workspace_id = v_ws;
END;
$$;

-- =========================================================
-- 5. E3 IMMUTABILITY & E7/E8 SAFE DELETION TRIGGERS
-- =========================================================
CREATE OR REPLACE FUNCTION edge_identity.guard_system_role_immutability()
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

DROP TRIGGER IF EXISTS trg_portal_roles_immutable_system ON edge_identity.portal_roles;
CREATE TRIGGER trg_portal_roles_immutable_system
    BEFORE UPDATE OR DELETE ON edge_identity.portal_roles
    FOR EACH ROW
    EXECUTE FUNCTION edge_identity.guard_system_role_immutability();

CREATE OR REPLACE FUNCTION edge_staging.guard_e7_delete_before_receipt()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'edge_schema_migrator' THEN
        RETURN OLD;
    END IF;
    IF OLD.local_receipt_id IS NULL OR OLD.receipt_confirmed_at IS NULL OR OLD.retention_expires_at IS NULL OR OLD.retention_expires_at > pg_catalog.clock_timestamp() THEN
        RAISE EXCEPTION 'AH_E7_DELETE_BLOCKED_BEFORE_RECEIPT_OR_RETENTION' USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS trg_e7_block_premature_delete ON edge_staging.client_document_uploads;
CREATE TRIGGER trg_e7_block_premature_delete
    BEFORE DELETE ON edge_staging.client_document_uploads
    FOR EACH ROW
    EXECUTE FUNCTION edge_staging.guard_e7_delete_before_receipt();

CREATE OR REPLACE FUNCTION edge_staging.guard_e8_delete_before_confirm()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
BEGIN
    IF pg_catalog.current_setting('app.migration_mode', true) = 'ON' AND session_user = 'edge_schema_migrator' THEN
        RETURN OLD;
    END IF;
    IF OLD.local_receipt_id IS NULL OR OLD.confirmed_at IS NULL OR OLD.purge_after IS NULL OR OLD.purge_after > pg_catalog.clock_timestamp() THEN
        RAISE EXCEPTION 'AH_E8_DELETE_BLOCKED_BEFORE_CONFIRM_OR_PURGE' USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS trg_e8_block_premature_delete ON edge_staging.outbound_portal_notifications;
CREATE TRIGGER trg_e8_block_premature_delete
    BEFORE DELETE ON edge_staging.outbound_portal_notifications
    FOR EACH ROW
    EXECUTE FUNCTION edge_staging.guard_e8_delete_before_confirm();

-- =========================================================
-- 6. RLS POLICIES FOR DEFINERS, edge_portal_runtime, AND edge_sync_ingestor
-- =========================================================

-- edge_security_definer policies
CREATE POLICY p_edge_seal_keys_definer_select ON edge_identity._internal_edge_seal_keys
    FOR SELECT TO edge_security_definer USING (true);
CREATE POLICY p_edge_promo_pubkeys_definer_select ON edge_identity._internal_edge_promotion_pubkeys
    FOR SELECT TO edge_security_definer USING (true);
CREATE POLICY p_edge_p0_ledger_secdef_insert ON edge_identity._internal_edge_p0_promotion_ledger
    FOR INSERT TO edge_security_definer
    WITH CHECK (workspace_id = edge_security.mtls_verified_workspace_id());

-- TWO INDEPENDENT FOR SELECT TO edge_sync_definer POLICIES on _internal_edge_p0_promotion_ledger
-- scoped strictly to session_user = 'edge_sync_ingestor' AND edge_security.mtls_verified_workspace_id()
CREATE POLICY p_edge_p0_ledger_syncdef_select_ready ON edge_identity._internal_edge_p0_promotion_ledger
    FOR SELECT TO edge_sync_definer
    USING (
        session_user = 'edge_sync_ingestor'
        AND workspace_id = edge_security.mtls_verified_workspace_id()
        AND status = 'VERIFIED_READY'
    );

CREATE POLICY p_edge_p0_ledger_syncdef_select_applied ON edge_identity._internal_edge_p0_promotion_ledger
    FOR SELECT TO edge_sync_definer
    USING (
        session_user = 'edge_sync_ingestor'
        AND workspace_id = edge_security.mtls_verified_workspace_id()
        AND status = 'APPLIED'
    );

CREATE POLICY p_edge_p0_ledger_syncdef_update ON edge_identity._internal_edge_p0_promotion_ledger
    FOR UPDATE TO edge_sync_definer
    USING (
        session_user = 'edge_sync_ingestor'
        AND workspace_id = edge_security.mtls_verified_workspace_id()
    )
    WITH CHECK (
        session_user = 'edge_sync_ingestor'
        AND workspace_id = edge_security.mtls_verified_workspace_id()
    );

CREATE POLICY p_edge_workspaces_syncdef_select ON edge_identity.portal_workspaces
    FOR SELECT TO edge_sync_definer
    USING (id = edge_security.mtls_verified_workspace_id());

CREATE POLICY p_edge_workspaces_syncdef_update ON edge_identity.portal_workspaces
    FOR UPDATE TO edge_sync_definer
    USING (id = edge_security.verify_edge_promotion_tx_workspace())
    WITH CHECK (id = edge_security.verify_edge_promotion_tx_workspace());

CREATE POLICY p_edge_comp_proj_syncdef_all ON edge_projection.company_projections
    FOR ALL TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (workspace_id = edge_security.mtls_verified_workspace_id());

CREATE POLICY p_edge_reports_syncdef_all ON edge_projection.report_snapshots
    FOR ALL TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (workspace_id = edge_security.mtls_verified_workspace_id());

CREATE POLICY p_edge_e7_syncdef_update ON edge_staging.client_document_uploads
    FOR UPDATE TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (workspace_id = edge_security.mtls_verified_workspace_id());

CREATE POLICY p_edge_e8_syncdef_update ON edge_staging.outbound_portal_notifications
    FOR UPDATE TO edge_sync_definer
    USING (workspace_id = edge_security.mtls_verified_workspace_id())
    WITH CHECK (workspace_id = edge_security.mtls_verified_workspace_id());

-- edge_portal_runtime policies (NO access to portal_user_credentials or any _internal_* table!)
CREATE POLICY p_edge_workspaces_portal_select ON edge_identity.portal_workspaces
    FOR SELECT TO edge_portal_runtime
    USING (id = edge_security.verified_portal_workspace_id());

CREATE POLICY p_edge_users_portal_select ON edge_identity.portal_users
    FOR SELECT TO edge_portal_runtime
    USING (workspace_id = edge_security.verified_portal_workspace_id());

CREATE POLICY p_edge_roles_portal_all ON edge_identity.portal_roles
    FOR ALL TO edge_portal_runtime
    USING (workspace_id = edge_security.verified_portal_workspace_id())
    WITH CHECK (workspace_id = edge_security.verified_portal_workspace_id());

CREATE POLICY p_edge_comp_proj_portal_select ON edge_projection.company_projections
    FOR SELECT TO edge_portal_runtime
    USING (workspace_id = edge_security.verified_portal_workspace_id());

CREATE POLICY p_edge_reports_portal_select ON edge_projection.report_snapshots
    FOR SELECT TO edge_portal_runtime
    USING (workspace_id = edge_security.verified_portal_workspace_id());

CREATE POLICY p_edge_e7_portal_all ON edge_staging.client_document_uploads
    FOR ALL TO edge_portal_runtime
    USING (workspace_id = edge_security.verified_portal_workspace_id())
    WITH CHECK (workspace_id = edge_security.verified_portal_workspace_id());

CREATE POLICY p_edge_e8_portal_all ON edge_staging.outbound_portal_notifications
    FOR ALL TO edge_portal_runtime
    USING (workspace_id = edge_security.verified_portal_workspace_id())
    WITH CHECK (workspace_id = edge_security.verified_portal_workspace_id());
