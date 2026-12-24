-- CloudEdge Migration E0001 (R1.9): Pre-flight UTF8 & und-x-icu validation, extensions, meta & 5 _internal_* tables
-- Zero top-level transaction control statements.

DO $$
DECLARE
    v_enc text;
    v_coll_oid oid;
    v_valid boolean := false;
BEGIN
    -- 1. Database encoding must strictly be UTF8
    v_enc := pg_catalog.getdatabaseencoding();
    IF v_enc IS DISTINCT FROM 'UTF8' THEN
        RAISE EXCEPTION 'AH_EDGE_ENCODING_NOT_UTF8: got %', v_enc USING ERRCODE = '22023';
    END IF;

    -- 2. Resolve exact OID of pg_catalog."und-x-icu"
    v_coll_oid := pg_catalog.to_regcollation('pg_catalog."und-x-icu"');
    IF v_coll_oid IS NULL THEN
        RAISE EXCEPTION 'AH_EDGE_ICU_COLLATION_MISSING: pg_catalog."und-x-icu" not found' USING ERRCODE = '22023';
    END IF;

    -- 3. Validate all 5 catalog invariants on that exact OID
    SELECT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_collation c
        WHERE c.oid = v_coll_oid
          AND c.collnamespace = 'pg_catalog'::regnamespace
          AND c.collname = 'und-x-icu'
          AND c.collprovider = 'i'
          AND c.colllocale = 'und'
          AND c.collencoding IN (-1, pg_catalog.pg_char_to_encoding('UTF8'))
    ) INTO v_valid;

    IF NOT v_valid THEN
        RAISE EXCEPTION 'AH_EDGE_ICU_COLLATION_INVALID: pg_catalog."und-x-icu" (oid=%) failed catalog invariants', v_coll_oid
            USING ERRCODE = '22023';
    END IF;
END
$$;

-- Extensions exclusively in schema extensions (ADR-DB-001)
CREATE EXTENSION IF NOT EXISTS pgcrypto SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS sslinfo SCHEMA extensions;

-- Migration registry table (1)
CREATE TABLE IF NOT EXISTS edge_meta.__edge_schema_migrations (
    version text PRIMARY KEY,
    file_name text NOT NULL,
    sha256 text NOT NULL CHECK (char_length(sha256) = 64),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- =========================================================
-- 5 TECHNICAL _internal_* TABLES IN edge_identity
-- =========================================================
CREATE TABLE IF NOT EXISTS edge_identity._internal_edge_seal_keys (
    key_id text PRIMARY KEY,
    key_domain text NOT NULL DEFAULT 'EDGE_TX_SEAL' CHECK (key_domain IN (
        'EDGE_TX_SEAL',
        'EDGE_PROMOTION_SEAL',
        'GATEWAY_WS_ASSERTION_V2'
    )),
    key_secret bytea NOT NULL CHECK (octet_length(key_secret) >= 32),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'VERIFY_ONLY', 'REVOKED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz
);

CREATE TABLE IF NOT EXISTS edge_identity._internal_edge_node_secrets (
    node_id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    cert_serial text NOT NULL,
    hmac_secret bytea NOT NULL CHECK (octet_length(hmac_secret) >= 32),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'VERIFY_ONLY', 'REVOKED')),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS edge_identity._internal_edge_promotion_pubkeys (
    key_id text PRIMARY KEY,
    workspace_id uuid NOT NULL,
    spki_der bytea NOT NULL CHECK (octet_length(spki_der) = 422),
    key_fingerprint_sha256 bytea GENERATED ALWAYS AS (pg_catalog.sha256(spki_der)) STORED,
    modulus_n_hex text NOT NULL CHECK (char_length(modulus_n_hex) = 768),
    exponent_e integer NOT NULL DEFAULT 65537 CHECK (exponent_e = 65537),
    status text NOT NULL DEFAULT 'PENDING_VERIFICATION' CHECK (status IN ('PENDING_VERIFICATION', 'ACTIVE', 'VERIFY_ONLY', 'REVOKED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS edge_identity._internal_edge_used_nonces (
    nonce_id text PRIMARY KEY,
    scope_code text NOT NULL DEFAULT 'SYNC_INGRESS',
    workspace_id uuid NOT NULL,
    node_id uuid,
    expires_at timestamptz NOT NULL,
    used_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS edge_identity._internal_edge_p0_promotion_ledger (
    event_id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    target_node_id uuid NOT NULL,
    target_epoch bigint NOT NULL CHECK (target_epoch > 0),
    payload_sha256 bytea NOT NULL CHECK (octet_length(payload_sha256) = 32),
    status text NOT NULL DEFAULT 'VERIFIED_READY' CHECK (status IN ('VERIFIED_READY', 'APPLIED')),
    recorded_by_pid integer NOT NULL,
    recorded_by_virtualxid text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    applied_at timestamptz,
    applied_by_virtualxid text,
    CONSTRAINT uq_edge_p0_ledger_ws_epoch UNIQUE (workspace_id, target_epoch)
);
