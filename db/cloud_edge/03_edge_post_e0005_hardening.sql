-- CloudEdge Incremental Post-E0005 Hardening (idempotent; executed as superuser after E0005)
-- Preserves E0001..E0004 and 02_edge_post_migration_hardening.sql untouched.
-- Does NOT activate GATED items EDGE-DRIFT-04D / EDGE-DRIFT-06C.
-- Zero top-level transaction control statements.

-- 1. Explicit NOREPLICATION on all 5 non-backup roles (edge_backup_db keeps REPLICATION)
ALTER ROLE edge_schema_migrator WITH NOREPLICATION;
ALTER ROLE edge_security_definer WITH NOREPLICATION;
ALTER ROLE edge_sync_definer WITH NOREPLICATION;
ALTER ROLE edge_portal_runtime WITH NOREPLICATION;
ALTER ROLE edge_sync_ingestor WITH NOREPLICATION;

-- 2. Ownership transfers for new/re-homed SECURITY DEFINER functions
ALTER FUNCTION edge_security.clear_auth_attempt_seal() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.lock_and_verify_active_sync_primary(uuid, uuid, bigint) OWNER TO edge_security_definer;
-- EDGE-DRIFT-02A: Move sync_update_user_authz_state strictly to edge_security_definer (zero E2 access for edge_sync_definer)
ALTER FUNCTION edge_identity.sync_update_user_authz_state(uuid, uuid, text, text, boolean) OWNER TO edge_security_definer;

-- 3. Harden search_path on ALL SECURITY DEFINER functions in project schemas (starts with pg_catalog, ends with pg_temp)
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT p.oid::regprocedure AS sig,
               array_to_string(
                   ARRAY(
                       SELECT trim(s)
                       FROM unnest(string_to_array(regexp_replace(c, '^search_path=', ''), ',')) AS s
                       WHERE trim(s) <> '' AND trim(s) <> 'pg_temp'
                   ) || ARRAY['pg_temp'],
                   ', '
               ) AS new_sp
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        LEFT JOIN LATERAL unnest(COALESCE(p.proconfig, ARRAY[]::text[])) AS c ON c LIKE 'search_path=%'
        WHERE p.prosecdef = true
          AND n.nspname IN ('edge_meta', 'edge_security', 'edge_identity', 'edge_projection', 'edge_staging')
    LOOP
        IF r.new_sp IS NOT NULL AND r.new_sp LIKE 'pg_catalog%' THEN
            EXECUTE format('ALTER FUNCTION %s SET search_path = %s', r.sig, r.new_sp);
        END IF;
    END LOOP;
END
$$;

-- 4. Revoke ALL EXECUTE from PUBLIC on all 5 edge schemas (including edge_meta) + sslinfo/pgcrypto separation in extensions
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA edge_meta, edge_security, edge_identity, edge_projection, edge_staging FROM PUBLIC;

DO $$
DECLARE
    fn record;
BEGIN
    FOR fn IN
        SELECT p.oid::regprocedure AS sig, e.extname
        FROM pg_depend d
        JOIN pg_extension e ON e.oid = d.refobjid
        JOIN pg_proc p ON p.oid = d.objid
        WHERE d.deptype = 'e'
          AND e.extname IN ('sslinfo', 'pgcrypto')
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', fn.sig);
        IF fn.extname = 'pgcrypto' THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO edge_security_definer, edge_sync_definer', fn.sig);
        ELSIF fn.extname = 'sslinfo' THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO edge_security_definer', fn.sig);
        END IF;
    END LOOP;
END
$$;

-- 5. Minimal EXECUTE grants for new functions & EDGE-DRIFT-03D1 revoke current_virtualxid() from both LOGIN roles
REVOKE EXECUTE ON FUNCTION edge_security.clear_auth_attempt_seal() FROM PUBLIC, edge_portal_runtime, edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_security.clear_auth_attempt_seal() TO edge_security_definer;
GRANT EXECUTE ON FUNCTION edge_security.lock_and_verify_active_sync_primary(uuid, uuid, bigint) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_identity.sync_update_user_authz_state(uuid, uuid, text, text, boolean) TO edge_sync_ingestor;
REVOKE EXECUTE ON FUNCTION edge_security.current_virtualxid() FROM edge_portal_runtime, edge_sync_ingestor;

-- 6. EDGE-DRIFT-01A..E: Deny direct edge_portal_runtime access to E1, E3, E4, E5; drop UPDATE/DELETE on E7; revoke USAGE on edge_identity
REVOKE ALL ON TABLE edge_identity.portal_roles FROM edge_portal_runtime;
REVOKE ALL ON TABLE edge_identity.portal_sessions FROM edge_portal_runtime;
REVOKE ALL ON TABLE edge_identity.edge_authorization_snapshots FROM edge_portal_runtime;
REVOKE ALL ON TABLE edge_identity.edge_sync_epoch_state FROM edge_portal_runtime;
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE edge_staging.portal_upload_buffers FROM edge_portal_runtime;
REVOKE USAGE ON SCHEMA edge_identity FROM edge_portal_runtime;

-- 7. EDGE-DRIFT-02A: Zero table grants for edge_sync_definer on E2; grant E5 SELECT + UPDATE(workspace_id) for FOR SHARE live Fencing
REVOKE ALL ON TABLE edge_identity.portal_user_credentials FROM edge_sync_definer;
GRANT SELECT, UPDATE (workspace_id) ON TABLE edge_identity.edge_sync_epoch_state TO edge_security_definer;

-- 8. Ensure zero PUBLIC access on all tables & sequences in all 5 edge schemas (idempotent)
REVOKE ALL ON ALL TABLES IN SCHEMA edge_meta, edge_security, edge_identity, edge_projection, edge_staging FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA edge_meta, edge_security, edge_identity, edge_projection, edge_staging FROM PUBLIC;
