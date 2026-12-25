-- LocalCore Incremental Post-V0011 Hardening (idempotent; executed as superuser after V0011)
-- Preserves V0001..V0010 and 02_post_migration_hardening.sql untouched.
-- Zero top-level transaction control statements.

-- 1. Explicit NOREPLICATION on all 7 non-backup roles (backup_db keeps REPLICATION)
ALTER ROLE schema_migrator WITH NOREPLICATION;
ALTER ROLE app_security_definer WITH NOREPLICATION;
ALTER ROLE sync_ingress_definer WITH NOREPLICATION;
ALTER ROLE sync_governance_definer WITH NOREPLICATION;
ALTER ROLE core_source_tx_definer WITH NOREPLICATION;
ALTER ROLE app_runtime WITH NOREPLICATION;
ALTER ROLE sync_agent_db WITH NOREPLICATION;

-- 2. Ownership transfer for new V0011 SECURITY DEFINER functions
ALTER FUNCTION app_security.verified_is_auditor() OWNER TO app_security_definer;
ALTER FUNCTION app_security.user_has_permission(text) OWNER TO app_security_definer;
ALTER FUNCTION app_security.purge_expired_resource_access_logs(uuid, integer) OWNER TO app_security_definer;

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
          AND n.nspname IN ('meta', 'app_security', 'core', 'sync_ops', 'backup_ops')
    LOOP
        IF r.new_sp IS NOT NULL AND r.new_sp LIKE 'pg_catalog%' THEN
            EXECUTE format('ALTER FUNCTION %s SET search_path = %s', r.sig, r.new_sp);
        END IF;
    END LOOP;
END
$$;

-- 4. Revoke ALL EXECUTE from PUBLIC on all 5 project schemas (including meta) + sslinfo/pgcrypto separation in extensions
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA meta, app_security, core, sync_ops, backup_ops FROM PUBLIC;

-- Separate ACL management for sslinfo and pgcrypto in extensions (btree_gist operator classes untouched)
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
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO app_security_definer, sync_ingress_definer, core_source_tx_definer', fn.sig);
        ELSIF fn.extname = 'sslinfo' THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO sync_ingress_definer', fn.sig);
        END IF;
    END LOOP;
END
$$;

-- 5. Minimal EXECUTE grants for new V0011 functions
GRANT EXECUTE ON FUNCTION app_security.verified_is_auditor() TO app_runtime, core_source_tx_definer, sync_governance_definer, app_security_definer;
GRANT EXECUTE ON FUNCTION app_security.user_has_permission(text) TO app_runtime, app_security_definer;
GRANT EXECUTE ON FUNCTION app_security.purge_expired_resource_access_logs(uuid, integer) TO app_runtime;

-- 6. SQL-DRIFT-05A: Revoke current_virtualxid() and workspace_lock_key() from sync_agent_db
REVOKE EXECUTE ON FUNCTION app_security.current_virtualxid() FROM sync_agent_db;
REVOKE EXECUTE ON FUNCTION app_security.workspace_lock_key(uuid) FROM sync_agent_db;

-- 7. SQL-DRIFT-06C1: Exact 4 schema USAGE revokes (performed after SQL-DRIFT-05A)
REVOKE USAGE ON SCHEMA core FROM sync_governance_definer;
REVOKE USAGE ON SCHEMA sync_ops FROM app_security_definer;
REVOKE USAGE ON SCHEMA backup_ops FROM app_security_definer;
REVOKE USAGE ON SCHEMA app_security FROM sync_agent_db;

-- 8. SQL-DRIFT-02D: Definer table grant for atomic secret revocation on retire_sync_node
GRANT SELECT (workspace_id, node_id, status), UPDATE (status) ON sync_ops._internal_node_secrets TO sync_governance_definer;
-- Keep governance function EXECUTE strictly on schema_migrator (app_runtime denied until governance permission model approved)
REVOKE EXECUTE ON FUNCTION sync_ops.register_sync_node(uuid, uuid, text, text, boolean) FROM PUBLIC, app_runtime, sync_agent_db, backup_db;
REVOKE EXECUTE ON FUNCTION sync_ops.promote_primary_node(uuid, uuid) FROM PUBLIC, app_runtime, sync_agent_db, backup_db;
REVOKE EXECUTE ON FUNCTION sync_ops.retire_sync_node(uuid, uuid) FROM PUBLIC, app_runtime, sync_agent_db, backup_db;
GRANT EXECUTE ON FUNCTION sync_ops.register_sync_node(uuid, uuid, text, text, boolean) TO schema_migrator;
GRANT EXECUTE ON FUNCTION sync_ops.promote_primary_node(uuid, uuid) TO schema_migrator;
GRANT EXECUTE ON FUNCTION sync_ops.retire_sync_node(uuid, uuid) TO schema_migrator;

-- 9. SQL-DRIFT-04E1: Definer SELECT grants for user_has_permission()
GRANT SELECT ON core.workspace_memberships, core.roles, core.role_permissions, core.permissions TO app_security_definer;

-- 10. SQL-DRIFT-07B2: Revoke direct DELETE on core.resource_access_logs from app_runtime; grant minimal definer access
REVOKE UPDATE, DELETE, TRUNCATE ON core.resource_access_logs FROM app_runtime;
GRANT SELECT, DELETE ON core.resource_access_logs TO app_security_definer;

-- 11. SQL-DRIFT-07B1 / 04A: Explicitly ensure no write/delete/truncate on #74 & #76 (keep INSERT on #76 for AUDIT_ANCHOR_EXPORT)
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON core.audit_logs FROM PUBLIC, app_runtime, sync_agent_db, backup_db, core_source_tx_definer;
REVOKE UPDATE, DELETE, TRUNCATE ON core.external_audit_anchors FROM PUBLIC, app_runtime, sync_agent_db, backup_db, core_source_tx_definer;

-- 12. SQL-DRIFT-04C: core.user_sessions strictly Function-Only for app_runtime
REVOKE ALL ON TABLE core.user_sessions FROM app_runtime;

-- 13. SQL-DRIFT-04B: Revoke DELETE on core.workspace_memberships from app_runtime
REVOKE DELETE ON TABLE core.workspace_memberships FROM app_runtime;

-- 14. SQL-DRIFT-05B (and 01E): Column-level UPDATE allowlist for sync_agent_db & revoke direct INSERT on Outbox
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON sync_ops.sync_outbox_events FROM sync_agent_db;
GRANT UPDATE (status, updated_at) ON sync_ops.sync_outbox_events TO sync_agent_db;
REVOKE UPDATE, DELETE, TRUNCATE ON sync_ops.sync_inbox_receipts FROM sync_agent_db;
GRANT UPDATE (receipt_status) ON sync_ops.sync_inbox_receipts TO sync_agent_db;

-- 15. SQL-DRIFT-04D1: REVOKE DELETE from app_runtime on the exact 40 unique tables (separate from 9 DESIGN-PENDING 04D2 tables)
REVOKE DELETE ON TABLE
    core.company_memberships,
    core.approval_policies,
    core.approval_requests,
    core.audit_access_grants,
    core.engagement_projects,
    core.statutory_deadlines,
    core.documents,
    core.document_versions,
    core.staging_item_events,
    core.fiscal_years,
    core.fiscal_periods,
    core.period_lock_history,
    core.account_groups,
    core.accounts,
    core.account_dimension_rules,
    core.analytical_dimensions,
    core.parties,
    core.party_pii_profiles,
    core.party_bank_accounts,
    core.bank_accounts,
    core.cashboxes,
    core.cashbox_custodian_history,
    core.cost_centers,
    core.projects,
    core.contracts,
    core.inventory_items,
    core.journal_number_counters,
    core.journal_reconciliation_groups,
    core.journal_reconciliation_allocations,
    core.financial_statement_templates,
    core.financial_statement_template_versions,
    core.cashflow_statement_templates,
    core.cashflow_statement_template_versions,
    core.exchange_rates,
    core.tax_rules,
    core.moadian_invoice_items,
    core.tax_returns,
    core.closing_run_steps,
    core.report_runs,
    core.report_run_lines
FROM app_runtime;

-- 16. Ensure zero PUBLIC access on all sequences & tables in all 5 schemas (idempotent)
REVOKE ALL ON ALL TABLES IN SCHEMA meta, app_security, core, sync_ops, backup_ops FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA meta, app_security, core, sync_ops, backup_ops FROM PUBLIC;
