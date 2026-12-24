-- LocalCore Post-Migration Hardening (executed by superuser after V0001..V0010)
-- Transfers SECURITY DEFINER function ownership to NOLOGIN definers & enforces strict GRANT/REVOKE matrices.

-- 1. Function Ownership Transfer
ALTER FUNCTION app_security.secure_bytea_equals(bytea, bytea) OWNER TO app_security_definer;
ALTER FUNCTION app_security.set_tx_context(uuid, uuid, uuid, uuid, text, text, timestamptz, integer, boolean) OWNER TO app_security_definer;
ALTER FUNCTION app_security.verify_user_seal_workspace() OWNER TO app_security_definer;
ALTER FUNCTION app_security.verified_company_id() OWNER TO app_security_definer;
ALTER FUNCTION app_security.verified_user_id() OWNER TO app_security_definer;
ALTER FUNCTION app_security.assert_live_session_and_authz(uuid) OWNER TO app_security_definer;
ALTER FUNCTION app_security.set_system_job_tx_context(text, uuid, uuid, text, text, timestamptz, integer, bytea) OWNER TO app_security_definer;
ALTER FUNCTION app_security.verify_system_job(text) OWNER TO app_security_definer;
ALTER FUNCTION app_security.acquire_and_seal_source_tx_lock(integer[][], text) OWNER TO app_security_definer;
ALTER FUNCTION app_security.verify_source_tx_lock_seal(integer, integer) OWNER TO app_security_definer;

-- Membership deactivation propagator owned by app_security_definer (Fix 3)
ALTER FUNCTION core.propagate_workspace_membership_deactivation() OWNER TO app_security_definer;

-- P0.5 Controlled write gateways owned by core_source_tx_definer (ADR-DB-002)
ALTER FUNCTION core.gateway_upsert_source_tx_version(uuid, uuid, uuid, text, uuid, integer, uuid, text) OWNER TO core_source_tx_definer;
ALTER FUNCTION core.gateway_insert_journal_entry(uuid, uuid, uuid, uuid, bigint, date, text, text, text, uuid, numeric, numeric) OWNER TO core_source_tx_definer;
ALTER FUNCTION core.gateway_insert_journal_line(uuid, uuid, uuid, uuid, integer, uuid, numeric, numeric, text, numeric, jsonb) OWNER TO core_source_tx_definer;
ALTER FUNCTION core.gateway_update_journal_entry_status(uuid, uuid, text) OWNER TO core_source_tx_definer;
ALTER FUNCTION core.gateway_insert_cashflow_event(uuid, uuid, uuid, uuid, uuid, text, uuid, text, text, text, text, text, numeric, numeric, numeric, text) OWNER TO core_source_tx_definer;
ALTER FUNCTION core.gateway_insert_cashflow_allocation(uuid, uuid, uuid, uuid, text, text, text, numeric, numeric) OWNER TO core_source_tx_definer;
ALTER FUNCTION core.gateway_insert_closing_run(uuid, uuid, uuid, integer, uuid, uuid, text) OWNER TO core_source_tx_definer;
ALTER FUNCTION core.gateway_update_closing_run_status(uuid, uuid, text) OWNER TO core_source_tx_definer;
ALTER FUNCTION core.gateway_insert_closing_snapshot_line(uuid, uuid, uuid, uuid, uuid, jsonb, numeric, numeric) OWNER TO core_source_tx_definer;

ALTER FUNCTION sync_ops.mtls_verified_cn() OWNER TO sync_ingress_definer;
ALTER FUNCTION sync_ops.mtls_verified_workspace_id() OWNER TO sync_ingress_definer;
ALTER FUNCTION sync_ops.mtls_verified_node_id() OWNER TO sync_ingress_definer;
ALTER FUNCTION sync_ops.verify_ingress_seal_workspace() OWNER TO sync_ingress_definer;
ALTER FUNCTION sync_ops.clear_ingress_seal() OWNER TO sync_ingress_definer;
ALTER FUNCTION sync_ops.set_sync_agent_tx_context(text, timestamptz, integer, bytea, text, text) OWNER TO sync_ingress_definer;
ALTER FUNCTION sync_ops.verified_sync_workspace_id() OWNER TO sync_ingress_definer;
ALTER FUNCTION sync_ops.verified_sync_node_id() OWNER TO sync_ingress_definer;
ALTER FUNCTION sync_ops.verified_sync_epoch() OWNER TO sync_ingress_definer;

ALTER FUNCTION sync_ops.register_sync_node(uuid, uuid, text, text, boolean) OWNER TO sync_governance_definer;
ALTER FUNCTION sync_ops.promote_primary_node(uuid, uuid) OWNER TO sync_governance_definer;
ALTER FUNCTION sync_ops.retire_sync_node(uuid, uuid) OWNER TO sync_governance_definer;

-- 2. Revoke ALL EXECUTE from PUBLIC across ALL schemas (verified by DDL-03 aclexplode!)
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA app_security FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA core FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA sync_ops FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA backup_ops FROM PUBLIC;

-- 3. Grant minimal EXECUTE matrix
GRANT EXECUTE ON FUNCTION app_security.current_virtualxid() TO app_security_definer, sync_ingress_definer, core_source_tx_definer, app_runtime, sync_agent_db;
GRANT EXECUTE ON FUNCTION app_security.workspace_lock_key(uuid) TO app_security_definer, sync_ingress_definer, sync_governance_definer, core_source_tx_definer, app_runtime, sync_agent_db;
GRANT EXECUTE ON FUNCTION app_security.uint32_be(bigint) TO app_security_definer, sync_ingress_definer, app_runtime;
GRANT EXECUTE ON FUNCTION app_security.int64_be(bigint) TO app_security_definer, sync_ingress_definer, app_runtime;
GRANT EXECUTE ON FUNCTION app_security.canon_field_bytes(bytea) TO app_security_definer, sync_ingress_definer, app_runtime;
GRANT EXECUTE ON FUNCTION app_security.canon_field_text(text) TO app_security_definer, sync_ingress_definer, app_runtime;
GRANT EXECUTE ON FUNCTION app_security.canon_field_uuid(uuid) TO app_security_definer, sync_ingress_definer, app_runtime;
GRANT EXECUTE ON FUNCTION app_security.canon_field_timestamptz(timestamptz) TO app_security_definer, sync_ingress_definer, app_runtime;
GRANT EXECUTE ON FUNCTION app_security.canon_field_oid_uint32(bigint) TO app_security_definer, sync_ingress_definer, app_runtime;
GRANT EXECUTE ON FUNCTION app_security.canon_field_int64(bigint) TO app_security_definer, sync_ingress_definer, app_runtime;
GRANT EXECUTE ON FUNCTION app_security.normalize_cert_serial(text) TO app_security_definer, sync_ingress_definer, sync_governance_definer, app_runtime;
GRANT EXECUTE ON FUNCTION app_security.build_canon_v1(text, bytea[]) TO app_security_definer, sync_ingress_definer, app_runtime;
GRANT EXECUTE ON FUNCTION app_security.parse_interval_ms(text) TO app_security_definer, app_runtime;
GRANT EXECUTE ON FUNCTION app_security.assert_timeout_policy() TO app_security_definer, app_runtime;

-- secure_bytea_equals strictly restricted to definers (42501 for runtime/sync_agent_db)
GRANT EXECUTE ON FUNCTION app_security.secure_bytea_equals(bytea, bytea) TO app_security_definer, sync_ingress_definer;

-- Runtime callable context & source-tx lock functions
GRANT EXECUTE ON FUNCTION app_security.set_tx_context(uuid, uuid, uuid, uuid, text, text, timestamptz, integer, boolean) TO app_runtime;
GRANT EXECUTE ON FUNCTION app_security.set_system_job_tx_context(text, uuid, uuid, text, text, timestamptz, integer, bytea) TO app_runtime;
GRANT EXECUTE ON FUNCTION app_security.assert_live_session_and_authz(uuid) TO app_runtime;
GRANT EXECUTE ON FUNCTION app_security.verify_user_seal_workspace() TO app_runtime, core_source_tx_definer;
GRANT EXECUTE ON FUNCTION app_security.verified_company_id() TO app_runtime, core_source_tx_definer;
GRANT EXECUTE ON FUNCTION app_security.verified_user_id() TO app_runtime, core_source_tx_definer;
GRANT EXECUTE ON FUNCTION app_security.verify_system_job(text) TO app_runtime;
GRANT EXECUTE ON FUNCTION app_security.acquire_and_seal_source_tx_lock(integer[][], text) TO app_runtime;
GRANT EXECUTE ON FUNCTION app_security.verify_source_tx_lock_seal(integer, integer) TO app_runtime, core_source_tx_definer;

-- Core helper & gateway functions
GRANT EXECUTE ON FUNCTION core.canonicalize_closing_dimensions(jsonb) TO app_runtime, core_source_tx_definer, schema_migrator;
GRANT EXECUTE ON FUNCTION core.closing_dimensions_sha256(jsonb) TO app_runtime, core_source_tx_definer, schema_migrator;
GRANT EXECUTE ON FUNCTION core.source_tx_lock_keys(uuid, text, uuid) TO app_runtime, core_source_tx_definer, schema_migrator;
GRANT EXECUTE ON FUNCTION core.compute_source_payload_sha256(text) TO app_runtime, core_source_tx_definer;
GRANT EXECUTE ON FUNCTION core.assert_cashflow_event_sum_for_id(uuid) TO core_source_tx_definer, schema_migrator;

GRANT EXECUTE ON FUNCTION core.gateway_upsert_source_tx_version(uuid, uuid, uuid, text, uuid, integer, uuid, text) TO app_runtime;
GRANT EXECUTE ON FUNCTION core.gateway_insert_journal_entry(uuid, uuid, uuid, uuid, bigint, date, text, text, text, uuid, numeric, numeric) TO app_runtime;
GRANT EXECUTE ON FUNCTION core.gateway_insert_journal_line(uuid, uuid, uuid, uuid, integer, uuid, numeric, numeric, text, numeric, jsonb) TO app_runtime;
GRANT EXECUTE ON FUNCTION core.gateway_update_journal_entry_status(uuid, uuid, text) TO app_runtime;
GRANT EXECUTE ON FUNCTION core.gateway_insert_cashflow_event(uuid, uuid, uuid, uuid, uuid, text, uuid, text, text, text, text, text, numeric, numeric, numeric, text) TO app_runtime;
GRANT EXECUTE ON FUNCTION core.gateway_insert_cashflow_allocation(uuid, uuid, uuid, uuid, text, text, text, numeric, numeric) TO app_runtime;
GRANT EXECUTE ON FUNCTION core.gateway_insert_closing_run(uuid, uuid, uuid, integer, uuid, uuid, text) TO app_runtime;
GRANT EXECUTE ON FUNCTION core.gateway_update_closing_run_status(uuid, uuid, text) TO app_runtime;
GRANT EXECUTE ON FUNCTION core.gateway_insert_closing_snapshot_line(uuid, uuid, uuid, uuid, uuid, jsonb, numeric, numeric) TO app_runtime;

-- Sync ingress & agent callable functions
GRANT EXECUTE ON FUNCTION sync_ops.decode_b64url_uuid(text) TO sync_ingress_definer, sync_agent_db;
GRANT EXECUTE ON FUNCTION sync_ops.set_sync_agent_tx_context(text, timestamptz, integer, bytea, text, text) TO sync_agent_db;
GRANT EXECUTE ON FUNCTION sync_ops.verified_sync_workspace_id() TO sync_agent_db;
GRANT EXECUTE ON FUNCTION sync_ops.verified_sync_node_id() TO sync_agent_db;
GRANT EXECUTE ON FUNCTION sync_ops.verified_sync_epoch() TO sync_agent_db;
GRANT EXECUTE ON FUNCTION sync_ops.mtls_verified_cn() TO sync_ingress_definer;
GRANT EXECUTE ON FUNCTION sync_ops.mtls_verified_workspace_id() TO sync_ingress_definer;
GRANT EXECUTE ON FUNCTION sync_ops.mtls_verified_node_id() TO sync_ingress_definer;
GRANT EXECUTE ON FUNCTION sync_ops.verify_ingress_seal_workspace() TO sync_ingress_definer;

-- Governance functions restricted strictly to schema_migrator
GRANT EXECUTE ON FUNCTION sync_ops.register_sync_node(uuid, uuid, text, text, boolean) TO schema_migrator;
GRANT EXECUTE ON FUNCTION sync_ops.promote_primary_node(uuid, uuid) TO schema_migrator;
GRANT EXECUTE ON FUNCTION sync_ops.retire_sync_node(uuid, uuid) TO schema_migrator;

-- 4. Table privileges matrix (ZERO PUBLIC, ZERO TRUNCATE/TRIGGER/REFERENCES/DDL for non-migrators)
REVOKE ALL ON ALL TABLES IN SCHEMA meta, core, sync_ops, backup_ops FROM PUBLIC, app_runtime, sync_agent_db, backup_db, core_source_tx_definer;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA meta, core, sync_ops, backup_ops FROM PUBLIC, app_runtime, sync_agent_db, backup_db, core_source_tx_definer;

-- Definer minimal table grants
GRANT SELECT ON core._internal_tx_seal_keys, core._internal_system_job_keys TO app_security_definer;
GRANT SELECT, INSERT, DELETE ON core._internal_used_nonces TO app_security_definer;
GRANT SELECT ON core.workspaces, core.user_sessions, core.companies, core.audit_access_grants TO app_security_definer;
GRANT SELECT ON core.company_memberships TO app_security_definer;
GRANT UPDATE (is_active, updated_at) ON core.company_memberships TO app_security_definer;

GRANT SELECT ON sync_ops._internal_ingress_seal_keys, sync_ops._internal_node_secrets, sync_ops.sync_nodes TO sync_ingress_definer;
GRANT SELECT, INSERT, DELETE ON sync_ops._internal_sync_used_nonces TO sync_ingress_definer;

GRANT SELECT, INSERT, UPDATE ON sync_ops.sync_nodes TO sync_governance_definer;

-- core_source_tx_definer minimal table grants (ZERO access to 6 _internal_* tables!)
GRANT SELECT, INSERT, UPDATE ON
    core.journal_entries,
    core.journal_lines,
    core.fx_revaluation_runs,
    core.fx_revaluation_lines,
    core.tax_transactions,
    core.moadian_invoices,
    core.cashflow_events,
    core.cashflow_event_allocations,
    core.bank_reconciliations,
    core.closing_runs,
    core.source_transaction_accounting_versions
TO core_source_tx_definer;
GRANT SELECT, INSERT ON core.closing_snapshot_lines TO core_source_tx_definer;
GRANT SELECT ON
    core.companies,
    core.fiscal_years,
    core.fiscal_periods,
    core.accounts,
    core.account_dimension_rules,
    core.analytical_dimensions,
    core.currencies,
    core.approval_requests
TO core_source_tx_definer;
-- PG17 requires UPDATE privilege to acquire FOR SHARE row lock in R1.4 pattern;
-- FORCE RLS has NO UPDATE policy on core.accounts for core_source_tx_definer, so actual UPDATEs remain 100% blocked.
GRANT UPDATE (id) ON core.accounts TO core_source_tx_definer;

-- app_runtime table grants (ZERO access to ANY _internal_* table!)
GRANT SELECT ON
    core.currencies,
    core.permissions,
    core.standard_coa_templates,
    core.standard_coa_template_nodes,
    core.statutory_report_templates,
    core.workspaces,
    core.users,
    core.user_sessions,
    core.roles,
    core.role_permissions,
    core.companies,
    core.audit_logs,
    core.external_audit_anchors
TO app_runtime;

GRANT INSERT ON core.external_audit_anchors TO app_runtime;
GRANT DELETE ON core.user_sessions, core.resource_access_logs TO app_runtime;

GRANT SELECT, INSERT, UPDATE, DELETE ON
    core.workspace_memberships,
    core.company_memberships,
    core.approval_policies,
    core.approval_requests,
    core.audit_access_grants,
    core.engagement_projects,
    core.practice_tasks,
    core.task_comments,
    core.statutory_deadlines,
    core.document_folders,
    core.documents,
    core.document_versions,
    core.document_links,
    core.staging_items,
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
    core.voucher_templates,
    core.voucher_template_lines,
    core.recurring_voucher_schedules,
    core.journal_number_counters,
    core.journal_reconciliation_groups,
    core.journal_reconciliation_allocations,
    core.financial_statement_templates,
    core.financial_statement_template_versions,
    core.financial_statement_lines,
    core.cashflow_statement_templates,
    core.cashflow_statement_template_versions,
    core.exchange_rates,
    core.tax_rules,
    core.moadian_invoice_items,
    core.tax_returns,
    core.closing_run_steps,
    core.report_runs,
    core.report_run_lines,
    core.resource_access_logs
TO app_runtime;

-- 12 P0.5 tables: strictly SELECT-only for app_runtime (ZERO direct INSERT/UPDATE/DELETE!)
GRANT SELECT ON
    core.journal_entries,
    core.journal_lines,
    core.fx_revaluation_runs,
    core.fx_revaluation_lines,
    core.tax_transactions,
    core.moadian_invoices,
    core.cashflow_events,
    core.cashflow_event_allocations,
    core.bank_reconciliations,
    core.closing_runs,
    core.closing_snapshot_lines,
    core.source_transaction_accounting_versions
TO app_runtime;

-- Explicit P0.3 revoke on #71 closing_snapshot_lines from ALL non-owner roles
REVOKE UPDATE, DELETE, TRUNCATE ON core.closing_snapshot_lines FROM PUBLIC, app_runtime, core_source_tx_definer, sync_agent_db, backup_db, app_security_definer, sync_ingress_definer, sync_governance_definer;

-- SYSTEM_JOB target grants for app_runtime
GRANT SELECT, INSERT, UPDATE ON sync_ops.sync_outbox_events, sync_ops.sync_inbox_receipts TO app_runtime;
GRANT SELECT, INSERT, UPDATE ON backup_ops.backup_jobs TO app_runtime;

-- sync_agent_db table grants (NO access to ANY _internal_* table or core!)
GRANT SELECT ON sync_ops.sync_nodes TO sync_agent_db;
GRANT SELECT, INSERT, UPDATE ON sync_ops.sync_outbox_events, sync_ops.sync_inbox_receipts TO sync_agent_db;

-- Explicit ADR-DB-001 privilege check: sslinfo.ssl_client_dn_field granted strictly to ingress definers
REVOKE ALL ON FUNCTION extensions.ssl_client_dn_field(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION extensions.ssl_client_dn_field(text) TO sync_ingress_definer;
