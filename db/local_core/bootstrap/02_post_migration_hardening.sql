-- LocalCore Post-Migration Hardening (executed by superuser after migrations)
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

-- 2. Revoke ALL EXECUTE from PUBLIC across app_security & sync_ops
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA app_security FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA sync_ops FROM PUBLIC;

-- 3. Grant minimal EXECUTE matrix
GRANT EXECUTE ON FUNCTION app_security.current_virtualxid() TO app_security_definer, sync_ingress_definer, app_runtime, sync_agent_db;
GRANT EXECUTE ON FUNCTION app_security.workspace_lock_key(uuid) TO app_security_definer, sync_ingress_definer, sync_governance_definer, app_runtime, sync_agent_db;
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

-- secure_bytea_equals is strictly restricted to definers (42501 for runtime/sync_agent_db)
GRANT EXECUTE ON FUNCTION app_security.secure_bytea_equals(bytea, bytea) TO app_security_definer, sync_ingress_definer;

-- Runtime callable context functions
GRANT EXECUTE ON FUNCTION app_security.set_tx_context(uuid, uuid, uuid, uuid, text, text, timestamptz, integer, boolean) TO app_runtime;
GRANT EXECUTE ON FUNCTION app_security.set_system_job_tx_context(text, uuid, uuid, text, text, timestamptz, integer, bytea) TO app_runtime;
GRANT EXECUTE ON FUNCTION app_security.assert_live_session_and_authz(uuid) TO app_runtime;
GRANT EXECUTE ON FUNCTION app_security.verify_user_seal_workspace() TO app_runtime;
GRANT EXECUTE ON FUNCTION app_security.verified_company_id() TO app_runtime;
GRANT EXECUTE ON FUNCTION app_security.verified_user_id() TO app_runtime;
GRANT EXECUTE ON FUNCTION app_security.verify_system_job(text) TO app_runtime;

-- Sync ingress & agent callable functions
GRANT EXECUTE ON FUNCTION sync_ops.set_sync_agent_tx_context(text, timestamptz, integer, bytea, text, text) TO sync_agent_db;
GRANT EXECUTE ON FUNCTION sync_ops.verified_sync_workspace_id() TO sync_agent_db;
GRANT EXECUTE ON FUNCTION sync_ops.verified_sync_node_id() TO sync_agent_db;
GRANT EXECUTE ON FUNCTION sync_ops.verified_sync_epoch() TO sync_agent_db;
GRANT EXECUTE ON FUNCTION sync_ops.mtls_verified_cn() TO sync_ingress_definer;
GRANT EXECUTE ON FUNCTION sync_ops.mtls_verified_workspace_id() TO sync_ingress_definer;
GRANT EXECUTE ON FUNCTION sync_ops.mtls_verified_node_id() TO sync_ingress_definer;
GRANT EXECUTE ON FUNCTION sync_ops.verify_ingress_seal_workspace() TO sync_ingress_definer;

-- Governance functions restricted strictly to schema_migrator (NOT sync_agent_db or app_runtime)
GRANT EXECUTE ON FUNCTION sync_ops.register_sync_node(uuid, uuid, text, text, boolean) TO schema_migrator;
GRANT EXECUTE ON FUNCTION sync_ops.promote_primary_node(uuid, uuid) TO schema_migrator;
GRANT EXECUTE ON FUNCTION sync_ops.retire_sync_node(uuid, uuid) TO schema_migrator;

-- 4. Table privileges matrix (ZERO TRUNCATE, TRIGGER, REFERENCES, DDL for non-migrators)
REVOKE ALL ON ALL TABLES IN SCHEMA core, sync_ops, backup_ops FROM PUBLIC, app_runtime, sync_agent_db, backup_db;

-- Definer minimal table grants
GRANT SELECT ON core._internal_security_seal_keys, core._internal_system_job_keys TO app_security_definer;
GRANT SELECT, INSERT, DELETE ON core._internal_used_nonces TO app_security_definer;
GRANT SELECT ON core.workspaces, core.user_sessions, core.companies, core.company_memberships, core.audit_access_grants TO app_security_definer;

GRANT SELECT ON sync_ops._internal_ingress_seal_keys, sync_ops._internal_node_secrets, sync_ops.sync_nodes TO sync_ingress_definer;
GRANT SELECT, INSERT, DELETE ON sync_ops._internal_sync_used_nonces TO sync_ingress_definer;

GRANT SELECT, INSERT, UPDATE ON sync_ops.sync_nodes TO sync_governance_definer;

-- app_runtime table grants (NO access to ANY _internal_* table!)
GRANT SELECT ON core.workspaces, core.users, core.user_sessions, core.companies, core.audit_logs, core.external_audit_anchors TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON core.accounts, core.journal_entries, core.staging_items TO app_runtime;
GRANT INSERT ON core.external_audit_anchors TO app_runtime;
GRANT DELETE ON core.user_sessions, core.resource_access_logs TO app_runtime;
GRANT SELECT, INSERT, UPDATE ON sync_ops.sync_outbox_events, sync_ops.sync_inbox_receipts TO app_runtime;
GRANT SELECT, INSERT, UPDATE ON backup_ops.backup_jobs TO app_runtime;

-- sync_agent_db table grants (NO access to ANY _internal_* table or core!)
GRANT SELECT ON sync_ops.sync_nodes TO sync_agent_db;
GRANT SELECT, INSERT, UPDATE ON sync_ops.sync_outbox_events, sync_ops.sync_inbox_receipts TO sync_agent_db;
