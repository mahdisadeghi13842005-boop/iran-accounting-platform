-- CloudEdge Post-Migration Hardening (R1.9 — P1-08 matrix)
-- Transfers SECURITY DEFINER ownership to NOLOGIN definers & revokes ALL PUBLIC access.

-- 1. Transfer SECURITY DEFINER function ownership
ALTER FUNCTION edge_security.secure_bytea_equals(bytea, bytea) OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.verify_rsassa_pss_sha256(text, bytea, bytea) OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.mtls_verified_cn() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.mtls_verified_workspace_id() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.mtls_verified_node_id() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.set_edge_portal_tx_context(uuid, uuid, uuid, uuid, text, text, timestamptz, integer) OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.verified_portal_workspace_id() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.verified_portal_company_id() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.verified_portal_user_id() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.verified_portal_session_id() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.verified_portal_actor_scope() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.portal_has_effective_permission(text) OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.portal_allows_fiscal_year(uuid) OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.verified_auth_attempt_workspace_id() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.authenticate_portal_user(uuid, text, text, uuid, text, text, timestamptz, timestamptz, bytea, bytea) OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.portal_update_user_credential(uuid, text, boolean, text, text, boolean) OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.set_edge_promotion_tx_context(uuid, uuid, uuid, bigint, text) OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.clear_edge_promotion_tx_context() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.verify_edge_promotion_tx_workspace() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.record_verified_p0_promotion_event(uuid, uuid, uuid, bigint, text, timestamptz, bytea) OWNER TO edge_security_definer;

-- Cascade revoke trigger runs as edge_security_definer (NOBYPASSRLS, explicit AS PERMISSIVE policies on E2 & E3!)
ALTER FUNCTION edge_identity.cascade_revoke_active_sessions() OWNER TO edge_security_definer;

-- Sync definer functions
ALTER FUNCTION edge_identity.assert_p0_promotion_completed_at_commit() OWNER TO edge_sync_definer;
ALTER FUNCTION edge_identity.execute_p0_promotion(uuid) OWNER TO edge_sync_definer;
ALTER FUNCTION edge_identity.sync_update_user_authz_state(uuid, uuid, text, text, boolean) OWNER TO edge_sync_definer;
ALTER FUNCTION edge_projection.upsert_projection_snapshot(uuid, uuid, uuid, text, text, uuid, text, jsonb, bigint) OWNER TO edge_sync_definer;
ALTER FUNCTION edge_staging.lease_next_upload_buffer(integer) OWNER TO edge_sync_definer;
ALTER FUNCTION edge_staging.release_upload_buffer_lease(uuid, uuid) OWNER TO edge_sync_definer;
ALTER FUNCTION edge_staging.confirm_upload_buffer_receipt(uuid, uuid, uuid, timestamptz) OWNER TO edge_sync_definer;
ALTER FUNCTION edge_staging.mark_upload_buffer_purge_eligible(uuid) OWNER TO edge_sync_definer;
ALTER FUNCTION edge_staging.confirm_audit_outbox_receipt(uuid, uuid, timestamptz) OWNER TO edge_sync_definer;

-- 2. Revoke ALL EXECUTE from PUBLIC across ALL edge schemas (verified by EDGE-SEC-10 aclexplode!)
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA edge_security, edge_identity, edge_projection, edge_staging FROM PUBLIC;

-- 3. Minimal P1-08 EXECUTE matrix
GRANT EXECUTE ON FUNCTION edge_security.current_virtualxid() TO edge_security_definer, edge_sync_definer, edge_portal_runtime, edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_security.uint32_be(bigint) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.int64_be(bigint) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.canon_field_bytes(bytea) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.canon_field_text(text) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.canon_field_uuid(uuid) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.canon_field_timestamptz(timestamptz) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.canon_field_int64(bigint) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.build_canon_v1(text, bytea[]) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.normalize_portal_email(text) TO edge_security_definer, edge_sync_definer, edge_schema_migrator;
GRANT EXECUTE ON FUNCTION edge_security.bytea_to_numeric(bytea) TO edge_security_definer;
GRANT EXECUTE ON FUNCTION edge_security.numeric_to_bytea(numeric, integer) TO edge_security_definer;
GRANT EXECUTE ON FUNCTION edge_security.mgf1_sha256(bytea, integer) TO edge_security_definer;

-- Strictly forbidden for runtime/ingestor
GRANT EXECUTE ON FUNCTION edge_security.secure_bytea_equals(bytea, bytea) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.set_edge_promotion_tx_context(uuid, uuid, uuid, bigint, text) TO edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.clear_edge_promotion_tx_context() TO edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.verify_edge_promotion_tx_workspace() TO edge_sync_definer, edge_security_definer;

-- Unified permission validator restricted strictly to definers + migrator
GRANT EXECUTE ON FUNCTION edge_identity.assert_valid_portal_permission_array(text[], text) TO edge_security_definer, edge_sync_definer, edge_schema_migrator;

GRANT EXECUTE ON FUNCTION edge_security.mtls_verified_cn() TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.decode_b64url_uuid(text) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.mtls_verified_workspace_id() TO edge_security_definer, edge_sync_definer, edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_security.mtls_verified_node_id() TO edge_security_definer, edge_sync_definer, edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_security.verify_rsassa_pss_sha256(text, bytea, bytea) TO edge_schema_migrator, edge_security_definer;

-- Portal runtime callable functions
GRANT EXECUTE ON FUNCTION edge_security.set_edge_portal_tx_context(uuid, uuid, uuid, uuid, text, text, timestamptz, integer) TO edge_portal_runtime;
GRANT EXECUTE ON FUNCTION edge_security.verified_portal_workspace_id() TO edge_portal_runtime, edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.verified_portal_company_id() TO edge_portal_runtime, edge_security_definer;
GRANT EXECUTE ON FUNCTION edge_security.verified_portal_user_id() TO edge_portal_runtime, edge_security_definer;
GRANT EXECUTE ON FUNCTION edge_security.verified_portal_session_id() TO edge_portal_runtime, edge_security_definer;
GRANT EXECUTE ON FUNCTION edge_security.verified_portal_actor_scope() TO edge_portal_runtime, edge_security_definer;
GRANT EXECUTE ON FUNCTION edge_security.portal_has_effective_permission(text) TO edge_portal_runtime, edge_security_definer;
GRANT EXECUTE ON FUNCTION edge_security.portal_allows_fiscal_year(uuid) TO edge_portal_runtime, edge_security_definer;
GRANT EXECUTE ON FUNCTION edge_security.verified_auth_attempt_workspace_id() TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.authenticate_portal_user(uuid, text, text, uuid, text, text, timestamptz, timestamptz, bytea, bytea) TO edge_portal_runtime;
GRANT EXECUTE ON FUNCTION edge_security.portal_update_user_credential(uuid, text, boolean, text, text, boolean) TO edge_portal_runtime;
GRANT EXECUTE ON FUNCTION edge_projection.fetch_projection_for_export(uuid, text) TO edge_portal_runtime;
GRANT EXECUTE ON FUNCTION edge_staging.record_portal_view_audit(text, uuid, text) TO edge_portal_runtime;

-- Sync ingestor callable functions
GRANT EXECUTE ON FUNCTION edge_security.record_verified_p0_promotion_event(uuid, uuid, uuid, bigint, text, timestamptz, bytea) TO edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_identity.execute_p0_promotion(uuid) TO edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_identity.sync_update_user_authz_state(uuid, uuid, text, text, boolean) TO edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_projection.upsert_projection_snapshot(uuid, uuid, uuid, text, text, uuid, text, jsonb, bigint) TO edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_staging.lease_next_upload_buffer(integer) TO edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_staging.release_upload_buffer_lease(uuid, uuid) TO edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_staging.confirm_upload_buffer_receipt(uuid, uuid, uuid, timestamptz) TO edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_staging.mark_upload_buffer_purge_eligible(uuid) TO edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_staging.confirm_audit_outbox_receipt(uuid, uuid, timestamptz) TO edge_sync_ingestor;

-- 4. Table privileges matrix (ZERO PUBLIC, ZERO access for edge_backup_db on ALL 14 tables!)
REVOKE ALL ON ALL TABLES IN SCHEMA edge_meta, edge_identity, edge_projection, edge_staging FROM PUBLIC, edge_portal_runtime, edge_sync_ingestor, edge_backup_db;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA edge_meta, edge_identity, edge_projection, edge_staging FROM PUBLIC, edge_portal_runtime, edge_sync_ingestor, edge_backup_db;

-- edge_security_definer minimal table grants
GRANT SELECT ON edge_identity._internal_edge_seal_keys, edge_identity._internal_edge_promotion_pubkeys TO edge_security_definer;
GRANT SELECT, INSERT ON edge_identity._internal_edge_used_nonces TO edge_security_definer;
GRANT INSERT ON edge_identity._internal_edge_p0_promotion_ledger TO edge_security_definer;
GRANT SELECT ON edge_identity.portal_roles TO edge_security_definer;
GRANT SELECT, UPDATE ON edge_identity.portal_user_credentials TO edge_security_definer;
GRANT SELECT, INSERT, UPDATE ON edge_identity.portal_sessions TO edge_security_definer;
GRANT SELECT, UPDATE ON edge_identity.edge_authorization_snapshots TO edge_security_definer;

-- edge_sync_definer minimal table grants
GRANT SELECT, UPDATE ON edge_identity._internal_edge_p0_promotion_ledger TO edge_sync_definer;
GRANT SELECT, UPDATE ON edge_identity.edge_sync_epoch_state TO edge_sync_definer;
GRANT SELECT, UPDATE ON edge_identity.portal_user_credentials TO edge_sync_definer;
GRANT SELECT, INSERT, UPDATE ON edge_identity.edge_authorization_snapshots TO edge_sync_definer;
GRANT SELECT, INSERT, UPDATE ON edge_projection.read_only_projection_snapshots TO edge_sync_definer;
GRANT SELECT, UPDATE ON edge_staging.portal_upload_buffers TO edge_sync_definer;
GRANT SELECT, UPDATE ON edge_staging.edge_audit_event_outbox TO edge_sync_definer;

-- edge_portal_runtime minimal table grants (NO E2, NO _internal_*, E8 strictly column-scoped INSERT without RETURNING!)
GRANT SELECT ON
    edge_identity.edge_sync_epoch_state,
    edge_identity.portal_sessions,
    edge_identity.edge_authorization_snapshots,
    edge_projection.read_only_projection_snapshots
TO edge_portal_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON edge_identity.portal_roles TO edge_portal_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON edge_staging.portal_upload_buffers TO edge_portal_runtime;
-- E8: STRICT column-level INSERT (forbids occurred_at, delivery_status, local_receipt_id, confirmed_at, purge_after, id, AND ZERO SELECT -> RETURNING blocked with 42501!)
GRANT INSERT (
    workspace_id,
    company_id,
    actor_user_id,
    actor_session_id,
    actor_scope,
    event_code,
    source_resource_type,
    source_report_run_id,
    projection_snapshot_id,
    upload_buffer_id
) ON edge_staging.edge_audit_event_outbox TO edge_portal_runtime;

-- Explicit ADR-DB-001 privilege check: sslinfo.ssl_client_dn_field granted strictly to edge_security_definer
REVOKE ALL ON FUNCTION extensions.ssl_client_dn_field(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION extensions.ssl_client_dn_field(text) TO edge_security_definer;
