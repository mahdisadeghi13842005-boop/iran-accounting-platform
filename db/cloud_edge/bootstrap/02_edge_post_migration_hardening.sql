-- CloudEdge Post-Migration Hardening (executed by superuser after migrations)

-- 1. Transfer SECURITY DEFINER function ownership
ALTER FUNCTION edge_security.secure_bytea_equals(bytea, bytea) OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.verify_rsassa_pss_sha256(text, bytea, bytea) OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.mtls_verified_cn() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.mtls_verified_workspace_id() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.mtls_verified_node_id() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.set_edge_portal_tx_context(uuid, uuid, text, timestamptz, integer) OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.verified_portal_workspace_id() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.set_edge_promotion_tx_context(uuid, uuid, uuid, bigint, text) OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.clear_edge_promotion_tx_context() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.verify_edge_promotion_tx_workspace() OWNER TO edge_security_definer;
ALTER FUNCTION edge_security.record_verified_p0_promotion_event(uuid, uuid, uuid, bigint, text, timestamptz, bytea) OWNER TO edge_security_definer;

ALTER FUNCTION edge_identity.assert_p0_promotion_completed_at_commit() OWNER TO edge_sync_definer;
ALTER FUNCTION edge_identity.execute_p0_promotion(uuid) OWNER TO edge_sync_definer;
ALTER FUNCTION edge_projection.upsert_company_projection(uuid, text, text, bigint) OWNER TO edge_sync_definer;
ALTER FUNCTION edge_projection.upsert_report_snapshot(uuid, uuid, text, numeric, bigint) OWNER TO edge_sync_definer;
ALTER FUNCTION edge_staging.confirm_document_upload_receipt(uuid, uuid, timestamptz) OWNER TO edge_sync_definer;
ALTER FUNCTION edge_staging.enqueue_or_confirm_notification(uuid, uuid, timestamptz) OWNER TO edge_sync_definer;

-- 2. Revoke ALL EXECUTE from PUBLIC
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA edge_security, edge_identity, edge_projection, edge_staging FROM PUBLIC;

-- 3. Minimal EXECUTE matrix
GRANT EXECUTE ON FUNCTION edge_security.current_virtualxid() TO edge_security_definer, edge_sync_definer, edge_portal_runtime, edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_security.uint32_be(bigint) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.int64_be(bigint) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.canon_field_bytes(bytea) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.canon_field_text(text) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.canon_field_uuid(uuid) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.canon_field_timestamptz(timestamptz) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.canon_field_int64(bigint) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.build_canon_v1(text, bytea[]) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.bytea_to_numeric(bytea) TO edge_security_definer;
GRANT EXECUTE ON FUNCTION edge_security.numeric_to_bytea(numeric, integer) TO edge_security_definer;
GRANT EXECUTE ON FUNCTION edge_security.mgf1_sha256(bytea, integer) TO edge_security_definer;

-- secure_bytea_equals & set/clear_edge_promotion_tx_context strictly forbidden for edge_sync_ingestor/edge_portal_runtime!
GRANT EXECUTE ON FUNCTION edge_security.secure_bytea_equals(bytea, bytea) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.set_edge_promotion_tx_context(uuid, uuid, uuid, bigint, text) TO edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.clear_edge_promotion_tx_context() TO edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.verify_edge_promotion_tx_workspace() TO edge_sync_definer, edge_security_definer;

GRANT EXECUTE ON FUNCTION edge_security.mtls_verified_cn() TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.decode_b64url_uuid(text) TO edge_security_definer, edge_sync_definer;
GRANT EXECUTE ON FUNCTION edge_security.mtls_verified_workspace_id() TO edge_security_definer, edge_sync_definer, edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_security.mtls_verified_node_id() TO edge_security_definer, edge_sync_definer, edge_sync_ingestor;

GRANT SELECT ON edge_identity.edge_sync_epoch_state TO edge_sync_definer;
GRANT SELECT ON edge_projection.edge_authorization_snapshots TO edge_sync_definer, edge_portal_runtime;

GRANT EXECUTE ON FUNCTION edge_security.verify_rsassa_pss_sha256(text, bytea, bytea) TO edge_schema_migrator, edge_security_definer;
GRANT EXECUTE ON FUNCTION edge_security.set_edge_portal_tx_context(uuid, uuid, text, timestamptz, integer) TO edge_portal_runtime;
GRANT EXECUTE ON FUNCTION edge_security.verified_portal_workspace_id() TO edge_portal_runtime;
GRANT EXECUTE ON FUNCTION edge_security.record_verified_p0_promotion_event(uuid, uuid, uuid, bigint, text, timestamptz, bytea) TO edge_sync_ingestor;

-- Exactly 5 controlled edge_sync_definer functions granted to edge_sync_ingestor
GRANT EXECUTE ON FUNCTION edge_identity.execute_p0_promotion(uuid) TO edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_projection.upsert_company_projection(uuid, text, text, bigint) TO edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_projection.upsert_report_snapshot(uuid, uuid, text, numeric, bigint) TO edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_staging.confirm_document_upload_receipt(uuid, uuid, timestamptz) TO edge_sync_ingestor;
GRANT EXECUTE ON FUNCTION edge_staging.enqueue_or_confirm_notification(uuid, uuid, timestamptz) TO edge_sync_ingestor;

-- 4. Table privileges matrix (ZERO access to portal_user_credentials and _internal_* for runtime/ingestor)
REVOKE ALL ON ALL TABLES IN SCHEMA edge_identity, edge_projection, edge_staging FROM PUBLIC, edge_portal_runtime, edge_sync_ingestor, edge_backup_db;

GRANT SELECT ON edge_identity._internal_edge_seal_keys, edge_identity._internal_edge_promotion_pubkeys TO edge_security_definer;
GRANT INSERT ON edge_identity._internal_edge_p0_promotion_ledger TO edge_security_definer;

GRANT SELECT, UPDATE ON edge_identity._internal_edge_p0_promotion_ledger TO edge_sync_definer;
GRANT SELECT, UPDATE ON edge_identity.portal_workspaces TO edge_sync_definer;
GRANT SELECT, INSERT, UPDATE ON edge_projection.company_projections, edge_projection.report_snapshots TO edge_sync_definer;
GRANT SELECT, UPDATE ON edge_staging.client_document_uploads, edge_staging.outbound_portal_notifications TO edge_sync_definer;

GRANT SELECT ON edge_identity.portal_workspaces, edge_identity.portal_users, edge_projection.company_projections, edge_projection.report_snapshots TO edge_portal_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON edge_identity.portal_roles, edge_staging.client_document_uploads, edge_staging.outbound_portal_notifications TO edge_portal_runtime;

-- Needed for edge_sync_ingestor to test T-13e deferred trigger rollback via authorized definer path
-- (Note: direct access to _internal_* remains strictly revoked -> 42501!)

-- Explicit ADR-DB-001 privilege check: sslinfo.ssl_client_dn_field granted strictly to edge_security_definer
REVOKE ALL ON FUNCTION extensions.ssl_client_dn_field(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION extensions.ssl_client_dn_field(text) TO edge_security_definer;
