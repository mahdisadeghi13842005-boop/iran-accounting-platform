-- CloudEdge Migration E0003 (R1.9): Projection & Staging entities E6..E8 (3 tables)
-- Strict RESTRICT FK actions. Zero top-level transaction control statements.

-- =========================================================
-- E6: read_only_projection_snapshots
-- =========================================================
CREATE TABLE IF NOT EXISTS edge_projection.read_only_projection_snapshots (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    fiscal_year_id uuid,
    projection_type text NOT NULL CHECK (projection_type IN (
        'REPORT_RUN_SNAPSHOT',
        'KPI_SUMMARY',
        'DEADLINE_CALENDAR',
        'DOCUMENT_METADATA_INDEX'
    )),
    report_code text CHECK (report_code IS NULL OR report_code IN (
        'TRIAL_BALANCE',
        'GENERAL_LEDGER',
        'SUBSIDIARY_LEDGER',
        'BALANCE_SHEET',
        'INCOME_STATEMENT',
        'CHANGES_IN_EQUITY',
        'CASH_FLOW_STATEMENT',
        'TAX_SUMMARY'
    )),
    source_report_run_id uuid,
    title_fa text NOT NULL,
    payload_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    source_epoch bigint NOT NULL CHECK (source_epoch >= 0),
    generated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_e6_report_run_pair CHECK (
        (projection_type = 'REPORT_RUN_SNAPSHOT' AND report_code IS NOT NULL AND source_report_run_id IS NOT NULL)
        OR (projection_type <> 'REPORT_RUN_SNAPSHOT')
    ),
    CONSTRAINT fk_e6_ws FOREIGN KEY (workspace_id)
        REFERENCES edge_identity.edge_sync_epoch_state(workspace_id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_e6_source_report_run
    ON edge_projection.read_only_projection_snapshots (workspace_id, company_id, source_report_run_id)
    WHERE source_report_run_id IS NOT NULL;

-- =========================================================
-- E7: portal_upload_buffers (12 immutable identity/content cols + status + 5 lease cols + 3 receipt/retention cols)
-- =========================================================
CREATE TABLE IF NOT EXISTS edge_staging.portal_upload_buffers (
    -- 12 immutable non-generated identity/content columns
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    uploaded_by_user_id uuid NOT NULL,
    document_name text NOT NULL,
    mime_type text NOT NULL,
    byte_size bigint NOT NULL CHECK (byte_size > 0),
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    storage_object_key text NOT NULL,
    upload_category text NOT NULL DEFAULT 'INVOICE',
    idempotency_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- lifecycle status + 5 lease columns
    sync_status text NOT NULL DEFAULT 'PENDING_SYNC' CHECK (sync_status IN (
        'PENDING_SYNC',
        'LEASED',
        'RECEIPT_CONFIRMED',
        'PURGE_ELIGIBLE'
    )),
    pulled_by_node_id uuid,
    pull_lease_id uuid,
    pull_leased_at timestamptz,
    pull_lease_expires_at timestamptz,
    pull_attempt_count integer NOT NULL DEFAULT 0 CHECK (pull_attempt_count >= 0),
    -- 3 receipt / retention columns
    local_receipt_id uuid,
    receipt_confirmed_at timestamptz,
    retention_expires_at timestamptz,
    CONSTRAINT uq_e7_ws_comp_idem UNIQUE (workspace_id, company_id, idempotency_key),
    CONSTRAINT ck_e7_lease_shape CHECK (
        CASE
            WHEN sync_status = 'PENDING_SYNC' THEN
                pulled_by_node_id IS NULL AND pull_lease_id IS NULL AND pull_leased_at IS NULL AND pull_lease_expires_at IS NULL
                AND local_receipt_id IS NULL AND receipt_confirmed_at IS NULL AND retention_expires_at IS NULL
            WHEN sync_status = 'LEASED' THEN
                pulled_by_node_id IS NOT NULL AND pull_lease_id IS NOT NULL AND pull_leased_at IS NOT NULL AND pull_lease_expires_at IS NOT NULL
                AND pull_lease_expires_at > pull_leased_at
                AND pull_attempt_count >= 1
                AND local_receipt_id IS NULL AND receipt_confirmed_at IS NULL AND retention_expires_at IS NULL
            WHEN sync_status IN ('RECEIPT_CONFIRMED', 'PURGE_ELIGIBLE') THEN
                pulled_by_node_id IS NOT NULL AND pull_lease_id IS NOT NULL AND pull_leased_at IS NOT NULL AND pull_lease_expires_at IS NOT NULL
                AND pull_attempt_count >= 1
                AND local_receipt_id IS NOT NULL AND receipt_confirmed_at IS NOT NULL AND retention_expires_at IS NOT NULL
            ELSE false
        END
    ),
    CONSTRAINT fk_e7_ws FOREIGN KEY (workspace_id)
        REFERENCES edge_identity.edge_sync_epoch_state(workspace_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_e7_user FOREIGN KEY (workspace_id, uploaded_by_user_id)
        REFERENCES edge_identity.portal_user_credentials(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- =========================================================
-- E8: edge_audit_event_outbox (polymorphic 3-resource outbox)
-- =========================================================
CREATE TABLE IF NOT EXISTS edge_staging.edge_audit_event_outbox (
    id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    actor_user_id uuid NOT NULL,
    actor_session_id uuid NOT NULL,
    actor_scope text NOT NULL CHECK (actor_scope IN ('COMPANY_PORTAL', 'EXTERNAL_AUDIT')),
    event_code text NOT NULL,
    source_resource_type text NOT NULL CHECK (source_resource_type IN (
        'REPORT_RUN',
        'PROJECTION_SNAPSHOT',
        'UPLOAD_BUFFER'
    )),
    source_report_run_id uuid,
    projection_snapshot_id uuid,
    upload_buffer_id uuid,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    delivery_status text NOT NULL DEFAULT 'PENDING' CHECK (delivery_status IN ('PENDING', 'DELIVERED', 'PURGE_ELIGIBLE')),
    local_receipt_id uuid,
    confirmed_at timestamptz,
    purge_after timestamptz,
    CONSTRAINT ck_e8_polymorphic_source CHECK (
        CASE
            WHEN source_resource_type = 'REPORT_RUN' THEN
                source_report_run_id IS NOT NULL AND projection_snapshot_id IS NULL AND upload_buffer_id IS NULL
            WHEN source_resource_type = 'PROJECTION_SNAPSHOT' THEN
                projection_snapshot_id IS NOT NULL AND source_report_run_id IS NULL AND upload_buffer_id IS NULL
            WHEN source_resource_type = 'UPLOAD_BUFFER' THEN
                upload_buffer_id IS NOT NULL AND source_report_run_id IS NULL AND projection_snapshot_id IS NULL
            ELSE false
        END
    ),
    CONSTRAINT fk_e8_ws FOREIGN KEY (workspace_id)
        REFERENCES edge_identity.edge_sync_epoch_state(workspace_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_e8_user FOREIGN KEY (workspace_id, actor_user_id)
        REFERENCES edge_identity.portal_user_credentials(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_e8_session FOREIGN KEY (workspace_id, actor_session_id)
        REFERENCES edge_identity.portal_sessions(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);
