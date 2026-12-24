-- LocalCore Migration V0009: Audit, SyncOps & BackupOps (#74-#83 | 10 tables: core:3, sync_ops:3, backup_ops:4 | W:1, W-C:2, I:7)
-- Includes P0.6 (resource_access_logs CFK to report_runs closing MATCH SIMPLE).
-- Zero top-level transaction control statements. Strict RESTRICT FK actions.

-- #74 audit_logs (W-C)
CREATE TABLE IF NOT EXISTS core.audit_logs (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid,
    actor_type text NOT NULL,
    event_code text NOT NULL,
    details text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_al_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_al_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #75 resource_access_logs (W-C) — P0.6: CFK(company_id, report_run_id, report_code) closing MATCH SIMPLE
CREATE TABLE IF NOT EXISTS core.resource_access_logs (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid,
    actor_user_id uuid,
    resource_type text NOT NULL DEFAULT 'GENERAL' CHECK (resource_type IN ('GENERAL', 'DOCUMENT', 'REPORT_RUN', 'AUDIT_EXPORT')),
    report_run_id uuid,
    report_code text,
    action_code text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_ral_report_run_match_full CHECK (
        (resource_type = 'REPORT_RUN' AND company_id IS NOT NULL AND report_run_id IS NOT NULL AND report_code IS NOT NULL)
        OR (resource_type <> 'REPORT_RUN' AND report_run_id IS NULL AND report_code IS NULL)
    ),
    CONSTRAINT fk_ral_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_ral_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_ral_actor FOREIGN KEY (workspace_id, actor_user_id)
        REFERENCES core.users(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_ral_report_run_code FOREIGN KEY (company_id, report_run_id, report_code)
        REFERENCES core.report_runs(company_id, id, report_code) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #76 external_audit_anchors (W)
CREATE TABLE IF NOT EXISTS core.external_audit_anchors (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    anchor_hash bytea NOT NULL CHECK (octet_length(anchor_hash) = 32),
    anchored_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_eaa_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #77 sync_nodes (I)
CREATE TABLE IF NOT EXISTS sync_ops.sync_nodes (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    node_code text NOT NULL,
    cert_serial text NOT NULL,
    status text NOT NULL DEFAULT 'STANDBY' CHECK (status IN ('PRIMARY', 'STANDBY', 'RETIRED')),
    primary_epoch bigint NOT NULL DEFAULT 0 CHECK (primary_epoch >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_sn_ws_code UNIQUE (workspace_id, node_code),
    CONSTRAINT fk_sn_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_sync_nodes_single_active_primary
    ON sync_ops.sync_nodes (workspace_id)
    WHERE status = 'PRIMARY';

-- Wire deferred FK from V0001 _internal_node_secrets -> sync_ops.sync_nodes
ALTER TABLE sync_ops._internal_node_secrets
    ADD CONSTRAINT fk_ins_node FOREIGN KEY (node_id)
        REFERENCES sync_ops.sync_nodes(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    ADD CONSTRAINT fk_ins_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT;

-- #78 sync_outbox_events (I)
CREATE TABLE IF NOT EXISTS sync_ops.sync_outbox_events (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    origin_node_id uuid NOT NULL,
    primary_epoch bigint NOT NULL CHECK (primary_epoch >= 0),
    event_type text NOT NULL,
    payload_json text NOT NULL,
    status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'DISPATCHED', 'FAILED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_soe_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_soe_node FOREIGN KEY (origin_node_id)
        REFERENCES sync_ops.sync_nodes(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #79 sync_inbox_receipts (I)
CREATE TABLE IF NOT EXISTS sync_ops.sync_inbox_receipts (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    node_id uuid NOT NULL,
    primary_epoch bigint NOT NULL CHECK (primary_epoch >= 0),
    source_event_id uuid NOT NULL,
    receipt_status text NOT NULL DEFAULT 'RECEIVED' CHECK (receipt_status IN ('RECEIVED', 'APPLIED', 'REJECTED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_sir_ws_src UNIQUE (workspace_id, source_event_id),
    CONSTRAINT fk_sir_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_sir_node FOREIGN KEY (node_id)
        REFERENCES sync_ops.sync_nodes(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #80 backup_policies (I)
CREATE TABLE IF NOT EXISTS backup_ops.backup_policies (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    retention_days integer NOT NULL CHECK (retention_days > 0),
    schedule_cron text NOT NULL,
    CONSTRAINT fk_bp_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #81 backup_jobs (I)
CREATE TABLE IF NOT EXISTS backup_ops.backup_jobs (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    status text NOT NULL CHECK (status IN ('QUEUED', 'RUNNING', 'SUCCEEDED', 'FAILED')),
    started_at timestamptz,
    completed_at timestamptz,
    CONSTRAINT fk_bj_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_bj_policy FOREIGN KEY (policy_id)
        REFERENCES backup_ops.backup_policies(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #82 backup_chain_manifests (I)
CREATE TABLE IF NOT EXISTS backup_ops.backup_chain_manifests (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    job_id uuid NOT NULL,
    manifest_sha256 bytea NOT NULL CHECK (octet_length(manifest_sha256) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_bcm_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_bcm_job FOREIGN KEY (job_id)
        REFERENCES backup_ops.backup_jobs(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #83 backup_restore_tests (I)
CREATE TABLE IF NOT EXISTS backup_ops.backup_restore_tests (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    manifest_id uuid NOT NULL,
    verified boolean NOT NULL DEFAULT false,
    tested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_brt_ws FOREIGN KEY (workspace_id)
        REFERENCES core.workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_brt_manifest FOREIGN KEY (manifest_id)
        REFERENCES backup_ops.backup_chain_manifests(id) ON DELETE RESTRICT ON UPDATE RESTRICT
);
