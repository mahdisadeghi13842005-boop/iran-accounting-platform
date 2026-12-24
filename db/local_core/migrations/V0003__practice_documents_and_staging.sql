-- LocalCore Migration V0003: Practice, Documents & Staging (#14-#23 | 10 tables: C:10)
-- Zero top-level transaction control statements. Strict RESTRICT FK actions.

-- #14 engagement_projects (C)
CREATE TABLE IF NOT EXISTS core.engagement_projects (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    project_code text NOT NULL,
    title text NOT NULL,
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'COMPLETED', 'ARCHIVED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_eng_proj_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_eng_proj_comp_code UNIQUE (company_id, project_code),
    CONSTRAINT fk_ep_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #15 practice_tasks (C)
CREATE TABLE IF NOT EXISTS core.practice_tasks (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    engagement_project_id uuid,
    title text NOT NULL,
    assigned_user_id uuid,
    status text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'IN_PROGRESS', 'DONE', 'CANCELLED')),
    due_date date,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_practice_tasks_comp_id UNIQUE (company_id, id),
    CONSTRAINT fk_pt_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_pt_project FOREIGN KEY (company_id, engagement_project_id)
        REFERENCES core.engagement_projects(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_pt_assignee FOREIGN KEY (workspace_id, assigned_user_id)
        REFERENCES core.users(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #16 task_comments (C)
CREATE TABLE IF NOT EXISTS core.task_comments (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    task_id uuid NOT NULL,
    author_user_id uuid NOT NULL,
    body text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_tc_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_tc_task FOREIGN KEY (company_id, task_id)
        REFERENCES core.practice_tasks(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_tc_author FOREIGN KEY (workspace_id, author_user_id)
        REFERENCES core.users(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #17 statutory_deadlines (C)
CREATE TABLE IF NOT EXISTS core.statutory_deadlines (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    obligation_code text NOT NULL,
    title text NOT NULL,
    due_date date NOT NULL,
    status text NOT NULL DEFAULT 'UPCOMING' CHECK (status IN ('UPCOMING', 'SUBMITTED', 'OVERDUE', 'WAIVED')),
    CONSTRAINT fk_sd_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #18 document_folders (C)
CREATE TABLE IF NOT EXISTS core.document_folders (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    parent_folder_id uuid,
    folder_name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_doc_folders_comp_id UNIQUE (company_id, id),
    CONSTRAINT fk_df_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_df_parent FOREIGN KEY (company_id, parent_folder_id)
        REFERENCES core.document_folders(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #19 documents (C)
CREATE TABLE IF NOT EXISTS core.documents (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    folder_id uuid,
    document_code text NOT NULL,
    title text NOT NULL,
    mime_type text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_documents_comp_id UNIQUE (company_id, id),
    CONSTRAINT uq_documents_comp_code UNIQUE (company_id, document_code),
    CONSTRAINT fk_doc_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_doc_folder FOREIGN KEY (company_id, folder_id)
        REFERENCES core.document_folders(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #20 document_versions (C)
CREATE TABLE IF NOT EXISTS core.document_versions (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    document_id uuid NOT NULL,
    version_no integer NOT NULL CHECK (version_no >= 1),
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    byte_size bigint NOT NULL CHECK (byte_size >= 0),
    storage_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_doc_ver_doc_no UNIQUE (company_id, document_id, version_no),
    CONSTRAINT fk_dv_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_dv_doc FOREIGN KEY (company_id, document_id)
        REFERENCES core.documents(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #21 document_links (C)
CREATE TABLE IF NOT EXISTS core.document_links (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    document_id uuid NOT NULL,
    target_entity text NOT NULL,
    target_entity_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_dl_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_dl_doc FOREIGN KEY (company_id, document_id)
        REFERENCES core.documents(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #22 staging_items (C)
CREATE TABLE IF NOT EXISTS core.staging_items (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    payload_summary text NOT NULL,
    status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_staging_items_comp_id UNIQUE (company_id, id),
    CONSTRAINT fk_si_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

-- #23 staging_item_events (C)
CREATE TABLE IF NOT EXISTS core.staging_item_events (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    company_id uuid NOT NULL,
    staging_item_id uuid NOT NULL,
    event_code text NOT NULL,
    actor_user_id uuid,
    note text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_sie_company FOREIGN KEY (workspace_id, company_id)
        REFERENCES core.companies(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_sie_item FOREIGN KEY (company_id, staging_item_id)
        REFERENCES core.staging_items(company_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT fk_sie_actor FOREIGN KEY (workspace_id, actor_user_id)
        REFERENCES core.users(workspace_id, id) ON DELETE RESTRICT ON UPDATE RESTRICT
);
