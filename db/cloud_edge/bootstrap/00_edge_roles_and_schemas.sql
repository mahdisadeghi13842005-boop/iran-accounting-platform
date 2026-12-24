-- CloudEdge Bootstrap (R1.9): roles, 6 schemas, extensions, timeouts, and baseline privileges
-- Executed as cluster superuser via psql with -v ON_ERROR_STOP=1 and password variables:
--   pw_edge_schema_migrator, pw_edge_portal_runtime, pw_edge_sync_ingestor, pw_edge_backup_db

REVOKE ALL ON SCHEMA public FROM PUBLIC;

-- Note: schema 'edge_sync' is STRICTLY FORBIDDEN and must never be created.
CREATE SCHEMA IF NOT EXISTS extensions;
CREATE SCHEMA IF NOT EXISTS edge_meta;
CREATE SCHEMA IF NOT EXISTS edge_security;
CREATE SCHEMA IF NOT EXISTS edge_identity;
CREATE SCHEMA IF NOT EXISTS edge_projection;
CREATE SCHEMA IF NOT EXISTS edge_staging;

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS sslinfo WITH SCHEMA extensions;

DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY[
        'edge_schema_migrator',
        'edge_security_definer',
        'edge_sync_definer',
        'edge_portal_runtime',
        'edge_sync_ingestor',
        'edge_backup_db'
    ]
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE ROLE %I NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS NOLOGIN', r);
        ELSE
            EXECUTE format('ALTER ROLE %I NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS', r);
        END IF;
    END LOOP;
END
$$;

ALTER ROLE edge_schema_migrator WITH LOGIN PASSWORD :'pw_edge_schema_migrator';
ALTER ROLE edge_security_definer WITH NOLOGIN;
ALTER ROLE edge_sync_definer WITH NOLOGIN;
ALTER ROLE edge_portal_runtime WITH LOGIN PASSWORD :'pw_edge_portal_runtime';
ALTER ROLE edge_sync_ingestor WITH LOGIN PASSWORD :'pw_edge_sync_ingestor';
ALTER ROLE edge_backup_db WITH LOGIN REPLICATION NOINHERIT PASSWORD :'pw_edge_backup_db';

-- Backup monitoring memberships: strictly INHERIT TRUE, SET FALSE, ADMIN FALSE
-- Empirically verified on pgBackRest 2.60.2 + PostgreSQL 17.12: pg_read_all_settings IS required; pg_checkpoint is NOT required.
GRANT pg_read_all_stats TO edge_backup_db WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;
GRANT pg_read_all_settings TO edge_backup_db WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;

-- 6 pg_catalog backup functions granted solely to edge_backup_db
GRANT EXECUTE ON FUNCTION pg_catalog.pg_backup_start(text, boolean) TO edge_backup_db;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_backup_stop(boolean) TO edge_backup_db;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_switch_wal() TO edge_backup_db;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_create_restore_point(text) TO edge_backup_db;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_current_wal_lsn() TO edge_backup_db;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_checkpoint() TO edge_backup_db;

-- Role-level Timeout Policies
ALTER ROLE edge_schema_migrator SET transaction_timeout = '300s';
ALTER ROLE edge_schema_migrator SET statement_timeout = '120s';
ALTER ROLE edge_schema_migrator SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE edge_schema_migrator SET lock_timeout = '10s';

ALTER ROLE edge_portal_runtime SET transaction_timeout = '60s';
ALTER ROLE edge_portal_runtime SET statement_timeout = '15s';
ALTER ROLE edge_portal_runtime SET idle_in_transaction_session_timeout = '15s';
ALTER ROLE edge_portal_runtime SET lock_timeout = '5s';

ALTER ROLE edge_sync_ingestor SET transaction_timeout = '90s';
ALTER ROLE edge_sync_ingestor SET statement_timeout = '20s';
ALTER ROLE edge_sync_ingestor SET idle_in_transaction_session_timeout = '15s';
ALTER ROLE edge_sync_ingestor SET lock_timeout = '5s';

ALTER ROLE edge_backup_db SET transaction_timeout = '300s';
ALTER ROLE edge_backup_db SET statement_timeout = '120s';
ALTER ROLE edge_backup_db SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE edge_backup_db SET lock_timeout = '10s';

-- Schema ownership & privileges (no CREATE for non-migrators; zero USAGE for edge_backup_db)
ALTER SCHEMA edge_meta OWNER TO edge_schema_migrator;
ALTER SCHEMA edge_security OWNER TO edge_schema_migrator;
ALTER SCHEMA edge_identity OWNER TO edge_schema_migrator;
ALTER SCHEMA edge_projection OWNER TO edge_schema_migrator;
ALTER SCHEMA edge_staging OWNER TO edge_schema_migrator;

REVOKE ALL ON SCHEMA extensions, edge_meta, edge_security, edge_identity, edge_projection, edge_staging FROM PUBLIC;

GRANT USAGE ON SCHEMA extensions TO edge_schema_migrator, edge_security_definer, edge_sync_definer, edge_portal_runtime, edge_sync_ingestor;
GRANT USAGE, CREATE ON SCHEMA edge_meta, edge_security, edge_identity, edge_projection, edge_staging TO edge_schema_migrator;

GRANT USAGE ON SCHEMA edge_security TO edge_security_definer, edge_sync_definer, edge_portal_runtime, edge_sync_ingestor;
GRANT USAGE ON SCHEMA edge_identity TO edge_security_definer, edge_sync_definer, edge_portal_runtime, edge_sync_ingestor;
GRANT USAGE ON SCHEMA edge_projection TO edge_security_definer, edge_sync_definer, edge_portal_runtime, edge_sync_ingestor;
GRANT USAGE ON SCHEMA edge_staging TO edge_security_definer, edge_sync_definer, edge_portal_runtime, edge_sync_ingestor;

ALTER DEFAULT PRIVILEGES FOR ROLE edge_schema_migrator REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE edge_schema_migrator REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE edge_schema_migrator REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE edge_schema_migrator IN SCHEMA edge_meta, edge_security, edge_identity, edge_projection, edge_staging REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE edge_schema_migrator IN SCHEMA edge_meta, edge_security, edge_identity, edge_projection, edge_staging REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE edge_schema_migrator IN SCHEMA edge_meta, edge_security, edge_identity, edge_projection, edge_staging REVOKE ALL ON SEQUENCES FROM PUBLIC;
