-- LocalCore Bootstrap: roles, schemas, extensions, timeouts, and baseline privileges
-- Executed as cluster superuser via psql with -v ON_ERROR_STOP=1 and password variables:
--   pw_schema_migrator, pw_app_runtime, pw_sync_agent_db, pw_backup_db

REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA IF NOT EXISTS extensions;
CREATE SCHEMA IF NOT EXISTS meta;
CREATE SCHEMA IF NOT EXISTS app_security;
CREATE SCHEMA IF NOT EXISTS core;
CREATE SCHEMA IF NOT EXISTS sync_ops;
CREATE SCHEMA IF NOT EXISTS backup_ops;

CREATE EXTENSION IF NOT EXISTS btree_gist WITH SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS sslinfo WITH SCHEMA extensions;

DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY[
        'schema_migrator',
        'app_security_definer',
        'sync_ingress_definer',
        'sync_governance_definer',
        'core_source_tx_definer',
        'app_runtime',
        'sync_agent_db',
        'backup_db'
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

ALTER ROLE schema_migrator WITH LOGIN PASSWORD :'pw_schema_migrator';
ALTER ROLE app_security_definer WITH NOLOGIN;
ALTER ROLE sync_ingress_definer WITH NOLOGIN;
ALTER ROLE sync_governance_definer WITH NOLOGIN;
ALTER ROLE core_source_tx_definer WITH NOLOGIN;
ALTER ROLE app_runtime WITH LOGIN PASSWORD :'pw_app_runtime';
ALTER ROLE sync_agent_db WITH LOGIN PASSWORD :'pw_sync_agent_db';
ALTER ROLE backup_db WITH LOGIN REPLICATION NOINHERIT PASSWORD :'pw_backup_db';

-- Backup monitoring membership: strictly INHERIT TRUE, SET FALSE, ADMIN FALSE
GRANT pg_read_all_stats TO backup_db WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;

-- Backup execution functions granted solely to backup_db
GRANT EXECUTE ON FUNCTION pg_catalog.pg_backup_start(text, boolean) TO backup_db;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_backup_stop(boolean) TO backup_db;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_switch_wal() TO backup_db;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_create_restore_point(text) TO backup_db;

-- Role-level Timeout Policies
ALTER ROLE schema_migrator SET transaction_timeout = '300s';
ALTER ROLE schema_migrator SET statement_timeout = '120s';
ALTER ROLE schema_migrator SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE schema_migrator SET lock_timeout = '10s';

ALTER ROLE app_runtime SET transaction_timeout = '60s';
ALTER ROLE app_runtime SET statement_timeout = '15s';
ALTER ROLE app_runtime SET idle_in_transaction_session_timeout = '15s';
ALTER ROLE app_runtime SET lock_timeout = '5s';

ALTER ROLE sync_agent_db SET transaction_timeout = '90s';
ALTER ROLE sync_agent_db SET statement_timeout = '20s';
ALTER ROLE sync_agent_db SET idle_in_transaction_session_timeout = '15s';
ALTER ROLE sync_agent_db SET lock_timeout = '5s';

ALTER ROLE backup_db SET transaction_timeout = '300s';
ALTER ROLE backup_db SET statement_timeout = '120s';
ALTER ROLE backup_db SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE backup_db SET lock_timeout = '10s';

-- Schema ownership: schema_migrator owns application & meta schemas; no CREATE for non-migrators
ALTER SCHEMA meta OWNER TO schema_migrator;
ALTER SCHEMA app_security OWNER TO schema_migrator;
ALTER SCHEMA core OWNER TO schema_migrator;
ALTER SCHEMA sync_ops OWNER TO schema_migrator;
ALTER SCHEMA backup_ops OWNER TO schema_migrator;

REVOKE ALL ON SCHEMA extensions, meta, app_security, core, sync_ops, backup_ops FROM PUBLIC;

GRANT USAGE ON SCHEMA extensions TO schema_migrator, app_security_definer, sync_ingress_definer, sync_governance_definer, core_source_tx_definer, app_runtime, sync_agent_db;
GRANT USAGE, CREATE ON SCHEMA meta, app_security, core, sync_ops, backup_ops TO schema_migrator;

GRANT USAGE ON SCHEMA app_security TO app_security_definer, sync_ingress_definer, sync_governance_definer, core_source_tx_definer, app_runtime, sync_agent_db;
GRANT USAGE ON SCHEMA core TO app_security_definer, sync_ingress_definer, sync_governance_definer, core_source_tx_definer, app_runtime;
GRANT USAGE ON SCHEMA sync_ops TO app_security_definer, sync_ingress_definer, sync_governance_definer, app_runtime, sync_agent_db;
GRANT USAGE ON SCHEMA backup_ops TO app_security_definer, app_runtime;

-- Secure default privileges for objects created by schema_migrator
ALTER DEFAULT PRIVILEGES FOR ROLE schema_migrator REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE schema_migrator REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE schema_migrator REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE schema_migrator IN SCHEMA meta, app_security, core, sync_ops, backup_ops REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE schema_migrator IN SCHEMA meta, app_security, core, sync_ops, backup_ops REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE schema_migrator IN SCHEMA meta, app_security, core, sync_ops, backup_ops REVOKE ALL ON SEQUENCES FROM PUBLIC;
