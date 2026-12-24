using System.Text.RegularExpressions;
using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed partial class StructuralAuditTests(Pg17TestFixture fx)
{
    [GeneratedRegex(@"\b(REAL|FLOAT4|DOUBLE\s+PRECISION|FLOAT8|MONEY)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ForbiddenSqlTypeRegex();

    [Fact]
    public async Task AUDIT_01_Zero_superuser_or_bypassrls_on_all_application_roles()
    {
        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();

        const string sql = """
            SELECT rolname FROM pg_roles
            WHERE rolname = ANY(@roles) AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole);
            """;

        await using (NpgsqlCommand cmd = new(sql, local))
        {
            cmd.Parameters.AddWithValue("roles", new[]
            {
                "schema_migrator", "app_security_definer", "sync_ingress_definer",
                "sync_governance_definer", "core_source_tx_definer", "app_runtime", "sync_agent_db", "backup_db"
            });
            Assert.Null(await cmd.ExecuteScalarAsync());
        }

        await using (NpgsqlCommand cmd = new(sql, edge))
        {
            cmd.Parameters.AddWithValue("roles", new[]
            {
                "edge_schema_migrator", "edge_security_definer", "edge_sync_definer",
                "edge_portal_runtime", "edge_sync_ingestor", "edge_backup_db"
            });
            Assert.Null(await cmd.ExecuteScalarAsync());
        }
    }

    [Fact]
    public async Task AUDIT_02_Zero_unauthorized_role_membership_paths_and_set_role_denied()
    {
        const string recursiveSql = """
            WITH RECURSIVE m AS (
                SELECT r.rolname AS member, g.rolname AS granted_role, am.inherit_option, am.set_option, am.admin_option
                FROM pg_auth_members am
                JOIN pg_roles r ON r.oid = am.member
                JOIN pg_roles g ON g.oid = am.roleid
                WHERE r.rolname = ANY(@roles)
                UNION ALL
                SELECT m.member, g2.rolname, am2.inherit_option, am2.set_option, am2.admin_option
                FROM m
                JOIN pg_roles r2 ON r2.rolname = m.granted_role
                JOIN pg_auth_members am2 ON am2.member = r2.oid
                JOIN pg_roles g2 ON g2.oid = am2.roleid
            )
            SELECT member, granted_role FROM m
            WHERE NOT (
                (member IN ('backup_db', 'edge_backup_db') AND granted_role = 'pg_read_all_stats' AND inherit_option AND NOT set_option AND NOT admin_option)
                OR (member = 'edge_backup_db' AND granted_role = 'pg_read_all_settings' AND inherit_option AND NOT set_option AND NOT admin_option)
            );
            """;

        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using (NpgsqlCommand cmd = new(recursiveSql, local))
        {
            cmd.Parameters.AddWithValue("roles", new[]
            {
                "schema_migrator", "app_security_definer", "sync_ingress_definer",
                "sync_governance_definer", "core_source_tx_definer", "app_runtime", "sync_agent_db", "backup_db"
            });
            Assert.Null(await cmd.ExecuteScalarAsync());
        }

        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand cmd = new(recursiveSql, edge))
        {
            cmd.Parameters.AddWithValue("roles", new[]
            {
                "edge_schema_migrator", "edge_security_definer", "edge_sync_definer",
                "edge_portal_runtime", "edge_sync_ingestor", "edge_backup_db"
            });
            Assert.Null(await cmd.ExecuteScalarAsync());
        }

        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand setCmd = new("SET ROLE app_security_definer", rt);
            await setCmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", ex.SqlState);
    }

    [Fact]
    public async Task AUDIT_03_Zero_truncate_trigger_references_ddl_for_runtime_and_sync_roles()
    {
        const string sql = """
            SELECT table_schema || '.' || table_name || ':' || privilege_type
            FROM information_schema.role_table_grants
            WHERE grantee = ANY(@roles)
              AND privilege_type IN ('TRUNCATE', 'TRIGGER', 'REFERENCES');
            """;

        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using (NpgsqlCommand cmd = new(sql, local))
        {
            cmd.Parameters.AddWithValue("roles", new[] { "app_runtime", "sync_agent_db", "backup_db" });
            Assert.Null(await cmd.ExecuteScalarAsync());
        }

        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand cmd = new(sql, edge))
        {
            cmd.Parameters.AddWithValue("roles", new[] { "edge_portal_runtime", "edge_sync_ingestor", "edge_backup_db" });
            Assert.Null(await cmd.ExecuteScalarAsync());
        }

        // Verify runtime cannot execute DDL
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand ddl = new("CREATE TABLE core.illegal_table(id int)", rt);
            await ddl.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", ex.SqlState);
    }

    [Fact]
    public async Task AUDIT_04_Zero_float_real_double_money_columns_and_sql_files()
    {
        string[] sqlFiles = Directory.GetFiles(Path.Combine(fx.RepoRoot, "db"), "*.sql", SearchOption.AllDirectories);
        Assert.NotEmpty(sqlFiles);
        foreach (string file in sqlFiles)
        {
            string content = await File.ReadAllTextAsync(file);
            Assert.False(ForbiddenSqlTypeRegex().IsMatch(content), $"Forbidden float/money type in {file}");
        }

        const string sql = """
            SELECT table_schema || '.' || table_name || '.' || column_name || ':' || data_type
            FROM information_schema.columns
            WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
              AND data_type IN ('real', 'double precision', 'money');
            """;

        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using (NpgsqlCommand cmd = new(sql, local))
        {
            Assert.Null(await cmd.ExecuteScalarAsync());
        }

        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand cmd = new(sql, edge))
        {
            Assert.Null(await cmd.ExecuteScalarAsync());
        }
    }

    [Fact]
    public async Task AUDIT_05_App_security_and_edge_security_are_function_only_and_no_edge_sync_schema()
    {
        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using (NpgsqlCommand cmd = new("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'app_security'", local))
        {
            Assert.Equal(0L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }

        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand cmd = new("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'edge_security'", edge))
        {
            Assert.Equal(0L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }

        await using (NpgsqlCommand cmd = new("SELECT count(*) FROM information_schema.schemata WHERE schema_name = 'edge_sync'", edge))
        {
            Assert.Equal(0L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task AUDIT_06_All_security_triggers_enabled_and_all_11_internal_tables_force_rls()
    {
        const string trigSql = """
            SELECT tgname FROM pg_trigger
            WHERE NOT tgisinternal
              AND tgname = ANY(@names)
              AND tgenabled <> 'O';
            """;

        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using (NpgsqlCommand tcmd = new(trigSql, local))
        {
            tcmd.Parameters.AddWithValue("names", new[] { "trg_sync_nodes_guard_primary_epoch" });
            Assert.Null(await tcmd.ExecuteScalarAsync());
        }

        await using (NpgsqlCommand ccmd = new("""
            SELECT count(*) FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind = 'r' AND c.relname LIKE '\_internal\_%' ESCAPE '\'
              AND c.relrowsecurity AND c.relforcerowsecurity;
            """, local))
        {
            Assert.Equal(6L, Convert.ToInt64(await ccmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }

        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand tcmd = new(trigSql, edge))
        {
            tcmd.Parameters.AddWithValue("names", new[]
            {
                "trg_p0_ledger_enforce_atomic_promotion_commit",
                "trg_e5_guard_epoch",
                "trg_e5_block_delete",
                "trg_e5_block_truncate",
                "trg_e1_immutable_system",
                "trg_e2_guard_controlled_updates",
                "trg_e2_cascade_revoke_active_sessions",
                "trg_e7_state_machine",
                "trg_e7_block_delete",
                "trg_e7_block_truncate",
                "trg_e8_enforce_identity_and_validate_resource",
                "trg_e8_block_delete",
                "trg_e8_block_truncate"
            });
            Assert.Null(await tcmd.ExecuteScalarAsync());
        }

        await using (NpgsqlCommand ccmd = new("""
            SELECT count(*) FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind = 'r' AND c.relname LIKE '\_internal\_%' ESCAPE '\'
              AND c.relrowsecurity AND c.relforcerowsecurity;
            """, edge))
        {
            Assert.Equal(5L, Convert.ToInt64(await ccmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task AUDIT_07_Schema_migrator_maintenance_policy_fail_closed_and_ineffective_for_runtime()
    {
        await using NpgsqlConnection mig = await fx.OpenLocalAsync("schema_migrator", fx.SchemaMigratorPw);
        await using (NpgsqlCommand cnt = new("SELECT count(*) FROM core.workspaces", mig))
        {
            Assert.Equal(0L, Convert.ToInt64(await cnt.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }

        await using (NpgsqlTransaction tx = await mig.BeginTransactionAsync())
        {
            await using NpgsqlCommand setOn = new("SELECT set_config('app.migration_mode', 'ON', true)", mig, tx);
            await setOn.ExecuteNonQueryAsync();
            await using NpgsqlCommand cnt = new("SELECT count(*) FROM core.workspaces", mig, tx);
            Assert.True(Convert.ToInt64(await cnt.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture) >= 3L);
            await tx.RollbackAsync();
        }

        // Ineffective for app_runtime
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await using NpgsqlCommand setOn = new("SELECT set_config('app.migration_mode', 'ON', true)", rt, tx);
            await setOn.ExecuteNonQueryAsync();
            await using NpgsqlCommand cnt = new("SELECT count(*) FROM core.workspaces", rt, tx);
            Assert.Equal(0L, Convert.ToInt64(await cnt.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task AUDIT_08_Migration_runner_enforces_no_tx_control_and_zero_drift()
    {
        await SqlFirstMigrationRunner.VerifyMigrationsAppliedWithoutDriftAsync(
            fx.BuildConnStr(true, "schema_migrator", fx.SchemaMigratorPw),
            Path.Combine(fx.RepoRoot, "db", "local_core", "migrations"),
            "meta.__schema_migrations",
            isLocalCore: true);

        await SqlFirstMigrationRunner.VerifyMigrationsAppliedWithoutDriftAsync(
            fx.BuildConnStr(false, "edge_schema_migrator", fx.EdgeSchemaMigratorPw),
            Path.Combine(fx.RepoRoot, "db", "cloud_edge", "migrations"),
            "edge_meta.__edge_schema_migrations",
            isLocalCore: false);

        // Negative test: top-level BEGIN inside a migration file must be rejected
        string tempBad = Path.Combine(Path.GetTempPath(), $"bad-mig-{Guid.NewGuid():N}.sql");
        try
        {
            await File.WriteAllTextAsync(tempBad, "BEGIN;\nSELECT 1;\nCOMMIT;\n");
            Assert.Throws<InvalidOperationException>(() => SqlFirstMigrationRunner.AssertNoTopLevelTransactionControl(tempBad));
        }
        finally
        {
            File.Delete(tempBad);
        }
    }

    [Fact]
    public async Task AUDIT_09_Portal_roles_is_system_immutability_enforced()
    {
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1);

        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand upd = new("UPDATE edge_identity.portal_roles SET display_name_fa = 'hacked' WHERE id = @id", rt, tx);
            upd.Parameters.AddWithValue("id", Pg17TestFixture.EdgeRoleSystem);
            await upd.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", ex.SqlState);
        Assert.Contains("AH_SYSTEM_ROLE_IMMUTABLE", ex.MessageText, StringComparison.Ordinal);
    }
}
