using System.Globalization;
using System.Text.RegularExpressions;
using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed partial class StructuralAuditTests(Pg17TestFixture fx)
{
    [GeneratedRegex(@"\b(REAL|FLOAT4|DOUBLE\s+PRECISION|FLOAT8|MONEY)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ForbiddenSqlTypeRegex();

    // Normalized check matching literal boolean TRUE expressions (ignoring outer parens and whitespace)
    [GeneratedRegex(@"^\(*\s*true\s*\)*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AlwaysTrueExprRegex();

    // Explicit audited allowlist for USING (true) / WITH CHECK (true) policies
    private static readonly HashSet<string> AuditedTruePolicyAllowlist = new(StringComparer.Ordinal)
    {
        // LocalCore — NOLOGIN Definer read-only / non-tenant key or verification lookups (Owner: Security Architecture)
        "core._internal_tx_seal_keys|p_seal_keys_definer_select|app_security_definer|SELECT",
        "core._internal_system_job_keys|p_job_keys_definer_select|app_security_definer|SELECT",
        "core._internal_used_nonces|p_used_nonces_definer_select|app_security_definer|SELECT",
        "core._internal_used_nonces|p_used_nonces_definer_insert|app_security_definer|INSERT",
        "core._internal_used_nonces|p_used_nonces_definer_update|app_security_definer|UPDATE",
        "core._internal_used_nonces|p_used_nonces_definer_delete|app_security_definer|DELETE",
        "core.workspaces|p_workspaces_definer_select|app_security_definer|SELECT",
        "core.user_sessions|p_sessions_definer_select|app_security_definer|SELECT",
        "core.companies|p_companies_definer_select|app_security_definer|SELECT",
        "core.audit_access_grants|p_audit_grants_definer_select|app_security_definer|SELECT",
        "core.company_memberships|p_company_members_definer_select|app_security_definer|SELECT",
        "core.workspace_memberships|p_wm_definer_select|app_security_definer|SELECT",
        "core.roles|p_roles_definer_select|app_security_definer|SELECT",
        "core.role_permissions|p_role_perms_definer_select|app_security_definer|SELECT",
        "core.permissions|p_perms_definer_select|app_security_definer|SELECT",
        "sync_ops._internal_ingress_seal_keys|p_ingress_keys_definer_select|sync_ingress_definer|SELECT",
        "sync_ops.sync_nodes|p_sync_nodes_governance_select|sync_governance_definer|SELECT",
        "sync_ops.sync_nodes|p_sync_nodes_governance_insert|sync_governance_definer|INSERT",
        "sync_ops.sync_nodes|p_sync_nodes_governance_update|sync_governance_definer|UPDATE",
        "sync_ops._internal_node_secrets|p_node_secrets_governance_select|sync_governance_definer|SELECT",
        "sync_ops._internal_node_secrets|p_node_secrets_governance_update|sync_governance_definer|UPDATE",
        // CloudEdge — NOLOGIN Definer key & nonce tables (Owner: Security Architecture)
        "edge_identity._internal_edge_seal_keys|p_edge_seal_keys_secdef_sel|edge_security_definer|SELECT",
        "edge_identity._internal_edge_promotion_pubkeys|p_edge_promo_pubkeys_secdef_sel|edge_security_definer|SELECT",
        "edge_identity._internal_edge_used_nonces|p_edge_nonces_secdef_select|edge_security_definer|SELECT",
        "edge_identity._internal_edge_used_nonces|p_edge_nonces_secdef_insert|edge_security_definer|INSERT"
    };

    private static readonly (string Name, bool CanLogin, bool Replication)[] LocalCoreRoles =
    [
        ("schema_migrator", true, false),
        ("app_security_definer", false, false),
        ("sync_ingress_definer", false, false),
        ("sync_governance_definer", false, false),
        ("core_source_tx_definer", false, false),
        ("app_runtime", true, false),
        ("sync_agent_db", true, false),
        ("backup_db", true, true)
    ];

    private static readonly (string Name, bool CanLogin, bool Replication)[] CloudEdgeRoles =
    [
        ("edge_schema_migrator", true, false),
        ("edge_security_definer", false, false),
        ("edge_sync_definer", false, false),
        ("edge_portal_runtime", true, false),
        ("edge_sync_ingestor", true, false),
        ("edge_backup_db", true, true)
    ];

    [Fact]
    public async Task AUDIT_01_Zero_superuser_or_bypassrls_and_exact_14_role_matrix()
    {
        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();

        await AssertRoleMatrixAsync(local, LocalCoreRoles);
        await AssertRoleMatrixAsync(edge, CloudEdgeRoles);
    }

    private static async Task AssertRoleMatrixAsync(
        NpgsqlConnection conn,
        (string Name, bool CanLogin, bool Replication)[] expected)
    {
        const string sql = """
            SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolcanlogin, rolreplication
            FROM pg_roles
            WHERE rolname = ANY(@roles)
            ORDER BY rolname;
            """;
        await using NpgsqlCommand cmd = new(sql, conn);
        cmd.Parameters.AddWithValue("roles", expected.Select(e => e.Name).ToArray());

        Dictionary<string, (bool CanLogin, bool Replication)> actual = new(StringComparer.Ordinal);
        await using NpgsqlDataReader r = await cmd.ExecuteReaderAsync();
        while (await r.ReadAsync())
        {
            string name = r.GetString(0);
            Assert.False(r.GetBoolean(1), $"{name} must have rolsuper=false");
            Assert.False(r.GetBoolean(2), $"{name} must have rolbypassrls=false");
            Assert.False(r.GetBoolean(3), $"{name} must have rolcreatedb=false");
            Assert.False(r.GetBoolean(4), $"{name} must have rolcreaterole=false");
            actual[name] = (r.GetBoolean(5), r.GetBoolean(6));
        }

        Assert.Equal(expected.Length, actual.Count);
        foreach ((string name, bool canLogin, bool repl) in expected)
        {
            Assert.True(actual.ContainsKey(name), $"Missing role {name}");
            Assert.Equal(canLogin, actual[name].CanLogin);
            Assert.Equal(repl, actual[name].Replication);
        }
    }

    [Fact]
    public async Task AUDIT_02_Zero_unauthorized_role_membership_paths_bidirectional_and_set_role_denied()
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
                OR (member IN ('backup_db', 'edge_backup_db') AND granted_role = 'pg_read_all_settings' AND inherit_option AND NOT set_option AND NOT admin_option)
            );
            """;

        const string definerBidirectionalSql = """
            SELECT r.rolname AS roleid_name, m.rolname AS member_name
            FROM pg_auth_members am
            JOIN pg_roles r ON r.oid = am.roleid
            JOIN pg_roles m ON m.oid = am.member
            WHERE r.rolname = ANY(@definers) OR m.rolname = ANY(@definers);
            """;

        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using (NpgsqlCommand cmd = new(recursiveSql, local))
        {
            cmd.Parameters.AddWithValue("roles", LocalCoreRoles.Select(r => r.Name).ToArray());
            Assert.Null(await cmd.ExecuteScalarAsync());
        }
        await using (NpgsqlCommand defCmd = new(definerBidirectionalSql, local))
        {
            defCmd.Parameters.AddWithValue("definers", new[] { "app_security_definer", "sync_ingress_definer", "sync_governance_definer", "core_source_tx_definer" });
            Assert.Null(await defCmd.ExecuteScalarAsync());
        }

        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand cmd = new(recursiveSql, edge))
        {
            cmd.Parameters.AddWithValue("roles", CloudEdgeRoles.Select(r => r.Name).ToArray());
            Assert.Null(await cmd.ExecuteScalarAsync());
        }
        await using (NpgsqlCommand defCmd = new(definerBidirectionalSql, edge))
        {
            defCmd.Parameters.AddWithValue("definers", new[] { "edge_security_definer", "edge_sync_definer" });
            Assert.Null(await defCmd.ExecuteScalarAsync());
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
            Assert.Equal(0L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand cmd = new("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'edge_security'", edge))
        {
            Assert.Equal(0L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        await using (NpgsqlCommand cmd = new("SELECT count(*) FROM information_schema.schemata WHERE schema_name = 'edge_sync'", edge))
        {
            Assert.Equal(0L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task AUDIT_06_Exact_104_tables_102_force_rls_and_all_security_triggers_enabled()
    {
        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();

        long localTotal = await CountTablesAsync(local, ["meta", "app_security", "core", "sync_ops", "backup_ops"]);
        long localForceRls = await CountForceRlsTablesAsync(local, ["meta", "app_security", "core", "sync_ops", "backup_ops"]);
        long edgeTotal = await CountTablesAsync(edge, ["edge_meta", "edge_security", "edge_identity", "edge_projection", "edge_staging"]);
        long edgeForceRls = await CountForceRlsTablesAsync(edge, ["edge_meta", "edge_security", "edge_identity", "edge_projection", "edge_staging"]);

        Assert.Equal(90L, localTotal);
        Assert.Equal(89L, localForceRls);
        Assert.Equal(14L, edgeTotal);
        Assert.Equal(13L, edgeForceRls);
        Assert.Equal(104L, localTotal + edgeTotal);
        Assert.Equal(102L, localForceRls + edgeForceRls);

        const string trigSql = """
            SELECT tgname FROM pg_trigger
            WHERE NOT tgisinternal
              AND tgname = ANY(@names)
              AND tgenabled <> 'O';
            """;

        await using (NpgsqlCommand tcmd = new(trigSql, local))
        {
            tcmd.Parameters.AddWithValue("names", new[]
            {
                "trg_sync_nodes_guard_primary_epoch",
                "trg_audit_logs_immutable_row",
                "trg_audit_logs_immutable_truncate",
                "trg_audit_anchors_immutable_row",
                "trg_audit_anchors_immutable_truncate",
                "trg_ral_block_update",
                "trg_ral_block_premature_delete",
                "trg_ral_block_truncate"
            });
            Assert.Null(await tcmd.ExecuteScalarAsync());
        }

        await using (NpgsqlCommand tcmd = new(trigSql, edge))
        {
            tcmd.Parameters.AddWithValue("names", new[]
            {
                "trg_p0_ledger_enforce_atomic_promotion_commit",
                "trg_e5_guard_epoch", "trg_e5_block_delete", "trg_e5_block_truncate",
                "trg_e1_immutable_system",
                "trg_e2_guard_controlled_updates", "trg_e2_cascade_revoke_active_sessions",
                "trg_e3_one_way_revocation",
                "trg_e6_immutable_and_supersede",
                "trg_e7_state_machine", "trg_e7_block_delete", "trg_e7_block_truncate",
                "trg_e8_enforce_identity_and_validate_resource", "trg_e8_guard_receipt_and_fencing",
                "trg_e8_block_delete", "trg_e8_block_truncate"
            });
            Assert.Null(await tcmd.ExecuteScalarAsync());
        }
    }

    [Fact]
    public async Task AUDIT_07_Schema_migrator_maintenance_policy_fail_closed_and_ineffective_for_runtime()
    {
        await using NpgsqlConnection mig = await fx.OpenLocalAsync("schema_migrator", fx.SchemaMigratorPw);
        await using (NpgsqlCommand cnt = new("SELECT count(*) FROM core.workspaces", mig))
        {
            Assert.Equal(0L, Convert.ToInt64(await cnt.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        await using (NpgsqlTransaction tx = await mig.BeginTransactionAsync())
        {
            await using NpgsqlCommand setOn = new("SELECT set_config('app.migration_mode', 'ON', true)", mig, tx);
            await setOn.ExecuteNonQueryAsync();
            await using NpgsqlCommand cnt = new("SELECT count(*) FROM core.workspaces", mig, tx);
            Assert.True(Convert.ToInt64(await cnt.ExecuteScalarAsync(), CultureInfo.InvariantCulture) >= 3L);
            await tx.RollbackAsync();
        }

        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await using NpgsqlCommand setOn = new("SELECT set_config('app.migration_mode', 'ON', true)", rt, tx);
            await setOn.ExecuteNonQueryAsync();
            await using NpgsqlCommand cnt = new("SELECT count(*) FROM core.workspaces", rt, tx);
            Assert.Equal(0L, Convert.ToInt64(await cnt.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task AUDIT_08_Migration_runner_enforces_no_tx_control_zero_drift_migrator_identity_and_hardening_abort()
    {
        string localDir = Path.Combine(fx.RepoRoot, "db", "local_core", "migrations");
        string edgeDir = Path.Combine(fx.RepoRoot, "db", "cloud_edge", "migrations");

        // Positive: real migrator connections pass session_user & current_user check + zero drift
        await SqlFirstMigrationRunner.VerifyMigrationsAppliedWithoutDriftAsync(
            fx.BuildConnStr(true, "schema_migrator", fx.SchemaMigratorPw),
            localDir, "meta.__schema_migrations", isLocalCore: true);

        await SqlFirstMigrationRunner.VerifyMigrationsAppliedWithoutDriftAsync(
            fx.BuildConnStr(false, "edge_schema_migrator", fx.EdgeSchemaMigratorPw),
            edgeDir, "edge_meta.__edge_schema_migrations", isLocalCore: false);

        // MIG-SAFE-02a: postgres superuser MUST be rejected BEFORE any DDL
        InvalidOperationException pgEx = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await SqlFirstMigrationRunner.VerifyMigrationsAppliedWithoutDriftAsync(
                fx.BuildConnStr(true, "postgres", fx.SuperuserPw),
                localDir, "meta.__schema_migrations", isLocalCore: true));
        Assert.Contains("AH_MIGRATOR_IDENTITY_VIOLATION", pgEx.Message, StringComparison.Ordinal);

        // MIG-SAFE-02b: postgres impersonating schema_migrator via SET ROLE MUST be rejected (session_user <> schema_migrator)
        InvalidOperationException setRoleEx = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await SqlFirstMigrationRunner.VerifyMigrationsAppliedWithoutDriftAsync(
                fx.BuildConnStr(true, "postgres", fx.SuperuserPw),
                localDir, "meta.__schema_migrations", isLocalCore: true,
                preCheckSql: "SET ROLE schema_migrator;"));
        Assert.Contains("AH_MIGRATOR_IDENTITY_VIOLATION", setRoleEx.Message, StringComparison.Ordinal);

        // MIG-SAFE-02c: Same check on CloudEdge with edge_schema_migrator
        InvalidOperationException edgeSetRoleEx = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await SqlFirstMigrationRunner.VerifyMigrationsAppliedWithoutDriftAsync(
                fx.BuildConnStr(false, "postgres", fx.SuperuserPw),
                edgeDir, "edge_meta.__edge_schema_migrations", isLocalCore: false,
                preCheckSql: "SET ROLE edge_schema_migrator;"));
        Assert.Contains("AH_MIGRATOR_IDENTITY_VIOLATION", edgeSetRoleEx.Message, StringComparison.Ordinal);

        // MIG-SAFE-03: Hardening failure MUST deterministically abort the pipeline
        InvalidOperationException hardEx = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await SqlFirstMigrationRunner.RunMigrationAndHardeningPipelineAsync(
                fx.BuildConnStr(true, "schema_migrator", fx.SchemaMigratorPw),
                localDir, "meta.__schema_migrations", isLocalCore: true,
                executeHardeningAsync: () => Task.FromException(new InvalidOperationException("SIMULATED_HARDENING_FAILURE"))));
        Assert.Contains("AH_HARDENING_PIPELINE_FAILED", hardEx.Message, StringComparison.Ordinal);

        // Top-level BEGIN inside a migration file must be rejected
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
        // EDGE-DRIFT-01: edge_portal_runtime gets 42501 ACL directly on E1
        await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
        {
            PostgresException aclEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand upd = new("UPDATE edge_identity.portal_roles SET display_name_fa = 'hacked' WHERE id = @id", rt);
                upd.Parameters.AddWithValue("id", Pg17TestFixture.EdgeRoleSystem);
                await upd.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", aclEx.SqlState);
        }

        // Even superuser hits trg_e1_immutable_system trigger (AH_SYSTEM_ROLE_IMMUTABLE)
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand upd = new("UPDATE edge_identity.portal_roles SET display_name_fa = 'hacked' WHERE id = @id", su);
                upd.Parameters.AddWithValue("id", Pg17TestFixture.EdgeRoleSystem);
                await upd.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
            Assert.Contains("AH_SYSTEM_ROLE_IMMUTABLE", ex.MessageText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task AUDIT_10_Zero_FOR_ALL_policies_outside_migration_maintenance_and_normalized_TRUE_allowlist()
    {
        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();

        await AssertPoliciesAsync(local, ["meta", "app_security", "core", "sync_ops", "backup_ops"], "p_migration_maintenance");
        await AssertPoliciesAsync(edge, ["edge_meta", "edge_security", "edge_identity", "edge_projection", "edge_staging"], "p_migration_maintenance");
    }

    private static async Task AssertPoliciesAsync(NpgsqlConnection conn, string[] schemas, string maintPolicyName)
    {
        // 1. ZERO polcmd = '*' (cmd = 'ALL') outside p_migration_maintenance
        await using (NpgsqlCommand allCmd = new("""
            SELECT n.nspname || '.' || c.relname || '.' || p.polname
            FROM pg_policy p
            JOIN pg_class c ON c.oid = p.polrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = ANY(@schemas)
              AND p.polcmd = '*'
              AND p.polname <> @maint;
            """, conn))
        {
            allCmd.Parameters.AddWithValue("schemas", schemas);
            allCmd.Parameters.AddWithValue("maint", maintPolicyName);
            List<string> bad = [];
            await using NpgsqlDataReader r = await allCmd.ExecuteReaderAsync();
            while (await r.ReadAsync())
            {
                bad.Add(r.GetString(0));
            }
            Assert.Empty(bad);
        }

        // 2. Structural normalized USING(true) / WITH CHECK(true) audit against explicit allowlist
        await using (NpgsqlCommand trueCmd = new("""
            SELECT schemaname, tablename, policyname, cmd, roles::text[],
                   COALESCE(qual, ''), COALESCE(with_check, '')
            FROM pg_policies
            WHERE schemaname = ANY(@schemas)
              AND policyname <> @maint
            ORDER BY schemaname, tablename, policyname;
            """, conn))
        {
            trueCmd.Parameters.AddWithValue("schemas", schemas);
            trueCmd.Parameters.AddWithValue("maint", maintPolicyName);
            List<string> unexpected = [];
            await using NpgsqlDataReader r = await trueCmd.ExecuteReaderAsync();
            while (await r.ReadAsync())
            {
                string qual = r.GetString(5).Trim();
                string wc = r.GetString(6).Trim();
                bool hasTrue = (qual.Length > 0 && AlwaysTrueExprRegex().IsMatch(qual))
                               || (wc.Length > 0 && AlwaysTrueExprRegex().IsMatch(wc));
                if (hasTrue)
                {
                    string[] roles = r.GetFieldValue<string[]>(4);
                    string key = $"{r.GetString(0)}.{r.GetString(1)}|{r.GetString(2)}|{string.Join(",", roles)}|{r.GetString(3)}";
                    if (!AuditedTruePolicyAllowlist.Contains(key))
                    {
                        unexpected.Add($"{key} (qual='{qual}', wc='{wc}')");
                    }
                }
            }
            Assert.Empty(unexpected);
        }
    }

    [Fact]
    public async Task AUDIT_11_Five_axis_PUBLIC_zero_privileges_and_sslinfo_pgcrypto_separated()
    {
        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();

        await AssertFiveAxisPublicZeroAsync(local, ["meta", "app_security", "core", "sync_ops", "backup_ops"], ["sync_ingress_definer"], ["app_security_definer"]);
        await AssertFiveAxisPublicZeroAsync(edge, ["edge_meta", "edge_security", "edge_identity", "edge_projection", "edge_staging"], ["edge_security_definer"], ["edge_security_definer", "edge_sync_definer"]);
    }

    private static async Task AssertFiveAxisPublicZeroAsync(
        NpgsqlConnection conn,
        string[] schemas,
        string[] sslinfoRoles,
        string[] pgcryptoRoles)
    {
        // Axis (a): pg_default_acl — zero PUBLIC default grants for project roles
        await using (NpgsqlCommand a = new("""
            SELECT count(*) FROM pg_default_acl da
            CROSS JOIN LATERAL pg_catalog.aclexplode(da.defaclacl) acl
            WHERE acl.grantee = 0
              AND da.defaclrole IN (SELECT oid FROM pg_roles WHERE rolname IN ('schema_migrator','edge_schema_migrator'));
            """, conn))
        {
            Assert.Equal(0L, Convert.ToInt64(await a.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Axis (b): acldefault — zero PUBLIC on schemas and tables
        await using (NpgsqlCommand b = new("""
            SELECT count(*) FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) acl
            WHERE c.relkind = 'r' AND n.nspname = ANY(@schemas) AND acl.grantee = 0;
            """, conn))
        {
            b.Parameters.AddWithValue("schemas", schemas);
            Assert.Equal(0L, Convert.ToInt64(await b.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Axis (c): Schema ownership & zero PUBLIC schema usage
        await using (NpgsqlCommand c = new("""
            SELECT count(*) FROM pg_namespace n
            CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) acl
            WHERE n.nspname = ANY(@schemas) AND acl.grantee = 0;
            """, conn))
        {
            c.Parameters.AddWithValue("schemas", schemas);
            Assert.Equal(0L, Convert.ToInt64(await c.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Axis (d): has_function_privilege('PUBLIC', ..., 'EXECUTE') = false for all project functions
        await using (NpgsqlCommand d = new("""
            SELECT count(*) FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = ANY(@schemas)
              AND has_function_privilege('public', p.oid, 'EXECUTE');
            """, conn))
        {
            d.Parameters.AddWithValue("schemas", schemas);
            Assert.Equal(0L, Convert.ToInt64(await d.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Axis (e): has_sequence_privilege('PUBLIC', ..., 'USAGE') = false for all project sequences
        await using (NpgsqlCommand e = new("""
            SELECT count(*) FROM (
                SELECT c.oid FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE c.relkind = 'S' AND n.nspname = ANY(@schemas)
                OFFSET 0
            ) seq
            WHERE has_sequence_privilege('public', seq.oid, 'USAGE');
            """, conn))
        {
            e.Parameters.AddWithValue("schemas", schemas);
            Assert.Equal(0L, Convert.ToInt64(await e.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Separate check: sslinfo & pgcrypto functions in extensions have 0 PUBLIC execute and explicit role grants
        await using (NpgsqlCommand extPub = new("""
            SELECT count(*) FROM pg_depend d
            JOIN pg_extension e ON e.oid = d.refobjid
            JOIN pg_proc p ON p.oid = d.objid
            WHERE d.deptype = 'e' AND e.extname IN ('sslinfo', 'pgcrypto')
              AND has_function_privilege('public', p.oid, 'EXECUTE');
            """, conn))
        {
            Assert.Equal(0L, Convert.ToInt64(await extPub.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        foreach (string r in sslinfoRoles)
        {
            await using NpgsqlCommand ok = new("SELECT has_function_privilege(@r, 'extensions.ssl_client_dn_field(text)', 'EXECUTE')", conn);
            ok.Parameters.AddWithValue("r", r);
            Assert.True((bool)(await ok.ExecuteScalarAsync())!);
        }
        foreach (string r in pgcryptoRoles)
        {
            await using NpgsqlCommand ok = new("SELECT has_function_privilege(@r, 'extensions.gen_random_bytes(integer)', 'EXECUTE')", conn);
            ok.Parameters.AddWithValue("r", r);
            Assert.True((bool)(await ok.ExecuteScalarAsync())!);
        }
    }

    [Fact]
    public async Task AUDIT_12_All_SECURITY_DEFINER_functions_have_safe_search_path_starting_pg_catalog_ending_pg_temp()
    {
        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();

        await AssertSecdefSearchPathAsync(local, ["meta", "app_security", "core", "sync_ops", "backup_ops"]);
        await AssertSecdefSearchPathAsync(edge, ["edge_meta", "edge_security", "edge_identity", "edge_projection", "edge_staging"]);
    }

    private static async Task AssertSecdefSearchPathAsync(NpgsqlConnection conn, string[] schemas)
    {
        await using NpgsqlCommand cmd = new("""
            SELECT n.nspname || '.' || p.proname, p.proconfig
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = ANY(@schemas) AND p.prosecdef = true;
            """, conn);
        cmd.Parameters.AddWithValue("schemas", schemas);

        int count = 0;
        await using NpgsqlDataReader r = await cmd.ExecuteReaderAsync();
        while (await r.ReadAsync())
        {
            count++;
            string name = r.GetString(0);
            Assert.False(r.IsDBNull(1), $"SECURITY DEFINER function {name} missing proconfig search_path");
            string[] cfg = r.GetFieldValue<string[]>(1);
            string? sp = cfg.FirstOrDefault(c => c.StartsWith("search_path=", StringComparison.Ordinal));
            Assert.NotNull(sp);
            string[] parts = sp!["search_path=".Length..].Split(',').Select(s => s.Trim()).Where(s => s.Length > 0).ToArray();
            Assert.True(parts.Length >= 2, $"Function {name} search_path too short: {sp}");
            Assert.Equal("pg_catalog", parts[0]);
            Assert.Equal("pg_temp", parts[^1]);
            Assert.DoesNotContain("public", parts, StringComparer.OrdinalIgnoreCase);
        }
        Assert.True(count > 0);
    }

    [Fact]
    public async Task AUDIT_13_Object_ownership_matrix_OWN_LOCAL_01_and_OWN_EDGE_01()
    {
        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();

        await AssertOwnershipAsync(local, ["meta", "app_security", "core", "sync_ops", "backup_ops"], "schema_migrator",
            ["app_security_definer", "sync_ingress_definer", "sync_governance_definer", "core_source_tx_definer"]);
        await AssertOwnershipAsync(edge, ["edge_meta", "edge_security", "edge_identity", "edge_projection", "edge_staging"], "edge_schema_migrator",
            ["edge_security_definer", "edge_sync_definer"]);
    }

    private static async Task AssertOwnershipAsync(NpgsqlConnection conn, string[] schemas, string migrator, string[] definers)
    {
        // Schemas owned strictly by migrator
        await using (NpgsqlCommand sCmd = new("""
            SELECT n.nspname || ':' || r.rolname FROM pg_namespace n
            JOIN pg_roles r ON r.oid = n.nspowner
            WHERE n.nspname = ANY(@schemas) AND r.rolname <> @mig;
            """, conn))
        {
            sCmd.Parameters.AddWithValue("schemas", schemas);
            sCmd.Parameters.AddWithValue("mig", migrator);
            Assert.Null(await sCmd.ExecuteScalarAsync());
        }

        // Tables, sequences, views, matviews owned strictly by migrator
        await using (NpgsqlCommand rCmd = new("""
            SELECT n.nspname || '.' || c.relname || ':' || r.rolname FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_roles r ON r.oid = c.relowner
            WHERE n.nspname = ANY(@schemas) AND c.relkind IN ('r','p','S','v','m') AND r.rolname <> @mig;
            """, conn))
        {
            rCmd.Parameters.AddWithValue("schemas", schemas);
            rCmd.Parameters.AddWithValue("mig", migrator);
            Assert.Null(await rCmd.ExecuteScalarAsync());
        }

        // SECURITY DEFINER functions owned strictly by NOLOGIN definers; INVOKER functions owned by migrator
        await using (NpgsqlCommand fCmd = new("""
            SELECT n.nspname || '.' || p.proname || ':' || r.rolname || ':' || p.prosecdef::text
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            JOIN pg_roles r ON r.oid = p.proowner
            WHERE n.nspname = ANY(@schemas)
              AND (
                  (p.prosecdef = true AND NOT (r.rolname = ANY(@defs)))
                  OR (p.prosecdef = false AND r.rolname <> @mig)
              );
            """, conn))
        {
            fCmd.Parameters.AddWithValue("schemas", schemas);
            fCmd.Parameters.AddWithValue("mig", migrator);
            fCmd.Parameters.AddWithValue("defs", definers);
            Assert.Null(await fCmd.ExecuteScalarAsync());
        }
    }

    private static async Task<long> CountTablesAsync(NpgsqlConnection conn, string[] schemas)
    {
        await using NpgsqlCommand cmd = new("SELECT count(*) FROM pg_tables WHERE schemaname = ANY(@schemas)", conn);
        cmd.Parameters.AddWithValue("schemas", schemas);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
    }

    private static async Task<long> CountForceRlsTablesAsync(NpgsqlConnection conn, string[] schemas)
    {
        await using NpgsqlCommand cmd = new("""
            SELECT count(*) FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind = 'r' AND n.nspname = ANY(@schemas)
              AND c.relrowsecurity AND c.relforcerowsecurity;
            """, conn);
        cmd.Parameters.AddWithValue("schemas", schemas);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
    }
}
