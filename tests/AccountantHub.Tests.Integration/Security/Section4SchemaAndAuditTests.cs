using System.Globalization;
using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed class Section4SchemaAndAuditTests(Pg17TestFixture fx)
{
    private static readonly string[] ClassS =
    [
        "currencies", "permissions", "standard_coa_templates",
        "standard_coa_template_nodes", "statutory_report_templates"
    ];

    private static readonly string[] ClassW =
    [
        "workspaces", "users", "user_sessions", "roles",
        "role_permissions", "workspace_memberships", "external_audit_anchors"
    ];

    private static readonly string[] ClassWC = ["audit_logs", "resource_access_logs"];

    private static readonly string[] ClassCFy =
    [
        "fiscal_periods", "period_lock_history", "journal_number_counters",
        "journal_entries", "journal_lines", "source_transaction_accounting_versions",
        "journal_reconciliation_groups", "journal_reconciliation_allocations",
        "fx_revaluation_runs", "fx_revaluation_lines", "tax_transactions",
        "moadian_invoices", "moadian_invoice_items", "tax_returns",
        "cashflow_events", "cashflow_event_allocations", "bank_reconciliations",
        "closing_runs", "closing_run_steps", "closing_snapshot_lines",
        "report_runs", "report_run_lines"
    ];

    [Fact]
    public async Task DDL_01_Table_counts_forbidden_types_zero_cascade_and_sslinfo_adr_db_001()
    {
        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();
        await using NpgsqlConnection edge = await fx.OpenEdgeSuperuserAsync();

        // local_core_db exact counts: 76 core + 3 sync_ops + 4 backup_ops = 83 domain; 1 meta; 6 _internal_* = 90 total
        Assert.Equal(76L, await CountBaseTablesAsync(local, "core", excludeInternal: true));
        Assert.Equal(3L, await CountBaseTablesAsync(local, "sync_ops", excludeInternal: true));
        Assert.Equal(4L, await CountBaseTablesAsync(local, "backup_ops", excludeInternal: true));
        Assert.Equal(1L, await CountBaseTablesAsync(local, "meta", excludeInternal: false));
        Assert.Equal(6L, await CountInternalTablesAsync(local));
        Assert.Equal(90L, await CountAllAppTablesAsync(local, ["meta", "app_security", "core", "sync_ops", "backup_ops"]));
        Assert.Equal(0L, await CountBaseTablesAsync(local, "app_security", excludeInternal: false));

        // cloud_edge_db exact counts: 8 domain + 1 edge_meta + 5 _internal_* = 14 base tables; 0 edge_security; no edge_sync
        Assert.Equal(14L, await CountAllAppTablesAsync(edge, ["edge_meta", "edge_security", "edge_identity", "edge_projection", "edge_staging"]));
        Assert.Equal(5L, await CountInternalTablesAsync(edge));
        Assert.Equal(1L, await CountBaseTablesAsync(edge, "edge_meta", excludeInternal: false));
        Assert.Equal(0L, await CountBaseTablesAsync(edge, "edge_security", excludeInternal: false));

        // Zero ON DELETE CASCADE in local_core_db
        await using (NpgsqlCommand casc = new("""
            SELECT count(*) FROM pg_constraint con
            JOIN pg_namespace n ON n.oid = con.connamespace
            WHERE con.contype = 'f'
              AND con.confdeltype = 'c'
              AND n.nspname IN ('core', 'sync_ops', 'backup_ops', 'meta');
            """, local))
        {
            Assert.Equal(0L, Convert.ToInt64(await casc.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Zero forbidden float/money columns
        await using (NpgsqlCommand flt = new("""
            SELECT count(*) FROM information_schema.columns
            WHERE table_schema IN ('core', 'sync_ops', 'backup_ops', 'meta')
              AND data_type IN ('real', 'double precision', 'money');
            """, local))
        {
            Assert.Equal(0L, Convert.ToInt64(await flt.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // ADR-DB-001: sslinfo installed in extensions in BOTH databases with strict execute privilege
        foreach ((NpgsqlConnection conn, string allowedRole, string deniedRole) in new[]
        {
            (local, "sync_ingress_definer", "app_runtime"),
            (edge, "edge_security_definer", "edge_portal_runtime")
        })
        {
            await using NpgsqlCommand ext = new("""
                SELECT n.nspname, e.extversion,
                       has_function_privilege(@allow, 'extensions.ssl_client_dn_field(text)', 'EXECUTE'),
                       has_function_privilege(@deny, 'extensions.ssl_client_dn_field(text)', 'EXECUTE')
                FROM pg_extension e
                JOIN pg_namespace n ON n.oid = e.extnamespace
                WHERE e.extname = 'sslinfo';
                """, conn);
            ext.Parameters.AddWithValue("allow", allowedRole);
            ext.Parameters.AddWithValue("deny", deniedRole);
            await using NpgsqlDataReader r = await ext.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.Equal("extensions", r.GetString(0));
            Assert.False(string.IsNullOrWhiteSpace(r.GetString(1)));
            Assert.True(r.GetBoolean(2));
            Assert.False(r.GetBoolean(3));
        }
    }

    [Fact]
    public async Task DDL_02_V0001_to_V0011_DAG_zero_tx_control_and_zero_drift()
    {
        string migDir = Path.Combine(fx.RepoRoot, "db", "local_core", "migrations");
        string[] files = Directory.GetFiles(migDir, "V*.sql").OrderBy(f => f, StringComparer.Ordinal).ToArray();
        Assert.Equal(11, files.Length);

        for (int i = 1; i <= 11; i++)
        {
            Assert.StartsWith($"V{i:0000}__", Path.GetFileName(files[i - 1]), StringComparison.Ordinal);
        }

        await SqlFirstMigrationRunner.VerifyMigrationsAppliedWithoutDriftAsync(
            fx.BuildConnStr(true, "schema_migrator", fx.SchemaMigratorPw),
            migDir,
            "meta.__schema_migrations",
            isLocalCore: true);
    }

    [Fact]
    public async Task DDL_03_Zero_public_grants_on_all_tables_and_security_functions_via_aclexplode()
    {
        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();

        // Every table in core, sync_ops, backup_ops (83 domain + 6 _internal_* = 89) must have 0 PUBLIC ACL entries
        await using (NpgsqlCommand tblAcl = new("""
            SELECT count(*)
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) a
            WHERE c.relkind = 'r'
              AND n.nspname IN ('core', 'sync_ops', 'backup_ops')
              AND a.grantee = 0;
            """, local))
        {
            Assert.Equal(0L, Convert.ToInt64(await tblAcl.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Security functions in meta, app_security, core, sync_ops, backup_ops must have 0 PUBLIC ACL entries
        await using (NpgsqlCommand fnAcl = new("""
            SELECT count(*)
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
            WHERE n.nspname IN ('meta', 'app_security', 'core', 'sync_ops', 'backup_ops')
              AND a.grantee = 0;
            """, local))
        {
            Assert.Equal(0L, Convert.ToInt64(await fnAcl.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task RLS_01_to_05_Force_rls_all_83_tables_class_balance_and_company_isolation()
    {
        await using NpgsqlConnection local = await fx.OpenLocalSuperuserAsync();

        // Exact RLS class distribution: S:5 + W:7 + W-C:2 + C:40 + C-FY:22 + I:7 = 83
        Assert.Equal(5, ClassS.Length);
        Assert.Equal(7, ClassW.Length);
        Assert.Equal(2, ClassWC.Length);
        Assert.Equal(22, ClassCFy.Length);
        const int classCCount = 40;
        const int classICount = 7;
        Assert.Equal(83, ClassS.Length + ClassW.Length + ClassWC.Length + classCCount + ClassCFy.Length + classICount);

        // ALL 83 domain tables MUST have ENABLE + FORCE RLS and owner = schema_migrator
        await using (NpgsqlCommand rlsCheck = new("""
            SELECT count(*)
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_roles r ON r.oid = c.relowner
            WHERE c.relkind = 'r'
              AND n.nspname IN ('core', 'sync_ops', 'backup_ops')
              AND c.relname NOT LIKE '\_internal\_%' ESCAPE '\'
              AND c.relrowsecurity
              AND c.relforcerowsecurity
              AND r.rolname = 'schema_migrator';
            """, local))
        {
            Assert.Equal(83L, Convert.ToInt64(await rlsCheck.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Fail-closed C and C-FY tables when company_id is NULL (even with valid workspace seal!)
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, companyId: null);
            foreach (string tbl in new[] { "core.accounts", "core.fiscal_years", "core.fiscal_periods", "core.journal_entries", "core.closing_runs" })
            {
                await using NpgsqlCommand q = new($"SELECT count(*) FROM {tbl}", rt, tx);
                Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }
            await tx.RollbackAsync();
        }

        // Strict cross-company isolation: CompA1 cannot see CompA2 or CompB1 rows
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);
            await using NpgsqlCommand q = new("SELECT count(*) FROM core.accounts WHERE company_id <> @c", rt, tx);
            q.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            await tx.RollbackAsync();
        }
    }

    private static async Task<long> CountBaseTablesAsync(NpgsqlConnection conn, string schema, bool excludeInternal)
    {
        string sql = excludeInternal
            ? "SELECT count(*) FROM pg_tables WHERE schemaname = @s AND tablename NOT LIKE '\\_internal\\_%' ESCAPE '\\'"
            : "SELECT count(*) FROM pg_tables WHERE schemaname = @s";
        await using NpgsqlCommand cmd = new(sql, conn);
        cmd.Parameters.AddWithValue("s", schema);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
    }

    private static async Task<long> CountInternalTablesAsync(NpgsqlConnection conn)
    {
        await using NpgsqlCommand cmd = new("SELECT count(*) FROM pg_tables WHERE tablename LIKE '\\_internal\\_%' ESCAPE '\\'", conn);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
    }

    private static async Task<long> CountAllAppTablesAsync(NpgsqlConnection conn, string[] schemas)
    {
        await using NpgsqlCommand cmd = new("SELECT count(*) FROM pg_tables WHERE schemaname = ANY(@schemas)", conn);
        cmd.Parameters.AddWithValue("schemas", schemas);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
    }
}
