using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed class BackupTests(Pg17TestFixture fx)
{
    [Fact]
    public async Task B_01_LocalCore_and_CloudEdge_backup_db_executes_real_backup_functions()
    {
        await VerifyBackupFunctionsAsync(true, "backup_db", fx.BackupDbPw, "rp_local_test");
        await VerifyBackupFunctionsAsync(false, "edge_backup_db", fx.EdgeBackupDbPw, "rp_edge_test");
    }

    [Fact]
    public async Task B_02_Backup_roles_inherit_pg_read_all_stats_without_set_or_admin_option()
    {
        await VerifyStatsMembershipAsync(true, "backup_db", fx.BackupDbPw, ["pg_read_all_settings", "pg_read_all_stats"]);
        await VerifyStatsMembershipAsync(false, "edge_backup_db", fx.EdgeBackupDbPw, ["pg_read_all_settings", "pg_read_all_stats"]);

        // SQL-DRIFT-06E2: Verify exact EXECUTE signatures granted to backup_db (no superuser, no pg_checkpoint)
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        await using (NpgsqlCommand fn = new("""
            SELECT has_function_privilege('backup_db', 'pg_catalog.pg_current_wal_lsn()', 'EXECUTE'),
                   has_function_privilege('backup_db', 'pg_catalog.pg_control_checkpoint()', 'EXECUTE');
            """, su))
        {
            await using NpgsqlDataReader r = await fn.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.True(r.GetBoolean(0));
            Assert.True(r.GetBoolean(1));
        }
    }

    [Fact]
    public async Task B_03_Backup_roles_denied_42501_on_all_90_localcore_and_all_14_edge_tables()
    {
        // Dynamic sweep of ALL 90 LocalCore tables (SQL-DRIFT-06E2)
        List<string> localTables = [];
        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        await using (NpgsqlCommand q = new("""
            SELECT schemaname || '.' || tablename FROM pg_tables
            WHERE schemaname IN ('meta', 'app_security', 'core', 'sync_ops', 'backup_ops')
            ORDER BY schemaname, tablename;
            """, su))
        await using (NpgsqlDataReader r = await q.ExecuteReaderAsync())
        {
            while (await r.ReadAsync())
            {
                localTables.Add(r.GetString(0));
            }
        }
        Assert.Equal(90, localTables.Count);

        await using (NpgsqlConnection local = await fx.OpenLocalAsync("backup_db", fx.BackupDbPw))
        {
            foreach (string tbl in localTables)
            {
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand cmd = new($"SELECT count(*) FROM {tbl}", local);
                    await cmd.ExecuteScalarAsync();
                });
                Assert.Equal("42501", ex.SqlState);
            }
        }

        // Dynamic sweep of ALL 14 CloudEdge tables
        List<string> edgeTables = [];
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        await using (NpgsqlCommand q = new("""
            SELECT schemaname || '.' || tablename FROM pg_tables
            WHERE schemaname IN ('edge_meta', 'edge_security', 'edge_identity', 'edge_projection', 'edge_staging')
            ORDER BY schemaname, tablename;
            """, su))
        await using (NpgsqlDataReader r = await q.ExecuteReaderAsync())
        {
            while (await r.ReadAsync())
            {
                edgeTables.Add(r.GetString(0));
            }
        }
        Assert.Equal(14, edgeTables.Count);

        await using (NpgsqlConnection edge = await fx.OpenEdgeAsync("edge_backup_db", fx.EdgeBackupDbPw))
        {
            foreach (string tbl in edgeTables)
            {
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand cmd = new($"SELECT count(*) FROM {tbl}", edge);
                    await cmd.ExecuteScalarAsync();
                });
                Assert.Equal("42501", ex.SqlState);
            }
        }
    }

    private async Task VerifyBackupFunctionsAsync(bool isLocal, string role, string pw, string restorePointName)
    {
        await using NpgsqlConnection conn = isLocal ? await fx.OpenLocalAsync(role, pw) : await fx.OpenEdgeAsync(role, pw);

        await using (NpgsqlCommand rp = new("SELECT pg_create_restore_point(@n)", conn))
        {
            rp.Parameters.AddWithValue("n", restorePointName);
            Assert.NotNull(await rp.ExecuteScalarAsync());
        }

        await using (NpgsqlCommand sw = new("SELECT pg_switch_wal()", conn))
        {
            Assert.NotNull(await sw.ExecuteScalarAsync());
        }

        await using (NpgsqlCommand start = new("SELECT pg_backup_start('wp43-test', true)", conn))
        {
            Assert.NotNull(await start.ExecuteScalarAsync());
        }

        await using (NpgsqlCommand stop = new("SELECT labelfile FROM pg_backup_stop(false)", conn))
        {
            string? label = Convert.ToString(await stop.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
            Assert.NotNull(label);
            Assert.Contains("wp43-test", label, StringComparison.Ordinal);
        }
    }

    private async Task VerifyStatsMembershipAsync(bool isLocal, string role, string pw, string[] expectedRoles)
    {
        await using NpgsqlConnection su = isLocal ? await fx.OpenLocalSuperuserAsync() : await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand meta = new("""
            SELECT g.rolname, am.inherit_option, am.set_option, am.admin_option
            FROM pg_auth_members am
            JOIN pg_roles r ON r.oid = am.member
            JOIN pg_roles g ON g.oid = am.roleid
            WHERE r.rolname = @r
            ORDER BY g.rolname;
            """, su))
        {
            meta.Parameters.AddWithValue("r", role);
            List<string> actual = [];
            await using NpgsqlDataReader reader = await meta.ExecuteReaderAsync();
            while (await reader.ReadAsync())
            {
                actual.Add(reader.GetString(0));
                Assert.True(reader.GetBoolean(1));
                Assert.False(reader.GetBoolean(2));
                Assert.False(reader.GetBoolean(3));
            }
            Assert.Equal(expectedRoles, actual);
        }

        await using NpgsqlConnection bkp = isLocal ? await fx.OpenLocalAsync(role, pw) : await fx.OpenEdgeAsync(role, pw);
        await using (NpgsqlCommand arch = new("SELECT count(*) FROM pg_stat_archiver", bkp))
        {
            Assert.True(Convert.ToInt64(await arch.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture) >= 1L);
        }

        foreach (string granted in expectedRoles)
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand sr = new($"SET ROLE {granted}", bkp);
                await sr.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
        }
    }
}
