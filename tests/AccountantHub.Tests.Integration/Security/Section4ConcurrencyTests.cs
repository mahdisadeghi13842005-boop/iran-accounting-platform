using System.Globalization;
using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed class Section4ConcurrencyTests(Pg17TestFixture fx)
{
    [Fact]
    public async Task P05_CONC_01_Two_tx_version_insert_no_40P01_and_no_partial_version()
    {
        Guid entityId = Guid.NewGuid();
        Task<PostgresException?> RunAsync(Guid vid) => Task.Run(async () =>
        {
            try
            {
                await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
                await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
                await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);
                await AcquireSourceLockAsync(rt, tx, Pg17TestFixture.CompA1, "JOURNAL_ENTRY", entityId);
                await using NpgsqlCommand cmd = new(
                    "SELECT core.gateway_upsert_source_tx_version(@id, @c, @fy, 'JOURNAL_ENTRY', @eid, 1, NULL, '{\"v\":1}')", rt, tx);
                cmd.Parameters.AddWithValue("id", vid);
                cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                cmd.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                cmd.Parameters.AddWithValue("eid", entityId);
                await cmd.ExecuteNonQueryAsync();
                await tx.CommitAsync();
                return null;
            }
            catch (PostgresException ex)
            {
                return ex;
            }
        });

        PostgresException?[] res = await Task.WhenAll(RunAsync(Guid.NewGuid()), RunAsync(Guid.NewGuid()));
        Assert.Equal(1, res.Count(r => r is null));
        PostgresException? loser = res.Single(r => r is not null);
        Assert.NotEqual("40P01", loser!.SqlState);
        Assert.Equal("23505", loser.SqlState);
    }

    [Fact]
    public async Task P05_CONC_02_Two_tx_journal_entry_posting_serialized_cleanly()
    {
        Guid jeId = Guid.NewGuid();
        await using (NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw))
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);
            await AcquireSourceLockAsync(rt, tx, Pg17TestFixture.CompA1, "JOURNAL_ENTRY", jeId);
            await using NpgsqlCommand ins = new("""
                SELECT core.gateway_insert_journal_entry(@je, @c, @fy, @fp, 5001, '2025-07-01', 'conc je', 'DRAFT', 'REGULAR', NULL, 200, 200);
                SELECT core.gateway_insert_journal_line(@l1, @c, @fy, @je, 1, @cash, 200, 0);
                SELECT core.gateway_insert_journal_line(@l2, @c, @fy, @je, 2, @inc, 0, 200);
                """, rt, tx);
            ins.Parameters.AddWithValue("je", jeId);
            ins.Parameters.AddWithValue("l1", Guid.NewGuid());
            ins.Parameters.AddWithValue("l2", Guid.NewGuid());
            ins.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            ins.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            ins.Parameters.AddWithValue("fp", Pg17TestFixture.FpA1_1404_01);
            ins.Parameters.AddWithValue("cash", Pg17TestFixture.AccMoeinA1Cash);
            ins.Parameters.AddWithValue("inc", Pg17TestFixture.AccMoeinA1Rev);
            await ins.ExecuteNonQueryAsync();
            await tx.CommitAsync();
        }

        Task<PostgresException?> PostAsync() => Task.Run(async () =>
        {
            try
            {
                await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
                await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
                await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);
                await AcquireSourceLockAsync(rt, tx, Pg17TestFixture.CompA1, "JOURNAL_ENTRY", jeId);
                await using NpgsqlCommand upd = new("SELECT core.gateway_update_journal_entry_status(@c, @je, 'POSTED')", rt, tx);
                upd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                upd.Parameters.AddWithValue("je", jeId);
                await upd.ExecuteNonQueryAsync();
                await tx.CommitAsync();
                return null;
            }
            catch (PostgresException ex)
            {
                return ex;
            }
        });

        PostgresException?[] res = await Task.WhenAll(PostAsync(), PostAsync());
        Assert.Equal(1, res.Count(r => r is null));
        Assert.Contains("AH_POSTED_ENTRY_IMMUTABLE", res.Single(r => r is not null)!.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task P05_CONC_03a_Concurrent_multi_source_lock_ordering_no_deadlock()
    {
        Task[] tasks = Enumerable.Range(0, 2).Select(idx => Task.Run(async () =>
        {
            int[,] keys = idx == 0 ? new[,] { { 4303, 100 }, { 4303, 50 } } : new[,] { { 4303, 50 }, { 4303, 100 } };
            await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
            await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);
            await using NpgsqlCommand lk = new("SELECT app_security.acquire_and_seal_source_tx_lock(@k)", rt, tx);
            lk.Parameters.AddWithValue("k", keys);
            await lk.ExecuteNonQueryAsync();
            await Task.Delay(50);
            await tx.CommitAsync();
        })).ToArray();

        await Task.WhenAll(tasks);
    }

    [Fact]
    public async Task P05_CONC_03b_Concurrent_closing_run_status_transition_consistent()
    {
        Guid fy = Guid.NewGuid();
        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        await using (NpgsqlCommand insFy = new("""
            INSERT INTO core.fiscal_years(id, workspace_id, company_id, code, title, start_date, end_date, status)
            VALUES (@fy, @ws, @c, 'FY-P05C3B', 'سال مالی P05C3B', '2029-03-21', '2030-03-20', 'OPEN');
            """, su))
        {
            insFy.Parameters.AddWithValue("fy", fy);
            insFy.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            insFy.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            await insFy.ExecuteNonQueryAsync();
        }

        Task<PostgresException?> CreateRunAsync() => Task.Run(async () =>
        {
            try
            {
                Guid rid = Guid.NewGuid();
                await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
                await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
                await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);
                await AcquireSourceLockAsync(rt, tx, Pg17TestFixture.CompA1, "CLOSING_RUN", rid);
                await using NpgsqlCommand cmd = new(
                    "SELECT core.gateway_insert_closing_run(@id, @c, @fy, 1, NULL, NULL, 'DRAFT')", rt, tx);
                cmd.Parameters.AddWithValue("id", rid);
                cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                cmd.Parameters.AddWithValue("fy", fy);
                await cmd.ExecuteNonQueryAsync();
                await tx.CommitAsync();
                return null;
            }
            catch (PostgresException ex)
            {
                return ex;
            }
        });

        PostgresException?[] res = await Task.WhenAll(CreateRunAsync(), CreateRunAsync());
        Assert.Equal(1, res.Count(r => r is null));
        PostgresException? loser = res.Single(r => r is not null);
        Assert.NotEqual("40P01", loser!.SqlState);
        Assert.Equal("23505", loser.SqlState);
    }

    [Fact]
    public async Task P05_CONC_04_Direct_dml_on_12_p05_tables_denied_42501_for_runtime()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);

        string[] tables =
        [
            "core.journal_entries", "core.journal_lines",
            "core.fx_revaluation_runs", "core.fx_revaluation_lines",
            "core.tax_transactions", "core.moadian_invoices",
            "core.cashflow_events", "core.cashflow_event_allocations",
            "core.bank_reconciliations", "core.closing_runs",
            "core.closing_snapshot_lines", "core.source_transaction_accounting_versions"
        ];
        Assert.Equal(12, tables.Length);

        foreach (string tbl in tables)
        {
            await tx.SaveAsync("sp_p05");
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand del = new($"DELETE FROM {tbl} WHERE false", rt, tx);
                await del.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
            await tx.RollbackAsync("sp_p05");
        }
    }

    [Fact]
    public async Task P05_CONC_05_Preexisting_locks_all_8_modes_rejected_55P03_and_savepoint_behavior()
    {
        string[] lockStatements =
        [
            "SELECT id FROM core.accounts WHERE company_id = @c LIMIT 1 FOR KEY SHARE",
            "SELECT id FROM core.accounts WHERE company_id = @c LIMIT 1 FOR SHARE",
            "SELECT id FROM core.accounts WHERE company_id = @c LIMIT 1 FOR NO KEY UPDATE",
            "SELECT id FROM core.accounts WHERE company_id = @c LIMIT 1 FOR UPDATE",
            "INSERT INTO core.staging_items(id, workspace_id, company_id, payload_summary) VALUES (gen_random_uuid(), @ws, @c, 'lk')",
            "UPDATE core.accounts SET title = title WHERE id = @acc",
            "DELETE FROM core.staging_items WHERE false",
            "LOCK TABLE core.staging_items IN SHARE MODE"
        ];
        Assert.Equal(8, lockStatements.Length);

        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        foreach (string stmt in lockStatements)
        {
            await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);

            await using (NpgsqlCommand pre = new(stmt, rt, tx))
            {
                pre.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                pre.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                pre.Parameters.AddWithValue("acc", Pg17TestFixture.AccMoeinA1Cash);
                await pre.ExecuteNonQueryAsync();
            }

            await tx.SaveAsync("sp_pre");
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand lk = new("SELECT app_security.acquire_and_seal_source_tx_lock(ARRAY[[4303, 777]])", rt, tx);
                await lk.ExecuteNonQueryAsync();
            });
            Assert.Equal("55P03", ex.SqlState);
            Assert.Contains("AH_PREEXISTING_LOCK_VIOLATION", ex.MessageText, StringComparison.Ordinal);

            await tx.RollbackAsync("sp_pre");
            // Assert ZERO advisory locks in classid 4303 were acquired
            await using (NpgsqlCommand chk = new("SELECT count(*) FROM pg_locks WHERE pid = pg_backend_pid() AND locktype = 'advisory' AND classid = 4303", rt, tx))
            {
                Assert.Equal(0L, Convert.ToInt64(await chk.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }
            await tx.RollbackAsync();
        }

        // Two-state SAVEPOINT test verifying ah_sl.* GUC and pg_locks 4303 before and after ROLLBACK TO SAVEPOINT
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);
            await tx.SaveAsync("sp_lock");

            await using (NpgsqlCommand lk = new("SELECT app_security.acquire_and_seal_source_tx_lock(ARRAY[[4303, 888]])", rt, tx))
            {
                await lk.ExecuteNonQueryAsync();
            }

            await using (NpgsqlCommand beforeMac = new("SELECT COALESCE(current_setting('ah_sl.mac', true), '')", rt, tx))
            {
                Assert.NotEmpty(Convert.ToString(await beforeMac.ExecuteScalarAsync(), CultureInfo.InvariantCulture)!);
            }

            await tx.RollbackAsync("sp_lock");

            // After ROLLBACK TO SAVEPOINT: ah_sl.mac GUC is rolled back, so verify_source_tx_lock_seal MUST return false (Fail-Closed!)
            await using (NpgsqlCommand afterMac = new("SELECT COALESCE(current_setting('ah_sl.mac', true), '')", rt, tx))
            {
                Assert.Equal(string.Empty, Convert.ToString(await afterMac.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }
            await using (NpgsqlCommand verAfter = new("SELECT app_security.verify_source_tx_lock_seal(4303, 888)", rt, tx))
            {
                Assert.False((bool)(await verAfter.ExecuteScalarAsync())!);
            }
            await tx.RollbackAsync();
        }
    }

    [Fact]
    public async Task P05_CONC_06_Multi_source_ordering_subset_reentry_new_key_rejected_and_spoof_denied()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);

        // Seal [100, 50] -> sorted internally without deadlock
        await using (NpgsqlCommand lk = new("SELECT app_security.acquire_and_seal_source_tx_lock(ARRAY[[4303, 100], [4303, 50]])", rt, tx))
        {
            await lk.ExecuteNonQueryAsync();
        }

        // Idempotent subset re-entry [50] succeeds
        await using (NpgsqlCommand re = new("SELECT app_security.acquire_and_seal_source_tx_lock(ARRAY[[4303, 50]])", rt, tx))
        {
            await re.ExecuteNonQueryAsync();
        }

        // New key [150] after seal MUST be rejected with 55P03 AH_SOURCE_TX_LOCK_SET_ALREADY_SEALED
        PostgresException newKeyEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand bad = new("SELECT app_security.acquire_and_seal_source_tx_lock(ARRAY[[4303, 150]])", rt, tx);
            await bad.ExecuteNonQueryAsync();
        });
        Assert.Equal("55P03", newKeyEx.SqlState);
        Assert.Contains("AH_SOURCE_TX_LOCK_SET_ALREADY_SEALED", newKeyEx.MessageText, StringComparison.Ordinal);
        await tx.RollbackAsync();

        // Spoofed GUC ah_sl.* MUST fail verify_source_tx_lock_seal
        await using (NpgsqlTransaction tx2 = await rt.BeginTransactionAsync())
        {
            await using (NpgsqlCommand spoof = new("SELECT set_config('ah_sl.keys', '4303:999', true), set_config('ah_sl.mac', repeat('ff', 32), true)", rt, tx2))
            {
                await spoof.ExecuteNonQueryAsync();
            }
            await using (NpgsqlCommand ver = new("SELECT app_security.verify_source_tx_lock_seal(4303, 999)", rt, tx2))
            {
                Assert.False((bool)(await ver.ExecuteScalarAsync())!);
            }
            await tx2.RollbackAsync();
        }
    }

    [Fact]
    public async Task P05_AUDIT_07_Adr_db_002_core_source_tx_definer_and_closing_snapshot_immutability()
    {
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();

        // core_source_tx_definer: NOBYPASSRLS, NOLOGIN, 0 pg_auth_members, 0 access to _internal_*
        await using (NpgsqlCommand role = new("""
            SELECT rolsuper, rolbypassrls, rolcanlogin,
                   (SELECT count(*) FROM pg_auth_members am WHERE am.member = r.oid) AS mem_cnt
            FROM pg_roles r WHERE r.rolname = 'core_source_tx_definer';
            """, su))
        {
            await using NpgsqlDataReader r = await role.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.False(r.GetBoolean(0));
            Assert.False(r.GetBoolean(1));
            Assert.False(r.GetBoolean(2));
            Assert.Equal(0L, r.GetInt64(3));
        }

        // Reject Company B write via core_source_tx_definer gateway while scoped to Company A1
        await using (NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw))
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand gw = new(
                    "SELECT core.gateway_upsert_source_tx_version(@id, @cB, @fy, 'JOURNAL_ENTRY', @eid, 1, NULL, '{}')", rt, tx);
                gw.Parameters.AddWithValue("id", Guid.NewGuid());
                gw.Parameters.AddWithValue("cB", Pg17TestFixture.CompB1);
                gw.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                gw.Parameters.AddWithValue("eid", Guid.NewGuid());
                await gw.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
            await tx.RollbackAsync();
        }

        // #71 closing_snapshot_lines ownership & immutability audit
        await using (NpgsqlCommand csl = new("""
            SELECT tableowner,
                   has_table_privilege('app_runtime', 'core.closing_snapshot_lines', 'UPDATE'),
                   has_table_privilege('app_runtime', 'core.closing_snapshot_lines', 'DELETE'),
                   has_table_privilege('app_runtime', 'core.closing_snapshot_lines', 'TRUNCATE'),
                   has_table_privilege('core_source_tx_definer', 'core.closing_snapshot_lines', 'UPDATE'),
                   has_table_privilege('core_source_tx_definer', 'core.closing_snapshot_lines', 'DELETE'),
                   has_table_privilege('core_source_tx_definer', 'core.closing_snapshot_lines', 'TRUNCATE')
            FROM pg_tables WHERE schemaname = 'core' AND tablename = 'closing_snapshot_lines';
            """, su))
        {
            await using NpgsqlDataReader r = await csl.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.Equal("schema_migrator", r.GetString(0));
            for (int i = 1; i <= 6; i++)
            {
                Assert.False(r.GetBoolean(i));
            }
        }

        // TRUNCATE closing_snapshot_lines raises P0001 AH_CLOSING_SNAPSHOT_IMMUTABLE even for schema_migrator!
        await using (NpgsqlConnection mig = await fx.OpenLocalAsync("schema_migrator", fx.SchemaMigratorPw))
        await using (NpgsqlTransaction tx = await mig.BeginTransactionAsync())
        {
            await using (NpgsqlCommand on = new("SELECT set_config('app.migration_mode', 'ON', true)", mig, tx))
            {
                await on.ExecuteNonQueryAsync();
            }

            // 0 rows affected on UPDATE/DELETE under RLS (no UPDATE/DELETE policy for schema_migrator)
            await using (NpgsqlCommand upd = new("UPDATE core.closing_snapshot_lines SET debit_balance = 0", mig, tx))
            {
                Assert.Equal(0, await upd.ExecuteNonQueryAsync());
            }

            PostgresException trEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand tr = new("TRUNCATE TABLE core.closing_snapshot_lines", mig, tx);
                await tr.ExecuteNonQueryAsync();
            });
            Assert.Equal("P0001", trEx.SqlState);
            Assert.Contains("AH_CLOSING_SNAPSHOT_IMMUTABLE", trEx.MessageText, StringComparison.Ordinal);
            await tx.RollbackAsync();
        }
    }

    private static async Task AcquireSourceLockAsync(NpgsqlConnection conn, NpgsqlTransaction tx, Guid companyId, string domain, Guid entityId)
    {
        await using NpgsqlCommand cmd = new("SELECT app_security.acquire_and_seal_source_tx_lock(ARRAY[core.source_tx_lock_keys(@c, @d, @e)])", conn, tx);
        cmd.Parameters.AddWithValue("c", companyId);
        cmd.Parameters.AddWithValue("d", domain);
        cmd.Parameters.AddWithValue("e", entityId);
        await cmd.ExecuteNonQueryAsync();
    }
}
