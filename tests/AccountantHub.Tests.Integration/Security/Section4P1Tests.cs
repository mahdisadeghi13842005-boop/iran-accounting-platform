using System.Globalization;
using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed class Section4P1Tests(Pg17TestFixture fx)
{
    private static readonly string[] All22CFyTables =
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
    public async Task P1_01_Fx_revaluation_lines_currency_decimal_places_cfk()
    {
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        Guid runId = Guid.NewGuid();
        await using (NpgsqlTransaction tx = await su.BeginTransactionAsync())
        {
            await AcquireLockAsync(su, tx, Pg17TestFixture.CompA1, "FX_REVALUATION", runId);
            await using (NpgsqlCommand run = new("""
                INSERT INTO core.fx_revaluation_runs(id, workspace_id, company_id, fiscal_year_id, run_date, status)
                VALUES (@id, @ws, @c, @fy, '2025-12-20', 'DRAFT');
                """, su, tx))
            {
                run.Parameters.AddWithValue("id", runId);
                run.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                run.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                run.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                await run.ExecuteNonQueryAsync();
            }

            // Valid USD decimal_places = 2 succeeds
            await using (NpgsqlCommand ok = new("""
                INSERT INTO core.fx_revaluation_lines(id, workspace_id, company_id, fiscal_year_id, revaluation_run_id, account_id, currency_code, currency_decimal_places, foreign_balance, closing_rate, gain_loss_base_amount)
                VALUES (@id, @ws, @c, @fy, @run, @acc, 'USD', 2, 100, 600000, 50000);
                """, su, tx))
            {
                ok.Parameters.AddWithValue("id", Guid.NewGuid());
                ok.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                ok.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                ok.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                ok.Parameters.AddWithValue("run", runId);
                ok.Parameters.AddWithValue("acc", Pg17TestFixture.AccMoeinA1Cash);
                await ok.ExecuteNonQueryAsync();
            }
            await tx.CommitAsync();
        }

        // Wrong decimal_places for USD (0 instead of 2) rejected with 23503 CFK
        PostgresException bad = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlTransaction tx = await su.BeginTransactionAsync();
            await AcquireLockAsync(su, tx, Pg17TestFixture.CompA1, "FX_REVALUATION", runId);
            await using NpgsqlCommand cmd = new("""
                INSERT INTO core.fx_revaluation_lines(id, workspace_id, company_id, fiscal_year_id, revaluation_run_id, account_id, currency_code, currency_decimal_places, foreign_balance, closing_rate, gain_loss_base_amount)
                VALUES (@id, @ws, @c, @fy, @run, @acc, 'USD', 0, 100, 600000, 50000);
                """, su, tx);
            cmd.Parameters.AddWithValue("id", Guid.NewGuid());
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            cmd.Parameters.AddWithValue("run", runId);
            cmd.Parameters.AddWithValue("acc", Pg17TestFixture.AccMoeinA1Cash);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("23503", bad.SqlState);
    }

    [Fact]
    public async Task P1_02_All_22_C_FY_tables_have_direct_fiscal_years_cfk()
    {
        Assert.Equal(22, All22CFyTables.Length);
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();

        foreach (string tbl in All22CFyTables)
        {
            await using NpgsqlCommand cmd = new("""
                SELECT count(*)
                FROM pg_constraint con
                JOIN pg_class c ON c.oid = con.conrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_class rc ON rc.oid = con.confrelid
                WHERE con.contype = 'f'
                  AND n.nspname = 'core'
                  AND c.relname = @t
                  AND rc.relname = 'fiscal_years'
                  AND pg_catalog.array_length(con.conkey, 1) = 2;
                """, su);
            cmd.Parameters.AddWithValue("t", tbl);
            Assert.True(Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture) >= 1L,
                $"Missing direct CFK(company_id, fiscal_year_id) -> fiscal_years on core.{tbl}");
        }
    }

    [Fact]
    public async Task P1_03_Closing_runs_supersede_reopen_run_seq_2_and_concurrent_23505()
    {
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        Guid fy = Guid.NewGuid();
        Guid run1 = Guid.NewGuid();
        Guid run2 = Guid.NewGuid();

        await using (NpgsqlTransaction tx = await su.BeginTransactionAsync())
        {
            await AcquireLockAsync(su, tx, Pg17TestFixture.CompA1, "CLOSING_RUN", run1);
            await using (NpgsqlCommand seed = new("""
                INSERT INTO core.fiscal_years(id, workspace_id, company_id, code, title, start_date, end_date, status)
                VALUES (@fy, @ws, @c, 'FY1406-P13', 'سال مالی ۱۴۰۶', '2027-03-21', '2028-03-20', 'OPEN');
                INSERT INTO core.closing_runs(id, workspace_id, company_id, fiscal_year_id, run_seq, status)
                VALUES (@r1, @ws, @c, @fy, 1, 'FINALIZED');
                """, su, tx))
            {
                seed.Parameters.AddWithValue("fy", fy);
                seed.Parameters.AddWithValue("r1", run1);
                seed.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                seed.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                await seed.ExecuteNonQueryAsync();
            }
            await tx.CommitAsync();
        }

        // Second FINALIZED run on same FY rejected by uq_cr_single_finalized (23505)
        PostgresException dupFin = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlTransaction tx = await su.BeginTransactionAsync();
            await AcquireLockAsync(su, tx, Pg17TestFixture.CompA1, "CLOSING_RUN", run2);
            await using NpgsqlCommand bad = new("""
                INSERT INTO core.closing_runs(id, workspace_id, company_id, fiscal_year_id, run_seq, supersedes_closing_run_id, reopen_approval_request_id, status)
                VALUES (@r2, @ws, @c, @fy, 2, @r1, @apr, 'FINALIZED');
                """, su, tx);
            bad.Parameters.AddWithValue("r2", run2);
            bad.Parameters.AddWithValue("r1", run1);
            bad.Parameters.AddWithValue("apr", Pg17TestFixture.ApprovalReqReopen);
            bad.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            bad.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            bad.Parameters.AddWithValue("fy", fy);
            await bad.ExecuteNonQueryAsync();
        });
        Assert.Equal("23505", dupFin.SqlState);

        // Supersede run1 -> insert run2 with run_seq=2 and reopen approval succeeds!
        await using (NpgsqlTransaction tx = await su.BeginTransactionAsync())
        {
            await AcquireLockAsync(su, tx, Pg17TestFixture.CompA1, "CLOSING_RUN", run1, run2);
            await using (NpgsqlCommand ok = new("""
                UPDATE core.closing_runs SET status = 'SUPERSEDED' WHERE id = @r1;
                INSERT INTO core.closing_runs(id, workspace_id, company_id, fiscal_year_id, run_seq, supersedes_closing_run_id, reopen_approval_request_id, status)
                VALUES (@r2, @ws, @c, @fy, 2, @r1, @apr, 'FINALIZED');
                """, su, tx))
            {
                ok.Parameters.AddWithValue("r1", run1);
                ok.Parameters.AddWithValue("r2", run2);
                ok.Parameters.AddWithValue("apr", Pg17TestFixture.ApprovalReqReopen);
                ok.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                ok.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                ok.Parameters.AddWithValue("fy", fy);
                await ok.ExecuteNonQueryAsync();
            }
            await tx.CommitAsync();
        }
    }

    [Fact]
    public async Task P1_04_Phase2_dimensions_CONTRACT_and_INVENTORY_ITEM_blocked_in_MVP()
    {
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        foreach (string phase2Type in new[] { "CONTRACT", "INVENTORY_ITEM" })
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("""
                    INSERT INTO core.account_dimension_rules(id, workspace_id, company_id, account_id, account_level_no, slot_no, dimension_type, is_required)
                    VALUES (@id, @ws, @c, @acc, 3, 6, @dt, false);
                    """, su);
                cmd.Parameters.AddWithValue("id", Guid.NewGuid());
                cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                cmd.Parameters.AddWithValue("acc", Pg17TestFixture.AccMoeinA1Cash);
                cmd.Parameters.AddWithValue("dt", phase2Type);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Contains("AH_DIMENSION_TYPE_DISABLED_IN_MVP", ex.MessageText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task P1_05a_to_e_Membership_hierarchy_lock_4302_cascade_and_deferred_23514()
    {
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        Guid userH = Guid.NewGuid();
        Guid wmId = Guid.NewGuid();

        await using (NpgsqlCommand seed = new("""
            INSERT INTO core.users(id, workspace_id, username, display_name, status)
            VALUES (@u, @ws, 'hier_user', 'کاربر سلسله‌مراتب', 'ACTIVE');
            INSERT INTO core.workspace_memberships(id, workspace_id, user_id, role_id, is_active)
            VALUES (@wm, @ws, @u, @r, true);
            INSERT INTO core.company_memberships(id, workspace_id, company_id, user_id, role_id, is_active)
            VALUES (@cm1, @ws, @c1, @u, @r, true),
                   (@cm2, @ws, @c2, @u, @r, true);
            """, su))
        {
            seed.Parameters.AddWithValue("u", userH);
            seed.Parameters.AddWithValue("wm", wmId);
            seed.Parameters.AddWithValue("cm1", Guid.NewGuid());
            seed.Parameters.AddWithValue("cm2", Guid.NewGuid());
            seed.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            seed.Parameters.AddWithValue("c1", Pg17TestFixture.CompA1);
            seed.Parameters.AddWithValue("c2", Pg17TestFixture.CompA2);
            seed.Parameters.AddWithValue("r", Pg17TestFixture.RoleAccountant);
            await seed.ExecuteNonQueryAsync();
        }

        // Deactivating workspace_membership under real app_runtime USER seal propagates to BOTH company_memberships automatically
        await using (NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw))
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);
            await using NpgsqlCommand deact = new("UPDATE core.workspace_memberships SET is_active = false WHERE id = @wm", rt, tx);
            deact.Parameters.AddWithValue("wm", wmId);
            await deact.ExecuteNonQueryAsync();
            await tx.CommitAsync();
        }

        await using (NpgsqlCommand cnt = new("SELECT count(*) FROM core.company_memberships WHERE user_id = @u AND is_active", su))
        {
            cnt.Parameters.AddWithValue("u", userH);
            Assert.Equal(0L, Convert.ToInt64(await cnt.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Re-activating company_membership while workspace_membership is inactive fails deferred constraint trigger with 23514 at COMMIT
        await using (NpgsqlTransaction tx = await su.BeginTransactionAsync())
        {
            await using (NpgsqlCommand react = new("UPDATE core.company_memberships SET is_active = true WHERE user_id = @u AND company_id = @c1", su, tx))
            {
                react.Parameters.AddWithValue("u", userH);
                react.Parameters.AddWithValue("c1", Pg17TestFixture.CompA1);
                await react.ExecuteNonQueryAsync();
            }

            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () => await tx.CommitAsync());
            Assert.Equal("23514", ex.SqlState);
            Assert.Contains("AH_MEMBERSHIP_HIERARCHY_VIOLATION", ex.MessageText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task P1_06a_to_c_Four_level_coa_adr_leaf_only_and_R14_three_step_pattern()
    {
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        Guid moeinNonPost = Guid.NewGuid();
        Guid tafziliLeaf = Guid.NewGuid();

        await using (NpgsqlCommand seed = new("""
            INSERT INTO core.accounts(id, workspace_id, company_id, account_group_id, parent_account_id, code, title, level_no, is_postable, normal_balance)
            VALUES (@m, @ws, @c, @ag, @kol, '1190', 'معین مادر', 3, false, 'DEBIT');
            INSERT INTO core.accounts(id, workspace_id, company_id, account_group_id, parent_account_id, code, title, level_no, is_postable, normal_balance)
            VALUES (@t, @ws, @c, @ag, @m, '119001', 'تفصیلی ثابت', 4, true, 'DEBIT');
            """, su))
        {
            seed.Parameters.AddWithValue("m", moeinNonPost);
            seed.Parameters.AddWithValue("t", tafziliLeaf);
            seed.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            seed.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            seed.Parameters.AddWithValue("ag", Pg17TestFixture.AccGroupA1);
            seed.Parameters.AddWithValue("kol", Pg17TestFixture.AccKolA1);
            await seed.ExecuteNonQueryAsync();
        }

        // Level-2 account cannot be postable (23514)
        PostgresException lvl2Ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand cmd = new("""
                INSERT INTO core.accounts(id, workspace_id, company_id, account_group_id, parent_account_id, code, title, level_no, is_postable, normal_balance)
                VALUES (@id, @ws, @c, @ag, NULL, '99', 'کل اشتباه', 2, true, 'DEBIT');
                """, su);
            cmd.Parameters.AddWithValue("id", Guid.NewGuid());
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("ag", Pg17TestFixture.AccGroupA1);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", lvl2Ex.SqlState);

        // Non-leaf account cannot be turned into postable (23514)
        PostgresException nonLeafEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand cmd = new("UPDATE core.accounts SET is_postable = true WHERE id = @m", su);
            cmd.Parameters.AddWithValue("m", moeinNonPost);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Contains("AH_NON_LEAF_ACCOUNT_CANNOT_BE_POSTABLE", nonLeafEx.MessageText, StringComparison.Ordinal);

        // account_dimension_rules CFK rejects non-postable parent account (23503)
        PostgresException adrEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand cmd = new("""
                INSERT INTO core.account_dimension_rules(id, workspace_id, company_id, account_id, account_level_no, slot_no, dimension_type, is_required)
                VALUES (@id, @ws, @c, @m, 3, 1, 'PARTY', true);
                """, su);
            cmd.Parameters.AddWithValue("id", Guid.NewGuid());
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("m", moeinNonPost);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("23503", adrEx.SqlState);

        // Concurrent POSTED JE on level-4 leaf executes R1.4 3-step FOR SHARE pattern cleanly without 40P01
        Task[] postTasks = Enumerable.Range(0, 2).Select(idx => Task.Run(async () =>
        {
            Guid je = Guid.NewGuid();
            await using NpgsqlConnection c = await fx.OpenLocalSuperuserAsync();
            await using NpgsqlTransaction tx = await c.BeginTransactionAsync();
            await AcquireLockAsync(c, tx, Pg17TestFixture.CompA1, "JOURNAL_ENTRY", je);
            await using NpgsqlCommand ins = new("""
                INSERT INTO core.journal_entries(id, workspace_id, company_id, fiscal_year_id, fiscal_period_id, entry_number, entry_date, description, status, debit_total, credit_total, posted_at)
                VALUES (@je, @ws, @c, @fy, @fp, @no, '2025-08-01', 'r14 leaf test', 'POSTED', 100, 100, clock_timestamp());
                INSERT INTO core.journal_lines(id, workspace_id, company_id, fiscal_year_id, journal_entry_id, line_no, account_id, debit_amount, credit_amount)
                VALUES
                  (@l1, @ws, @c, @fy, @je, 1, @leaf, 100, 0),
                  (@l2, @ws, @c, @fy, @je, 2, @inc, 0, 100);
                """, c, tx);
            ins.Parameters.AddWithValue("je", je);
            ins.Parameters.AddWithValue("l1", Guid.NewGuid());
            ins.Parameters.AddWithValue("l2", Guid.NewGuid());
            ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            ins.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            ins.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            ins.Parameters.AddWithValue("fp", Pg17TestFixture.FpA1_1404_01);
            ins.Parameters.AddWithValue("no", 7000 + idx);
            ins.Parameters.AddWithValue("leaf", tafziliLeaf);
            ins.Parameters.AddWithValue("inc", Pg17TestFixture.AccMoeinA1Rev);
            await ins.ExecuteNonQueryAsync();
            await tx.CommitAsync();
        })).ToArray();
        await Task.WhenAll(postTasks);
    }

    [Fact]
    public async Task P1_07_Report_run_lines_cf_def_and_3vl_safe_null_checks()
    {
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        Guid cfTpl = Guid.NewGuid();
        Guid cfVer = Guid.NewGuid();
        Guid rrId = Guid.NewGuid();

        await using (NpgsqlCommand seed = new("""
            INSERT INTO core.cashflow_statement_templates(id, workspace_id, company_id, template_code, title)
            VALUES (@tpl, @ws, @c, 'CF-P17', 'جریان نقدی P1.7');
            INSERT INTO core.cashflow_statement_template_versions(id, workspace_id, company_id, template_id, version_no, effective_from, status, lines_definition_json)
            VALUES (@ver, @ws, @c, @tpl, 1, '2025-03-21', 'PUBLISHED', '[{"line_code":"OP-VALID","section_type":"OPERATING"}]'::jsonb);
            INSERT INTO core.report_runs(id, workspace_id, company_id, fiscal_year_id, report_code, cf_template_version_id, as_of_date)
            VALUES (@rr, @ws, @c, @fy, 'CASH_FLOW_STATEMENT', @ver, '2025-09-01');
            """, su))
        {
            seed.Parameters.AddWithValue("tpl", cfTpl);
            seed.Parameters.AddWithValue("ver", cfVer);
            seed.Parameters.AddWithValue("rr", rrId);
            seed.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            seed.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            seed.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            await seed.ExecuteNonQueryAsync();
        }

        // Valid CF line succeeds
        await using (NpgsqlCommand ok = new("""
            INSERT INTO core.report_run_lines(id, workspace_id, company_id, fiscal_year_id, report_run_id, report_code, line_no, cf_template_version_id, cf_line_code, cf_section_type, line_code, line_label, amount)
            VALUES (@id, @ws, @c, @fy, @rr, 'CASH_FLOW_STATEMENT', 1, @ver, 'OP-VALID', 'OPERATING', 'OP-VALID', 'عملیاتی', 100);
            """, su))
        {
            ok.Parameters.AddWithValue("id", Guid.NewGuid());
            ok.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            ok.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            ok.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            ok.Parameters.AddWithValue("rr", rrId);
            ok.Parameters.AddWithValue("ver", cfVer);
            await ok.ExecuteNonQueryAsync();
        }

        // cf_section_type = NULL -> 23514 (3VL-safe!)
        PostgresException nullSec = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand cmd = new("""
                INSERT INTO core.report_run_lines(id, workspace_id, company_id, fiscal_year_id, report_run_id, report_code, line_no, cf_template_version_id, cf_line_code, cf_section_type, line_code, line_label, amount)
                VALUES (@id, @ws, @c, @fy, @rr, 'CASH_FLOW_STATEMENT', 2, @ver, 'OP-VALID', NULL, 'OP-VALID', 'عملیاتی', 100);
                """, su);
            cmd.Parameters.AddWithValue("id", Guid.NewGuid());
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            cmd.Parameters.AddWithValue("rr", rrId);
            cmd.Parameters.AddWithValue("ver", cfVer);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", nullSec.SqlState);

        // cf_line_code = NULL -> 23514
        PostgresException nullCfLine = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand cmd = new("""
                INSERT INTO core.report_run_lines(id, workspace_id, company_id, fiscal_year_id, report_run_id, report_code, line_no, cf_template_version_id, cf_line_code, cf_section_type, line_code, line_label, amount)
                VALUES (@id, @ws, @c, @fy, @rr, 'CASH_FLOW_STATEMENT', 3, @ver, NULL, 'OPERATING', 'OP-VALID', 'عملیاتی', 100);
                """, su);
            cmd.Parameters.AddWithValue("id", Guid.NewGuid());
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            cmd.Parameters.AddWithValue("rr", rrId);
            cmd.Parameters.AddWithValue("ver", cfVer);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", nullCfLine.SqlState);

        // line_code = NULL -> 23502
        PostgresException nullLine = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand cmd = new("""
                INSERT INTO core.report_run_lines(id, workspace_id, company_id, fiscal_year_id, report_run_id, report_code, line_no, cf_template_version_id, cf_line_code, cf_section_type, line_code, line_label, amount)
                VALUES (@id, @ws, @c, @fy, @rr, 'CASH_FLOW_STATEMENT', 4, @ver, 'OP-VALID', 'OPERATING', NULL, 'عملیاتی', 100);
                """, su);
            cmd.Parameters.AddWithValue("id", Guid.NewGuid());
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            cmd.Parameters.AddWithValue("rr", rrId);
            cmd.Parameters.AddWithValue("ver", cfVer);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("23502", nullLine.SqlState);

        // Unknown cf_line_code rejected by trigger
        PostgresException badCf = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand cmd = new("""
                INSERT INTO core.report_run_lines(id, workspace_id, company_id, fiscal_year_id, report_run_id, report_code, line_no, cf_template_version_id, cf_line_code, cf_section_type, line_code, line_label, amount)
                VALUES (@id, @ws, @c, @fy, @rr, 'CASH_FLOW_STATEMENT', 5, @ver, 'UNKNOWN-LINE', 'OPERATING', 'UNKNOWN-LINE', 'نامعتبر', 100);
                """, su);
            cmd.Parameters.AddWithValue("id", Guid.NewGuid());
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            cmd.Parameters.AddWithValue("rr", rrId);
            cmd.Parameters.AddWithValue("ver", cfVer);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Contains("AH_CF_LINE_NOT_IN_TEMPLATE", badCf.MessageText, StringComparison.Ordinal);
    }

    private static async Task AcquireLockAsync(NpgsqlConnection conn, NpgsqlTransaction tx, Guid companyId, string domain, params Guid[] entityIds)
    {
        List<string> exprs = [];
        for (int i = 0; i < entityIds.Length; i++)
        {
            exprs.Add($"core.source_tx_lock_keys(@c, @d, @e{i})");
        }
        await using NpgsqlCommand lk = new($"SELECT app_security.acquire_and_seal_source_tx_lock(ARRAY[{string.Join(",", exprs)}])", conn, tx);
        lk.Parameters.AddWithValue("c", companyId);
        lk.Parameters.AddWithValue("d", domain);
        for (int i = 0; i < entityIds.Length; i++)
        {
            lk.Parameters.AddWithValue($"e{i}", entityIds[i]);
        }
        await lk.ExecuteNonQueryAsync();
    }
}
