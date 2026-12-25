using System.Data;
using System.Globalization;
using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed class Section4P0Tests(Pg17TestFixture fx)
{
    [Fact]
    public async Task P0_01_Reversal_rejects_reversed_status_cross_fy_ok_rr_rejected_and_concurrent_23505()
    {
        Guid srcJe = Guid.NewGuid();
        Guid revCrossFy = Guid.NewGuid();

        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        {
            await using NpgsqlTransaction tx = await su.BeginTransactionAsync();
            // Seed posted source JE in FY1404
            await InsertBalancedPostedJeAsync(su, tx, srcJe, Pg17TestFixture.FyA1_1404, Pg17TestFixture.FpA1_1404_01, new DateOnly(2025, 6, 1), 1000, 1000m);
            await tx.CommitAsync();

            // 1. Status 'REVERSED' MUST be rejected by declarative CHECK constraint with 23514 (tested on DRAFT insert)
            PostgresException revStatusEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlTransaction t = await su.BeginTransactionAsync();
                Guid badId = Guid.NewGuid();
                await AcquireLockAsync(su, t, Pg17TestFixture.CompA1, "JOURNAL_ENTRY", badId);
                await using NpgsqlCommand cmd = new("""
                    INSERT INTO core.journal_entries(id, workspace_id, company_id, fiscal_year_id, fiscal_period_id, entry_number, entry_date, description, status, entry_kind, debit_total, credit_total)
                    VALUES (@id, @ws, @c, @fy, @fp, 9000, '2025-06-02', 'illegal status', 'REVERSED', 'REGULAR', 0, 0);
                    """, su, t);
                cmd.Parameters.AddWithValue("id", badId);
                cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                cmd.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                cmd.Parameters.AddWithValue("fp", Pg17TestFixture.FpA1_1404_01);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Equal("23514", revStatusEx.SqlState);

            // 2. REPEATABLE READ reversal MUST be rejected with 25001
            await using (NpgsqlTransaction rrTx = await su.BeginTransactionAsync(IsolationLevel.RepeatableRead))
            {
                Guid rrId = Guid.NewGuid();
                await AcquireLockAsync(su, rrTx, Pg17TestFixture.CompA1, "JOURNAL_ENTRY", rrId);
                PostgresException rrEx = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand cmd = new("""
                        INSERT INTO core.journal_entries(id, workspace_id, company_id, fiscal_year_id, fiscal_period_id, entry_number, entry_date, description, status, entry_kind, reversal_of_entry_id, debit_total, credit_total)
                        VALUES (@id, @ws, @c, @fy, @fp, 9001, '2026-04-01', 'rev rr', 'DRAFT', 'REVERSAL', @src, 1000, 1000);
                        """, su, rrTx);
                    cmd.Parameters.AddWithValue("id", rrId);
                    cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                    cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                    cmd.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1405);
                    cmd.Parameters.AddWithValue("fp", Pg17TestFixture.FpA1_1405_01);
                    cmd.Parameters.AddWithValue("src", srcJe);
                    await cmd.ExecuteNonQueryAsync();
                });
                Assert.Equal("25001", rrEx.SqlState);
                await rrTx.RollbackAsync();
            }
        }

        // 3. Concurrent two-transaction POSTED reversal race on same source JE: exactly one succeeds, other gets 23505
        Task<PostgresException?> AttemptReversalAsync(Guid revId, long entryNo) => Task.Run(async () =>
        {
            try
            {
                await using NpgsqlConnection conn = await fx.OpenLocalSuperuserAsync();
                await using NpgsqlTransaction tx = await conn.BeginTransactionAsync(IsolationLevel.ReadCommitted);
                await InsertBalancedPostedJeAsync(conn, tx, revId, Pg17TestFixture.FyA1_1405, Pg17TestFixture.FpA1_1405_01, new DateOnly(2026, 4, 15), entryNo, 1000m, srcJe);
                await tx.CommitAsync();
                return null;
            }
            catch (PostgresException ex)
            {
                return ex;
            }
        });

        PostgresException?[] results = await Task.WhenAll(
            AttemptReversalAsync(revCrossFy, 2001),
            AttemptReversalAsync(Guid.NewGuid(), 2002));

        Assert.Equal(1, results.Count(r => r is null));
        PostgresException? loser = results.Single(r => r is not null);
        Assert.Equal("23505", loser!.SqlState);
    }

    [Fact]
    public async Task P0_02_Cashflow_dual_currency_5_checks_same_entry_amendment_and_active_set()
    {
        Guid je1 = Guid.NewGuid();
        Guid jl1 = Guid.NewGuid();
        Guid je2 = Guid.NewGuid();
        Guid jl2 = Guid.NewGuid();
        Guid evOrig = Guid.NewGuid();
        Guid evAmend = Guid.NewGuid();

        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        await using (NpgsqlTransaction tx = await su.BeginTransactionAsync())
        {
            await InsertBalancedPostedJeAsync(su, tx, je1, Pg17TestFixture.FyA1_1404, Pg17TestFixture.FpA1_1404_01, new DateOnly(2025, 6, 10), 3001, 500m, firstLineId: jl1);
            await tx.CommitAsync();
        }
        await using (NpgsqlTransaction tx = await su.BeginTransactionAsync())
        {
            await InsertBalancedPostedJeAsync(su, tx, je2, Pg17TestFixture.FyA1_1404, Pg17TestFixture.FpA1_1404_01, new DateOnly(2025, 6, 11), 3002, 500m, firstLineId: jl2);
            await tx.CommitAsync();
        }

        // Verify base-currency rate!=1 rejected by CHECK (23514)
        PostgresException rateEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlTransaction t = await su.BeginTransactionAsync();
            Guid badEv = Guid.NewGuid();
            await AcquireLockAsync(su, t, Pg17TestFixture.CompA1, "CASHFLOW_EVENT", badEv);
            await using NpgsqlCommand cmd = new("""
                INSERT INTO core.cashflow_events(id, workspace_id, company_id, fiscal_year_id, journal_entry_id, journal_line_id, event_kind, cf_section_type, cf_line_code, direction, currency_code, base_currency_code, exchange_rate, tx_amount, base_amount, status)
                VALUES (@id, @ws, @c, @fy, @je, @jl, 'ORIGINAL', 'OPERATING', 'OP-CASH-IN', 'INFLOW', 'IRR', 'IRR', 2.0, 500, 1000, 'DRAFT');
                """, su, t);
            cmd.Parameters.AddWithValue("id", badEv);
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            cmd.Parameters.AddWithValue("je", je1);
            cmd.Parameters.AddWithValue("jl", jl1);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", rateEx.SqlState);

        // Insert valid POSTED original + matching allocation
        await using (NpgsqlTransaction tx = await su.BeginTransactionAsync())
        {
            await AcquireLockAsync(su, tx, Pg17TestFixture.CompA1, "CASHFLOW_EVENT", evOrig);
            await using (NpgsqlCommand insEv = new("""
                INSERT INTO core.cashflow_events(id, workspace_id, company_id, fiscal_year_id, journal_entry_id, journal_line_id, event_kind, cf_section_type, cf_line_code, direction, currency_code, base_currency_code, exchange_rate, tx_amount, base_amount, status)
                VALUES (@id, @ws, @c, @fy, @je, @jl, 'ORIGINAL', 'OPERATING', 'OP-CASH-IN', 'INFLOW', 'IRR', 'IRR', 1, 500, 500, 'POSTED');
                INSERT INTO core.cashflow_event_allocations(id, workspace_id, company_id, fiscal_year_id, cashflow_event_id, currency_code, base_currency_code, allocation_label, tx_amount, base_amount)
                VALUES (@al, @ws, @c, @fy, @id, 'IRR', 'IRR', 'orig-alloc', 500, 500);
                """, su, tx))
            {
                insEv.Parameters.AddWithValue("id", evOrig);
                insEv.Parameters.AddWithValue("al", Guid.NewGuid());
                insEv.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                insEv.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                insEv.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                insEv.Parameters.AddWithValue("je", je1);
                insEv.Parameters.AddWithValue("jl", jl1);
                await insEv.ExecuteNonQueryAsync();
            }
            await tx.CommitAsync();
        }

        // Cross-entry AMENDMENT rejected by 9-column CFK (23503)
        PostgresException xEntryEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlTransaction t = await su.BeginTransactionAsync();
            Guid badAm = Guid.NewGuid();
            await AcquireLockAsync(su, t, Pg17TestFixture.CompA1, "CASHFLOW_EVENT", badAm);
            await using NpgsqlCommand cmd = new("""
                INSERT INTO core.cashflow_events(id, workspace_id, company_id, fiscal_year_id, journal_entry_id, journal_line_id, event_kind, supersedes_event_id, cf_section_type, cf_line_code, direction, currency_code, base_currency_code, exchange_rate, tx_amount, base_amount, status)
                VALUES (@id, @ws, @c, @fy, @je2, @jl2, 'AMENDMENT', @orig, 'OPERATING', 'OP-CASH-IN', 'INFLOW', 'IRR', 'IRR', 1, 500, 500, 'DRAFT');
                """, su, t);
            cmd.Parameters.AddWithValue("id", badAm);
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            cmd.Parameters.AddWithValue("je2", je2);
            cmd.Parameters.AddWithValue("jl2", jl2);
            cmd.Parameters.AddWithValue("orig", evOrig);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("23503", xEntryEx.SqlState);

        // Same-entry POSTED AMENDMENT supersedes original cleanly (zero double-counting!)
        await using (NpgsqlTransaction tx = await su.BeginTransactionAsync())
        {
            await AcquireLockAsync(su, tx, Pg17TestFixture.CompA1, "CASHFLOW_EVENT", evAmend);
            await using NpgsqlCommand cmd = new("""
                INSERT INTO core.cashflow_events(id, workspace_id, company_id, fiscal_year_id, journal_entry_id, journal_line_id, event_kind, supersedes_event_id, cf_section_type, cf_line_code, direction, currency_code, base_currency_code, exchange_rate, tx_amount, base_amount, status)
                VALUES (@id, @ws, @c, @fy, @je, @jl, 'AMENDMENT', @orig, 'OPERATING', 'OP-CASH-IN', 'INFLOW', 'IRR', 'IRR', 1, 500, 500, 'POSTED');
                INSERT INTO core.cashflow_event_allocations(id, workspace_id, company_id, fiscal_year_id, cashflow_event_id, currency_code, base_currency_code, allocation_label, tx_amount, base_amount)
                VALUES (@al, @ws, @c, @fy, @id, 'IRR', 'IRR', 'amend-alloc', 500, 500);
                """, su, tx);
            cmd.Parameters.AddWithValue("id", evAmend);
            cmd.Parameters.AddWithValue("al", Guid.NewGuid());
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            cmd.Parameters.AddWithValue("je", je1);
            cmd.Parameters.AddWithValue("jl", jl1);
            cmd.Parameters.AddWithValue("orig", evOrig);
            await cmd.ExecuteNonQueryAsync();
            await tx.CommitAsync();
        }

        // Active set sum for je1 must equal exactly 500 (not 1000!)
        await using NpgsqlCommand activeSum = new("""
            SELECT COALESCE(SUM(e.base_amount), 0)
            FROM core.cashflow_events e
            WHERE e.journal_entry_id = @je
              AND e.status = 'POSTED'
              AND NOT EXISTS (
                  SELECT 1 FROM core.cashflow_events a
                  WHERE a.supersedes_event_id = e.id AND a.event_kind = 'AMENDMENT' AND a.status = 'POSTED'
              );
            """, su);
        activeSum.Parameters.AddWithValue("je", je1);
        Assert.Equal(500m, Convert.ToDecimal(await activeSum.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task P0_03_Closing_snapshot_canonical_dims_stable_hash_and_1_rial_gl_mismatch_rejected()
    {
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        string p1 = Pg17TestFixture.DimPartyA1.ToString();

        // Extra JSON field rejected
        PostgresException extraEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand c = new("SELECT core.canonicalize_closing_dimensions(@j::jsonb)", su);
            c.Parameters.AddWithValue("j", $$"""[{"slot":1,"type":"PARTY","id":"{{p1}}","code":"P-001","extra":"x"}]""");
            await c.ExecuteScalarAsync();
        });
        Assert.Contains("AH_CLOSING_DIM_EXTRA_FIELD_FORBIDDEN", extraEx.MessageText, StringComparison.Ordinal);

        // Unsorted slot rejected
        PostgresException slotEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand c = new("SELECT core.canonicalize_closing_dimensions(@j::jsonb)", su);
            c.Parameters.AddWithValue("j", $$"""[{"slot":2,"type":"PARTY","id":"{{p1}}","code":"P-001"},{"slot":1,"type":"PARTY","id":"{{p1}}","code":"P-001"}]""");
            await c.ExecuteScalarAsync();
        });
        Assert.Contains("AH_CLOSING_DIM_SLOT_NOT_STRICTLY_ASCENDING", slotEx.MessageText, StringComparison.Ordinal);

        // Invalid UUID rejected
        PostgresException uuidEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand c = new("SELECT core.canonicalize_closing_dimensions(@j::jsonb)", su);
            c.Parameters.AddWithValue("j", """[{"slot":1,"type":"PARTY","id":"not-a-uuid","code":"P-001"}]""");
            await c.ExecuteScalarAsync();
        });
        Assert.Contains("AH_CLOSING_DIM_INVALID_UUID", uuidEx.MessageText, StringComparison.Ordinal);

        // Stable dimension_hash even when display 'code' changes!
        byte[] hashA;
        byte[] hashB;
        await using (NpgsqlCommand h1 = new("SELECT pg_catalog.sha256(pg_catalog.convert_to(core.canonicalize_closing_dimensions(@j::jsonb)::text, 'UTF8'))", su))
        {
            h1.Parameters.AddWithValue("j", $$"""[{"slot":1,"type":"PARTY","id":"{{p1}}","code":"P-001"}]""");
            hashA = (byte[])(await h1.ExecuteScalarAsync())!;
        }
        await using (NpgsqlCommand h2 = new("SELECT pg_catalog.sha256(pg_catalog.convert_to(core.canonicalize_closing_dimensions(@j::jsonb)::text, 'UTF8'))", su))
        {
            h2.Parameters.AddWithValue("j", $$"""[{"slot":1,"type":"PARTY","id":"{{p1}}","code":"P-RENAMED"}]""");
            hashB = (byte[])(await h2.ExecuteScalarAsync())!;
        }
        Assert.Equal(hashA, hashB);

        // Spoofed dimension code rejected by BEFORE INSERT trigger on closing_snapshot_lines
        Guid fyP03 = Guid.NewGuid();
        Guid runId = Guid.NewGuid();
        await using (NpgsqlTransaction tx = await su.BeginTransactionAsync())
        {
            await AcquireLockAsync(su, tx, Pg17TestFixture.CompA1, "CLOSING_RUN", runId);
            await using (NpgsqlCommand cr = new("""
                INSERT INTO core.fiscal_years(id, workspace_id, company_id, code, title, start_date, end_date, status)
                VALUES (@fy, @ws, @c, 'FY-P03', 'سال مالی P03', '2028-03-21', '2029-03-20', 'OPEN');
                INSERT INTO core.closing_runs(id, workspace_id, company_id, fiscal_year_id, run_seq, status)
                VALUES (@id, @ws, @c, @fy, 1, 'DRAFT');
                """, su, tx))
            {
                cr.Parameters.AddWithValue("fy", fyP03);
                cr.Parameters.AddWithValue("id", runId);
                cr.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                cr.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                await cr.ExecuteNonQueryAsync();
            }
            await tx.CommitAsync();
        }

        PostgresException badCodeEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlTransaction t = await su.BeginTransactionAsync();
            await AcquireLockAsync(su, t, Pg17TestFixture.CompA1, "CLOSING_RUN", runId);
            await using NpgsqlCommand csl = new("""
                INSERT INTO core.closing_snapshot_lines(id, workspace_id, company_id, fiscal_year_id, closing_run_id, account_id, dimensions_json, debit_balance, credit_balance)
                VALUES (@id, @ws, @c, @fy, @run, @acc, @d::jsonb, 100, 0);
                """, su, t);
            csl.Parameters.AddWithValue("id", Guid.NewGuid());
            csl.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            csl.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            csl.Parameters.AddWithValue("fy", fyP03);
            csl.Parameters.AddWithValue("run", runId);
            csl.Parameters.AddWithValue("acc", Pg17TestFixture.AccMoeinA1Cash);
            csl.Parameters.AddWithValue("d", $$"""[{"slot":1,"type":"PARTY","id":"{{p1}}","code":"SPOOFED"}]""");
            await csl.ExecuteNonQueryAsync();
        });
        Assert.Contains("AH_CLOSING_DIM_CODE_MISMATCH", badCodeEx.MessageText, StringComparison.Ordinal);

        // 1-rial GL mismatch blocks transition to FINALIZED
        await using (NpgsqlTransaction t = await su.BeginTransactionAsync())
        {
            await AcquireLockAsync(su, t, Pg17TestFixture.CompA1, "CLOSING_RUN", runId);
            await using (NpgsqlCommand snap = new("""
                INSERT INTO core.closing_snapshot_lines(id, workspace_id, company_id, fiscal_year_id, closing_run_id, account_id, dimensions_json, debit_balance, credit_balance)
                VALUES (@id, @ws, @c, @fy, @run, @acc, @d::jsonb, 1, 0);
                """, su, t))
            {
                snap.Parameters.AddWithValue("id", Guid.NewGuid());
                snap.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                snap.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                snap.Parameters.AddWithValue("fy", fyP03);
                snap.Parameters.AddWithValue("run", runId);
                snap.Parameters.AddWithValue("acc", Pg17TestFixture.AccMoeinA1Cash);
                snap.Parameters.AddWithValue("d", $$"""[{"slot":1,"type":"PARTY","id":"{{p1}}","code":"P-001"}]""");
                await snap.ExecuteNonQueryAsync();
            }
            await t.CommitAsync();
        }

        PostgresException glEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlTransaction t = await su.BeginTransactionAsync();
            await AcquireLockAsync(su, t, Pg17TestFixture.CompA1, "CLOSING_RUN", runId);
            await using NpgsqlCommand fin = new("UPDATE core.closing_runs SET status = 'FINALIZED' WHERE id = @run", su, t);
            fin.Parameters.AddWithValue("run", runId);
            await fin.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", glEx.SqlState);
        Assert.Contains("AH_CLOSING_GL_MISMATCH", glEx.MessageText, StringComparison.Ordinal);

        await using (NpgsqlTransaction t = await su.BeginTransactionAsync())
        {
            await AcquireLockAsync(su, t, Pg17TestFixture.CompA1, "CLOSING_RUN", runId);
            await using (NpgsqlCommand markFail = new("UPDATE core.closing_runs SET status = 'FAILED' WHERE id = @run", su, t))
            {
                markFail.Parameters.AddWithValue("run", runId);
                await markFail.ExecuteNonQueryAsync();
            }
            await t.CommitAsync();
        }
    }

    [Fact]
    public async Task P0_04_Report_runs_exclusivity_8_code_map_and_published_template_immutable()
    {
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        Guid fsTpl = Guid.NewGuid();
        Guid fsVer = Guid.NewGuid();
        Guid cfTpl = Guid.NewGuid();
        Guid cfVer = Guid.NewGuid();

        await using (NpgsqlCommand seed = new("""
            INSERT INTO core.financial_statement_templates(id, workspace_id, company_id, template_code, title, statement_type)
            VALUES (@fsTpl, @ws, @c, 'BS-P04', 'ترازنامه', 'BALANCE_SHEET');
            INSERT INTO core.financial_statement_template_versions(id, workspace_id, company_id, template_id, version_no, effective_from, status)
            VALUES (@fsVer, @ws, @c, @fsTpl, 1, '2025-03-21', 'PUBLISHED');
            INSERT INTO core.cashflow_statement_templates(id, workspace_id, company_id, template_code, title)
            VALUES (@cfTpl, @ws, @c, 'CF-P04', 'جریان وجوه نقد');
            INSERT INTO core.cashflow_statement_template_versions(id, workspace_id, company_id, template_id, version_no, effective_from, status, lines_definition_json)
            VALUES (@cfVer, @ws, @c, @cfTpl, 1, '2025-03-21', 'PUBLISHED', '[{"line_code":"OP-01","section_type":"OPERATING"}]'::jsonb);
            """, su))
        {
            seed.Parameters.AddWithValue("fsTpl", fsTpl);
            seed.Parameters.AddWithValue("fsVer", fsVer);
            seed.Parameters.AddWithValue("cfTpl", cfTpl);
            seed.Parameters.AddWithValue("cfVer", cfVer);
            seed.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            seed.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            await seed.ExecuteNonQueryAsync();
        }

        // Both fs_template_version_id and cf_template_version_id populated -> 23514
        PostgresException bothEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand c = new("""
                INSERT INTO core.report_runs(id, workspace_id, company_id, fiscal_year_id, report_code, fs_template_version_id, cf_template_version_id, as_of_date)
                VALUES (@id, @ws, @c, @fy, 'BALANCE_SHEET', @fs, @cf, '2025-06-01');
                """, su);
            c.Parameters.AddWithValue("id", Guid.NewGuid());
            c.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            c.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            c.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            c.Parameters.AddWithValue("fs", fsVer);
            c.Parameters.AddWithValue("cf", cfVer);
            await c.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", bothEx.SqlState);

        // TRIAL_BALANCE with template -> 23514
        PostgresException tbEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand c = new("""
                INSERT INTO core.report_runs(id, workspace_id, company_id, fiscal_year_id, report_code, fs_template_version_id, as_of_date)
                VALUES (@id, @ws, @c, @fy, 'TRIAL_BALANCE', @fs, '2025-06-01');
                """, su);
            c.Parameters.AddWithValue("id", Guid.NewGuid());
            c.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            c.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            c.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            c.Parameters.AddWithValue("fs", fsVer);
            await c.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", tbEx.SqlState);

        // CASH_FLOW_STATEMENT without cf_template_version_id -> 23514
        PostgresException cfEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand c = new("""
                INSERT INTO core.report_runs(id, workspace_id, company_id, fiscal_year_id, report_code, as_of_date)
                VALUES (@id, @ws, @c, @fy, 'CASH_FLOW_STATEMENT', '2025-06-01');
                """, su);
            c.Parameters.AddWithValue("id", Guid.NewGuid());
            c.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            c.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            c.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            await c.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", cfEx.SqlState);

        // PUBLISHED template immutable
        PostgresException pubEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand c = new("UPDATE core.financial_statement_template_versions SET effective_to = '2026-01-01' WHERE id = @id", su);
            c.Parameters.AddWithValue("id", fsVer);
            await c.ExecuteNonQueryAsync();
        });
        Assert.Contains("AH_PUBLISHED_TEMPLATE_IMMUTABLE", pubEx.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task P0_05_Stav_single_root_index_exists_and_second_root_rejected_23505()
    {
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();

        await using (NpgsqlCommand idx = new("SELECT count(*) FROM pg_indexes WHERE schemaname = 'core' AND tablename = 'source_transaction_accounting_versions' AND indexname = 'uq_stav_single_root'", su))
        {
            Assert.Equal(1L, Convert.ToInt64(await idx.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        Guid entityId = Guid.NewGuid();
        await using (NpgsqlTransaction t = await su.BeginTransactionAsync())
        {
            await AcquireLockAsync(su, t, Pg17TestFixture.CompA1, "JOURNAL_ENTRY", entityId);
            await using (NpgsqlCommand root1 = new("""
                INSERT INTO core.source_transaction_accounting_versions(id, workspace_id, company_id, fiscal_year_id, source_domain, source_entity_id, version_no, supersedes_version_id, payload_sha256)
                VALUES (@id, @ws, @c, @fy, 'JOURNAL_ENTRY', @eid, 1, NULL, pg_catalog.sha256('v1'::bytea));
                """, su, t))
            {
                root1.Parameters.AddWithValue("id", Guid.NewGuid());
                root1.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                root1.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                root1.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                root1.Parameters.AddWithValue("eid", entityId);
                await root1.ExecuteNonQueryAsync();
            }
            await t.CommitAsync();
        }

        PostgresException dupRoot = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlTransaction t = await su.BeginTransactionAsync();
            await AcquireLockAsync(su, t, Pg17TestFixture.CompA1, "JOURNAL_ENTRY", entityId);
            await using NpgsqlCommand root2 = new("""
                INSERT INTO core.source_transaction_accounting_versions(id, workspace_id, company_id, fiscal_year_id, source_domain, source_entity_id, version_no, supersedes_version_id, payload_sha256)
                VALUES (@id, @ws, @c, @fy, 'JOURNAL_ENTRY', @eid, 1, NULL, pg_catalog.sha256('v2'::bytea));
                """, su, t);
            root2.Parameters.AddWithValue("id", Guid.NewGuid());
            root2.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            root2.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            root2.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            root2.Parameters.AddWithValue("eid", entityId);
            await root2.ExecuteNonQueryAsync();
        });
        Assert.Equal("23505", dupRoot.SqlState);
    }

    [Fact]
    public async Task P0_06_Resource_access_logs_report_run_cfk_closes_match_simple()
    {
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        Guid rrId = Guid.NewGuid();

        await using (NpgsqlCommand rr = new("""
            INSERT INTO core.report_runs(id, workspace_id, company_id, fiscal_year_id, report_code, as_of_date)
            VALUES (@id, @ws, @c, @fy, 'TRIAL_BALANCE', '2025-06-01');
            INSERT INTO core.resource_access_logs(id, workspace_id, company_id, resource_type, report_run_id, report_code, action_code)
            VALUES (@log, @ws, @c, 'REPORT_RUN', @id, 'TRIAL_BALANCE', 'VIEW');
            """, su))
        {
            rr.Parameters.AddWithValue("id", rrId);
            rr.Parameters.AddWithValue("log", Guid.NewGuid());
            rr.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            rr.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            rr.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            await rr.ExecuteNonQueryAsync();
        }

        // Spoofed report_code -> 23503
        PostgresException spoofEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand bad = new("""
                INSERT INTO core.resource_access_logs(id, workspace_id, company_id, resource_type, report_run_id, report_code, action_code)
                VALUES (@log, @ws, @c, 'REPORT_RUN', @id, 'GENERAL_LEDGER', 'VIEW');
                """, su);
            bad.Parameters.AddWithValue("log", Guid.NewGuid());
            bad.Parameters.AddWithValue("id", rrId);
            bad.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            bad.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            await bad.ExecuteNonQueryAsync();
        });
        Assert.Equal("23503", spoofEx.SqlState);

        // report_run_id IS NULL with REPORT_RUN -> 23514 (closes MATCH SIMPLE!)
        PostgresException nullEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand bad = new("""
                INSERT INTO core.resource_access_logs(id, workspace_id, company_id, resource_type, report_run_id, report_code, action_code)
                VALUES (@log, @ws, @c, 'REPORT_RUN', NULL, 'TRIAL_BALANCE', 'VIEW');
                """, su);
            bad.Parameters.AddWithValue("log", Guid.NewGuid());
            bad.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            bad.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            await bad.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", nullEx.SqlState);
    }

    private static async Task AcquireLockAsync(NpgsqlConnection conn, NpgsqlTransaction tx, Guid companyId, string domain, Guid entityId)
    {
        await using NpgsqlCommand lk = new("SELECT app_security.acquire_and_seal_source_tx_lock(ARRAY[core.source_tx_lock_keys(@c, @d, @e)])", conn, tx);
        lk.Parameters.AddWithValue("c", companyId);
        lk.Parameters.AddWithValue("d", domain);
        lk.Parameters.AddWithValue("e", entityId);
        await lk.ExecuteNonQueryAsync();
    }

    private static async Task InsertBalancedPostedJeAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        Guid jeId,
        Guid fyId,
        Guid fpId,
        DateOnly entryDate,
        long entryNo,
        decimal amount,
        Guid? reversalOf = null,
        Guid? firstLineId = null)
    {
        await AcquireLockAsync(conn, tx, Pg17TestFixture.CompA1, "JOURNAL_ENTRY", jeId);
        await using NpgsqlCommand cmd = new("""
            INSERT INTO core.journal_entries(id, workspace_id, company_id, fiscal_year_id, fiscal_period_id, entry_number, entry_date, description, status, entry_kind, reversal_of_entry_id, debit_total, credit_total, posted_at)
            VALUES (@je, @ws, @c, @fy, @fp, @no, @dt, 'test je', 'POSTED', @kind, @rev, @amt, @amt, clock_timestamp());
            INSERT INTO core.journal_lines(id, workspace_id, company_id, fiscal_year_id, journal_entry_id, line_no, account_id, debit_amount, credit_amount)
            VALUES
              (@l1, @ws, @c, @fy, @je, 1, @cash, @amt, 0),
              (@l2, @ws, @c, @fy, @je, 2, @inc, 0, @amt);
            """, conn, tx);
        cmd.Parameters.AddWithValue("je", jeId);
        cmd.Parameters.AddWithValue("l1", firstLineId ?? Guid.NewGuid());
        cmd.Parameters.AddWithValue("l2", Guid.NewGuid());
        cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
        cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
        cmd.Parameters.AddWithValue("fy", fyId);
        cmd.Parameters.AddWithValue("fp", fpId);
        cmd.Parameters.AddWithValue("no", entryNo);
        cmd.Parameters.AddWithValue("dt", entryDate);
        cmd.Parameters.AddWithValue("kind", reversalOf.HasValue ? "REVERSAL" : "REGULAR");
        cmd.Parameters.AddWithValue("rev", (object?)reversalOf ?? DBNull.Value);
        cmd.Parameters.AddWithValue("amt", amount);
        cmd.Parameters.AddWithValue("cash", Pg17TestFixture.AccMoeinA1Cash);
        cmd.Parameters.AddWithValue("inc", Pg17TestFixture.AccMoeinA1Rev);
        await cmd.ExecuteNonQueryAsync();
    }
}
