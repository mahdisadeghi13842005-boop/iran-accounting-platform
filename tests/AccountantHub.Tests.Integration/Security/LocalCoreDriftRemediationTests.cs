using System.Globalization;
using System.Text.RegularExpressions;
using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed partial class LocalCoreDriftRemediationTests(Pg17TestFixture fx)
{
    [GeneratedRegex(@"session_user\s*=\s*'postgres'", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PostgresBypassRegex();

    public static readonly string[] Exact40DeleteRevokedTables =
    [
        // P0.5 children (2)
        "core.moadian_invoice_items", "core.closing_run_steps",
        // Calendar / lock / counters / reconciliation (6)
        "core.fiscal_years", "core.fiscal_periods", "core.period_lock_history",
        "core.journal_number_counters", "core.journal_reconciliation_groups", "core.journal_reconciliation_allocations",
        // Financial statements / tax / FX / reports / templates (12)
        "core.financial_statement_templates", "core.financial_statement_template_versions", "core.financial_statement_lines",
        "core.cashflow_statement_templates", "core.cashflow_statement_template_versions", "core.exchange_rates",
        "core.tax_rules", "core.tax_returns", "core.report_runs",
        "core.report_run_lines", "core.voucher_templates", "core.recurring_voucher_schedules",
        // COA / dimensions / parties / cashboxes (14)
        "core.account_groups", "core.accounts", "core.account_dimension_rules",
        "core.analytical_dimensions", "core.parties", "core.party_pii_profiles",
        "core.party_bank_accounts", "core.bank_accounts", "core.cashboxes",
        "core.cashbox_custodian_history", "core.cost_centers", "core.projects",
        "core.contracts", "core.inventory_items",
        // Governance / approvals / audit grants / events / document versions (6)
        "core.company_memberships", "core.approval_policies", "core.approval_requests",
        "core.audit_access_grants", "core.staging_item_events", "core.document_versions"
    ];

    public static readonly string[] Exact9DesignPendingTables =
    [
        "core.engagement_projects", "core.practice_tasks", "core.task_comments",
        "core.statutory_deadlines", "core.document_folders", "core.documents",
        "core.document_links", "core.staging_items", "core.voucher_template_lines"
    ];

    public static TheoryData<string> DeleteRevoked40Data()
    {
        TheoryData<string> data = new();
        foreach (string tbl in Exact40DeleteRevokedTables)
        {
            data.Add(tbl);
        }
        return data;
    }

    [Fact]
    public async Task SQL_DRIFT_02C_System_job_invalid_mac_on_suspended_ws_no_oracle_and_zero_nonce()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        string nonceSusp = $"d02c-susp-{Guid.NewGuid():N}";
        string nonceAct = $"d02c-act-{Guid.NewGuid():N}";

        PostgresException exSusp;
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx);
            exSusp = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT app_security.set_system_job_tx_context('BACKUP_ORCHESTRATION', @ws, NULL, 'job-backup_orchestration-v1', @n, @iat, 60, @mac)", rt, tx);
                cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsSuspended);
                cmd.Parameters.AddWithValue("n", nonceSusp);
                cmd.Parameters.AddWithValue("iat", iat);
                cmd.Parameters.AddWithValue("mac", new byte[32]);
                await cmd.ExecuteNonQueryAsync();
            });
            await tx.RollbackAsync();
        }

        PostgresException exAct;
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx);
            exAct = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT app_security.set_system_job_tx_context('BACKUP_ORCHESTRATION', @ws, NULL, 'job-backup_orchestration-v1', @n, @iat, 60, @mac)", rt, tx);
                cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                cmd.Parameters.AddWithValue("n", nonceAct);
                cmd.Parameters.AddWithValue("iat", iat);
                cmd.Parameters.AddWithValue("mac", new byte[32]);
                await cmd.ExecuteNonQueryAsync();
            });
            await tx.RollbackAsync();
        }

        // Identical error before touching core.workspaces (zero Pre-HMAC oracle!)
        Assert.Equal("28000", exSusp.SqlState);
        Assert.Equal(exAct.SqlState, exSusp.SqlState);
        Assert.Equal(exAct.MessageText, exSusp.MessageText);

        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        await using NpgsqlCommand chk = new("SELECT count(*) FROM core._internal_used_nonces WHERE nonce_id = ANY(@ns)", su);
        chk.Parameters.AddWithValue("ns", new[] { nonceSusp, nonceAct });
        Assert.Equal(0L, Convert.ToInt64(await chk.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task SQL_DRIFT_03A2_Rejects_external_audit_in_local_core()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserAuditor, Pg17TestFixture.SessionAuditor, Pg17TestFixture.CompA1, "EXTERNAL_AUDIT", isAuditor: true));
        Assert.Equal("42501", ex.SqlState);
        Assert.Contains("AH_EXTERNAL_AUDIT_FORBIDDEN_IN_LOCALCORE", ex.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SQL_DRIFT_03B1_All_9_gateways_deny_auditor_TRUE_and_NULL_fail_closed()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        string[] gatewayCalls =
        [
            "SELECT core.gateway_upsert_source_tx_version(@id, @c, @fy, 'JOURNAL_ENTRY', @eid, 1, NULL, '{}')",
            "SELECT core.gateway_insert_journal_entry(@id, @c, @fy, @fp, 9991, '2025-07-01', 'aud', 'DRAFT', 'REGULAR', NULL, 10, 10)",
            "SELECT core.gateway_insert_journal_line(@id, @c, @fy, @eid, 1, @acc, 10, 0)",
            "SELECT core.gateway_update_journal_entry_status(@c, @eid, 'POSTED')",
            "SELECT core.gateway_insert_cashflow_event(@id, @c, @fy, @eid, @eid, 'ORIGINAL', NULL, 'OPERATING', 'OP-1', 'INFLOW', 'IRR', 'IRR', 1, 10, 10, 'DRAFT')",
            "SELECT core.gateway_insert_cashflow_allocation(@id, @c, @fy, @eid, 'IRR', 'IRR', 'lbl', 10, 10)",
            "SELECT core.gateway_insert_closing_run(@id, @c, @fy, 1, NULL, NULL, 'DRAFT')",
            "SELECT core.gateway_update_closing_run_status(@c, @eid, 'FAILED')",
            "SELECT core.gateway_insert_closing_snapshot_line(@id, @c, @fy, @eid, @acc, '[]'::jsonb, 10, 0)"
        ];
        Assert.Equal(9, gatewayCalls.Length);

        // Case 1: is_auditor = TRUE
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserAuditor, Pg17TestFixture.SessionAuditor, Pg17TestFixture.CompA1, "AUDITOR", isAuditor: true);
            foreach (string sql in gatewayCalls)
            {
                await tx.SaveAsync("sp_g");
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand cmd = new(sql, rt, tx);
                    AddGatewayParams(cmd);
                    await cmd.ExecuteNonQueryAsync();
                });
                Assert.Equal("42501", ex.SqlState);
                await tx.RollbackAsync("sp_g");
            }
        }

        // Case 2: is_auditor tampered to NULL/empty (Fail-Closed!)
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1, "ACCOUNTANT", isAuditor: false);
            await using (NpgsqlCommand tamper = new("SELECT set_config('app.is_auditor', '', true)", rt, tx))
            {
                await tamper.ExecuteNonQueryAsync();
            }
            foreach (string sql in gatewayCalls)
            {
                await tx.SaveAsync("sp_gn");
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand cmd = new(sql, rt, tx);
                    AddGatewayParams(cmd);
                    await cmd.ExecuteNonQueryAsync();
                });
                Assert.Equal("42501", ex.SqlState);
                await tx.RollbackAsync("sp_gn");
            }
        }
    }

    [Fact]
    public async Task SQL_DRIFT_03B2_Tampering_any_identity_or_authz_GUC_invalidates_seal()
    {
        (string Key, string Value)[] tampers =
        [
            ("app.workspace_id", Pg17TestFixture.WsB.ToString()),
            ("app.user_id", Pg17TestFixture.UserB1.ToString()),
            ("app.session_id", Guid.NewGuid().ToString()),
            ("app.company_id", Pg17TestFixture.CompA2.ToString()),
            ("app.role_code", "ADMIN"),
            ("app.is_auditor", "true"),
            ("app.is_auditor", "garbage"),
            ("app.seal_ttl_seconds", "120")
        ];

        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        foreach ((string k, string v) in tampers)
        {
            await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);
            await using (NpgsqlCommand t = new("SELECT set_config(@k, @v, true)", rt, tx))
            {
                t.Parameters.AddWithValue("k", k);
                t.Parameters.AddWithValue("v", v);
                await t.ExecuteNonQueryAsync();
            }
            await using (NpgsqlCommand q = new("SELECT app_security.verify_user_seal_workspace()", rt, tx))
            {
                Assert.Equal(DBNull.Value, await q.ExecuteScalarAsync());
            }
            await tx.RollbackAsync();
        }
    }

    [Fact]
    public async Task SQL_DRIFT_05A_Sync_agent_hmac_seal_ttl_lock_4301_held_and_current_virtualxid_revoked()
    {
        string serialA1 = fx.GetCertSerialHex("node-a1");
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();

        // current_virtualxid() and workspace_lock_key() revoked from sync_agent_db (42501)
        PostgresException vxEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand c = new("SELECT app_security.current_virtualxid()", conn);
            await c.ExecuteScalarAsync();
        });
        Assert.Equal("42501", vxEx.SqlState);

        PostgresException lkEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand c = new("SELECT app_security.workspace_lock_key(@ws)", conn);
            c.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            await c.ExecuteScalarAsync();
        });
        Assert.Equal("42501", lkEx.SqlState);

        // USAGE ON SCHEMA app_security revoked from sync_agent_db (SQL-DRIFT-06C1)
        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        {
            await using NpgsqlCommand u = new("SELECT has_schema_privilege('sync_agent_db', 'app_security', 'USAGE')", su);
            Assert.False((bool)(await u.ExecuteScalarAsync())!);
        }

        // Valid context: shared advisory lock 4301 held until COMMIT + tampering sync_mac fails closed
        await using (NpgsqlTransaction tx = await conn.BeginTransactionAsync())
        {
            await fx.ActivateSyncAgentContextAsync(conn, tx, Pg17TestFixture.WsA, Pg17TestFixture.NodeA1, serialA1, Pg17TestFixture.NodeA1Secret, $"d05a-{Guid.NewGuid():N}", ttlSeconds: 60);

            await using (NpgsqlCommand lockChk = new("""
                SELECT count(*) FROM pg_locks
                WHERE pid = pg_backend_pid() AND locktype = 'advisory'
                  AND classid = 4301 AND mode = 'ShareLock' AND granted;
                """, conn, tx))
            {
                Assert.True(Convert.ToInt64(await lockChk.ExecuteScalarAsync(), CultureInfo.InvariantCulture) >= 1L);
            }

            await using (NpgsqlCommand ok = new("SELECT sync_ops.verified_sync_workspace_id()", conn, tx))
            {
                Assert.Equal(Pg17TestFixture.WsA, (Guid)(await ok.ExecuteScalarAsync())!);
            }

            // Tampering sync_mac invalidates seal immediately
            await using (NpgsqlCommand tamper = new("SELECT set_config('app.sync_mac', repeat('00', 32), true)", conn, tx))
            {
                await tamper.ExecuteNonQueryAsync();
            }
            await using (NpgsqlCommand bad = new("SELECT sync_ops.verified_sync_workspace_id()", conn, tx))
            {
                Assert.Equal(DBNull.Value, await bad.ExecuteScalarAsync());
            }
            await tx.RollbackAsync();
        }
    }

    [Fact]
    public async Task SQL_DRIFT_05B_Outbox_insert_denied_column_acl_42501_and_terminal_rls_blocks_revert()
    {
        string serialA1 = fx.GetCertSerialHex("node-a1");
        Guid outboxId = Guid.NewGuid();
        Guid inboxId = Guid.NewGuid();

        // Seed already-DISPATCHED outbox row & already-APPLIED inbox row as postgres
        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        {
            await using NpgsqlCommand seed = new("""
                INSERT INTO sync_ops.sync_outbox_events(id, workspace_id, origin_node_id, primary_epoch, event_type, payload_json, status)
                VALUES (@oid, @ws, @nid, (SELECT primary_epoch FROM sync_ops.sync_nodes WHERE id = @nid), 'TERM_TEST', '{"ok":true}', 'DISPATCHED');
                INSERT INTO sync_ops.sync_inbox_receipts(id, workspace_id, node_id, primary_epoch, source_event_id, receipt_status)
                VALUES (@iid, @ws, @nid, (SELECT primary_epoch FROM sync_ops.sync_nodes WHERE id = @nid), @src, 'APPLIED');
                """, su);
            seed.Parameters.AddWithValue("oid", outboxId);
            seed.Parameters.AddWithValue("iid", inboxId);
            seed.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            seed.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
            seed.Parameters.AddWithValue("src", Guid.NewGuid());
            await seed.ExecuteNonQueryAsync();
        }

        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();
        await using NpgsqlTransaction tx = await conn.BeginTransactionAsync();
        long ep = await fx.ActivateSyncAgentContextAsync(conn, tx, Pg17TestFixture.WsA, Pg17TestFixture.NodeA1, serialA1, Pg17TestFixture.NodeA1Secret, $"d05b-{Guid.NewGuid():N}");

        // 1. Direct INSERT on Outbox denied (42501 ACL)
        await tx.SaveAsync("sp_ins");
        PostgresException insEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand ins = new("""
                INSERT INTO sync_ops.sync_outbox_events(id, workspace_id, origin_node_id, primary_epoch, event_type, payload_json)
                VALUES (@id, @ws, @nid, @ep, 'FORBIDDEN', '{}');
                """, conn, tx);
            ins.Parameters.AddWithValue("id", Guid.NewGuid());
            ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            ins.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
            ins.Parameters.AddWithValue("ep", ep);
            await ins.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", insEx.SqlState);
        await tx.RollbackAsync("sp_ins");

        // 2. Column-level ACL 42501 on protected columns
        string[] forbiddenUpdates =
        [
            "UPDATE sync_ops.sync_outbox_events SET payload_json = '{}'",
            "UPDATE sync_ops.sync_outbox_events SET primary_epoch = 99",
            "UPDATE sync_ops.sync_outbox_events SET origin_node_id = @nid",
            "UPDATE sync_ops.sync_inbox_receipts SET source_event_id = @nid",
            "UPDATE sync_ops.sync_inbox_receipts SET node_id = @nid"
        ];
        foreach (string sql in forbiddenUpdates)
        {
            await tx.SaveAsync("sp_col");
            PostgresException colEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand upd = new(sql, conn, tx);
                upd.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
                await upd.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", colEx.SqlState);
            await tx.RollbackAsync("sp_col");
        }

        // 3. RLS blocks reverting DISPATCHED / APPLIED (0 rows affected, distinct from 42501 ACL!)
        await using (NpgsqlCommand revOut = new("UPDATE sync_ops.sync_outbox_events SET status = 'PENDING' WHERE id = @id", conn, tx))
        {
            revOut.Parameters.AddWithValue("id", outboxId);
            Assert.Equal(0, await revOut.ExecuteNonQueryAsync());
        }
        await using (NpgsqlCommand revIn = new("UPDATE sync_ops.sync_inbox_receipts SET receipt_status = 'RECEIVED' WHERE id = @id", conn, tx))
        {
            revIn.Parameters.AddWithValue("id", inboxId);
            Assert.Equal(0, await revIn.ExecuteNonQueryAsync());
        }
        await tx.RollbackAsync();
    }

    [Theory]
    [MemberData(nameof(DeleteRevoked40Data))]
    public async Task SQL_DRIFT_04D1_Table_denies_DELETE_via_ACL_zero_RLS_policy_and_triggers_checked(string qualifiedTable)
    {
        string[] parts = qualifiedTable.Split('.');
        string schema = parts[0];
        string table = parts[1];

        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        {
            // Layer 1 (ACL catalog): app_runtime MUST NOT have DELETE privilege
            await using (NpgsqlCommand aclCmd = new("SELECT has_table_privilege('app_runtime', @t, 'DELETE')", su))
            {
                aclCmd.Parameters.AddWithValue("t", qualifiedTable);
                Assert.False((bool)(await aclCmd.ExecuteScalarAsync())!, $"ACL violation: app_runtime still has DELETE on {qualifiedTable}");
            }

            // Layer 2 (RLS catalog): ZERO effective DELETE or ALL policies for app_runtime
            await using (NpgsqlCommand polCmd = new("""
                SELECT count(*) FROM pg_policies
                WHERE schemaname = @s AND tablename = @tb
                  AND cmd IN ('DELETE', 'ALL')
                  AND 'app_runtime' = ANY(roles);
                """, su))
            {
                polCmd.Parameters.AddWithValue("s", schema);
                polCmd.Parameters.AddWithValue("tb", table);
                Assert.Equal(0L, Convert.ToInt64(await polCmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }

            // Layer 3 (Trigger catalog): verify any non-internal triggers on this table are enabled ('O')
            await using (NpgsqlCommand trgCmd = new("""
                SELECT count(*) FROM pg_trigger t
                JOIN pg_class c ON c.oid = t.tgrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = @s AND c.relname = @tb
                  AND NOT t.tgisinternal
                  AND t.tgenabled <> 'O';
                """, su))
            {
                trgCmd.Parameters.AddWithValue("s", schema);
                trgCmd.Parameters.AddWithValue("tb", table);
                Assert.Equal(0L, Convert.ToInt64(await trgCmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }
        }

        // Layer 1 (ACL runtime): real app_runtime DELETE MUST throw SQLSTATE 42501
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);
        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand del = new($"DELETE FROM {qualifiedTable} WHERE false", rt, tx);
            await del.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", ex.SqlState);
        Assert.Contains("permission denied", ex.MessageText, StringComparison.OrdinalIgnoreCase);
        await tx.RollbackAsync();
    }

    [Fact]
    public async Task SQL_DRIFT_04D1_Exact_40_vs_9_disjoint_sets_and_positive_CRUD_preserved()
    {
        Assert.Equal(40, Exact40DeleteRevokedTables.Length);
        Assert.Equal(40, Exact40DeleteRevokedTables.Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(9, Exact9DesignPendingTables.Length);
        Assert.Equal(9, Exact9DesignPendingTables.Distinct(StringComparer.Ordinal).Count());
        Assert.Empty(Exact40DeleteRevokedTables.Intersect(Exact9DesignPendingTables, StringComparer.Ordinal));

        // Positive path: verify SELECT/INSERT/UPDATE still succeed for app_runtime on the 3 tables moved INTO 04D1
        // AND the 3 tables moved OUT to 04D2 (no unintended regression)
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);

        Guid vtId = Guid.NewGuid();
        Guid rvsId = Guid.NewGuid();
        Guid fstId = Guid.NewGuid();
        Guid fstvId = Guid.NewGuid();
        Guid fslId = Guid.NewGuid();
        Guid epId = Guid.NewGuid();
        Guid sdId = Guid.NewGuid();
        Guid docId = Guid.NewGuid();

        await using (NpgsqlCommand pos = new("""
            INSERT INTO core.voucher_templates(id, workspace_id, company_id, template_code, title)
            VALUES (@vt, @ws, @c, @code1, 'الگوی آزمون');
            UPDATE core.voucher_templates SET title = 'الگوی آزمون ویرایش‌شده' WHERE id = @vt;

            INSERT INTO core.recurring_voucher_schedules(id, workspace_id, company_id, template_id, schedule_cron, next_run_date)
            VALUES (@rvs, @ws, @c, @vt, '0 9 1 * *', '2026-04-01');
            UPDATE core.recurring_voucher_schedules SET is_active = false WHERE id = @rvs;

            INSERT INTO core.financial_statement_templates(id, workspace_id, company_id, template_code, title, statement_type)
            VALUES (@fst, @ws, @c, @code2, 'تراز آزمون', 'BALANCE_SHEET');
            INSERT INTO core.financial_statement_template_versions(id, workspace_id, company_id, template_id, version_no, effective_from, status)
            VALUES (@fstv, @ws, @c, @fst, 1, '2025-03-21', 'DRAFT');
            INSERT INTO core.financial_statement_lines(id, workspace_id, company_id, template_version_id, line_code, title, sort_order)
            VALUES (@fsl, @ws, @c, @fstv, 'L01', 'دارایی', 1);
            UPDATE core.financial_statement_lines SET title = 'دارایی جاری' WHERE id = @fsl;

            INSERT INTO core.engagement_projects(id, workspace_id, company_id, project_code, title)
            VALUES (@ep, @ws, @c, @code3, 'پروژه آزمون');
            UPDATE core.engagement_projects SET status = 'COMPLETED' WHERE id = @ep;

            INSERT INTO core.statutory_deadlines(id, workspace_id, company_id, obligation_code, title, due_date)
            VALUES (@sd, @ws, @c, 'VAT-Q1', 'مهلت مالیات', '2026-06-21');
            UPDATE core.statutory_deadlines SET status = 'SUBMITTED' WHERE id = @sd;

            INSERT INTO core.documents(id, workspace_id, company_id, document_code, title, mime_type)
            VALUES (@doc, @ws, @c, @code4, 'سند آزمون', 'application/pdf');
            UPDATE core.documents SET title = 'سند آزمون ویرایش‌شده' WHERE id = @doc;
            """, rt, tx))
        {
            pos.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            pos.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            pos.Parameters.AddWithValue("vt", vtId);
            pos.Parameters.AddWithValue("rvs", rvsId);
            pos.Parameters.AddWithValue("fst", fstId);
            pos.Parameters.AddWithValue("fstv", fstvId);
            pos.Parameters.AddWithValue("fsl", fslId);
            pos.Parameters.AddWithValue("ep", epId);
            pos.Parameters.AddWithValue("sd", sdId);
            pos.Parameters.AddWithValue("doc", docId);
            pos.Parameters.AddWithValue("code1", $"VT-{vtId:N}"[..16]);
            pos.Parameters.AddWithValue("code2", $"FST-{fstId:N}"[..16]);
            pos.Parameters.AddWithValue("code3", $"EP-{epId:N}"[..16]);
            pos.Parameters.AddWithValue("code4", $"DOC-{docId:N}"[..16]);
            await pos.ExecuteNonQueryAsync();
        }

        // Verify SELECT sees the inserted rows under FORCE RLS
        foreach ((string tbl, Guid id) in new[]
        {
            ("core.voucher_templates", vtId),
            ("core.recurring_voucher_schedules", rvsId),
            ("core.financial_statement_lines", fslId),
            ("core.engagement_projects", epId),
            ("core.statutory_deadlines", sdId),
            ("core.documents", docId)
        })
        {
            await using NpgsqlCommand q = new($"SELECT count(*) FROM {tbl} WHERE id = @id", rt, tx);
            q.Parameters.AddWithValue("id", id);
            Assert.Equal(1L, Convert.ToInt64(await q.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        await tx.RollbackAsync();
    }

    [Fact]
    public async Task SQL_DRIFT_04B_Workspace_memberships_delete_denied_and_auditor_insert_vs_update_separated()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserAuditor, Pg17TestFixture.SessionAuditor, Pg17TestFixture.CompA1, "AUDITOR", isAuditor: true);

        // DELETE denied by ACL (42501)
        await tx.SaveAsync("sp_del");
        PostgresException delEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand del = new("DELETE FROM core.workspace_memberships WHERE false", rt, tx);
            await del.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", delEx.SqlState);
        await tx.RollbackAsync("sp_del");

        // Auditor INSERT denied by WITH CHECK (42501)
        await tx.SaveAsync("sp_ins");
        PostgresException insEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand ins = new("""
                INSERT INTO core.workspace_memberships(id, workspace_id, user_id, role_id, is_active)
                VALUES (gen_random_uuid(), @ws, @u, @r, true);
                """, rt, tx);
            ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            ins.Parameters.AddWithValue("u", Pg17TestFixture.UserA1);
            ins.Parameters.AddWithValue("r", Pg17TestFixture.RoleAccountant);
            await ins.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", insEx.SqlState);
        await tx.RollbackAsync("sp_ins");

        // Auditor UPDATE filtered by USING -> 0 rows affected
        await using (NpgsqlCommand upd = new("UPDATE core.workspace_memberships SET is_active = false WHERE workspace_id = @ws", rt, tx))
        {
            upd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            Assert.Equal(0, await upd.ExecuteNonQueryAsync());
        }
        await tx.RollbackAsync();
    }

    [Fact]
    public async Task SQL_DRIFT_04C_User_sessions_strictly_function_only_42501()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        string[] ops =
        [
            "SELECT count(*) FROM core.user_sessions",
            "INSERT INTO core.user_sessions(id, workspace_id, user_id, status, expires_at) VALUES (gen_random_uuid(), @ws, @u, 'ACTIVE', clock_timestamp() + interval '1 hour')",
            "UPDATE core.user_sessions SET status = 'REVOKED' WHERE false",
            "DELETE FROM core.user_sessions WHERE false"
        ];
        foreach (string sql in ops)
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new(sql, rt);
                cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                cmd.Parameters.AddWithValue("u", Pg17TestFixture.UserA1);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
        }
    }

    [Fact]
    public async Task SQL_DRIFT_04E1_Role_permissions_cross_ws_isolated_and_pii_view_raw_gate()
    {
        Guid roleB = Guid.NewGuid();
        Guid permPii = Guid.NewGuid();
        Guid permOther = Guid.NewGuid();
        Guid piiParty = Guid.NewGuid();

        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        {
            await using NpgsqlCommand seed = new("""
                INSERT INTO core.permissions(id, code, description) VALUES (@pp, 'pii.view_raw', 'Raw PII') ON CONFLICT (code) DO NOTHING;
                INSERT INTO core.permissions(id, code, description) VALUES (@po, 'test.other', 'Other') ON CONFLICT (code) DO NOTHING;
                INSERT INTO core.roles(id, workspace_id, code, display_name) VALUES (@rb, @wsB, 'ROLE_B_ISO', 'Role B');
                INSERT INTO core.role_permissions(role_id, permission_id) VALUES (@rb, (SELECT id FROM core.permissions WHERE code = 'test.other'));
                INSERT INTO core.analytical_dimensions(id, workspace_id, company_id, dimension_type, code, title) VALUES (@p, @wsA, @cA, 'PARTY', 'P-PII', 'طرف PII');
                INSERT INTO core.parties(id, workspace_id, company_id, party_kind, legal_name, is_customer) VALUES (@p, @wsA, @cA, 'NATURAL', 'شخص PII', true);
                INSERT INTO core.party_pii_profiles(party_id, workspace_id, company_id, economic_code) VALUES (@p, @wsA, @cA, '1234567890');
                """, su);
            seed.Parameters.AddWithValue("pp", permPii);
            seed.Parameters.AddWithValue("po", permOther);
            seed.Parameters.AddWithValue("rb", roleB);
            seed.Parameters.AddWithValue("wsB", Pg17TestFixture.WsB);
            seed.Parameters.AddWithValue("wsA", Pg17TestFixture.WsA);
            seed.Parameters.AddWithValue("cA", Pg17TestFixture.CompA1);
            seed.Parameters.AddWithValue("p", piiParty);
            await seed.ExecuteNonQueryAsync();
        }

        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);

        // Cross-workspace role_permissions returns 0 rows
        await using (NpgsqlCommand rp = new("SELECT count(*) FROM core.role_permissions WHERE role_id = @rb", rt, tx))
        {
            rp.Parameters.AddWithValue("rb", roleB);
            Assert.Equal(0L, Convert.ToInt64(await rp.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Without pii.view_raw -> 0 rows on core.party_pii_profiles
        await using (NpgsqlCommand pii0 = new("SELECT count(*) FROM core.party_pii_profiles WHERE party_id = @p", rt, tx))
        {
            pii0.Parameters.AddWithValue("p", piiParty);
            Assert.Equal(0L, Convert.ToInt64(await pii0.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Grant pii.view_raw to RoleAccountant -> now visible (1 row)
        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        {
            await using NpgsqlCommand gr = new("""
                INSERT INTO core.role_permissions(role_id, permission_id)
                VALUES (@r, (SELECT id FROM core.permissions WHERE code = 'pii.view_raw'))
                ON CONFLICT DO NOTHING;
                """, su);
            gr.Parameters.AddWithValue("r", Pg17TestFixture.RoleAccountant);
            await gr.ExecuteNonQueryAsync();
        }

        await using (NpgsqlCommand pii1 = new("SELECT count(*) FROM core.party_pii_profiles WHERE party_id = @p", rt, tx))
        {
            pii1.Parameters.AddWithValue("p", piiParty);
            Assert.Equal(1L, Convert.ToInt64(await pii1.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
        await tx.RollbackAsync();
    }

    [Fact]
    public async Task SQL_DRIFT_02D_Governance_hardened_unauthorized_denied_and_retire_revokes_secret()
    {
        // app_runtime denied EXECUTE on all 3 governance functions (42501)
        await using (NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw))
        {
            foreach (string sql in new[]
            {
                "SELECT sync_ops.register_sync_node(@ws, @n, 'X', '0011223344556677', false)",
                "SELECT sync_ops.promote_primary_node(@ws, @n)",
                "SELECT sync_ops.retire_sync_node(@ws, @n)"
            })
            {
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand c = new(sql, rt);
                    c.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                    c.Parameters.AddWithValue("n", Guid.NewGuid());
                    await c.ExecuteNonQueryAsync();
                });
                Assert.Equal("42501", ex.SqlState);
            }
        }

        // Retired node promotion rejected; retiring a temp node atomically revokes its HMAC secret
        Guid tempNode = Guid.NewGuid();
        await using (NpgsqlConnection mig = await fx.OpenLocalAsync("schema_migrator", fx.SchemaMigratorPw))
        {
            await using NpgsqlCommand reg = new("SELECT sync_ops.register_sync_node(@ws, @n, @code, '001122334455668899', false)", mig);
            reg.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            reg.Parameters.AddWithValue("n", tempNode);
            reg.Parameters.AddWithValue("code", $"GOV-{tempNode:N}"[..16]);
            await reg.ExecuteScalarAsync();
        }
        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        {
            await using NpgsqlCommand insSec = new("INSERT INTO sync_ops._internal_node_secrets(node_id, workspace_id, hmac_secret, status) VALUES (@n, @ws, pg_catalog.sha256('tmp'::bytea), 'ACTIVE')", su);
            insSec.Parameters.AddWithValue("n", tempNode);
            insSec.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            await insSec.ExecuteNonQueryAsync();
        }
        await using (NpgsqlConnection mig = await fx.OpenLocalAsync("schema_migrator", fx.SchemaMigratorPw))
        {
            await using (NpgsqlCommand ret = new("SELECT sync_ops.retire_sync_node(@ws, @n)", mig))
            {
                ret.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                ret.Parameters.AddWithValue("n", tempNode);
                await ret.ExecuteNonQueryAsync();
            }
            PostgresException promoEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand p = new("SELECT sync_ops.promote_primary_node(@ws, @n)", mig);
                p.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                p.Parameters.AddWithValue("n", tempNode);
                await p.ExecuteNonQueryAsync();
            });
            Assert.Contains("AH_CANNOT_PROMOTE_NODE", promoEx.MessageText, StringComparison.Ordinal);
        }
        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        {
            await using NpgsqlCommand chk = new("SELECT status FROM sync_ops._internal_node_secrets WHERE node_id = @n", su);
            chk.Parameters.AddWithValue("n", tempNode);
            Assert.Equal("REVOKED", Convert.ToString(await chk.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task SQL_DRIFT_07A_Postgres_bypass_removed_55P03_and_static_scan_clean()
    {
        // Runtime: even cluster superuser postgres without 4303 lock seal gets 55P03!
        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand bad = new("""
                    INSERT INTO core.source_transaction_accounting_versions(id, workspace_id, company_id, fiscal_year_id, source_domain, source_entity_id, version_no, payload_sha256)
                    VALUES (@id, @ws, @c, @fy, 'JOURNAL_ENTRY', @eid, 1, pg_catalog.sha256('x'::bytea));
                    """, su);
                bad.Parameters.AddWithValue("id", Guid.NewGuid());
                bad.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                bad.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                bad.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                bad.Parameters.AddWithValue("eid", Guid.NewGuid());
                await bad.ExecuteNonQueryAsync();
            });
            Assert.Equal("55P03", ex.SqlState);
            Assert.Contains("AH_SOURCE_TX_LOCK_SEAL_REQUIRED", ex.MessageText, StringComparison.Ordinal);
        }

        // Static scan: ZERO session_user = 'postgres' bypass in new migrations V0011 / E0005
        foreach (string rel in new[]
        {
            "db/local_core/migrations/V0011__security_remediation.sql",
            "db/cloud_edge/migrations/E0005__edge_security_remediation.sql"
        })
        {
            string text = await File.ReadAllTextAsync(Path.Combine(fx.RepoRoot, rel));
            Assert.False(PostgresBypassRegex().IsMatch(text), $"Found forbidden postgres bypass in {rel}");
        }
    }

    [Fact]
    public async Task SQL_DRIFT_07B1_Audit_logs_and_anchors_immutable_4_layers()
    {
        Guid alId = Guid.NewGuid();
        Guid eaaId = Guid.NewGuid();
        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        {
            await using NpgsqlCommand seed = new("""
                INSERT INTO core.audit_logs(id, workspace_id, company_id, actor_type, event_code, details)
                VALUES (@al, @ws, @c, 'SYSTEM', 'TEST_EVT', 'immutable');
                INSERT INTO core.external_audit_anchors(id, workspace_id, anchor_hash)
                VALUES (@eaa, @ws, pg_catalog.sha256('anchor'::bytea));
                """, su);
            seed.Parameters.AddWithValue("al", alId);
            seed.Parameters.AddWithValue("eaa", eaaId);
            seed.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            seed.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            await seed.ExecuteNonQueryAsync();

            // Layer 3 & 4: TRUNCATE and real UPDATE/DELETE reaching row hit Trigger -> 42501
            foreach (string sql in new[]
            {
                $"UPDATE core.audit_logs SET details = 'x' WHERE id = '{alId}'",
                $"DELETE FROM core.audit_logs WHERE id = '{alId}'",
                "TRUNCATE TABLE core.audit_logs",
                $"UPDATE core.external_audit_anchors SET anchor_hash = pg_catalog.sha256('b'::bytea) WHERE id = '{eaaId}'",
                $"DELETE FROM core.external_audit_anchors WHERE id = '{eaaId}'",
                "TRUNCATE TABLE core.external_audit_anchors"
            })
            {
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand cmd = new(sql, su);
                    await cmd.ExecuteNonQueryAsync();
                });
                Assert.Equal("42501", ex.SqlState);
            }
        }

        // Layer 1 (ACL): app_runtime denied INSERT/UPDATE/DELETE/TRUNCATE on audit_logs; UPDATE/DELETE/TRUNCATE on external_audit_anchors
        await using (NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw))
        {
            foreach (string sql in new[]
            {
                "INSERT INTO core.audit_logs(id, workspace_id, actor_type, event_code, details) VALUES (gen_random_uuid(), @ws, 'U', 'E', 'D')",
                "UPDATE core.audit_logs SET details = 'x' WHERE false",
                "DELETE FROM core.audit_logs WHERE false",
                "TRUNCATE TABLE core.audit_logs",
                "UPDATE core.external_audit_anchors SET anchor_hash = pg_catalog.sha256('b'::bytea) WHERE false",
                "DELETE FROM core.external_audit_anchors WHERE false",
                "TRUNCATE TABLE core.external_audit_anchors"
            })
            {
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand cmd = new(sql, rt);
                    cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                    await cmd.ExecuteNonQueryAsync();
                });
                Assert.Equal("42501", ex.SqlState);
            }
        }
    }

    [Fact]
    public async Task SQL_DRIFT_07B2_Resource_access_logs_immutable_and_single_definer_purge()
    {
        Guid freshId = Guid.NewGuid();
        Guid expiredId = Guid.NewGuid();
        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        {
            await using NpgsqlCommand seed = new("""
                INSERT INTO core.resource_access_logs(id, workspace_id, company_id, resource_type, action_code, occurred_at)
                VALUES
                  (@fresh, @ws, @c, 'GENERAL', 'VIEW', clock_timestamp()),
                  (@exp, @ws, @c, 'GENERAL', 'VIEW', clock_timestamp() - interval '15 years');
                """, su);
            seed.Parameters.AddWithValue("fresh", freshId);
            seed.Parameters.AddWithValue("exp", expiredId);
            seed.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            seed.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            await seed.ExecuteNonQueryAsync();

            // Trigger blocks UPDATE, TRUNCATE, and premature DELETE (real row!) with 42501
            foreach (string sql in new[]
            {
                $"UPDATE core.resource_access_logs SET action_code = 'HACK' WHERE id = '{freshId}'",
                $"DELETE FROM core.resource_access_logs WHERE id = '{freshId}'",
                "TRUNCATE TABLE core.resource_access_logs"
            })
            {
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand cmd = new(sql, su);
                    await cmd.ExecuteNonQueryAsync();
                });
                Assert.Equal("42501", ex.SqlState);
            }
        }

        // app_runtime direct DELETE denied (42501 ACL)
        await using (NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw))
        {
            PostgresException delEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("DELETE FROM core.resource_access_logs WHERE false", rt);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", delEx.SqlState);

            // Single Definer purge with valid RETENTION_PURGE SYSTEM_JOB deletes ONLY expired row
            await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx);
            string nonce = $"d07b2-{Guid.NewGuid():N}";
            byte[] msg = CanonicalSignerV1.Build("SYS_JOB_PROOF",
                CanonicalSignerV1.FieldText("RETENTION_PURGE"),
                CanonicalSignerV1.FieldUuid(Pg17TestFixture.WsA),
                CanonicalSignerV1.FieldUuid(null),
                CanonicalSignerV1.FieldText("job-retention_purge-v1"),
                CanonicalSignerV1.FieldText(nonce),
                CanonicalSignerV1.FieldTimestampUtc(iat),
                CanonicalSignerV1.FieldInt64(60));
            byte[] mac = CanonicalSignerV1.ComputeHmacSha256(msg, Pg17TestFixture.JobKeyFor("RETENTION_PURGE"));
            await using (NpgsqlCommand s = new("SELECT app_security.set_system_job_tx_context('RETENTION_PURGE', @ws, NULL, 'job-retention_purge-v1', @n, @iat, 60, @mac)", rt, tx))
            {
                s.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                s.Parameters.AddWithValue("n", nonce);
                s.Parameters.AddWithValue("iat", iat);
                s.Parameters.AddWithValue("mac", mac);
                await s.ExecuteNonQueryAsync();
            }
            await using (NpgsqlCommand purge = new("SELECT app_security.purge_expired_resource_access_logs(@ws, 100)", rt, tx))
            {
                purge.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                Assert.True(Convert.ToInt32(await purge.ExecuteScalarAsync(), CultureInfo.InvariantCulture) >= 1);
            }
            await tx.CommitAsync();
        }

        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        {
            await using NpgsqlCommand fChk = new("SELECT count(*) FROM core.resource_access_logs WHERE id = @id", su);
            fChk.Parameters.AddWithValue("id", freshId);
            Assert.Equal(1L, Convert.ToInt64(await fChk.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            await using NpgsqlCommand eChk = new("SELECT count(*) FROM core.resource_access_logs WHERE id = @id", su);
            eChk.Parameters.AddWithValue("id", expiredId);
            Assert.Equal(0L, Convert.ToInt64(await eChk.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task SQL_DRIFT_06C1_Exact_4_schema_USAGE_grants_removed()
    {
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        (string Role, string Schema)[] revoked =
        [
            ("sync_governance_definer", "core"),
            ("app_security_definer", "sync_ops"),
            ("app_security_definer", "backup_ops"),
            ("sync_agent_db", "app_security")
        ];
        foreach ((string role, string schema) in revoked)
        {
            await using NpgsqlCommand q = new("SELECT has_schema_privilege(@r, @s, 'USAGE')", su);
            q.Parameters.AddWithValue("r", role);
            q.Parameters.AddWithValue("s", schema);
            Assert.False((bool)(await q.ExecuteScalarAsync())!, $"{role} must NOT have USAGE on {schema}");
        }
    }

    private static void AddGatewayParams(NpgsqlCommand cmd)
    {
        cmd.Parameters.AddWithValue("id", Guid.NewGuid());
        cmd.Parameters.AddWithValue("eid", Guid.NewGuid());
        cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
        cmd.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
        cmd.Parameters.AddWithValue("fp", Pg17TestFixture.FpA1_1404_01);
        cmd.Parameters.AddWithValue("acc", Pg17TestFixture.AccMoeinA1Cash);
    }
}
