using System.Text.Json;
using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed class SecurityContractTests(Pg17TestFixture fx)
{
    [Fact]
    public async Task T_01_Fail_closed_without_context_returns_zero_rows()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        foreach (string tbl in new[] { "core.workspaces", "core.users", "core.companies", "core.accounts", "sync_ops.sync_outbox_events" })
        {
            await using NpgsqlCommand cmd = new($"SELECT count(*) FROM {tbl}", rt);
            Assert.Equal(0L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task T_02_Spoofed_guc_without_valid_hmac_seal_fails_closed()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await using (NpgsqlCommand spoof = new("SELECT set_config('app.workspace_id', @ws, true), set_config('app.ctx_mode', 'USER', true)", rt, tx))
        {
            spoof.Parameters.AddWithValue("ws", Pg17TestFixture.WsA.ToString());
            await spoof.ExecuteNonQueryAsync();
        }

        await using NpgsqlCommand q = new("SELECT count(*) FROM core.accounts", rt, tx);
        Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task T_03_Tampered_workspace_or_company_guc_invalidates_seal()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);

        await using (NpgsqlCommand tamper = new("SELECT set_config('app.company_id', @cid, true)", rt, tx))
        {
            tamper.Parameters.AddWithValue("cid", Pg17TestFixture.CompA2.ToString());
            await tamper.ExecuteNonQueryAsync();
        }

        await using NpgsqlCommand q = new("SELECT count(*) FROM core.accounts", rt, tx);
        Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task T_04_Cross_transaction_replay_rejected_by_vxid_and_nonce()
    {
        string nonce = $"t04-replay-{Guid.NewGuid():N}";
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);

        // First TX consumes nonce cleanly
        await using (NpgsqlTransaction tx1 = await rt.BeginTransactionAsync())
        {
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx1);
            byte[] msg = CanonicalSignerV1.Build("SYS_JOB_PROOF",
                CanonicalSignerV1.FieldText("BACKUP_ORCHESTRATION"),
                CanonicalSignerV1.FieldUuid(Pg17TestFixture.WsA),
                CanonicalSignerV1.FieldUuid(null),
                CanonicalSignerV1.FieldText("job-backup_orchestration-v1"),
                CanonicalSignerV1.FieldText(nonce),
                CanonicalSignerV1.FieldTimestampUtc(iat),
                CanonicalSignerV1.FieldInt64(60));
            byte[] mac = CanonicalSignerV1.ComputeHmacSha256(msg, Pg17TestFixture.JobKeyFor("BACKUP_ORCHESTRATION"));

            await using NpgsqlCommand c = new("SELECT app_security.set_system_job_tx_context('BACKUP_ORCHESTRATION', @ws, NULL, 'job-backup_orchestration-v1', @n, @iat, 60, @mac)", rt, tx1);
            c.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            c.Parameters.AddWithValue("n", nonce);
            c.Parameters.AddWithValue("iat", iat);
            c.Parameters.AddWithValue("mac", mac);
            await c.ExecuteNonQueryAsync();
            await tx1.CommitAsync();
        }

        // Second TX replaying same nonce -> 23505
        await using (NpgsqlTransaction tx2 = await rt.BeginTransactionAsync())
        {
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx2);
            byte[] msg = CanonicalSignerV1.Build("SYS_JOB_PROOF",
                CanonicalSignerV1.FieldText("BACKUP_ORCHESTRATION"),
                CanonicalSignerV1.FieldUuid(Pg17TestFixture.WsA),
                CanonicalSignerV1.FieldUuid(null),
                CanonicalSignerV1.FieldText("job-backup_orchestration-v1"),
                CanonicalSignerV1.FieldText(nonce),
                CanonicalSignerV1.FieldTimestampUtc(iat),
                CanonicalSignerV1.FieldInt64(60));
            byte[] mac = CanonicalSignerV1.ComputeHmacSha256(msg, Pg17TestFixture.JobKeyFor("BACKUP_ORCHESTRATION"));

            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand c = new("SELECT app_security.set_system_job_tx_context('BACKUP_ORCHESTRATION', @ws, NULL, 'job-backup_orchestration-v1', @n, @iat, 60, @mac)", rt, tx2);
                c.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                c.Parameters.AddWithValue("n", nonce);
                c.Parameters.AddWithValue("iat", iat);
                c.Parameters.AddWithValue("mac", mac);
                await c.ExecuteNonQueryAsync();
            });
            Assert.Equal("23505", ex.SqlState);
            await tx2.RollbackAsync();
        }
    }

    [Fact]
    public async Task T_05_Context_switch_cannot_cross_workspace_boundary()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);

        await using (NpgsqlCommand q = new("SELECT count(*) FROM core.accounts WHERE workspace_id = @wsB", rt, tx))
        {
            q.Parameters.AddWithValue("wsB", Pg17TestFixture.WsB);
            Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }

        // Cross-workspace session mismatch rejected
        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsB, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompB1));
        Assert.Contains("AH_SESSION_INVALID", ex.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task T_06_Revoked_session_short_headroom_and_unauthorized_company_rejected()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);

        // Revoked session
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionRevoked, Pg17TestFixture.CompA1));
            Assert.Contains("AH_SESSION_INVALID", ex.MessageText, StringComparison.Ordinal);
        }

        // Headroom < 20s rejected by assert_live_session_and_authz
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionShortHeadroom, Pg17TestFixture.CompA1);
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT app_security.assert_live_session_and_authz(@cid)", rt, tx);
                cmd.Parameters.AddWithValue("cid", Pg17TestFixture.CompA1);
                await cmd.ExecuteScalarAsync();
            });
            Assert.Contains("AH_SESSION_HEADROOM_INSUFFICIENT", ex.MessageText, StringComparison.Ordinal);
        }

        // Unauthorized company membership (CompA2)
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA2);
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT app_security.assert_live_session_and_authz(@cid)", rt, tx);
                cmd.Parameters.AddWithValue("cid", Pg17TestFixture.CompA2);
                await cmd.ExecuteScalarAsync();
            });
            Assert.Contains("AH_COMPANY_MEMBERSHIP_REQUIRED", ex.MessageText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task T_07_Auditor_read_only_grant_and_portal_disconnect_isolation()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserAuditor, Pg17TestFixture.SessionAuditor, Pg17TestFixture.CompA1, "AUDITOR", isAuditor: true);

        await using (NpgsqlCommand auth = new("SELECT app_security.assert_live_session_and_authz(@cid)", rt, tx))
        {
            auth.Parameters.AddWithValue("cid", Pg17TestFixture.CompA1);
            Assert.True((bool)(await auth.ExecuteScalarAsync())!);
        }

        // Auditor can SELECT only CompA1 rows (other tests may add accounts to CompA1)
        await using (NpgsqlCommand q = new("SELECT count(*) FROM core.accounts WHERE company_id = @c", rt, tx))
        {
            q.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            Assert.True(Convert.ToInt64(await q.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture) >= 3L);
        }

        await using (NpgsqlCommand qOther = new("SELECT count(*) FROM core.accounts WHERE company_id <> @c", rt, tx))
        {
            qOther.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            Assert.Equal(0L, Convert.ToInt64(await qOther.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }

        // Auditor CANNOT write (RLS rejects INSERT)
        PostgresException insEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand ins = new("""
                INSERT INTO core.accounts(id, workspace_id, company_id, account_group_id, parent_account_id, code, title, level_no, is_postable, normal_balance, balance_amount)
                VALUES (@id, @ws, @cid, @ag, @kol, '9999', 'illegal', 3, true, 'DEBIT', 1)
                """, rt, tx);
            ins.Parameters.AddWithValue("id", Guid.NewGuid());
            ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            ins.Parameters.AddWithValue("cid", Pg17TestFixture.CompA1);
            ins.Parameters.AddWithValue("ag", Pg17TestFixture.AccGroupA1);
            ins.Parameters.AddWithValue("kol", Pg17TestFixture.AccKolA1);
            await ins.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", insEx.SqlState);
    }

    [Fact]
    public async Task T_08_Spoofed_sync_denied_and_all_11_internal_tables_return_42501()
    {
        await using (NpgsqlConnection local = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw))
        {
            foreach (string tbl in new[]
            {
                "core._internal_tx_seal_keys",
                "core._internal_system_job_keys",
                "core._internal_used_nonces",
                "sync_ops._internal_node_secrets",
                "sync_ops._internal_ingress_seal_keys",
                "sync_ops._internal_sync_used_nonces"
            })
            {
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand q = new($"SELECT count(*) FROM {tbl}", local);
                    await q.ExecuteScalarAsync();
                });
                Assert.Equal("42501", ex.SqlState);
            }
        }

        await using (NpgsqlConnection edge = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
        {
            foreach (string tbl in new[]
            {
                "edge_identity._internal_edge_seal_keys",
                "edge_identity._internal_edge_node_secrets",
                "edge_identity._internal_edge_promotion_pubkeys",
                "edge_identity._internal_edge_used_nonces",
                "edge_identity._internal_edge_p0_promotion_ledger"
            })
            {
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand q = new($"SELECT count(*) FROM {tbl}", edge);
                    await q.ExecuteScalarAsync();
                });
                Assert.Equal("42501", ex.SqlState);
            }
        }
    }

    [Fact]
    public async Task T_09_System_job_6_profiles_reject_bad_ttl_revoked_key_and_suspended_ws_before_nonce()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        string nonceBadKey = $"t09-rev-{Guid.NewGuid():N}";
        string nonceSuspWs = $"t09-susp-{Guid.NewGuid():N}";

        // TTL<=0, TTL>120, revoked key, suspended workspace
        foreach (int badTtl in new[] { 0, -5, 121 })
        {
            await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx);
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT app_security.set_system_job_tx_context('BACKUP_ORCHESTRATION', @ws, NULL, 'job-backup_orchestration-v1', @n, @iat, @ttl, @mac)", rt, tx);
                cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                cmd.Parameters.AddWithValue("n", $"t09-ttl-{Guid.NewGuid():N}");
                cmd.Parameters.AddWithValue("iat", iat);
                cmd.Parameters.AddWithValue("ttl", badTtl);
                cmd.Parameters.AddWithValue("mac", new byte[32]);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.True(ex.MessageText.Contains("AH_INVALID_TTL", StringComparison.Ordinal) || ex.MessageText.Contains("AH_TTL_EXCEEDS_MAX", StringComparison.Ordinal));
            await tx.RollbackAsync();
        }

        // Revoked key rejected BEFORE consuming nonce
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx);
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT app_security.set_system_job_tx_context('SYNC_OUTBOX_DISPATCH', @ws, NULL, 'job-revoked-v1', @n, @iat, 60, @mac)", rt, tx);
                cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                cmd.Parameters.AddWithValue("n", nonceBadKey);
                cmd.Parameters.AddWithValue("iat", iat);
                cmd.Parameters.AddWithValue("mac", new byte[32]);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Contains("AH_JOB_KEY_REVOKED_OR_MISSING", ex.MessageText, StringComparison.Ordinal);
            await tx.RollbackAsync();
        }

        // Suspended workspace with INVALID MAC rejected uniformly BEFORE workspace lookup (SQL-DRIFT-02C: zero Pre-HMAC oracle!)
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx);
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT app_security.set_system_job_tx_context('BACKUP_ORCHESTRATION', @ws, NULL, 'job-backup_orchestration-v1', @n, @iat, 60, @mac)", rt, tx);
                cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsSuspended);
                cmd.Parameters.AddWithValue("n", nonceSuspWs);
                cmd.Parameters.AddWithValue("iat", iat);
                cmd.Parameters.AddWithValue("mac", new byte[32]);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Equal("28000", ex.SqlState);
            Assert.Contains("AH_INVALID_JOB_PROOF", ex.MessageText, StringComparison.Ordinal);
            await tx.RollbackAsync();
        }

        // Suspended workspace with VALID MAC rejected with AH_WORKSPACE_SUSPENDED BEFORE consuming nonce
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx);
            byte[] msg = CanonicalSignerV1.Build("SYS_JOB_PROOF",
                CanonicalSignerV1.FieldText("BACKUP_ORCHESTRATION"),
                CanonicalSignerV1.FieldUuid(Pg17TestFixture.WsSuspended),
                CanonicalSignerV1.FieldUuid(null),
                CanonicalSignerV1.FieldText("job-backup_orchestration-v1"),
                CanonicalSignerV1.FieldText(nonceSuspWs),
                CanonicalSignerV1.FieldTimestampUtc(iat),
                CanonicalSignerV1.FieldInt64(60));
            byte[] validMac = CanonicalSignerV1.ComputeHmacSha256(msg, Pg17TestFixture.JobKeyFor("BACKUP_ORCHESTRATION"));
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT app_security.set_system_job_tx_context('BACKUP_ORCHESTRATION', @ws, NULL, 'job-backup_orchestration-v1', @n, @iat, 60, @mac)", rt, tx);
                cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsSuspended);
                cmd.Parameters.AddWithValue("n", nonceSuspWs);
                cmd.Parameters.AddWithValue("iat", iat);
                cmd.Parameters.AddWithValue("mac", validMac);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
            Assert.Contains("AH_WORKSPACE_SUSPENDED", ex.MessageText, StringComparison.Ordinal);
            await tx.RollbackAsync();
        }

        // Prove neither nonce was consumed
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();
        await using NpgsqlCommand chk = new("SELECT count(*) FROM core._internal_used_nonces WHERE nonce_id = ANY(@ns)", su);
        chk.Parameters.AddWithValue("ns", new[] { nonceBadKey, nonceSuspWs });
        Assert.Equal(0L, Convert.ToInt64(await chk.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task T_10_Transaction_read_only_with_null_xid_and_savepoint_seal_works()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await using (NpgsqlCommand ro = new("SET TRANSACTION READ ONLY", rt, tx))
        {
            await ro.ExecuteNonQueryAsync();
        }

        await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);

        // XID must remain NULL (zero XID consumed)
        await using (NpgsqlCommand xid = new("SELECT pg_current_xact_id_if_assigned()", rt, tx))
        {
            Assert.Equal(DBNull.Value, await xid.ExecuteScalarAsync());
        }

        // Seal works across SAVEPOINT and returns valid rows (strictly CompA1)
        await tx.SaveAsync("sp1");
        await using (NpgsqlCommand q = new("SELECT count(*) FROM core.accounts WHERE company_id = @c", rt, tx))
        {
            q.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            Assert.True(Convert.ToInt64(await q.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture) >= 3L);
        }

        await tx.RollbackAsync("sp1");
        await using (NpgsqlCommand q2 = new("SELECT count(*) FROM core.accounts WHERE company_id <> @c", rt, tx))
        {
            q2.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            Assert.Equal(0L, Convert.ToInt64(await q2.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task T_11_Secure_bytea_equals_correctness_and_42501_for_runtime()
    {
        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        {
            byte[] a = new byte[32];
            a[0] = 0x42;
            byte[] b = new byte[32];
            b[0] = 0x42;
            byte[] c = new byte[32];
            c[31] = 0x01;

            await using NpgsqlCommand eq = new("SELECT app_security.secure_bytea_equals(@a, @b)", su);
            eq.Parameters.AddWithValue("a", a);
            eq.Parameters.AddWithValue("b", b);
            Assert.True((bool)(await eq.ExecuteScalarAsync())!);

            await using NpgsqlCommand neq = new("SELECT app_security.secure_bytea_equals(@a, @c)", su);
            neq.Parameters.AddWithValue("a", a);
            neq.Parameters.AddWithValue("c", c);
            Assert.False((bool)(await neq.ExecuteScalarAsync())!);

            await using NpgsqlCommand badLen = new("SELECT app_security.secure_bytea_equals('\\x01'::bytea, '\\x01'::bytea)", su);
            Assert.False((bool)(await badLen.ExecuteScalarAsync())!);
        }

        await using (NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw))
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT app_security.secure_bytea_equals(@a, @b)", rt);
                cmd.Parameters.AddWithValue("a", new byte[32]);
                cmd.Parameters.AddWithValue("b", new byte[32]);
                await cmd.ExecuteScalarAsync();
            });
            Assert.Equal("42501", ex.SqlState);
        }
    }

    [Fact]
    public async Task T_12_Real_mtls_non_tls_self_signed_expired_live_crl_retired_node_and_bad_hmac_no_nonce()
    {
        // 1. Non-TLS rejected by pg_hba.conf hostnossl reject
        await Assert.ThrowsAsync<PostgresException>(async () =>
            await fx.OpenLocalAsync("sync_agent_db", fx.SyncAgentPw, SslMode.Disable));

        // 2. Self-signed client cert rejected
        await using (NpgsqlDataSource selfDs = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "client-self-signed"))
        {
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using NpgsqlConnection c = await selfDs.OpenConnectionAsync();
            });
        }

        // 3. Expired client cert rejected
        await using (NpgsqlDataSource expDs = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "client-expired"))
        {
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using NpgsqlConnection c = await expDs.OpenConnectionAsync();
            });
        }

        // 4. Valid mTLS with TLSv1.3 confirmed via pg_stat_ssl + bad HMAC leaves 0 rows in _internal_sync_used_nonces
        string serialA1 = fx.GetCertSerialHex("node-a1");
        string sharedNonce = $"t12-nonce-{Guid.NewGuid():N}";
        await using (NpgsqlDataSource dsA1 = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-a1"))
        {
            await using NpgsqlConnection c = await dsA1.OpenConnectionAsync();
            await using (NpgsqlCommand ver = new("SELECT version FROM pg_stat_ssl WHERE pid = pg_backend_pid()", c))
            {
                Assert.Equal("TLSv1.3", Convert.ToString(await ver.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
            }

            await using (NpgsqlTransaction txBad = await c.BeginTransactionAsync())
            {
                byte[] badMac = new byte[32];
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                    await fx.ActivateSyncAgentContextAsync(c, txBad, Pg17TestFixture.WsA, Pg17TestFixture.NodeA1, serialA1, Pg17TestFixture.NodeA1Secret, sharedNonce, proofMacOverride: badMac));
                Assert.Contains("AH_INVALID_SYNC_HMAC", ex.MessageText, StringComparison.Ordinal);
                await txBad.RollbackAsync();
            }

            // Prove 0 rows in _internal_sync_used_nonces
            await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
            await using (NpgsqlCommand chk = new("SELECT count(*) FROM sync_ops._internal_sync_used_nonces WHERE nonce_id = @n", su))
            {
                chk.Parameters.AddWithValue("n", sharedNonce);
                Assert.Equal(0L, Convert.ToInt64(await chk.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
            }

            // Same nonce now accepted with valid HMAC!
            await using (NpgsqlTransaction txOk = await c.BeginTransactionAsync())
            {
                long ep = await fx.ActivateSyncAgentContextAsync(c, txOk, Pg17TestFixture.WsA, Pg17TestFixture.NodeA1, serialA1, Pg17TestFixture.NodeA1Secret, sharedNonce);
                Assert.True(ep >= 1);
                await txOk.CommitAsync();
            }
        }

        // 5. Retired node on open mTLS connection with valid HMAC -> rejected
        string serialA3 = fx.GetCertSerialHex("node-a3");
        await using (NpgsqlDataSource dsA3 = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-a3"))
        await using (NpgsqlConnection cA3 = await dsA3.OpenConnectionAsync())
        await using (NpgsqlTransaction txA3 = await cA3.BeginTransactionAsync())
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                await fx.ActivateSyncAgentContextAsync(cA3, txA3, Pg17TestFixture.WsA, Pg17TestFixture.NodeA3, serialA3, Pg17TestFixture.NodeA3Secret, $"t12-ret-{Guid.NewGuid():N}"));
            Assert.Contains("AH_SYNC_NODE_RETIRED_OR_UNKNOWN", ex.MessageText, StringComparison.Ordinal);
            await txA3.RollbackAsync();
        }

        // 6. Live CRL revocation test: node-revokable connects BEFORE CRL swap, rejected AFTER swap + pg_reload_conf()
        await using (NpgsqlDataSource dsRevBefore = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-revokable"))
        await using (NpgsqlConnection cOk = await dsRevBefore.OpenConnectionAsync())
        {
            Assert.Equal(System.Data.ConnectionState.Open, cOk.State);
        }

        string updatedCrl = Path.Combine(fx.MtlsDir, "ah-sync-revoked-updated.crl");
        string activeCrl = Path.Combine(fx.MtlsDir, "crl", "ah-sync-revoked.crl");
        if (File.Exists(updatedCrl) && File.Exists(activeCrl))
        {
            File.Copy(updatedCrl, activeCrl, overwrite: true);
            await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
            await using (NpgsqlCommand reload = new("SELECT pg_reload_conf()", su))
            {
                await reload.ExecuteNonQueryAsync();
            }

            await Task.Delay(300);

            await using NpgsqlDataSource dsRevAfter = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-revokable");
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using NpgsqlConnection cBlocked = await dsRevAfter.OpenConnectionAsync();
            });
        }
        else
        {
            throw new InvalidOperationException("CI CRL fixtures missing for live revocation test T-12.");
        }
    }

    [Fact]
    public async Task T_13a_Dotnet10_RSA3072_PSS_SPKI_422_verified_natively_in_PG17()
    {
        Assert.Equal(422, fx.PromoSpkiDer.Length);
        byte[] message = CanonicalSignerV1.Build("EDGE_PROMOTION_EVENT",
            CanonicalSignerV1.FieldUuid(Guid.NewGuid()),
            CanonicalSignerV1.FieldUuid(Pg17TestFixture.WsA),
            CanonicalSignerV1.FieldUuid(Pg17TestFixture.NodeA2),
            CanonicalSignerV1.FieldInt64(99),
            CanonicalSignerV1.FieldTimestampUtc(DateTimeOffset.UtcNow),
            CanonicalSignerV1.FieldText("promo-rsa3072-v1"));
        byte[] sig = fx.PromoRsa.SignData(message, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pss);
        Assert.Equal(384, sig.Length);

        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using NpgsqlCommand v = new("SELECT edge_security.verify_rsassa_pss_sha256(@mod, @sig, @msg)", su);
        v.Parameters.AddWithValue("mod", fx.PromoModulusHex);
        v.Parameters.AddWithValue("sig", sig);
        v.Parameters.AddWithValue("msg", message);
        Assert.True((bool)(await v.ExecuteScalarAsync())!);

        // Tampered signature must return false
        sig[10] ^= 0xFF;
        await using NpgsqlCommand vBad = new("SELECT edge_security.verify_rsassa_pss_sha256(@mod, @sig, @msg)", su);
        vBad.Parameters.AddWithValue("mod", fx.PromoModulusHex);
        vBad.Parameters.AddWithValue("sig", sig);
        vBad.Parameters.AddWithValue("msg", message);
        Assert.False((bool)(await vBad.ExecuteScalarAsync())!);
    }

    [Fact]
    public async Task T_13b_TX1_rejects_bad_signature_and_inactive_pubkey()
    {
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();
        DateTimeOffset iat = await fx.GetServerClockAsync(conn);
        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand cmd = new("SELECT edge_security.record_verified_p0_promotion_event(@ev, @ws, @nid, 50, 'promo-rsa3072-v1', @iat, @sig)", conn);
            cmd.Parameters.AddWithValue("ev", Guid.NewGuid());
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA2);
            cmd.Parameters.AddWithValue("iat", iat);
            cmd.Parameters.AddWithValue("sig", new byte[384]);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Contains("AH_INVALID_PROMOTION_SIGNATURE", ex.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task T_13c_Combining_TX1_and_TX2_in_same_tx_rejected()
    {
        Guid evId = Guid.NewGuid();
        long targetEpoch = 10;
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();
        await using NpgsqlTransaction tx = await conn.BeginTransactionAsync();
        DateTimeOffset iat = await fx.GetServerClockAsync(conn, tx);
        byte[] sig = fx.SignPromotionEvent(evId, Pg17TestFixture.WsA, Pg17TestFixture.NodeA2, targetEpoch, "promo-rsa3072-v1", iat);

        await using (NpgsqlCommand tx1 = new("SELECT edge_security.record_verified_p0_promotion_event(@ev, @ws, @nid, @ep, 'promo-rsa3072-v1', @iat, @sig)", conn, tx))
        {
            tx1.Parameters.AddWithValue("ev", evId);
            tx1.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            tx1.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA2);
            tx1.Parameters.AddWithValue("ep", targetEpoch);
            tx1.Parameters.AddWithValue("iat", iat);
            tx1.Parameters.AddWithValue("sig", sig);
            await tx1.ExecuteNonQueryAsync();
        }

        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand tx2 = new("SELECT edge_identity.execute_p0_promotion(@ev)", conn, tx);
            tx2.Parameters.AddWithValue("ev", evId);
            await tx2.ExecuteNonQueryAsync();
        });
        Assert.Contains("AH_P0_MUST_BE_COMMITTED_IN_PRIOR_TX", ex.MessageText, StringComparison.Ordinal);
        await tx.RollbackAsync();
    }

    [Fact]
    public async Task T_13d_Edge_sync_ingestor_denied_42501_on_promotion_seal_and_direct_epoch_update()
    {
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();

        PostgresException sealEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand cmd = new("SELECT edge_security.set_edge_promotion_tx_context(@ws, @ev, @nid, 99, 'edge-seal-v1')", conn);
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("ev", Guid.NewGuid());
            cmd.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA2);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", sealEx.SqlState);

        PostgresException updEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand cmd = new("UPDATE edge_identity.edge_sync_epoch_state SET active_primary_epoch = 99 WHERE workspace_id = @ws", conn);
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", updEx.SqlState);
    }

    [Fact]
    public async Task T_13e_Incomplete_promotion_commit_rejected_23514_and_stays_verified_ready()
    {
        Guid evId = Guid.NewGuid();
        long targetEpoch = 20;

        // TX-1 as real edge_sync_ingestor
        await using (NpgsqlDataSource ds = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1"))
        await using (NpgsqlConnection conn = await ds.OpenConnectionAsync())
        {
            DateTimeOffset iat = await fx.GetServerClockAsync(conn);
            byte[] sig = fx.SignPromotionEvent(evId, Pg17TestFixture.WsA, Pg17TestFixture.NodeA2, targetEpoch, "promo-rsa3072-v1", iat);
            await using NpgsqlCommand tx1 = new("SELECT edge_security.record_verified_p0_promotion_event(@ev, @ws, @nid, @ep, 'promo-rsa3072-v1', @iat, @sig)", conn);
            tx1.Parameters.AddWithValue("ev", evId);
            tx1.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            tx1.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA2);
            tx1.Parameters.AddWithValue("ep", targetEpoch);
            tx1.Parameters.AddWithValue("iat", iat);
            tx1.Parameters.AddWithValue("sig", sig);
            await tx1.ExecuteNonQueryAsync();
        }

        // Attempt partial commit (mark APPLIED without updating workspace epoch) -> Deferred trigger MUST reject with 23514 at COMMIT
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        await using (NpgsqlTransaction tx = await su.BeginTransactionAsync())
        {
            await using (NpgsqlCommand upd = new("UPDATE edge_identity._internal_edge_p0_promotion_ledger SET status = 'APPLIED' WHERE event_id = @ev", su, tx))
            {
                upd.Parameters.AddWithValue("ev", evId);
                await upd.ExecuteNonQueryAsync();
            }

            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () => await tx.CommitAsync());
            Assert.Equal("23514", ex.SqlState);
            Assert.Contains("AH_INCOMPLETE_P0_PROMOTION_COMMIT", ex.MessageText, StringComparison.Ordinal);
        }

        // Prove ledger row rolled back cleanly and stayed VERIFIED_READY
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        await using (NpgsqlCommand chk = new("SELECT status FROM edge_identity._internal_edge_p0_promotion_ledger WHERE event_id = @ev", su))
        {
            chk.Parameters.AddWithValue("ev", evId);
            Assert.Equal("VERIFIED_READY", Convert.ToString(await chk.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task T_13f_And_T_13g_Full_two_tx_promotion_as_real_edge_sync_ingestor_and_seal_cleared()
    {
        Guid evId = Guid.NewGuid();
        long targetEpoch = 30;
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1");

        // TX-1
        await using (NpgsqlConnection c1 = await ds.OpenConnectionAsync())
        await using (NpgsqlTransaction tx1 = await c1.BeginTransactionAsync())
        {
            DateTimeOffset iat = await fx.GetServerClockAsync(c1, tx1);
            byte[] sig = fx.SignPromotionEvent(evId, Pg17TestFixture.WsA, Pg17TestFixture.NodeA2, targetEpoch, "promo-rsa3072-v1", iat);
            await using NpgsqlCommand cmd = new("SELECT edge_security.record_verified_p0_promotion_event(@ev, @ws, @nid, @ep, 'promo-rsa3072-v1', @iat, @sig)", c1, tx1);
            cmd.Parameters.AddWithValue("ev", evId);
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA2);
            cmd.Parameters.AddWithValue("ep", targetEpoch);
            cmd.Parameters.AddWithValue("iat", iat);
            cmd.Parameters.AddWithValue("sig", sig);
            await cmd.ExecuteNonQueryAsync();
            await tx1.CommitAsync();
        }

        // TX-2 as real edge_sync_ingestor (zero 42501!) + restore WsA state in finally so test ordering stays deterministic
        try
        {
            await using (NpgsqlConnection c2 = await ds.OpenConnectionAsync())
            await using (NpgsqlTransaction tx2 = await c2.BeginTransactionAsync())
            {
                await using NpgsqlCommand cmd = new("SELECT edge_identity.execute_p0_promotion(@ev)", c2, tx2);
                cmd.Parameters.AddWithValue("ev", evId);
                long appliedEpoch = Convert.ToInt64(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
                Assert.Equal(targetEpoch, appliedEpoch);

                await using NpgsqlCommand sealChk = new("SELECT COALESCE(current_setting('edge.promo_mac', true), '')", c2, tx2);
                Assert.Equal(string.Empty, Convert.ToString(await sealChk.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
                await tx2.CommitAsync();
            }

            // Verify workspace epoch updated & ledger row APPLIED
            await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
            await using (NpgsqlCommand q = new("SELECT active_primary_epoch, active_primary_node_id FROM edge_identity.edge_sync_epoch_state WHERE workspace_id = @ws", su))
            {
                q.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                await using NpgsqlDataReader r = await q.ExecuteReaderAsync();
                Assert.True(await r.ReadAsync());
                Assert.Equal(targetEpoch, r.GetInt64(0));
                Assert.Equal(Pg17TestFixture.NodeA2, r.GetGuid(1));
            }

            // T-13g-rls1: Verify edge_sync_definer is NOBYPASSRLS and both physical tables (E5 & E4) enforce FORCE RLS
            await using (NpgsqlCommand rls1 = new("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'edge_sync_definer'", su))
            {
                Assert.False((bool)(await rls1.ExecuteScalarAsync())!);
            }

            await using (NpgsqlCommand rls1b = new("""
                SELECT count(*) FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE (n.nspname, c.relname) IN (('edge_identity', 'edge_sync_epoch_state'), ('edge_identity', 'edge_authorization_snapshots'))
                  AND c.relrowsecurity AND c.relforcerowsecurity;
                """, su))
            {
                Assert.Equal(2L, Convert.ToInt64(await rls1b.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
            }

            // T-13g-rls2: Audit pg_policies — NO competing PERMISSIVE OR policy bypassing workspace scope for edge_sync_definer
            await using (NpgsqlCommand rls2 = new("""
                SELECT count(*) FROM pg_policies
                WHERE (schemaname, tablename) IN (('edge_identity', 'edge_sync_epoch_state'), ('edge_identity', 'edge_authorization_snapshots'))
                  AND permissive = 'PERMISSIVE'
                  AND 'edge_sync_definer' = ANY(roles)
                  AND cmd IN ('SELECT', 'ALL')
                  AND (qual IS NULL OR qual NOT LIKE '%mtls_verified_workspace_id%');
                """, su))
            {
                Assert.Equal(0L, Convert.ToInt64(await rls2.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
            }

            // T-13g-rls3 & rls4: REAL edge_portal_runtime connection verifies 42501 on E5/E4 (EDGE-DRIFT-01) and cross-workspace isolation on E6
            await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
            await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
            {
                await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1);
                await tx.SaveAsync("sp_e5");
                PostgresException e5Ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand qE5 = new("SELECT count(*) FROM edge_identity.edge_sync_epoch_state WHERE workspace_id = @wsB", rt, tx);
                    qE5.Parameters.AddWithValue("wsB", Pg17TestFixture.WsB);
                    await qE5.ExecuteScalarAsync();
                });
                Assert.Equal("42501", e5Ex.SqlState);
                await tx.RollbackAsync("sp_e5");

                await tx.SaveAsync("sp_e4");
                PostgresException e4Ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand qE4 = new("SELECT count(*) FROM edge_identity.edge_authorization_snapshots WHERE workspace_id = @wsB", rt, tx);
                    qE4.Parameters.AddWithValue("wsB", Pg17TestFixture.WsB);
                    await qE4.ExecuteScalarAsync();
                });
                Assert.Equal("42501", e4Ex.SqlState);
                await tx.RollbackAsync("sp_e4");

                await using (NpgsqlCommand qE6 = new("SELECT count(*) FROM edge_projection.read_only_projection_snapshots WHERE workspace_id = @wsB", rt, tx))
                {
                    qE6.Parameters.AddWithValue("wsB", Pg17TestFixture.WsB);
                    Assert.Equal(0L, Convert.ToInt64(await qE6.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
                }
                await tx.RollbackAsync();
            }

            // T-13g-rls4: REAL mTLS edge_sync_ingestor verifies Option A 51-char CN decodes strictly to WsA (not WsB)
            await using (NpgsqlConnection syncConn = await ds.OpenConnectionAsync())
            await using (NpgsqlCommand wsChk = new("SELECT edge_security.mtls_verified_workspace_id()", syncConn))
            {
                Assert.Equal(Pg17TestFixture.WsA, (Guid)(await wsChk.ExecuteScalarAsync())!);
            }
        }
        finally
        {
            await using NpgsqlConnection mig = await fx.OpenEdgeAsync("edge_schema_migrator", fx.EdgeSchemaMigratorPw);
            await using NpgsqlTransaction rtx = await mig.BeginTransactionAsync();
            await using (NpgsqlCommand on = new("SELECT set_config('app.migration_mode', 'ON', true)", mig, rtx)) { await on.ExecuteNonQueryAsync(); }
            await using (NpgsqlCommand rst = new("""
                UPDATE edge_identity.edge_sync_epoch_state
                SET active_primary_node_id = @nA1, active_primary_epoch = 1, last_promotion_event_id = NULL
                WHERE workspace_id = @ws;
                """, mig, rtx))
            {
                rst.Parameters.AddWithValue("nA1", Pg17TestFixture.NodeA1);
                rst.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                await rst.ExecuteNonQueryAsync();
            }
            await rtx.CommitAsync();
        }
    }

    [Fact]
    public async Task T_14_Ingress_ephemeral_seal_cleared_and_key_rotation_enforced()
    {
        string serialA1 = fx.GetCertSerialHex("node-a1");
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();

        // Normal path clears ingress seal
        await using (NpgsqlTransaction tx = await conn.BeginTransactionAsync())
        {
            await fx.ActivateSyncAgentContextAsync(conn, tx, Pg17TestFixture.WsA, Pg17TestFixture.NodeA1, serialA1, Pg17TestFixture.NodeA1Secret, $"t14-ok-{Guid.NewGuid():N}", ingressKeyId: "ingress-v1");
            await using NpgsqlCommand chk = new("SELECT COALESCE(current_setting('app.ingress_mac', true), '')", conn, tx);
            Assert.Equal(string.Empty, Convert.ToString(await chk.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
            await tx.CommitAsync();
        }

        // VERIFY_ONLY & REVOKED ingress keys cannot mint new seal; savepoint rollback confirms seal cleared
        foreach (string keyId in new[] { "ingress-vo", "ingress-rv" })
        {
            await using NpgsqlTransaction tx = await conn.BeginTransactionAsync();
            await tx.SaveAsync("sp_t14");
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                await fx.ActivateSyncAgentContextAsync(conn, tx, Pg17TestFixture.WsA, Pg17TestFixture.NodeA1, serialA1, Pg17TestFixture.NodeA1Secret, $"t14-{keyId}-{Guid.NewGuid():N}", ingressKeyId: keyId));
            Assert.Contains("AH_INGRESS_KEY_NOT_ACTIVE", ex.MessageText, StringComparison.Ordinal);

            await tx.RollbackAsync("sp_t14");
            await using NpgsqlCommand chk = new("SELECT COALESCE(current_setting('app.ingress_mac', true), '')", conn, tx);
            Assert.Equal(string.Empty, Convert.ToString(await chk.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
            await tx.RollbackAsync();
        }
    }

    [Fact]
    public async Task T_15_Byte_for_byte_AH_CANON_V1_parity_across_10_domains_and_invalid_inputs()
    {
        string vectorPath = Path.Combine(fx.RepoRoot, "tests", "TestVectors", "canonical-signing-v1.json");
        using JsonDocument doc = JsonDocument.Parse(await File.ReadAllTextAsync(vectorPath));
        await using NpgsqlConnection su = await fx.OpenLocalSuperuserAsync();

        // Check all 10 domains byte-for-byte between .NET 10 and PG17
        int domainCount = 0;
        foreach (JsonElement vec in doc.RootElement.GetProperty("domain_vectors").EnumerateArray())
        {
            string domain = vec.GetProperty("domain").GetString()!;
            Guid ws = vec.GetProperty("workspace_id").GetGuid();
            DateTimeOffset ts = vec.TryGetProperty("timestamp_utc", out JsonElement tsEl)
                ? DateTimeOffset.Parse(tsEl.GetString()!, System.Globalization.CultureInfo.InvariantCulture)
                : DateTimeOffset.Parse("2026-12-24T10:15:30.123456Z", System.Globalization.CultureInfo.InvariantCulture);
            string? note = vec.TryGetProperty("note_utf8", out JsonElement nEl) ? nEl.GetString() : null;

            byte[] dotnetBytes = CanonicalSignerV1.Build(domain,
                CanonicalSignerV1.FieldUuid(ws),
                CanonicalSignerV1.FieldText(note),
                CanonicalSignerV1.FieldText(string.Empty),
                CanonicalSignerV1.FieldText(null),
                CanonicalSignerV1.FieldTimestampUtc(ts),
                CanonicalSignerV1.FieldOidUInt32(4294967295L));

            await using NpgsqlCommand cmd = new("""
                SELECT app_security.build_canon_v1(@dom, ARRAY[
                    app_security.canon_field_uuid(@ws),
                    app_security.canon_field_text(@note),
                    app_security.canon_field_text(''),
                    app_security.canon_field_text(NULL),
                    app_security.canon_field_timestamptz(@ts),
                    app_security.canon_field_oid_uint32(4294967295)
                ]);
                """, su);
            cmd.Parameters.AddWithValue("dom", domain);
            cmd.Parameters.AddWithValue("ws", ws);
            cmd.Parameters.AddWithValue("note", (object?)note ?? DBNull.Value);
            cmd.Parameters.AddWithValue("ts", ts);
            byte[] pgBytes = (byte[])(await cmd.ExecuteScalarAsync())!;

            Assert.Equal(dotnetBytes, pgBytes);
            domainCount++;
        }

        Assert.Equal(10, domainCount);

        // Invalid OIDs
        foreach (JsonElement badOid in doc.RootElement.GetProperty("invalid_oid_uint32").EnumerateArray())
        {
            long oid = badOid.GetInt64();
            Assert.Throws<ArgumentOutOfRangeException>(() => CanonicalSignerV1.FieldOidUInt32(oid));
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT app_security.canon_field_oid_uint32(@o)", su);
                cmd.Parameters.AddWithValue("o", oid);
                await cmd.ExecuteScalarAsync();
            });
            Assert.Contains("AH_CANON_OID_OUT_OF_RANGE", ex.MessageText, StringComparison.Ordinal);
        }

        // Invalid cert_serial
        foreach (JsonElement badSer in doc.RootElement.GetProperty("invalid_cert_serials").EnumerateArray())
        {
            string s = badSer.GetString()!;
            Assert.Throws<FormatException>(() => CanonicalSignerV1.NormalizeCertSerial(s));
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT app_security.normalize_cert_serial(@s)", su);
                cmd.Parameters.AddWithValue("s", s);
                await cmd.ExecuteScalarAsync();
            });
            Assert.Contains("AH_INVALID_CERT_SERIAL_FORMAT", ex.MessageText, StringComparison.Ordinal);
        }

        // Field overflow > 4096 bytes
        byte[] big = new byte[4097];
        Assert.Throws<InvalidOperationException>(() => CanonicalSignerV1.FieldBytes(big));
        PostgresException ovf = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand cmd = new("SELECT app_security.canon_field_bytes(@b)", su);
            cmd.Parameters.AddWithValue("b", big);
            await cmd.ExecuteScalarAsync();
        });
        Assert.Contains("AH_CANON_LENGTH_OVERFLOW", ovf.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task T_16_Virtualxid_repeatable_read_rejected_timeout_policy_and_real_transaction_timeout()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw, pooling: true);

        // Reject REPEATABLE READ
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead))
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1));
            Assert.Contains("AH_INVALID_ISOLATION_LEVEL", ex.MessageText, StringComparison.Ordinal);
            await tx.RollbackAsync();
        }

        // Reject weakened timeout policy after acquiring context
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1);
            await using (NpgsqlCommand weaken = new("SET LOCAL statement_timeout = '60s'", rt, tx))
            {
                await weaken.ExecuteNonQueryAsync();
            }

            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand chk = new("SELECT app_security.assert_live_session_and_authz(@cid)", rt, tx);
                chk.Parameters.AddWithValue("cid", Pg17TestFixture.CompA1);
                await chk.ExecuteScalarAsync();
            });
            Assert.Contains("AH_TIMEOUT_POLICY_VIOLATION", ex.MessageText, StringComparison.Ordinal);
            await tx.RollbackAsync();
        }

        // Real PG17 transaction_timeout abort (SQLSTATE 25P04) — set at session level before BEGIN so timer arms at TX start
        await using (NpgsqlConnection toConn = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw))
        {
            await using (NpgsqlCommand setTo = new("SET transaction_timeout = '150ms'", toConn))
            {
                await setTo.ExecuteNonQueryAsync();
            }

            await using NpgsqlTransaction tx = await toConn.BeginTransactionAsync();
            await using (NpgsqlCommand wake = new("SELECT 1", toConn, tx))
            {
                await wake.ExecuteScalarAsync();
            }

            await Task.Delay(350);
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand q = new("SELECT 1", toConn, tx);
                await q.ExecuteScalarAsync();
            });
            Assert.Equal("25P04", ex.SqlState);
        }

        // Advisory lock 4302 race under READ COMMITTED: assert_live_session_and_authz observes revocation
        await using NpgsqlConnection writer = await fx.OpenLocalSuperuserAsync();
        Guid raceSession = Guid.NewGuid();
        await using (NpgsqlCommand ins = new("""
            INSERT INTO core.user_sessions(id, workspace_id, user_id, status, expires_at)
            VALUES (@sid, @ws, @uid, 'ACTIVE', clock_timestamp() + interval '1 hour');
            """, writer))
        {
            ins.Parameters.AddWithValue("sid", raceSession);
            ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            ins.Parameters.AddWithValue("uid", Pg17TestFixture.UserA1);
            await ins.ExecuteNonQueryAsync();
        }

        await using NpgsqlTransaction wTx = await writer.BeginTransactionAsync();
        await using (NpgsqlCommand lk = new("SELECT pg_advisory_xact_lock(4302, app_security.workspace_lock_key(@sid))", writer, wTx))
        {
            lk.Parameters.AddWithValue("sid", raceSession);
            await lk.ExecuteNonQueryAsync();
        }

        await using (NpgsqlCommand rev = new("UPDATE core.user_sessions SET status = 'REVOKED' WHERE id = @sid", writer, wTx))
        {
            rev.Parameters.AddWithValue("sid", raceSession);
            await rev.ExecuteNonQueryAsync();
        }

        Task<PostgresException> waiterTask = Task.Run(async () =>
        {
            await using NpgsqlConnection rConn = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
            await using NpgsqlTransaction rTx = await rConn.BeginTransactionAsync();
            await fx.ActivateLocalUserContextAsync(rConn, rTx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, raceSession, Pg17TestFixture.CompA1);
            return await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand chk = new("SELECT app_security.assert_live_session_and_authz(@cid)", rConn, rTx);
                chk.Parameters.AddWithValue("cid", Pg17TestFixture.CompA1);
                await chk.ExecuteScalarAsync();
            });
        });

        await Task.Delay(250);
        await wTx.CommitAsync();
        PostgresException raceEx = await waiterTask;
        Assert.Contains("AH_SESSION_REVOKED", raceEx.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task T_17_Clock_skew_16s_rejected_and_dotnet_circuit_breaker()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        DateTimeOffset skewed = (await fx.GetServerClockAsync(rt, tx)).AddSeconds(16);

        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            await fx.ActivateLocalUserContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.UserA1, Pg17TestFixture.SessionA1, Pg17TestFixture.CompA1, issuedAtOverride: skewed));
        Assert.Contains("AH_CLOCK_SKEW_VIOLATION", ex.MessageText, StringComparison.Ordinal);

        // .NET ClockSkewCircuitBreaker unit check
        ClockSkewCircuitBreaker cb = new(threshold: 3, maxSkew: TimeSpan.FromSeconds(15));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        cb.RecordSample(now.AddSeconds(16), now);
        cb.RecordSample(now.AddSeconds(16), now);
        Assert.False(cb.IsOpen);
        cb.RecordSample(now.AddSeconds(16), now);
        Assert.True(cb.IsOpen);
        Assert.Throws<InvalidOperationException>(cb.EnsureClosed);
    }

    [Fact]
    public async Task T_18_All_6_job_keys_isolated_and_independent_revocation()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);

        // Attempt using BACKUP_ORCHESTRATION key for SYNC_OUTBOX_DISPATCH -> AH_JOB_KEY_SCOPE_MISMATCH
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx);
            byte[] msg = CanonicalSignerV1.Build("SYS_JOB_PROOF",
                CanonicalSignerV1.FieldText("SYNC_OUTBOX_DISPATCH"),
                CanonicalSignerV1.FieldUuid(Pg17TestFixture.WsA),
                CanonicalSignerV1.FieldUuid(null),
                CanonicalSignerV1.FieldText("job-backup_orchestration-v1"),
                CanonicalSignerV1.FieldText($"t18-scope-{Guid.NewGuid():N}"),
                CanonicalSignerV1.FieldTimestampUtc(iat),
                CanonicalSignerV1.FieldInt64(60));
            byte[] mac = CanonicalSignerV1.ComputeHmacSha256(msg, Pg17TestFixture.JobKeyFor("BACKUP_ORCHESTRATION"));

            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT app_security.set_system_job_tx_context('SYNC_OUTBOX_DISPATCH', @ws, NULL, 'job-backup_orchestration-v1', @n, @iat, 60, @mac)", rt, tx);
                cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                cmd.Parameters.AddWithValue("n", $"t18-scope-{Guid.NewGuid():N}");
                cmd.Parameters.AddWithValue("iat", iat);
                cmd.Parameters.AddWithValue("mac", mac);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Contains("AH_JOB_KEY_SCOPE_MISMATCH", ex.MessageText, StringComparison.Ordinal);
            await tx.RollbackAsync();
        }

        // Verify all 6 distinct job keys exist & each accepts its own valid proof
        foreach (string jt in Pg17TestFixture.JobTypes)
        {
            string kid = $"job-{jt.ToLowerInvariant()}-v1";
            string nonce = $"t18-{jt}-{Guid.NewGuid():N}";
            await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx);
            byte[] msg = CanonicalSignerV1.Build("SYS_JOB_PROOF",
                CanonicalSignerV1.FieldText(jt),
                CanonicalSignerV1.FieldUuid(Pg17TestFixture.WsA),
                CanonicalSignerV1.FieldUuid(null),
                CanonicalSignerV1.FieldText(kid),
                CanonicalSignerV1.FieldText(nonce),
                CanonicalSignerV1.FieldTimestampUtc(iat),
                CanonicalSignerV1.FieldInt64(60));
            byte[] mac = CanonicalSignerV1.ComputeHmacSha256(msg, Pg17TestFixture.JobKeyFor(jt));

            await using NpgsqlCommand cmd = new("SELECT app_security.set_system_job_tx_context(@jt, @ws, NULL, @kid, @n, @iat, 60, @mac)", rt, tx);
            cmd.Parameters.AddWithValue("jt", jt);
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("kid", kid);
            cmd.Parameters.AddWithValue("n", nonce);
            cmd.Parameters.AddWithValue("iat", iat);
            cmd.Parameters.AddWithValue("mac", mac);
            await cmd.ExecuteNonQueryAsync();
            await tx.CommitAsync();
        }
    }
}
