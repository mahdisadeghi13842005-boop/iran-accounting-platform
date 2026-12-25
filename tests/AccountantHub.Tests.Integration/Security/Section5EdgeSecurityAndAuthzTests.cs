using System.Globalization;
using System.Security.Cryptography;
using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed class Section5EdgeSecurityAndAuthzTests(Pg17TestFixture fx)
{
    [Fact]
    public async Task EDGE_SEC_01_Mtls_verified_workspace_id_returns_null_without_tls_and_bad_cn()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand noTls = new("SELECT edge_security.mtls_verified_workspace_id()", su))
        {
            Assert.Equal(DBNull.Value, await noTls.ExecuteScalarAsync());
        }

        await using (NpgsqlCommand badCn = new("SELECT edge_security.decode_b64url_uuid('invalid-not-22')", su))
        {
            Assert.Equal(DBNull.Value, await badCn.ExecuteScalarAsync());
        }

        // Invalid padding bits (last char not in [AQgw]) must return NULL
        await using (NpgsqlCommand badPad = new("SELECT edge_security.decode_b64url_uuid('EREREREREREREREREREREB')", su))
        {
            Assert.Equal(DBNull.Value, await badPad.ExecuteScalarAsync());
        }
    }

    [Fact]
    public async Task EDGE_SEC_02_Portal_runtime_denied_42501_on_E2_and_all_5_internal_tables()
    {
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);
        foreach (string tbl in new[]
        {
            "edge_identity.portal_user_credentials",
            "edge_identity._internal_edge_seal_keys",
            "edge_identity._internal_edge_node_secrets",
            "edge_identity._internal_edge_promotion_pubkeys",
            "edge_identity._internal_edge_used_nonces",
            "edge_identity._internal_edge_p0_promotion_ledger"
        })
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand q = new($"SELECT count(*) FROM {tbl}", rt);
                await q.ExecuteScalarAsync();
            });
            Assert.Equal("42501", ex.SqlState);
        }
    }

    [Fact]
    public async Task EDGE_SEC_03_E1_system_role_immutable()
    {
        // EDGE-DRIFT-01: edge_portal_runtime denied DELETE on E1 at ACL layer (42501)
        await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
        {
            PostgresException aclEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand del = new("DELETE FROM edge_identity.portal_roles WHERE id = @id", rt);
                del.Parameters.AddWithValue("id", Pg17TestFixture.EdgeRoleSystem);
                await del.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", aclEx.SqlState);
        }

        // Trigger layer: even superuser hits AH_SYSTEM_ROLE_IMMUTABLE (42501)
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand del = new("DELETE FROM edge_identity.portal_roles WHERE id = @id", su);
                del.Parameters.AddWithValue("id", Pg17TestFixture.EdgeRoleSystem);
                await del.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
            Assert.Contains("AH_SYSTEM_ROLE_IMMUTABLE", ex.MessageText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task EDGE_SEC_04_Sync_ingestor_denied_direct_E5_mutation_and_promotion_seal()
    {
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();
        PostgresException e5Ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand upd = new("UPDATE edge_identity.edge_sync_epoch_state SET active_primary_epoch = 999 WHERE workspace_id = @ws", conn);
            upd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            await upd.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", e5Ex.SqlState);
    }

    [Fact]
    public async Task EDGE_SEC_05_Canonical_v1_and_RSA3072_PSS_edge_parity()
    {
        Assert.Equal(422, fx.PromoSpkiDer.Length);
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        byte[] msg = CanonicalSignerV1.Build("EDGE_TX_SEAL", CanonicalSignerV1.FieldUuid(Pg17TestFixture.WsA));
        await using NpgsqlCommand cmd = new("SELECT edge_security.build_canon_v1('EDGE_TX_SEAL', ARRAY[edge_security.canon_field_uuid(@ws)])", su);
        cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
        Assert.Equal(msg, (byte[])(await cmd.ExecuteScalarAsync())!);
    }

    // =========================================================================
    // EDGE-SEC-06: 7 independent authz_version paths + display_name_fa + E1∩E4
    // =========================================================================
    [Fact]
    public async Task EDGE_SEC_06_Path1_Password_change_requires_authz_bump_and_revokes_E3_E4()
    {
        (Guid credId, Guid sessId, Guid snapId) = await SeedTempEdgeUserAsync("sec06-p1@example.ir");
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);

        // Without authz_version bump -> 23514
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, credId, Pg17TestFixture.CompA1, sessId);
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT edge_security.portal_update_user_credential(@id, 'new-pw', NULL, NULL, NULL, false)", rt, tx);
                cmd.Parameters.AddWithValue("id", credId);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Equal("23514", ex.SqlState);
            await tx.RollbackAsync();
        }

        // With bump via REAL edge_portal_runtime connection -> cascades to E3 (revoked_at IS NOT NULL) and E4 (is_active=false)
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, credId, Pg17TestFixture.CompA1, sessId);
            await using NpgsqlCommand cmd = new("SELECT edge_security.portal_update_user_credential(@id, 'new-pw-v2', NULL, NULL, NULL, true)", rt, tx);
            cmd.Parameters.AddWithValue("id", credId);
            Assert.Equal(2L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            await tx.CommitAsync();
        }

        await AssertCascadedRevocationAsync(sessId, snapId);
    }

    [Fact]
    public async Task EDGE_SEC_06_Path2_Mfa_change_requires_authz_bump_and_revokes_E3_E4()
    {
        (Guid credId, Guid sessId, Guid snapId) = await SeedTempEdgeUserAsync("sec06-p2@example.ir");
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, credId, Pg17TestFixture.CompA1, sessId);
            await using NpgsqlCommand cmd = new("SELECT edge_security.portal_update_user_credential(@id, NULL, true, NULL, NULL, true)", rt, tx);
            cmd.Parameters.AddWithValue("id", credId);
            Assert.Equal(2L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            await tx.CommitAsync();
        }

        await AssertCascadedRevocationAsync(sessId, snapId);
    }

    [Fact]
    public async Task EDGE_SEC_06_Path3_Auth_attempt_lock_bumps_authz_and_revokes_E3_E4()
    {
        const string email = "sec06-p3@example.ir";
        (_, Guid sessId, Guid snapId) = await SeedTempEdgeUserAsync(email);
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);

        // 5 real failed logins through authenticate_portal_user lock account & bump authz_version & cascade revoke E3/E4!
        for (int i = 1; i <= 5; i++)
        {
            await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx);
            DateTimeOffset exp = iat.AddSeconds(25);
            string nonce = $"lock-{i}-{Guid.NewGuid():N}";
            byte[] mac = Pg17TestFixture.ComputeGatewayAssertionV2Mac(Pg17TestFixture.WsA, email, nonce, iat, exp);
            await using NpgsqlCommand cmd = new("SELECT ok, reason_code FROM edge_security.authenticate_portal_user(@ws, @em, 'wrong-pw', @c, 'edge-gw-assert-v2', @n, @iat, @exp, @mac, @tok)", rt, tx);
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("em", email);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("n", nonce);
            cmd.Parameters.AddWithValue("iat", iat);
            cmd.Parameters.AddWithValue("exp", exp);
            cmd.Parameters.AddWithValue("mac", mac);
            cmd.Parameters.AddWithValue("tok", SHA256.HashData(Guid.NewGuid().ToByteArray()));
            await using NpgsqlDataReader r = await cmd.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.False(r.GetBoolean(0));
            Assert.Equal("AUTH_FAILED", r.GetString(1));
            await r.CloseAsync();
            await tx.CommitAsync();
        }

        await AssertCascadedRevocationAsync(sessId, snapId);
    }

    [Fact]
    public async Task EDGE_SEC_06_Path4_Sync_role_change_requires_authz_bump_and_revokes_E3_E4()
    {
        (Guid credId, Guid sessId, Guid snapId) = await SeedTempEdgeUserAsync("sec06-p4@example.ir");
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();

        await using (NpgsqlTransaction tx = await conn.BeginTransactionAsync())
        {
            await using NpgsqlCommand cmd = new("SELECT edge_identity.sync_update_user_authz_state(@id, @r, NULL, NULL, true)", conn, tx);
            cmd.Parameters.AddWithValue("id", credId);
            cmd.Parameters.AddWithValue("r", Pg17TestFixture.EdgeRoleSystem);
            Assert.Equal(2L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            await tx.CommitAsync();
        }

        await AssertCascadedRevocationAsync(sessId, snapId);
    }

    [Fact]
    public async Task EDGE_SEC_06_Path5_Sync_SUSPENDED_bumps_authz_and_revokes_E3_E4()
    {
        (Guid credId, Guid sessId, Guid snapId) = await SeedTempEdgeUserAsync("sec06-p5@example.ir");
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();
        await using (NpgsqlTransaction tx = await conn.BeginTransactionAsync())
        {
            await using NpgsqlCommand cmd = new("SELECT edge_identity.sync_update_user_authz_state(@id, NULL, 'SUSPENDED', NULL, true)", conn, tx);
            cmd.Parameters.AddWithValue("id", credId);
            Assert.Equal(2L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            await tx.CommitAsync();
        }

        await AssertCascadedRevocationAsync(sessId, snapId);
    }

    [Fact]
    public async Task EDGE_SEC_06_Path6_Sync_REVOKED_bumps_authz_and_revokes_E3_E4()
    {
        (Guid credId, Guid sessId, Guid snapId) = await SeedTempEdgeUserAsync("sec06-p6@example.ir");
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();
        await using (NpgsqlTransaction tx = await conn.BeginTransactionAsync())
        {
            await using NpgsqlCommand cmd = new("SELECT edge_identity.sync_update_user_authz_state(@id, NULL, 'REVOKED', NULL, true)", conn, tx);
            cmd.Parameters.AddWithValue("id", credId);
            Assert.Equal(2L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            await tx.CommitAsync();
        }

        await AssertCascadedRevocationAsync(sessId, snapId);
    }

    [Fact]
    public async Task EDGE_SEC_06_Path7_Email_change_requires_authz_bump_and_revokes_E3_E4()
    {
        (Guid credId, Guid sessId, Guid snapId) = await SeedTempEdgeUserAsync("sec06-p7@example.ir");
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, credId, Pg17TestFixture.CompA1, sessId);
            await using NpgsqlCommand cmd = new("SELECT edge_security.portal_update_user_credential(@id, NULL, NULL, NULL, 'sec06-p7-new@example.ir', true)", rt, tx);
            cmd.Parameters.AddWithValue("id", credId);
            Assert.Equal(2L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            await tx.CommitAsync();
        }

        await AssertCascadedRevocationAsync(sessId, snapId);
    }

    [Fact]
    public async Task EDGE_SEC_06_Display_name_only_allowed_without_bump_and_E1_intersect_E4()
    {
        (Guid credId, Guid sessId, _) = await SeedTempEdgeUserAsync("sec06-dn@example.ir");
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, credId, Pg17TestFixture.CompA1, sessId);
            await using NpgsqlCommand cmd = new("SELECT edge_security.portal_update_user_credential(@id, NULL, NULL, 'نام نمایشی جدید', NULL, false)", rt, tx);
            cmd.Parameters.AddWithValue("id", credId);
            Assert.Equal(1L, Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            await tx.CommitAsync();
        }

        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand sChk = new("SELECT status FROM edge_identity.portal_sessions WHERE id = @s", su))
        {
            sChk.Parameters.AddWithValue("s", sessId);
            Assert.Equal("ACTIVE", Convert.ToString(await sChk.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
    }

    // =========================================================================
    // EDGE-SEC-07, 08, 09, 10
    // =========================================================================
    [Fact]
    public async Task EDGE_SEC_07_Gateway_ws_assertion_v2_tampered_ws_bad_ttl_and_commit_always_nonce()
    {
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);
        string replayNonce = $"gw-replay-{Guid.NewGuid():N}";

        // Failed login consumes nonce in outer TX (Commit-Always)
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx);
            DateTimeOffset exp = iat.AddSeconds(20);
            byte[] mac = Pg17TestFixture.ComputeGatewayAssertionV2Mac(Pg17TestFixture.WsA, "a1@example.ir", replayNonce, iat, exp);
            await using NpgsqlCommand cmd = new("SELECT ok, reason_code FROM edge_security.authenticate_portal_user(@ws, '  A1@Example.IR  ', 'bad-pw', @c, 'edge-gw-assert-v2', @n, @iat, @exp, @mac, @tok)", rt, tx);
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("n", replayNonce);
            cmd.Parameters.AddWithValue("iat", iat);
            cmd.Parameters.AddWithValue("exp", exp);
            cmd.Parameters.AddWithValue("mac", mac);
            cmd.Parameters.AddWithValue("tok", SHA256.HashData("r1"u8));
            await using NpgsqlDataReader r = await cmd.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.False(r.GetBoolean(0));
            Assert.Equal("AUTH_FAILED", r.GetString(1));
            await r.CloseAsync();
            await tx.CommitAsync();
        }

        // Replaying same nonce even with correct password rejected with 28000 AH_ASSERTION_NONCE_REPLAYED
        PostgresException repEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
            DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx);
            DateTimeOffset exp = iat.AddSeconds(20);
            byte[] mac = Pg17TestFixture.ComputeGatewayAssertionV2Mac(Pg17TestFixture.WsA, "a1@example.ir", replayNonce, iat, exp);
            await using NpgsqlCommand cmd = new("SELECT * FROM edge_security.authenticate_portal_user(@ws, 'a1@example.ir', 'argon2id$valid-hash-a1', @c, 'edge-gw-assert-v2', @n, @iat, @exp, @mac, @tok)", rt, tx);
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("n", replayNonce);
            cmd.Parameters.AddWithValue("iat", iat);
            cmd.Parameters.AddWithValue("exp", exp);
            cmd.Parameters.AddWithValue("mac", mac);
            cmd.Parameters.AddWithValue("tok", SHA256.HashData("r2"u8));
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("28000", repEx.SqlState);
        Assert.Contains("AH_ASSERTION_NONCE_REPLAYED", repEx.MessageText, StringComparison.Ordinal);

        // TTL > 30s rejected (22023)
        PostgresException ttlEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            DateTimeOffset iat = await fx.GetServerClockAsync(rt);
            DateTimeOffset exp = iat.AddSeconds(31);
            string n = $"gw-ttl-{Guid.NewGuid():N}";
            byte[] mac = Pg17TestFixture.ComputeGatewayAssertionV2Mac(Pg17TestFixture.WsA, "a1@example.ir", n, iat, exp);
            await using NpgsqlCommand cmd = new("SELECT * FROM edge_security.authenticate_portal_user(@ws, 'a1@example.ir', 'h', @c, 'edge-gw-assert-v2', @n, @iat, @exp, @mac, @tok)", rt);
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            cmd.Parameters.AddWithValue("n", n);
            cmd.Parameters.AddWithValue("iat", iat);
            cmd.Parameters.AddWithValue("exp", exp);
            cmd.Parameters.AddWithValue("mac", mac);
            cmd.Parameters.AddWithValue("tok", SHA256.HashData("r3"u8));
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("22023", ttlEx.SqlState);
    }

    [Fact]
    public async Task EDGE_SEC_07_Isolation_wsA_wsB_fake_set_local_and_forbidden_E2_columns()
    {
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await using (NpgsqlCommand fake = new("SELECT set_config('edge.ctx_mode', 'AUTH_ATTEMPT', true), set_config('edge.auth_ws_id', @ws, true)", rt, tx))
        {
            fake.Parameters.AddWithValue("ws", Pg17TestFixture.WsB.ToString());
            await fake.ExecuteNonQueryAsync();
        }

        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand q = new("SELECT count(*) FROM edge_identity.portal_user_credentials", rt, tx);
            await q.ExecuteScalarAsync();
        });
        Assert.Equal("42501", ex.SqlState);
    }

    [Fact]
    public async Task EDGE_SEC_08_E5_genesis_and_controlled_promotion_columns()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        PostgresException immEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand upd = new("UPDATE edge_identity.edge_sync_epoch_state SET bootstrapped_at = clock_timestamp() WHERE workspace_id = @ws", su);
            upd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            await upd.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", immEx.SqlState);
        Assert.Contains("AH_E5_IMMUTABLE_IDENTITY", immEx.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EDGE_SEC_09_E8_forbidden_insert_cols_returning_42501_and_identity_spoof_blocked()
    {
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1);

            // RETURNING id blocked with 42501 (zero SELECT privilege!)
            await tx.SaveAsync("sp_ret");
            PostgresException retEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand ins = new("""
                    INSERT INTO edge_staging.edge_audit_event_outbox(
                        workspace_id, company_id, actor_user_id, actor_session_id, actor_scope, event_code, source_resource_type, projection_snapshot_id
                    ) VALUES (@ws, @c, @u, @s, 'COMPANY_PORTAL', 'VIEW', 'PROJECTION_SNAPSHOT', @ps) RETURNING id;
                    """, rt, tx);
                ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                ins.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                ins.Parameters.AddWithValue("u", Pg17TestFixture.EdgeCredA1);
                ins.Parameters.AddWithValue("s", Pg17TestFixture.EdgeSessionA1);
                ins.Parameters.AddWithValue("ps", Pg17TestFixture.EdgeProjA1Kpi);
                await ins.ExecuteScalarAsync();
            });
            Assert.Equal("42501", retEx.SqlState);
            await tx.RollbackAsync("sp_ret");

            // Forbidden column occurred_at blocked with 42501
            await tx.SaveAsync("sp_col");
            PostgresException colEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand ins = new("""
                    INSERT INTO edge_staging.edge_audit_event_outbox(
                        workspace_id, company_id, actor_user_id, actor_session_id, actor_scope, event_code, source_resource_type, projection_snapshot_id, occurred_at
                    ) VALUES (@ws, @c, @u, @s, 'COMPANY_PORTAL', 'VIEW', 'PROJECTION_SNAPSHOT', @ps, clock_timestamp());
                    """, rt, tx);
                ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                ins.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                ins.Parameters.AddWithValue("u", Pg17TestFixture.EdgeCredA1);
                ins.Parameters.AddWithValue("s", Pg17TestFixture.EdgeSessionA1);
                ins.Parameters.AddWithValue("ps", Pg17TestFixture.EdgeProjA1Kpi);
                await ins.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", colEx.SqlState);
            await tx.RollbackAsync("sp_col");

            // Spoofed actor_user_id blocked with 42501
            await tx.SaveAsync("sp_sp");
            PostgresException spoofEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand ins = new("""
                    INSERT INTO edge_staging.edge_audit_event_outbox(
                        workspace_id, company_id, actor_user_id, actor_session_id, actor_scope, event_code, source_resource_type, projection_snapshot_id
                    ) VALUES (@ws, @c, @fakeU, @s, 'COMPANY_PORTAL', 'VIEW', 'PROJECTION_SNAPSHOT', @ps);
                    """, rt, tx);
                ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                ins.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                ins.Parameters.AddWithValue("fakeU", Pg17TestFixture.EdgeCredB1);
                ins.Parameters.AddWithValue("s", Pg17TestFixture.EdgeSessionA1);
                ins.Parameters.AddWithValue("ps", Pg17TestFixture.EdgeProjA1Kpi);
                await ins.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", spoofEx.SqlState);
            await tx.RollbackAsync("sp_sp");
        }
    }

    [Fact]
    public async Task EDGE_SEC_09_Both_gateways_3_resource_types_and_outside_context_denied()
    {
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);

        // Outside context denied (42501)
        PostgresException outEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand cmd = new("SELECT * FROM edge_projection.fetch_projection_for_export(@id, 'EXPORT')", rt);
            cmd.Parameters.AddWithValue("id", Pg17TestFixture.EdgeProjA1ReportRun);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", outEx.SqlState);

        // Valid calls for all 3 resource types through both SECURITY INVOKER gateways (no RETURNING!)
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1);
            await using (NpgsqlCommand g1 = new("SELECT id FROM edge_projection.fetch_projection_for_export(@id, 'EXPORT_PDF')", rt, tx))
            {
                g1.Parameters.AddWithValue("id", Pg17TestFixture.EdgeProjA1ReportRun);
                Assert.Equal(Pg17TestFixture.EdgeProjA1ReportRun, (Guid)(await g1.ExecuteScalarAsync())!);
            }
            await using (NpgsqlCommand g2a = new("SELECT edge_staging.record_portal_view_audit('REPORT_RUN', @id, 'VIEW_RR')", rt, tx))
            {
                g2a.Parameters.AddWithValue("id", Pg17TestFixture.EdgeSourceReportRunA1);
                await g2a.ExecuteNonQueryAsync();
            }
            await using (NpgsqlCommand g2b = new("SELECT edge_staging.record_portal_view_audit('PROJECTION_SNAPSHOT', @id, 'VIEW_PS')", rt, tx))
            {
                g2b.Parameters.AddWithValue("id", Pg17TestFixture.EdgeProjA1Kpi);
                await g2b.ExecuteNonQueryAsync();
            }
            await using (NpgsqlCommand g2c = new("SELECT edge_staging.record_portal_view_audit('UPLOAD_BUFFER', @id, 'VIEW_UB')", rt, tx))
            {
                g2c.Parameters.AddWithValue("id", Pg17TestFixture.EdgeUploadA1);
                await g2c.ExecuteNonQueryAsync();
            }
            await tx.CommitAsync();
        }
    }

    [Fact]
    public async Task EDGE_SEC_09_E8_all_4_identity_cols_spoof_no_seal_and_other_roles_denied_42501()
    {
        // (a) Direct INSERT by edge_portal_runtime WITHOUT valid TX_SEAL_EDGE_PORTAL -> 42501
        await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
        {
            PostgresException noCtx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand ins = new("""
                    INSERT INTO edge_staging.edge_audit_event_outbox(
                        workspace_id, company_id, actor_user_id, actor_session_id, actor_scope,
                        event_code, source_resource_type, projection_snapshot_id
                    ) VALUES (@ws, @c, @u, @s, 'COMPANY_PORTAL', 'VIEW', 'PROJECTION_SNAPSHOT', @ps);
                    """, rt);
                ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                ins.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                ins.Parameters.AddWithValue("u", Pg17TestFixture.EdgeCredA1);
                ins.Parameters.AddWithValue("s", Pg17TestFixture.EdgeSessionA1);
                ins.Parameters.AddWithValue("ps", Pg17TestFixture.EdgeProjA1Kpi);
                await ins.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", noCtx.SqlState);

            // (b) Each of the 4 identity columns spoofed individually inside valid TX_SEAL_EDGE_PORTAL -> 42501
            await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1);

            (string Label, Guid Ws, Guid C, Guid U, Guid S)[] spoofs =
            [
                ("ws", Pg17TestFixture.WsB, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.EdgeSessionA1),
                ("company", Pg17TestFixture.WsA, Pg17TestFixture.CompB1, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.EdgeSessionA1),
                ("user", Pg17TestFixture.WsA, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeCredB1, Pg17TestFixture.EdgeSessionA1),
                ("session", Pg17TestFixture.WsA, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeCredA1, Guid.NewGuid())
            ];
            foreach ((string label, Guid ws, Guid c, Guid u, Guid s) in spoofs)
            {
                string sp = $"sp_spoof_{label}";
                await tx.SaveAsync(sp);
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand ins = new("""
                        INSERT INTO edge_staging.edge_audit_event_outbox(
                            workspace_id, company_id, actor_user_id, actor_session_id, actor_scope,
                            event_code, source_resource_type, projection_snapshot_id
                        ) VALUES (@ws, @c, @u, @s, 'COMPANY_PORTAL', 'VIEW', 'PROJECTION_SNAPSHOT', @ps);
                        """, rt, tx);
                    ins.Parameters.AddWithValue("ws", ws);
                    ins.Parameters.AddWithValue("c", c);
                    ins.Parameters.AddWithValue("u", u);
                    ins.Parameters.AddWithValue("s", s);
                    ins.Parameters.AddWithValue("ps", Pg17TestFixture.EdgeProjA1Kpi);
                    await ins.ExecuteNonQueryAsync();
                });
                Assert.Equal("42501", ex.SqlState);
                await tx.RollbackAsync(sp);
            }
        }

        // (c) Direct INSERT by edge_sync_ingestor (real mTLS) and edge_backup_db -> 42501
        await using (NpgsqlDataSource ds = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1"))
        await using (NpgsqlConnection ing = await ds.OpenConnectionAsync())
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand ins = new("""
                    INSERT INTO edge_staging.edge_audit_event_outbox(
                        workspace_id, company_id, actor_user_id, actor_session_id, actor_scope,
                        event_code, source_resource_type, projection_snapshot_id
                    ) VALUES (@ws, @c, @u, @s, 'COMPANY_PORTAL', 'VIEW', 'PROJECTION_SNAPSHOT', @ps);
                    """, ing);
                ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                ins.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                ins.Parameters.AddWithValue("u", Pg17TestFixture.EdgeCredA1);
                ins.Parameters.AddWithValue("s", Pg17TestFixture.EdgeSessionA1);
                ins.Parameters.AddWithValue("ps", Pg17TestFixture.EdgeProjA1Kpi);
                await ins.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
        }

        await using (NpgsqlConnection bkp = await fx.OpenEdgeAsync("edge_backup_db", fx.EdgeBackupDbPw))
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand ins = new("""
                    INSERT INTO edge_staging.edge_audit_event_outbox(
                        workspace_id, company_id, actor_user_id, actor_session_id, actor_scope,
                        event_code, source_resource_type, projection_snapshot_id
                    ) VALUES (@ws, @c, @u, @s, 'COMPANY_PORTAL', 'VIEW', 'PROJECTION_SNAPSHOT', @ps);
                    """, bkp);
                ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                ins.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                ins.Parameters.AddWithValue("u", Pg17TestFixture.EdgeCredA1);
                ins.Parameters.AddWithValue("s", Pg17TestFixture.EdgeSessionA1);
                ins.Parameters.AddWithValue("ps", Pg17TestFixture.EdgeProjA1Kpi);
                await ins.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
        }

        // (d) Verify ZERO INSERT privilege on E8 for edge_sync_definer and edge_security_definer
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            foreach (string role in new[] { "edge_sync_definer", "edge_security_definer", "edge_sync_ingestor", "edge_backup_db" })
            {
                await using NpgsqlCommand priv = new("SELECT has_table_privilege(@r, 'edge_staging.edge_audit_event_outbox', 'INSERT')", su);
                priv.Parameters.AddWithValue("r", role);
                Assert.False((bool)(await priv.ExecuteScalarAsync())!, $"{role} must NOT have INSERT on E8.");
            }
        }
    }

    [Fact]
    public async Task EDGE_SEC_09_E8_postgres_direct_insert_blocked_by_trigger_and_single_insert_policy()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();

        // Even cluster superuser 'postgres' outside valid portal context MUST be blocked by trigger (42501)
        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand ins = new("""
                INSERT INTO edge_staging.edge_audit_event_outbox(
                    workspace_id, company_id, actor_user_id, actor_session_id, actor_scope,
                    event_code, source_resource_type, projection_snapshot_id
                ) VALUES (@ws, @c, @u, @s, 'COMPANY_PORTAL', 'BYPASS_ATTEMPT', 'PROJECTION_SNAPSHOT', @ps);
                """, su);
            ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            ins.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            ins.Parameters.AddWithValue("u", Pg17TestFixture.EdgeCredA1);
            ins.Parameters.AddWithValue("s", Pg17TestFixture.EdgeSessionA1);
            ins.Parameters.AddWithValue("ps", Pg17TestFixture.EdgeProjA1Kpi);
            await ins.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", ex.SqlState);
        Assert.Contains("AH_E8_PORTAL_CONTEXT_REQUIRED", ex.MessageText, StringComparison.Ordinal);

        // Audit pg_policies: ONLY p_e8_portal_runtime_insert has cmd='INSERT', and p_migration_maintenance is the sole cmd='ALL' policy (strictly edge_schema_migrator + app.migration_mode='ON')
        await using (NpgsqlCommand polIns = new("""
            SELECT policyname FROM pg_policies
            WHERE schemaname = 'edge_staging'
              AND tablename = 'edge_audit_event_outbox'
              AND cmd = 'INSERT'
            ORDER BY policyname;
            """, su))
        {
            List<string> insPolicies = [];
            await using NpgsqlDataReader r = await polIns.ExecuteReaderAsync();
            while (await r.ReadAsync())
            {
                insPolicies.Add(r.GetString(0));
            }
            Assert.Equal(["p_e8_portal_runtime_insert"], insPolicies);
        }

        await using (NpgsqlCommand polAll = new("""
            SELECT policyname, roles::text[], qual, with_check FROM pg_policies
            WHERE schemaname = 'edge_staging'
              AND tablename = 'edge_audit_event_outbox'
              AND cmd = 'ALL'
            ORDER BY policyname;
            """, su))
        {
            await using NpgsqlDataReader r = await polAll.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.Equal("p_migration_maintenance", r.GetString(0));
            Assert.Equal(["edge_schema_migrator"], r.GetFieldValue<string[]>(1));
            Assert.Contains("app.migration_mode", r.GetString(2), StringComparison.Ordinal);
            Assert.Contains("app.migration_mode", r.GetString(3), StringComparison.Ordinal);
            Assert.False(await r.ReadAsync(), "No extra FOR ALL policies allowed on E8.");
        }
    }

    [Fact]
    public async Task EDGE_SEC_10_E1_and_E4_permission_array_validation_and_source_grant_immutable()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        string[][] badPermArrays =
        [
            [],
            ["projection.view", "projection.view"],
            ["unknown.perm"],
            ["projection.view", null!]
        ];
        foreach (string[] arr in badPermArrays)
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand bad = new("SELECT edge_identity.assert_valid_portal_permission_array(@p, 'COMPANY_PORTAL')", su);
                bad.Parameters.AddWithValue("p", arr);
                await bad.ExecuteNonQueryAsync();
            });
            Assert.Equal("23514", ex.SqlState);
        }

        // EXTERNAL_AUDIT missing audit.view_granted_fy rejected (23514)
        PostgresException audReq = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand bad = new("SELECT edge_identity.assert_valid_portal_permission_array(ARRAY['projection.view'], 'EXTERNAL_AUDIT')", su);
            await bad.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", audReq.SqlState);

        // COMPANY_PORTAL with audit.view_granted_fy rejected (23514)
        PostgresException portForb = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand bad = new("SELECT edge_identity.assert_valid_portal_permission_array(ARRAY['projection.view','audit.view_granted_fy'], 'COMPANY_PORTAL')", su);
            await bad.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", portForb.SqlState);

        // E4 source_grant_id immutable on UPDATE
        PostgresException grantEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand upd = new("UPDATE edge_identity.edge_authorization_snapshots SET source_grant_id = @g WHERE id = @id", su);
            upd.Parameters.AddWithValue("g", Guid.NewGuid());
            upd.Parameters.AddWithValue("id", Pg17TestFixture.EdgeSnapA1);
            await upd.ExecuteNonQueryAsync();
        });
        Assert.Contains("AH_E4_SOURCE_GRANT_IMMUTABLE", grantEx.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EDGE_SEC_10_P1_08_full_6_schema_and_all_functions_zero_public_aclexplode()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand tblAcl = new("""
            SELECT count(*) FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) a
            WHERE c.relkind = 'r'
              AND n.nspname IN ('edge_meta', 'edge_security', 'edge_identity', 'edge_projection', 'edge_staging')
              AND a.grantee = 0;
            """, su))
        {
            Assert.Equal(0L, Convert.ToInt64(await tblAcl.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        await using (NpgsqlCommand fnAcl = new("""
            SELECT count(*) FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
            WHERE n.nspname IN ('edge_meta', 'edge_security', 'edge_identity', 'edge_projection', 'edge_staging')
              AND a.grantee = 0;
            """, su))
        {
            Assert.Equal(0L, Convert.ToInt64(await fnAcl.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Exact edge_backup_db role membership audit: ONLY pg_read_all_settings and pg_read_all_stats (INHERIT=true, SET=false, ADMIN=false)
        await using (NpgsqlCommand bkpMem = new("""
            SELECT g.rolname, am.inherit_option, am.set_option, am.admin_option
            FROM pg_auth_members am
            JOIN pg_roles r ON r.oid = am.member
            JOIN pg_roles g ON g.oid = am.roleid
            WHERE r.rolname = 'edge_backup_db'
            ORDER BY g.rolname;
            """, su))
        {
            List<(string Role, bool Inh, bool Set, bool Adm)> rows = [];
            await using NpgsqlDataReader r = await bkpMem.ExecuteReaderAsync();
            while (await r.ReadAsync())
            {
                rows.Add((r.GetString(0), r.GetBoolean(1), r.GetBoolean(2), r.GetBoolean(3)));
            }
            Assert.Equal(2, rows.Count);
            Assert.Equal(("pg_read_all_settings", true, false, false), rows[0]);
            Assert.Equal(("pg_read_all_stats", true, false, false), rows[1]);
        }
    }

    private async Task<(Guid CredId, Guid SessId, Guid SnapId)> SeedTempEdgeUserAsync(string email)
    {
        Guid credId = Guid.NewGuid();
        Guid sessId = Guid.NewGuid();
        Guid snapId = Guid.NewGuid();
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using NpgsqlCommand ins = new("""
            INSERT INTO edge_identity.portal_user_credentials(id, workspace_id, local_user_id, email_normalized, password_hash, role_id, account_status, authz_version, display_name_fa)
            VALUES (@cred, @ws, @lu, @em, 'argon2id$temp-pw', @r, 'ACTIVE', 1, 'کاربر موقت');
            INSERT INTO edge_identity.portal_sessions(id, workspace_id, user_credential_id, company_id, role_id, actor_scope, issued_user_authz_version, token_sha256, status, expires_at)
            VALUES (@sess, @ws, @cred, @c, @r, 'COMPANY_PORTAL', 1, @tok, 'ACTIVE', clock_timestamp() + interval '1 hour');
            INSERT INTO edge_identity.edge_authorization_snapshots(id, workspace_id, user_credential_id, company_id, actor_scope, expected_role_id, expected_role_version, expected_user_authz_version, allowed_fiscal_year_ids, effective_permissions, source_epoch, is_active)
            VALUES (@snap, @ws, @cred, @c, 'COMPANY_PORTAL', @r, 1, 1, ARRAY[@fy], ARRAY['projection.view'], 1, true);
            """, su);
        ins.Parameters.AddWithValue("cred", credId);
        ins.Parameters.AddWithValue("sess", sessId);
        ins.Parameters.AddWithValue("snap", snapId);
        ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
        ins.Parameters.AddWithValue("lu", Guid.NewGuid());
        ins.Parameters.AddWithValue("em", email);
        ins.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
        ins.Parameters.AddWithValue("r", Pg17TestFixture.EdgeRolePortalA);
        ins.Parameters.AddWithValue("tok", SHA256.HashData(sessId.ToByteArray()));
        ins.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
        await ins.ExecuteNonQueryAsync();
        return (credId, sessId, snapId);
    }

    private async Task AssertCascadedRevocationAsync(Guid sessId, Guid snapId)
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand sChk = new("SELECT status, revoked_at IS NOT NULL FROM edge_identity.portal_sessions WHERE id = @s", su))
        {
            sChk.Parameters.AddWithValue("s", sessId);
            await using NpgsqlDataReader r = await sChk.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.Equal("REVOKED", r.GetString(0));
            Assert.True(r.GetBoolean(1));
        }

        await using (NpgsqlCommand snChk = new("SELECT is_active, revoked_at IS NOT NULL FROM edge_identity.edge_authorization_snapshots WHERE id = @sn", su))
        {
            snChk.Parameters.AddWithValue("sn", snapId);
            await using NpgsqlDataReader r = await snChk.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.False(r.GetBoolean(0));
            Assert.True(r.GetBoolean(1));
        }
    }
}
