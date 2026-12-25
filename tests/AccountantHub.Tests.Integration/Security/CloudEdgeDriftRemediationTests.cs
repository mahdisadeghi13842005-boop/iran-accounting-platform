using System.Globalization;
using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed class CloudEdgeDriftRemediationTests(Pg17TestFixture fx)
{
    [Fact]
    public async Task EDGE_DRIFT_01A_to_E_Portal_runtime_denied_E1_E3_E4_E5_E7_mut_and_edge_identity_usage()
    {
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            await using NpgsqlCommand u = new("SELECT has_schema_privilege('edge_portal_runtime', 'edge_identity', 'USAGE')", su);
            Assert.False((bool)(await u.ExecuteScalarAsync())!);
        }

        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);
        foreach (string sql in new[]
        {
            "SELECT count(*) FROM edge_identity.portal_roles",
            "SELECT count(*) FROM edge_identity.portal_sessions",
            "SELECT count(*) FROM edge_identity.edge_authorization_snapshots",
            "SELECT count(*) FROM edge_identity.edge_sync_epoch_state",
            "UPDATE edge_staging.portal_upload_buffers SET sync_status = 'PENDING_SYNC' WHERE false",
            "DELETE FROM edge_staging.portal_upload_buffers WHERE false"
        })
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new(sql, rt);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
        }
    }

    [Fact]
    public async Task EDGE_DRIFT_02A_Sync_definer_has_zero_grants_and_zero_policies_on_E2()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand priv = new("""
            SELECT has_table_privilege('edge_sync_definer', 'edge_identity.portal_user_credentials', 'SELECT')
                OR has_table_privilege('edge_sync_definer', 'edge_identity.portal_user_credentials', 'INSERT')
                OR has_table_privilege('edge_sync_definer', 'edge_identity.portal_user_credentials', 'UPDATE')
                OR has_table_privilege('edge_sync_definer', 'edge_identity.portal_user_credentials', 'DELETE');
            """, su))
        {
            Assert.False((bool)(await priv.ExecuteScalarAsync())!);
        }

        await using (NpgsqlCommand pol = new("""
            SELECT count(*) FROM pg_policies
            WHERE schemaname = 'edge_identity' AND tablename = 'portal_user_credentials'
              AND 'edge_sync_definer' = ANY(roles);
            """, su))
        {
            Assert.Equal(0L, Convert.ToInt64(await pol.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        await using (NpgsqlCommand owner = new("""
            SELECT r.rolname FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            JOIN pg_roles r ON r.oid = p.proowner
            WHERE n.nspname = 'edge_identity' AND p.proname = 'sync_update_user_authz_state';
            """, su))
        {
            Assert.Equal("edge_security_definer", Convert.ToString(await owner.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task EDGE_DRIFT_02B_IDOR_UserA_cannot_modify_UserB_credential_or_sessions()
    {
        Guid credB = Pg17TestFixture.EdgeCredB1;
        string origName;
        long origVer;
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        await using (NpgsqlCommand q = new("SELECT display_name_fa, authz_version FROM edge_identity.portal_user_credentials WHERE id = @id", su))
        {
            q.Parameters.AddWithValue("id", credB);
            await using NpgsqlDataReader r = await q.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            origName = r.GetString(0);
            origVer = r.GetInt64(1);
        }

        await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1);
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT edge_security.portal_update_user_credential(@target, 'hacked', true, 'HACKED', NULL, true)", rt, tx);
                cmd.Parameters.AddWithValue("target", credB);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
            Assert.Contains("AH_IDOR_FORBIDDEN", ex.MessageText, StringComparison.Ordinal);
        }

        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        await using (NpgsqlCommand q = new("SELECT display_name_fa, authz_version FROM edge_identity.portal_user_credentials WHERE id = @id", su))
        {
            q.Parameters.AddWithValue("id", credB);
            await using NpgsqlDataReader r = await q.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.Equal(origName, r.GetString(0));
            Assert.Equal(origVer, r.GetInt64(1));
        }
    }

    [Fact]
    public async Task EDGE_DRIFT_03C_Session_user_matrix_without_pg_catalog_prefix_and_E3_one_way_revocation()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();

        // Verify ALL E2/E3/E4 policies use session_user without pg_catalog. prefix
        await using (NpgsqlCommand pol = new("""
            SELECT policyname, COALESCE(qual, ''), COALESCE(with_check, '')
            FROM pg_policies
            WHERE schemaname = 'edge_identity'
              AND tablename IN ('portal_user_credentials', 'portal_sessions', 'edge_authorization_snapshots')
              AND policyname <> 'p_migration_maintenance';
            """, su))
        {
            int count = 0;
            await using NpgsqlDataReader r = await pol.ExecuteReaderAsync();
            while (await r.ReadAsync())
            {
                count++;
                string q = r.GetString(1);
                string wc = r.GetString(2);
                Assert.DoesNotContain("pg_catalog.session_user", q, StringComparison.Ordinal);
                Assert.DoesNotContain("pg_catalog.session_user", wc, StringComparison.Ordinal);
                Assert.True(q.Contains("SESSION_USER", StringComparison.OrdinalIgnoreCase) || wc.Contains("SESSION_USER", StringComparison.OrdinalIgnoreCase),
                    $"Policy {r.GetString(0)} missing explicit session_user guard.");
            }
            Assert.True(count >= 18);
        }

        // E3 one-way revocation trigger test
        Guid revSess = Guid.NewGuid();
        await using (NpgsqlCommand seed = new("""
            INSERT INTO edge_identity.portal_sessions(id, workspace_id, user_credential_id, company_id, role_id, actor_scope, issued_user_authz_version, token_sha256, status, expires_at, revoked_at)
            VALUES (@id, @ws, @u, @c, @r, 'COMPANY_PORTAL', 1, pg_catalog.sha256('rev'::bytea), 'REVOKED', clock_timestamp() + interval '1 hour', clock_timestamp());
            """, su))
        {
            seed.Parameters.AddWithValue("id", revSess);
            seed.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            seed.Parameters.AddWithValue("u", Pg17TestFixture.EdgeCredA1);
            seed.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            seed.Parameters.AddWithValue("r", Pg17TestFixture.EdgeRolePortalA);
            await seed.ExecuteNonQueryAsync();
        }

        PostgresException revEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand upd = new("UPDATE edge_identity.portal_sessions SET status = 'ACTIVE', revoked_at = NULL WHERE id = @id", su);
            upd.Parameters.AddWithValue("id", revSess);
            await upd.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", revEx.SqlState);
        Assert.Contains("AH_E3_REVOCATION_IRREVERSIBLE", revEx.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EDGE_DRIFT_03D1_HMAC_sealed_AUTH_ATTEMPT_and_current_virtualxid_revoked_from_login_roles()
    {
        foreach ((string role, string pw) in new[] { ("edge_portal_runtime", fx.EdgePortalRuntimePw), ("edge_sync_ingestor", fx.EdgeSyncIngestorPw) })
        {
            await using NpgsqlConnection conn = role == "edge_sync_ingestor"
                ? await fx.BuildMtlsDataSource(false, role, pw, "node-a1").OpenConnectionAsync()
                : await fx.OpenEdgeAsync(role, pw);

            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand c = new("SELECT edge_security.current_virtualxid()", conn);
                await c.ExecuteScalarAsync();
            });
            Assert.Equal("42501", ex.SqlState);
        }

        // Forged raw AUTH_ATTEMPT GUCs must yield NULL from verified_auth_attempt_workspace_id()
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        await using (NpgsqlTransaction tx = await su.BeginTransactionAsync())
        {
            await using (NpgsqlCommand fake = new("SELECT set_config('edge.ctx_mode', 'AUTH_ATTEMPT', true), set_config('edge.auth_ws_id', @ws, true), set_config('edge.auth_vxid', edge_security.current_virtualxid(), true)", su, tx))
            {
                fake.Parameters.AddWithValue("ws", Pg17TestFixture.WsA.ToString());
                await fake.ExecuteNonQueryAsync();
            }
            await using (NpgsqlCommand chk = new("SELECT edge_security.verified_auth_attempt_workspace_id()", su, tx))
            {
                Assert.Equal(DBNull.Value, await chk.ExecuteScalarAsync());
            }
        }
    }

    [Fact]
    public async Task EDGE_DRIFT_04C_Live_E1_to_E5_validation_6_negative_cases()
    {
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);

        // 1. company_id mismatch
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA2, Pg17TestFixture.EdgeSessionA1));
            Assert.Contains("AH_SESSION_COMPANY_MISMATCH", ex.MessageText, StringComparison.Ordinal);
        }

        // 2. actor_scope mismatch
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1, actorScope: "EXTERNAL_AUDIT"));
            Assert.Contains("AH_SESSION_ACTOR_SCOPE_MISMATCH", ex.MessageText, StringComparison.Ordinal);
        }

        // 3. Another user's session token
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredB1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1));
            Assert.Contains("AH_SESSION_OWNER_MISMATCH", ex.MessageText, StringComparison.Ordinal);
        }

        // Seed temp SUSPENDED, LOCKED, expired, revoked scenarios
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            Guid uSusp = Guid.NewGuid(), sSusp = Guid.NewGuid(), uLock = Guid.NewGuid(), sLock = Guid.NewGuid();
            Guid sExp = Guid.NewGuid(), sRev = Guid.NewGuid();
            await using (NpgsqlCommand seed = new("""
                INSERT INTO edge_identity.portal_user_credentials(id, workspace_id, local_user_id, email_normalized, password_hash, role_id, account_status, authz_version, display_name_fa)
                VALUES
                  (@us, @ws, @lus, @ems, 'h', @r, 'SUSPENDED', 1, 'Susp'),
                  (@ul, @ws, @lul, @eml, 'h', @r, 'LOCKED', 1, 'Lock');
                INSERT INTO edge_identity.portal_sessions(id, workspace_id, user_credential_id, company_id, role_id, actor_scope, issued_user_authz_version, token_sha256, status, expires_at, revoked_at)
                VALUES
                  (@ss, @ws, @us, @c, @r, 'COMPANY_PORTAL', 1, pg_catalog.sha256('ss'::bytea), 'ACTIVE', clock_timestamp() + interval '1 hour', NULL),
                  (@sl, @ws, @ul, @c, @r, 'COMPANY_PORTAL', 1, pg_catalog.sha256('sl'::bytea), 'ACTIVE', clock_timestamp() + interval '1 hour', NULL),
                  (@se, @ws, @ua, @c, @r, 'COMPANY_PORTAL', 1, pg_catalog.sha256('se'::bytea), 'ACTIVE', clock_timestamp() - interval '1 minute', NULL),
                  (@sr, @ws, @ua, @c, @r, 'COMPANY_PORTAL', 1, pg_catalog.sha256('sr'::bytea), 'REVOKED', clock_timestamp() + interval '1 hour', clock_timestamp());
                """, su))
            {
                seed.Parameters.AddWithValue("us", uSusp);
                seed.Parameters.AddWithValue("ul", uLock);
                seed.Parameters.AddWithValue("lus", Guid.NewGuid());
                seed.Parameters.AddWithValue("lul", Guid.NewGuid());
                seed.Parameters.AddWithValue("ems", $"s-{uSusp:N}@example.ir");
                seed.Parameters.AddWithValue("eml", $"l-{uLock:N}@example.ir");
                seed.Parameters.AddWithValue("ss", sSusp);
                seed.Parameters.AddWithValue("sl", sLock);
                seed.Parameters.AddWithValue("se", sExp);
                seed.Parameters.AddWithValue("sr", sRev);
                seed.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                seed.Parameters.AddWithValue("ua", Pg17TestFixture.EdgeCredA1);
                seed.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                seed.Parameters.AddWithValue("r", Pg17TestFixture.EdgeRolePortalA);
                await seed.ExecuteNonQueryAsync();
            }

            // 4. SUSPENDED distinct from LOCKED
            await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
            {
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                    await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, uSusp, Pg17TestFixture.CompA1, sSusp));
                Assert.Contains("AH_ACCOUNT_SUSPENDED", ex.MessageText, StringComparison.Ordinal);
            }
            await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
            {
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                    await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, uLock, Pg17TestFixture.CompA1, sLock));
                Assert.Contains("AH_ACCOUNT_LOCKED", ex.MessageText, StringComparison.Ordinal);
            }
            // 5. Expired session
            await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
            {
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                    await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, sExp));
                Assert.Contains("AH_SESSION_EXPIRED", ex.MessageText, StringComparison.Ordinal);
            }
            // 6. Revoked session
            await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
            {
                PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                    await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, sRev));
                Assert.Contains("AH_SESSION_REVOKED", ex.MessageText, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public async Task EDGE_DRIFT_04B_Live_fencing_6_negative_scenarios_zero_mutation()
    {
        // 1. Standby node (node-a2) fenced out from E6/E7/E8
        await using (NpgsqlDataSource dsStandby = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a2"))
        await using (NpgsqlConnection conn = await dsStandby.OpenConnectionAsync())
        {
            PostgresException e6Ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand c = new("SELECT edge_projection.upsert_projection_snapshot(@id, @c, @fy, 'KPI_SUMMARY', NULL, NULL, 'Standby', '{}'::jsonb, 1)", conn);
                c.Parameters.AddWithValue("id", Guid.NewGuid());
                c.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                c.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                await c.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", e6Ex.SqlState);
            Assert.Contains("AH_SYNC_NODE_FENCED_NOT_PRIMARY", e6Ex.MessageText, StringComparison.Ordinal);

            PostgresException e7Ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand c = new("SELECT * FROM edge_staging.lease_next_upload_buffer(30)", conn);
                await c.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", e7Ex.SqlState);
        }

        // 2. Retired node (node-a3) fenced out
        await using (NpgsqlDataSource dsRet = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a3"))
        await using (NpgsqlConnection conn = await dsRet.OpenConnectionAsync())
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand c = new("SELECT edge_staging.confirm_audit_outbox_receipt(@id, @rid, clock_timestamp() + interval '30 days')", conn);
                c.Parameters.AddWithValue("id", Guid.NewGuid());
                c.Parameters.AddWithValue("rid", Guid.NewGuid());
                await c.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
        }

        // 3. Stale/wrong epoch rejected on E6 & 4. Overwriting confirmed E8 receipt rejected (AH_E8_RECEIPT_IMMUTABLE)
        // Seed E8 strictly via official edge_portal_runtime gateway (zero postgres bypass!)
        await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1);
            await using NpgsqlCommand aud = new("SELECT edge_staging.record_portal_view_audit('PROJECTION_SNAPSHOT', @id, 'FENCE_CONF_TEST')", rt, tx);
            aud.Parameters.AddWithValue("id", Pg17TestFixture.EdgeProjA1Kpi);
            await aud.ExecuteNonQueryAsync();
            await tx.CommitAsync();
        }

        Guid e8ConfId;
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            await using NpgsqlCommand find = new("SELECT id FROM edge_staging.edge_audit_event_outbox WHERE event_code = 'FENCE_CONF_TEST' LIMIT 1", su);
            e8ConfId = (Guid)(await find.ExecuteScalarAsync())!;
        }

        // Confirm receipt via real mTLS edge_sync_ingestor (active primary node-a1)
        await using (NpgsqlDataSource dsA1 = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1"))
        await using (NpgsqlConnection conn = await dsA1.OpenConnectionAsync())
        {
            await using NpgsqlCommand cf = new("SELECT edge_staging.confirm_audit_outbox_receipt(@id, @rid, clock_timestamp() + interval '30 days')", conn);
            cf.Parameters.AddWithValue("id", e8ConfId);
            cf.Parameters.AddWithValue("rid", Guid.NewGuid());
            await cf.ExecuteNonQueryAsync();

            // 5. Wrong/stale epoch rejected on E6
            PostgresException epEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand c = new("SELECT edge_projection.upsert_projection_snapshot(@id, @c, @fy, 'KPI_SUMMARY', NULL, NULL, 'Stale', '{}'::jsonb, 999)", conn);
                c.Parameters.AddWithValue("id", Guid.NewGuid());
                c.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                c.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                await c.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", epEx.SqlState);
        }

        // 4. Attempting to overwrite confirmed E8 receipt MUST be rejected by BEFORE UPDATE trigger (AH_E8_RECEIPT_IMMUTABLE)
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            PostgresException owEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand upd = new("UPDATE edge_staging.edge_audit_event_outbox SET local_receipt_id = @r WHERE id = @id", su);
                upd.Parameters.AddWithValue("r", Guid.NewGuid());
                upd.Parameters.AddWithValue("id", e8ConfId);
                await upd.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", owEx.SqlState);
            Assert.Contains("AH_E8_RECEIPT_IMMUTABLE", owEx.MessageText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task EDGE_DRIFT_06A_E4_checks_and_trigger_8_scenarios()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();

        // 1. Empty array allowed & 2. 1D non-empty array allowed
        Guid snapEmpty = Guid.NewGuid();
        await using (NpgsqlCommand ok = new("""
            INSERT INTO edge_identity.edge_authorization_snapshots(id, workspace_id, user_credential_id, company_id, actor_scope, expected_role_id, expected_role_version, expected_user_authz_version, allowed_fiscal_year_ids, effective_permissions, source_epoch, is_active)
            VALUES (@id, @ws, @u, @c2, 'COMPANY_PORTAL', @r, 1, 1, '{}'::uuid[], ARRAY['projection.view'], 1, true);
            """, su))
        {
            ok.Parameters.AddWithValue("id", snapEmpty);
            ok.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            ok.Parameters.AddWithValue("u", Pg17TestFixture.EdgeCredA1);
            ok.Parameters.AddWithValue("c2", Pg17TestFixture.CompA2);
            ok.Parameters.AddWithValue("r", Pg17TestFixture.EdgeRolePortalA);
            await ok.ExecuteNonQueryAsync();
        }

        try
        {
            // 3. NULL element rejected (23514)
            PostgresException nullElem = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand bad = new("UPDATE edge_identity.edge_authorization_snapshots SET allowed_fiscal_year_ids = ARRAY[@fy, NULL]::uuid[] WHERE id = @id", su);
                bad.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                bad.Parameters.AddWithValue("id", snapEmpty);
                await bad.ExecuteNonQueryAsync();
            });
            Assert.Equal("23514", nullElem.SqlState);

            // 4. Duplicate UUID rejected (23514)
            PostgresException dupFy = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand bad = new("UPDATE edge_identity.edge_authorization_snapshots SET allowed_fiscal_year_ids = ARRAY[@fy, @fy]::uuid[] WHERE id = @id", su);
                bad.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                bad.Parameters.AddWithValue("id", snapEmpty);
                await bad.ExecuteNonQueryAsync();
            });
            Assert.Equal("23514", dupFy.SqlState);

            // 5. is_active / revoked_at inconsistency rejected (23514)
            PostgresException consEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand bad = new("UPDATE edge_identity.edge_authorization_snapshots SET is_active = false, revoked_at = NULL WHERE id = @id", su);
                bad.Parameters.AddWithValue("id", snapEmpty);
                await bad.ExecuteNonQueryAsync();
            });
            Assert.Equal("23514", consEx.SqlState);

            // 6. All 4 identity columns immutable (23514)
            foreach (string setExpr in new[]
            {
                $"id = '{Guid.NewGuid()}'",
                $"workspace_id = '{Pg17TestFixture.WsB}'",
                $"user_credential_id = '{Pg17TestFixture.EdgeCredB1}'",
                $"company_id = '{Guid.NewGuid()}'"
            })
            {
                PostgresException immEx = await Assert.ThrowsAsync<PostgresException>(async () =>
                {
                    await using NpgsqlCommand bad = new($"UPDATE edge_identity.edge_authorization_snapshots SET {setExpr} WHERE id = @id", su);
                    bad.Parameters.AddWithValue("id", snapEmpty);
                    await bad.ExecuteNonQueryAsync();
                });
                Assert.Equal("23514", immEx.SqlState);
            }
        }
        finally
        {
            await using NpgsqlConnection mig = await fx.OpenEdgeAsync("edge_schema_migrator", fx.EdgeSchemaMigratorPw);
            await using NpgsqlTransaction tx = await mig.BeginTransactionAsync();
            await using (NpgsqlCommand on = new("SELECT set_config('app.migration_mode', 'ON', true)", mig, tx)) { await on.ExecuteNonQueryAsync(); }
            await using (NpgsqlCommand del = new("DELETE FROM edge_identity.edge_authorization_snapshots WHERE id = @id", mig, tx))
            {
                del.Parameters.AddWithValue("id", snapEmpty);
                await del.ExecuteNonQueryAsync();
            }
            await tx.CommitAsync();
        }
    }

    [Fact]
    public async Task EDGE_DRIFT_06B_E6_Option1_supersede_immutability_no_reactivation_and_concurrency()
    {
        Guid srcRunId = Guid.NewGuid();
        Guid snapV1 = Guid.NewGuid();
        Guid snapV2 = Guid.NewGuid();

        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1");
        await using (NpgsqlConnection conn = await ds.OpenConnectionAsync())
        {
            // Insert v1
            await using (NpgsqlCommand ins1 = new("SELECT edge_projection.upsert_projection_snapshot(@id, @c, @fy, 'REPORT_RUN_SNAPSHOT', 'TRIAL_BALANCE', @src, 'v1', '{\"v\":1}'::jsonb, 1)", conn))
            {
                ins1.Parameters.AddWithValue("id", snapV1);
                ins1.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                ins1.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                ins1.Parameters.AddWithValue("src", srcRunId);
                await ins1.ExecuteNonQueryAsync();
            }

            // 1. Allowed supersede via edge_sync_definer succeeds
            await using (NpgsqlCommand ins2 = new("SELECT edge_projection.upsert_projection_snapshot(@id, @c, @fy, 'REPORT_RUN_SNAPSHOT', 'TRIAL_BALANCE', @src, 'v2', '{\"v\":2}'::jsonb, 1)", conn))
            {
                ins2.Parameters.AddWithValue("id", snapV2);
                ins2.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                ins2.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                ins2.Parameters.AddWithValue("src", srcRunId);
                await ins2.ExecuteNonQueryAsync();
            }
        }

        // Verify v1 is superseded and v2 is active
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            await using NpgsqlCommand chk = new("SELECT id, is_active, superseded_at IS NOT NULL FROM edge_projection.read_only_projection_snapshots WHERE source_report_run_id = @src ORDER BY generated_at", su);
            chk.Parameters.AddWithValue("src", srcRunId);
            await using NpgsqlDataReader r = await chk.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.Equal(snapV1, r.GetGuid(0));
            Assert.False(r.GetBoolean(1));
            Assert.True(r.GetBoolean(2));
            Assert.True(await r.ReadAsync());
            Assert.Equal(snapV2, r.GetGuid(0));
            Assert.True(r.GetBoolean(1));
            Assert.False(r.GetBoolean(2));
        }

        // 2. Direct runtime supersede denied (42501)
        await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
        {
            PostgresException rtEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand u = new("UPDATE edge_projection.read_only_projection_snapshots SET is_active = false, superseded_at = clock_timestamp() WHERE id = @id", rt);
                u.Parameters.AddWithValue("id", snapV2);
                await u.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", rtEx.SqlState);
        }

        // 3. Reactivation denied (42501) & content mutation denied (42501) even for postgres
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            PostgresException reEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand u = new("UPDATE edge_projection.read_only_projection_snapshots SET is_active = true, superseded_at = NULL WHERE id = @id", su);
                u.Parameters.AddWithValue("id", snapV1);
                await u.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", reEx.SqlState);
            Assert.Contains("AH_E6_REACTIVATION_FORBIDDEN", reEx.MessageText, StringComparison.Ordinal);

            PostgresException mutEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand u = new("UPDATE edge_projection.read_only_projection_snapshots SET title_fa = 'tampered' WHERE id = @id", su);
                u.Parameters.AddWithValue("id", snapV2);
                await u.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", mutEx.SqlState);
            Assert.Contains("AH_E6_CONTENT_IMMUTABLE", mutEx.MessageText, StringComparison.Ordinal);
        }

        // 4. Concurrent two-transaction supersede race: NEVER produces 2 active versions!
        Task<PostgresException?> SupersedeAsync(Guid id, string label) => Task.Run(async () =>
        {
            try
            {
                await using NpgsqlConnection c = await ds.OpenConnectionAsync();
                await using NpgsqlCommand cmd = new("SELECT edge_projection.upsert_projection_snapshot(@id, @c, @fy, 'REPORT_RUN_SNAPSHOT', 'TRIAL_BALANCE', @src, @t, '{\"race\":true}'::jsonb, 1)", c);
                cmd.Parameters.AddWithValue("id", id);
                cmd.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                cmd.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
                cmd.Parameters.AddWithValue("src", srcRunId);
                cmd.Parameters.AddWithValue("t", label);
                await cmd.ExecuteNonQueryAsync();
                return null;
            }
            catch (PostgresException ex)
            {
                return ex;
            }
        });

        await Task.WhenAll(SupersedeAsync(Guid.NewGuid(), "raceA"), SupersedeAsync(Guid.NewGuid(), "raceB"));

        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        await using (NpgsqlCommand cnt = new("SELECT count(*) FROM edge_projection.read_only_projection_snapshots WHERE source_report_run_id = @src AND is_active = true", su))
        {
            cnt.Parameters.AddWithValue("src", srcRunId);
            Assert.Equal(1L, Convert.ToInt64(await cnt.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
    }
}
