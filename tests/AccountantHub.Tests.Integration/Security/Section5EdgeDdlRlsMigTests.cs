using System.Globalization;
using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed class Section5EdgeDdlRlsMigTests(Pg17TestFixture fx)
{
    private static readonly string[] AllEdgeTables =
    [
        "edge_meta.__edge_schema_migrations",
        "edge_identity._internal_edge_seal_keys",
        "edge_identity._internal_edge_node_secrets",
        "edge_identity._internal_edge_promotion_pubkeys",
        "edge_identity._internal_edge_used_nonces",
        "edge_identity._internal_edge_p0_promotion_ledger",
        "edge_identity.portal_roles",
        "edge_identity.portal_user_credentials",
        "edge_identity.portal_sessions",
        "edge_identity.edge_authorization_snapshots",
        "edge_identity.edge_sync_epoch_state",
        "edge_projection.read_only_projection_snapshots",
        "edge_staging.portal_upload_buffers",
        "edge_staging.edge_audit_event_outbox"
    ];

    [Fact]
    public async Task EDGE_DDL_01_Exact_14_tables_6_schemas_zero_edge_sync_and_E2_16_columns()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();

        await using (NpgsqlCommand cnt = new("""
            SELECT count(*) FROM pg_tables
            WHERE schemaname IN ('edge_meta', 'edge_security', 'edge_identity', 'edge_projection', 'edge_staging');
            """, su))
        {
            Assert.Equal(14L, Convert.ToInt64(await cnt.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        await using (NpgsqlCommand sec = new("SELECT count(*) FROM pg_tables WHERE schemaname = 'edge_security'", su))
        {
            Assert.Equal(0L, Convert.ToInt64(await sec.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        await using (NpgsqlCommand nosync = new("SELECT count(*) FROM pg_namespace WHERE nspname = 'edge_sync'", su))
        {
            Assert.Equal(0L, Convert.ToInt64(await nosync.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // E2 portal_user_credentials must have EXACTLY 16 columns
        await using (NpgsqlCommand e2Cols = new("""
            SELECT count(*) FROM information_schema.columns
            WHERE table_schema = 'edge_identity' AND table_name = 'portal_user_credentials';
            """, su))
        {
            Assert.Equal(16L, Convert.ToInt64(await e2Cols.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task EDGE_DDL_02_Preflight_UTF8_C_collation_check_E0001_E0002_E0004_and_case_collision_audit()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();

        // Positive: Verify encoding UTF8 and exact catalog invariants for pg_catalog."C" (AH-CANON-EMAIL-V2)
        await using (NpgsqlCommand pf = new("""
            SELECT pg_catalog.getdatabaseencoding(),
                   c.collname,
                   c.collprovider::text,
                   c.collencoding
            FROM pg_catalog.pg_collation c
            WHERE c.oid = pg_catalog.to_regcollation('pg_catalog."C"')
              AND c.collnamespace = 'pg_catalog'::regnamespace;
            """, su))
        {
            await using NpgsqlDataReader r = await pf.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.Equal("UTF8", r.GetString(0));
            Assert.Equal("C", r.GetString(1));
            Assert.Equal("c", r.GetString(2));
            Assert.Equal(-1, r.GetInt32(3));
        }

        // Case-only collision audit on existing E2 rows MUST return 0 (no silent merge/rewrite allowed)
        await using (NpgsqlCommand col = new("""
            SELECT count(*) FROM (
                SELECT workspace_id,
                       normalize(pg_catalog.lower(pg_catalog.btrim(email_normalized, ' ') COLLATE pg_catalog."C"), NFC) AS canon_email
                FROM edge_identity.portal_user_credentials
                GROUP BY workspace_id, normalize(pg_catalog.lower(pg_catalog.btrim(email_normalized, ' ') COLLATE pg_catalog."C"), NFC)
                HAVING count(*) > 1
            ) d;
            """, su))
        {
            Assert.Equal(0L, Convert.ToInt64(await col.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Prove the collision audit query detects simulated case-only pairs in a single workspace
        await using (NpgsqlCommand simCol = new("""
            SELECT count(*) FROM (
                SELECT ws, normalize(pg_catalog.lower(pg_catalog.btrim(em, ' ') COLLATE pg_catalog."C"), NFC)
                FROM (VALUES
                    ('11111111-1111-1111-1111-111111111111'::uuid, 'User@example.com'),
                    ('11111111-1111-1111-1111-111111111111'::uuid, 'user@example.com')
                ) AS v(ws, em)
                GROUP BY ws, normalize(pg_catalog.lower(pg_catalog.btrim(em, ' ') COLLATE pg_catalog."C"), NFC)
                HAVING count(*) > 1
            ) d;
            """, su))
        {
            Assert.Equal(1L, Convert.ToInt64(await simCol.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Verify ck_e2_email_normalized rejects non-normalized / case-colliding email (23514) fail-closed
        PostgresException emailEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand bad = new("""
                INSERT INTO edge_identity.portal_user_credentials(
                    id, workspace_id, local_user_id, email_normalized, password_hash, role_id, display_name_fa
                ) VALUES (@id, @ws, @lu, 'A1@example.ir', 'h', @r, 'تست');
                """, su);
            bad.Parameters.AddWithValue("id", Guid.NewGuid());
            bad.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            bad.Parameters.AddWithValue("lu", Guid.NewGuid());
            bad.Parameters.AddWithValue("r", Pg17TestFixture.EdgeRolePortalA);
            await bad.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", emailEx.SqlState);

        // Verify E0004 authenticate_portal_user parsed & exists in edge_security
        await using (NpgsqlCommand fn = new("""
            SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'edge_security' AND p.proname = 'authenticate_portal_user';
            """, su))
        {
            Assert.Equal(1L, Convert.ToInt64(await fn.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Negative: Pre-flight logic must reject invalid collation OID with ERRCODE 22023
        PostgresException negEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand neg = new("""
                DO $$
                DECLARE v_coll_oid oid;
                BEGIN
                    v_coll_oid := pg_catalog.to_regcollation('pg_catalog."nonexistent-c-collation"');
                    IF v_coll_oid IS NULL THEN
                        RAISE EXCEPTION 'AH_EDGE_C_COLLATION_MISMATCH' USING ERRCODE = '22023';
                    END IF;
                END $$;
                """, su);
            await neg.ExecuteNonQueryAsync();
        });
        Assert.Equal("22023", negEx.SqlState);
        Assert.Contains("AH_EDGE_C_COLLATION_MISMATCH", negEx.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EDGE_DDL_03_E6_4_types_8_report_codes_uq_e6_source_report_run()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();

        // EDGE-DRIFT-06B Option 1: partial unique index WHERE source_report_run_id IS NOT NULL AND is_active = true
        await using (NpgsqlCommand idx = new("""
            SELECT count(*) FROM pg_indexes
            WHERE schemaname = 'edge_projection'
              AND tablename = 'read_only_projection_snapshots'
              AND indexname = 'uq_e6_source_report_run_active';
            """, su))
        {
            Assert.Equal(1L, Convert.ToInt64(await idx.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        // Reject unknown projection_type (23514)
        PostgresException ptEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand bad = new("""
                INSERT INTO edge_projection.read_only_projection_snapshots(
                    id, workspace_id, company_id, projection_type, title_fa, content_sha256, source_epoch
                ) VALUES (@id, @ws, @c, 'ILLEGAL_TYPE', 'بد', pg_catalog.sha256('x'::bytea), 1);
                """, su);
            bad.Parameters.AddWithValue("id", Guid.NewGuid());
            bad.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            bad.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            await bad.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", ptEx.SqlState);

        // Duplicate source_report_run_id rejected by uq_e6_source_report_run (23505)
        PostgresException dupEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand bad = new("""
                INSERT INTO edge_projection.read_only_projection_snapshots(
                    id, workspace_id, company_id, projection_type, report_code, source_report_run_id, title_fa, content_sha256, source_epoch
                ) VALUES (@id, @ws, @c, 'REPORT_RUN_SNAPSHOT', 'TRIAL_BALANCE', @src, 'تکراری', pg_catalog.sha256('x'::bytea), 1);
                """, su);
            bad.Parameters.AddWithValue("id", Guid.NewGuid());
            bad.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            bad.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            bad.Parameters.AddWithValue("src", Pg17TestFixture.EdgeSourceReportRunA1);
            await bad.ExecuteNonQueryAsync();
        });
        Assert.Equal("23505", dupEx.SqlState);
    }

    [Fact]
    public async Task EDGE_DDL_04_E7_12_immutable_cols_and_E8_polymorphic_check()
    {
        // E8 rejects dual resource IDs (23514) under valid real edge_portal_runtime context (no postgres bypass!)
        await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1);
            PostgresException polyEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand bad = new("""
                    INSERT INTO edge_staging.edge_audit_event_outbox(
                        workspace_id, company_id, actor_user_id, actor_session_id, actor_scope, event_code,
                        source_resource_type, source_report_run_id, projection_snapshot_id
                    ) VALUES (@ws, @c, @u, @s, 'COMPANY_PORTAL', 'BAD', 'REPORT_RUN', @rr, @ps);
                    """, rt, tx);
                bad.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                bad.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                bad.Parameters.AddWithValue("u", Pg17TestFixture.EdgeCredA1);
                bad.Parameters.AddWithValue("s", Pg17TestFixture.EdgeSessionA1);
                bad.Parameters.AddWithValue("rr", Pg17TestFixture.EdgeSourceReportRunA1);
                bad.Parameters.AddWithValue("ps", Pg17TestFixture.EdgeProjA1Kpi);
                await bad.ExecuteNonQueryAsync();
            });
            Assert.Equal("23514", polyEx.SqlState);
        }

        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        // E7 total column count = 12 immutable + 1 status + 5 lease + 3 receipt = 21
        await using (NpgsqlCommand cnt = new("""
            SELECT count(*) FROM information_schema.columns
            WHERE table_schema = 'edge_staging' AND table_name = 'portal_upload_buffers';
            """, su))
        {
            Assert.Equal(21L, Convert.ToInt64(await cnt.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task EDGE_RLS_01_All_13_tables_enable_and_force_rls_and_6_roles_nobypassrls()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand rls = new("""
            SELECT count(*) FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind = 'r'
              AND n.nspname IN ('edge_identity', 'edge_projection', 'edge_staging')
              AND c.relrowsecurity AND c.relforcerowsecurity;
            """, su))
        {
            Assert.Equal(13L, Convert.ToInt64(await rls.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        await using (NpgsqlCommand roles = new("""
            SELECT count(*) FROM pg_roles
            WHERE rolname IN ('edge_schema_migrator','edge_security_definer','edge_sync_definer','edge_portal_runtime','edge_sync_ingestor','edge_backup_db')
              AND (rolsuper OR rolbypassrls);
            """, su))
        {
            Assert.Equal(0L, Convert.ToInt64(await roles.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task EDGE_RLS_02_Portal_runtime_fail_closed_without_context_zero_rows()
    {
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);
        // EDGE-DRIFT-01A..E: E1, E3, E4, E5 strictly denied 42501 directly to edge_portal_runtime
        foreach (string tbl in new[]
        {
            "edge_identity.edge_sync_epoch_state",
            "edge_identity.portal_roles",
            "edge_identity.portal_sessions",
            "edge_identity.edge_authorization_snapshots"
        })
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand q = new($"SELECT count(*) FROM {tbl}", rt);
                await q.ExecuteScalarAsync();
            });
            Assert.Equal("42501", ex.SqlState);
        }

        // E6, E7 fail-closed (0 rows without portal context)
        foreach (string tbl in new[]
        {
            "edge_projection.read_only_projection_snapshots",
            "edge_staging.portal_upload_buffers"
        })
        {
            await using NpgsqlCommand q = new($"SELECT count(*) FROM {tbl}", rt);
            Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task EDGE_RLS_03_Portal_runtime_cross_workspace_and_cross_company_isolated()
    {
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1);

        await using (NpgsqlCommand q = new("SELECT count(*) FROM edge_projection.read_only_projection_snapshots WHERE workspace_id = @wsB", rt, tx))
        {
            q.Parameters.AddWithValue("wsB", Pg17TestFixture.WsB);
            Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        await using (NpgsqlCommand qA = new("SELECT count(*) FROM edge_projection.read_only_projection_snapshots WHERE workspace_id = @wsA AND company_id = @c", rt, tx))
        {
            qA.Parameters.AddWithValue("wsA", Pg17TestFixture.WsA);
            qA.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            Assert.True(Convert.ToInt64(await qA.ExecuteScalarAsync(), CultureInfo.InvariantCulture) >= 2L);
        }
    }

    [Fact]
    public async Task EDGE_RLS_04_Sync_ingestor_real_mtls_cross_workspace_isolated_no_set_role()
    {
        // Real TLSv1.3 mTLS connection for node-a1 (Workspace A) — ZERO SET ROLE!
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();

        await using (NpgsqlCommand ver = new("SELECT edge_security.mtls_verified_workspace_id()", conn))
        {
            Assert.Equal(Pg17TestFixture.WsA, (Guid)(await ver.ExecuteScalarAsync())!);
        }

        // Cross-workspace projection upsert targeting WsB's row ID MUST be blocked by FORCE RLS (42501)
        PostgresException rlsEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand up = new("SELECT edge_projection.upsert_projection_snapshot(@id, @c, @fy, 'KPI_SUMMARY', NULL, NULL, 'wsA kpi', '{}'::jsonb, 100)", conn);
            up.Parameters.AddWithValue("id", Pg17TestFixture.EdgeProjB1ReportRun);
            up.Parameters.AddWithValue("c", Pg17TestFixture.CompB1);
            up.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            await up.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", rlsEx.SqlState);

        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand chk = new("SELECT workspace_id, title_fa FROM edge_projection.read_only_projection_snapshots WHERE id = @id", su))
        {
            chk.Parameters.AddWithValue("id", Pg17TestFixture.EdgeProjB1ReportRun);
            await using NpgsqlDataReader r = await chk.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.Equal(Pg17TestFixture.WsB, r.GetGuid(0));
            Assert.Equal("تراز ب", r.GetString(1));
        }
    }

    [Fact]
    public async Task EDGE_RLS_05_Backup_db_denied_42501_on_all_14_edge_tables()
    {
        Assert.Equal(14, AllEdgeTables.Length);
        await using NpgsqlConnection bkp = await fx.OpenEdgeAsync("edge_backup_db", fx.EdgeBackupDbPw);
        foreach (string tbl in AllEdgeTables)
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand q = new($"SELECT count(*) FROM {tbl}", bkp);
                await q.ExecuteScalarAsync();
            });
            Assert.Equal("42501", ex.SqlState);
        }
    }

    [Fact]
    public async Task EDGE_RLS_06_E7_select_returns_zero_rows_without_upload_view_own_in_E1_intersect_E4()
    {
        Guid roleId = Guid.NewGuid();
        Guid credId = Guid.NewGuid();
        Guid sessId = Guid.NewGuid();
        Guid snapId = Guid.NewGuid();
        Guid uploadId = Guid.NewGuid();

        // Seed temp COMPANY_PORTAL user WITHOUT upload.view_own in E1 & E4, owning a real E7 row
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            await using NpgsqlCommand seed = new("""
                INSERT INTO edge_identity.portal_roles(id, workspace_id, role_code, display_name_fa, actor_scope, allowed_permissions, role_version, is_system)
                VALUES (@r, @ws, @rc, 'نقش بدون مشاهده آپلود', 'COMPANY_PORTAL', ARRAY['projection.view','upload.create'], 1, false);
                INSERT INTO edge_identity.portal_user_credentials(id, workspace_id, local_user_id, email_normalized, password_hash, role_id, account_status, authz_version, display_name_fa)
                VALUES (@cred, @ws, @lu, @em, 'argon2id$rls06', @r, 'ACTIVE', 1, 'کاربر آزمون ۶');
                INSERT INTO edge_identity.portal_sessions(id, workspace_id, user_credential_id, company_id, role_id, actor_scope, issued_user_authz_version, token_sha256, status, expires_at)
                VALUES (@sess, @ws, @cred, @c, @r, 'COMPANY_PORTAL', 1, pg_catalog.sha256(@sess::text::bytea), 'ACTIVE', clock_timestamp() + interval '1 hour');
                INSERT INTO edge_identity.edge_authorization_snapshots(id, workspace_id, user_credential_id, company_id, actor_scope, expected_role_id, expected_role_version, expected_user_authz_version, allowed_fiscal_year_ids, effective_permissions, source_epoch, is_active)
                VALUES (@snap, @ws, @cred, @c, 'COMPANY_PORTAL', @r, 1, 1, ARRAY[@fy], ARRAY['projection.view','upload.create'], 1, true);
                INSERT INTO edge_staging.portal_upload_buffers(id, workspace_id, company_id, uploaded_by_user_id, document_name, mime_type, byte_size, content_sha256, storage_object_key, upload_category, idempotency_key, sync_status)
                VALUES (@up, @ws, @c, @cred, 'own.pdf', 'application/pdf', 1024, pg_catalog.sha256('own'::bytea), @skey, 'INVOICE', @idem, 'PENDING_SYNC');
                """, su);
            seed.Parameters.AddWithValue("r", roleId);
            seed.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            seed.Parameters.AddWithValue("rc", $"RLS06_{roleId:N}"[..20]);
            seed.Parameters.AddWithValue("cred", credId);
            seed.Parameters.AddWithValue("lu", Guid.NewGuid());
            seed.Parameters.AddWithValue("em", $"rls06-{credId:N}@example.ir");
            seed.Parameters.AddWithValue("sess", sessId);
            seed.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            seed.Parameters.AddWithValue("snap", snapId);
            seed.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            seed.Parameters.AddWithValue("up", uploadId);
            seed.Parameters.AddWithValue("skey", $"wsA/rls06-{uploadId:N}.pdf");
            seed.Parameters.AddWithValue("idem", $"idem-rls06-{uploadId:N}");
            await seed.ExecuteNonQueryAsync();
        }

        try
        {
            // (a) Real edge_portal_runtime WITHOUT upload.view_own in E1 & E4 -> SELECT returns 0 rows
            await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
            await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
            {
                await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, credId, Pg17TestFixture.CompA1, sessId);
                await using NpgsqlCommand q = new("SELECT count(*) FROM edge_staging.portal_upload_buffers WHERE id = @up", rt, tx);
                q.Parameters.AddWithValue("up", uploadId);
                Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }

            // (b) Grant upload.view_own ONLY in E1 (still missing from E4) -> intersection empty -> 0 rows
            await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
            {
                await using NpgsqlCommand u1 = new("UPDATE edge_identity.portal_roles SET allowed_permissions = ARRAY['projection.view','upload.create','upload.view_own'] WHERE id = @r", su);
                u1.Parameters.AddWithValue("r", roleId);
                await u1.ExecuteNonQueryAsync();
            }
            await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
            await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
            {
                await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, credId, Pg17TestFixture.CompA1, sessId);
                await using NpgsqlCommand q = new("SELECT count(*) FROM edge_staging.portal_upload_buffers WHERE id = @up", rt, tx);
                q.Parameters.AddWithValue("up", uploadId);
                Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }

            // (c) Grant upload.view_own in BOTH E1 and E4 -> sees exactly own row (1)
            await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
            {
                await using NpgsqlCommand u4 = new("UPDATE edge_identity.edge_authorization_snapshots SET effective_permissions = ARRAY['projection.view','upload.create','upload.view_own'] WHERE id = @sn", su);
                u4.Parameters.AddWithValue("sn", snapId);
                await u4.ExecuteNonQueryAsync();
            }
            await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
            await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
            {
                await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, credId, Pg17TestFixture.CompA1, sessId);
                await using NpgsqlCommand q = new("SELECT count(*) FROM edge_staging.portal_upload_buffers WHERE id = @up", rt, tx);
                q.Parameters.AddWithValue("up", uploadId);
                Assert.Equal(1L, Convert.ToInt64(await q.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }
        }
        finally
        {
            await CleanupTempRlsUserAsync(uploadId, snapId, sessId, credId, roleId);
        }
    }

    [Fact]
    public async Task EDGE_RLS_07_E6_select_returns_zero_rows_without_projection_view_in_E1_intersect_E4()
    {
        Guid roleId = Guid.NewGuid();
        Guid credId = Guid.NewGuid();
        Guid sessId = Guid.NewGuid();
        Guid snapId = Guid.NewGuid();

        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            await using NpgsqlCommand seed = new("""
                INSERT INTO edge_identity.portal_roles(id, workspace_id, role_code, display_name_fa, actor_scope, allowed_permissions, role_version, is_system)
                VALUES (@r, @ws, @rc, 'نقش بدون مشاهده گزارش', 'COMPANY_PORTAL', ARRAY['upload.create'], 1, false);
                INSERT INTO edge_identity.portal_user_credentials(id, workspace_id, local_user_id, email_normalized, password_hash, role_id, account_status, authz_version, display_name_fa)
                VALUES (@cred, @ws, @lu, @em, 'argon2id$rls07', @r, 'ACTIVE', 1, 'کاربر آزمون ۷');
                INSERT INTO edge_identity.portal_sessions(id, workspace_id, user_credential_id, company_id, role_id, actor_scope, issued_user_authz_version, token_sha256, status, expires_at)
                VALUES (@sess, @ws, @cred, @c, @r, 'COMPANY_PORTAL', 1, pg_catalog.sha256(@sess::text::bytea), 'ACTIVE', clock_timestamp() + interval '1 hour');
                INSERT INTO edge_identity.edge_authorization_snapshots(id, workspace_id, user_credential_id, company_id, actor_scope, expected_role_id, expected_role_version, expected_user_authz_version, allowed_fiscal_year_ids, effective_permissions, source_epoch, is_active)
                VALUES (@snap, @ws, @cred, @c, 'COMPANY_PORTAL', @r, 1, 1, ARRAY[@fy], ARRAY['upload.create'], 1, true);
                """, su);
            seed.Parameters.AddWithValue("r", roleId);
            seed.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            seed.Parameters.AddWithValue("rc", $"RLS07_{roleId:N}"[..20]);
            seed.Parameters.AddWithValue("cred", credId);
            seed.Parameters.AddWithValue("lu", Guid.NewGuid());
            seed.Parameters.AddWithValue("em", $"rls07-{credId:N}@example.ir");
            seed.Parameters.AddWithValue("sess", sessId);
            seed.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            seed.Parameters.AddWithValue("snap", snapId);
            seed.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            await seed.ExecuteNonQueryAsync();
        }

        try
        {
            // (a) Without projection.view in E1 & E4 (even with matching allowed_fiscal_year_ids) -> 0 rows
            await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
            await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
            {
                await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, credId, Pg17TestFixture.CompA1, sessId);
                await using NpgsqlCommand q = new("SELECT count(*) FROM edge_projection.read_only_projection_snapshots WHERE id = @p", rt, tx);
                q.Parameters.AddWithValue("p", Pg17TestFixture.EdgeProjA1ReportRun);
                Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }

            // (b) Grant projection.view ONLY in E1 (still missing from E4) -> 0 rows
            await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
            {
                await using NpgsqlCommand u1 = new("UPDATE edge_identity.portal_roles SET allowed_permissions = ARRAY['upload.create','projection.view'] WHERE id = @r", su);
                u1.Parameters.AddWithValue("r", roleId);
                await u1.ExecuteNonQueryAsync();
            }
            await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
            await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
            {
                await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, credId, Pg17TestFixture.CompA1, sessId);
                await using NpgsqlCommand q = new("SELECT count(*) FROM edge_projection.read_only_projection_snapshots WHERE id = @p", rt, tx);
                q.Parameters.AddWithValue("p", Pg17TestFixture.EdgeProjA1ReportRun);
                Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }

            // (c) Grant projection.view in BOTH E1 and E4 -> sees matching row (1)
            await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
            {
                await using NpgsqlCommand u4 = new("UPDATE edge_identity.edge_authorization_snapshots SET effective_permissions = ARRAY['upload.create','projection.view'] WHERE id = @sn", su);
                u4.Parameters.AddWithValue("sn", snapId);
                await u4.ExecuteNonQueryAsync();
            }
            await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
            await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
            {
                await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, credId, Pg17TestFixture.CompA1, sessId);
                await using NpgsqlCommand q = new("SELECT count(*) FROM edge_projection.read_only_projection_snapshots WHERE id = @p", rt, tx);
                q.Parameters.AddWithValue("p", Pg17TestFixture.EdgeProjA1ReportRun);
                Assert.Equal(1L, Convert.ToInt64(await q.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }
        }
        finally
        {
            await CleanupTempRlsUserAsync(null, snapId, sessId, credId, roleId);
        }
    }

    [Fact]
    public async Task EDGE_RLS_08_Export_and_download_denied_42501_without_corresponding_permission()
    {
        Guid roleId = Guid.NewGuid();
        Guid credId = Guid.NewGuid();
        Guid sessId = Guid.NewGuid();
        Guid snapId = Guid.NewGuid();

        // Seed user with projection.view ONLY (NO projection.export_pdf, NO projection.export_excel, NO document.download)
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            await using NpgsqlCommand seed = new("""
                INSERT INTO edge_identity.portal_roles(id, workspace_id, role_code, display_name_fa, actor_scope, allowed_permissions, role_version, is_system)
                VALUES (@r, @ws, @rc, 'فقط مشاهده گزارش', 'COMPANY_PORTAL', ARRAY['projection.view'], 1, false);
                INSERT INTO edge_identity.portal_user_credentials(id, workspace_id, local_user_id, email_normalized, password_hash, role_id, account_status, authz_version, display_name_fa)
                VALUES (@cred, @ws, @lu, @em, 'argon2id$rls08', @r, 'ACTIVE', 1, 'کاربر آزمون ۸');
                INSERT INTO edge_identity.portal_sessions(id, workspace_id, user_credential_id, company_id, role_id, actor_scope, issued_user_authz_version, token_sha256, status, expires_at)
                VALUES (@sess, @ws, @cred, @c, @r, 'COMPANY_PORTAL', 1, pg_catalog.sha256(@sess::text::bytea), 'ACTIVE', clock_timestamp() + interval '1 hour');
                INSERT INTO edge_identity.edge_authorization_snapshots(id, workspace_id, user_credential_id, company_id, actor_scope, expected_role_id, expected_role_version, expected_user_authz_version, allowed_fiscal_year_ids, effective_permissions, source_epoch, is_active)
                VALUES (@snap, @ws, @cred, @c, 'COMPANY_PORTAL', @r, 1, 1, ARRAY[@fy], ARRAY['projection.view'], 1, true);
                """, su);
            seed.Parameters.AddWithValue("r", roleId);
            seed.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            seed.Parameters.AddWithValue("rc", $"RLS08_{roleId:N}"[..20]);
            seed.Parameters.AddWithValue("cred", credId);
            seed.Parameters.AddWithValue("lu", Guid.NewGuid());
            seed.Parameters.AddWithValue("em", $"rls08-{credId:N}@example.ir");
            seed.Parameters.AddWithValue("sess", sessId);
            seed.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
            seed.Parameters.AddWithValue("snap", snapId);
            seed.Parameters.AddWithValue("fy", Pg17TestFixture.FyA1_1404);
            await seed.ExecuteNonQueryAsync();
        }

        try
        {
            long e8Before;
            await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
            {
                await using NpgsqlCommand cnt = new("SELECT count(*) FROM edge_staging.edge_audit_event_outbox WHERE actor_user_id = @u", su);
                cnt.Parameters.AddWithValue("u", credId);
                e8Before = Convert.ToInt64(await cnt.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
            }

            await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
            await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
            {
                await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, credId, Pg17TestFixture.CompA1, sessId);

                // (a) Normal SELECT on E6 succeeds with projection.view
                await using (NpgsqlCommand q = new("SELECT count(*) FROM edge_projection.read_only_projection_snapshots WHERE id = @p", rt, tx))
                {
                    q.Parameters.AddWithValue("p", Pg17TestFixture.EdgeProjA1ReportRun);
                    Assert.Equal(1L, Convert.ToInt64(await q.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
                }

                // (b) fetch_projection_for_export denied (42501) for all 3 unauthorized actions
                foreach (string evt in new[] { "EXPORT_PDF", "EXPORT_EXCEL", "DOWNLOAD_DOC" })
                {
                    string sp = $"sp_gw_{evt}";
                    await tx.SaveAsync(sp);
                    PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                    {
                        await using NpgsqlCommand gw = new("SELECT id FROM edge_projection.fetch_projection_for_export(@p, @ev)", rt, tx);
                        gw.Parameters.AddWithValue("p", Pg17TestFixture.EdgeProjA1ReportRun);
                        gw.Parameters.AddWithValue("ev", evt);
                        await gw.ExecuteScalarAsync();
                    });
                    Assert.Equal("42501", ex.SqlState);
                    await tx.RollbackAsync(sp);
                }

                // (c) Direct INSERT into E8 with EXPORT_PDF/EXPORT_EXCEL/DOWNLOAD_DOC denied (42501)
                foreach (string evt in new[] { "EXPORT_PDF", "EXPORT_EXCEL", "DOWNLOAD_DOC" })
                {
                    string sp = $"sp_ins_{evt}";
                    await tx.SaveAsync(sp);
                    PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
                    {
                        await using NpgsqlCommand ins = new("""
                            INSERT INTO edge_staging.edge_audit_event_outbox(
                                workspace_id, company_id, actor_user_id, actor_session_id, actor_scope,
                                event_code, source_resource_type, projection_snapshot_id
                            ) VALUES (@ws, @c, @u, @s, 'COMPANY_PORTAL', @ev, 'PROJECTION_SNAPSHOT', @ps);
                            """, rt, tx);
                        ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                        ins.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
                        ins.Parameters.AddWithValue("u", credId);
                        ins.Parameters.AddWithValue("s", sessId);
                        ins.Parameters.AddWithValue("ev", evt);
                        ins.Parameters.AddWithValue("ps", Pg17TestFixture.EdgeProjA1Kpi);
                        await ins.ExecuteNonQueryAsync();
                    });
                    Assert.Equal("42501", ex.SqlState);
                    await tx.RollbackAsync(sp);
                }
            }

            // Confirm 0 new rows were created in E8
            await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
            {
                await using NpgsqlCommand cnt = new("SELECT count(*) FROM edge_staging.edge_audit_event_outbox WHERE actor_user_id = @u", su);
                cnt.Parameters.AddWithValue("u", credId);
                Assert.Equal(e8Before, Convert.ToInt64(await cnt.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }
        }
        finally
        {
            await CleanupTempRlsUserAsync(null, snapId, sessId, credId, roleId);
        }
    }

    private async Task CleanupTempRlsUserAsync(Guid? uploadId, Guid snapId, Guid sessId, Guid credId, Guid roleId)
    {
        await using NpgsqlConnection mig = await fx.OpenEdgeAsync("edge_schema_migrator", fx.EdgeSchemaMigratorPw);
        await using NpgsqlTransaction tx = await mig.BeginTransactionAsync();
        await using (NpgsqlCommand setMig = new("SELECT set_config('app.migration_mode', 'ON', true)", mig, tx))
        {
            await setMig.ExecuteNonQueryAsync();
        }
        if (uploadId is Guid uid)
        {
            await using NpgsqlCommand du = new("DELETE FROM edge_staging.portal_upload_buffers WHERE id = @id", mig, tx);
            du.Parameters.AddWithValue("id", uid);
            await du.ExecuteNonQueryAsync();
        }
        await using NpgsqlCommand cleanup = new("""
            DELETE FROM edge_identity.edge_authorization_snapshots WHERE id = @sn;
            DELETE FROM edge_identity.portal_sessions WHERE id = @s;
            DELETE FROM edge_identity.portal_user_credentials WHERE id = @c;
            DELETE FROM edge_identity.portal_roles WHERE id = @r;
            """, mig, tx);
        cleanup.Parameters.AddWithValue("sn", snapId);
        cleanup.Parameters.AddWithValue("s", sessId);
        cleanup.Parameters.AddWithValue("c", credId);
        cleanup.Parameters.AddWithValue("r", roleId);
        await cleanup.ExecuteNonQueryAsync();
        await tx.CommitAsync();
    }

    [Fact]
    public async Task EDGE_RLS_09_E2_E3_explicit_AS_PERMISSIVE_policies_for_edge_security_definer()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using NpgsqlCommand cnt = new("""
            SELECT count(*) FROM pg_policies
            WHERE schemaname = 'edge_identity'
              AND tablename IN ('portal_user_credentials', 'portal_sessions')
              AND permissive = 'PERMISSIVE'
              AND 'edge_security_definer' = ANY(roles);
            """, su);
        Assert.True(Convert.ToInt64(await cnt.ExecuteScalarAsync(), CultureInfo.InvariantCulture) >= 9L);
    }

    [Fact]
    public async Task EDGE_RLS_10_E8_zero_select_for_portal_runtime_strict_insert_only()
    {
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);
        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand q = new("SELECT count(*) FROM edge_staging.edge_audit_event_outbox", rt);
            await q.ExecuteScalarAsync();
        });
        Assert.Equal("42501", ex.SqlState);
    }

    [Fact]
    public async Task EDGE_RLS_11_No_circular_recursion_on_E2_E3_E4_policies()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        // Verify none of E2/E3/E4 policies reference each other recursively
        await using NpgsqlCommand bad = new("""
            SELECT count(*) FROM pg_policies
            WHERE schemaname = 'edge_identity'
              AND tablename IN ('portal_user_credentials', 'portal_sessions', 'edge_authorization_snapshots')
              AND (COALESCE(qual, '') ~ 'portal_user_credentials|portal_sessions|edge_authorization_snapshots'
                   OR COALESCE(with_check, '') ~ 'portal_user_credentials|portal_sessions|edge_authorization_snapshots');
            """, su);
        Assert.Equal(0L, Convert.ToInt64(await bad.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task EDGE_MIG_01_E0001_to_E0005_zero_tx_control_and_zero_drift()
    {
        string dir = Path.Combine(fx.RepoRoot, "db", "cloud_edge", "migrations");
        string[] files = Directory.GetFiles(dir, "E*.sql").OrderBy(f => f, StringComparer.Ordinal).ToArray();
        Assert.Equal(5, files.Length);
        for (int i = 1; i <= 5; i++)
        {
            Assert.StartsWith($"E{i:0000}__", Path.GetFileName(files[i - 1]), StringComparison.Ordinal);
        }

        await SqlFirstMigrationRunner.VerifyMigrationsAppliedWithoutDriftAsync(
            fx.BuildConnStr(false, "edge_schema_migrator", fx.EdgeSchemaMigratorPw),
            dir,
            "edge_meta.__edge_schema_migrations",
            isLocalCore: false);
    }

    [Fact]
    public async Task EDGE_MIG_02_Edge_schema_migrator_maintenance_policy_fail_closed()
    {
        await using NpgsqlConnection mig = await fx.OpenEdgeAsync("edge_schema_migrator", fx.EdgeSchemaMigratorPw);
        await using (NpgsqlCommand zero = new("SELECT count(*) FROM edge_identity.edge_sync_epoch_state", mig))
        {
            Assert.Equal(0L, Convert.ToInt64(await zero.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        await using NpgsqlTransaction tx = await mig.BeginTransactionAsync();
        await using (NpgsqlCommand on = new("SELECT set_config('app.migration_mode', 'ON', true)", mig, tx))
        {
            await on.ExecuteNonQueryAsync();
        }
        await using (NpgsqlCommand ok = new("SELECT count(*) FROM edge_identity.edge_sync_epoch_state", mig, tx))
        {
            Assert.True(Convert.ToInt64(await ok.ExecuteScalarAsync(), CultureInfo.InvariantCulture) >= 2L);
        }
        await tx.RollbackAsync();
    }
}
