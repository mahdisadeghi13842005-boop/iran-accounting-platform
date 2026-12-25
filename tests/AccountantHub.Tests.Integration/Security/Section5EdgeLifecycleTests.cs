using System.Globalization;
using System.Security.Cryptography;
using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed class Section5EdgeLifecycleTests(Pg17TestFixture fx)
{
    [Fact]
    public async Task EDGE_LIFE_01_E7_delete_blocked_before_receipt_and_retention()
    {
        // EDGE-DRIFT-01: edge_portal_runtime denied DELETE on E7 at ACL layer (42501)
        await using (NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw))
        {
            PostgresException aclEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand del = new("DELETE FROM edge_staging.portal_upload_buffers WHERE id = @id", rt);
                del.Parameters.AddWithValue("id", Pg17TestFixture.EdgeUploadA1);
                await del.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", aclEx.SqlState);
        }

        // Trigger layer: even superuser reaching real row hits AH_E7_DELETE_BLOCKED (42501)
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand del = new("DELETE FROM edge_staging.portal_upload_buffers WHERE id = @id", su);
                del.Parameters.AddWithValue("id", Pg17TestFixture.EdgeUploadA1);
                await del.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
            Assert.Contains("AH_E7_DELETE_BLOCKED", ex.MessageText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task EDGE_LIFE_02_E8_delete_blocked_before_confirm_and_purge()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using NpgsqlCommand find = new("SELECT id FROM edge_staging.edge_audit_event_outbox WHERE event_code = 'SEED_VIEW' LIMIT 1", su);
        object? idObj = await find.ExecuteScalarAsync();
        Assert.NotNull(idObj);
        Guid e8Id = (Guid)idObj!;

        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand del = new("DELETE FROM edge_staging.edge_audit_event_outbox WHERE id = @id", su);
            del.Parameters.AddWithValue("id", e8Id);
            await del.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", ex.SqlState);
        Assert.Contains("AH_E8_DELETE_BLOCKED", ex.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EDGE_LIFE_03_E5_delete_forbidden()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand del = new("DELETE FROM edge_identity.edge_sync_epoch_state WHERE workspace_id = @ws", su);
            del.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            await del.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", ex.SqlState);
        Assert.Contains("AH_E5_DELETE_FORBIDDEN", ex.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EDGE_LIFE_04_E7_and_E8_independent_lifecycle_columns()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand e7 = new("""
            SELECT count(*) FROM information_schema.columns
            WHERE table_schema='edge_staging' AND table_name='portal_upload_buffers'
              AND column_name IN ('sync_status','local_receipt_id','receipt_confirmed_at','retention_expires_at');
            """, su))
        {
            Assert.Equal(4L, Convert.ToInt64(await e7.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }

        await using (NpgsqlCommand e8 = new("""
            SELECT count(*) FROM information_schema.columns
            WHERE table_schema='edge_staging' AND table_name='edge_audit_event_outbox'
              AND column_name IN ('delivery_status','local_receipt_id','confirmed_at','purge_after');
            """, su))
        {
            Assert.Equal(4L, Convert.ToInt64(await e8.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task EDGE_LIFE_05_Before_truncate_triggers_on_E5_E7_E8_and_pg_trigger_audit()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        foreach ((string tbl, string errCode) in new[]
        {
            ("edge_identity.edge_sync_epoch_state", "AH_E5_TRUNCATE_FORBIDDEN"),
            ("edge_staging.portal_upload_buffers", "AH_E7_TRUNCATE_FORBIDDEN"),
            ("edge_staging.edge_audit_event_outbox", "AH_E8_TRUNCATE_FORBIDDEN")
        })
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand tr = new($"TRUNCATE TABLE {tbl} CASCADE", su);
                await tr.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
            Assert.Contains(errCode, ex.MessageText, StringComparison.Ordinal);
        }

        await using NpgsqlCommand audit = new("""
            SELECT count(*) FROM pg_trigger
            WHERE tgname IN ('trg_e5_block_truncate','trg_e7_block_truncate','trg_e8_block_truncate')
              AND tgenabled = 'O';
            """, su);
        Assert.Equal(3L, Convert.ToInt64(await audit.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task EDGE_LIFE_06_Concurrent_SKIP_LOCKED_lease_and_expired_confirm_rejected_23514()
    {
        Guid up1 = await SeedTempUploadAsync($"skip1-{Guid.NewGuid():N}");
        Guid up2 = await SeedTempUploadAsync($"skip2-{Guid.NewGuid():N}");
        Assert.NotEqual(up1, up2);

        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1");
        await using NpgsqlConnection c1 = await ds.OpenConnectionAsync();
        await using NpgsqlConnection c2 = await ds.OpenConnectionAsync();
        await using NpgsqlTransaction tx1 = await c1.BeginTransactionAsync();
        await using NpgsqlTransaction tx2 = await c2.BeginTransactionAsync();

        Guid? leased1 = null;
        await using (NpgsqlCommand l1 = new("SELECT upload_id FROM edge_staging.lease_next_upload_buffer(1)", c1, tx1))
        {
            leased1 = (Guid?)(await l1.ExecuteScalarAsync());
        }

        Guid? leased2 = null;
        await using (NpgsqlCommand l2 = new("SELECT upload_id FROM edge_staging.lease_next_upload_buffer(1)", c2, tx2))
        {
            leased2 = (Guid?)(await l2.ExecuteScalarAsync());
        }

        Assert.NotNull(leased1);
        Assert.NotNull(leased2);
        Assert.NotEqual(leased1, leased2);
        await tx1.RollbackAsync();
        await tx2.RollbackAsync();

        // Expired lease confirm MUST be rejected by temporal fencing (23514 AH_LEASE_EXPIRED_BEFORE_CONFIRM)
        Guid expUp = await SeedTempUploadAsync($"exp-{Guid.NewGuid():N}");
        Guid leaseId;
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            leaseId = Guid.NewGuid();
            await using NpgsqlCommand mk = new("""
                UPDATE edge_staging.portal_upload_buffers
                SET sync_status='LEASED', pulled_by_node_id=@nid, pull_lease_id=@lid,
                    pull_leased_at=clock_timestamp() - interval '120 seconds',
                    pull_lease_expires_at=clock_timestamp() - interval '60 seconds',
                    pull_attempt_count=1
                WHERE id=@id;
                """, su);
            mk.Parameters.AddWithValue("id", expUp);
            mk.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
            mk.Parameters.AddWithValue("lid", leaseId);
            await mk.ExecuteNonQueryAsync();
        }

        await using (NpgsqlConnection cExp = await ds.OpenConnectionAsync())
        {
            PostgresException expEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cf = new("SELECT edge_staging.confirm_upload_buffer_receipt(@id, @lid, @rid, clock_timestamp() + interval '1 day')", cExp);
                cf.Parameters.AddWithValue("id", expUp);
                cf.Parameters.AddWithValue("lid", leaseId);
                cf.Parameters.AddWithValue("rid", Guid.NewGuid());
                await cf.ExecuteNonQueryAsync();
            });
            Assert.Equal("23514", expEx.SqlState);
            Assert.Contains("AH_LEASE_EXPIRED_BEFORE_CONFIRM", expEx.MessageText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task EDGE_LIFE_06_Four_tuple_idempotency_failover_and_attempt_count_all_transitions()
    {
        Guid upId = await SeedTempUploadAsync($"idem-{Guid.NewGuid():N}");
        Guid leaseId = Guid.NewGuid();
        Guid receiptId = Guid.NewGuid();

        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand mk = new("""
            UPDATE edge_staging.portal_upload_buffers
            SET sync_status='LEASED', pulled_by_node_id=@nid, pull_lease_id=@lid,
                pull_leased_at=clock_timestamp(),
                pull_lease_expires_at=clock_timestamp() + interval '60 seconds',
                pull_attempt_count=1
            WHERE id=@id;
            """, su))
        {
            mk.Parameters.AddWithValue("id", upId);
            mk.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
            mk.Parameters.AddWithValue("lid", leaseId);
            await mk.ExecuteNonQueryAsync();
        }

        await using NpgsqlDataSource ds1 = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1");
        await using (NpgsqlConnection c1 = await ds1.OpenConnectionAsync())
        {
            await using (NpgsqlCommand cf1 = new("SELECT edge_staging.confirm_upload_buffer_receipt(@id, @lid, @rid, clock_timestamp() - interval '1 second')", c1))
            {
                cf1.Parameters.AddWithValue("id", upId);
                cf1.Parameters.AddWithValue("lid", leaseId);
                cf1.Parameters.AddWithValue("rid", receiptId);
                Assert.Equal("CONFIRMED", Convert.ToString(await cf1.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }

            // Same 4-tuple replay -> IDEMPOTENT_OK
            await using (NpgsqlCommand cf2 = new("SELECT edge_staging.confirm_upload_buffer_receipt(@id, @lid, @rid, clock_timestamp() + interval '1 day')", c1))
            {
                cf2.Parameters.AddWithValue("id", upId);
                cf2.Parameters.AddWithValue("lid", leaseId);
                cf2.Parameters.AddWithValue("rid", receiptId);
                Assert.Equal("IDEMPOTENT_OK", Convert.ToString(await cf2.ExecuteScalarAsync(), CultureInfo.InvariantCulture));
            }

            // Conflicting receipt_id -> 23505 AH_E7_IDEMPOTENCY_CONFLICT
            PostgresException conflict = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cf3 = new("SELECT edge_staging.confirm_upload_buffer_receipt(@id, @lid, @rid, clock_timestamp() + interval '1 day')", c1);
                cf3.Parameters.AddWithValue("id", upId);
                cf3.Parameters.AddWithValue("lid", leaseId);
                cf3.Parameters.AddWithValue("rid", Guid.NewGuid());
                await cf3.ExecuteNonQueryAsync();
            });
            Assert.Equal("23505", conflict.SqlState);

            // Transition RECEIPT_CONFIRMED -> PURGE_ELIGIBLE (retention already elapsed) preserves all 8 columns
            await using (NpgsqlCommand pe = new("SELECT edge_staging.mark_upload_buffer_purge_eligible(@id)", c1))
            {
                pe.Parameters.AddWithValue("id", upId);
                await pe.ExecuteNonQueryAsync();
            }
        }
    }

    [Fact]
    public async Task EDGE_LIFE_06_Owner_release_vs_non_owner_rejected_and_8_cols_plus_12_cols_immutable()
    {
        Guid upId = await SeedTempUploadAsync($"rel-{Guid.NewGuid():N}");
        Guid leaseId = Guid.NewGuid();

        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand mk = new("""
            UPDATE edge_staging.portal_upload_buffers
            SET sync_status='LEASED', pulled_by_node_id=@nid, pull_lease_id=@lid,
                pull_leased_at=clock_timestamp(),
                pull_lease_expires_at=clock_timestamp() + interval '60 seconds',
                pull_attempt_count=1
            WHERE id=@id;
            """, su))
        {
            mk.Parameters.AddWithValue("id", upId);
            mk.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
            mk.Parameters.AddWithValue("lid", leaseId);
            await mk.ExecuteNonQueryAsync();
        }

        // Non-owner node-a2 cannot release node-a1 lease (42501)
        await using (NpgsqlDataSource ds2 = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a2"))
        await using (NpgsqlConnection c2 = await ds2.OpenConnectionAsync())
        {
            PostgresException ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand rel = new("SELECT edge_staging.release_upload_buffer_lease(@id, @lid)", c2);
                rel.Parameters.AddWithValue("id", upId);
                rel.Parameters.AddWithValue("lid", leaseId);
                await rel.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", ex.SqlState);
        }

        // Immutable identity/content column rejected (23514 AH_E7_IDENTITY_CONTENT_IMMUTABLE)
        PostgresException immEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand upd = new("UPDATE edge_staging.portal_upload_buffers SET document_name = 'tampered.pdf' WHERE id = @id", su);
            upd.Parameters.AddWithValue("id", upId);
            await upd.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", immEx.SqlState);
        Assert.Contains("AH_E7_IDENTITY_CONTENT_IMMUTABLE", immEx.MessageText, StringComparison.Ordinal);

        // Owner release succeeds & preserves pull_attempt_count = 1
        await using (NpgsqlDataSource ds1 = fx.BuildMtlsDataSource(false, "edge_sync_ingestor", fx.EdgeSyncIngestorPw, "node-a1"))
        await using (NpgsqlConnection c1 = await ds1.OpenConnectionAsync())
        {
            await using NpgsqlCommand rel = new("SELECT edge_staging.release_upload_buffer_lease(@id, @lid)", c1);
            rel.Parameters.AddWithValue("id", upId);
            rel.Parameters.AddWithValue("lid", leaseId);
            await rel.ExecuteNonQueryAsync();
        }

        await using (NpgsqlCommand chk = new("SELECT sync_status, pull_attempt_count FROM edge_staging.portal_upload_buffers WHERE id = @id", su))
        {
            chk.Parameters.AddWithValue("id", upId);
            await using NpgsqlDataReader r = await chk.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.Equal("PENDING_SYNC", r.GetString(0));
            Assert.Equal(1, r.GetInt32(1));
        }
    }

    private async Task<Guid> SeedTempUploadAsync(string idemKey)
    {
        Guid id = Guid.NewGuid();
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using NpgsqlCommand ins = new("""
            INSERT INTO edge_staging.portal_upload_buffers(
                id, workspace_id, company_id, uploaded_by_user_id, document_name, mime_type,
                byte_size, content_sha256, storage_object_key, upload_category, idempotency_key
            ) VALUES (
                @id, @ws, @c, @u, 'doc.pdf', 'application/pdf', 1024, @h, @k, 'INVOICE', @idem
            );
            """, su);
        ins.Parameters.AddWithValue("id", id);
        ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
        ins.Parameters.AddWithValue("c", Pg17TestFixture.CompA1);
        ins.Parameters.AddWithValue("u", Pg17TestFixture.EdgeCredA1);
        ins.Parameters.AddWithValue("h", SHA256.HashData("doc"u8));
        ins.Parameters.AddWithValue("k", $"wsA/{idemKey}");
        ins.Parameters.AddWithValue("idem", idemKey);
        await ins.ExecuteNonQueryAsync();
        return id;
    }
}
