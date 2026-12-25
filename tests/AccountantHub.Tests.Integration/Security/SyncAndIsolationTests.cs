using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed class SyncAndIsolationTests(Pg17TestFixture fx)
{
    [Fact]
    public async Task S_01_Spoofed_workspace_context_fails_closed()
    {
        await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
        await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
        await using (NpgsqlCommand cmd = new("""
            SELECT set_config('app.ctx_mode', 'USER', true);
            SELECT set_config('app.workspace_id', @ws, true);
            SELECT set_config('app.seal_mac', repeat('00', 32), true);
            """, rt, tx))
        {
            cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsB.ToString());
            await cmd.ExecuteNonQueryAsync();
        }

        await using (NpgsqlCommand q = new("SELECT count(*) FROM core.workspaces", rt, tx))
        {
            Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task S_02_Spoofed_ingress_seal_fails_closed()
    {
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();
        await using NpgsqlTransaction tx = await conn.BeginTransactionAsync();
        await using (NpgsqlCommand spoof = new("""
            SELECT set_config('app.ingress_ws_id', @ws, true);
            SELECT set_config('app.ingress_node_id', @nid, true);
            SELECT set_config('app.ingress_key_id', 'ingress-v1', true);
            SELECT set_config('app.ingress_mac', repeat('aa', 32), true);
            """, conn, tx))
        {
            spoof.Parameters.AddWithValue("ws", Pg17TestFixture.WsB.ToString());
            spoof.Parameters.AddWithValue("nid", Pg17TestFixture.NodeB1.ToString());
            await spoof.ExecuteNonQueryAsync();
        }

        await using (NpgsqlCommand q = new("SELECT count(*) FROM sync_ops.sync_nodes", conn, tx))
        {
            Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task S_03_Edge_isolation_premature_E7_E8_delete_blocked_and_credentials_denied()
    {
        await using NpgsqlConnection rt = await fx.OpenEdgeAsync("edge_portal_runtime", fx.EdgePortalRuntimePw);
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1);

            // Cannot read portal_user_credentials (E2)
            PostgresException credEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand q = new("SELECT count(*) FROM edge_identity.portal_user_credentials", rt, tx);
                await q.ExecuteScalarAsync();
            });
            Assert.Equal("42501", credEx.SqlState);
            await tx.RollbackAsync();
        }

        // Premature E7 delete blocked (42501 ACL for edge_portal_runtime; trigger verified separately as superuser)
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1);

            PostgresException e7Ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand del = new("DELETE FROM edge_staging.portal_upload_buffers WHERE id = @id", rt, tx);
                del.Parameters.AddWithValue("id", Pg17TestFixture.EdgeUploadA1);
                await del.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", e7Ex.SqlState);
            await tx.RollbackAsync();
        }
        await using (NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync())
        {
            PostgresException e7Trig = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand del = new("DELETE FROM edge_staging.portal_upload_buffers WHERE id = @id", su);
                del.Parameters.AddWithValue("id", Pg17TestFixture.EdgeUploadA1);
                await del.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", e7Trig.SqlState);
            Assert.Contains("AH_E7_DELETE_BLOCKED", e7Trig.MessageText, StringComparison.Ordinal);
        }

        // Premature E8 delete blocked (42501 — no DELETE grant on E8 for edge_portal_runtime)
        await using (NpgsqlTransaction tx = await rt.BeginTransactionAsync())
        {
            await fx.ActivateEdgePortalContextAsync(rt, tx, Pg17TestFixture.WsA, Pg17TestFixture.EdgeCredA1, Pg17TestFixture.CompA1, Pg17TestFixture.EdgeSessionA1);

            PostgresException e8Ex = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand del = new("DELETE FROM edge_staging.edge_audit_event_outbox WHERE id = @id", rt, tx);
                del.Parameters.AddWithValue("id", Pg17TestFixture.EdgeOutboxA1);
                await del.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", e8Ex.SqlState);
            await tx.RollbackAsync();
        }
    }

    [Fact]
    public async Task S_04_Three_nodes_in_single_workspace_strictly_isolated()
    {
        string serialA1 = fx.GetCertSerialHex("node-a1");
        string serialA2 = fx.GetCertSerialHex("node-a2");
        string serialA3 = fx.GetCertSerialHex("node-a3");

        // Primary Node A1 sees ONLY its own row in sync_nodes
        await using (NpgsqlDataSource ds1 = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-a1"))
        await using (NpgsqlConnection conn1 = await ds1.OpenConnectionAsync())
        await using (NpgsqlTransaction tx1 = await conn1.BeginTransactionAsync())
        {
            long epoch = await fx.ActivateSyncAgentContextAsync(
                conn1, tx1, Pg17TestFixture.WsA, Pg17TestFixture.NodeA1, serialA1, Pg17TestFixture.NodeA1Secret, $"s04-a1-{Guid.NewGuid():N}");
            Assert.True(epoch >= 1);

            await using NpgsqlCommand q = new("SELECT id FROM sync_ops.sync_nodes", conn1, tx1);
            Assert.Equal(Pg17TestFixture.NodeA1, (Guid)(await q.ExecuteScalarAsync())!);
            await tx1.RollbackAsync();
        }

        // Standby Node A2 rejected (AH_NODE_NOT_PRIMARY)
        await using (NpgsqlDataSource ds2 = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-a2"))
        await using (NpgsqlConnection conn2 = await ds2.OpenConnectionAsync())
        await using (NpgsqlTransaction tx2 = await conn2.BeginTransactionAsync())
        {
            PostgresException ex2 = await Assert.ThrowsAsync<PostgresException>(async () =>
                await fx.ActivateSyncAgentContextAsync(
                    conn2, tx2, Pg17TestFixture.WsA, Pg17TestFixture.NodeA2, serialA2, Pg17TestFixture.NodeA2Secret, $"s04-a2-{Guid.NewGuid():N}"));
            Assert.Contains("AH_NODE_NOT_PRIMARY", ex2.MessageText, StringComparison.Ordinal);
            await tx2.RollbackAsync();
        }

        // Retired Node A3 rejected (AH_SYNC_NODE_RETIRED_OR_UNKNOWN)
        await using (NpgsqlDataSource ds3 = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-a3"))
        await using (NpgsqlConnection conn3 = await ds3.OpenConnectionAsync())
        await using (NpgsqlTransaction tx3 = await conn3.BeginTransactionAsync())
        {
            PostgresException ex3 = await Assert.ThrowsAsync<PostgresException>(async () =>
                await fx.ActivateSyncAgentContextAsync(
                    conn3, tx3, Pg17TestFixture.WsA, Pg17TestFixture.NodeA3, serialA3, Pg17TestFixture.NodeA3Secret, $"s04-a3-{Guid.NewGuid():N}"));
            Assert.Contains("AH_SYNC_NODE_RETIRED_OR_UNKNOWN", ex3.MessageText, StringComparison.Ordinal);
            await tx3.RollbackAsync();
        }
    }

    [Fact]
    public async Task S_05_Stale_epoch_dml_blocked_on_outbox_and_inbox()
    {
        string serialA1 = fx.GetCertSerialHex("node-a1");
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();
        await using NpgsqlTransaction tx = await conn.BeginTransactionAsync();
        long epoch = await fx.ActivateSyncAgentContextAsync(
            conn, tx, Pg17TestFixture.WsA, Pg17TestFixture.NodeA1, serialA1, Pg17TestFixture.NodeA1Secret, $"s05-{Guid.NewGuid():N}");

        PostgresException outboxEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand ins = new("""
                INSERT INTO sync_ops.sync_outbox_events(id, workspace_id, origin_node_id, primary_epoch, event_type, payload_json)
                VALUES (@id, @ws, @nid, @ep, 'STALE_PROBE', '{}');
                """, conn, tx);
            ins.Parameters.AddWithValue("id", Guid.NewGuid());
            ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            ins.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
            ins.Parameters.AddWithValue("ep", epoch - 1);
            await ins.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", outboxEx.SqlState);
        await tx.RollbackAsync();

        await using NpgsqlTransaction tx2 = await conn.BeginTransactionAsync();
        epoch = await fx.ActivateSyncAgentContextAsync(
            conn, tx2, Pg17TestFixture.WsA, Pg17TestFixture.NodeA1, serialA1, Pg17TestFixture.NodeA1Secret, $"s05b-{Guid.NewGuid():N}");
        PostgresException inboxEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand ins = new("""
                INSERT INTO sync_ops.sync_inbox_receipts(id, workspace_id, node_id, primary_epoch, source_event_id)
                VALUES (@id, @ws, @nid, @ep, @src);
                """, conn, tx2);
            ins.Parameters.AddWithValue("id", Guid.NewGuid());
            ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            ins.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
            ins.Parameters.AddWithValue("ep", epoch - 1);
            ins.Parameters.AddWithValue("src", Guid.NewGuid());
            await ins.ExecuteNonQueryAsync();
        });
        Assert.Equal("42501", inboxEx.SqlState);
        await tx2.RollbackAsync();
    }

    [Fact]
    public async Task S_06_Sync_ingress_definer_isolates_workspace_A_and_B()
    {
        string serialA1 = fx.GetCertSerialHex("node-a1");
        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-a1");
        await using NpgsqlConnection conn = await ds.OpenConnectionAsync();
        await using NpgsqlTransaction tx = await conn.BeginTransactionAsync();
        await fx.ActivateSyncAgentContextAsync(
            conn, tx, Pg17TestFixture.WsA, Pg17TestFixture.NodeA1, serialA1, Pg17TestFixture.NodeA1Secret, $"s06-{Guid.NewGuid():N}");

        await using (NpgsqlCommand q = new("SELECT count(*) FROM sync_ops.sync_outbox_events WHERE workspace_id = @wsB", conn, tx))
        {
            q.Parameters.AddWithValue("wsB", Pg17TestFixture.WsB);
            Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }

        await using (NpgsqlCommand q = new("SELECT count(*) FROM sync_ops.sync_inbox_receipts WHERE workspace_id = @wsB", conn, tx))
        {
            q.Parameters.AddWithValue("wsB", Pg17TestFixture.WsB);
            Assert.Equal(0L, Convert.ToInt64(await q.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }

        await tx.RollbackAsync();
    }

    [Fact]
    public async Task S_07_Phantom_insert_lock_timeout_retry_and_23505_unique_violation()
    {
        string serialA1 = fx.GetCertSerialHex("node-a1");
        Guid sharedSourceEvent = Guid.NewGuid();

        await using NpgsqlDataSource ds = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-a1");
        await using NpgsqlConnection c1 = await ds.OpenConnectionAsync();
        await using NpgsqlConnection c2 = await ds.OpenConnectionAsync();

        await using NpgsqlTransaction tx1 = await c1.BeginTransactionAsync();
        long epoch1 = await fx.ActivateSyncAgentContextAsync(
            c1, tx1, Pg17TestFixture.WsA, Pg17TestFixture.NodeA1, serialA1, Pg17TestFixture.NodeA1Secret, $"s07-1-{Guid.NewGuid():N}");

        await using (NpgsqlCommand ins1 = new("""
            INSERT INTO sync_ops.sync_inbox_receipts(id, workspace_id, node_id, primary_epoch, source_event_id)
            VALUES (@id, @ws, @nid, @ep, @src);
            """, c1, tx1))
        {
            ins1.Parameters.AddWithValue("id", Guid.NewGuid());
            ins1.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            ins1.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
            ins1.Parameters.AddWithValue("ep", epoch1);
            ins1.Parameters.AddWithValue("src", sharedSourceEvent);
            await ins1.ExecuteNonQueryAsync();
        }

        // c2 hits lock_timeout (55P03) while c1 holds uncommitted unique row
        await using (NpgsqlTransaction tx2 = await c2.BeginTransactionAsync())
        {
            await using (NpgsqlCommand lt = new("SET LOCAL lock_timeout = '300ms'", c2, tx2))
            {
                await lt.ExecuteNonQueryAsync();
            }

            long epoch2 = await fx.ActivateSyncAgentContextAsync(
                c2, tx2, Pg17TestFixture.WsA, Pg17TestFixture.NodeA1, serialA1, Pg17TestFixture.NodeA1Secret, $"s07-2-{Guid.NewGuid():N}");

            PostgresException lockEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand ins2 = new("""
                    INSERT INTO sync_ops.sync_inbox_receipts(id, workspace_id, node_id, primary_epoch, source_event_id)
                    VALUES (@id, @ws, @nid, @ep, @src);
                    """, c2, tx2);
                ins2.Parameters.AddWithValue("id", Guid.NewGuid());
                ins2.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                ins2.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
                ins2.Parameters.AddWithValue("ep", epoch2);
                ins2.Parameters.AddWithValue("src", sharedSourceEvent);
                await ins2.ExecuteNonQueryAsync();
            });
            Assert.Equal("55P03", lockEx.SqlState);
            await tx2.RollbackAsync();
        }

        await tx1.CommitAsync();

        // Retry after commit yields deterministic 23505 unique_violation
        await using (NpgsqlTransaction tx3 = await c2.BeginTransactionAsync())
        {
            long epoch3 = await fx.ActivateSyncAgentContextAsync(
                c2, tx3, Pg17TestFixture.WsA, Pg17TestFixture.NodeA1, serialA1, Pg17TestFixture.NodeA1Secret, $"s07-3-{Guid.NewGuid():N}");

            PostgresException dupEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand ins3 = new("""
                    INSERT INTO sync_ops.sync_inbox_receipts(id, workspace_id, node_id, primary_epoch, source_event_id)
                    VALUES (@id, @ws, @nid, @ep, @src);
                    """, c2, tx3);
                ins3.Parameters.AddWithValue("id", Guid.NewGuid());
                ins3.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                ins3.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
                ins3.Parameters.AddWithValue("ep", epoch3);
                ins3.Parameters.AddWithValue("src", sharedSourceEvent);
                await ins3.ExecuteNonQueryAsync();
            });
            Assert.Equal("23505", dupEx.SqlState);
            await tx3.RollbackAsync();
        }
    }

    [Fact]
    public async Task S_08a_Concurrent_sync_and_governance_no_40P01_deadlock()
    {
        Guid eventId = Guid.NewGuid();

        Task tSync = Task.Run(async () =>
        {
            for (int i = 0; i < 4; i++)
            {
                await using NpgsqlConnection rt = await fx.OpenLocalAsync("app_runtime", fx.AppRuntimePw);
                await using NpgsqlTransaction tx = await rt.BeginTransactionAsync();
                DateTimeOffset iat = await fx.GetServerClockAsync(rt, tx);
                string nonce = $"s08a-{i}-{Guid.NewGuid():N}";
                byte[] msg = CanonicalSignerV1.Build("SYS_JOB_PROOF",
                    CanonicalSignerV1.FieldText("SYNC_OUTBOX_DISPATCH"),
                    CanonicalSignerV1.FieldUuid(Pg17TestFixture.WsA),
                    CanonicalSignerV1.FieldUuid(null),
                    CanonicalSignerV1.FieldText("job-sync_outbox_dispatch-v1"),
                    CanonicalSignerV1.FieldText(nonce),
                    CanonicalSignerV1.FieldTimestampUtc(iat),
                    CanonicalSignerV1.FieldInt64(60));
                byte[] mac = CanonicalSignerV1.ComputeHmacSha256(msg, Pg17TestFixture.JobKeyFor("SYNC_OUTBOX_DISPATCH"));
                await using (NpgsqlCommand s = new("SELECT app_security.set_system_job_tx_context('SYNC_OUTBOX_DISPATCH', @ws, NULL, 'job-sync_outbox_dispatch-v1', @n, @iat, 60, @mac)", rt, tx))
                {
                    s.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                    s.Parameters.AddWithValue("n", nonce);
                    s.Parameters.AddWithValue("iat", iat);
                    s.Parameters.AddWithValue("mac", mac);
                    await s.ExecuteNonQueryAsync();
                }
                await using NpgsqlCommand ins = new("""
                    INSERT INTO sync_ops.sync_outbox_events(id, workspace_id, origin_node_id, primary_epoch, event_type, payload_json)
                    VALUES (@id, @ws, @nid, 1, 'CONCURRENT_TEST', '{}');
                    """, rt, tx);
                ins.Parameters.AddWithValue("id", i == 0 ? eventId : Guid.NewGuid());
                ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                ins.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
                await ins.ExecuteNonQueryAsync();
                await tx.CommitAsync();
            }
        });

        Task tGov = Task.Run(async () =>
        {
            for (int i = 0; i < 2; i++)
            {
                await using NpgsqlConnection mig = await fx.OpenLocalAsync("schema_migrator", fx.SchemaMigratorPw);
                await using NpgsqlTransaction tx = await mig.BeginTransactionAsync();
                await using NpgsqlCommand p = new("SELECT sync_ops.promote_primary_node(@ws, @nid)", mig, tx);
                p.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                p.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
                await p.ExecuteScalarAsync();
                await tx.CommitAsync();
            }
        });

        await Task.WhenAll(tSync, tGov);
    }

    [Fact]
    public async Task S_08b_Direct_sync_nodes_mutation_denied_42501_and_lock_protocol_55P03()
    {
        // sync_agent_db cannot call promote_primary_node or UPDATE sync_nodes -> 42501
        await using (NpgsqlDataSource ds = fx.BuildMtlsDataSource(true, "sync_agent_db", fx.SyncAgentPw, "node-a1"))
        await using (NpgsqlConnection conn = await ds.OpenConnectionAsync())
        {
            PostgresException fnEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("SELECT sync_ops.promote_primary_node(@ws, @nid)", conn);
                cmd.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
                cmd.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", fnEx.SqlState);

            PostgresException updEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("UPDATE sync_ops.sync_nodes SET primary_epoch = 999 WHERE id = @nid", conn);
                cmd.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Equal("42501", updEx.SqlState);
        }

        // Direct UPDATE without advisory lock 4301 (even as superuser) triggers 55P03 AH_LOCK_PROTOCOL_VIOLATION
        await using (NpgsqlConnection su = await fx.OpenLocalSuperuserAsync())
        await using (NpgsqlTransaction tx = await su.BeginTransactionAsync())
        {
            PostgresException lockEx = await Assert.ThrowsAsync<PostgresException>(async () =>
            {
                await using NpgsqlCommand cmd = new("UPDATE sync_ops.sync_nodes SET primary_epoch = 777 WHERE id = @nid", su, tx);
                cmd.Parameters.AddWithValue("nid", Pg17TestFixture.NodeA1);
                await cmd.ExecuteNonQueryAsync();
            });
            Assert.Equal("55P03", lockEx.SqlState);
            Assert.Contains("AH_LOCK_PROTOCOL_VIOLATION", lockEx.MessageText, StringComparison.Ordinal);
            await tx.RollbackAsync();
        }
    }
}
