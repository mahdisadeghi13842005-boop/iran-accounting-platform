using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Npgsql;
using Xunit;

namespace AccountantHub.Tests.Integration.Security;

[CollectionDefinition("PG17")]
public sealed class Pg17CollectionDefinition : ICollectionFixture<Pg17TestFixture>
{
}

public sealed class Pg17TestFixture : IAsyncLifetime
{
    public static readonly Guid WsA = Guid.Parse("11111111-1111-1111-1111-111111111111");
    public static readonly Guid WsB = Guid.Parse("22222222-2222-2222-2222-222222222222");
    public static readonly Guid WsSuspended = Guid.Parse("33333333-3333-3333-3333-333333333333");

    public static readonly Guid NodeA1 = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
    public static readonly Guid NodeA2 = Guid.Parse("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");
    public static readonly Guid NodeA3 = Guid.Parse("cccccccc-cccc-cccc-cccc-cccccccccccc");
    public static readonly Guid NodeB1 = Guid.Parse("dddddddd-dddd-dddd-dddd-dddddddddddd");
    public static readonly Guid NodeRevokable = Guid.Parse("eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee");

    public static readonly Guid UserA1 = Guid.Parse("10000000-0000-0000-0000-000000000001");
    public static readonly Guid UserAuditor = Guid.Parse("10000000-0000-0000-0000-000000000002");
    public static readonly Guid UserB1 = Guid.Parse("10000000-0000-0000-0000-000000000003");

    public static readonly Guid RoleAccountant = Guid.Parse("20000000-0000-0000-0000-000000000001");
    public static readonly Guid RoleAuditor = Guid.Parse("20000000-0000-0000-0000-000000000002");
    public static readonly Guid EdgeRoleSystem = Guid.Parse("20000000-0000-0000-0000-000000000099");
    public static readonly Guid EdgeRolePortalA = Guid.Parse("20000000-0000-0000-0000-000000000101");
    public static readonly Guid EdgeRoleAuditA = Guid.Parse("20000000-0000-0000-0000-000000000102");
    public static readonly Guid EdgeRolePortalB = Guid.Parse("20000000-0000-0000-0000-000000000201");
    public static readonly Guid EdgeCredA1 = Guid.Parse("21000000-0000-0000-0000-000000000001");
    public static readonly Guid EdgeCredB1 = Guid.Parse("21000000-0000-0000-0000-000000000002");
    public static readonly Guid EdgeSessionA1 = Guid.Parse("22000000-0000-0000-0000-000000000001");
    public static readonly Guid EdgeSnapA1 = Guid.Parse("23000000-0000-0000-0000-000000000001");
    public static readonly Guid EdgeSourceGrantA1 = Guid.Parse("24000000-0000-0000-0000-000000000001");
    public static readonly Guid EdgeProjA1ReportRun = Guid.Parse("25000000-0000-0000-0000-000000000001");
    public static readonly Guid EdgeSourceReportRunA1 = Guid.Parse("25100000-0000-0000-0000-000000000001");
    public static readonly Guid EdgeProjA1Kpi = Guid.Parse("25000000-0000-0000-0000-000000000002");
    public static readonly Guid EdgeProjB1ReportRun = Guid.Parse("25000000-0000-0000-0000-000000000099");
    public static readonly Guid EdgeUploadA1 = Guid.Parse("77000000-0000-0000-0000-000000000001");
    public static readonly Guid EdgeOutboxA1 = Guid.Parse("88000000-0000-0000-0000-000000000001");

    public static readonly Guid CompA1 = Guid.Parse("30000000-0000-0000-0000-000000000001");
    public static readonly Guid CompA2 = Guid.Parse("30000000-0000-0000-0000-000000000002");
    public static readonly Guid CompB1 = Guid.Parse("30000000-0000-0000-0000-000000000003");
    public static readonly Guid CompSuspended = Guid.Parse("30000000-0000-0000-0000-000000000004");

    public static readonly Guid FyA1_1404 = Guid.Parse("31000000-0000-0000-0000-000000000001");
    public static readonly Guid FyA1_1405 = Guid.Parse("31000000-0000-0000-0000-000000000002");
    public static readonly Guid FpA1_1404_01 = Guid.Parse("32000000-0000-0000-0000-000000000001");
    public static readonly Guid FpA1_1405_01 = Guid.Parse("32000000-0000-0000-0000-000000000002");

    public static readonly Guid AccGroupA1 = Guid.Parse("33000000-0000-0000-0000-000000000001");
    public static readonly Guid AccGroupA2 = Guid.Parse("33000000-0000-0000-0000-000000000002");
    public static readonly Guid AccGroupB1 = Guid.Parse("33000000-0000-0000-0000-000000000003");

    public static readonly Guid AccKolA1 = Guid.Parse("60000000-0000-0000-0000-000000000010");
    public static readonly Guid AccMoeinA1Cash = Guid.Parse("60000000-0000-0000-0000-000000000001");
    public static readonly Guid AccMoeinA1Rev = Guid.Parse("60000000-0000-0000-0000-000000000011");
    public static readonly Guid AccKolA2 = Guid.Parse("60000000-0000-0000-0000-000000000020");
    public static readonly Guid AccMoeinA2 = Guid.Parse("60000000-0000-0000-0000-000000000002");
    public static readonly Guid AccKolB1 = Guid.Parse("60000000-0000-0000-0000-000000000030");
    public static readonly Guid AccMoeinB1 = Guid.Parse("60000000-0000-0000-0000-000000000003");

    public static readonly Guid DimPartyA1 = Guid.Parse("61000000-0000-0000-0000-000000000001");
    public static readonly Guid ApprovalPolicyReopen = Guid.Parse("62000000-0000-0000-0000-000000000001");
    public static readonly Guid ApprovalReqReopen = Guid.Parse("62000000-0000-0000-0000-000000000002");

    public static readonly Guid SessionA1 = Guid.Parse("40000000-0000-0000-0000-000000000001");
    public static readonly Guid SessionRevoked = Guid.Parse("40000000-0000-0000-0000-000000000002");
    public static readonly Guid SessionShortHeadroom = Guid.Parse("40000000-0000-0000-0000-000000000003");
    public static readonly Guid SessionAuditor = Guid.Parse("40000000-0000-0000-0000-000000000004");

    public static readonly byte[] SealKeyV1 = SHA256.HashData("ah-local-seal-v1-secret-material-test-only"u8);
    public static readonly byte[] SourceLockKeyV1 = SHA256.HashData("ah-source-lock-v1-secret-material-test-only"u8);
    public static readonly byte[] IngressKeyV1 = SHA256.HashData("ah-ingress-seal-v1-secret-material-test-only"u8);
    public static readonly byte[] IngressKeyVerifyOnly = SHA256.HashData("ah-ingress-seal-vo-secret-material-test-only"u8);
    public static readonly byte[] IngressKeyRevoked = SHA256.HashData("ah-ingress-seal-rv-secret-material-test-only"u8);
    public static readonly byte[] EdgeSealKeyV1 = SHA256.HashData("ah-edge-seal-v1-secret-material-test-only"u8);
    public static readonly byte[] EdgePromoSealKeyV1 = SHA256.HashData("ah-edge-promo-seal-v1-secret-material-test-only"u8);
    public static readonly byte[] EdgeAssertionKeyV2 = SHA256.HashData("ah-edge-gw-assertion-v2-secret-material-test-only"u8);
    public static readonly byte[] NodeA1Secret = SHA256.HashData("ah-node-a1-secret-material-test-only"u8);
    public static readonly byte[] NodeA2Secret = SHA256.HashData("ah-node-a2-secret-material-test-only"u8);
    public static readonly byte[] NodeA3Secret = SHA256.HashData("ah-node-a3-secret-material-test-only"u8);
    public static readonly byte[] NodeB1Secret = SHA256.HashData("ah-node-b1-secret-material-test-only"u8);
    public static readonly byte[] NodeRevokableSecret = SHA256.HashData("ah-node-rev-secret-material-test-only"u8);

    public static readonly string[] JobTypes =
    [
        "SYNC_OUTBOX_DISPATCH",
        "SYNC_INBOX_APPLY",
        "BACKUP_ORCHESTRATION",
        "AUDIT_ANCHOR_EXPORT",
        "SESSION_CLEANUP",
        "RETENTION_PURGE"
    ];

    public string RepoRoot { get; }
    public string LocalHost { get; }
    public int LocalPort { get; }
    public string LocalDbName { get; }
    public string EdgeHost { get; }
    public int EdgePort { get; }
    public string EdgeDbName { get; }
    public string MtlsDir { get; }
    public string SuperuserPw { get; }
    public string SchemaMigratorPw { get; }
    public string AppRuntimePw { get; }
    public string SyncAgentPw { get; }
    public string BackupDbPw { get; }
    public string EdgeSchemaMigratorPw { get; }
    public string EdgePortalRuntimePw { get; }
    public string EdgeSyncIngestorPw { get; }
    public string EdgeBackupDbPw { get; }

    public RSA PromoRsa { get; } = RSA.Create(3072);
    public byte[] PromoSpkiDer { get; }
    public string PromoModulusHex { get; }

    public Pg17TestFixture()
    {
        RepoRoot = FindRepoRoot();
        LocalHost = GetEnvOrDefault("AH_PG_LOCAL_HOST", "127.0.0.1");
        LocalPort = int.Parse(GetEnvOrDefault("AH_PG_LOCAL_PORT", "55432"), System.Globalization.CultureInfo.InvariantCulture);
        LocalDbName = GetEnvOrDefault("AH_PG_LOCAL_DB", "local_core_db");
        EdgeHost = GetEnvOrDefault("AH_PG_EDGE_HOST", "127.0.0.1");
        EdgePort = int.Parse(GetEnvOrDefault("AH_PG_EDGE_PORT", "55433"), System.Globalization.CultureInfo.InvariantCulture);
        EdgeDbName = GetEnvOrDefault("AH_PG_EDGE_DB", "cloud_edge_db");
        MtlsDir = RequireEnv("AH_MTLS_DIR");

        SuperuserPw = RequireEnv("AH_PG_SUPERUSER_PW");
        SchemaMigratorPw = RequireEnv("AH_PG_PW_SCHEMA_MIGRATOR");
        AppRuntimePw = RequireEnv("AH_PG_PW_APP_RUNTIME");
        SyncAgentPw = RequireEnv("AH_PG_PW_SYNC_AGENT_DB");
        BackupDbPw = RequireEnv("AH_PG_PW_BACKUP_DB");
        EdgeSchemaMigratorPw = RequireEnv("AH_PG_PW_EDGE_SCHEMA_MIGRATOR");
        EdgePortalRuntimePw = RequireEnv("AH_PG_PW_EDGE_PORTAL_RUNTIME");
        EdgeSyncIngestorPw = RequireEnv("AH_PG_PW_EDGE_SYNC_INGESTOR");
        EdgeBackupDbPw = RequireEnv("AH_PG_PW_EDGE_BACKUP_DB");

        PromoSpkiDer = PromoRsa.ExportSubjectPublicKeyInfo();
        RSAParameters p = PromoRsa.ExportParameters(false);
        PromoModulusHex = Convert.ToHexStringLower(p.Modulus!);
    }

    public static byte[] JobKeyFor(string jobType) =>
        SHA256.HashData(System.Text.Encoding.UTF8.GetBytes($"ah-sysjob-key-{jobType}-test-only"));

    public static string EncodeBase64UrlUuid(Guid id) =>
        Convert.ToBase64String(id.ToByteArray(bigEndian: true))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    public static string BuildOptionACn(Guid workspaceId, Guid nodeId) =>
        $"ah-sn:{EncodeBase64UrlUuid(workspaceId)}:{EncodeBase64UrlUuid(nodeId)}";

    public string GetCertSerialHex(string certName)
    {
        using X509Certificate2 cert = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(MtlsDir, $"{certName}.crt"));
        return cert.SerialNumber.ToUpperInvariant();
    }

    public async Task InitializeAsync()
    {
        await SeedLocalCoreAsync();
        await SeedCloudEdgeAsync();
    }

    public Task DisposeAsync()
    {
        PromoRsa.Dispose();
        return Task.CompletedTask;
    }

    public string BuildConnStr(bool isLocal, string username, string password, SslMode sslMode = SslMode.Disable, bool pooling = false, int? commandTimeout = 30)
    {
        NpgsqlConnectionStringBuilder sb = new()
        {
            Host = isLocal ? LocalHost : EdgeHost,
            Port = isLocal ? LocalPort : EdgePort,
            Database = isLocal ? LocalDbName : EdgeDbName,
            Username = username,
            Password = password,
            SslMode = sslMode,
            Pooling = pooling,
            CommandTimeout = commandTimeout ?? 30,
            IncludeErrorDetail = true
        };
        return sb.ConnectionString;
    }

    public NpgsqlDataSource BuildMtlsDataSource(bool isLocal, string username, string password, string clientCertName)
    {
        string caChainPath = Path.Combine(MtlsDir, "ca-chain.crt");
        string certPath = Path.Combine(MtlsDir, $"{clientCertName}.crt");
        string keyPath = Path.Combine(MtlsDir, $"{clientCertName}.key");

        NpgsqlConnectionStringBuilder sb = new()
        {
            Host = isLocal ? LocalHost : EdgeHost,
            Port = isLocal ? LocalPort : EdgePort,
            Database = isLocal ? LocalDbName : EdgeDbName,
            Username = username,
            Password = password,
            SslMode = SslMode.VerifyFull,
            RootCertificate = caChainPath,
            Pooling = false,
            CommandTimeout = 30,
            IncludeErrorDetail = true
        };

        NpgsqlDataSourceBuilder dsb = new(sb.ConnectionString);
        X509Certificate2 clientCert = X509Certificate2.CreateFromPemFile(certPath, keyPath);
        string interCaPath = Path.Combine(MtlsDir, "inter-ca.crt");

        dsb.UseSslClientAuthenticationOptionsCallback(options =>
        {
            if (clientCertName != "client-self-signed" && File.Exists(interCaPath))
            {
                X509Certificate2 interCa = X509CertificateLoader.LoadCertificateFromFile(interCaPath);
                options.ClientCertificateContext = SslStreamCertificateContext.Create(
                    clientCert,
                    new X509Certificate2Collection(interCa),
                    offline: true);
            }
            else
            {
                options.ClientCertificates = new X509Certificate2Collection(clientCert);
            }
        });

        return dsb.Build();
    }

    public async Task<NpgsqlConnection> OpenLocalSuperuserAsync()
    {
        NpgsqlConnection c = new(BuildConnStr(true, "postgres", SuperuserPw));
        await c.OpenAsync();
        return c;
    }

    public async Task<NpgsqlConnection> OpenEdgeSuperuserAsync()
    {
        NpgsqlConnection c = new(BuildConnStr(false, "postgres", SuperuserPw));
        await c.OpenAsync();
        return c;
    }

    public async Task<NpgsqlConnection> OpenLocalAsync(string username, string password, SslMode sslMode = SslMode.Disable, bool pooling = false)
    {
        NpgsqlConnection c = new(BuildConnStr(true, username, password, sslMode, pooling));
        await c.OpenAsync();
        return c;
    }

    public async Task<NpgsqlConnection> OpenEdgeAsync(string username, string password, SslMode sslMode = SslMode.Disable, bool pooling = false)
    {
        NpgsqlConnection c = new(BuildConnStr(false, username, password, sslMode, pooling));
        await c.OpenAsync();
        return c;
    }

    public async Task<DateTimeOffset> GetServerClockAsync(NpgsqlConnection conn, NpgsqlTransaction? tx = null)
    {
        await using NpgsqlCommand cmd = new("SELECT pg_catalog.clock_timestamp()", conn, tx);
        object? val = await cmd.ExecuteScalarAsync();
        return val is DateTimeOffset dto ? dto : new DateTimeOffset(DateTime.SpecifyKind((DateTime)val!, DateTimeKind.Utc));
    }

    public async Task ActivateLocalUserContextAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        Guid workspaceId,
        Guid userId,
        Guid sessionId,
        Guid? companyId,
        string roleCode = "ACCOUNTANT",
        bool isAuditor = false,
        int ttlSeconds = 60,
        DateTimeOffset? issuedAtOverride = null)
    {
        DateTimeOffset iat = issuedAtOverride ?? await GetServerClockAsync(conn, tx);
        await using NpgsqlCommand cmd = new(
            "SELECT app_security.set_tx_context(@ws, @uid, @sid, @cid, @role, 'seal-v1', @iat, @ttl, @aud)", conn, tx);
        cmd.Parameters.AddWithValue("ws", workspaceId);
        cmd.Parameters.AddWithValue("uid", userId);
        cmd.Parameters.AddWithValue("sid", sessionId);
        cmd.Parameters.AddWithValue("cid", (object?)companyId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("role", roleCode);
        cmd.Parameters.AddWithValue("iat", iat);
        cmd.Parameters.AddWithValue("ttl", ttlSeconds);
        cmd.Parameters.AddWithValue("aud", isAuditor);
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task<long> ActivateSyncAgentContextAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        Guid workspaceId,
        Guid nodeId,
        string certSerial,
        byte[] nodeSecret,
        string nonceId,
        int ttlSeconds = 60,
        string ingressKeyId = "ingress-v1",
        DateTimeOffset? issuedAtOverride = null,
        byte[]? proofMacOverride = null)
    {
        DateTimeOffset iat = issuedAtOverride ?? await GetServerClockAsync(conn, tx);
        string normSerial = CanonicalSignerV1.NormalizeCertSerial(certSerial);
        byte[] msg = CanonicalSignerV1.Build(
            "SYNC_NODE_PROOF",
            CanonicalSignerV1.FieldUuid(workspaceId),
            CanonicalSignerV1.FieldUuid(nodeId),
            CanonicalSignerV1.FieldText(normSerial),
            CanonicalSignerV1.FieldText(nonceId),
            CanonicalSignerV1.FieldTimestampUtc(iat),
            CanonicalSignerV1.FieldInt64(ttlSeconds));
        byte[] mac = proofMacOverride ?? CanonicalSignerV1.ComputeHmacSha256(msg, nodeSecret);

        await using NpgsqlCommand cmd = new(
            "SELECT sync_ops.set_sync_agent_tx_context(@nonce, @iat, @ttl, @mac, @serial, @ikey)", conn, tx);
        cmd.Parameters.AddWithValue("nonce", nonceId);
        cmd.Parameters.AddWithValue("iat", iat);
        cmd.Parameters.AddWithValue("ttl", ttlSeconds);
        cmd.Parameters.AddWithValue("mac", mac);
        cmd.Parameters.AddWithValue("serial", certSerial);
        cmd.Parameters.AddWithValue("ikey", ingressKeyId);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }

    public byte[] SignPromotionEvent(Guid eventId, Guid workspaceId, Guid targetNodeId, long targetEpoch, string pubkeyId, DateTimeOffset issuedAt)
    {
        byte[] msg = CanonicalSignerV1.Build(
            "EDGE_PROMOTION_EVENT",
            CanonicalSignerV1.FieldUuid(eventId),
            CanonicalSignerV1.FieldUuid(workspaceId),
            CanonicalSignerV1.FieldUuid(targetNodeId),
            CanonicalSignerV1.FieldInt64(targetEpoch),
            CanonicalSignerV1.FieldTimestampUtc(issuedAt),
            CanonicalSignerV1.FieldText(pubkeyId));
        return PromoRsa.SignData(msg, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    }

    private async Task SeedLocalCoreAsync()
    {
        await using NpgsqlConnection conn = await OpenLocalSuperuserAsync();
        await using NpgsqlCommand check = new("SELECT count(*) FROM core.workspaces WHERE id = @id", conn);
        check.Parameters.AddWithValue("id", WsA);
        if (Convert.ToInt64(await check.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture) > 0)
        {
            return;
        }

        string serialA1 = GetCertSerialHex("node-a1");
        string serialA2 = GetCertSerialHex("node-a2");
        string serialA3 = GetCertSerialHex("node-a3");
        string serialB1 = GetCertSerialHex("node-b1");
        string serialRev = GetCertSerialHex("node-revokable");

        await using NpgsqlTransaction tx = await conn.BeginTransactionAsync();
        await ExecAsync(conn, tx, """
            INSERT INTO core.currencies(iso_code, title_fa, decimal_places, is_active) VALUES
            ('IRR', 'ریال ایران', 0, true),
            ('USD', 'دلار آمریکا', 2, true),
            ('EUR', 'یورو', 2, true);
            """);

        await ExecAsync(conn, tx, """
            INSERT INTO core.workspaces(id, name, status, active_primary_node_id, active_primary_epoch) VALUES
            (@wsA, 'Workspace A', 'ACTIVE', @nA1, 1),
            (@wsB, 'Workspace B', 'ACTIVE', @nB1, 1),
            (@wsSusp, 'Workspace Suspended', 'SUSPENDED', NULL, 0);
            """,
            ("wsA", WsA), ("wsB", WsB), ("wsSusp", WsSuspended), ("nA1", NodeA1), ("nB1", NodeB1));

        await ExecAsync(conn, tx, """
            INSERT INTO core.roles(id, workspace_id, code, display_name, is_system) VALUES
            (@rAcc, @wsA, 'ACCOUNTANT', 'حسابدار', true),
            (@rAud, @wsA, 'AUDITOR', 'حسابرس', true);
            """,
            ("rAcc", RoleAccountant), ("rAud", RoleAuditor), ("wsA", WsA));

        await ExecAsync(conn, tx, """
            INSERT INTO core.users(id, workspace_id, username, display_name, status) VALUES
            (@uA1, @wsA, 'acc_a1', 'کاربر اصلی', 'ACTIVE'),
            (@uAud, @wsA, 'aud_a1', 'حسابرس مستقل', 'ACTIVE'),
            (@uB1, @wsB, 'acc_b1', 'کاربر بی', 'ACTIVE');
            """,
            ("uA1", UserA1), ("uAud", UserAuditor), ("uB1", UserB1), ("wsA", WsA), ("wsB", WsB));

        await ExecAsync(conn, tx, """
            INSERT INTO core.workspace_memberships(id, workspace_id, user_id, role_id, is_active) VALUES
            ('45000000-0000-0000-0000-000000000001', @wsA, @uA1, @rAcc, true),
            ('45000000-0000-0000-0000-000000000002', @wsA, @uAud, @rAud, true),
            ('45000000-0000-0000-0000-000000000003', @wsB, @uB1, @rAcc, true);
            """,
            ("wsA", WsA), ("wsB", WsB), ("uA1", UserA1), ("uAud", UserAuditor), ("uB1", UserB1),
            ("rAcc", RoleAccountant), ("rAud", RoleAuditor));

        await ExecAsync(conn, tx, """
            INSERT INTO core.user_sessions(id, workspace_id, user_id, status, expires_at) VALUES
            (@sA1, @wsA, @uA1, 'ACTIVE', clock_timestamp() + interval '1 hour'),
            (@sRev, @wsA, @uA1, 'REVOKED', clock_timestamp() + interval '1 hour'),
            (@sShort, @wsA, @uA1, 'ACTIVE', clock_timestamp() + interval '10 seconds'),
            (@sAud, @wsA, @uAud, 'ACTIVE', clock_timestamp() + interval '1 hour');
            """,
            ("sA1", SessionA1), ("sRev", SessionRevoked), ("sShort", SessionShortHeadroom), ("sAud", SessionAuditor),
            ("wsA", WsA), ("uA1", UserA1), ("uAud", UserAuditor));

        await ExecAsync(conn, tx, """
            INSERT INTO core.companies(id, workspace_id, code, title, status, base_currency_code) VALUES
            (@cA1, @wsA, 'C-A1', 'شرکت الف ۱', 'ACTIVE', 'IRR'),
            (@cA2, @wsA, 'C-A2', 'شرکت الف ۲', 'ACTIVE', 'IRR'),
            (@cB1, @wsB, 'C-B1', 'شرکت ب ۱', 'ACTIVE', 'IRR'),
            (@cSusp, @wsA, 'C-SUSP', 'شرکت معلق', 'SUSPENDED', 'IRR');
            """,
            ("cA1", CompA1), ("cA2", CompA2), ("cB1", CompB1), ("cSusp", CompSuspended),
            ("wsA", WsA), ("wsB", WsB));

        await ExecAsync(conn, tx, """
            INSERT INTO core.company_memberships(id, workspace_id, company_id, user_id, role_id, is_active) VALUES
            ('50000000-0000-0000-0000-000000000001', @wsA, @cA1, @uA1, @rAcc, true);
            INSERT INTO core.audit_access_grants(id, workspace_id, company_id, auditor_user_id, expires_at, is_revoked) VALUES
            ('50000000-0000-0000-0000-000000000002', @wsA, @cA1, @uAud, clock_timestamp() + interval '1 hour', false);
            INSERT INTO core.fiscal_years(id, workspace_id, company_id, code, title, start_date, end_date, status) VALUES
            (@fy1, @wsA, @cA1, 'FY1404', 'سال مالی ۱۴۰۴', '2025-03-21', '2026-03-20', 'OPEN'),
            (@fy2, @wsA, @cA1, 'FY1405', 'سال مالی ۱۴۰۵', '2026-03-21', '2027-03-20', 'OPEN');
            INSERT INTO core.fiscal_periods(id, workspace_id, company_id, fiscal_year_id, period_no, title, start_date, end_date, is_closed) VALUES
            (@fp1, @wsA, @cA1, @fy1, 1, 'دوره ۱ - ۱۴۰۴', '2025-03-21', '2026-03-20', false),
            (@fp2, @wsA, @cA1, @fy2, 1, 'دوره ۱ - ۱۴۰۵', '2026-03-21', '2027-03-20', false);
            INSERT INTO core.account_groups(id, workspace_id, company_id, code, title, group_nature, normal_balance) VALUES
            (@agA1, @wsA, @cA1, '1', 'دارایی‌های جاری', 'ASSET', 'DEBIT'),
            (@agA2, @wsA, @cA2, '1', 'دارایی‌های جاری', 'ASSET', 'DEBIT'),
            (@agB1, @wsB, @cB1, '1', 'دارایی‌های جاری', 'ASSET', 'DEBIT');
            INSERT INTO core.accounts(id, workspace_id, company_id, account_group_id, parent_account_id, code, title, level_no, is_postable, normal_balance, balance_amount) VALUES
            (@kolA1, @wsA, @cA1, @agA1, NULL, '11', 'وجوه نقد (کل)', 2, false, 'DEBIT', 0.0000),
            (@moeinA1, @wsA, @cA1, @agA1, @kolA1, '1101', 'صندوق الف ۱', 3, true, 'DEBIT', 1250000.0000),
            (@revA1, @wsA, @cA1, @agA1, @kolA1, '1102', 'درآمد عملیاتی الف ۱', 3, true, 'CREDIT', 0.0000),
            (@kolA2, @wsA, @cA2, @agA2, NULL, '11', 'وجوه نقد (کل)', 2, false, 'DEBIT', 0.0000),
            (@moeinA2, @wsA, @cA2, @agA2, @kolA2, '1101', 'صندوق الف ۲', 3, true, 'DEBIT', 250000.0000),
            (@kolB1, @wsB, @cB1, @agB1, NULL, '11', 'وجوه نقد (کل)', 2, false, 'DEBIT', 0.0000),
            (@moeinB1, @wsB, @cB1, @agB1, @kolB1, '1101', 'صندوق ب ۱', 3, true, 'DEBIT', 999999.0000);
            INSERT INTO core.analytical_dimensions(id, workspace_id, company_id, dimension_type, code, title) VALUES
            (@dimP1, @wsA, @cA1, 'PARTY', 'P-001', 'مشتری نمونه الف');
            INSERT INTO core.parties(id, workspace_id, company_id, party_kind, legal_name, is_customer) VALUES
            (@dimP1, @wsA, @cA1, 'LEGAL', 'شرکت مشتری نمونه', true);
            INSERT INTO core.approval_policies(id, workspace_id, company_id, policy_code, target_entity) VALUES
            (@apReopen, @wsA, @cA1, 'REOPEN-CLOSING', 'CLOSING_REOPEN');
            INSERT INTO core.approval_requests(id, workspace_id, company_id, policy_id, target_entity, target_entity_id, requested_by_user_id, approved_by_user_id, status) VALUES
            (@arReopen, @wsA, @cA1, @apReopen, 'CLOSING_REOPEN', @fy1, @uA1, @uAud, 'APPROVED');
            """,
            ("wsA", WsA), ("wsB", WsB), ("cA1", CompA1), ("cA2", CompA2), ("cB1", CompB1),
            ("uA1", UserA1), ("uAud", UserAuditor), ("rAcc", RoleAccountant),
            ("fy1", FyA1_1404), ("fy2", FyA1_1405), ("fp1", FpA1_1404_01), ("fp2", FpA1_1405_01),
            ("agA1", AccGroupA1), ("agA2", AccGroupA2), ("agB1", AccGroupB1),
            ("kolA1", AccKolA1), ("moeinA1", AccMoeinA1Cash), ("revA1", AccMoeinA1Rev),
            ("kolA2", AccKolA2), ("moeinA2", AccMoeinA2),
            ("kolB1", AccKolB1), ("moeinB1", AccMoeinB1),
            ("dimP1", DimPartyA1), ("apReopen", ApprovalPolicyReopen), ("arReopen", ApprovalReqReopen));

        await ExecAsync(conn, tx, """
            INSERT INTO core._internal_tx_seal_keys(key_id, key_domain, key_secret, status) VALUES
            ('seal-v1', 'APP_TX_SEAL', @sk, 'ACTIVE'),
            ('source-lock-v1', 'TX_SEAL_SOURCE_LOCK', @slk, 'ACTIVE');
            """, ("sk", SealKeyV1), ("slk", SourceLockKeyV1));

        foreach (string jt in JobTypes)
        {
            await ExecAsync(conn, tx, """
                INSERT INTO core._internal_system_job_keys(key_id, allowed_job_type, key_secret, status)
                VALUES (@kid, @jt, @sec, 'ACTIVE');
                """, ("kid", $"job-{jt.ToLowerInvariant()}-v1"), ("jt", jt), ("sec", JobKeyFor(jt)));
        }

        await ExecAsync(conn, tx, """
            INSERT INTO core._internal_system_job_keys(key_id, allowed_job_type, key_secret, status)
            VALUES ('job-revoked-v1', 'SYNC_OUTBOX_DISPATCH', @sec, 'REVOKED');
            """, ("sec", JobKeyFor("REVOKED")));

        await ExecAsync(conn, tx, """
            INSERT INTO sync_ops._internal_ingress_seal_keys(key_id, key_secret, status) VALUES
            ('ingress-v1', @ik1, 'ACTIVE'),
            ('ingress-vo', @ik2, 'VERIFY_ONLY'),
            ('ingress-rv', @ik3, 'REVOKED');
            """, ("ik1", IngressKeyV1), ("ik2", IngressKeyVerifyOnly), ("ik3", IngressKeyRevoked));

        await ExecAsync(conn, tx, "SELECT pg_advisory_xact_lock(4301, app_security.workspace_lock_key(@wsA))", ("wsA", WsA));
        await ExecAsync(conn, tx, "SELECT pg_advisory_xact_lock(4301, app_security.workspace_lock_key(@wsB))", ("wsB", WsB));
        await ExecAsync(conn, tx, """
            INSERT INTO sync_ops.sync_nodes(id, workspace_id, node_code, cert_serial, status, primary_epoch) VALUES
            (@nA1, @wsA, 'NODE-A1', @sA1, 'PRIMARY', 1),
            (@nA2, @wsA, 'NODE-A2', @sA2, 'STANDBY', 1),
            (@nA3, @wsA, 'NODE-A3', @sA3, 'RETIRED', 0),
            (@nRev, @wsA, 'NODE-REV', @sRev, 'STANDBY', 0),
            (@nB1, @wsB, 'NODE-B1', @sB1, 'PRIMARY', 1);
            INSERT INTO sync_ops._internal_node_secrets(node_id, workspace_id, hmac_secret, status) VALUES
            (@nA1, @wsA, @secA1, 'ACTIVE'),
            (@nA2, @wsA, @secA2, 'ACTIVE'),
            (@nA3, @wsA, @secA3, 'ACTIVE'),
            (@nRev, @wsA, @secRev, 'ACTIVE'),
            (@nB1, @wsB, @secB1, 'ACTIVE');
            INSERT INTO sync_ops.sync_outbox_events(id, workspace_id, origin_node_id, primary_epoch, event_type, payload_json) VALUES
            ('70000000-0000-0000-0000-000000000001', @wsA, @nA1, 1, 'LEDGER_POSTED', '{"epoch":1}'),
            ('70000000-0000-0000-0000-000000000002', @wsB, @nB1, 1, 'LEDGER_POSTED', '{"ws":"B"}');
            INSERT INTO sync_ops.sync_inbox_receipts(id, workspace_id, node_id, primary_epoch, source_event_id, receipt_status) VALUES
            ('80000000-0000-0000-0000-000000000001', @wsA, @nA1, 1, '90000000-0000-0000-0000-000000000001', 'RECEIVED'),
            ('80000000-0000-0000-0000-000000000002', @wsB, @nB1, 1, '90000000-0000-0000-0000-000000000002', 'RECEIVED');
            """,
            ("nA1", NodeA1), ("nA2", NodeA2), ("nA3", NodeA3), ("nRev", NodeRevokable), ("nB1", NodeB1),
            ("wsA", WsA), ("wsB", WsB),
            ("sA1", serialA1), ("sA2", serialA2), ("sA3", serialA3), ("sRev", serialRev), ("sB1", serialB1),
            ("secA1", NodeA1Secret), ("secA2", NodeA2Secret), ("secA3", NodeA3Secret), ("secRev", NodeRevokableSecret), ("secB1", NodeB1Secret));

        await tx.CommitAsync();
    }

    public async Task ActivateEdgePortalContextAsync(
        NpgsqlConnection conn,
        NpgsqlTransaction tx,
        Guid workspaceId,
        Guid userCredentialId,
        Guid companyId,
        Guid sessionId,
        string actorScope = "COMPANY_PORTAL",
        int ttlSeconds = 60,
        DateTimeOffset? issuedAtOverride = null)
    {
        DateTimeOffset iat = issuedAtOverride ?? await GetServerClockAsync(conn, tx);
        await using NpgsqlCommand cmd = new(
            "SELECT edge_security.set_edge_portal_tx_context(@ws, @uid, @cid, @sid, @scope, 'edge-seal-v1', @iat, @ttl)", conn, tx);
        cmd.Parameters.AddWithValue("ws", workspaceId);
        cmd.Parameters.AddWithValue("uid", userCredentialId);
        cmd.Parameters.AddWithValue("cid", companyId);
        cmd.Parameters.AddWithValue("sid", sessionId);
        cmd.Parameters.AddWithValue("scope", actorScope);
        cmd.Parameters.AddWithValue("iat", iat);
        cmd.Parameters.AddWithValue("ttl", ttlSeconds);
        await cmd.ExecuteNonQueryAsync();
    }

    public static byte[] ComputeGatewayAssertionV2Mac(
        Guid workspaceId,
        string normalizedEmailUtf8,
        string nonceId,
        DateTimeOffset issuedAt,
        DateTimeOffset expiresAt,
        string keyId = "edge-gw-assert-v2")
    {
        byte[] emailSha = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(normalizedEmailUtf8));
        byte[] msg = CanonicalSignerV1.Build(
            "EDGE_INGRESS_PROOF",
            CanonicalSignerV1.FieldText("GATEWAY_WS_ASSERTION_V2"),
            CanonicalSignerV1.FieldUuid(workspaceId),
            CanonicalSignerV1.FieldBytes(emailSha),
            CanonicalSignerV1.FieldText(nonceId),
            CanonicalSignerV1.FieldTimestampUtc(issuedAt),
            CanonicalSignerV1.FieldTimestampUtc(expiresAt),
            CanonicalSignerV1.FieldText(keyId));
        return CanonicalSignerV1.ComputeHmacSha256(msg, EdgeAssertionKeyV2);
    }

    private async Task SeedCloudEdgeAsync()
    {
        await using NpgsqlConnection conn = await OpenEdgeSuperuserAsync();
        await using NpgsqlCommand check = new("SELECT count(*) FROM edge_identity.edge_sync_epoch_state WHERE workspace_id = @id", conn);
        check.Parameters.AddWithValue("id", WsA);
        if (Convert.ToInt64(await check.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture) > 0)
        {
            return;
        }

        await using NpgsqlTransaction tx = await conn.BeginTransactionAsync();
        await ExecAsync(conn, tx, """
            INSERT INTO edge_identity.edge_sync_epoch_state(workspace_id, active_primary_node_id, active_primary_epoch, workspace_status) VALUES
            (@wsA, @nA1, 1, 'ACTIVE'),
            (@wsB, @nB1, 1, 'ACTIVE');
            INSERT INTO edge_identity.portal_roles(id, workspace_id, role_code, display_name_fa, actor_scope, allowed_permissions, role_version, is_system) VALUES
            (@rSys, @wsA, 'SYSTEM_PORTAL_ADMIN', 'نقش سیستمی', 'COMPANY_PORTAL', ARRAY['projection.view','projection.export_pdf','projection.export_excel','document.download','upload.create','upload.view_own'], 1, true),
            (@rPortalA, @wsA, 'PORTAL_USER', 'کاربر شرکت', 'COMPANY_PORTAL', ARRAY['projection.view','projection.export_pdf','upload.create','upload.view_own'], 1, false),
            (@rAuditA, @wsA, 'EXTERNAL_AUDITOR', 'حسابرس مستقل', 'EXTERNAL_AUDIT', ARRAY['projection.view','audit.view_granted_fy'], 1, false),
            (@rPortalB, @wsB, 'PORTAL_USER', 'کاربر ب', 'COMPANY_PORTAL', ARRAY['projection.view','upload.create'], 1, false);
            INSERT INTO edge_identity.portal_user_credentials(id, workspace_id, local_user_id, email_normalized, password_hash, mfa_enabled, role_id, account_status, authz_version, display_name_fa) VALUES
            (@credA1, @wsA, @uA1, 'a1@example.ir', 'argon2id$valid-hash-a1', false, @rPortalA, 'ACTIVE', 1, 'کاربر پورتال الف'),
            (@credB1, @wsB, @uB1, 'b1@example.ir', 'argon2id$valid-hash-b1', false, @rPortalB, 'ACTIVE', 1, 'کاربر پورتال ب');
            INSERT INTO edge_identity.portal_sessions(id, workspace_id, user_credential_id, company_id, role_id, actor_scope, issued_user_authz_version, token_sha256, status, expires_at) VALUES
            (@sessA1, @wsA, @credA1, @cA1, @rPortalA, 'COMPANY_PORTAL', 1, @tokHash, 'ACTIVE', clock_timestamp() + interval '4 hours');
            INSERT INTO edge_identity.edge_authorization_snapshots(id, workspace_id, user_credential_id, company_id, actor_scope, expected_role_id, expected_role_version, expected_user_authz_version, source_grant_id, allowed_fiscal_year_ids, effective_permissions, source_epoch, is_active) VALUES
            (@snapA1, @wsA, @credA1, @cA1, 'COMPANY_PORTAL', @rPortalA, 1, 1, @grantA1, ARRAY[@fy1], ARRAY['projection.view','projection.export_pdf','upload.create','upload.view_own'], 1, true);
            INSERT INTO edge_identity._internal_edge_seal_keys(key_id, key_domain, key_secret, status) VALUES
            ('edge-seal-v1', 'EDGE_TX_SEAL', @ek, 'ACTIVE'),
            ('edge-promo-seal-v1', 'EDGE_PROMOTION_SEAL', @epk, 'ACTIVE'),
            ('edge-gw-assert-v2', 'GATEWAY_WS_ASSERTION_V2', @egw, 'ACTIVE');
            INSERT INTO edge_identity._internal_edge_promotion_pubkeys(key_id, workspace_id, spki_der, modulus_n_hex, exponent_e, status) VALUES
            ('promo-rsa3072-v1', @wsA, @spki, @modHex, 65537, 'ACTIVE');
            INSERT INTO edge_projection.read_only_projection_snapshots(id, workspace_id, company_id, fiscal_year_id, projection_type, report_code, source_report_run_id, title_fa, payload_json, content_sha256, source_epoch) VALUES
            (@projRr, @wsA, @cA1, @fy1, 'REPORT_RUN_SNAPSHOT', 'TRIAL_BALANCE', @srcRr, 'تراز آزمایشی الف', '{"total":100}'::jsonb, @hash, 1),
            (@projKpi, @wsA, @cA1, @fy1, 'KPI_SUMMARY', NULL, NULL, 'شاخص کلیدی الف', '{"kpi":42}'::jsonb, @hash, 1),
            (@projB, @wsB, @cB1, @fy1, 'REPORT_RUN_SNAPSHOT', 'TRIAL_BALANCE', '25100000-0000-0000-0000-000000000099', 'تراز ب', '{"total":999}'::jsonb, @hash, 1);
            INSERT INTO edge_staging.portal_upload_buffers(id, workspace_id, company_id, uploaded_by_user_id, document_name, mime_type, byte_size, content_sha256, storage_object_key, upload_category, idempotency_key, sync_status) VALUES
            (@upA1, @wsA, @cA1, @credA1, 'invoice.pdf', 'application/pdf', 2048, @hash, 'wsA/invoice.pdf', 'INVOICE', 'idem-seed-a1', 'PENDING_SYNC');
            """,
            ("wsA", WsA), ("wsB", WsB), ("nA1", NodeA1), ("nB1", NodeB1),
            ("uA1", UserA1), ("uB1", UserB1), ("cA1", CompA1), ("cB1", CompB1), ("fy1", FyA1_1404),
            ("rSys", EdgeRoleSystem), ("rPortalA", EdgeRolePortalA), ("rAuditA", EdgeRoleAuditA), ("rPortalB", EdgeRolePortalB),
            ("credA1", EdgeCredA1), ("credB1", EdgeCredB1), ("sessA1", EdgeSessionA1),
            ("snapA1", EdgeSnapA1), ("grantA1", EdgeSourceGrantA1),
            ("tokHash", SHA256.HashData("edge-session-a1-token"u8)),
            ("ek", EdgeSealKeyV1), ("epk", EdgePromoSealKeyV1), ("egw", EdgeAssertionKeyV2),
            ("spki", PromoSpkiDer), ("modHex", PromoModulusHex),
            ("projRr", EdgeProjA1ReportRun), ("srcRr", EdgeSourceReportRunA1), ("projKpi", EdgeProjA1Kpi), ("projB", EdgeProjB1ReportRun),
            ("upA1", EdgeUploadA1),
            ("hash", SHA256.HashData("invoice"u8)));

        await tx.CommitAsync();

        // Seed E8 strictly via official edge_portal_runtime + valid TX_SEAL_EDGE_PORTAL + record_portal_view_audit (ZERO postgres bypass!)
        await using (NpgsqlConnection rt = await OpenEdgeAsync("edge_portal_runtime", EdgePortalRuntimePw))
        await using (NpgsqlTransaction rtx = await rt.BeginTransactionAsync())
        {
            await ActivateEdgePortalContextAsync(rt, rtx, WsA, EdgeCredA1, CompA1, EdgeSessionA1);
            await using NpgsqlCommand aud = new("SELECT edge_staging.record_portal_view_audit('PROJECTION_SNAPSHOT', @id, 'SEED_VIEW')", rt, rtx);
            aud.Parameters.AddWithValue("id", EdgeProjA1Kpi);
            await aud.ExecuteNonQueryAsync();
            await rtx.CommitAsync();
        }
    }

    private static async Task ExecAsync(NpgsqlConnection conn, NpgsqlTransaction tx, string sql, params (string Name, object Value)[] parameters)
    {
        await using NpgsqlCommand cmd = new(sql, conn, tx);
        foreach ((string name, object value) in parameters)
        {
            cmd.Parameters.AddWithValue(name, value);
        }

        await cmd.ExecuteNonQueryAsync();
    }

    private static string RequireEnv(string name) =>
        Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException($"Missing required environment variable: {name}");

    private static string GetEnvOrDefault(string name, string fallback) =>
        Environment.GetEnvironmentVariable(name) ?? fallback;

    private static string FindRepoRoot()
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "AccountantHub.slnx")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Could not locate AccountantHub.slnx repository root.");
    }
}
