using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Npgsql;

namespace AccountantHub.Tests.Integration.Security;

public static partial class SqlFirstMigrationRunner
{
    private const long LocalCoreMigrationLockKey = 43009001L;
    private const long CloudEdgeMigrationLockKey = 43009002L;

    public const string LocalCoreMigratorRole = "schema_migrator";
    public const string CloudEdgeMigratorRole = "edge_schema_migrator";

    [GeneratedRegex(@"^\s*(BEGIN|COMMIT|ROLLBACK|START\s+TRANSACTION)\b", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex TopLevelTxControlRegex();

    public static string ComputeSha256Hex(string filePath)
    {
        byte[] bytes = File.ReadAllBytes(filePath);
        return Convert.ToHexStringLower(SHA256.HashData(bytes));
    }

    /// <summary>
    /// Enforces that both session_user and current_user match the sole permitted migrator role.
    /// Rejects postgres superuser and SET ROLE impersonation prior to any DDL execution.
    /// </summary>
    public static async Task AssertMigratorSessionIdentityAsync(
        NpgsqlConnection conn,
        string expectedRole,
        NpgsqlTransaction? tx = null)
    {
        await using NpgsqlCommand idCmd = new("SELECT pg_catalog.session_user::text, pg_catalog.current_user::text", conn, tx);
        await using NpgsqlDataReader reader = await idCmd.ExecuteReaderAsync();
        if (!await reader.ReadAsync())
        {
            throw new InvalidOperationException("Failed to resolve PostgreSQL session_user/current_user.");
        }

        string sessionUser = reader.GetString(0);
        string currentUser = reader.GetString(1);
        if (!string.Equals(sessionUser, expectedRole, StringComparison.Ordinal) ||
            !string.Equals(currentUser, expectedRole, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"AH_MIGRATOR_IDENTITY_VIOLATION: expected session_user='{expectedRole}' and current_user='{expectedRole}', " +
                $"got session_user='{sessionUser}' and current_user='{currentUser}'.");
        }
    }

    /// <summary>
    /// Strips SQL comments, single-quoted literals, and dollar-quoted function bodies before checking
    /// for forbidden top-level transaction control statements (BEGIN, COMMIT, ROLLBACK, START TRANSACTION).
    /// </summary>
    public static void AssertNoTopLevelTransactionControl(string sqlFilePath)
    {
        string raw = File.ReadAllText(sqlFilePath, Encoding.UTF8);
        StringBuilder stripped = new(raw.Length);
        int i = 0;
        while (i < raw.Length)
        {
            if (i + 1 < raw.Length && raw[i] == '-' && raw[i + 1] == '-')
            {
                while (i < raw.Length && raw[i] != '\n')
                {
                    i++;
                }

                stripped.Append('\n');
                continue;
            }

            if (i + 1 < raw.Length && raw[i] == '/' && raw[i + 1] == '*')
            {
                i += 2;
                while (i + 1 < raw.Length && !(raw[i] == '*' && raw[i + 1] == '/'))
                {
                    if (raw[i] == '\n')
                    {
                        stripped.Append('\n');
                    }

                    i++;
                }

                i += 2;
                continue;
            }

            if (raw[i] == '$')
            {
                int tagEnd = raw.IndexOf('$', i + 1);
                if (tagEnd > i && IsValidDollarTag(raw.AsSpan(i + 1, tagEnd - i - 1)))
                {
                    string tag = raw.Substring(i, tagEnd - i + 1);
                    int bodyEnd = raw.IndexOf(tag, tagEnd + 1, StringComparison.Ordinal);
                    if (bodyEnd >= 0)
                    {
                        i = bodyEnd + tag.Length;
                        stripped.Append(" ; ");
                        continue;
                    }
                }
            }

            if (raw[i] == '\'')
            {
                i++;
                while (i < raw.Length)
                {
                    if (raw[i] == '\'' && i + 1 < raw.Length && raw[i + 1] == '\'')
                    {
                        i += 2;
                        continue;
                    }

                    if (raw[i] == '\'')
                    {
                        i++;
                        break;
                    }

                    i++;
                }

                stripped.Append(" '' ");
                continue;
            }

            stripped.Append(raw[i]);
            i++;
        }

        string cleaned = stripped.ToString();
        foreach (string stmt in cleaned.Split(';'))
        {
            if (TopLevelTxControlRegex().IsMatch(stmt))
            {
                throw new InvalidOperationException(
                    $"Forbidden top-level transaction control found in migration '{Path.GetFileName(sqlFilePath)}': {stmt.Trim()}");
            }
        }
    }

    private static bool IsValidDollarTag(ReadOnlySpan<char> tag)
    {
        foreach (char c in tag)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c == '_'))
            {
                return false;
            }
        }

        return true;
    }

    public static async Task VerifyMigrationsAppliedWithoutDriftAsync(
        string connectionString,
        string migrationsDir,
        string metaTableName,
        bool isLocalCore,
        string? preCheckSql = null)
    {
        string expectedMigrator = isLocalCore ? LocalCoreMigratorRole : CloudEdgeMigratorRole;
        string[] files = Directory.GetFiles(migrationsDir, "*.sql")
            .OrderBy(Path.GetFileName, StringComparer.Ordinal)
            .ToArray();

        if (files.Length == 0)
        {
            throw new InvalidOperationException($"No migration files found in {migrationsDir}");
        }

        foreach (string file in files)
        {
            AssertNoTopLevelTransactionControl(file);
        }

        await using NpgsqlConnection conn = new(connectionString);
        await conn.OpenAsync();

        if (!string.IsNullOrWhiteSpace(preCheckSql))
        {
            await using NpgsqlCommand preCmd = new(preCheckSql, conn);
            await preCmd.ExecuteNonQueryAsync();
        }

        // Strict independent session_user + current_user check before acquiring lock or executing any DDL
        await AssertMigratorSessionIdentityAsync(conn, expectedMigrator);

        long lockKey = isLocalCore ? LocalCoreMigrationLockKey : CloudEdgeMigrationLockKey;
        await using (NpgsqlCommand lockCmd = new("SELECT pg_advisory_lock(@k)", conn))
        {
            lockCmd.Parameters.AddWithValue("k", lockKey);
            await lockCmd.ExecuteNonQueryAsync();
        }

        try
        {
            foreach (string file in files)
            {
                // Re-verify session_user and current_user independently before each migration file
                await AssertMigratorSessionIdentityAsync(conn, expectedMigrator);

                string fileName = Path.GetFileName(file);
                string version = fileName.Split("__", 2, StringSplitOptions.None)[0];
                string expectedHash = ComputeSha256Hex(file);

                await using NpgsqlCommand checkCmd = new($"SELECT sha256 FROM {metaTableName} WHERE version = @v", conn);
                checkCmd.Parameters.AddWithValue("v", version);
                object? existing = await checkCmd.ExecuteScalarAsync();
                if (existing is null)
                {
                    await using NpgsqlTransaction tx = await conn.BeginTransactionAsync();
                    await AssertMigratorSessionIdentityAsync(conn, expectedMigrator, tx);

                    await using (NpgsqlCommand modeCmd = new("SELECT set_config('app.migration_mode', 'ON', true)", conn, tx))
                    {
                        await modeCmd.ExecuteNonQueryAsync();
                    }

                    string sql = await File.ReadAllTextAsync(file, Encoding.UTF8);
                    await using (NpgsqlCommand execCmd = new(sql, conn, tx))
                    {
                        await execCmd.ExecuteNonQueryAsync();
                    }

                    await using (NpgsqlCommand recCmd = new(
                        $"INSERT INTO {metaTableName}(version, file_name, sha256) VALUES (@v, @f, @h)", conn, tx))
                    {
                        recCmd.Parameters.AddWithValue("v", version);
                        recCmd.Parameters.AddWithValue("f", fileName);
                        recCmd.Parameters.AddWithValue("h", expectedHash);
                        await recCmd.ExecuteNonQueryAsync();
                    }

                    await tx.CommitAsync();
                }
                else
                {
                    string recordedHash = Convert.ToString(existing, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty;
                    if (!string.Equals(recordedHash, expectedHash, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidOperationException(
                            $"Migration drift detected for {fileName}: recorded={recordedHash}, disk={expectedHash}");
                    }
                }
            }
        }
        finally
        {
            await using NpgsqlCommand unlockCmd = new("SELECT pg_advisory_unlock(@k)", conn);
            unlockCmd.Parameters.AddWithValue("k", lockKey);
            await unlockCmd.ExecuteNonQueryAsync();
        }
    }

    /// <summary>
    /// Runs migrations strictly as the migrator role, followed immediately by the mandatory post-migration
    /// hardening step. Any hardening failure aborts the pipeline immediately (fail-closed).
    /// </summary>
    public static async Task RunMigrationAndHardeningPipelineAsync(
        string migratorConnectionString,
        string migrationsDir,
        string metaTableName,
        bool isLocalCore,
        Func<Task> executeHardeningAsync)
    {
        ArgumentNullException.ThrowIfNull(executeHardeningAsync);

        await VerifyMigrationsAppliedWithoutDriftAsync(
            migratorConnectionString,
            migrationsDir,
            metaTableName,
            isLocalCore);

        try
        {
            await executeHardeningAsync();
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"AH_HARDENING_PIPELINE_FAILED: mandatory post-migration hardening aborted pipeline ({ex.Message}).", ex);
        }
    }
}
