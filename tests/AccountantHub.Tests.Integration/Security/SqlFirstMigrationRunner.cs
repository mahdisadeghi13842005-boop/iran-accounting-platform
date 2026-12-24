using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Npgsql;

namespace AccountantHub.Tests.Integration.Security;

public static partial class SqlFirstMigrationRunner
{
    private const long LocalCoreMigrationLockKey = 43009001L;
    private const long CloudEdgeMigrationLockKey = 43009002L;

    [GeneratedRegex(@"^\s*(BEGIN|COMMIT|ROLLBACK|START\s+TRANSACTION)\b", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex TopLevelTxControlRegex();

    public static string ComputeSha256Hex(string filePath)
    {
        byte[] bytes = File.ReadAllBytes(filePath);
        return Convert.ToHexStringLower(SHA256.HashData(bytes));
    }

    /// <summary>
    /// Strips SQL comments and dollar-quoted function bodies before checking for forbidden top-level
    /// transaction control statements (BEGIN, COMMIT, ROLLBACK, START TRANSACTION).
    /// </summary>
    public static void AssertNoTopLevelTransactionControl(string sqlFilePath)
    {
        string raw = File.ReadAllText(sqlFilePath, Encoding.UTF8);
        StringBuilder stripped = new(raw.Length);
        int i = 0;
        while (i < raw.Length)
        {
            // Line comment --
            if (i + 1 < raw.Length && raw[i] == '-' && raw[i + 1] == '-')
            {
                while (i < raw.Length && raw[i] != '\n')
                {
                    i++;
                }

                stripped.Append('\n');
                continue;
            }

            // Block comment /* ... */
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

            // Dollar-quoted body $$...$$ or $tag$...$tag$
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

            // Single-quoted string literal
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
        bool isLocalCore)
    {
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
                string fileName = Path.GetFileName(file);
                string version = fileName.Split("__", 2, StringSplitOptions.None)[0];
                string expectedHash = ComputeSha256Hex(file);

                await using NpgsqlCommand checkCmd = new($"SELECT sha256 FROM {metaTableName} WHERE version = @v", conn);
                checkCmd.Parameters.AddWithValue("v", version);
                object? existing = await checkCmd.ExecuteScalarAsync();
                if (existing is null)
                {
                    await using NpgsqlTransaction tx = await conn.BeginTransactionAsync();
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
}
