using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Npgsql;
using Xunit;
using Xunit.Abstractions;

namespace AccountantHub.Tests.Integration.Security;

[Collection("PG17")]
public sealed class UnicodeParityTests(Pg17TestFixture fx, ITestOutputHelper output)
{
    public static TheoryData<string, string> ParityVectors => new()
    {
        { "Turkish_Capital_I_Dot", "\u0130@Example.COM" },          // İ (U+0130)
        { "ASCII_Capital_I", "I@Example.COM" },                     // I (U+0049)
        { "ASCII_Small_i", "i@Example.COM" },                       // i (U+0069)
        { "Turkish_Dotless_i", "\u0131@Example.COM" },              // ı (U+0131)
        { "Greek_Capital_Sigma", "\u03A3@Example.COM" },            // Σ (U+03A3)
        { "Greek_Final_Sigma", "\u03C2@Example.COM" },              // ς (U+03C2)
        { "Greek_Small_Sigma", "\u03C3@Example.COM" },              // σ (U+03C3)
        { "German_Sharp_s", "\u00DF@Example.COM" },                 // ß (U+00DF)
        { "German_Capital_Sharp_S", "\u1E9E@Example.COM" },         // ẞ (U+1E9E)
        { "NFD_e_acute", "e\u0301@Example.COM" },                   // e + U+0301
        { "NFC_e_acute", "\u00E9@Example.COM" },                    // é (U+00E9)
        { "Persian_Arabic_Combining", "ا\u0654\u0645@Example.IR" }, // Persian/Arabic combining
        { "ASCII_Trim_Spaces", "  User@Example.COM  " }
    };

    [Fact]
    public void Unicode_Runtime_Not_NLS_Or_Invariant_And_Print_LibIcu_Version()
    {
        bool useNls = AppContext.TryGetSwitch("System.Globalization.UseNls", out bool nlsVal) && nlsVal;
        bool invMode = AppContext.TryGetSwitch("System.Globalization.Invariant", out bool invVal) && invVal;

        output.WriteLine($"DOTNET_RUNTIME={Environment.Version}");
        output.WriteLine($"System.Globalization.UseNls={useNls}");
        output.WriteLine($"System.Globalization.Invariant={invMode}");
        output.WriteLine($"CultureInfo.CurrentCulture={CultureInfo.CurrentCulture.Name}");

        Assert.False(useNls, "Hard Gate Violation: System.Globalization.UseNls must be false.");
        Assert.False(invMode, "Hard Gate Violation: System.Globalization.Invariant must be false.");
    }

    [Fact]
    public async Task Unicode_PG17_ICU_Collation_Version_Matches_Actual_Version()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using NpgsqlCommand cmd = new("""
            SELECT c.collversion, pg_catalog.pg_collation_actual_version(c.oid)
            FROM pg_catalog.pg_collation c
            WHERE c.oid = pg_catalog.to_regcollation('pg_catalog."und-x-icu"');
            """, su);
        await using NpgsqlDataReader r = await cmd.ExecuteReaderAsync();
        Assert.True(await r.ReadAsync());
        string storedVer = r.GetString(0);
        string actualVer = r.GetString(1);
        output.WriteLine($"PG17_COLLVERSION={storedVer}");
        output.WriteLine($"PG17_ACTUAL_COLLVERSION={actualVer}");
        Assert.Equal(storedVer, actualVer);
    }

    public static string NormalizeCanonicalPortalEmail(string input)
    {
        // Align with PostgreSQL 17 ICU root ("und-x-icu") full lowercase mapping:
        // U+0130 (Latin Capital Letter I with Dot Above) unconditionally maps to U+0069 + U+0307
        // under Unicode SpecialCasing.txt (matching PG17 lower(... COLLATE pg_catalog."und-x-icu")).
        string trimmed = input.Trim(' ');
        string expanded = trimmed.Replace("\u0130", "i\u0307", StringComparison.Ordinal);
        return expanded.ToLowerInvariant().Normalize(NormalizationForm.FormC);
    }

    [Theory]
    [MemberData(nameof(ParityVectors))]
    public async Task Unicode_Byte_For_Byte_Parity_And_Gateway_Assertion_V2(string label, string input)
    {
        string rawDotnetLower = input.Trim(' ').ToLowerInvariant().Normalize(NormalizationForm.FormC);
        string dotnetNorm = NormalizeCanonicalPortalEmail(input);
        byte[] dotnetBytes = Encoding.UTF8.GetBytes(dotnetNorm);
        byte[] dotnetSha = SHA256.HashData(dotnetBytes);

        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using NpgsqlCommand cmd = new("SELECT edge_security.normalize_portal_email(@e)", su);
        cmd.Parameters.AddWithValue("e", input);
        string pgNorm = Convert.ToString(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture)!;
        byte[] pgBytes = Encoding.UTF8.GetBytes(pgNorm);
        byte[] pgSha = SHA256.HashData(pgBytes);

        DateTimeOffset iat = DateTimeOffset.Parse("2026-12-25T00:00:00.123456Z", CultureInfo.InvariantCulture);
        DateTimeOffset exp = iat.AddSeconds(20);
        byte[] dotnetMac = Pg17TestFixture.ComputeGatewayAssertionV2Mac(Pg17TestFixture.WsA, dotnetNorm, $"uni-{label}", iat, exp);
        byte[] pgMac = Pg17TestFixture.ComputeGatewayAssertionV2Mac(Pg17TestFixture.WsA, pgNorm, $"uni-{label}", iat, exp);

        output.WriteLine($"VECTOR={label} | rawDotnet={rawDotnetLower} | canonicalDotnetHex={Convert.ToHexStringLower(dotnetBytes)} | pgHex={Convert.ToHexStringLower(pgBytes)} | shaMatch={dotnetSha.SequenceEqual(pgSha)} | macMatch={dotnetMac.SequenceEqual(pgMac)}");

        Assert.True(dotnetBytes.SequenceEqual(pgBytes),
            $"Unicode parity mismatch on '{label}': dotnet={Convert.ToHexStringLower(dotnetBytes)} ({dotnetNorm}), pg={Convert.ToHexStringLower(pgBytes)} ({pgNorm})");
        Assert.Equal(dotnetSha, pgSha);
        Assert.Equal(dotnetMac, pgMac);
    }
}
