using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using AccountantHub.Contracts.CloudEdge;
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

    private static List<(string Label, string Input)> BuildSpecialAndCombiningVectors()
    {
        List<(string Label, string Input)> list =
        [
            ("Turkish_Capital_I_Dot", "\u0130@example.com"),
            ("Turkish_Capital_I_Dot_Trim", "  \u0130@Example.COM  "),
            ("ASCII_I_plus_DotAbove", "I\u0307@example.com"),
            ("ASCII_i_plus_DotAbove", "i\u0307@example.com"),
            ("Sigma_Alone", "\u03A3@example.com"),
            ("Sigma_Final_A_Sigma", "A\u03A3@example.com"),
            ("Sigma_Initial_Sigma_A", "\u03A3A@example.com"),
            ("Sigma_Medial_A_Sigma_A", "A\u03A3A@example.com"),
            ("Sigma_Greek_Word_ODYSSEUS", "\u039F\u0394\u03A5\u03A3\u03A3\u0395\u03A5\u03A3@example.com"),
            ("Sigma_Small", "\u03C3@example.com"),
            ("Sigma_Final_Small", "\u03C2@example.com"),
            ("German_Sharp_s", "\u00DF@example.com"),
            ("German_Capital_Sharp_S", "\u1E9E@example.com"),
            ("Ligature_ff_FB00", "\uFB00@example.com"),
            ("Ligature_fi_FB01", "\uFB01@example.com"),
            ("Ligature_fl_FB02", "\uFB02@example.com"),
            ("Ligature_ffi_FB03", "\uFB03@example.com"),
            ("Ligature_ffl_FB04", "\uFB04@example.com"),
            ("Ligature_st_long_FB05", "\uFB05@example.com"),
            ("Ligature_st_FB06", "\uFB06@example.com"),
            ("Latin_j_caron_01F0", "\u01F0@example.com"),
            ("Greek_iota_dialytika_tonos_0390", "\u0390@example.com"),
            ("Greek_upsilon_dialytika_tonos_03B0", "\u03B0@example.com"),
            ("Latin_n_preceded_by_apostrophe_0149", "\u0149@example.com"),
            ("Greek_omega_ypogegrammeni_cap_1FFC", "\u1FFC@example.com"),
            ("Persian_Arabic_alef_hamza_above", "\u0627\u0654\u0645@example.ir"),
            ("Arabic_yeh_fathatan", "\u064A\u064B@example.ir"),
            ("Persian_heh_hamza_above", "\u0647\u0654@example.ir"),
            ("NFD_e_acute", "e\u0301@example.com"),
            ("NFC_e_acute", "\u00E9@example.com"),
            ("Multi_combining_e_dotbelow_circ", "e\u0323\u0302@example.com"),
            ("Multi_combining_o_circ_dotbelow", "o\u0302\u0323@example.com"),
            ("NFD_A_ring", "A\u030A@example.com"),
            ("ASCII_Trim_Spaces", "  User@Example.COM  ")
        ];

        for (int cp = 0x1F88; cp <= 0x1FAF; cp++)
        {
            list.Add(($"Greek_1F_{cp:X4}", $"{char.ConvertFromUtf32(cp)}@example.com"));
        }
        return list;
    }

    [Fact]
    public void Unicode_Runtime_Not_NLS_Or_Invariant_And_Print_LibIcu_Version()
    {
        bool useNls = AppContext.TryGetSwitch("System.Globalization.UseNls", out bool nlsVal) && nlsVal;
        bool invMode = AppContext.TryGetSwitch("System.Globalization.Invariant", out bool invVal) && invVal;

        output.WriteLine($"CONTRACT_VERSION={CanonicalPortalEmailNormalizer.ContractVersion}");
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

    [Theory]
    [MemberData(nameof(ParityVectors))]
    public async Task Unicode_Byte_For_Byte_Parity_And_Gateway_Assertion_V2(string label, string input)
    {
        string rawDotnetLower = CanonicalPortalEmailNormalizer.NormalizeRawDotnetBaseline(input);
        string dotnetNorm = CanonicalPortalEmailNormalizer.Normalize(input);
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
            $"Unicode parity mismatch on '{label}': dotnet={Convert.ToHexStringLower(dotnetBytes)}, pg={Convert.ToHexStringLower(pgBytes)}");
        Assert.Equal(dotnetSha, pgSha);
        Assert.Equal(dotnetMac, pgMac);
    }

    [Fact]
    public async Task Unicode_Full_BMP_63455_And_SpecialCasing_Combining_Parity_Scan()
    {
        List<(string Label, string Input)> entries = new(63600);
        int bmpCount = 0;
        for (int cp = 0x0021; cp <= 0xFFFF; cp++)
        {
            if (cp is >= 0xD800 and <= 0xDFFF)
            {
                continue; // Exclude invalid UTF-8 surrogates only
            }
            entries.Add(($"U+{cp:X4}", $"{char.ConvertFromUtf32(cp)}@example.com"));
            bmpCount++;
        }
        Assert.Equal(63455, bmpCount);

        List<(string Label, string Input)> specials = BuildSpecialAndCombiningVectors();
        entries.AddRange(specials);

        List<string> canonicalMismatches = [];
        List<string> rawBaselineMismatches = [];

        const int batchSize = 4000;
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        for (int offset = 0; offset < entries.Count; offset += batchSize)
        {
            int count = Math.Min(batchSize, entries.Count - offset);
            string[] batch = new string[count];
            for (int i = 0; i < count; i++)
            {
                batch[i] = entries[offset + i].Input;
            }

            string[] pgResults = new string[count];
            await using (NpgsqlCommand cmd = new("""
                SELECT edge_security.normalize_portal_email(t.val)
                FROM pg_catalog.unnest(@arr::text[]) WITH ORDINALITY AS t(val, ord)
                ORDER BY t.ord;
                """, su))
            {
                cmd.Parameters.AddWithValue("arr", batch);
                await using NpgsqlDataReader r = await cmd.ExecuteReaderAsync();
                int idx = 0;
                while (await r.ReadAsync())
                {
                    pgResults[idx++] = r.GetString(0);
                }
                Assert.Equal(count, idx);
            }

            for (int i = 0; i < count; i++)
            {
                (string label, string input) = entries[offset + i];
                string pgNorm = pgResults[i];
                byte[] pgBytes = Encoding.UTF8.GetBytes(pgNorm);
                byte[] pgSha = SHA256.HashData(pgBytes);

                try
                {
                    string rawDotnet = CanonicalPortalEmailNormalizer.NormalizeRawDotnetBaseline(input);
                    byte[] rawBytes = Encoding.UTF8.GetBytes(rawDotnet);
                    if (!rawBytes.SequenceEqual(pgBytes))
                    {
                        rawBaselineMismatches.Add($"RAW_DIFF | {label} | in={Convert.ToHexStringLower(Encoding.UTF8.GetBytes(input))} | rawDotnet={Convert.ToHexStringLower(rawBytes)} | pg={Convert.ToHexStringLower(pgBytes)}");
                    }
                }
                catch (ArgumentException ex)
                {
                    rawBaselineMismatches.Add($"RAW_THROW | {label} | in={Convert.ToHexStringLower(Encoding.UTF8.GetBytes(input))} | err={ex.Message} | pg={Convert.ToHexStringLower(pgBytes)}");
                }

                try
                {
                    string canonDotnet = CanonicalPortalEmailNormalizer.Normalize(input);
                    byte[] canonBytes = Encoding.UTF8.GetBytes(canonDotnet);
                    byte[] canonSha = SHA256.HashData(canonBytes);
                    if (!canonBytes.SequenceEqual(pgBytes) || !canonSha.SequenceEqual(pgSha))
                    {
                        canonicalMismatches.Add($"CANON_DIFF | {label} | in={Convert.ToHexStringLower(Encoding.UTF8.GetBytes(input))} | canonDotnet={Convert.ToHexStringLower(canonBytes)} | pg={Convert.ToHexStringLower(pgBytes)}");
                    }
                }
                catch (ArgumentException ex)
                {
                    canonicalMismatches.Add($"CANON_THROW | {label} | in={Convert.ToHexStringLower(Encoding.UTF8.GetBytes(input))} | err={ex.Message} | pg={Convert.ToHexStringLower(pgBytes)}");
                }
            }
        }

        output.WriteLine($"BMP_SCANNED={bmpCount}");
        output.WriteLine($"SPECIAL_AND_COMBINING_SCANNED={specials.Count}");
        output.WriteLine($"TOTAL_SCANNED={entries.Count}");
        output.WriteLine($"RAW_DOTNET_BASELINE_MISMATCH_COUNT={rawBaselineMismatches.Count}");
        foreach (string line in rawBaselineMismatches)
        {
            output.WriteLine(line);
        }
        output.WriteLine($"CANONICAL_MISMATCH_COUNT={canonicalMismatches.Count}");
        foreach (string line in canonicalMismatches)
        {
            output.WriteLine(line);
        }

        Assert.True(canonicalMismatches.Count == 0,
            $"Canonical parity gate failed: {canonicalMismatches.Count} mismatch(es) found:\n{string.Join('\n', canonicalMismatches)}");
    }
}
