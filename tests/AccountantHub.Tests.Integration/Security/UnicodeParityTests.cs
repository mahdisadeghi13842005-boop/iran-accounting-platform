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

        Assert.Equal("AH-CANON-EMAIL-V2", CanonicalPortalEmailNormalizer.ContractVersion);
        Assert.False(useNls, "Hard Gate Violation: System.Globalization.UseNls must be false.");
        Assert.False(invMode, "Hard Gate Violation: System.Globalization.Invariant must be false.");
    }

    [Fact]
    public async Task Unicode_PG17_ICU_Collation_Version_Matches_Actual_Version()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        await using (NpgsqlCommand cCol = new("""
            SELECT c.collname, c.collprovider::text, c.collencoding
            FROM pg_catalog.pg_collation c
            WHERE c.oid = pg_catalog.to_regcollation('pg_catalog."C"')
              AND c.collnamespace = 'pg_catalog'::regnamespace;
            """, su))
        {
            await using NpgsqlDataReader r = await cCol.ExecuteReaderAsync();
            Assert.True(await r.ReadAsync());
            Assert.Equal("C", r.GetString(0));
            Assert.Equal("c", r.GetString(1));
            Assert.Equal(-1, r.GetInt32(2));
        }

        await using NpgsqlCommand cmd = new("""
            SELECT c.collversion, pg_catalog.pg_collation_actual_version(c.oid)
            FROM pg_catalog.pg_collation c
            WHERE c.oid = pg_catalog.to_regcollation('pg_catalog."und-x-icu"');
            """, su);
        await using NpgsqlDataReader r2 = await cmd.ExecuteReaderAsync();
        Assert.True(await r2.ReadAsync());
        string storedVer = r2.GetString(0);
        string actualVer = r2.GetString(1);
        output.WriteLine($"PG17_COLLVERSION={storedVer}");
        output.WriteLine($"PG17_ACTUAL_COLLVERSION={actualVer}");
        Assert.Equal(storedVer, actualVer);
    }

    [Theory]
    [MemberData(nameof(ParityVectors))]
    public async Task Unicode_Byte_For_Byte_Parity_And_Gateway_Assertion_V2(string label, string input)
    {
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

        output.WriteLine($"VECTOR={label} | canonicalDotnetHex={Convert.ToHexStringLower(dotnetBytes)} | pgHex={Convert.ToHexStringLower(pgBytes)} | shaMatch={dotnetSha.SequenceEqual(pgSha)} | macMatch={dotnetMac.SequenceEqual(pgMac)}");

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
        Assert.Equal(63529, entries.Count);

        List<(string Label, string Input, string DotnetNorm)> validEntries = new(63500);
        List<(string Label, string Input, string ErrCode)> rejectedEntries = new(80);
        List<string> mismatches = [];

        foreach ((string label, string input) in entries)
        {
            try
            {
                string dotnetNorm = CanonicalPortalEmailNormalizer.Normalize(input);
                validEntries.Add((label, input, dotnetNorm));
            }
            catch (ArgumentException ex)
            {
                string expectedErr = ex.Message.Contains("AH_PORTAL_EMAIL_INVALID_FORMAT", StringComparison.Ordinal)
                    ? "AH_PORTAL_EMAIL_INVALID_FORMAT"
                    : "AH_PORTAL_EMAIL_INVALID_CODEPOINT";
                rejectedEntries.Add((label, input, expectedErr));
            }
        }

        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();

        // 1. Verify ALL rejected entries are symmetrically rejected by PG 17.12 with ERRCODE 22023 and matching error code
        int symmetricCodepointRejected = 0;
        int symmetricFormatRejected = 0;
        foreach ((string label, string input, string expectedErr) in rejectedEntries)
        {
            try
            {
                await using NpgsqlCommand cmd = new("SELECT edge_security.normalize_portal_email(@e)", su);
                cmd.Parameters.AddWithValue("e", input);
                object? res = await cmd.ExecuteScalarAsync();
                mismatches.Add($"ASYMMETRIC_ACCEPT | {label} | dotnetErr={expectedErr} | pgReturned={res}");
            }
            catch (PostgresException ex) when (ex.SqlState == "22023" && ex.MessageText.Contains(expectedErr, StringComparison.Ordinal))
            {
                if (expectedErr == "AH_PORTAL_EMAIL_INVALID_CODEPOINT")
                {
                    symmetricCodepointRejected++;
                }
                else
                {
                    symmetricFormatRejected++;
                }
            }
            catch (PostgresException ex)
            {
                mismatches.Add($"REJECT_CODE_MISMATCH | {label} | expected={expectedErr} | pgSqlState={ex.SqlState} | pgMsg={ex.MessageText}");
            }
        }

        // 2. Verify ALL valid entries byte-for-byte UTF-8 and SHA-256 against PG 17.12 in chunked batches
        int validParity = 0;
        const int batchSize = 4000;
        for (int offset = 0; offset < validEntries.Count; offset += batchSize)
        {
            int count = Math.Min(batchSize, validEntries.Count - offset);
            string[] batch = new string[count];
            for (int i = 0; i < count; i++)
            {
                batch[i] = validEntries[offset + i].Input;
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
                (string label, string input, string dotnetNorm) = validEntries[offset + i];
                byte[] dotnetBytes = Encoding.UTF8.GetBytes(dotnetNorm);
                byte[] dotnetSha = SHA256.HashData(dotnetBytes);
                byte[] pgBytes = Encoding.UTF8.GetBytes(pgResults[i]);
                byte[] pgSha = SHA256.HashData(pgBytes);

                if (dotnetBytes.SequenceEqual(pgBytes) && dotnetSha.SequenceEqual(pgSha))
                {
                    validParity++;
                }
                else
                {
                    mismatches.Add($"CANON_DIFF | {label} | in={Convert.ToHexStringLower(Encoding.UTF8.GetBytes(input))} | dotnet={Convert.ToHexStringLower(dotnetBytes)} | pg={Convert.ToHexStringLower(pgBytes)}");
                }
            }
        }

        output.WriteLine($"BMP_SCANNED={bmpCount}");
        output.WriteLine($"SPECIAL_AND_COMBINING_SCANNED={specials.Count}");
        output.WriteLine($"TOTAL_SCANNED={entries.Count}");
        output.WriteLine($"SYMMETRIC_CODEPOINT_REJECTED={symmetricCodepointRejected}");
        output.WriteLine($"SYMMETRIC_FORMAT_REJECTED={symmetricFormatRejected}");
        output.WriteLine($"SYMMETRIC_REJECTED_TOTAL={symmetricCodepointRejected + symmetricFormatRejected}");
        output.WriteLine($"VALID_PARITY={validParity}");
        output.WriteLine($"CANONICAL_MISMATCH_COUNT={mismatches.Count}");
        foreach (string line in mismatches)
        {
            output.WriteLine(line);
        }

        Assert.Equal(67, symmetricCodepointRejected);
        Assert.Equal(1, symmetricFormatRejected); // U+0040 -> "@@example.com" (strpos = 1)
        Assert.Equal(63461, validParity);
        Assert.True(mismatches.Count == 0,
            $"AH-CANON-EMAIL-V2 parity gate failed: {mismatches.Count} mismatch(es):\n{string.Join('\n', mismatches)}");
    }

    [Fact]
    public async Task Unicode_C0_Controls_And_All_17_Plane_66_Noncharacters_Symmetric_Rejection()
    {
        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        int c0Rejected = 0;
        int noncharRejected = 0;

        // 1. U+0000 (NUL): rejected by .NET normalizer AND PostgreSQL UTF-8 string protocol
        string nulEmail = "\0@example.com";
        Assert.Throws<ArgumentException>(() => CanonicalPortalEmailNormalizer.Normalize(nulEmail));
        Exception nulPgEx = await Record.ExceptionAsync(async () =>
        {
            await using NpgsqlCommand cmd = new("SELECT edge_security.normalize_portal_email(@e)", su);
            cmd.Parameters.AddWithValue("e", nulEmail);
            await cmd.ExecuteScalarAsync();
        });
        Assert.NotNull(nulPgEx);
        c0Rejected++;

        // 2. Remaining 31 C0 controls (U+0001..U+001F): rejected by .NET, PG function (22023), and ck_e2_email_normalized (23514)
        for (int cp = 0x0001; cp <= 0x001F; cp++)
        {
            string val = $"{char.ConvertFromUtf32(cp)}@example.com";
            await AssertSymmetricRejectAndCheckAsync(su, $"U+{cp:X4}", val);
            c0Rejected++;
        }

        // 3. All 66 Unicode noncharacters across all 17 planes
        List<int> nonchars = new(66);
        for (int cp = 0xFDD0; cp <= 0xFDEF; cp++)
        {
            nonchars.Add(cp);
        }
        for (int plane = 0; plane <= 16; plane++)
        {
            nonchars.Add((plane << 16) | 0xFFFE);
            nonchars.Add((plane << 16) | 0xFFFF);
        }
        Assert.Equal(66, nonchars.Count);

        foreach (int cp in nonchars)
        {
            string val = $"{char.ConvertFromUtf32(cp)}@example.com";
            await AssertSymmetricRejectAndCheckAsync(su, $"U+{cp:X4}", val);
            noncharRejected++;
        }

        output.WriteLine($"C0_SYMMETRIC_REJECTED={c0Rejected}/32");
        output.WriteLine($"NONCHARACTER_17_PLANES_SYMMETRIC_REJECTED={noncharRejected}/66");
        output.WriteLine($"TOTAL_SYMMETRIC_REJECTED={c0Rejected + noncharRejected}/98");
        Assert.Equal(32, c0Rejected);
        Assert.Equal(66, noncharRejected);
    }

    [Fact]
    public async Task Unicode_Astral_Plane_Runes_And_UTF8_Boundaries_Parity()
    {
        // 1. Unpaired UTF-16 surrogates strictly rejected by .NET Rune validation
        foreach (string bad in new[] { "\uD800@example.com", "\uDC00@example.com", "\uDC00\uD800@example.com" })
        {
            Assert.Throws<ArgumentException>(() => CanonicalPortalEmailNormalizer.Normalize(bad));
        }

        // 2. Valid 4-byte UTF-8 astral-plane Runes (preserved unchanged, mixed ASCII uppercased)
        (string Label, string Input)[] astralVectors =
        [
            ("Deseret_Cap_10400", "\U00010400@Example.COM"),
            ("Deseret_Small_10428", "\U00010428@example.com"),
            ("Osage_Cap_104B0", "\U000104B0@Example.COM"),
            ("Osage_Small_104D8", "\U000104D8@example.com"),
            ("Adlam_Cap_1E900", "\U0001E900@Example.COM"),
            ("Adlam_Small_1E922", "\U0001E922@example.com"),
            ("Math_Bold_A_1D400", "\U0001D400@Example.COM"),
            ("Musical_1D15E", "\U0001D15E@example.com"),
            ("Emoji_Grin_1F600", "\U0001F600@example.com"),
            ("Emoji_ZWJ_Tech", "\U0001F468\u200D\U0001F4BB@Example.COM"),
            ("Emoji_SkinTone_ZWJ", "\U0001F469\U0001F3FD\u200D\U0001F4BB@example.com"),
            ("Plane16_LastValid_10FFFD", "\U0010FFFD@Example.COM"),
            ("Mixed_Astral_ASCII", "  A\U00010400Z\U0001E900@Example.IR  ")
        ];

        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        int mismatches = 0;
        foreach ((string label, string input) in astralVectors)
        {
            string dn = CanonicalPortalEmailNormalizer.Normalize(input);
            byte[] dnBytes = Encoding.UTF8.GetBytes(dn);
            byte[] dnSha = SHA256.HashData(dnBytes);

            await using NpgsqlCommand cmd = new("SELECT edge_security.normalize_portal_email(@e)", su);
            cmd.Parameters.AddWithValue("e", input);
            string pg = Convert.ToString(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture)!;
            byte[] pgBytes = Encoding.UTF8.GetBytes(pg);
            byte[] pgSha = SHA256.HashData(pgBytes);

            bool ok = dnBytes.SequenceEqual(pgBytes) && dnSha.SequenceEqual(pgSha);
            output.WriteLine($"ASTRAL={label} | ok={ok} | hex={Convert.ToHexStringLower(dnBytes)}");
            if (!ok)
            {
                mismatches++;
            }
        }

        output.WriteLine($"ASTRAL_SCANNED={astralVectors.Length} | MISMATCH={mismatches}");
        Assert.Equal(0, mismatches);
    }

    [Fact]
    public async Task Unicode_NFC_Independent_Parity_DotNet10_Vs_Postgres17()
    {
        // Strictly ZERO ASCII uppercase letters (A..Z) to isolate Unicode NFC parity from ASCII lowercase
        (string Label, string Input)[] nfcVectors =
        [
            ("Latin_NFD_e_acute", "e\u0301@ایران.ایران"),
            ("Latin_NFC_e_acute", "\u00E9@ایران.ایران"),
            ("Latin_NFD_a_ring", "a\u030A@ایران.ایران"),
            ("Latin_NFD_n_tilde", "n\u0303@ایران.ایران"),
            ("Latin_Multi_o_circ_dotbelow", "o\u0302\u0323@ایران.ایران"),
            ("Latin_Multi_o_dotbelow_circ", "o\u0323\u0302@ایران.ایران"),
            ("Greek_Polytonic_Alpha_NFD", "\u03B1\u0313\u0301@ایران.ایران"),
            ("Greek_Polytonic_Alpha_NFC", "\u1F04@ایران.ایران"),
            ("Greek_Omega_Iota_Subscript", "\u03C9\u0345@ایران.ایران"),
            ("Hangul_Jamo_Han_NFD", "\u1112\u1161\u11AB@ایران.ایران"),
            ("Hangul_Syllable_Han_NFC", "\uD55C@ایران.ایران"),
            ("Hangul_Jamo_Gak_NFD", "\u1100\u1161\u1100@ایران.ایران"),
            ("Persian_Alef_Hamza_Above", "\u0627\u0654\u0645@ایران.ایران"),
            ("Persian_Heh_Hamza_Above", "\u0647\u0654@ایران.ایران"),
            ("Persian_Yeh_Hamza_Above", "\u06CC\u0654@ایران.ایران"),
            ("Astral_Musical_1D15E_NFD", "\U0001D157\U0001D165@ایران.ایران"),
            ("Astral_Musical_1D15E_NFC", "\U0001D15E@ایران.ایران"),
            ("Astral_Musical_1D15F_NFD", "\U0001D158\U0001D165@ایران.ایران"),
            ("Astral_Musical_1D15F_NFC", "\U0001D15F@ایران.ایران")
        ];

        // Assert zero ASCII A..Z letters exist in any input
        foreach ((string label, string input) in nfcVectors)
        {
            Assert.DoesNotContain(input, ch => ch is >= 'A' and <= 'Z');
            Assert.NotNull(label);
        }

        await using NpgsqlConnection su = await fx.OpenEdgeSuperuserAsync();
        int mismatches = 0;
        foreach ((string label, string input) in nfcVectors)
        {
            string dn = CanonicalPortalEmailNormalizer.Normalize(input);
            byte[] dnBytes = Encoding.UTF8.GetBytes(dn);
            byte[] dnSha = SHA256.HashData(dnBytes);

            await using NpgsqlCommand cmd = new("SELECT edge_security.normalize_portal_email(@e)", su);
            cmd.Parameters.AddWithValue("e", input);
            string pg = Convert.ToString(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture)!;
            byte[] pgBytes = Encoding.UTF8.GetBytes(pg);
            byte[] pgSha = SHA256.HashData(pgBytes);

            bool ok = dnBytes.SequenceEqual(pgBytes) && dnSha.SequenceEqual(pgSha);
            output.WriteLine($"NFC={label} | ok={ok} | hex={Convert.ToHexStringLower(dnBytes)}");
            if (!ok)
            {
                mismatches++;
            }
        }

        // Verify NFD/NFC pairs converge identically
        Assert.Equal(
            CanonicalPortalEmailNormalizer.Normalize("\U0001D157\U0001D165@ایران.ایران"),
            CanonicalPortalEmailNormalizer.Normalize("\U0001D15E@ایران.ایران"));
        Assert.Equal(
            CanonicalPortalEmailNormalizer.Normalize("\u1112\u1161\u11AB@ایران.ایران"),
            CanonicalPortalEmailNormalizer.Normalize("\uD55C@ایران.ایران"));

        output.WriteLine($"NFC_SCANNED={nfcVectors.Length} | MISMATCH={mismatches}");
        Assert.Equal(0, mismatches);
    }

    private static async Task AssertSymmetricRejectAndCheckAsync(NpgsqlConnection su, string label, string val)
    {
        Assert.Throws<ArgumentException>(() => CanonicalPortalEmailNormalizer.Normalize(val));

        PostgresException fnEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand cmd = new("SELECT edge_security.normalize_portal_email(@e)", su);
            cmd.Parameters.AddWithValue("e", val);
            await cmd.ExecuteScalarAsync();
        });
        Assert.True(fnEx.SqlState == "22023" && fnEx.MessageText.Contains("AH_PORTAL_EMAIL_INVALID_CODEPOINT", StringComparison.Ordinal),
            $"{label}: expected 22023 AH_PORTAL_EMAIL_INVALID_CODEPOINT, got {fnEx.SqlState} {fnEx.MessageText}");

        PostgresException ckEx = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using NpgsqlCommand ins = new("""
                INSERT INTO edge_identity.portal_user_credentials(
                    id, workspace_id, local_user_id, email_normalized, password_hash, role_id, display_name_fa
                ) VALUES (@id, @ws, @lu, @em, 'h', @r, 'تست');
                """, su);
            ins.Parameters.AddWithValue("id", Guid.NewGuid());
            ins.Parameters.AddWithValue("ws", Pg17TestFixture.WsA);
            ins.Parameters.AddWithValue("lu", Guid.NewGuid());
            ins.Parameters.AddWithValue("em", val);
            ins.Parameters.AddWithValue("r", Pg17TestFixture.EdgeRolePortalA);
            await ins.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", ckEx.SqlState);
    }
}
