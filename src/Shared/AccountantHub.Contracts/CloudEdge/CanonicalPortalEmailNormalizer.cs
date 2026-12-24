using System.Text;

namespace AccountantHub.Contracts.CloudEdge;

/// <summary>
/// Shared canonical email normalizer for CloudEdge authentication and GATEWAY_WS_ASSERTION_V2.
/// Contract: AH-CANON-EMAIL-V1 — designed to match PostgreSQL 17 ICU root collation
/// <c>normalize(pg_catalog.lower(pg_catalog.btrim(input, ' ') COLLATE pg_catalog."und-x-icu"), NFC)</c>.
/// </summary>
public static class CanonicalPortalEmailNormalizer
{
    public const string ContractVersion = "AH-CANON-EMAIL-V1";

    /// <summary>
    /// Normalizes an email address using the shared canonical rule:
    /// 1. Trim ASCII space (U+0020) from both ends (matching <c>pg_catalog.btrim(x, ' ')</c>).
    /// 2. Apply explicit Unicode SpecialCasing full lowercase mappings before <see cref="string.ToLowerInvariant"/>.
    /// 3. Normalize to Unicode NFC (<see cref="NormalizationForm.FormC"/>).
    /// </summary>
    public static string Normalize(string input)
    {
        ArgumentNullException.ThrowIfNull(input);

        string trimmed = input.Trim(' ');
        // Unicode SpecialCasing.txt unconditional full lowercase rule:
        // U+0130 (Latin Capital Letter I with Dot Above) -> U+0069 U+0307.
        // Unlike PostgreSQL 17 ICU "und-x-icu", .NET string.ToLowerInvariant() preserves U+0130 (1:1 mapping).
        string expanded = trimmed.Replace("\u0130", "i\u0307", StringComparison.Ordinal);
        return expanded.ToLowerInvariant().Normalize(NormalizationForm.FormC);
    }

    /// <summary>
    /// Raw .NET 10 baseline (<c>Trim(' ').ToLowerInvariant().Normalize(FormC)</c>) exposed for diagnostic parity comparison.
    /// </summary>
    public static string NormalizeRawDotnetBaseline(string input)
    {
        ArgumentNullException.ThrowIfNull(input);
        return input.Trim(' ').ToLowerInvariant().Normalize(NormalizationForm.FormC);
    }
}
