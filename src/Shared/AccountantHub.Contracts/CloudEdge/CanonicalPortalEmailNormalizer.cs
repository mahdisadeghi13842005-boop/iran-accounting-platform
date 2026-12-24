using System.Buffers;
using System.Text;

namespace AccountantHub.Contracts.CloudEdge;

/// <summary>
/// Shared canonical email normalizer for CloudEdge authentication and GATEWAY_WS_ASSERTION_V2.
/// </summary>
/// <remarks>
/// Implements Accountant Hub's internal identity policy <c>AH-CANON-EMAIL-V2</c> (Choice B:
/// ASCII-only lowercase + Unicode NFC, rejecting C0/C1 controls, unpaired UTF-16 surrogates, and
/// all 66 Unicode noncharacters across planes 0..16).
/// This is an application-level identity canonicalization policy, NOT an RFC 6531 requirement or
/// recommendation, and it does not guarantee case-insensitivity or case-preservation in external
/// mail servers.
/// Mirrors PostgreSQL 17:
/// <c>normalize(pg_catalog.lower(pg_catalog.btrim(p_email, ' ') COLLATE pg_catalog."C"), NFC)</c>.
/// </remarks>
public static class CanonicalPortalEmailNormalizer
{
    public const string ContractVersion = "AH-CANON-EMAIL-V2";

    /// <summary>
    /// Normalizes an email address strictly according to <c>AH-CANON-EMAIL-V2</c> using
    /// <see cref="Rune"/> iteration so supplementary (astral-plane) code points and surrogate pairs
    /// are handled accurately.
    /// </summary>
    public static string Normalize(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            throw new ArgumentException("AH_PORTAL_EMAIL_INVALID_CODEPOINT: Email must not be null or empty.", nameof(input));
        }

        // 1. Validate UTF-16 scalar integrity (reject unpaired surrogates), C0/C1 controls, and all 66 noncharacters (17 planes)
        ValidateRunes(input, nameof(input));

        // 2. Trim ASCII space (U+0020) only, matching pg_catalog.btrim(p_email, ' ')
        string trimmed = input.Trim(' ');

        // 3. ASCII-only lowercase (A-Z -> a-z); all non-ASCII Runes (including astral planes) are preserved unchanged
        StringBuilder sb = new(trimmed.Length);
        foreach (Rune rune in trimmed.EnumerateRunes())
        {
            int v = rune.Value;
            if (v is >= 'A' and <= 'Z')
            {
                sb.Append((char)(v + 32));
            }
            else
            {
                sb.Append(rune);
            }
        }

        // 4. Unicode NFC normalization (matches PostgreSQL 17 normalize(..., NFC))
        string normalized = sb.ToString().Normalize(NormalizationForm.FormC);

        // 5. Post-NFC validation and '@' format check (strpos > 1 => IndexOf > 0)
        ValidateRunes(normalized, nameof(input));
        if (normalized.IndexOf('@', StringComparison.Ordinal) <= 0)
        {
            throw new ArgumentException("AH_PORTAL_EMAIL_INVALID_FORMAT: Email must contain '@' after the first character.", nameof(input));
        }

        return normalized;
    }

    private static void ValidateRunes(string value, string paramName)
    {
        ReadOnlySpan<char> span = value.AsSpan();
        while (!span.IsEmpty)
        {
            OperationStatus status = Rune.DecodeFromUtf16(span, out Rune rune, out int consumed);
            if (status != OperationStatus.Done)
            {
                throw new ArgumentException("AH_PORTAL_EMAIL_INVALID_CODEPOINT: Unpaired UTF-16 surrogate detected.", paramName);
            }

            int v = rune.Value;
            if (v <= 0x1F || v is >= 0x7F and <= 0x9F)
            {
                throw new ArgumentException($"AH_PORTAL_EMAIL_INVALID_CODEPOINT: Control character U+{v:X4} is forbidden.", paramName);
            }

            if (v is >= 0xFDD0 and <= 0xFDEF || (v & 0xFFFF) >= 0xFFFE)
            {
                throw new ArgumentException($"AH_PORTAL_EMAIL_INVALID_CODEPOINT: Unicode noncharacter U+{v:X4} is forbidden.", paramName);
            }

            span = span[consumed..];
        }
    }
}
