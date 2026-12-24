using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace AccountantHub.Tests.Integration.Security;

public static partial class CanonicalSignerV1
{
    public const int SealFormatVersion = 1;
    public const int MaxFieldBytes = 4096;
    public const int MaxMessageBytes = 16384;

    private static readonly byte[] PrefixBytes = Encoding.ASCII.GetBytes("AH-SIG");
    private static readonly byte[] NullSentinel = [0xFF, 0xFF, 0xFF, 0xFF];

    private static readonly HashSet<string> AllowedDomains = new(StringComparer.Ordinal)
    {
        "APP_TX_SEAL",
        "SYS_JOB_SEAL",
        "SYS_JOB_PROOF",
        "SYNC_NODE_PROOF",
        "SYNC_INGRESS_SEAL",
        "EDGE_TX_SEAL",
        "EDGE_INGRESS_PROOF",
        "EDGE_PROMOTION_EVENT",
        "EDGE_PROMOTION_SEAL",
        "AUDIT_ANCHOR_PAYLOAD"
    };

    [GeneratedRegex("^[0-9A-Fa-f]{16,40}$", RegexOptions.CultureInvariant)]
    private static partial Regex CertSerialRegex();

    public static byte[] UInt32Be(long value)
    {
        if (value < 0 || value > uint.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(value), "AH_CANON_OID_OUT_OF_RANGE");
        }

        byte[] buf = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(buf, (uint)value);
        return buf;
    }

    public static byte[] Int64Be(long value)
    {
        byte[] buf = new byte[8];
        BinaryPrimitives.WriteInt64BigEndian(buf, value);
        return buf;
    }

    public static byte[] FieldBytes(byte[]? value)
    {
        if (value is null)
        {
            return NullSentinel;
        }

        if (value.Length > MaxFieldBytes)
        {
            throw new InvalidOperationException($"AH_CANON_LENGTH_OVERFLOW: {value.Length} > {MaxFieldBytes}");
        }

        byte[] result = new byte[4 + value.Length];
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(0, 4), (uint)value.Length);
        value.CopyTo(result, 4);
        return result;
    }

    public static byte[] FieldText(string? value) =>
        value is null ? NullSentinel : FieldBytes(Encoding.UTF8.GetBytes(value));

    public static byte[] FieldUuid(Guid? value) =>
        value is null ? NullSentinel : FieldBytes(Encoding.UTF8.GetBytes(value.Value.ToString("D", CultureInfo.InvariantCulture).ToLowerInvariant()));

    public static byte[] FieldTimestampUtc(DateTimeOffset? value)
    {
        if (value is null)
        {
            return NullSentinel;
        }

        string iso = value.Value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture);
        return FieldBytes(Encoding.UTF8.GetBytes(iso));
    }

    public static byte[] FieldOidUInt32(long? oid)
    {
        if (oid is null)
        {
            return NullSentinel;
        }

        if (oid.Value < 1 || oid.Value > uint.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(oid), "AH_CANON_OID_OUT_OF_RANGE");
        }

        return FieldBytes(UInt32Be(oid.Value));
    }

    public static byte[] FieldInt64(long? value) =>
        value is null ? NullSentinel : FieldBytes(Int64Be(value.Value));

    public static string NormalizeCertSerial(string? serial)
    {
        if (string.IsNullOrEmpty(serial) || !CertSerialRegex().IsMatch(serial))
        {
            throw new FormatException("AH_INVALID_CERT_SERIAL_FORMAT");
        }

        return serial.ToUpperInvariant();
    }

    public static byte[] Build(string domain, params byte[][] fields)
    {
        if (!AllowedDomains.Contains(domain))
        {
            throw new ArgumentException($"AH_INVALID_CANON_DOMAIN: {domain}", nameof(domain));
        }

        using MemoryStream ms = new();
        ms.Write(PrefixBytes);
        ms.Write(UInt32Be(SealFormatVersion));
        ms.Write(FieldText(domain));

        foreach (byte[] field in fields)
        {
            ms.Write(field);
            if (ms.Length > MaxMessageBytes)
            {
                throw new InvalidOperationException($"AH_CANON_LENGTH_OVERFLOW: {ms.Length} > {MaxMessageBytes}");
            }
        }

        return ms.ToArray();
    }

    public static byte[] ComputeHmacSha256(byte[] message, byte[] key) =>
        HMACSHA256.HashData(key, message);
}

public sealed class ClockSkewCircuitBreaker
{
    private readonly int _threshold;
    private readonly TimeSpan _maxSkew;
    private int _consecutiveViolations;

    public ClockSkewCircuitBreaker(int threshold = 3, TimeSpan? maxSkew = null)
    {
        _threshold = threshold;
        _maxSkew = maxSkew ?? TimeSpan.FromSeconds(15);
    }

    public bool IsOpen { get; private set; }

    public int ConsecutiveViolations => _consecutiveViolations;

    public void RecordSample(DateTimeOffset clientUtc, DateTimeOffset serverUtc)
    {
        TimeSpan skew = (clientUtc - serverUtc).Duration();
        if (skew > _maxSkew)
        {
            _consecutiveViolations++;
            if (_consecutiveViolations >= _threshold)
            {
                IsOpen = true;
            }
        }
        else if (!IsOpen)
        {
            _consecutiveViolations = 0;
        }
    }

    public void EnsureClosed()
    {
        if (IsOpen)
        {
            throw new InvalidOperationException("AH_CLOCK_SKEW_CIRCUIT_OPEN");
        }
    }
}
