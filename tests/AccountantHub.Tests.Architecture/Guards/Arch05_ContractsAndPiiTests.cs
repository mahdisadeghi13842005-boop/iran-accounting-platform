using AccountantHub.Contracts.Common.Classification;
using AccountantHub.Tests.Architecture.Infrastructure;
using Xunit;

namespace AccountantHub.Tests.Architecture.Guards;

public sealed class Arch05_ContractsAndPiiTests
{
    private static readonly string[] ForbiddenPackages =
    [
        "Microsoft.EntityFrameworkCore",
        "Npgsql",
        "Dapper",
        "Microsoft.AspNetCore"
    ];

    private static readonly string[] ForbiddenCredentialTokens =
    [
        "PasswordHash",
        "PasswordSalt",
        "MfaSecret",
        "PrivateKey",
        "EncryptionKey",
        "RecoveryKey"
    ];

    private static readonly string[] SensitivePiiCatalogTokens =
    [
        "NationalId",
        "NationalCode",
        "EconomicCode",
        "Phone",
        "Mobile",
        "Address",
        "PostalCode",
        "Iban",
        "Shaba",
        "BankCardNumber",
        "PassportNumber",
        "BirthDate"
    ];

    [Fact]
    public void ARCH_05_Contracts_must_be_minimal_and_free_of_persistence_types()
    {
        var manifest = ArchitectureTestContext.ReadProjectManifest(
            "src/Shared/AccountantHub.Contracts/AccountantHub.Contracts.csproj");

        Assert.Empty(manifest.ProjectReferences);

        var forbiddenPackages = manifest.PackageReferences
            .Where(pkg => ForbiddenPackages.Any(p => pkg.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        Assert.True(
            forbiddenPackages.Count == 0,
            $"[ARCH-05] Contracts references forbidden packages: {string.Join(", ", forbiddenPackages)}");

        using var assembly = ArchitectureTestContext.ReadControlledAssembly("AccountantHub.Contracts");

        var persistenceTypes = ArchitectureTestContext.GetAllDefinedTypes(assembly)
            .Where(t =>
                t.Name.EndsWith("DbContext", StringComparison.Ordinal) ||
                t.Name.EndsWith("Repository", StringComparison.Ordinal))
            .Select(t => t.FullName)
            .ToList();

        Assert.True(
            persistenceTypes.Count == 0,
            $"[ARCH-05] Contracts must not contain DbContext or Repository types: {string.Join(", ", persistenceTypes)}");
    }

    [Fact]
    public void ARCH_05_Sync_and_CloudEdge_DTOs_must_enforce_classified_PII_and_credential_controls()
    {
        var allowlist = ArchitectureTestContext.LoadSensitiveDataAllowlist();
        var allowedKeys = allowlist.AllowedEdgeSensitiveFields
            .Select(x => $"{x.TypeFullName}.{x.PropertyName}")
            .ToHashSet(StringComparer.Ordinal);

        using var assembly = ArchitectureTestContext.ReadControlledAssembly("AccountantHub.Contracts");
        var violations = new List<string>();

        foreach (var type in ArchitectureTestContext.GetAllDefinedTypes(assembly))
        {
            var ns = ArchitectureTestContext.GetEnclosingTopLevelNamespace(type);
            var isEdgeOrSync =
                ns.StartsWith("AccountantHub.Contracts.Sync", StringComparison.Ordinal) ||
                ns.StartsWith("AccountantHub.Contracts.CloudEdge", StringComparison.Ordinal);

            if (!isEdgeOrSync)
            {
                continue;
            }

            foreach (var prop in type.Properties)
            {
                if (ForbiddenCredentialTokens.Any(tok =>
                    prop.Name.Contains(tok, StringComparison.OrdinalIgnoreCase)))
                {
                    violations.Add(
                        $"{type.FullName}.{prop.Name}: credential/secret field is strictly forbidden in Sync/CloudEdge contracts.");
                    continue;
                }

                if (SensitivePiiCatalogTokens.Any(tok =>
                    prop.Name.Contains(tok, StringComparison.OrdinalIgnoreCase)))
                {
                    var hasClassificationAttr = prop.CustomAttributes.Any(a =>
                        a.AttributeType.FullName == typeof(ClassifiedDataFieldAttribute).FullName);

                    var key = $"{type.FullName}.{prop.Name}";
                    var isAllowlisted = allowedKeys.Contains(key);

                    if (!hasClassificationAttr || !isAllowlisted)
                    {
                        violations.Add(
                            $"{key}: sensitive PII field in Sync/CloudEdge requires both [ClassifiedDataField] and explicit entry in sensitive-data-allowlist.json.");
                    }
                }
            }
        }

        Assert.True(
            violations.Count == 0,
            $"[ARCH-05] Sensitive data / PII boundary violations:\n{string.Join(Environment.NewLine, violations)}");
    }
}
