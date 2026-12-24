using AccountantHub.Tests.Architecture.Infrastructure;
using Xunit;

namespace AccountantHub.Tests.Architecture.Guards;

public sealed class Arch03_DesktopBoundaryTests
{
    private static readonly string[] ExpectedContractsOnly = ["AccountantHub.Contracts"];

    private static readonly string[] ForbiddenProjects =
    [
        "AccountantHub.Domain",
        "AccountantHub.Application",
        "AccountantHub.Infrastructure",
        "AccountantHub.Reporting",
        "AccountantHub.LocalCore.Api",
        "AccountantHub.Portal.Api",
        "AccountantHub.SyncAgent",
        "AccountantHub.Backup"
    ];

    private static readonly string[] ForbiddenDataPackages =
    [
        "Npgsql",
        "Microsoft.EntityFrameworkCore",
        "Dapper"
    ];

    [Fact]
    public void ARCH_03_Desktop_manifest_must_reference_only_Contracts_and_no_database_packages()
    {
        var manifest = ArchitectureTestContext.ReadProjectManifest(
            "src/LocalCore/AccountantHub.Desktop/AccountantHub.Desktop.csproj");

        Assert.Equal(ExpectedContractsOnly, manifest.ProjectReferences);

        var forbiddenPackages = manifest.PackageReferences
            .Where(pkg => ForbiddenDataPackages.Any(prefix =>
                pkg.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        Assert.True(
            forbiddenPackages.Count == 0,
            $"[ARCH-03] Desktop must not reference database packages: {string.Join(", ", forbiddenPackages)}");
    }

    [Fact]
    public void ARCH_03_Desktop_built_assembly_must_not_reference_core_or_database_assemblies()
    {
        using var desktopAssembly = ArchitectureTestContext.ReadDesktopAssembly();

        var badRefs = desktopAssembly.MainModule.AssemblyReferences
            .Select(r => r.Name)
            .Where(name =>
                ForbiddenProjects.Contains(name, StringComparer.Ordinal) ||
                ForbiddenDataPackages.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        Assert.True(
            badRefs.Count == 0,
            $"[ARCH-03] Desktop built assembly references forbidden assemblies: {string.Join(", ", badRefs)}");
    }
}
