using AccountantHub.Tests.Architecture.Infrastructure;
using Xunit;

namespace AccountantHub.Tests.Architecture.Guards;

public sealed class Arch01_DomainPurityTests
{
    private static readonly string[] ForbiddenPackagePrefixes =
    [
        "Microsoft.EntityFrameworkCore",
        "Npgsql",
        "Dapper",
        "Microsoft.AspNetCore",
        "QuestPDF",
        "FastReport",
        "Microsoft.Playwright",
        "ClosedXML",
        "MiniExcel"
    ];

    private static readonly HashSet<string> ForbiddenDirectFilesystemTypes = new(StringComparer.Ordinal)
    {
        "System.IO.File",
        "System.IO.FileInfo",
        "System.IO.Directory",
        "System.IO.DirectoryInfo",
        "System.IO.FileStream",
        "System.IO.FileSystemInfo",
        "System.IO.Path",
        "System.IO.DriveInfo",
        "System.IO.FileSystemWatcher",
        "System.IO.RandomAccess",
        "System.IO.FileOptions",
        "System.Diagnostics.Process"
    };

    private static readonly string[] ForbiddenNamespacePrefixes =
    [
        "System.IO.Pipes",
        "System.IO.MemoryMappedFiles",
        "System.IO.IsolatedStorage",
        "System.Net",
        "System.Data",
        "Microsoft.EntityFrameworkCore",
        "Npgsql",
        "Dapper",
        "Microsoft.AspNetCore",
        "System.Windows"
    ];

    [Fact]
    public void ARCH_01_Domain_must_have_zero_project_references_and_no_infrastructure_packages()
    {
        var manifest = ArchitectureTestContext.ReadProjectManifest(
            "src/LocalCore/AccountantHub.Domain/AccountantHub.Domain.csproj");

        Assert.Empty(manifest.ProjectReferences);

        var forbiddenPackages = manifest.PackageReferences
            .Where(pkg => ForbiddenPackagePrefixes.Any(prefix =>
                pkg.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        Assert.True(
            forbiddenPackages.Count == 0,
            $"[ARCH-01] Domain references forbidden infrastructure packages: {string.Join(", ", forbiddenPackages)}");
    }

    [Fact]
    public void ARCH_01_Domain_must_not_reference_other_solution_assemblies_or_direct_filesystem_and_infra_io()
    {
        using var assembly = ArchitectureTestContext.ReadControlledAssembly("AccountantHub.Domain");

        var forbiddenAssemblyRefs = assembly.MainModule.AssemblyReferences
            .Select(r => r.Name)
            .Where(name =>
                name.StartsWith("AccountantHub.", StringComparison.Ordinal) ||
                ForbiddenPackagePrefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        Assert.True(
            forbiddenAssemblyRefs.Count == 0,
            $"[ARCH-01] Domain assembly references forbidden assemblies: {string.Join(", ", forbiddenAssemblyRefs)}");

        var violations = new List<string>();

        foreach (var type in ArchitectureTestContext.GetAllDefinedTypes(assembly))
        {
            foreach (var referencedType in ArchitectureTestContext.ExtractAllReferencedTypes(type))
            {
                var fullName = referencedType.FullName;
                var ns = referencedType.Namespace ?? string.Empty;

                if (ForbiddenDirectFilesystemTypes.Contains(fullName))
                {
                    violations.Add($"{type.FullName} -> {fullName} (direct filesystem/process access forbidden)");
                }
                else if (ForbiddenNamespacePrefixes.Any(prefix =>
                    ns.Equals(prefix, StringComparison.Ordinal) ||
                    ns.StartsWith(prefix + ".", StringComparison.Ordinal)))
                {
                    violations.Add($"{type.FullName} -> {fullName} (forbidden infrastructure namespace)");
                }
            }
        }

        Assert.True(
            violations.Count == 0,
            $"[ARCH-01] Domain purity violations detected:\n{string.Join(Environment.NewLine, violations.Distinct())}");
    }
}
