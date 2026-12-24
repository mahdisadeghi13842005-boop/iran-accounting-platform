using AccountantHub.Tests.Architecture.Infrastructure;
using Xunit;

namespace AccountantHub.Tests.Architecture.Guards;

public sealed class Arch11_UnsafeFormulaToolsBanTests
{
    private static readonly (string AssemblyName, string RelativeCsproj)[] ControlledFinancialProjects =
    [
        ("AccountantHub.Domain", "src/LocalCore/AccountantHub.Domain/AccountantHub.Domain.csproj"),
        ("AccountantHub.Application", "src/LocalCore/AccountantHub.Application/AccountantHub.Application.csproj"),
        ("AccountantHub.Reporting", "src/LocalCore/AccountantHub.Reporting/AccountantHub.Reporting.csproj"),
        ("AccountantHub.Contracts", "src/Shared/AccountantHub.Contracts/AccountantHub.Contracts.csproj")
    ];

    [Theory]
    [InlineData("AccountantHub.Domain", "src/LocalCore/AccountantHub.Domain/AccountantHub.Domain.csproj")]
    [InlineData("AccountantHub.Application", "src/LocalCore/AccountantHub.Application/AccountantHub.Application.csproj")]
    [InlineData("AccountantHub.Reporting", "src/LocalCore/AccountantHub.Reporting/AccountantHub.Reporting.csproj")]
    [InlineData("AccountantHub.Contracts", "src/Shared/AccountantHub.Contracts/AccountantHub.Contracts.csproj")]
    public void ARCH_11_Financial_projects_must_not_use_DataTable_or_Roslyn_Scripting(
        string assemblyName,
        string relativeCsproj)
    {
        Assert.Contains(ControlledFinancialProjects, p => p.AssemblyName == assemblyName);

        var manifest = ArchitectureTestContext.ReadProjectManifest(relativeCsproj);
        var badPackages = manifest.PackageReferences
            .Where(pkg =>
                pkg.StartsWith("Microsoft.CodeAnalysis.CSharp.Scripting", StringComparison.OrdinalIgnoreCase) ||
                pkg.StartsWith("Microsoft.CodeAnalysis.Scripting", StringComparison.OrdinalIgnoreCase))
            .ToList();

        Assert.True(
            badPackages.Count == 0,
            $"[ARCH-11] {assemblyName} references banned scripting package(s): {string.Join(", ", badPackages)}");

        using var assembly = ArchitectureTestContext.ReadControlledAssembly(assemblyName);
        var violations = new List<string>();

        foreach (var type in ArchitectureTestContext.GetAllDefinedTypes(assembly))
        {
            foreach (var referenced in ArchitectureTestContext.ExtractAllReferencedTypes(type))
            {
                if (referenced.FullName == "System.Data.DataTable" ||
                    (referenced.Namespace ?? string.Empty).StartsWith(
                        "Microsoft.CodeAnalysis.CSharp.Scripting", StringComparison.Ordinal) ||
                    (referenced.Namespace ?? string.Empty).StartsWith(
                        "Microsoft.CodeAnalysis.Scripting", StringComparison.Ordinal))
                {
                    violations.Add($"{type.FullName} -> {referenced.FullName}");
                }
            }
        }

        Assert.True(
            violations.Count == 0,
            $"[ARCH-11] Banned formula/scripting usage in {assemblyName}:\n{string.Join(Environment.NewLine, violations.Distinct())}");
    }
}
