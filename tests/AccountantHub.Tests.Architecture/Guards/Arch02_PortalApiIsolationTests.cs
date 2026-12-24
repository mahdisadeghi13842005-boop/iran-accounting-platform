using AccountantHub.Tests.Architecture.Infrastructure;
using NetArchTest.Rules;
using Xunit;

namespace AccountantHub.Tests.Architecture.Guards;

public sealed class Arch02_PortalApiIsolationTests
{
    private static readonly string[] ExpectedContractsOnly = ["AccountantHub.Contracts"];

    private static readonly string[] ForbiddenLocalCoreProjects =
    [
        "AccountantHub.Domain",
        "AccountantHub.Application",
        "AccountantHub.Infrastructure",
        "AccountantHub.Reporting",
        "AccountantHub.LocalCore.Api",
        "AccountantHub.Desktop",
        "AccountantHub.SyncAgent",
        "AccountantHub.Backup"
    ];

    [Fact]
    public void ARCH_02_PortalApi_manifest_must_reference_only_Contracts()
    {
        var manifest = ArchitectureTestContext.ReadProjectManifest(
            "src/CloudEdge/AccountantHub.Portal.Api/AccountantHub.Portal.Api.csproj");

        var forbidden = manifest.ProjectReferences
            .Where(r => ForbiddenLocalCoreProjects.Contains(r, StringComparer.Ordinal))
            .ToList();

        Assert.True(
            forbidden.Count == 0,
            $"[ARCH-02] Portal.Api must never reference LocalCore projects. Found: {string.Join(", ", forbidden)}");

        Assert.Equal(ExpectedContractsOnly, manifest.ProjectReferences);
    }

    [Fact]
    public void ARCH_02_PortalApi_assembly_must_have_zero_direct_or_transitive_LocalCore_references()
    {
        using var cecilAssembly = ArchitectureTestContext.ReadControlledAssembly("AccountantHub.Portal.Api");
        var directBadRefs = cecilAssembly.MainModule.AssemblyReferences
            .Select(r => r.Name)
            .Where(name => ForbiddenLocalCoreProjects.Contains(name, StringComparer.Ordinal))
            .ToList();

        Assert.True(
            directBadRefs.Count == 0,
            $"[ARCH-02] Portal.Api compiled assembly references forbidden LocalCore assemblies: {string.Join(", ", directBadRefs)}");

        var runtimeAssembly = ArchitectureTestContext.LoadRuntimeAssembly("AccountantHub.Portal.Api");
        var result = Types.InAssembly(runtimeAssembly)
            .ShouldNot()
            .HaveDependencyOnAny(ForbiddenLocalCoreProjects)
            .GetResult();

        Assert.True(
            result.IsSuccessful,
            $"[ARCH-02] Portal.Api types depend on forbidden LocalCore namespaces: {string.Join(", ", result.FailingTypeNames ?? [])}");
    }
}
