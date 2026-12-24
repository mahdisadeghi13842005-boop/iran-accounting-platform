using AccountantHub.Tests.Architecture.Infrastructure;
using NetArchTest.Rules;
using Xunit;

namespace AccountantHub.Tests.Architecture.Guards;

public sealed class Arch04_SyncAgentAndBackupBoundaryTests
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
        "AccountantHub.Desktop"
    ];

    [Theory]
    [InlineData("AccountantHub.SyncAgent", "src/LocalCore/AccountantHub.SyncAgent/AccountantHub.SyncAgent.csproj")]
    [InlineData("AccountantHub.Backup", "src/LocalCore/AccountantHub.Backup/AccountantHub.Backup.csproj")]
    public void ARCH_04_SyncAgent_and_Backup_must_reference_only_Contracts(
        string assemblyName,
        string relativeCsprojPath)
    {
        var manifest = ArchitectureTestContext.ReadProjectManifest(relativeCsprojPath);
        Assert.Equal(ExpectedContractsOnly, manifest.ProjectReferences);

        using var cecilAssembly = ArchitectureTestContext.ReadControlledAssembly(assemblyName);
        var badRefs = cecilAssembly.MainModule.AssemblyReferences
            .Select(r => r.Name)
            .Where(name => ForbiddenProjects.Contains(name, StringComparer.Ordinal))
            .ToList();

        Assert.True(
            badRefs.Count == 0,
            $"[ARCH-04] {assemblyName} references forbidden assemblies: {string.Join(", ", badRefs)}");

        var runtimeAssembly = ArchitectureTestContext.LoadRuntimeAssembly(assemblyName);
        var result = Types.InAssembly(runtimeAssembly)
            .ShouldNot()
            .HaveDependencyOnAny(ForbiddenProjects)
            .GetResult();

        Assert.True(
            result.IsSuccessful,
            $"[ARCH-04] {assemblyName} types depend on forbidden namespaces: {string.Join(", ", result.FailingTypeNames ?? [])}");
    }
}
