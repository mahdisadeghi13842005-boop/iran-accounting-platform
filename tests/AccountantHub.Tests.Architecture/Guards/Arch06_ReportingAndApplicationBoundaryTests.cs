using AccountantHub.Tests.Architecture.Infrastructure;
using NetArchTest.Rules;
using Xunit;

namespace AccountantHub.Tests.Architecture.Guards;

public sealed class Arch06_ReportingAndApplicationBoundaryTests
{
    private static readonly string[] ExpectedReportingRefs =
    [
        "AccountantHub.Contracts",
        "AccountantHub.Domain"
    ];

    private static readonly string[] ExpectedApplicationRefs =
    [
        "AccountantHub.Contracts",
        "AccountantHub.Domain",
        "AccountantHub.Reporting"
    ];

    private static readonly string[] ForbiddenPdfEngines =
    [
        "QuestPDF",
        "FastReport",
        "Microsoft.Playwright"
    ];

    private static readonly string[] ForbiddenMutationSuffixes =
    [
        "Command",
        "CommandHandler",
        "Mutator",
        "StateMachine",
        "PostingService",
        "ClosingOrchestrator"
    ];

    [Fact]
    public void ARCH_06_Reporting_must_remain_unidirectional_and_pdf_engine_agnostic()
    {
        var manifest = ArchitectureTestContext.ReadProjectManifest(
            "src/LocalCore/AccountantHub.Reporting/AccountantHub.Reporting.csproj");

        Assert.Equal(ExpectedReportingRefs, manifest.ProjectReferences);

        var forbiddenPackages = manifest.PackageReferences
            .Where(pkg => ForbiddenPdfEngines.Any(p => pkg.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        Assert.True(
            forbiddenPackages.Count == 0,
            $"[ARCH-06] Reporting must not depend on concrete PDF engines: {string.Join(", ", forbiddenPackages)}");

        var reportingAssembly = ArchitectureTestContext.LoadRuntimeAssembly("AccountantHub.Reporting");
        var noReverseDep = Types.InAssembly(reportingAssembly)
            .ShouldNot()
            .HaveDependencyOnAny(
                "AccountantHub.Application",
                "AccountantHub.Infrastructure",
                "AccountantHub.LocalCore.Api",
                "AccountantHub.Desktop",
                "AccountantHub.Portal.Api")
            .GetResult();

        Assert.True(
            noReverseDep.IsSuccessful,
            $"[ARCH-06] Reporting has forbidden reverse dependency: {string.Join(", ", noReverseDep.FailingTypeNames ?? [])}");
    }

    [Fact]
    public void ARCH_06_Application_may_reference_only_Reporting_Abstractions_never_Reporting_Engine_or_Infrastructure()
    {
        var manifest = ArchitectureTestContext.ReadProjectManifest(
            "src/LocalCore/AccountantHub.Application/AccountantHub.Application.csproj");

        Assert.Equal(ExpectedApplicationRefs, manifest.ProjectReferences);

        var badPackages = manifest.PackageReferences
            .Where(pkg =>
                pkg.StartsWith("Npgsql", StringComparison.OrdinalIgnoreCase) ||
                pkg.StartsWith("Microsoft.EntityFrameworkCore", StringComparison.OrdinalIgnoreCase))
            .ToList();

        Assert.True(
            badPackages.Count == 0,
            $"[ARCH-06] Application must not reference database packages: {string.Join(", ", badPackages)}");

        using var appAssembly = ArchitectureTestContext.ReadControlledAssembly("AccountantHub.Application");
        var violations = new List<string>();

        foreach (var type in ArchitectureTestContext.GetAllDefinedTypes(appAssembly))
        {
            foreach (var referenced in ArchitectureTestContext.ExtractAllReferencedTypes(type))
            {
                var ns = referenced.Namespace ?? string.Empty;
                if (ns.Equals("AccountantHub.Reporting.Engine", StringComparison.Ordinal) ||
                    ns.StartsWith("AccountantHub.Reporting.Engine.", StringComparison.Ordinal))
                {
                    violations.Add($"{type.FullName} -> {referenced.FullName} (must only reference Reporting.Abstractions)");
                }

                if (ns.StartsWith("AccountantHub.Infrastructure", StringComparison.Ordinal))
                {
                    violations.Add($"{type.FullName} -> {referenced.FullName} (Application cannot depend on Infrastructure)");
                }
            }
        }

        Assert.True(
            violations.Count == 0,
            $"[ARCH-06] Application boundary violations:\n{string.Join(Environment.NewLine, violations.Distinct())}");
    }

    [Fact]
    public void ARCH_06_Domain_must_not_reference_Reporting_and_Reporting_Abstractions_must_remain_read_only()
    {
        var domainAssembly = ArchitectureTestContext.LoadRuntimeAssembly("AccountantHub.Domain");
        var domainCheck = Types.InAssembly(domainAssembly)
            .ShouldNot()
            .HaveDependencyOn("AccountantHub.Reporting")
            .GetResult();

        Assert.True(
            domainCheck.IsSuccessful,
            $"[ARCH-06] Domain must never depend on Reporting: {string.Join(", ", domainCheck.FailingTypeNames ?? [])}");

        using var reportingCecil = ArchitectureTestContext.ReadControlledAssembly("AccountantHub.Reporting");
        var mutationTypes = ArchitectureTestContext.GetAllDefinedTypes(reportingCecil)
            .Where(t =>
                (t.Namespace ?? string.Empty).StartsWith("AccountantHub.Reporting.Abstractions", StringComparison.Ordinal) &&
                ForbiddenMutationSuffixes.Any(s => t.Name.EndsWith(s, StringComparison.Ordinal)))
            .Select(t => t.FullName)
            .ToList();

        Assert.True(
            mutationTypes.Count == 0,
            $"[ARCH-06] Reporting.Abstractions must remain strictly read-only/request contracts. Found: {string.Join(", ", mutationTypes)}");
    }
}
