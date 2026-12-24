using AccountantHub.Tests.Architecture.Infrastructure;
using Xunit;

namespace AccountantHub.Tests.Architecture.Guards;

public sealed class Arch07_08_ModuleDependencyGraphTests
{
    private static readonly HashSet<string> ExpectedModules = new(StringComparer.Ordinal)
    {
        "Common",
        "IdentityAccess",
        "Governance",
        "Audit",
        "FiscalCalendar",
        "ChartOfAccounts",
        "AnalyticalDimensions",
        "PracticeAndStaging",
        "LedgerAndPosting",
        "TaxAndCurrency",
        "CashflowEngine",
        "YearEndClosing"
    };

    [Fact]
    public void ARCH_07a_Declared_and_actual_11_module_graphs_must_have_zero_cycles()
    {
        var rules = ArchitectureTestContext.LoadModuleDependencyRules();

        AssertExpectedModulesPresent("domainModules", rules.DomainModules);
        AssertExpectedModulesPresent("applicationModules", rules.ApplicationModules);

        // 1. Validate declared allowlist graphs themselves are strictly acyclic
        var declaredDomainCycles = DetectCycles(rules.DomainModules);
        Assert.True(
            declaredDomainCycles.Count == 0,
            $"[ARCH-07a] Declared domainModules allowlist contains cycles: {string.Join(" | ", declaredDomainCycles)}");

        var declaredAppCycles = DetectCycles(rules.ApplicationModules);
        Assert.True(
            declaredAppCycles.Count == 0,
            $"[ARCH-07a] Declared applicationModules allowlist contains cycles: {string.Join(" | ", declaredAppCycles)}");

        // 2. Validate actual compiled dependency graphs in Domain and Application
        var actualDomainEdges = ExtractModuleEdges("AccountantHub.Domain", "AccountantHub.Domain");
        var actualDomainCycles = DetectCycles(ToAdjacencyMap(actualDomainEdges));
        Assert.True(
            actualDomainCycles.Count == 0,
            $"[ARCH-07a] Actual Domain module graph contains cycle(s): {string.Join(" | ", actualDomainCycles)}");

        var actualAppEdges = ExtractModuleEdges("AccountantHub.Application", "AccountantHub.Application");
        var actualAppCycles = DetectCycles(ToAdjacencyMap(actualAppEdges));
        Assert.True(
            actualAppCycles.Count == 0,
            $"[ARCH-07a] Actual Application module graph contains cycle(s): {string.Join(" | ", actualAppCycles)}");
    }

    [Fact]
    public void ARCH_07b_Actual_module_edges_must_strictly_conform_to_machine_readable_allowlist()
    {
        var rules = ArchitectureTestContext.LoadModuleDependencyRules();

        ValidateEdgesAgainstAllowlist(
            "Domain",
            ExtractModuleEdges("AccountantHub.Domain", "AccountantHub.Domain"),
            rules.DomainModules);

        ValidateEdgesAgainstAllowlist(
            "Application",
            ExtractModuleEdges("AccountantHub.Application", "AccountantHub.Application"),
            rules.ApplicationModules);
    }

    [Fact]
    public void ARCH_08_YearEndClosing_and_PracticeAndStaging_ownership_boundaries_must_hold()
    {
        var domainEdges = ExtractModuleEdges("AccountantHub.Domain", "AccountantHub.Domain");
        var appEdges = ExtractModuleEdges("AccountantHub.Application", "AccountantHub.Application");

        AssertNoEdge(domainEdges, "PracticeAndStaging", "LedgerAndPosting", "Domain");
        AssertNoEdge(domainEdges, "YearEndClosing", "LedgerAndPosting", "Domain");
        AssertNoEdge(domainEdges, "LedgerAndPosting", "YearEndClosing", "Domain");
        AssertNoEdge(domainEdges, "LedgerAndPosting", "PracticeAndStaging", "Domain");

        AssertNoEdge(appEdges, "LedgerAndPosting", "YearEndClosing", "Application");
        AssertNoEdge(appEdges, "LedgerAndPosting", "PracticeAndStaging", "Application");
    }

    private static void AssertNoEdge(
        IReadOnlyList<ModuleEdgeEvidence> edges,
        string fromModule,
        string toModule,
        string layer)
    {
        var matches = edges
            .Where(e => e.FromModule == fromModule && e.ToModule == toModule)
            .Select(e => $"{e.SourceType} -> {e.TargetType}")
            .ToList();

        Assert.True(
            matches.Count == 0,
            $"[ARCH-08] Forbidden ownership edge {fromModule} -> {toModule} in {layer}: {string.Join(", ", matches)}");
    }

    private static void AssertExpectedModulesPresent(string sectionName, Dictionary<string, List<string>> map)
    {
        var actualKeys = map.Keys.ToHashSet(StringComparer.Ordinal);
        Assert.True(
            actualKeys.SetEquals(ExpectedModules),
            $"[ARCH-07] Section '{sectionName}' in module-dependencies.json must define exact 11 modules + Common.");
    }

    private static void ValidateEdgesAgainstAllowlist(
        string layerName,
        IReadOnlyList<ModuleEdgeEvidence> actualEdges,
        Dictionary<string, List<string>> allowlist)
    {
        var forbiddenEdges = new List<string>();

        foreach (var edge in actualEdges)
        {
            if (!allowlist.TryGetValue(edge.FromModule, out var allowedTargets) ||
                !allowedTargets.Contains(edge.ToModule, StringComparer.Ordinal))
            {
                forbiddenEdges.Add(
                    $"{layerName}: {edge.FromModule} -> {edge.ToModule} ({edge.SourceType} references {edge.TargetType})");
            }
        }

        Assert.True(
            forbiddenEdges.Count == 0,
            $"[ARCH-07b] Unauthorized module dependency edge(s) outside module-dependencies.json:\n{string.Join(Environment.NewLine, forbiddenEdges.Distinct())}");
    }

    private static IReadOnlyList<ModuleEdgeEvidence> ExtractModuleEdges(string assemblyName, string rootNamespace)
    {
        using var assembly = ArchitectureTestContext.ReadControlledAssembly(assemblyName);
        var edges = new List<ModuleEdgeEvidence>();
        var unknownModules = new HashSet<string>(StringComparer.Ordinal);

        foreach (var type in ArchitectureTestContext.GetAllDefinedTypes(assembly))
        {
            var sourceNs = ArchitectureTestContext.GetEnclosingTopLevelNamespace(type);
            var sourceModule = ResolveModuleName(sourceNs, rootNamespace);
            if (sourceModule is null)
            {
                continue;
            }

            if (!ExpectedModules.Contains(sourceModule))
            {
                unknownModules.Add($"{sourceModule} ({type.FullName})");
                continue;
            }

            foreach (var referenced in ArchitectureTestContext.ExtractAllReferencedTypes(type))
            {
                var targetNs = referenced.Namespace ?? string.Empty;
                var targetModule = ResolveModuleName(targetNs, rootNamespace);
                if (targetModule is null || targetModule.Equals(sourceModule, StringComparison.Ordinal))
                {
                    continue;
                }

                edges.Add(new ModuleEdgeEvidence(sourceModule, targetModule, type.FullName, referenced.FullName));
            }
        }

        Assert.True(
            unknownModules.Count == 0,
            $"[ARCH-07] Unregistered module namespace(s) found in {assemblyName}: {string.Join(", ", unknownModules)}");

        return edges;
    }

    private static string? ResolveModuleName(string fullNamespace, string rootNamespace)
    {
        var commonPrefix = $"{rootNamespace}.Common";
        if (fullNamespace.Equals(commonPrefix, StringComparison.Ordinal) ||
            fullNamespace.StartsWith(commonPrefix + ".", StringComparison.Ordinal))
        {
            return "Common";
        }

        var modulesPrefix = $"{rootNamespace}.Modules.";
        if (!fullNamespace.StartsWith(modulesPrefix, StringComparison.Ordinal))
        {
            return null;
        }

        var remainder = fullNamespace[modulesPrefix.Length..];
        var dotIndex = remainder.IndexOf('.', StringComparison.Ordinal);
        return dotIndex < 0 ? remainder : remainder[..dotIndex];
    }

    private static Dictionary<string, List<string>> ToAdjacencyMap(IReadOnlyList<ModuleEdgeEvidence> edges)
    {
        var map = ExpectedModules.ToDictionary(m => m, _ => new List<string>(), StringComparer.Ordinal);
        foreach (var edge in edges)
        {
            if (map.TryGetValue(edge.FromModule, out var targets) &&
                !targets.Contains(edge.ToModule, StringComparer.Ordinal))
            {
                targets.Add(edge.ToModule);
            }
        }

        return map;
    }

    private static List<string> DetectCycles(Dictionary<string, List<string>> graph)
    {
        var state = new Dictionary<string, int>(StringComparer.Ordinal);
        var stack = new List<string>();
        var cycles = new List<string>();

        void Dfs(string node)
        {
            state[node] = 1;
            stack.Add(node);

            if (graph.TryGetValue(node, out var neighbors))
            {
                foreach (var next in neighbors)
                {
                    state.TryGetValue(next, out var nextState);
                    if (nextState == 1)
                    {
                        var cycleStart = stack.IndexOf(next);
                        var cyclePath = string.Join(" -> ", stack.Skip(cycleStart).Append(next));
                        cycles.Add(cyclePath);
                    }
                    else if (nextState == 0)
                    {
                        Dfs(next);
                    }
                }
            }

            stack.RemoveAt(stack.Count - 1);
            state[node] = 2;
        }

        foreach (var node in graph.Keys)
        {
            if (!state.TryGetValue(node, out var nodeState) || nodeState == 0)
            {
                Dfs(node);
            }
        }

        return cycles;
    }

    private sealed record ModuleEdgeEvidence(
        string FromModule,
        string ToModule,
        string SourceType,
        string TargetType);
}
