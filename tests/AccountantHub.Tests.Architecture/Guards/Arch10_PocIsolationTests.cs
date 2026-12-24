using AccountantHub.Tests.Architecture.Infrastructure;
using Xunit;

namespace AccountantHub.Tests.Architecture.Guards;

public sealed class Arch10_PocIsolationTests
{
    [Fact]
    public void ARCH_10_Main_solution_must_not_include_any_PoC_projects_and_must_contain_exact_14_projects()
    {
        var slnProjects = ArchitectureTestContext.GetSolutionProjectPaths();

        Assert.Equal(14, slnProjects.Count);

        var pocEntries = slnProjects
            .Where(p =>
                p.StartsWith("poc/", StringComparison.OrdinalIgnoreCase) ||
                p.Contains("AccountantHub.PoC", StringComparison.OrdinalIgnoreCase))
            .ToList();

        Assert.True(
            pocEntries.Count == 0,
            $"[ARCH-10] Main solution must never include PoC projects: {string.Join(", ", pocEntries)}");
    }

    [Fact]
    public void ARCH_10_No_src_or_test_project_and_no_main_CI_pipeline_may_reference_PoC_projects()
    {
        var srcAndTestProjects = Directory
            .EnumerateFiles(Path.Combine(ArchitectureTestContext.RepoRoot, "src"), "*.csproj", SearchOption.AllDirectories)
            .Concat(Directory.EnumerateFiles(Path.Combine(ArchitectureTestContext.RepoRoot, "tests"), "*.csproj", SearchOption.AllDirectories))
            .ToList();

        var violations = new List<string>();
        foreach (var csproj in srcAndTestProjects)
        {
            var relative = Path.GetRelativePath(ArchitectureTestContext.RepoRoot, csproj).Replace('\\', '/');
            var manifest = ArchitectureTestContext.ReadProjectManifest(relative);
            var pocRefs = manifest.ProjectReferences
                .Where(r => r.Contains("PoC", StringComparison.OrdinalIgnoreCase))
                .ToList();

            if (pocRefs.Count > 0)
            {
                violations.Add($"{relative} references {string.Join(", ", pocRefs)}");
            }
        }

        Assert.True(
            violations.Count == 0,
            $"[ARCH-10] Production/test projects reference PoC projects:\n{string.Join(Environment.NewLine, violations)}");

        var ciPath = Path.Combine(ArchitectureTestContext.RepoRoot, ".github", "workflows", "ci-main.yml");
        Assert.True(File.Exists(ciPath), "[ARCH-10] Main CI workflow (.github/workflows/ci-main.yml) must exist.");

        var ciContent = File.ReadAllText(ciPath);
        Assert.DoesNotContain("AccountantHub.PoCs.slnx", ciContent, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("AccountantHub.PoC.", ciContent, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ARCH_10_Realm_DirectoryBuildProps_must_explicitly_import_root_DirectoryBuildProps()
    {
        var realmProps = new[]
        {
            "src/LocalCore/Directory.Build.props",
            "src/CloudEdge/Directory.Build.props"
        };

        foreach (var relative in realmProps)
        {
            var fullPath = ArchitectureTestContext.GetProjectPath(relative);
            Assert.True(File.Exists(fullPath), $"Missing required MSBuild file: {relative}");
            var content = File.ReadAllText(fullPath);
            Assert.Contains("GetPathOfFileAbove('Directory.Build.props'", content, StringComparison.Ordinal);
        }
    }
}
