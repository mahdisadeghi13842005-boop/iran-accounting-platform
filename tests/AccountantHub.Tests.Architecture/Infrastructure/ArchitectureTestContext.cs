using System.Reflection;
using System.Text.Json;
using System.Xml.Linq;
using Mono.Cecil;

namespace AccountantHub.Tests.Architecture.Infrastructure;

internal static class ArchitectureTestContext
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public static string RepoRoot { get; } = LocateRepoRoot();

    public static string BuildConfiguration { get; } = DetectBuildConfiguration();

    private static string LocateRepoRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            if (File.Exists(Path.Combine(current.FullName, "AccountantHub.slnx")))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        throw new InvalidOperationException(
            $"Unable to locate repository root containing AccountantHub.slnx starting from '{AppContext.BaseDirectory}'.");
    }

    private static string DetectBuildConfiguration()
    {
        var normalized = AppContext.BaseDirectory.Replace('\\', '/');
        return normalized.Contains("/Release/", StringComparison.OrdinalIgnoreCase) ? "Release" : "Debug";
    }

    public static string GetProjectPath(string relativePath) =>
        Path.Combine(RepoRoot, relativePath.Replace('/', Path.DirectorySeparatorChar));

    public static IReadOnlyList<string> GetSolutionProjectPaths()
    {
        var slnxPath = Path.Combine(RepoRoot, "AccountantHub.slnx");
        var doc = XDocument.Load(slnxPath);
        return doc.Descendants("Project")
            .Select(p => p.Attribute("Path")?.Value)
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Select(v => v!.Replace('\\', '/'))
            .ToList();
    }

    public static ProjectManifest ReadProjectManifest(string relativeCsprojPath)
    {
        var fullPath = GetProjectPath(relativeCsprojPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"Project file not found: {fullPath}", fullPath);
        }

        var doc = XDocument.Load(fullPath);

        var projectReferences = doc.Descendants("ProjectReference")
            .Select(x => x.Attribute("Include")?.Value)
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Select(v => Path.GetFileNameWithoutExtension(v!.Replace('\\', '/')))
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToList();

        var packageReferences = doc.Descendants("PackageReference")
            .Select(x => x.Attribute("Include")?.Value)
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Select(v => v!)
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToList();

        return new ProjectManifest(
            Path.GetFileNameWithoutExtension(fullPath),
            relativeCsprojPath,
            projectReferences,
            packageReferences);
    }

    public static Assembly LoadRuntimeAssembly(string assemblyName) =>
        Assembly.Load(assemblyName);

    public static AssemblyDefinition ReadControlledAssembly(string assemblyName)
    {
        var path = Path.Combine(AppContext.BaseDirectory, $"{assemblyName}.dll");
        if (!File.Exists(path))
        {
            throw new FileNotFoundException(
                $"Controlled assembly '{assemblyName}.dll' was not found at '{path}'.", path);
        }

        return ReadAssemblyFromPath(path);
    }

    public static AssemblyDefinition ReadDesktopAssembly()
    {
        var candidateConfigurations = BuildConfiguration.Equals("Release", StringComparison.OrdinalIgnoreCase)
            ? new[] { "Release", "Debug" }
            : new[] { "Debug", "Release" };

        foreach (var config in candidateConfigurations)
        {
            var candidate = Path.Combine(
                RepoRoot,
                "src",
                "LocalCore",
                "AccountantHub.Desktop",
                "bin",
                config,
                "net10.0-windows",
                "AccountantHub.Desktop.dll");

            if (File.Exists(candidate))
            {
                return ReadAssemblyFromPath(candidate);
            }
        }

        throw new FileNotFoundException(
            "Built assembly 'AccountantHub.Desktop.dll' was not found under src/LocalCore/AccountantHub.Desktop/bin/<Config>/net10.0-windows/. Run 'dotnet build AccountantHub.slnx' before executing architecture tests.");
    }

    private static AssemblyDefinition ReadAssemblyFromPath(string assemblyPath)
    {
        var resolver = new DefaultAssemblyResolver();
        resolver.AddSearchDirectory(Path.GetDirectoryName(assemblyPath)!);
        resolver.AddSearchDirectory(AppContext.BaseDirectory);

        var parameters = new ReaderParameters
        {
            AssemblyResolver = resolver,
            ReadSymbols = false
        };

        return AssemblyDefinition.ReadAssembly(assemblyPath, parameters);
    }

    public static ModuleDependencyRules LoadModuleDependencyRules()
    {
        var rulesPath = Path.Combine(AppContext.BaseDirectory, "Rules", "module-dependencies.json");
        var json = File.ReadAllText(rulesPath);
        var rules = JsonSerializer.Deserialize<ModuleDependencyRules>(json, JsonOptions);
        return rules ?? throw new InvalidOperationException("Failed to deserialize module-dependencies.json.");
    }

    public static SensitiveDataAllowlist LoadSensitiveDataAllowlist()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Rules", "sensitive-data-allowlist.json");
        var json = File.ReadAllText(path);
        var allowlist = JsonSerializer.Deserialize<SensitiveDataAllowlist>(json, JsonOptions);
        return allowlist ?? throw new InvalidOperationException("Failed to deserialize sensitive-data-allowlist.json.");
    }

    public static IEnumerable<TypeDefinition> GetAllDefinedTypes(AssemblyDefinition assembly)
    {
        foreach (var type in assembly.MainModule.Types)
        {
            foreach (var nested in EnumerateTypeTree(type))
            {
                yield return nested;
            }
        }
    }

    private static IEnumerable<TypeDefinition> EnumerateTypeTree(TypeDefinition type)
    {
        yield return type;
        foreach (var nested in type.NestedTypes)
        {
            foreach (var child in EnumerateTypeTree(nested))
            {
                yield return child;
            }
        }
    }

    public static IEnumerable<TypeReference> UnwrapTypeReferences(TypeReference? typeRef)
    {
        if (typeRef is null)
        {
            yield break;
        }

        yield return typeRef;

        if (typeRef is GenericInstanceType genericInstance)
        {
            foreach (var arg in genericInstance.GenericArguments)
            {
                foreach (var nested in UnwrapTypeReferences(arg))
                {
                    yield return nested;
                }
            }

            foreach (var elem in UnwrapTypeReferences(genericInstance.ElementType))
            {
                yield return elem;
            }
        }
        else if (typeRef is TypeSpecification spec)
        {
            foreach (var elem in UnwrapTypeReferences(spec.ElementType))
            {
                yield return elem;
            }
        }
    }

    public static IEnumerable<TypeReference> ExtractAllReferencedTypes(TypeDefinition type)
    {
        foreach (var t in UnwrapTypeReferences(type.BaseType))
        {
            yield return t;
        }

        foreach (var iface in type.Interfaces)
        {
            foreach (var t in UnwrapTypeReferences(iface.InterfaceType))
            {
                yield return t;
            }
        }

        foreach (var gp in type.GenericParameters)
        {
            foreach (var constraint in gp.Constraints)
            {
                foreach (var t in UnwrapTypeReferences(constraint.ConstraintType))
                {
                    yield return t;
                }
            }
        }

        foreach (var attr in type.CustomAttributes)
        {
            foreach (var t in UnwrapTypeReferences(attr.AttributeType))
            {
                yield return t;
            }
        }

        foreach (var field in type.Fields)
        {
            foreach (var t in UnwrapTypeReferences(field.FieldType))
            {
                yield return t;
            }
        }

        foreach (var prop in type.Properties)
        {
            foreach (var t in UnwrapTypeReferences(prop.PropertyType))
            {
                yield return t;
            }
        }

        foreach (var evt in type.Events)
        {
            foreach (var t in UnwrapTypeReferences(evt.EventType))
            {
                yield return t;
            }
        }

        foreach (var method in type.Methods)
        {
            foreach (var t in UnwrapTypeReferences(method.ReturnType))
            {
                yield return t;
            }

            foreach (var param in method.Parameters)
            {
                foreach (var t in UnwrapTypeReferences(param.ParameterType))
                {
                    yield return t;
                }
            }

            foreach (var gp in method.GenericParameters)
            {
                foreach (var constraint in gp.Constraints)
                {
                    foreach (var t in UnwrapTypeReferences(constraint.ConstraintType))
                    {
                        yield return t;
                    }
                }
            }

            if (!method.HasBody)
            {
                continue;
            }

            foreach (var variable in method.Body.Variables)
            {
                foreach (var t in UnwrapTypeReferences(variable.VariableType))
                {
                    yield return t;
                }
            }

            foreach (var instr in method.Body.Instructions)
            {
                switch (instr.Operand)
                {
                    case TypeReference tr:
                        foreach (var t in UnwrapTypeReferences(tr))
                        {
                            yield return t;
                        }

                        break;

                    case GenericInstanceMethod gim:
                        foreach (var t in UnwrapTypeReferences(gim.DeclaringType))
                        {
                            yield return t;
                        }

                        foreach (var t in UnwrapTypeReferences(gim.ReturnType))
                        {
                            yield return t;
                        }

                        foreach (var ga in gim.GenericArguments)
                        {
                            foreach (var t in UnwrapTypeReferences(ga))
                            {
                                yield return t;
                            }
                        }

                        break;

                    case MethodReference mr:
                        foreach (var t in UnwrapTypeReferences(mr.DeclaringType))
                        {
                            yield return t;
                        }

                        foreach (var t in UnwrapTypeReferences(mr.ReturnType))
                        {
                            yield return t;
                        }

                        foreach (var p in mr.Parameters)
                        {
                            foreach (var t in UnwrapTypeReferences(p.ParameterType))
                            {
                                yield return t;
                            }
                        }

                        break;

                    case FieldReference fr:
                        foreach (var t in UnwrapTypeReferences(fr.DeclaringType))
                        {
                            yield return t;
                        }

                        foreach (var t in UnwrapTypeReferences(fr.FieldType))
                        {
                            yield return t;
                        }

                        break;

                    case CallSite cs:
                        foreach (var t in UnwrapTypeReferences(cs.ReturnType))
                        {
                            yield return t;
                        }

                        foreach (var p in cs.Parameters)
                        {
                            foreach (var t in UnwrapTypeReferences(p.ParameterType))
                            {
                                yield return t;
                            }
                        }

                        break;
                }
            }
        }
    }

    public static string GetEnclosingTopLevelNamespace(TypeDefinition type)
    {
        var current = type;
        while (current.DeclaringType is not null)
        {
            current = current.DeclaringType;
        }

        return current.Namespace ?? string.Empty;
    }
}

internal sealed record ProjectManifest(
    string ProjectName,
    string RelativePath,
    IReadOnlyList<string> ProjectReferences,
    IReadOnlyList<string> PackageReferences);

internal sealed record ModuleDependencyRules(
    string SchemaVersion,
    Dictionary<string, List<string>> DomainModules,
    Dictionary<string, List<string>> ApplicationModules);

internal sealed record SensitiveDataAllowlist(
    string SchemaVersion,
    string Description,
    List<AllowedSensitiveField> AllowedEdgeSensitiveFields);

internal sealed record AllowedSensitiveField(
    string TypeFullName,
    string PropertyName,
    string ApprovedByAdr,
    string BusinessJustification);
