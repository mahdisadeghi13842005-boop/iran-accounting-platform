using System.Globalization;
using AccountantHub.Tests.Architecture.Infrastructure;
using Mono.Cecil;
using Mono.Cecil.Cil;
using Xunit;

namespace AccountantHub.Tests.Architecture.Guards;

public sealed class Arch09_NoFloatingPointInFinancialAssembliesTests
{
    private static readonly string[] ControlledFinancialAssemblies =
    [
        "AccountantHub.Domain",
        "AccountantHub.Application",
        "AccountantHub.Reporting",
        "AccountantHub.Contracts"
    ];

    private static readonly HashSet<Code> ForbiddenFloatingPointOpcodes =
    [
        Code.Ldc_R4,
        Code.Ldc_R8,
        Code.Conv_R4,
        Code.Conv_R8,
        Code.Conv_R_Un,
        Code.Ldelem_R4,
        Code.Ldelem_R8,
        Code.Stelem_R4,
        Code.Stelem_R8,
        Code.Ldind_R4,
        Code.Ldind_R8,
        Code.Stind_R4,
        Code.Stind_R8
    ];

    [Theory]
    [InlineData("AccountantHub.Domain")]
    [InlineData("AccountantHub.Application")]
    [InlineData("AccountantHub.Reporting")]
    [InlineData("AccountantHub.Contracts")]
    public void ARCH_09_Controlled_financial_assembly_must_contain_zero_float_or_double_usage(string assemblyName)
    {
        Assert.Contains(assemblyName, ControlledFinancialAssemblies);

        using var assembly = ArchitectureTestContext.ReadControlledAssembly(assemblyName);
        var violations = new List<string>();

        // Strictly inspect ONLY types defined inside this controlled project assembly (never external libraries)
        foreach (var type in ArchitectureTestContext.GetAllDefinedTypes(assembly))
        {
            if (type.Name == "<Module>")
            {
                continue;
            }

            // Level 3: Type-level Generic Arguments / Base / Interfaces
            CheckTypeRef(type.BaseType, $"{type.FullName} (BaseType)", violations);
            foreach (var iface in type.Interfaces)
            {
                CheckTypeRef(iface.InterfaceType, $"{type.FullName} (Interface)", violations);
            }

            // Level 1 & 6: Fields & Constants
            foreach (var field in type.Fields)
            {
                CheckTypeRef(field.FieldType, $"{type.FullName}.{field.Name} [Level 1: Field]", violations);
                if (field.HasConstant && field.Constant is float or double)
                {
                    violations.Add($"{type.FullName}.{field.Name} [Level 6: Constant {field.Constant.GetType().Name}]");
                }
            }

            // Level 1: Properties
            foreach (var prop in type.Properties)
            {
                CheckTypeRef(prop.PropertyType, $"{type.FullName}.{prop.Name} [Level 1: Property]", violations);
            }

            foreach (var method in type.Methods)
            {
                var methodLabel = $"{type.FullName}.{method.Name}";

                // Level 2: Method Return Type & Parameters (+ Level 6 Parameter Default Constants)
                CheckTypeRef(method.ReturnType, $"{methodLabel} [Level 2: ReturnType]", violations);
                foreach (var param in method.Parameters)
                {
                    CheckTypeRef(param.ParameterType, $"{methodLabel}({param.Name}) [Level 2: Parameter]", violations);
                    if (param.HasConstant && param.Constant is float or double)
                    {
                        violations.Add($"{methodLabel}({param.Name}) [Level 6: DefaultConstant {param.Constant.GetType().Name}]");
                    }
                }

                if (!method.HasBody)
                {
                    continue;
                }

                // Level 4: IL Local Variables
                foreach (var local in method.Body.Variables)
                {
                    var idx = local.Index.ToString(CultureInfo.InvariantCulture);
                    CheckTypeRef(local.VariableType, $"{methodLabel} [Level 4: LocalVar V_{idx}]", violations);
                }

                // Level 5, 3 & 6: IL Opcodes (ldc.r4, ldc.r8, conv.r4/r8, etc.) and Operands
                foreach (var instr in method.Body.Instructions)
                {
                    var offsetHex = instr.Offset.ToString("X4", CultureInfo.InvariantCulture);
                    if (ForbiddenFloatingPointOpcodes.Contains(instr.OpCode.Code))
                    {
                        violations.Add(
                            $"{methodLabel} [Level 5: IL {instr.OpCode.Name} at IL_{offsetHex} operand={instr.Operand}]");
                    }

                    switch (instr.Operand)
                    {
                        case TypeReference tr:
                            CheckTypeRef(tr, $"{methodLabel} [Level 3/IL TypeRef at IL_{offsetHex}]", violations);
                            break;

                        case GenericInstanceMethod gim:
                            foreach (var ga in gim.GenericArguments)
                            {
                                CheckTypeRef(ga, $"{methodLabel} [Level 3: GenericMethodArg at IL_{offsetHex}]", violations);
                            }

                            CheckMethodCall(gim, methodLabel, offsetHex, violations);
                            break;

                        case MethodReference mr:
                            CheckMethodCall(mr, methodLabel, offsetHex, violations);
                            break;

                        case FieldReference fr:
                            CheckTypeRef(fr.FieldType, $"{methodLabel} [IL FieldRef {fr.Name} at IL_{offsetHex}]", violations);
                            break;
                    }
                }
            }
        }

        Assert.True(
            violations.Count == 0,
            $"[ARCH-09] Forbidden float/double usage in {assemblyName}:\n{string.Join(Environment.NewLine, violations.Distinct())}");
    }

    private static void CheckMethodCall(
        MethodReference mr,
        string callerLabel,
        string offsetHex,
        List<string> violations)
    {
        CheckTypeRef(mr.DeclaringType, $"{callerLabel} [IL Call DeclaringType {mr.FullName} at IL_{offsetHex}]", violations);
        CheckTypeRef(mr.ReturnType, $"{callerLabel} [IL Call ReturnType {mr.FullName} at IL_{offsetHex}]", violations);

        foreach (var p in mr.Parameters)
        {
            CheckTypeRef(p.ParameterType, $"{callerLabel} [IL Call Param {mr.FullName} at IL_{offsetHex}]", violations);
        }
    }

    private static void CheckTypeRef(TypeReference? typeRef, string location, List<string> violations)
    {
        foreach (var unwrapped in ArchitectureTestContext.UnwrapTypeReferences(typeRef))
        {
            if (unwrapped.MetadataType is MetadataType.Single or MetadataType.Double ||
                unwrapped.FullName is "System.Single" or "System.Double")
            {
                violations.Add($"{location} -> {unwrapped.FullName}");
            }
        }
    }
}
