using AccountantHub.Application.Common;
using AccountantHub.Domain.Modules.CashflowEngine;

namespace AccountantHub.Application.Modules.CashflowEngine;

/// <summary>
/// Structural skeleton marker for Application module 'CashflowEngine' (Layer 3 cash equivalence instruments, cashflow mappings, and allocations).
/// No use-case or accounting logic belongs in Work Package 4.1.
/// </summary>
public sealed class CashflowEngineApplicationModule : IApplicationModuleMarker
{
    public string ModuleName => typeof(CashflowEngineDomainModule).Name;
}
