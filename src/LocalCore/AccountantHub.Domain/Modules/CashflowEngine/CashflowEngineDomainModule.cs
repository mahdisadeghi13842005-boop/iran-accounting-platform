using AccountantHub.Domain.Common;

namespace AccountantHub.Domain.Modules.CashflowEngine;

/// <summary>
/// Structural skeleton marker for Domain module 'CashflowEngine' (Layer 3 cash equivalence instruments, cashflow mappings, and allocations).
/// No accounting logic or DDL belongs in Work Package 4.1.
/// </summary>
public sealed class CashflowEngineDomainModule : IDomainModuleMarker
{
    public string ModuleName => "CashflowEngine";
}
