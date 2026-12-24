using AccountantHub.Domain.Common;

namespace AccountantHub.Domain.Modules.Governance;

/// <summary>
/// Structural skeleton marker for Domain module 'Governance' (Maker-Checker, approval policy versions, rule change requests, and audit profiles).
/// No accounting logic or DDL belongs in Work Package 4.1.
/// </summary>
public sealed class GovernanceDomainModule : IDomainModuleMarker
{
    public string ModuleName => "Governance";
}
