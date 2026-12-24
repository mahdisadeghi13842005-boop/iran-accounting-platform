using AccountantHub.Application.Common;
using AccountantHub.Domain.Modules.Governance;

namespace AccountantHub.Application.Modules.Governance;

/// <summary>
/// Structural skeleton marker for Application module 'Governance' (Maker-Checker, approval policy versions, rule change requests, and audit profiles).
/// No use-case or accounting logic belongs in Work Package 4.1.
/// </summary>
public sealed class GovernanceApplicationModule : IApplicationModuleMarker
{
    public string ModuleName => typeof(GovernanceDomainModule).Name;
}
