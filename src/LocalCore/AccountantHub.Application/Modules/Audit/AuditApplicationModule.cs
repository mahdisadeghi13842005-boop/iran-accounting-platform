using AccountantHub.Application.Common;
using AccountantHub.Domain.Modules.Audit;

namespace AccountantHub.Application.Modules.Audit;

/// <summary>
/// Structural skeleton marker for Application module 'Audit' (Tamper-evident audit log contracts, resource access logs, and external audit anchors).
/// No use-case or accounting logic belongs in Work Package 4.1.
/// </summary>
public sealed class AuditApplicationModule : IApplicationModuleMarker
{
    public string ModuleName => typeof(AuditDomainModule).Name;
}
