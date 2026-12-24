using AccountantHub.Domain.Common;

namespace AccountantHub.Domain.Modules.Audit;

/// <summary>
/// Structural skeleton marker for Domain module 'Audit' (Tamper-evident audit log contracts, resource access logs, and external audit anchors).
/// No accounting logic or DDL belongs in Work Package 4.1.
/// </summary>
public sealed class AuditDomainModule : IDomainModuleMarker
{
    public string ModuleName => "Audit";
}
