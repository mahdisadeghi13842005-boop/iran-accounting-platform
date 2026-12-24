using AccountantHub.Domain.Common;

namespace AccountantHub.Domain.Modules.IdentityAccess;

/// <summary>
/// Structural skeleton marker for Domain module 'IdentityAccess' (Memberships, internal roles, permissions, and scope guards).
/// No accounting logic or DDL belongs in Work Package 4.1.
/// </summary>
public sealed class IdentityAccessDomainModule : IDomainModuleMarker
{
    public string ModuleName => "IdentityAccess";
}
