using AccountantHub.Application.Common;
using AccountantHub.Domain.Modules.IdentityAccess;

namespace AccountantHub.Application.Modules.IdentityAccess;

/// <summary>
/// Structural skeleton marker for Application module 'IdentityAccess' (Memberships, internal roles, permissions, and scope guards).
/// No use-case or accounting logic belongs in Work Package 4.1.
/// </summary>
public sealed class IdentityAccessApplicationModule : IApplicationModuleMarker
{
    public string ModuleName => typeof(IdentityAccessDomainModule).Name;
}
