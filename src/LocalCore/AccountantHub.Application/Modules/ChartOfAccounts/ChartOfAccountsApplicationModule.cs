using AccountantHub.Application.Common;
using AccountantHub.Domain.Modules.ChartOfAccounts;

namespace AccountantHub.Application.Modules.ChartOfAccounts;

/// <summary>
/// Structural skeleton marker for Application module 'ChartOfAccounts' (Layer 1 chart of accounts, standard accounts, and reporting classifications).
/// No use-case or accounting logic belongs in Work Package 4.1.
/// </summary>
public sealed class ChartOfAccountsApplicationModule : IApplicationModuleMarker
{
    public string ModuleName => typeof(ChartOfAccountsDomainModule).Name;
}
