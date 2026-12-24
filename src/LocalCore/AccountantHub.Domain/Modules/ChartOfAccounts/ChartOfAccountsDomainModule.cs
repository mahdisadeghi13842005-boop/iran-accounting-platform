using AccountantHub.Domain.Common;

namespace AccountantHub.Domain.Modules.ChartOfAccounts;

/// <summary>
/// Structural skeleton marker for Domain module 'ChartOfAccounts' (Layer 1 chart of accounts, standard accounts, and reporting classifications).
/// No accounting logic or DDL belongs in Work Package 4.1.
/// </summary>
public sealed class ChartOfAccountsDomainModule : IDomainModuleMarker
{
    public string ModuleName => "ChartOfAccounts";
}
