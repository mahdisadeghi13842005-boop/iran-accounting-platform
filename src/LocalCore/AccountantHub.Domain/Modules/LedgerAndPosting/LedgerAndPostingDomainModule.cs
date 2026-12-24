using AccountantHub.Domain.Common;

namespace AccountantHub.Domain.Modules.LedgerAndPosting;

/// <summary>
/// Structural skeleton marker for Domain module 'LedgerAndPosting' (Layer 3 journal entry lifecycle, multi-version source registration, and templates).
/// No accounting logic or DDL belongs in Work Package 4.1.
/// </summary>
public sealed class LedgerAndPostingDomainModule : IDomainModuleMarker
{
    public string ModuleName => "LedgerAndPosting";
}
