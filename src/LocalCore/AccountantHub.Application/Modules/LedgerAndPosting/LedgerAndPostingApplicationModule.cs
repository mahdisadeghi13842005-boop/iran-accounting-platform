using AccountantHub.Application.Common;
using AccountantHub.Domain.Modules.LedgerAndPosting;

namespace AccountantHub.Application.Modules.LedgerAndPosting;

/// <summary>
/// Structural skeleton marker for Application module 'LedgerAndPosting' (Layer 3 journal entry lifecycle, multi-version source registration, and templates).
/// No use-case or accounting logic belongs in Work Package 4.1.
/// </summary>
public sealed class LedgerAndPostingApplicationModule : IApplicationModuleMarker
{
    public string ModuleName => typeof(LedgerAndPostingDomainModule).Name;
}
