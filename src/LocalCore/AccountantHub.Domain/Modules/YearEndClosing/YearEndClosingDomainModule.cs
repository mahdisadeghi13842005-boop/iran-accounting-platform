using AccountantHub.Domain.Common;

namespace AccountantHub.Domain.Modules.YearEndClosing;

/// <summary>
/// Structural skeleton marker for Domain module 'YearEndClosing' (Layer 3 seven-stage year-end closing coordinator and closing snapshots).
/// No accounting logic or DDL belongs in Work Package 4.1.
/// </summary>
public sealed class YearEndClosingDomainModule : IDomainModuleMarker
{
    public string ModuleName => "YearEndClosing";
}
