using AccountantHub.Application.Common;
using AccountantHub.Domain.Modules.YearEndClosing;

namespace AccountantHub.Application.Modules.YearEndClosing;

/// <summary>
/// Structural skeleton marker for Application module 'YearEndClosing' (Layer 3 seven-stage year-end closing coordinator and closing snapshots).
/// No use-case or accounting logic belongs in Work Package 4.1.
/// </summary>
public sealed class YearEndClosingApplicationModule : IApplicationModuleMarker
{
    public string ModuleName => typeof(YearEndClosingDomainModule).Name;
}
