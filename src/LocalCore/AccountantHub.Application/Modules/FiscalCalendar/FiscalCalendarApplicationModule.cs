using AccountantHub.Application.Common;
using AccountantHub.Domain.Modules.FiscalCalendar;

namespace AccountantHub.Application.Modules.FiscalCalendar;

/// <summary>
/// Structural skeleton marker for Application module 'FiscalCalendar' (Fiscal years, fiscal periods, period locking, and controlled reopening).
/// No use-case or accounting logic belongs in Work Package 4.1.
/// </summary>
public sealed class FiscalCalendarApplicationModule : IApplicationModuleMarker
{
    public string ModuleName => typeof(FiscalCalendarDomainModule).Name;
}
