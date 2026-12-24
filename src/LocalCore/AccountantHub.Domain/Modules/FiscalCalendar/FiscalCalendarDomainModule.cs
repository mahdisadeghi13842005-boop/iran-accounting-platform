using AccountantHub.Domain.Common;

namespace AccountantHub.Domain.Modules.FiscalCalendar;

/// <summary>
/// Structural skeleton marker for Domain module 'FiscalCalendar' (Fiscal years, fiscal periods, period locking, and controlled reopening).
/// No accounting logic or DDL belongs in Work Package 4.1.
/// </summary>
public sealed class FiscalCalendarDomainModule : IDomainModuleMarker
{
    public string ModuleName => "FiscalCalendar";
}
