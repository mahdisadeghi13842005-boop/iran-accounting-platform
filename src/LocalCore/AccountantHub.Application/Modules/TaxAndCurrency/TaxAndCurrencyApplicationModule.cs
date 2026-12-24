using AccountantHub.Application.Common;
using AccountantHub.Domain.Modules.TaxAndCurrency;

namespace AccountantHub.Application.Modules.TaxAndCurrency;

/// <summary>
/// Structural skeleton marker for Application module 'TaxAndCurrency' (Layer 3 currencies, exchange rates, tax rules, and revaluation runs).
/// No use-case or accounting logic belongs in Work Package 4.1.
/// </summary>
public sealed class TaxAndCurrencyApplicationModule : IApplicationModuleMarker
{
    public string ModuleName => typeof(TaxAndCurrencyDomainModule).Name;
}
