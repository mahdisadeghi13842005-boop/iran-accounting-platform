using AccountantHub.Domain.Common;

namespace AccountantHub.Domain.Modules.TaxAndCurrency;

/// <summary>
/// Structural skeleton marker for Domain module 'TaxAndCurrency' (Layer 3 currencies, exchange rates, tax rules, and revaluation runs).
/// No accounting logic or DDL belongs in Work Package 4.1.
/// </summary>
public sealed class TaxAndCurrencyDomainModule : IDomainModuleMarker
{
    public string ModuleName => "TaxAndCurrency";
}
