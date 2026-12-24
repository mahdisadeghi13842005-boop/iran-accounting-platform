using AccountantHub.Domain.Common;

namespace AccountantHub.Domain.Modules.AnalyticalDimensions;

/// <summary>
/// Structural skeleton marker for Domain module 'AnalyticalDimensions' (Layer 2 analytical dimensions and three-tier PII protection boundaries).
/// No accounting logic or DDL belongs in Work Package 4.1.
/// </summary>
public sealed class AnalyticalDimensionsDomainModule : IDomainModuleMarker
{
    public string ModuleName => "AnalyticalDimensions";
}
