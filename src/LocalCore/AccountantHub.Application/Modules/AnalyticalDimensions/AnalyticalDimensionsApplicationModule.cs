using AccountantHub.Application.Common;
using AccountantHub.Domain.Modules.AnalyticalDimensions;

namespace AccountantHub.Application.Modules.AnalyticalDimensions;

/// <summary>
/// Structural skeleton marker for Application module 'AnalyticalDimensions' (Layer 2 analytical dimensions and three-tier PII protection boundaries).
/// No use-case or accounting logic belongs in Work Package 4.1.
/// </summary>
public sealed class AnalyticalDimensionsApplicationModule : IApplicationModuleMarker
{
    public string ModuleName => typeof(AnalyticalDimensionsDomainModule).Name;
}
