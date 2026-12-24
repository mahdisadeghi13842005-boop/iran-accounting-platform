using AccountantHub.Application.Common;
using AccountantHub.Domain.Modules.PracticeAndStaging;

namespace AccountantHub.Application.Modules.PracticeAndStaging;

/// <summary>
/// Structural skeleton marker for Application module 'PracticeAndStaging' (Engagements, tasks, documents, and staging intake boundaries).
/// No use-case or accounting logic belongs in Work Package 4.1.
/// </summary>
public sealed class PracticeAndStagingApplicationModule : IApplicationModuleMarker
{
    public string ModuleName => typeof(PracticeAndStagingDomainModule).Name;
}
