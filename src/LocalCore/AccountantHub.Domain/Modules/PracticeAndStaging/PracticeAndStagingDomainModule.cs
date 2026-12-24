using AccountantHub.Domain.Common;

namespace AccountantHub.Domain.Modules.PracticeAndStaging;

/// <summary>
/// Structural skeleton marker for Domain module 'PracticeAndStaging' (Engagements, tasks, documents, and staging intake boundaries).
/// No accounting logic or DDL belongs in Work Package 4.1.
/// </summary>
public sealed class PracticeAndStagingDomainModule : IDomainModuleMarker
{
    public string ModuleName => "PracticeAndStaging";
}
