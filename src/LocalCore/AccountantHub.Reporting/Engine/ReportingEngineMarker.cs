using AccountantHub.Domain.Common;
using AccountantHub.Reporting.Abstractions;

namespace AccountantHub.Reporting.Engine;

/// <summary>
/// Structural placeholder for the independent read-only Reporting Engine.
/// Application must never reference types in AccountantHub.Reporting.Engine.
/// </summary>
public sealed class ReportingEngineMarker : IReportingEngine
{
    public string EngineName => "AccountantHub.Reporting.Engine";
    public static Type DomainContractType => typeof(IDomainModuleMarker);
}
