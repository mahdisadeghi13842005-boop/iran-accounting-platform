using AccountantHub.Reporting.Abstractions;

namespace AccountantHub.Application.Common;

public interface IApplicationModuleMarker
{
    string ModuleName { get; }
}

/// <summary>
/// Confirms Application interacts with Reporting solely through Reporting.Abstractions.
/// </summary>
public sealed record ApplicationReportingPortReference(Type PortType)
{
    public static ApplicationReportingPortReference Default => new(typeof(IReportingEngine));
}
