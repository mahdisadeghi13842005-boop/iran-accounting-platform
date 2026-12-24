using AccountantHub.Application.Common;
using AccountantHub.Contracts.LocalApi;
using AccountantHub.Reporting.Abstractions;

namespace AccountantHub.Infrastructure;

public sealed class InfrastructureAssemblyMarker
{
    public static Type ApplicationPortType => typeof(IApplicationModuleMarker);
    public static Type ReportingPortType => typeof(IPdfReportRenderer);
    public static Type ContractsMarkerType => typeof(LocalApiContractsMarker);
}
