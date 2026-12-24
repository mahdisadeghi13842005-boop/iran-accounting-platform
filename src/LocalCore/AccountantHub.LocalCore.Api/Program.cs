using AccountantHub.Application.Common;
using AccountantHub.Contracts.LocalApi;
using AccountantHub.Infrastructure;
using AccountantHub.Reporting.Abstractions;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
WebApplication app = builder.Build();

app.MapGet("/health", () => Results.Ok(new
{
    service = "AccountantHub.LocalCore.Api",
    status = "skeleton-ready",
    version = "0.4.1",
    application = typeof(IApplicationModuleMarker).Name,
    infrastructure = typeof(InfrastructureAssemblyMarker).Name,
    reporting = typeof(IReportingEngine).Name,
    contracts = typeof(LocalApiContractsMarker).Name
}));

app.Run();
