using AccountantHub.Contracts.CloudEdge;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
WebApplication app = builder.Build();

app.MapGet("/health", () => Results.Ok(new
{
    service = "AccountantHub.Portal.Api",
    realm = "CloudEdge",
    status = "skeleton-ready",
    contracts = new CloudEdgeContractsMarker("0.4.1")
}));

app.Run();
