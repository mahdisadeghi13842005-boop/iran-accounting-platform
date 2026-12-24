using AccountantHub.Contracts.LocalApi;
using Microsoft.Extensions.Hosting;

HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
_ = new LocalApiContractsMarker("0.4.1");

using IHost host = builder.Build();
await host.RunAsync().ConfigureAwait(false);
