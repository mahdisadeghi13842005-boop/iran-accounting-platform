using AccountantHub.Contracts.Sync;
using Microsoft.Extensions.Hosting;

HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
_ = new SyncContractsMarker("0.4.1");

using IHost host = builder.Build();
await host.RunAsync().ConfigureAwait(false);
