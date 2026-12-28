using ADGateKeeper.AgentService;
using Microsoft.Extensions.Hosting.WindowsServices;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "ADGateKeeperAgentService";
});

if (WindowsServiceHelpers.IsWindowsService())
{
    builder.Services.AddSingleton<IHostLifetime, HardenedWindowsServiceLifetime>();
}

builder.Services.AddHostedService<WatchdogWorker>();

var host = builder.Build();
await host.RunAsync();
