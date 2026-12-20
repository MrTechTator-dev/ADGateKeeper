using ADGateKeeper.AgentService;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "ADGateKeeperAgentService";
});
builder.Services.AddHostedService<WatchdogWorker>();

var host = builder.Build();
await host.RunAsync();
