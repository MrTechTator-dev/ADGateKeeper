using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Options;

namespace ADGateKeeper.AgentService;

/// <summary>
/// Custom WindowsServiceLifetime that disables SERVICE_ACCEPT_STOP and SERVICE_ACCEPT_PAUSE_CONTINUE
/// at the Windows Service Control Manager level so the "Stop" button is disabled in services.msc
/// and Task Manager, while still honoring clean OS shutdown and authorized ADGateKeeper maintenance stops.
/// </summary>
public sealed class HardenedWindowsServiceLifetime : WindowsServiceLifetime
{
    public HardenedWindowsServiceLifetime(
        IHostEnvironment environment,
        IHostApplicationLifetime applicationLifetime,
        ILoggerFactory loggerFactory,
        IOptions<HostOptions> optionsAccessor,
        IOptions<WindowsServiceLifetimeOptions> windowsServiceOptionsAccessor)
        : base(environment, applicationLifetime, loggerFactory, optionsAccessor, windowsServiceOptionsAccessor)
    {
        if (string.IsNullOrWhiteSpace(ServiceName))
            ServiceName = string.IsNullOrWhiteSpace(windowsServiceOptionsAccessor.Value.ServiceName)
                ? WatchdogWorker.ServiceName
                : windowsServiceOptionsAccessor.Value.ServiceName;
        CanStop = false;
        CanPauseAndContinue = false;
        CanShutdown = true;
    }
}
