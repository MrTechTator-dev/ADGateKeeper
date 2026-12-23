using System.Net;
using System.Net.Http.Json;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using ADGateKeeper.AgentService.Win32;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Config;
using ADGateKeeper.Shared.Contracts;
using ADGateKeeper.Shared.Security;

namespace ADGateKeeper.AgentService;

public sealed class WatchdogWorker : BackgroundService
{
    private readonly ILogger<WatchdogWorker> _logger;
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private AgentConfig _config = new();
    private HttpClient? _http;
    private readonly SemaphoreSlim _wakeSignal = new(0, 1);

    public WatchdogWorker(ILogger<WatchdogWorker> logger)
    {
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Harden the Watchdog Service process DACL so only SYSTEM and Built-in Administrators have access
        if (ProcessHardening.HardenCurrentProcessDacl(out var daclErr))
        {
            _logger.LogInformation("Applied protected process DACL (SYSTEM & Administrators only) to Watchdog Service.");
        }
        else if (daclErr != 0)
        {
            _logger.LogWarning("Could not apply protected process DACL to Watchdog Service (Win32 error {Err}).", daclErr);
        }

        _config = AgentConfig.Load();
        _http = CreateClient(_config);
        var agentExePath = Path.Combine(AppContext.BaseDirectory, "ADGateKeeper.Agent.exe");

        NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
        _logger.LogInformation("ADGateKeeper Watchdog Service v{Ver} started on {Machine}. Target Server: {Url}",
            ProductVersion.Current, Environment.MachineName, _config.ServerUrl);

        try
        {
            var protectionTask = RunFastSessionProtectionLoopAsync(agentExePath, stoppingToken);
            var syncTask = RunServerSyncLoopAsync(stoppingToken);
            await Task.WhenAll(protectionTask, syncTask);
        }
        finally
        {
            NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
        }
    }

    /// <summary>
    /// Runs every 1.5s locally from system boot: ensures a tamper-protected SYSTEM-owned ADGateKeeper.Agent.exe
    /// is immediately launched into every active desktop session on logon and instantly restored if terminated by an admin.
    /// </summary>
    private async Task RunFastSessionProtectionLoopAsync(string agentExePath, CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (File.Exists(agentExePath))
                {
                    var sessions = WtsNative.EnumerateUserSessions();
                    foreach (var sess in sessions.Where(s => s.Status == SessionStatus.Active))
                    {
                        if (!WtsNative.IsProtectedAgentRunningInSession(sess.WindowsSessionId, agentExePath))
                        {
                            _logger.LogInformation(
                                "Launching protected SYSTEM ADGateKeeper.Agent in Session #{Id} ({User})...",
                                sess.WindowsSessionId, sess.Username);

                            var (launched, win32Err) = WtsNative.LaunchProtectedSystemAgentInSession(sess.WindowsSessionId, agentExePath);
                            if (!launched)
                            {
                                _logger.LogWarning(
                                    "Could not launch protected Agent in Session #{Id} yet (Win32 error {Err}); will retry.",
                                    sess.WindowsSessionId, win32Err);
                            }
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Fast session protection loop error: {Message}", ex.Message);
            }

            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(1500), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task RunServerSyncLoopAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var interval = 12;
            try
            {
                var sessions = WtsNative.EnumerateUserSessions();
                var req = new WatchdogSyncRequest
                {
                    MachineName = Environment.MachineName,
                    IpAddress = GetPrimaryIpv4(),
                    OsVersion = $"Windows {Environment.OSVersion.Version}",
                    ServiceVersion = ProductVersion.Current,
                    LocalSessions = sessions
                };

                if (_http is not null)
                {
                    using var resp = await _http.PostAsJsonAsync("api/v1/agent/watchdog-sync", req, JsonOpts, stoppingToken);
                    if (resp.IsSuccessStatusCode)
                    {
                        var sync = await resp.Content.ReadFromJsonAsync<WatchdogSyncResponse>(JsonOpts, stoppingToken);
                        if (sync is not null)
                        {
                            interval = Math.Clamp(sync.SyncIntervalSeconds, 8, 60);

                            if (sync.EnforcementMode == EnforcementMode.Enforce && !_config.SimulationMode)
                            {
                                foreach (var winSessId in sync.WindowsSessionIdsToLogoff)
                                {
                                    _logger.LogWarning("Server instructed SYSTEM watchdog to enforce logoff on Session #{Id}.", winSessId);
                                    WtsNative.ForceLogoffSession(winSessId);
                                }
                            }
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Watchdog sync cycle error: {Message}", ex.Message);
            }

            try
            {
                await _wakeSignal.WaitAsync(TimeSpan.FromSeconds(interval), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
    {
        if (e.IsAvailable)
        {
            try { _wakeSignal.Release(); } catch (SemaphoreFullException) { }
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        try
        {
            // Only notify machine shutdown if OS is shutting down or no interactive user sessions remain
            var activeSessions = WtsNative.EnumerateUserSessions();
            if (_http is not null && (Environment.HasShutdownStarted || activeSessions.Count == 0))
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                await _http.PostAsJsonAsync("api/v1/agent/shutdown", new MachineShutdownRequest
                {
                    MachineName = Environment.MachineName,
                    Reason = "Workstation shutting down"
                }, JsonOpts, cts.Token);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Failed to notify Central Server on shutdown: {Message}", ex.Message);
        }

        _http?.Dispose();
        await base.StopAsync(cancellationToken);
    }

    private static HttpClient CreateClient(AgentConfig config)
    {
        var handler = new HttpClientHandler();
        if (config.AllowSelfSignedTls)
            handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;

        var u = string.IsNullOrWhiteSpace(config.ServerUrl) ? "http://localhost:5443" : config.ServerUrl.Trim();
        if (!u.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !u.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            u = "http://" + u;

        var client = new HttpClient(handler)
        {
            BaseAddress = new Uri(u.TrimEnd('/') + "/"),
            Timeout = TimeSpan.FromSeconds(10)
        };
        if (!string.IsNullOrWhiteSpace(config.ApiKey))
            client.DefaultRequestHeaders.Add("X-Api-Key", config.ApiKey.Trim());
        return client;
    }

    private static string GetPrimaryIpv4()
    {
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ua.Address))
                        return ua.Address.ToString();
                }
            }
        }
        catch { }
        return "127.0.0.1";
    }
}
