using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Serialization;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Contracts;

namespace ADGateKeeper.ServerTray.Services;

public sealed class ServerWidgetSnapshot
{
    public string StatusLabel { get; init; } = "CHECKING";
    public string StatusTone { get; init; } = "warn"; // ok, warn, err
    public string ServiceState { get; init; } = "Unknown";
    public bool ServiceInstalled { get; init; }
    public bool ServiceRunning { get; init; }
    public bool HttpHealthy { get; init; }
    public string ServerName { get; init; } = "ADGateKeeper Central Server";
    public string OrganizationName { get; init; } = "ADGateKeeper";
    public string LogoDataUrl { get; init; } = "";
    public string DashboardUrl { get; init; } = "http://localhost:5443";
    public string ModeSummary { get; init; } = "—";
    public int ActiveSessions { get; init; }
    public int OnlineAgents { get; init; }
    public int OfflineAgents { get; init; }
    public int Blocked24h { get; init; }
    public string Uptime { get; init; } = "—";
    public string DatabasePath { get; init; } = "";
    public string DataDirectory { get; init; } = "";
    public string DetailMessage { get; init; } = "";
    public DateTime CheckedAtLocal { get; init; } = DateTime.Now;
}

public sealed class ServerMonitorService : IDisposable
{
    public const string ServiceName = "ADGateKeeperServer";

    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(3) };
    private string _cachedLogoVersion = "";
    private string _cachedLogoDataUrl = "";
    private string _cachedOrgName = "ADGateKeeper";
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public string DataDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "ADGateKeeper", "Server");

    public (int Port, string DbPath) ReadServerConfig()
    {
        var port = 5443;
        var dbPath = Path.Combine(DataDirectory, "adgatekeeper.db");

        try
        {
            var cfgPath = Path.Combine(DataDirectory, "appsettings.production.json");
            if (!File.Exists(cfgPath))
                cfgPath = Path.Combine(AppContext.BaseDirectory, "appsettings.json");

            if (File.Exists(cfgPath))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(cfgPath));
                var root = doc.RootElement;
                if (root.TryGetProperty("Server", out var srv) && srv.TryGetProperty("Urls", out var urls))
                {
                    var u = urls.GetString() ?? "";
                    var colon = u.LastIndexOf(':');
                    if (colon > 0 && int.TryParse(u[(colon + 1)..].TrimEnd('/'), out var parsedPort))
                        port = parsedPort;
                }
                if (root.TryGetProperty("Database", out var db) && db.TryGetProperty("Path", out var dp) && !string.IsNullOrWhiteSpace(dp.GetString()))
                {
                    dbPath = dp.GetString()!;
                }
            }
        }
        catch { }

        return (port, dbPath);
    }

    public async Task<ServerWidgetSnapshot> PollStatusAsync(CancellationToken ct = default)
    {
        var (port, configuredDbPath) = ReadServerConfig();
        var dashUrl = $"http://localhost:{port}";

        var (svcInstalled, svcRunning, svcStateText) = QueryServiceState();

        try
        {
            using var resp = await _http.GetAsync($"http://127.0.0.1:{port}/health/details", ct);
            if (resp.IsSuccessStatusCode)
            {
                var d = await resp.Content.ReadFromJsonAsync<ServerLocalStatusDto>(JsonOpts, ct);
                if (d is not null)
                {
                    var up = DateTime.UtcNow - d.StartedAtUtc;
                    var uptimeStr = up.TotalDays >= 1
                        ? $"{(int)up.TotalDays}d {up.Hours:D2}h {up.Minutes:D2}m"
                        : $"{(int)up.TotalHours:D2}h {up.Minutes:D2}m {up.Seconds:D2}s";

                    var isWarnMode = d.EnforcementMode != EnforcementMode.Enforce;
                    var targetLogoVer = string.IsNullOrWhiteSpace(d.BrandLogoVersion) ? "default" : d.BrandLogoVersion;
                    if (!string.Equals(targetLogoVer, _cachedLogoVersion, StringComparison.Ordinal))
                    {
                        try
                        {
                            using var bResp = await _http.GetAsync($"http://127.0.0.1:{port}/api/v1/branding", ct);
                            if (bResp.IsSuccessStatusCode)
                            {
                                var branding = await bResp.Content.ReadFromJsonAsync<BrandingDto>(JsonOpts, ct);
                                if (branding is not null)
                                {
                                    _cachedLogoVersion = branding.LogoVersion;
                                    _cachedLogoDataUrl = branding.LogoDataUrl ?? string.Empty;
                                    _cachedOrgName = string.IsNullOrWhiteSpace(branding.OrganizationName) ? "ADGateKeeper" : branding.OrganizationName;
                                }
                            }
                        }
                        catch { }
                    }

                    return new ServerWidgetSnapshot
                    {
                        StatusLabel = d.EnforcementMode == EnforcementMode.WarnOnly ? "WARN ONLY" :
                                      d.EnforcementMode == EnforcementMode.Disabled ? "MONITOR ONLY" : "RUNNING",
                        StatusTone = isWarnMode ? "warn" : "ok",
                        ServiceState = svcStateText,
                        ServiceInstalled = svcInstalled,
                        ServiceRunning = svcRunning,
                        HttpHealthy = true,
                        ServerName = d.ServerName,
                        OrganizationName = _cachedOrgName,
                        LogoDataUrl = _cachedLogoDataUrl,
                        DashboardUrl = dashUrl,
                        ModeSummary = $"{d.EnforcementMode}  ·  Default Max {d.DefaultMaxSessions}",
                        ActiveSessions = d.ActiveSessionsCount,
                        OnlineAgents = d.OnlineAgentsCount,
                        OfflineAgents = d.OfflineAgentsCount,
                        Blocked24h = d.BlockedLast24h,
                        Uptime = uptimeStr,
                        DatabasePath = string.IsNullOrWhiteSpace(d.DatabasePath) ? configuredDbPath : d.DatabasePath,
                        DataDirectory = DataDirectory,
                        DetailMessage = d.OfflineAgentsCount > 0
                            ? $"Central Server is healthy. {d.OfflineAgentsCount} managed endpoint(s) currently disconnected/offline."
                            : "Central Server is healthy and accepting endpoint check-ins.",
                        CheckedAtLocal = DateTime.Now
                    };
                }
            }
        }
        catch (Exception ex)
        {
            return new ServerWidgetSnapshot
            {
                StatusLabel = svcRunning ? "STARTING" : "STOPPED",
                StatusTone = svcRunning ? "warn" : "err",
                ServiceState = svcStateText,
                ServiceInstalled = svcInstalled,
                ServiceRunning = svcRunning,
                HttpHealthy = false,
                DashboardUrl = dashUrl,
                DatabasePath = configuredDbPath,
                DataDirectory = DataDirectory,
                DetailMessage = svcRunning
                    ? $"Service is running, waiting for HTTP endpoint on port {port} ({ex.Message})."
                    : "ADGateKeeper Central Server is stopped. Click Start Service to resume enforcement.",
                CheckedAtLocal = DateTime.Now
            };
        }

        return new ServerWidgetSnapshot
        {
            StatusLabel = "DEGRADED",
            StatusTone = "warn",
            ServiceState = svcStateText,
            ServiceInstalled = svcInstalled,
            ServiceRunning = svcRunning,
            HttpHealthy = false,
            DashboardUrl = dashUrl,
            DatabasePath = configuredDbPath,
            DataDirectory = DataDirectory,
            DetailMessage = $"Unexpected response from local server on port {port}.",
            CheckedAtLocal = DateTime.Now
        };
    }

    public async Task<(bool Ok, string Message)> ControlServiceAsync(string action)
    {
        var (installed, _, _) = QueryServiceState();
        if (!installed)
            return (false, "ADGateKeeperServer Windows Service is not installed on this computer.");

        if (IsAdministrator())
        {
            return await Task.Run(() =>
            {
                try
                {
                    using var sc = new ServiceController(ServiceName);
                    if (action == "start")
                    {
                        if (sc.Status != ServiceControllerStatus.Running)
                        {
                            sc.Start();
                            sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
                        }
                        return (true, "ADGateKeeper Central Server service started.");
                    }
                    if (action == "stop")
                    {
                        if (sc.Status != ServiceControllerStatus.Stopped)
                        {
                            sc.Stop();
                            sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(25));
                        }
                        return (true, "ADGateKeeper Central Server service stopped.");
                    }
                    if (action == "restart")
                    {
                        if (sc.Status != ServiceControllerStatus.Stopped)
                        {
                            sc.Stop();
                            sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(25));
                        }
                        sc.Start();
                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
                        return (true, "ADGateKeeper Central Server service restarted.");
                    }
                    return (false, $"Unknown action: {action}");
                }
                catch (Exception ex)
                {
                    return (false, ex.Message);
                }
            });
        }

        // Not elevated — invoke elevated PowerShell command via UAC prompt
        try
        {
            var psCmd = action switch
            {
                "start" => $"Start-Service -Name '{ServiceName}'",
                "stop" => $"Stop-Service -Name '{ServiceName}' -Force",
                "restart" => $"Restart-Service -Name '{ServiceName}' -Force",
                _ => string.Empty
            };
            if (string.IsNullOrEmpty(psCmd)) return (false, "Invalid service action.");

            var proc = Process.Start(new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -WindowStyle Hidden -Command \"{psCmd}\"",
                Verb = "runas",
                UseShellExecute = true
            });
            if (proc is not null)
                await proc.WaitForExitAsync();

            return (proc?.ExitCode == 0, proc?.ExitCode == 0 ? $"Service {action} completed." : $"Service {action} failed (exit code {proc?.ExitCode}).");
        }
        catch (Exception ex)
        {
            return (false, $"Operation canceled or failed: {ex.Message}");
        }
    }

    private static (bool Installed, bool Running, string Text) QueryServiceState()
    {
        try
        {
            var svc = ServiceController.GetServices().FirstOrDefault(s => s.ServiceName.Equals(ServiceName, StringComparison.OrdinalIgnoreCase));
            if (svc is null)
                return (false, false, "Not Installed (Standalone)");
            using (svc)
            {
                return (true, svc.Status == ServiceControllerStatus.Running, svc.Status.ToString());
            }
        }
        catch
        {
            return (false, false, "Unknown");
        }
    }

    private static bool IsAdministrator()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public void Dispose() => _http.Dispose();
}
