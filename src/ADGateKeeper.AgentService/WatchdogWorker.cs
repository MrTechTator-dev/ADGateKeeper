using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Http.Json;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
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
    public const string ServiceName = "ADGateKeeperAgentService";

    private readonly ILogger<WatchdogWorker> _logger;
    private readonly IHostApplicationLifetime _appLifetime;
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly object _httpLock = new();
    private readonly object _logLock = new();
    private readonly FileSystemLockGuard _installLockGuard = new();
    private readonly FileSystemLockGuard _configLockGuard = new();
    private AgentConfig _config = new();
    private HttpClient? _http;
    private readonly SemaphoreSlim _wakeSignal = new(0, 1);
    private readonly HashSet<int> _knownProtectedSessions = new();
    private volatile bool _maintenanceStopRequested;
    private int _aclEnforcementInProgress;

    private static string AgentDataDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "ADGateKeeper", "Agent");

    private void WriteWatchdogLog(string level, string message)
    {
        try
        {
            var logDir = string.IsNullOrWhiteSpace(_config.LogDirectory)
                ? Path.Combine(AgentDataDir, "Logs")
                : _config.LogDirectory;
            Directory.CreateDirectory(logDir);
            var file = Path.Combine(logDir, $"watchdog-{DateTime.UtcNow:yyyy-MM-dd}.log");
            var line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} [{level}] {message}{Environment.NewLine}";
            lock (_logLock) File.AppendAllText(file, line);
        }
        catch { }
    }

    public WatchdogWorker(ILogger<WatchdogWorker> logger, IHostApplicationLifetime appLifetime)
    {
        _logger = logger;
        _appLifetime = appLifetime;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Yield immediately so Windows Service Control Manager receives SERVICE_RUNNING in <50ms at system boot
        await Task.Yield();

        // Harden the Watchdog Service process DACL so standard users & normal admin handles cannot terminate it
        if (ProcessHardening.HardenCurrentProcessDacl(out var daclErr))
        {
            _logger.LogInformation("Applied hardened process DACL (SYSTEM full control only) to Watchdog Service.");
        }
        else if (daclErr != 0)
        {
            _logger.LogWarning("Could not apply protected process DACL to Watchdog Service (Win32 error {Err}).", daclErr);
        }

        ReloadConfiguration();
        try { Directory.CreateDirectory(FileSystemLockGuard.AgentRuntimeExtractDir); } catch { }
        var agentExePath = Path.Combine(AppContext.BaseDirectory, "ADGateKeeper.Agent.exe");

        // Acquire fast kernel-level anti-delete/anti-rename locks immediately; apply recursive NTFS ACLs asynchronously
        ApplyFileSystemTamperFortress(initial: true, enforceAcls: true);

        NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
        _logger.LogInformation("ADGateKeeper Watchdog Service v{Ver} started on {Machine}. Target Server: {Url}",
            ProductVersion.Current, Environment.MachineName, _config.ServerUrl);
        WriteWatchdogLog("INFO", $"Watchdog Service v{ProductVersion.Current} started on {Environment.MachineName} (System={ProcessHardening.IsRunningAsSystem()}, BaseDir={AppContext.BaseDirectory}, Target={_config.ServerUrl})");

        try
        {
            var pipeTask = RunAdminMaintenancePipeLoopAsync(stoppingToken);
            var protectionTask = RunFastSessionProtectionLoopAsync(agentExePath, stoppingToken);
            var syncTask = RunServerSyncLoopAsync(stoppingToken);
            await Task.WhenAll(pipeTask, protectionTask, syncTask);
        }
        finally
        {
            NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
            _installLockGuard.Dispose();
            _configLockGuard.Dispose();
        }
    }

    private void ApplyFileSystemTamperFortress(bool initial, bool enforceAcls)
    {
        if (_maintenanceStopRequested || File.Exists(ProcessHardening.MaintenanceMarkerPath))
            return;

        var lockedFiles = _installLockGuard.LockDirectoryAndAllFiles(AppContext.BaseDirectory);
        _configLockGuard.LockFile(AgentConfig.DefaultConfigPath);

        if (initial)
        {
            _logger.LogInformation(
                "Filesystem Tamper Fortress active: locked {Files} binary file(s) and {Dirs} directory handle(s) in {Dir} + config lock.",
                lockedFiles, _installLockGuard.LockedDirectoryCount, AppContext.BaseDirectory);
            WriteWatchdogLog("INFO", $"Locked {lockedFiles} binary file(s) and {_installLockGuard.LockedDirectoryCount} dir handle(s) in {AppContext.BaseDirectory}");
        }

        if (enforceAcls && ProcessHardening.IsRunningAsSystem() && Interlocked.CompareExchange(ref _aclEnforcementInProgress, 1, 0) == 0)
        {
            _ = Task.Run(() =>
            {
                try
                {
                    if (_maintenanceStopRequested || File.Exists(ProcessHardening.MaintenanceMarkerPath))
                        return;
                    FileSystemLockGuard.ApplySystemOnlyDirectoryAcl(AppContext.BaseDirectory);
                    if (Directory.Exists(AgentDataDir))
                        FileSystemLockGuard.ApplySystemOnlyDirectoryAcl(AgentDataDir);
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _aclEnforcementInProgress, 0);
                }
            });
        }
    }

    private void ReloadConfiguration()
    {
        var fresh = AgentConfig.Load();
        var newClient = CreateClient(fresh);
        HttpClient? old;
        lock (_httpLock)
        {
            _config = fresh;
            old = _http;
            _http = newClient;
        }
        try { old?.Dispose(); } catch { }
        try { _wakeSignal.Release(); } catch (SemaphoreFullException) { }
    }

    private HttpClient? GetHttpClient()
    {
        lock (_httpLock) return _http;
    }

    /// <summary>
    /// Authenticated local Admin Named Pipe (SYSTEM &amp; BUILTIN\Administrators only).
    /// Allows authorized ADGateKeeper Setup/Uninstall to unlock &amp; stop the hardened service cleanly,
    /// and allows Admin API key relinking to hot-reload configuration without stopping the service.
    /// </summary>
    private async Task RunAdminMaintenancePipeLoopAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested && !_maintenanceStopRequested)
        {
            try
            {
                var pipeSec = new PipeSecurity();
                pipeSec.AddAccessRule(new PipeAccessRule(
                    new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                    PipeAccessRights.FullControl,
                    AccessControlType.Allow));
                pipeSec.AddAccessRule(new PipeAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                    PipeAccessRights.FullControl,
                    AccessControlType.Allow));

                await using var server = NamedPipeServerStreamAcl.Create(
                    ProcessHardening.WatchdogAdminPipeName,
                    PipeDirection.InOut,
                    maxNumberOfServerInstances: 4,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: 4096,
                    outBufferSize: 4096,
                    pipeSec);

                await server.WaitForConnectionAsync(stoppingToken);

                using var reader = new StreamReader(server, Encoding.UTF8, leaveOpen: true);
                using var writer = new StreamWriter(server, Encoding.UTF8, leaveOpen: true) { AutoFlush = true };

                var cmd = (await reader.ReadLineAsync(stoppingToken))?.Trim() ?? string.Empty;
                if (cmd.Equals("PING", StringComparison.OrdinalIgnoreCase))
                {
                    await writer.WriteLineAsync("OK:ALIVE");
                }
                else if (cmd.Equals("RELOAD_CONFIG", StringComparison.OrdinalIgnoreCase))
                {
                    _logger.LogInformation("Received authorized RELOAD_CONFIG command via Admin Pipe.");
                    ReloadConfiguration();
                    await writer.WriteLineAsync("OK:RELOADED");
                }
                else if (cmd.StartsWith("WRITE_CONFIG:", StringComparison.OrdinalIgnoreCase))
                {
                    var b64 = cmd["WRITE_CONFIG:".Length..].Trim();
                    try
                    {
                        var json = Encoding.UTF8.GetString(Convert.FromBase64String(b64));
                        var updated = JsonSerializer.Deserialize<AgentConfig>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                        if (updated is null || string.IsNullOrWhiteSpace(updated.ServerUrl))
                        {
                            await writer.WriteLineAsync("ERR:INVALID_CONFIG");
                        }
                        else
                        {
                            _logger.LogInformation("Received authorized WRITE_CONFIG command via Admin Pipe.");
                            _configLockGuard.UnlockFile(AgentConfig.DefaultConfigPath);
                            try
                            {
                                updated.Save(AgentConfig.DefaultConfigPath);
                                if (ProcessHardening.IsRunningAsSystem() && Directory.Exists(AgentDataDir))
                                    FileSystemLockGuard.ApplySystemOnlyDirectoryAcl(AgentDataDir);
                            }
                            finally
                            {
                                _configLockGuard.LockFile(AgentConfig.DefaultConfigPath);
                            }
                            ReloadConfiguration();
                            await writer.WriteLineAsync("OK:SAVED_AND_RELOADED");
                        }
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning("WRITE_CONFIG failed: {Message}", ex.Message);
                        await writer.WriteLineAsync($"ERR:{ex.Message}");
                    }
                }
                else if (cmd.Equals("UNLOCK_AND_STOP", StringComparison.OrdinalIgnoreCase))
                {
                    _logger.LogWarning("Received authorized UNLOCK_AND_STOP maintenance command via Admin Pipe.");
                    _maintenanceStopRequested = true;

                    // Write maintenance marker as SYSTEM before releasing ACLs so mutual watchdog & Guardian stand down
                    try
                    {
                        Directory.CreateDirectory(AgentDataDir);
                        await File.WriteAllTextAsync(ProcessHardening.MaintenanceMarkerPath, DateTime.UtcNow.ToString("O"));
                    }
                    catch { }

                    // Release all kernel file & directory handle locks so official Setup/Uninstall can cleanly update or delete
                    _installLockGuard.ReleaseAll();
                    _configLockGuard.ReleaseAll();

                    // Gracefully close SYSTEM-owned agent processes so their mutual binary locks release too
                    TerminateAllAgentProcessesForMaintenance();

                    // Restore Admin control on service DACL & NTFS directories for Setup/Uninstaller
                    RunHiddenSc($"sdset \"{ServiceName}\" \"{ProcessHardening.MaintenanceServiceSddl}\"");
                    FileSystemLockGuard.RestoreMaintenanceDirectoryAcl(AppContext.BaseDirectory);
                    if (Directory.Exists(AgentDataDir))
                        FileSystemLockGuard.RestoreMaintenanceDirectoryAcl(AgentDataDir);

                    await writer.WriteLineAsync("OK:UNLOCKED");
                    await writer.FlushAsync();

                    Environment.ExitCode = 0;
                    _appLifetime.StopApplication();
                    break;
                }
                else
                {
                    await writer.WriteLineAsync("ERR:UNKNOWN_COMMAND");
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Admin maintenance pipe error: {Message}", ex.Message);
                try { await Task.Delay(500, stoppingToken); } catch { break; }
            }
        }
    }

    /// <summary>
    /// Runs every 1.0s locally from system boot: ensures a tamper-protected SYSTEM-owned ADGateKeeper.Agent.exe
    /// is immediately launched into every active desktop session on logon and instantly revived if tampered with.
    /// </summary>
    private async Task RunFastSessionProtectionLoopAsync(string agentExePath, CancellationToken stoppingToken)
    {
        var tick = 0;
        while (!stoppingToken.IsCancellationRequested && !_maintenanceStopRequested)
        {
            try
            {
                if (!File.Exists(ProcessHardening.MaintenanceMarkerPath) && File.Exists(agentExePath))
                {
                    var sessions = WtsNative.EnumerateUserSessions();
                    var activeIds = new HashSet<int>();

                    foreach (var sess in sessions.Where(s => s.Status == SessionStatus.Active))
                    {
                        activeIds.Add(sess.WindowsSessionId);
                        if (!WtsNative.IsProtectedAgentRunningInSession(sess.WindowsSessionId, agentExePath))
                        {
                            var wasAlreadyProtected = _knownProtectedSessions.Contains(sess.WindowsSessionId);
                            if (wasAlreadyProtected)
                            {
                                _logger.LogWarning(
                                    "TAMPER DETECTED: Protected ADGateKeeper.Agent disappeared in active Session #{Id} ({User}); reviving immediately!",
                                    sess.WindowsSessionId, sess.Username);
                            }
                            else
                            {
                                _logger.LogInformation(
                                    "Launching protected SYSTEM ADGateKeeper.Agent in Session #{Id} ({User})...",
                                    sess.WindowsSessionId, sess.Username);
                            }

                            var (launched, win32Err, launchedPid) = WtsNative.LaunchProtectedSystemAgentInSession(sess.WindowsSessionId, agentExePath);
                            if (launched)
                            {
                                _knownProtectedSessions.Add(sess.WindowsSessionId);
                                WriteWatchdogLog("INFO", $"Launched protected SYSTEM Agent PID={launchedPid} in Session #{sess.WindowsSessionId} ({sess.Username})");
                            }
                            else
                            {
                                _logger.LogWarning(
                                    "Could not launch protected Agent in Session #{Id} yet (Win32 error {Err}); will retry.",
                                    sess.WindowsSessionId, win32Err);
                                WriteWatchdogLog("WARN", $"Failed to launch Agent in Session #{sess.WindowsSessionId} (Win32 error {win32Err})");
                            }
                        }
                        else
                        {
                            _knownProtectedSessions.Add(sess.WindowsSessionId);
                        }
                    }

                    _knownProtectedSessions.RemoveWhere(id => !activeIds.Contains(id));

                    // Refresh kernel file locks every 15s and re-assert SYSTEM-only NTFS ACLs + Auto startup every 60s asynchronously
                    tick++;
                    if (tick % 15 == 0)
                    {
                        ApplyFileSystemTamperFortress(initial: false, enforceAcls: tick % 60 == 0);
                    }
                    if (tick % 60 == 0)
                    {
                        _ = Task.Run(() => RunHiddenSc($"config \"{ServiceName}\" start= auto"));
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
                await Task.Delay(TimeSpan.FromMilliseconds(1000), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task RunServerSyncLoopAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested && !_maintenanceStopRequested)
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

                var client = GetHttpClient();
                if (client is not null)
                {
                    using var resp = await client.PostAsJsonAsync("api/v1/agent/watchdog-sync", req, JsonOpts, stoppingToken);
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
            var activeSessions = WtsNative.EnumerateUserSessions();
            var client = GetHttpClient();
            if (!_maintenanceStopRequested && client is not null && (Environment.HasShutdownStarted || activeSessions.Count == 0))
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                await client.PostAsJsonAsync("api/v1/agent/shutdown", new MachineShutdownRequest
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

        lock (_httpLock)
        {
            _http?.Dispose();
            _http = null;
        }
        await base.StopAsync(cancellationToken);
    }

    private static void TerminateAllAgentProcessesForMaintenance()
    {
        try
        {
            foreach (var p in Process.GetProcessesByName("ADGateKeeper.Agent"))
            {
                try
                {
                    p.Kill(entireProcessTree: true);
                    p.WaitForExit(3000);
                }
                catch { }
                finally { p.Dispose(); }
            }
        }
        catch { }
    }

    private static void RunHiddenSc(string args)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true
            });
            p?.WaitForExit(4000);
        }
        catch { }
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
