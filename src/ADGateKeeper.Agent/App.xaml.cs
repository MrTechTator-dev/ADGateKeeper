using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Windows;
using System.Windows.Forms;
using System.Windows.Interop;
using ADGateKeeper.Agent.Services;
using ADGateKeeper.Agent.UI;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Config;
using ADGateKeeper.Shared.Contracts;
using ADGateKeeper.Shared.Security;
using Microsoft.Win32;
using Application = System.Windows.Application;

namespace ADGateKeeper.Agent;

public partial class App : Application
{
    private Mutex? _instanceMutex;
    private EventWaitHandle? _showStatusEvent;
    private readonly FileSystemLockGuard _binaryLockGuard = new();
    private AgentConfig _config = new();
    private AgentLogger _logger = new();
    private BrandingSyncService? _branding;
    private ServerApiClient? _api;
    private TrayIconManager? _tray;
    private StatusWindow? _statusWindow;
    private BlockWindow? _activeBlockWindow;
    private LocalIdentitySnapshot _identity = new();
    private readonly CancellationTokenSource _cts = new();
    private CancellationTokenSource? _sseCts;
    private FileSystemWatcher? _configWatcher;
    private string? _activeConfigPath;
    private DateTime _lastConfigReloadUtc = DateTime.MinValue;

    private Guid? _currentSessionId;
    private SessionStatus _currentSessionState = SessionStatus.Active;
    private string _matchedPolicy = "Global Default";
    private int _heartbeatSeconds = 30;
    private DateTime? _lastHeartbeatUtc;
    private string _statusTone = "warn";
    private string _statusLabel = "CONNECTING";
    private string _statusDetail = "Initializing ADGateKeeper endpoint protection...";
    private bool _simulationMode;
    private string? _overrideUser;
    private string? _overrideMachine;
    private List<string>? _overrideGroups;
    private bool _showStatusOnLaunch;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Shield against any modal WinForms/WPF unhandled exception popups stalling the endpoint agent
        try
        {
            System.Windows.Forms.Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            System.Windows.Forms.Application.ThreadException += (_, args) =>
            {
                try { _logger.Error("Caught WinForms UI thread exception (prevented crash dialog).", args.Exception); } catch { }
            };
        }
        catch { }

        DispatcherUnhandledException += (_, args) =>
        {
            try { _logger.Error("Caught WPF dispatcher exception.", args.Exception); } catch { }
            args.Handled = true;
        };

        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            try
            {
                if (args.ExceptionObject is Exception ex)
                    _logger.Error("Unhandled AppDomain exception.", ex);
            }
            catch { }
        };

        ParseArgs(e.Args, out var customConfigPath, out var configureMode, out var setConfigMode, out var cliServerUrl, out var cliApiKey, out var cliFailMode);

        // Mode 1: Elevated headless CLI config update (--set-config --server-url ... --api-key ...)
        if (setConfigMode)
        {
            if (!AgentConfigUpdater.IsAdministrator())
            {
                Shutdown(5); // ERROR_ACCESS_DENIED
                return;
            }
            var cfg = AgentConfig.Load(customConfigPath);
            if (!string.IsNullOrWhiteSpace(cliServerUrl)) cfg.ServerUrl = cliServerUrl;
            if (!string.IsNullOrWhiteSpace(cliApiKey)) cfg.ApiKey = cliApiKey;
            if (!string.IsNullOrWhiteSpace(cliFailMode) && Enum.TryParse<FailMode>(cliFailMode, true, out var fm)) cfg.FailMode = fm;
            if (_simulationMode) cfg.SimulationMode = true;
            var (ok, _) = await AgentConfigUpdater.SaveAndApplyAsync(cfg, customConfigPath);
            Shutdown(ok ? 0 : 1);
            return;
        }

        // Mode 2: Elevated GUI Configuration / API Key Re-Link dialog (--configure)
        if (configureMode)
        {
            if (!AgentConfigUpdater.IsAdministrator())
            {
                AgentConfigUpdater.LaunchElevatedConfigure();
                Shutdown(0);
                return;
            }
            var cfgWin = new ConfigureConnectionWindow(customConfigPath);
            MainWindow = cfgWin;
            ShutdownMode = ShutdownMode.OnMainWindowClose;
            cfgWin.Show();
            return;
        }

        _activeConfigPath = string.IsNullOrWhiteSpace(customConfigPath) ? AgentConfig.DefaultConfigPath : customConfigPath;
        _config = AgentConfig.Load(customConfigPath);
        _simulationMode = _simulationMode || _config.SimulationMode;
        _logger = new AgentLogger(_config.LogDirectory);

        var currentSessionId = Process.GetCurrentProcess().SessionId;
        var showStatusEventName = $@"Local\ADGateKeeper.Agent.ShowStatus.Session.{currentSessionId}";

        // Enforce single instance per Windows session (unless running simulated override test).
        // If a protected SYSTEM instance is already running in this session and a user clicks the Start Menu
        // "ADGateKeeper Agent Status" shortcut (--show-status), signal the running SYSTEM instance and exit cleanly.
        if (string.IsNullOrWhiteSpace(_overrideUser))
        {
            if (IsAnotherAgentRunningInSession(currentSessionId))
            {
                if (_showStatusOnLaunch)
                {
                    TrySignalExistingAgentShowStatus(showStatusEventName);
                }
                _logger.Info("Another ADGateKeeper.Agent instance is already running in this session; exiting duplicate.");
                Shutdown(0);
                return;
            }

            var mutexName = $@"Local\ADGateKeeper.Agent.Session.{currentSessionId}";
            try
            {
                _instanceMutex = new Mutex(true, mutexName, out var createdNew);
                if (!createdNew)
                {
                    if (_showStatusOnLaunch)
                        TrySignalExistingAgentShowStatus(showStatusEventName);
                    _logger.Info("Existing session mutex detected; exiting duplicate.");
                    Shutdown(0);
                    return;
                }
            }
            catch (UnauthorizedAccessException)
            {
                // Owned by protected SYSTEM instance in this session
                if (_showStatusOnLaunch)
                    TrySignalExistingAgentShowStatus(showStatusEventName);
                Shutdown(0);
                return;
            }
        }

        // Apply protected process DACL (SYSTEM full control only) so standard users cannot kill via Task Manager
        if (ProcessHardening.HardenCurrentProcessDacl(out var daclErr))
        {
            _logger.Info("Applied protected process DACL (SYSTEM full control only) to Endpoint Agent.");
        }
        else if (daclErr != 0)
        {
            _logger.Warn($"Could not apply protected process DACL (Win32 error {daclErr}).");
        }

        // Mutual kernel anti-delete/anti-rename locks on installation directory binaries while running as SYSTEM
        if (ProcessHardening.IsRunningAsSystem() && !_simulationMode && !File.Exists(ProcessHardening.MaintenanceMarkerPath))
        {
            var lockedCount = _binaryLockGuard.LockDirectoryAndAllFiles(AppContext.BaseDirectory);
            _logger.Info($"Mutual binary lock guard active ({lockedCount} file(s) locked in {AppContext.BaseDirectory}).");
        }

        _identity = WindowsSessionHelper.CaptureIdentity(_overrideUser, _overrideMachine, _overrideGroups);

        // Crash-safe recovery: if a previous enforced block screen terminated unexpectedly (e.g. power loss),
        // restore any backed-up HKU Policies\System values before checking in.
        KioskLockdownManager.RestorePolicyFromBackup(_identity.UserSid, _logger);

        if (string.IsNullOrWhiteSpace(_overrideUser))
        {
            StartShowStatusSignalListener(showStatusEventName);
        }

        _logger.Info($"ADGateKeeper Agent v{ProductVersion.Current} starting for {_identity.Username} on {_identity.MachineName} (Session #{_identity.WindowsSessionId}, System={ProcessHardening.IsRunningAsSystem()}, Sim={_simulationMode}).");

        _branding = new BrandingSyncService(_logger);
        _api = new ServerApiClient(_config, _logger);
        _statusWindow = new StatusWindow(
            onVerifyNowAsync: () => PerformCheckInAsync(isManualRecheck: true),
            onConfigureAdmin: OpenElevatedConfigDialog);
        _tray = new TrayIconManager(
            onShowStatus: ShowStatusWindow,
            onVerifyNow: () => _ = PerformCheckInAsync(isManualRecheck: true),
            onConfigureAdmin: OpenElevatedConfigDialog,
            onExitDebug: _simulationMode ? () => _ = GracefulExitAsync() : null);

        SystemEvents.SessionSwitch += OnSessionSwitch;
        SystemEvents.SessionEnding += OnSessionEnding;
        NetworkChange.NetworkAvailabilityChanged += OnNetworkChanged;
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
        StartConfigWatcher();

        RefreshStatusUi();
        if (_showStatusOnLaunch)
            ShowStatusWindow();

        // 1. Immediate logon check-in with Central Server
        await PerformCheckInAsync(isManualRecheck: false);

        // 2. Start continuous heartbeat, mutual watchdog guard (SYSTEM), and real-time SSE command stream
        _ = Task.Run(() => HeartbeatLoopAsync(_cts.Token));
        if (ProcessHardening.IsRunningAsSystem() && !_simulationMode)
        {
            _ = Task.Run(() => MutualWatchdogLoopAsync(_cts.Token));
        }
        StartSseListener();
    }

    private void StartSseListener()
    {
        try { _sseCts?.Cancel(); _sseCts?.Dispose(); } catch { }
        _sseCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        var token = _sseCts.Token;
        var api = _api;
        if (api is not null)
        {
            _ = Task.Run(() => api.ListenForCommandsAsync(_identity.MachineName, HandleServerCommandAsync, token));
        }
    }

    private static bool IsAnotherAgentRunningInSession(int sessionId)
    {
        var selfPid = Environment.ProcessId;
        try
        {
            foreach (var p in Process.GetProcessesByName("ADGateKeeper.Agent"))
            {
                try
                {
                    if (p.Id != selfPid && p.SessionId == sessionId)
                        return true;
                }
                catch { }
                finally { p.Dispose(); }
            }
        }
        catch { }
        return false;
    }

    private static void TrySignalExistingAgentShowStatus(string eventName)
    {
        try
        {
            if (EventWaitHandle.TryOpenExisting(eventName, out var handle))
            {
                using (handle) handle.Set();
            }
        }
        catch { }
    }

    private void StartShowStatusSignalListener(string eventName)
    {
        try
        {
            var sec = new EventWaitHandleSecurity();
            sec.AddAccessRule(new EventWaitHandleAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                EventWaitHandleRights.FullControl,
                AccessControlType.Allow));
            sec.AddAccessRule(new EventWaitHandleAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                EventWaitHandleRights.FullControl,
                AccessControlType.Allow));
            sec.AddAccessRule(new EventWaitHandleAccessRule(
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                EventWaitHandleRights.Modify | EventWaitHandleRights.Synchronize,
                AccessControlType.Allow));

            _showStatusEvent = EventWaitHandleAcl.Create(false, EventResetMode.AutoReset, eventName, out _, sec);
            var ct = _cts.Token;
            var handles = new WaitHandle[] { _showStatusEvent, ct.WaitHandle };
            _ = Task.Run(() =>
            {
                while (!ct.IsCancellationRequested)
                {
                    try
                    {
                        var idx = WaitHandle.WaitAny(handles);
                        if (idx == 0)
                            ShowStatusWindow();
                        else
                            break;
                    }
                    catch
                    {
                        break;
                    }
                }
            }, ct);
        }
        catch (Exception ex)
        {
            _logger.Warn($"Could not create ShowStatus cross-integrity event: {ex.Message}");
        }
    }

    private void OpenElevatedConfigDialog()
    {
        // Security guard: when running as NT AUTHORITY\SYSTEM on a user's desktop, ALWAYS require explicit
        // Windows Administrator credentials (CredUI + LogonUser + Administrators check) before opening config!
        if (ProcessHardening.IsRunningAsSystem())
        {
            Dispatcher.Invoke(() =>
            {
                var ownerHwnd = _statusWindow is not null && _statusWindow.IsVisible
                    ? new WindowInteropHelper(_statusWindow).Handle
                    : IntPtr.Zero;

                if (!AdminAuthPrompt.PromptAndVerifyAdministrator(ownerHwnd, out var verifiedAdmin, out var err))
                {
                    if (!string.Equals(err, "Cancelled.", StringComparison.OrdinalIgnoreCase))
                    {
                        System.Windows.MessageBox.Show(
                            err,
                            "ADGateKeeper — Administrator Access Required",
                            MessageBoxButton.OK,
                            MessageBoxImage.Warning);
                    }
                    return;
                }

                _logger.Info($"Administrator '{verifiedAdmin}' verified credentials to configure Agent.");
                var win = new ConfigureConnectionWindow(_activeConfigPath);
                if (win.ShowDialog() == true)
                {
                    _ = ReloadConfigAndReconnectAsync();
                }
            });
            return;
        }

        if (AgentConfigUpdater.IsAdministrator())
        {
            Dispatcher.Invoke(() =>
            {
                var win = new ConfigureConnectionWindow(_activeConfigPath);
                if (win.ShowDialog() == true)
                {
                    _ = ReloadConfigAndReconnectAsync();
                }
            });
            return;
        }

        AgentConfigUpdater.LaunchElevatedConfigure();
    }

    private void StartConfigWatcher()
    {
        try
        {
            var cfgFile = _activeConfigPath ?? AgentConfig.DefaultConfigPath;
            var dir = Path.GetDirectoryName(cfgFile);
            var fileName = Path.GetFileName(cfgFile);
            if (string.IsNullOrEmpty(dir) || string.IsNullOrEmpty(fileName)) return;
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);

            _configWatcher = new FileSystemWatcher(dir, fileName)
            {
                NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.CreationTime | NotifyFilters.Size,
                EnableRaisingEvents = true
            };
            _configWatcher.Changed += OnConfigFileChanged;
            _configWatcher.Created += OnConfigFileChanged;
        }
        catch (Exception ex)
        {
            _logger.Warn($"Could not start config watcher: {ex.Message}");
        }
    }

    private void OnConfigFileChanged(object sender, FileSystemEventArgs e)
    {
        if ((DateTime.UtcNow - _lastConfigReloadUtc).TotalSeconds < 2) return;
        _lastConfigReloadUtc = DateTime.UtcNow;
        _ = Task.Run(async () =>
        {
            await Task.Delay(800);
            await ReloadConfigAndReconnectAsync();
        });
    }

    private async Task ReloadConfigAndReconnectAsync()
    {
        try
        {
            var fresh = AgentConfig.Load(_activeConfigPath);
            _logger.Info($"Reloading updated agent configuration (ServerUrl={fresh.ServerUrl})...");
            _config = fresh;
            var oldApi = _api;
            _api = new ServerApiClient(_config, _logger);
            StartSseListener();
            try { oldApi?.Dispose(); } catch { }

            _statusTone = "warn";
            _statusLabel = "RE-LINKING";
            _statusDetail = "Applying updated Server URL / API Key...";
            RefreshStatusUi();

            await PerformCheckInAsync(isManualRecheck: true);
        }
        catch (Exception ex)
        {
            _logger.Error("Failed to hot-reload updated agent configuration.", ex);
        }
    }

    private void ParseArgs(
        string[] args,
        out string? configPath,
        out bool configureMode,
        out bool setConfigMode,
        out string? cliServerUrl,
        out string? cliApiKey,
        out string? cliFailMode)
    {
        configPath = null;
        configureMode = false;
        setConfigMode = false;
        cliServerUrl = null;
        cliApiKey = null;
        cliFailMode = null;

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg.Equals("--configure", StringComparison.OrdinalIgnoreCase))
            {
                configureMode = true;
            }
            else if (arg.Equals("--set-config", StringComparison.OrdinalIgnoreCase))
            {
                setConfigMode = true;
            }
            else if (arg.Equals("--server-url", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                cliServerUrl = args[++i];
            }
            else if (arg.Equals("--api-key", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                cliApiKey = args[++i];
            }
            else if (arg.Equals("--fail-mode", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                cliFailMode = args[++i];
            }
            else if (arg.Equals("--simulate", StringComparison.OrdinalIgnoreCase))
            {
                _simulationMode = true;
            }
            else if (arg.Equals("--show-status", StringComparison.OrdinalIgnoreCase))
            {
                _showStatusOnLaunch = true;
            }
            else if (arg.Equals("--config", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                configPath = args[++i];
            }
            else if (arg.Equals("--override-user", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                _overrideUser = args[++i];
                _simulationMode = true; // Safety guard when overriding identity
            }
            else if (arg.Equals("--override-machine", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                _overrideMachine = args[++i];
            }
            else if (arg.Equals("--override-groups", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                _overrideGroups = args[++i].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
            }
        }
    }

    private async Task<bool> PerformCheckInAsync(bool isManualRecheck)
    {
        if (_api is null) return false;

        try
        {
            var req = new CheckInRequest
            {
                Username = _identity.Username,
                DisplayName = _identity.DisplayName,
                UserSid = _identity.UserSid,
                Groups = _identity.Groups,
                MachineName = _identity.MachineName,
                IpAddress = _identity.IpAddress,
                OsVersion = _identity.OsVersion,
                WindowsSessionId = _identity.WindowsSessionId,
                SessionType = _identity.SessionType,
                AgentVersion = ProductVersion.Current,
                ServiceHealthy = WindowsSessionHelper.IsWatchdogServiceRunning(),
                IsSimulation = false
            };

            var resp = await _api.CheckInWithRetryAsync(req, maxAttempts: isManualRecheck ? 2 : 4, _cts.Token);
            _matchedPolicy = resp.MatchedPolicyName;
            _heartbeatSeconds = Math.Max(10, resp.HeartbeatIntervalSeconds);
            _lastHeartbeatUtc = DateTime.UtcNow;

            if (_branding is not null)
            {
                await _branding.SyncIfChangedAsync(_api, resp.BrandLogoVersion, resp.OrganizationName, _cts.Token);
            }

            if (resp.Decision == CheckInDecision.Allow)
            {
                _currentSessionId = resp.SessionId;
                _statusTone = "ok";
                _statusLabel = _simulationMode ? "ACTIVE (SIM)" : "PROTECTED";
                _statusDetail = resp.Reason;
                _logger.Info($"Check-in ALLOWED: SessionId={resp.SessionId}, Policy={resp.MatchedPolicyName}");
                CloseActiveBlockWindowIfOpen();
                RefreshStatusUi();
                return true;
            }

            if (resp.Decision == CheckInDecision.WarnOnly)
            {
                _currentSessionId = resp.SessionId;
                _statusTone = "warn";
                _statusLabel = "WARN ONLY";
                _statusDetail = resp.Reason;
                _logger.Warn($"Check-in WARN-ONLY: {resp.Reason}");
                RefreshStatusUi();
                ShowBlockWindow(resp, isWarnOnly: true);
                return true;
            }

            // DENIED!
            _statusTone = "err";
            _statusLabel = "BLOCKED";
            _statusDetail = resp.Reason;
            _logger.Warn($"Check-in DENIED: {resp.Reason}");
            RefreshStatusUi();
            ShowOrUpdateBlockWindow(resp, isWarnOnly: false);
            return false;
        }
        catch (Exception ex)
        {
            _logger.Error($"Failed to reach Central Server ({_config.ServerUrl})", ex);
            _statusTone = "warn";
            _statusLabel = "OFFLINE";
            _statusDetail = $"Cannot contact Central Server ({_config.ServerUrl}): {ex.Message}";
            RefreshStatusUi();

            if (_config.FailMode == FailMode.FailClosed)
            {
                var syntheticResp = new CheckInResponse
                {
                    Decision = CheckInDecision.Deny,
                    MatchedPolicyName = "Fail-Closed Security Policy",
                    MaxAllowedSessions = 1,
                    CurrentActiveCount = 0,
                    GracePeriodSeconds = 20,
                    WarningTitle = "Unable to Verify Login With Security Server",
                    WarningMessage = $"ADGateKeeper cannot reach the central policy server ({_config.ServerUrl}) and this workstation is configured in Fail-Closed mode. Please check network connectivity or contact IT Helpdesk.",
                    HelpdeskContact = "IT Helpdesk"
                };
                ShowOrUpdateBlockWindow(syntheticResp, isWarnOnly: false);
                return false;
            }

            if (_config.ShowTrayNotifications && !isManualRecheck)
            {
                _tray?.ShowBalloon("ADGateKeeper — Offline (Fail Open)",
                    "Unable to reach central server. Session allowed under Fail-Open policy; retrying in background.",
                    ToolTipIcon.Warning);
            }
            return true;
        }
    }

    private void CloseActiveBlockWindowIfOpen()
    {
        Dispatcher.Invoke(() =>
        {
            if (_activeBlockWindow is not null)
            {
                try { _activeBlockWindow.CloseAllowed(); } catch { }
                _activeBlockWindow = null;
            }
        });
    }

    private void ShowOrUpdateBlockWindow(CheckInResponse resp, bool isWarnOnly)
    {
        Dispatcher.Invoke(() =>
        {
            var limitText = resp.MaxAllowedSessions > 0
                ? $"{resp.CurrentActiveCount} active / {resp.MaxAllowedSessions} allowed"
                : "Limit exceeded";

            // If block window is already open, refresh details in place without resetting the countdown timer!
            if (_activeBlockWindow is not null && !isWarnOnly)
            {
                _activeBlockWindow.UpdateBlockedDetails(resp.ExistingSessions, limitText, resp.AllowSelfDisconnect);
                _activeBlockWindow.Activate();
                return;
            }

            ShowBlockWindowCore(resp, isWarnOnly, limitText);
        });
    }

    private void ShowBlockWindow(CheckInResponse resp, bool isWarnOnly)
    {
        Dispatcher.Invoke(() =>
        {
            var limitText = resp.MaxAllowedSessions > 0
                ? $"{resp.CurrentActiveCount} active / {resp.MaxAllowedSessions} allowed"
                : "Limit exceeded";
            ShowBlockWindowCore(resp, isWarnOnly, limitText);
        });
    }

    private void ShowBlockWindowCore(CheckInResponse resp, bool isWarnOnly, string limitText)
    {
        if (_activeBlockWindow is not null)
        {
            try { _activeBlockWindow.CloseAllowed(); } catch { }
            _activeBlockWindow = null;
        }

        var currentSessionsSnapshot = resp.ExistingSessions;

        var win = new BlockWindow(
            title: resp.WarningTitle,
            message: resp.WarningMessage,
            username: _identity.Username,
            policyName: resp.MatchedPolicyName,
            limitDisplay: limitText,
            helpdesk: resp.HelpdeskContact,
            existingSessions: currentSessionsSnapshot,
            graceSeconds: resp.GracePeriodSeconds,
            allowSelfDisconnect: resp.AllowSelfDisconnect,
            isWarnOnlyOrSimulated: isWarnOnly || _simulationMode,
            isSimulationMode: _simulationMode,
            onRecheckAsync: async () => await PerformCheckInAsync(isManualRecheck: true),
            onSelfDisconnectAsync: async () =>
            {
                if (_api is null) return (false, "API client unavailable.");
                var sdResp = await _api.SelfDisconnectAsync(new SelfDisconnectRequest
                {
                    Username = _identity.Username,
                    RequestingMachineName = _identity.MachineName,
                    Groups = _identity.Groups,
                    TargetSessionIds = currentSessionsSnapshot.Select(s => s.Id).ToList()
                });
                if (!sdResp.Success)
                    return (false, sdResp.Message);

                var allowed = await PerformCheckInAsync(isManualRecheck: true);
                return (allowed, allowed ? "Other session closed." : "Still blocked after disconnect.");
            },
            onExecuteLogoff: () =>
            {
                WindowsSessionHelper.ExecuteWindowsLogoff(_simulationMode, _logger);
            },
            userSid: _identity.UserSid,
            windowsSessionId: _identity.WindowsSessionId,
            logger: _logger,
            organizationName: _branding?.OrganizationName ?? "ADGateKeeper",
            organizationLogo: _branding?.CurrentLogo);

        _activeBlockWindow = win;
        win.Closed += (_, _) => { if (ReferenceEquals(_activeBlockWindow, win)) _activeBlockWindow = null; };
        win.Show();
        win.Activate();
    }

    private void ShowRemoteForceLogoffWindow(string reason, int graceSeconds)
    {
        Dispatcher.Invoke(() =>
        {
            if (_activeBlockWindow is not null)
                return;

            var win = new BlockWindow(
                title: "Remote Sign-Out Initiated",
                message: string.IsNullOrWhiteSpace(reason)
                    ? "Your workstation session has been remotely terminated. Please save your work immediately."
                    : reason,
                username: _identity.Username,
                policyName: "Remote Session Termination",
                limitDisplay: "Session Revoked",
                helpdesk: "Contact IT Helpdesk if you believe this was in error.",
                existingSessions: new List<SessionSummaryDto>(),
                graceSeconds: Math.Max(3, graceSeconds),
                allowSelfDisconnect: false,
                isWarnOnlyOrSimulated: _simulationMode,
                isSimulationMode: _simulationMode,
                onRecheckAsync: null,
                onSelfDisconnectAsync: null,
                onExecuteLogoff: () =>
                {
                    _ = SendCheckOutBestEffortAsync("Remote force sign-out executed");
                    WindowsSessionHelper.ExecuteWindowsLogoff(_simulationMode, _logger);
                },
                userSid: _identity.UserSid,
                windowsSessionId: _identity.WindowsSessionId,
                logger: _logger,
                organizationName: _branding?.OrganizationName ?? "ADGateKeeper",
                organizationLogo: _branding?.CurrentLogo);

            _activeBlockWindow = win;
            win.Closed += (_, _) => { if (ReferenceEquals(_activeBlockWindow, win)) _activeBlockWindow = null; };
            win.Show();
            win.Activate();
        });
    }

    private async Task HeartbeatLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(_heartbeatSeconds), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            if (_api is null) continue;

            // If we never registered a session (e.g. server was unreachable at startup under FailOpen), re-attempt check-in!
            if (_currentSessionId is null && _activeBlockWindow is null)
            {
                await PerformCheckInAsync(isManualRecheck: false);
                continue;
            }

            try
            {
                var resp = await _api.HeartbeatAsync(new HeartbeatRequest
                {
                    SessionId = _currentSessionId,
                    Username = _identity.Username,
                    MachineName = _identity.MachineName,
                    IpAddress = _identity.IpAddress,
                    OsVersion = _identity.OsVersion,
                    WindowsSessionId = _identity.WindowsSessionId,
                    SessionStatus = _currentSessionState,
                    AgentVersion = ProductVersion.Current,
                    ServiceHealthy = WindowsSessionHelper.IsWatchdogServiceRunning()
                }, ct);

                if (resp is not null)
                {
                    _lastHeartbeatUtc = DateTime.UtcNow;
                    _heartbeatSeconds = Math.Max(10, resp.HeartbeatIntervalSeconds);

                    if (_branding is not null)
                    {
                        await _branding.SyncIfChangedAsync(_api, resp.BrandLogoVersion, resp.OrganizationName, ct);
                    }

                    if (resp.ShouldLogoff)
                    {
                        _logger.Warn($"Heartbeat instructed forced logoff: {resp.LogoffReason}");
                        ShowRemoteForceLogoffWindow(resp.LogoffReason, resp.LogoffGraceSeconds);
                    }
                    else if (!resp.SessionValid && _activeBlockWindow is null)
                    {
                        _logger.Warn("Server reported session no longer registered; re-verifying check-in...");
                        _currentSessionId = null;
                        await PerformCheckInAsync(isManualRecheck: false);
                    }
                    else if (_statusTone != "ok")
                    {
                        _statusTone = "ok";
                        _statusLabel = _simulationMode ? "ACTIVE (SIM)" : "PROTECTED";
                        _statusDetail = "Heartbeat synchronized with Central Server.";
                    }

                    foreach (var cmd in resp.PendingCommands)
                    {
                        await HandleServerCommandAsync(cmd);
                    }

                    RefreshStatusUi();
                }
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                _logger.Warn($"Heartbeat failed: {ex.Message}");
                _statusTone = "warn";
                _statusLabel = "RECONNECTING";
                _statusDetail = $"Heartbeat missed: {ex.Message}";
                RefreshStatusUi();
            }
        }
    }

    private async Task HandleServerCommandAsync(AgentCommandDto cmd)
    {
        if (cmd.TargetSessionId.HasValue && _currentSessionId.HasValue && cmd.TargetSessionId.Value != _currentSessionId.Value)
            return;

        _logger.Info($"Received server command {cmd.CommandType} (Id={cmd.Id}) from {cmd.IssuedBy}.");

        switch (cmd.CommandType)
        {
            case AgentCommandType.ForceLogoff:
                var reason = cmd.Payload;
                var grace = 10;
                try
                {
                    using var doc = JsonDocument.Parse(cmd.Payload);
                    if (doc.RootElement.TryGetProperty("reason", out var r)) reason = r.GetString() ?? reason;
                    if (doc.RootElement.TryGetProperty("graceSeconds", out var g)) grace = g.GetInt32();
                }
                catch { }

                if (_api is not null)
                    await _api.AcknowledgeCommandAsync(new CommandAckRequest { CommandId = cmd.Id, Success = true, Notes = "Displayed force-logoff countdown" });

                ShowRemoteForceLogoffWindow(reason, grace);
                break;

            case AgentCommandType.ShowMessage:
                if (_api is not null)
                    await _api.AcknowledgeCommandAsync(new CommandAckRequest { CommandId = cmd.Id, Success = true, Notes = "Message displayed" });
                // Non-blocking BeginInvoke so a modal dialog never stalls SSE / ForceLogoff delivery
                _ = Dispatcher.BeginInvoke(() =>
                {
                    _tray?.ShowBalloon("Message from IT Administration", cmd.Payload, ToolTipIcon.Info);
                    System.Windows.MessageBox.Show(cmd.Payload, "ADGateKeeper — Administrator Notice", MessageBoxButton.OK, MessageBoxImage.Information);
                });
                break;

            case AgentCommandType.RefreshPolicy:
                await PerformCheckInAsync(isManualRecheck: true);
                if (_api is not null)
                    await _api.AcknowledgeCommandAsync(new CommandAckRequest { CommandId = cmd.Id, Success = true });
                break;
        }
    }

    private void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        _logger.Info($"Windows SessionSwitch event: {e.Reason}");
        switch (e.Reason)
        {
            case SessionSwitchReason.SessionLock:
                _currentSessionState = SessionStatus.Locked;
                _ = SendImmediateStateHeartbeatAsync();
                break;
            case SessionSwitchReason.SessionUnlock:
                _currentSessionState = SessionStatus.Active;
                _ = SendImmediateStateHeartbeatAsync();
                break;
            case SessionSwitchReason.RemoteDisconnect:
            case SessionSwitchReason.ConsoleDisconnect:
                _currentSessionState = SessionStatus.Disconnected;
                _ = SendImmediateStateHeartbeatAsync();
                break;
            case SessionSwitchReason.RemoteConnect:
            case SessionSwitchReason.ConsoleConnect:
                _currentSessionState = SessionStatus.Active;
                _ = SendImmediateStateHeartbeatAsync();
                break;
            case SessionSwitchReason.SessionLogoff:
                _ = SendCheckOutBestEffortAsync("Windows session logoff");
                break;
        }
    }

    private void OnNetworkChanged(object? sender, NetworkAvailabilityEventArgs e)
    {
        if (!e.IsAvailable)
        {
            _logger.Warn("Windows reported network link disconnected.");
            _statusTone = "warn";
            _statusLabel = "NETWORK LOST";
            _statusDetail = "Network adapter disconnected. Waiting to reconnect to Central Server...";
            RefreshStatusUi();
        }
        else
        {
            _logger.Info("Windows reported network link restored; re-verifying with Central Server...");
            _ = Task.Run(async () =>
            {
                await Task.Delay(1500);
                if (_currentSessionId.HasValue)
                    await SendImmediateStateHeartbeatAsync();
                else
                    await PerformCheckInAsync(isManualRecheck: false);
            });
        }
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        var newIp = WindowsSessionHelper.GetPrimaryIpv4Address();
        if (!string.IsNullOrWhiteSpace(newIp) && !newIp.Equals(_identity.IpAddress, StringComparison.OrdinalIgnoreCase))
        {
            _logger.Info($"Primary IPv4 changed ({_identity.IpAddress} -> {newIp}); syncing with Central Server...");
            _identity = WindowsSessionHelper.CaptureIdentity(_overrideUser, _overrideMachine, _overrideGroups);
            _ = SendImmediateStateHeartbeatAsync();
        }
    }

    private void OnSessionEnding(object sender, SessionEndingEventArgs e)
    {
        _logger.Info($"Windows SessionEnding ({e.Reason}); sending immediate check-out to Central Server...");
        try
        {
            SendCheckOutBestEffortAsync($"Windows {e.Reason}").Wait(TimeSpan.FromSeconds(3));
        }
        catch
        {
        }
    }

    private async Task SendImmediateStateHeartbeatAsync()
    {
        if (_api is null || _currentSessionId is null) return;
        try
        {
            await _api.HeartbeatAsync(new HeartbeatRequest
            {
                SessionId = _currentSessionId,
                Username = _identity.Username,
                MachineName = _identity.MachineName,
                IpAddress = _identity.IpAddress,
                WindowsSessionId = _identity.WindowsSessionId,
                SessionStatus = _currentSessionState,
                ServiceHealthy = WindowsSessionHelper.IsWatchdogServiceRunning()
            });
            _lastHeartbeatUtc = DateTime.UtcNow;
            RefreshStatusUi();
        }
        catch (Exception ex)
        {
            _logger.Warn($"State heartbeat failed: {ex.Message}");
        }
    }

    private async Task SendCheckOutBestEffortAsync(string reason)
    {
        if (_api is null) return;
        try
        {
            await _api.CheckOutAsync(new CheckOutRequest
            {
                SessionId = _currentSessionId,
                Username = _identity.Username,
                MachineName = _identity.MachineName,
                WindowsSessionId = _identity.WindowsSessionId,
                Reason = reason
            });
            _currentSessionId = null;
        }
        catch (Exception ex)
        {
            _logger.Warn($"Checkout failed: {ex.Message}");
        }
    }

    private void ShowStatusWindow()
    {
        Dispatcher.Invoke(() =>
        {
            RefreshStatusUi();
            _statusWindow?.Show();
            _statusWindow?.Activate();
        });
    }

    private void RefreshStatusUi()
    {
        Dispatcher.Invoke(() =>
        {
            var watchdogRunning = WindowsSessionHelper.IsWatchdogServiceRunning();
            _tray?.SetState(_statusTone, $"ADGateKeeper ({_statusLabel}) — {_identity.Username}");
            _statusWindow?.UpdateView(new AgentStatusViewModel
            {
                StatusLabel = _statusLabel,
                StatusTone = _statusTone,
                Username = _identity.Username,
                Machine = $"{_identity.MachineName} ({_identity.IpAddress}) · Session #{_identity.WindowsSessionId}",
                ServerUrl = _config.ServerUrl,
                PolicyName = _matchedPolicy,
                SessionId = _currentSessionId?.ToString() ?? "Not registered",
                LastHeartbeat = _lastHeartbeatUtc.HasValue ? _lastHeartbeatUtc.Value.ToLocalTime().ToString("HH:mm:ss") : "Pending",
                WatchdogStatus = watchdogRunning
                    ? (ProcessHardening.IsRunningAsSystem() ? "Running (SYSTEM-Protected)" : "Running (Tamper-Protected)")
                    : "Not Running (Standalone)",
                DetailMessage = _statusDetail,
                OrganizationName = _branding?.OrganizationName ?? "ADGateKeeper",
                OrganizationLogo = _branding?.CurrentLogo
            });
        });
    }

    /// <summary>
    /// Mutual Watchdog Guard (runs when Agent is hosted as NT AUTHORITY\SYSTEM):
    /// If ADGateKeeperAgentService is unexpectedly terminated outside authorized Setup/Uninstall maintenance,
    /// immediately ensures startup mode is Automatic and restarts ADGateKeeperAgentService within ~1.5s.
    /// </summary>
    private async Task MutualWatchdogLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(1500), ct);
                if (File.Exists(ProcessHardening.MaintenanceMarkerPath))
                    continue;

                if (!WindowsSessionHelper.IsWatchdogServiceRunning())
                {
                    _logger.Warn("MUTUAL WATCHDOG: ADGateKeeperAgentService is not running outside maintenance — reviving immediately!");
                    RunHiddenSc("config ADGateKeeperAgentService start= auto");
                    RunHiddenSc("start ADGateKeeperAgentService");
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
            }
        }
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
            p?.WaitForExit(3500);
        }
        catch { }
    }

    private async Task GracefulExitAsync()
    {
        await SendCheckOutBestEffortAsync("Agent exited cleanly (Simulation Mode)");
        _cts.Cancel();
        Shutdown(0);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        SystemEvents.SessionEnding -= OnSessionEnding;
        NetworkChange.NetworkAvailabilityChanged -= OnNetworkChanged;
        NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
        _activeBlockWindow?.DeactivateLockdown();
        _cts.Cancel();
        _sseCts?.Cancel();
        _sseCts?.Dispose();
        _configWatcher?.Dispose();
        _tray?.Dispose();
        _api?.Dispose();
        _showStatusEvent?.Dispose();
        _binaryLockGuard.Dispose();
        _instanceMutex?.Dispose();
        base.OnExit(e);
    }
}
