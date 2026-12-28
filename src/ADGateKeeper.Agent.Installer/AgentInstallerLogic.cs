using System.Diagnostics;
using System.IO;
using System.Reflection;
using ADGateKeeper.Installer.Common;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Config;

namespace ADGateKeeper.Agent.Installer;

public sealed class AgentInstallOptions
{
    public string InstallDir { get; set; } = @"C:\Program Files\ADGateKeeper\Agent";
    public string ServerUrl { get; set; } = "http://localhost:5443";
    public string ApiKey { get; set; } = string.Empty;
    public FailMode FailMode { get; set; } = FailMode.FailOpen;
    public bool AllowSelfSignedTls { get; set; } = false;
    public bool SimulationMode { get; set; } = false;
    public bool RegisterStartupApp { get; set; } = false;
    public bool InstallWatchdogService { get; set; } = true;
    public bool HardenConfigAcl { get; set; } = true;
    public bool StartAgentImmediately { get; set; } = true;
}

public static class AgentInstallerLogic
{
    public const string ServiceName = "ADGateKeeperAgentService";
    public const string ProductKey = "ADGateKeeperAgent";
    public const string StartupValueName = "ADGateKeeperAgent";
    public const string StartMenuFolder = "ADGateKeeper Agent";
    public const string PayloadResourceName = "ADGateKeeper.Agent.Payload.zip";

    public static async Task InstallAsync(AgentInstallOptions opts, Action<int, string> reportProgress)
    {
        void Log(int pct, string msg) => reportProgress(pct, msg);

        Log(5, "Preparing ADGateKeeper Endpoint Agent installation...");
        await SetupEngine.RemoveWatchdogGuardianTaskAsync(m => Log(8, m));
        await SetupEngine.PrepareProtectedServiceForMaintenanceAsync(ServiceName, m => Log(11, m));
        await SetupEngine.StopAndDeleteServiceAsync(ServiceName, m => Log(15, m));
        SetupEngine.KillProcesses("ADGateKeeper.Agent", m => Log(19, m));
        SetupEngine.KillProcesses("ADGateKeeper.AgentService", m => Log(22, m));

        Log(28, $"Extracting agent binaries to {opts.InstallDir}...");
        await SetupEngine.ExtractEmbeddedPayloadAsync(
            Assembly.GetExecutingAssembly(),
            PayloadResourceName,
            "agent-payload.zip",
            opts.InstallDir,
            m => Log(48, m));

        var agentExe = Path.Combine(opts.InstallDir, "ADGateKeeper.Agent.exe");
        var serviceExe = Path.Combine(opts.InstallDir, "ADGateKeeper.AgentService.exe");
        if (!File.Exists(agentExe))
            throw new FileNotFoundException($"Expected agent executable not found: {agentExe}");

        Log(55, $"Writing configuration to {AgentConfig.DefaultConfigPath}...");
        var cfg = new AgentConfig
        {
            ServerUrl = opts.ServerUrl.Trim(),
            ApiKey = opts.ApiKey.Trim(),
            FailMode = opts.FailMode,
            AllowSelfSignedTls = opts.AllowSelfSignedTls,
            SimulationMode = opts.SimulationMode,
            EnableWatchdogService = opts.InstallWatchdogService,
            ShowTrayNotifications = true
        };
        cfg.Save(AgentConfig.DefaultConfigPath);
        Directory.CreateDirectory(cfg.LogDirectory);

        if (opts.HardenConfigAcl)
        {
            await SetupEngine.LockDownConfigAclAsync(AgentConfig.DefaultConfigPath, m => Log(63, m));
        }

        if (opts.InstallWatchdogService && File.Exists(serviceExe))
        {
            // Remove any legacy user-mode HKLM\...\Run startup entry so Windows does NOT spawn a normal-user-killable
            // copy of ADGateKeeper.Agent.exe; the boot-started SYSTEM Watchdog Service injects the protected SYSTEM Agent.
            SetupEngine.RemoveAllUsersStartupApp(StartupValueName, m => Log(72, m));

            SetupEngine.ClearMaintenanceMarker();
            await SetupEngine.InstallAndStartServiceAsync(
                ServiceName,
                "ADGateKeeper Endpoint Watchdog Service",
                "Tamper-resistant SYSTEM boot watchdog service for ADGateKeeper concurrent login enforcement.",
                serviceExe,
                m => Log(82, m),
                tamperHardened: true);

            await SetupEngine.InstallWatchdogGuardianTaskAsync(ServiceName, m => Log(87, m));
        }
        else if (opts.RegisterStartupApp)
        {
            SetupEngine.ClearMaintenanceMarker();
            SetupEngine.SetAllUsersStartupApp(StartupValueName, $"\"{agentExe}\"", m => Log(72, m));
        }
        else
        {
            SetupEngine.ClearMaintenanceMarker();
            SetupEngine.RemoveAllUsersStartupApp(StartupValueName, m => Log(72, m));
        }

        await SetupEngine.CreateStartMenuShortcutAsync(
            StartMenuFolder,
            "ADGateKeeper Agent Status",
            agentExe,
            "--show-status",
            "Open ADGateKeeper Endpoint Agent Status",
            m => Log(90, m));

        SetupEngine.CopySelfAsUninstallerAndRegister(
            ProductKey,
            "ADGateKeeper Endpoint Agent",
            opts.InstallDir,
            ProductVersion.Current,
            m => Log(95, m));

        if (opts.StartAgentImmediately)
        {
            if (opts.InstallWatchdogService && File.Exists(serviceExe))
            {
                Log(98, "SYSTEM Watchdog Service is active and launching protected Agent into active desktop sessions...");
            }
            else
            {
                try
                {
                    Log(98, "Launching ADGateKeeper Agent for current session...");
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = agentExe,
                        WorkingDirectory = opts.InstallDir,
                        UseShellExecute = true
                    });
                }
                catch (Exception ex)
                {
                    Log(98, $"Note: Could not auto-launch interactive agent now (will start on next sign-in): {ex.Message}");
                }
            }
        }

        Log(100, "ADGateKeeper Endpoint Agent installation completed successfully!");
    }

    public static async Task<string> UninstallAsync(string? installDir, bool removeConfig, Action<int, string> reportProgress, bool scheduleSelfDeleteNow = true)
    {
        void Log(int pct, string msg) => reportProgress(pct, msg);

        var targetDir = !string.IsNullOrWhiteSpace(installDir)
            ? installDir
            : SetupEngine.GetInstalledLocation(ProductKey) ?? @"C:\Program Files\ADGateKeeper\Agent";

        Log(10, "Unlocking and stopping ADGateKeeper Watchdog Service and Endpoint Agent...");
        await SetupEngine.RemoveWatchdogGuardianTaskAsync(m => Log(15, m));
        await SetupEngine.PrepareProtectedServiceForMaintenanceAsync(ServiceName, m => Log(20, m));
        await SetupEngine.StopAndDeleteServiceAsync(ServiceName, m => Log(28, m));
        SetupEngine.KillProcesses("ADGateKeeper.Agent", m => Log(38, m));
        SetupEngine.KillProcesses("ADGateKeeper.AgentService", m => Log(45, m));
        SetupEngine.ClearMaintenanceMarker();

        Log(55, "Removing All-Users Startup App registry entry and Start Menu shortcuts...");
        SetupEngine.RemoveAllUsersStartupApp(StartupValueName, m => Log(62, m));
        SetupEngine.RemoveStartMenuFolder(StartMenuFolder, m => Log(70, m));
        SetupEngine.RemoveUninstallRegistration(ProductKey, m => Log(78, m));

        if (removeConfig)
        {
            var dataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ADGateKeeper", "Agent");
            if (Directory.Exists(dataDir))
            {
                try
                {
                    Directory.Delete(dataDir, recursive: true);
                    Log(86, $"Removed agent config directory: {dataDir}");
                }
                catch (Exception ex)
                {
                    Log(86, $"Warning removing config dir: {ex.Message}");
                }
            }
        }

        Log(93, $"Cleaning up installation folder {targetDir}...");
        if (Directory.Exists(targetDir))
        {
            SetupEngine.CleanUnlockedFiles(targetDir, m => Log(96, m));
            if (scheduleSelfDeleteNow)
                SetupEngine.ScheduleSelfDeleteDirectory(targetDir);
        }

        Log(100, "ADGateKeeper Endpoint Agent has been uninstalled.");
        return targetDir;
    }
}
