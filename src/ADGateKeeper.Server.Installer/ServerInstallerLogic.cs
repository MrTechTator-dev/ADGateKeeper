using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Text.Json;
using ADGateKeeper.Installer.Common;
using ADGateKeeper.Shared;

namespace ADGateKeeper.Server.Installer;

public sealed class ServerInstallOptions
{
    public string InstallDir { get; set; } = @"C:\Program Files\ADGateKeeper\Server";
    public string DatabasePath { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "ADGateKeeper", "Server", "adgatekeeper.db");
    public string BindAddress { get; set; } = "0.0.0.0";
    public int Port { get; set; } = 5443;
    public string ServerDisplayName { get; set; } = "ADGateKeeper Central Server";
    public string AdminUsername { get; set; } = "admin";
    public string AdminPassword { get; set; } = "Admin@12345!";
    public string InitialApiKey { get; set; } = string.Empty;
    public int DefaultMaxSessions { get; set; } = 1;
    public EnforcementMode EnforcementMode { get; set; } = EnforcementMode.Enforce;
    public bool InstallWindowsService { get; set; } = true;
    public bool AddFirewallRule { get; set; } = true;
    public bool CreateShortcuts { get; set; } = true;
    public bool InstallTrayMonitor { get; set; } = true;
    public bool LaunchTrayImmediately { get; set; } = true;
}

public static class ServerInstallerLogic
{
    public const string ServiceName = "ADGateKeeperServer";
    public const string ProductKey = "ADGateKeeperServer";
    public const string TrayStartupValueName = "ADGateKeeperServerTray";
    public const string FirewallRuleName = "ADGateKeeper Central Server (HTTP)";
    public const string StartMenuFolder = "ADGateKeeper Server";
    public const string PayloadResourceName = "ADGateKeeper.Server.Payload.zip";

    public static async Task InstallAsync(ServerInstallOptions opts, Action<int, string> reportProgress)
    {
        void Log(int pct, string msg) => reportProgress(pct, msg);

        Log(5, "Preparing ADGateKeeper Central Server installation...");
        await SetupEngine.StopAndDeleteServiceAsync(ServiceName, m => Log(12, m));
        SetupEngine.KillProcesses("ADGateKeeper.Server", m => Log(16, m));
        SetupEngine.KillProcesses("ADGateKeeper.ServerTray", m => Log(20, m));

        Log(25, $"Extracting server binaries to {opts.InstallDir}...");
        await SetupEngine.ExtractEmbeddedPayloadAsync(
            Assembly.GetExecutingAssembly(),
            PayloadResourceName,
            "server-payload.zip",
            opts.InstallDir,
            m => Log(40, m));

        Log(52, "Writing production configuration...");
        var configDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ADGateKeeper", "Server");
        Directory.CreateDirectory(configDir);

        var dbDir = Path.GetDirectoryName(Path.GetFullPath(opts.DatabasePath));
        if (!string.IsNullOrEmpty(dbDir))
            Directory.CreateDirectory(dbDir);

        var prodConfigPath = Path.Combine(configDir, "appsettings.production.json");
        var cfgObj = new
        {
            Server = new
            {
                Urls = $"http://{opts.BindAddress}:{opts.Port}"
            },
            Database = new
            {
                Path = opts.DatabasePath
            },
            Bootstrap = new
            {
                ServerDisplayName = opts.ServerDisplayName,
                AdminUsername = opts.AdminUsername,
                AdminPassword = opts.AdminPassword,
                InitialApiKey = opts.InitialApiKey,
                DefaultMaxSessions = Math.Max(1, opts.DefaultMaxSessions),
                EnforcementMode = opts.EnforcementMode.ToString(),
                GracePeriodSeconds = 15,
                HeartbeatIntervalSeconds = 30,
                StaleSessionTimeoutSeconds = 90
            }
        };

        var json = JsonSerializer.Serialize(cfgObj, new JsonSerializerOptions { WriteIndented = true });
        await File.WriteAllTextAsync(prodConfigPath, json);
        Log(58, $"Configuration saved to {prodConfigPath}");

        if (opts.AddFirewallRule)
        {
            await SetupEngine.ConfigureInboundFirewallRuleAsync(FirewallRuleName, opts.Port, m => Log(66, m));
        }

        var serverExe = Path.Combine(opts.InstallDir, "ADGateKeeper.Server.exe");
        if (!File.Exists(serverExe))
            throw new FileNotFoundException($"Expected executable not found after extraction: {serverExe}");

        if (opts.InstallWindowsService)
        {
            await SetupEngine.InstallAndStartServiceAsync(
                ServiceName,
                "ADGateKeeper Central Server",
                "Centralized Active Directory concurrent Windows login limit enforcement server and web console.",
                serverExe,
                m => Log(78, m));

            Log(86, "Verifying server health endpoint...");
            await VerifyHealthAsync(opts.Port, m => Log(90, m));
        }

        var trayExe = Path.Combine(opts.InstallDir, "ADGateKeeper.ServerTray.exe");
        if (opts.InstallTrayMonitor && File.Exists(trayExe))
        {
            SetupEngine.SetAllUsersStartupApp(TrayStartupValueName, $"\"{trayExe}\"", m => Log(91, m));
        }
        else
        {
            SetupEngine.RemoveAllUsersStartupApp(TrayStartupValueName, m => Log(91, m));
        }

        if (opts.CreateShortcuts)
        {
            var dashUrl = $"http://localhost:{opts.Port}";
            SetupEngine.CreateUrlShortcut(
                StartMenuFolder,
                "ADGateKeeper Command Center",
                dashUrl,
                m => Log(93, m));

            if (File.Exists(trayExe))
            {
                await SetupEngine.CreateStartMenuShortcutAsync(
                    StartMenuFolder,
                    "ADGateKeeper Server Monitor",
                    trayExe,
                    "--show",
                    "Open ADGateKeeper Server Tray Monitor & Status Widget",
                    m => Log(95, m));
            }
        }

        SetupEngine.CopySelfAsUninstallerAndRegister(
            ProductKey,
            "ADGateKeeper Central Server",
            opts.InstallDir,
            ProductVersion.Current,
            m => Log(97, m));

        if (opts.InstallTrayMonitor && opts.LaunchTrayImmediately && File.Exists(trayExe))
        {
            try
            {
                Log(99, "Launching ADGateKeeper Server Tray Monitor...");
                Process.Start(new ProcessStartInfo
                {
                    FileName = trayExe,
                    Arguments = "--show",
                    WorkingDirectory = opts.InstallDir,
                    UseShellExecute = true
                });
            }
            catch (Exception ex)
            {
                Log(99, $"Note: Tray Monitor will start automatically on next sign-in ({ex.Message}).");
            }
        }

        Log(100, "ADGateKeeper Central Server installation completed successfully!");
    }

    public static async Task<string> UninstallAsync(string? installDir, bool removeDatabase, Action<int, string> reportProgress, bool scheduleSelfDeleteNow = true)
    {
        void Log(int pct, string msg) => reportProgress(pct, msg);

        var targetDir = !string.IsNullOrWhiteSpace(installDir)
            ? installDir
            : SetupEngine.GetInstalledLocation(ProductKey) ?? @"C:\Program Files\ADGateKeeper\Server";

        Log(10, "Stopping ADGateKeeper Central Server service and tray monitor...");
        await SetupEngine.StopAndDeleteServiceAsync(ServiceName, m => Log(25, m));
        SetupEngine.KillProcesses("ADGateKeeper.Server", m => Log(33, m));
        SetupEngine.KillProcesses("ADGateKeeper.ServerTray", m => Log(38, m));

        Log(45, "Removing firewall rule, startup monitor, and Start Menu shortcuts...");
        SetupEngine.RemoveAllUsersStartupApp(TrayStartupValueName, m => Log(50, m));
        await SetupEngine.RemoveFirewallRuleAsync(FirewallRuleName, m => Log(58, m));
        SetupEngine.RemoveStartMenuFolder(StartMenuFolder, m => Log(65, m));
        SetupEngine.RemoveUninstallRegistration(ProductKey, m => Log(75, m));

        if (removeDatabase)
        {
            var dataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ADGateKeeper", "Server");
            if (Directory.Exists(dataDir))
            {
                try
                {
                    Directory.Delete(dataDir, recursive: true);
                    Log(85, $"Deleted server database and config directory: {dataDir}");
                }
                catch (Exception ex)
                {
                    Log(85, $"Warning removing data dir: {ex.Message}");
                }
            }
        }

        Log(92, $"Cleaning up installation folder {targetDir}...");
        if (Directory.Exists(targetDir))
        {
            SetupEngine.CleanUnlockedFiles(targetDir, m => Log(96, m));
            if (scheduleSelfDeleteNow)
                SetupEngine.ScheduleSelfDeleteDirectory(targetDir);
        }

        Log(100, "ADGateKeeper Central Server has been uninstalled.");
        return targetDir;
    }

    private static async Task VerifyHealthAsync(int port, Action<string> log)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
        for (var i = 1; i <= 8; i++)
        {
            try
            {
                using var resp = await http.GetAsync($"http://127.0.0.1:{port}/health");
                if (resp.IsSuccessStatusCode)
                {
                    log($"Health check passed: http://127.0.0.1:{port}/health (HTTP 200 OK).");
                    return;
                }
            }
            catch
            {
            }
            await Task.Delay(750);
        }
        log("Note: Service started, health endpoint is still warming up.");
    }
}
