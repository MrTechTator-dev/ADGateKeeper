using System.IO;
using System.Windows;
using ADGateKeeper.Installer.Common;
using ADGateKeeper.Shared;
using Application = System.Windows.Application;

namespace ADGateKeeper.Agent.Installer;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var parsed = SetupEngine.ParseArgs(e.Args);
        var isSilent = SetupEngine.HasFlag(parsed, "silent", "quiet", "q", "qn");
        var isUninstall = SetupEngine.HasFlag(parsed, "uninstall", "remove");

        if (isSilent)
        {
            try
            {
                if (isUninstall)
                {
                    var wipe = SetupEngine.HasFlag(parsed, "wipe-config", "remove-config");
                    await AgentInstallerLogic.UninstallAsync(
                        SetupEngine.GetArg(parsed, "install-dir"),
                        wipe,
                        (_, _) => { });
                }
                else
                {
                    var serverUrl = SetupEngine.GetArg(parsed, "server-url", "server") ?? "http://localhost:5443";
                    var apiKey = SetupEngine.GetArg(parsed, "api-key", "key") ?? string.Empty;
                    var failStr = SetupEngine.GetArg(parsed, "fail-mode") ?? "FailOpen";

                    var opts = new AgentInstallOptions
                    {
                        InstallDir = SetupEngine.GetArg(parsed, "install-dir") ?? @"C:\Program Files\ADGateKeeper\Agent",
                        ServerUrl = serverUrl,
                        ApiKey = apiKey,
                        FailMode = Enum.TryParse<FailMode>(failStr, true, out var fm) ? fm : FailMode.FailOpen,
                        AllowSelfSignedTls = SetupEngine.HasFlag(parsed, "allow-self-signed"),
                        SimulationMode = SetupEngine.HasFlag(parsed, "simulate"),
                        RegisterStartupApp = !parsed.TryGetValue("startup", out var st) || !st.Equals("false", StringComparison.OrdinalIgnoreCase),
                        InstallWatchdogService = !parsed.TryGetValue("watchdog", out var wd) || !wd.Equals("false", StringComparison.OrdinalIgnoreCase),
                        HardenConfigAcl = !parsed.TryGetValue("harden-acl", out var ha) || !ha.Equals("false", StringComparison.OrdinalIgnoreCase),
                        StartAgentImmediately = !SetupEngine.HasFlag(parsed, "no-start")
                    };

                    await AgentInstallerLogic.InstallAsync(opts, (_, _) => { });
                }

                Shutdown(0);
            }
            catch (Exception ex)
            {
                try
                {
                    var errLog = Path.Combine(Path.GetTempPath(), "ADGateKeeper-Agent-Setup-Error.log");
                    await File.WriteAllTextAsync(errLog, $"{DateTime.UtcNow:O}\n{ex}");
                }
                catch { }
                Shutdown(1);
            }
            return;
        }

        var win = new MainWindow(startInUninstallMode: isUninstall);
        MainWindow = win;
        ShutdownMode = ShutdownMode.OnMainWindowClose;
        win.Show();
    }
}
