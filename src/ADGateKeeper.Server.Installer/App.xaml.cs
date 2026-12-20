using System.IO;
using System.Windows;
using ADGateKeeper.Installer.Common;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Security;
using Application = System.Windows.Application;

namespace ADGateKeeper.Server.Installer;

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
                    var wipeData = SetupEngine.HasFlag(parsed, "wipe-data", "remove-db");
                    await ServerInstallerLogic.UninstallAsync(
                        SetupEngine.GetArg(parsed, "install-dir"),
                        wipeData,
                        (_, _) => { });
                }
                else
                {
                    var opts = new ServerInstallOptions
                    {
                        InstallDir = SetupEngine.GetArg(parsed, "install-dir") ?? @"C:\Program Files\ADGateKeeper\Server",
                        Port = int.TryParse(SetupEngine.GetArg(parsed, "port"), out var p) ? p : 5443,
                        BindAddress = SetupEngine.GetArg(parsed, "bind") ?? "0.0.0.0",
                        AdminUsername = SetupEngine.GetArg(parsed, "admin-user") ?? "admin",
                        AdminPassword = SetupEngine.GetArg(parsed, "admin-pass") ?? "Admin@12345!",
                        InitialApiKey = SetupEngine.GetArg(parsed, "api-key") ?? CryptoHelpers.GenerateApiKey(),
                        DefaultMaxSessions = int.TryParse(SetupEngine.GetArg(parsed, "max-sessions"), out var m) ? m : 1,
                        EnforcementMode = Enum.TryParse<EnforcementMode>(SetupEngine.GetArg(parsed, "mode"), true, out var em) ? em : EnforcementMode.Enforce,
                        InstallWindowsService = !parsed.TryGetValue("service", out var sv) || !sv.Equals("false", StringComparison.OrdinalIgnoreCase),
                        InstallTrayMonitor = !parsed.TryGetValue("tray", out var tr) || !tr.Equals("false", StringComparison.OrdinalIgnoreCase),
                        LaunchTrayImmediately = false,
                        AddFirewallRule = !parsed.TryGetValue("firewall", out var fw) || !fw.Equals("false", StringComparison.OrdinalIgnoreCase)
                    };
                    var dbArg = SetupEngine.GetArg(parsed, "db-path");
                    if (!string.IsNullOrWhiteSpace(dbArg)) opts.DatabasePath = dbArg;

                    await ServerInstallerLogic.InstallAsync(opts, (_, _) => { });
                }

                Shutdown(0);
            }
            catch (Exception ex)
            {
                try
                {
                    var errLog = Path.Combine(Path.GetTempPath(), "ADGateKeeper-Server-Setup-Error.log");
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
