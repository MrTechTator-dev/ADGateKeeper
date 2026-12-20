using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Forms;
using ADGateKeeper.ServerTray.Services;
using ADGateKeeper.ServerTray.UI;
using Application = System.Windows.Application;

namespace ADGateKeeper.ServerTray;

public partial class App : Application
{
    private Mutex? _mutex;
    private ServerMonitorService? _monitor;
    private ServerTrayIconManager? _tray;
    private ServerStatusWindow? _window;
    private readonly CancellationTokenSource _cts = new();
    private ServerWidgetSnapshot _latest = new();

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var sessionId = Process.GetCurrentProcess().SessionId;
        _mutex = new Mutex(true, $@"Local\ADGateKeeper.ServerTray.{sessionId}", out var createdNew);
        if (!createdNew)
        {
            Shutdown(0);
            return;
        }

        _monitor = new ServerMonitorService();
        _window = new ServerStatusWindow(
            onServiceActionAsync: ExecuteServiceActionAsync,
            onOpenDashboard: OpenDashboard,
            onOpenDataFolder: OpenDataFolder);

        _tray = new ServerTrayIconManager(
            onShowWidget: ShowWidget,
            onOpenDashboard: OpenDashboard,
            onStartService: () => _ = ExecuteServiceActionAsync("start"),
            onRestartService: () => _ = ExecuteServiceActionAsync("restart"),
            onStopService: () => _ = ExecuteServiceActionAsync("stop"),
            onOpenDataFolder: OpenDataFolder,
            onExit: ExitApp);

        await RefreshOnceAsync();

        if (e.Args.Any(a => a.Equals("--show", StringComparison.OrdinalIgnoreCase)))
        {
            ShowWidget();
        }

        _ = Task.Run(() => PollLoopAsync(_cts.Token));
    }

    private async Task PollLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(5), ct);
                await RefreshOnceAsync(ct);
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

    private async Task RefreshOnceAsync(CancellationToken ct = default)
    {
        if (_monitor is null) return;
        var snap = await _monitor.PollStatusAsync(ct);
        _latest = snap;

        Dispatcher.Invoke(() =>
        {
            _window?.UpdateSnapshot(snap);
            var tip = $"ADGateKeeper Server ({snap.StatusLabel}) · {snap.ActiveSessions} sess · {snap.OnlineAgents} online";
            _tray?.SetState(snap.StatusTone, tip);
        });
    }

    private async Task ExecuteServiceActionAsync(string action)
    {
        if (_monitor is null) return;
        var (ok, msg) = await _monitor.ControlServiceAsync(action);
        Dispatcher.Invoke(() =>
        {
            _tray?.ShowBalloon(
                "ADGateKeeper Central Server",
                msg,
                ok ? ToolTipIcon.Info : ToolTipIcon.Warning);
        });
        await Task.Delay(1000);
        await RefreshOnceAsync();
    }

    private void ShowWidget()
    {
        Dispatcher.Invoke(() =>
        {
            _window?.UpdateSnapshot(_latest);
            _window?.Show();
            _window?.Activate();
        });
    }

    private void OpenDashboard()
    {
        try
        {
            Process.Start(new ProcessStartInfo(_latest.DashboardUrl) { UseShellExecute = true });
        }
        catch { }
    }

    private void OpenDataFolder()
    {
        try
        {
            if (_monitor is not null)
            {
                Directory.CreateDirectory(_monitor.DataDirectory);
                Process.Start(new ProcessStartInfo(_monitor.DataDirectory) { UseShellExecute = true });
            }
        }
        catch { }
    }

    private void ExitApp()
    {
        _cts.Cancel();
        Shutdown(0);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _cts.Cancel();
        _tray?.Dispose();
        _monitor?.Dispose();
        _mutex?.Dispose();
        base.OnExit(e);
    }
}
