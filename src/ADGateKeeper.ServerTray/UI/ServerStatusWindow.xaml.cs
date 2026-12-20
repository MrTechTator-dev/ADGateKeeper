using System.ComponentModel;
using System.Windows;
using System.Windows.Media;
using ADGateKeeper.ServerTray.Services;

namespace ADGateKeeper.ServerTray.UI;

public partial class ServerStatusWindow : Window
{
    private readonly Func<string, Task> _onServiceActionAsync;
    private readonly Action _onOpenDashboard;
    private readonly Action _onOpenDataFolder;

    public ServerStatusWindow(
        Func<string, Task> onServiceActionAsync,
        Action onOpenDashboard,
        Action onOpenDataFolder)
    {
        InitializeComponent();
        _onServiceActionAsync = onServiceActionAsync;
        _onOpenDashboard = onOpenDashboard;
        _onOpenDataFolder = onOpenDataFolder;
    }

    public void UpdateSnapshot(ServerWidgetSnapshot snap)
    {
        TxtServerTitle.Text = snap.ServerName;
        StatusPillText.Text = snap.StatusLabel;

        if (snap.StatusTone == "ok")
        {
            StatusPill.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(6, 95, 70));
            StatusPillText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(110, 231, 183));
        }
        else if (snap.StatusTone == "warn")
        {
            StatusPill.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(120, 53, 15));
            StatusPillText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(253, 230, 138));
        }
        else
        {
            StatusPill.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(127, 29, 29));
            StatusPillText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(254, 202, 202));
        }

        KpiSessions.Text = snap.ActiveSessions.ToString();
        KpiOnline.Text = snap.OnlineAgents.ToString();
        KpiOffline.Text = snap.OfflineAgents.ToString();
        KpiBlocked.Text = snap.Blocked24h.ToString();

        TxtServiceState.Text = snap.ServiceState;
        TxtDashUrl.Text = snap.DashboardUrl;
        TxtMode.Text = snap.ModeSummary;
        TxtUptime.Text = snap.Uptime;
        TxtDbPath.Text = snap.DatabasePath;
        TxtLastCheck.Text = snap.CheckedAtLocal.ToString("HH:mm:ss");
        TxtDetail.Text = snap.DetailMessage;

        BtnStart.IsEnabled = snap.ServiceInstalled && !snap.ServiceRunning;
        BtnStop.IsEnabled = snap.ServiceInstalled && snap.ServiceRunning;
        BtnRestart.IsEnabled = snap.ServiceInstalled;
    }

    private async void BtnStart_Click(object sender, RoutedEventArgs e) => await RunActionAsync("start");
    private async void BtnRestart_Click(object sender, RoutedEventArgs e) => await RunActionAsync("restart");
    private async void BtnStop_Click(object sender, RoutedEventArgs e) => await RunActionAsync("stop");

    private async Task RunActionAsync(string action)
    {
        BtnStart.IsEnabled = BtnStop.IsEnabled = BtnRestart.IsEnabled = false;
        TxtDetail.Text = $"Executing service {action}...";
        try
        {
            await _onServiceActionAsync(action);
        }
        finally
        {
            // Next snapshot refresh restores button states
        }
    }

    private void BtnOpenDash_Click(object sender, RoutedEventArgs e) => _onOpenDashboard();
    private void BtnFolder_Click(object sender, RoutedEventArgs e) => _onOpenDataFolder();
    private void BtnHide_Click(object sender, RoutedEventArgs e) => Hide();

    protected override void OnClosing(CancelEventArgs e)
    {
        e.Cancel = true;
        Hide();
    }
}
