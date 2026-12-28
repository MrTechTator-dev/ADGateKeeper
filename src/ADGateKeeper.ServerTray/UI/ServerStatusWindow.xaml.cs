using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using ADGateKeeper.ServerTray.Services;

namespace ADGateKeeper.ServerTray.UI;

public partial class ServerStatusWindow : Window
{
    private readonly Func<string, Task> _onServiceActionAsync;
    private readonly Action _onOpenDashboard;
    private readonly Action _onOpenDataFolder;
    private string _appliedLogoDataUrl = "";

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
        Title = $"{(string.IsNullOrWhiteSpace(snap.OrganizationName) ? "ADGateKeeper" : snap.OrganizationName)} Central Server Monitor";
        ApplyLogo(snap.LogoDataUrl);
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

    private void ApplyLogo(string logoDataUrl)
    {
        var norm = logoDataUrl ?? string.Empty;
        if (string.Equals(norm, _appliedLogoDataUrl, StringComparison.Ordinal)) return;
        _appliedLogoDataUrl = norm;

        if (!string.IsNullOrWhiteSpace(norm))
        {
            var comma = norm.IndexOf(',');
            if (comma > 0)
            {
                try
                {
                    var bytes = Convert.FromBase64String(norm[(comma + 1)..]);
                    using var ms = new MemoryStream(bytes);
                    var bmp = new BitmapImage();
                    bmp.BeginInit();
                    bmp.CacheOption = BitmapCacheOption.OnLoad;
                    bmp.StreamSource = ms;
                    bmp.EndInit();
                    bmp.Freeze();

                    ImgOrgLogo.Source = bmp;
                    ImgOrgLogo.Visibility = Visibility.Visible;
                    DefaultShieldIcon.Visibility = Visibility.Collapsed;
                    LogoBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(15, 23, 42));
                    LogoBadge.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(51, 65, 85));
                    LogoBadge.BorderThickness = new Thickness(1);
                    return;
                }
                catch { }
            }
        }

        ImgOrgLogo.Source = null;
        ImgOrgLogo.Visibility = Visibility.Collapsed;
        DefaultShieldIcon.Visibility = Visibility.Visible;
        LogoBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(37, 99, 235));
        LogoBadge.BorderThickness = new Thickness(0);
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        e.Cancel = true;
        Hide();
    }
}
