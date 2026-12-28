using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace ADGateKeeper.Agent.UI;

public sealed class AgentStatusViewModel
{
    public string StatusLabel { get; init; } = "CONNECTING";
    public string StatusTone { get; init; } = "ok"; // ok, warn, err
    public string Username { get; init; } = "";
    public string Machine { get; init; } = "";
    public string ServerUrl { get; init; } = "";
    public string PolicyName { get; init; } = "";
    public string SessionId { get; init; } = "";
    public string LastHeartbeat { get; init; } = "";
    public string WatchdogStatus { get; init; } = "";
    public string DetailMessage { get; init; } = "";
    public string OrganizationName { get; init; } = "ADGateKeeper";
    public BitmapImage? OrganizationLogo { get; init; }
}

public partial class StatusWindow : Window
{
    private readonly Func<Task> _onVerifyNowAsync;
    private readonly Action _onConfigureAdmin;

    public StatusWindow(Func<Task> onVerifyNowAsync, Action onConfigureAdmin)
    {
        InitializeComponent();
        _onVerifyNowAsync = onVerifyNowAsync;
        _onConfigureAdmin = onConfigureAdmin;
    }

    public void UpdateView(AgentStatusViewModel vm)
    {
        StatusPillText.Text = vm.StatusLabel;
        if (vm.StatusTone == "ok")
        {
            StatusPill.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(6, 95, 70));
            StatusPillText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(110, 231, 183));
        }
        else if (vm.StatusTone == "warn")
        {
            StatusPill.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(120, 53, 15));
            StatusPillText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(253, 230, 138));
        }
        else
        {
            StatusPill.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(127, 29, 29));
            StatusPillText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(254, 202, 202));
        }

        TxtUser.Text = vm.Username;
        TxtMachine.Text = vm.Machine;
        TxtServer.Text = vm.ServerUrl;
        TxtPolicy.Text = vm.PolicyName;
        TxtSessionId.Text = vm.SessionId;
        TxtHeartbeat.Text = vm.LastHeartbeat;
        TxtWatchdog.Text = vm.WatchdogStatus;
        TxtDetail.Text = vm.DetailMessage;

        var brandName = string.IsNullOrWhiteSpace(vm.OrganizationName) ? "ADGateKeeper" : vm.OrganizationName;
        TxtBrandTitle.Text = brandName.EndsWith("Agent", StringComparison.OrdinalIgnoreCase) ? brandName : $"{brandName} Agent";
        Title = $"{brandName} Endpoint Agent";

        if (vm.OrganizationLogo is not null)
        {
            ImgOrgLogo.Source = vm.OrganizationLogo;
            ImgOrgLogo.Visibility = Visibility.Visible;
            DefaultShieldIcon.Visibility = Visibility.Collapsed;
            LogoBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(15, 23, 42));
            LogoBadge.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(51, 65, 85));
            LogoBadge.BorderThickness = new Thickness(1);
        }
        else
        {
            ImgOrgLogo.Source = null;
            ImgOrgLogo.Visibility = Visibility.Collapsed;
            DefaultShieldIcon.Visibility = Visibility.Visible;
            LogoBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(37, 99, 235));
            LogoBadge.BorderThickness = new Thickness(0);
        }
    }

    private async void BtnRecheck_Click(object sender, RoutedEventArgs e)
    {
        BtnRecheck.IsEnabled = false;
        try
        {
            await _onVerifyNowAsync();
        }
        finally
        {
            BtnRecheck.IsEnabled = true;
        }
    }

    private void BtnConfigure_Click(object sender, RoutedEventArgs e)
    {
        _onConfigureAdmin();
    }

    private void BtnClose_Click(object sender, RoutedEventArgs e)
    {
        Hide();
    }

    protected override void OnClosing(System.ComponentModel.CancelEventArgs e)
    {
        e.Cancel = true;
        Hide();
    }
}
