using System.ComponentModel;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using ADGateKeeper.Agent.Services;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Contracts;

namespace ADGateKeeper.Agent.UI;

public sealed class ExistingSessionViewItem
{
    public string MachineHeader { get; init; } = string.Empty;
    public string DetailsLine { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
}

public partial class BlockWindow : Window
{
    private readonly DispatcherTimer _timer;
    private readonly int _totalSeconds;
    private int _remainingSeconds;
    private readonly bool _canDismiss;
    private readonly bool _enforceLogoff;
    private readonly Func<Task<bool>>? _onRecheckAsync;
    private readonly Func<Task<(bool Success, string Message)>>? _onSelfDisconnectAsync;
    private readonly Action _onExecuteLogoff;
    private readonly string _userSid;
    private readonly int _windowsSessionId;
    private readonly AgentLogger? _logger;
    private KioskLockdownManager? _lockdown;
    private bool _allowClose;
    private bool _logoffTriggered;

    public BlockWindow(
        string title,
        string message,
        string username,
        string policyName,
        string limitDisplay,
        string helpdesk,
        List<SessionSummaryDto> existingSessions,
        int graceSeconds,
        bool allowSelfDisconnect,
        bool isWarnOnlyOrSimulated,
        bool isSimulationMode,
        Func<Task<bool>>? onRecheckAsync,
        Func<Task<(bool Success, string Message)>>? onSelfDisconnectAsync,
        Action onExecuteLogoff,
        string userSid = "",
        int windowsSessionId = 0,
        AgentLogger? logger = null,
        string organizationName = "ADGateKeeper",
        BitmapImage? organizationLogo = null)
    {
        InitializeComponent();

        var orgLabel = string.IsNullOrWhiteSpace(organizationName) ? "ADGateKeeper" : organizationName.Trim();
        Title = $"{orgLabel} Security Notice";
        SubtitleText.Text = $"{orgLabel} Active Directory Session Protection";

        if (organizationLogo is not null)
        {
            ImgOrgLogo.Source = organizationLogo;
            ImgOrgLogo.Visibility = Visibility.Visible;
            DefaultShieldIcon.Visibility = Visibility.Collapsed;
            IconBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(15, 23, 42));
            IconBadge.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(239, 68, 68));
            IconBadge.BorderThickness = new Thickness(1.5);
        }

        _totalSeconds = Math.Max(1, graceSeconds);
        _remainingSeconds = graceSeconds;
        _canDismiss = isWarnOnlyOrSimulated;
        _enforceLogoff = !isWarnOnlyOrSimulated;
        _onRecheckAsync = onRecheckAsync;
        _onSelfDisconnectAsync = onSelfDisconnectAsync;
        _onExecuteLogoff = onExecuteLogoff;
        _userSid = userSid;
        _windowsSessionId = windowsSessionId;
        _logger = logger;

        Loaded += BlockWindow_Loaded;
        Closed += BlockWindow_Closed;

        TitleText.Text = string.IsNullOrWhiteSpace(title) ? "Concurrent Login Limit Reached" : title;
        MessageText.Text = string.IsNullOrWhiteSpace(message)
            ? "Your account is already signed in on another workstation."
            : message;
        UserText.Text = username;
        PolicyText.Text = policyName;
        LimitText.Text = limitDisplay;
        HelpdeskText.Text = helpdesk;

        if (existingSessions.Count > 0)
        {
            ExistingSessionsList.ItemsSource = existingSessions.Select(s => new ExistingSessionViewItem
            {
                MachineHeader = $"{s.MachineName}  ({(string.IsNullOrWhiteSpace(s.IpAddress) ? "Unknown IP" : s.IpAddress)})",
                DetailsLine = $"Type: {s.SessionType}  •  Signed in: {s.LoggedInAtUtc.ToLocalTime():g}  •  Last active: {s.LastHeartbeatAtUtc.ToLocalTime():t}",
                Status = s.Status.ToString().ToUpperInvariant()
            }).ToList();
        }
        else
        {
            SessionsSection.Visibility = Visibility.Collapsed;
        }

        if (allowSelfDisconnect && _onSelfDisconnectAsync is not null && existingSessions.Count > 0)
        {
            SelfDisconnectButton.Visibility = Visibility.Visible;
        }

        if (_onRecheckAsync is null)
        {
            RecheckButton.Visibility = Visibility.Collapsed;
        }

        if (isWarnOnlyOrSimulated)
        {
            if (ImgOrgLogo.Visibility != Visibility.Visible)
                IconBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(217, 119, 6));
            else
                IconBadge.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(217, 119, 6));
            ModePill.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(120, 53, 15));
            ModePillText.Text = isSimulationMode ? "SIMULATION MODE" : "AUDIT / WARN ONLY";
            ModePillText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(253, 230, 138));
            CountdownPanel.Visibility = Visibility.Collapsed;
            AcknowledgeButton.Visibility = Visibility.Visible;
            SignOutNowButton.Visibility = isSimulationMode ? Visibility.Visible : Visibility.Collapsed;
            SignOutNowButton.Content = isSimulationMode ? "Simulate Sign-Out" : "Sign Out Now";
        }

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += Timer_Tick;

        if (_enforceLogoff)
        {
            UpdateCountdownVisual();
            if (_remainingSeconds <= 0)
            {
                TriggerLogoff();
            }
            else
            {
                _timer.Start();
            }
        }
    }

    private void Timer_Tick(object? sender, EventArgs e)
    {
        _remainingSeconds--;
        UpdateCountdownVisual();

        if (_remainingSeconds <= 0)
        {
            _timer.Stop();
            TriggerLogoff();
        }
    }

    private void UpdateCountdownVisual()
    {
        var secs = Math.Max(0, _remainingSeconds);
        CountdownLabel.Text = $"Automatically signing you out of Windows in {secs} second{(secs == 1 ? "" : "s")}...";
        CountdownBig.Text = $"{secs}s";
        CountdownBar.Value = _totalSeconds > 0 ? (secs * 100.0 / _totalSeconds) : 0;
    }

    private void BlockWindow_Loaded(object sender, RoutedEventArgs e)
    {
        if (_enforceLogoff && _logger is not null)
        {
            _lockdown = new KioskLockdownManager(_logger);
            _lockdown.Activate(this, _userSid, _windowsSessionId);
        }
    }

    private void BlockWindow_Closed(object? sender, EventArgs e)
    {
        DeactivateLockdown();
    }

    public void DeactivateLockdown()
    {
        try
        {
            _lockdown?.Deactivate();
            _lockdown = null;
        }
        catch { }
    }

    private void TriggerLogoff()
    {
        if (_logoffTriggered) return;
        _logoffTriggered = true;
        _timer.Stop();
        CountdownLabel.Text = "Signing out of Windows now...";
        CountdownBig.Text = "0s";
        CountdownBar.Value = 0;

        // Restore HKU SAS policy values right before Windows unloads the user's registry hive on logoff
        if (_enforceLogoff && _logger is not null)
        {
            KioskLockdownManager.RestorePolicyFromBackup(_userSid, _logger);
        }

        _onExecuteLogoff();
        if (_canDismiss)
        {
            CloseAllowed();
        }
    }

    public void UpdateBlockedDetails(List<SessionSummaryDto> existingSessions, string limitDisplay, bool allowSelfDisconnect)
    {
        LimitText.Text = limitDisplay;
        if (existingSessions.Count > 0)
        {
            SessionsSection.Visibility = Visibility.Visible;
            ExistingSessionsList.ItemsSource = existingSessions.Select(s => new ExistingSessionViewItem
            {
                MachineHeader = $"{s.MachineName}  ({(string.IsNullOrWhiteSpace(s.IpAddress) ? "Unknown IP" : s.IpAddress)})",
                DetailsLine = $"Type: {s.SessionType}  •  Signed in: {s.LoggedInAtUtc.ToLocalTime():g}  •  Last active: {s.LastHeartbeatAtUtc.ToLocalTime():t}",
                Status = s.Status.ToString().ToUpperInvariant()
            }).ToList();
        }
        else
        {
            SessionsSection.Visibility = Visibility.Collapsed;
        }

        SelfDisconnectButton.Visibility = (allowSelfDisconnect && _onSelfDisconnectAsync is not null && existingSessions.Count > 0)
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    public void CloseAllowed()
    {
        _timer.Stop();
        DeactivateLockdown();
        _allowClose = true;
        Close();
    }

    private void SignOutNowButton_Click(object sender, RoutedEventArgs e)
    {
        TriggerLogoff();
    }

    private void AcknowledgeButton_Click(object sender, RoutedEventArgs e)
    {
        CloseAllowed();
    }

    private async void RecheckButton_Click(object sender, RoutedEventArgs e)
    {
        if (_onRecheckAsync is null) return;
        RecheckButton.IsEnabled = false;
        ShowFeedback("Re-checking session status with ADGateKeeper Central Server...");
        try
        {
            var nowAllowed = await _onRecheckAsync();
            if (nowAllowed)
            {
                CloseAllowed();
            }
            else
            {
                ShowFeedback("Session limit is still exceeded. Sign out from your other workstation first.");
            }
        }
        catch (Exception ex)
        {
            ShowFeedback($"Could not reach server: {ex.Message}");
        }
        finally
        {
            RecheckButton.IsEnabled = true;
        }
    }

    private async void SelfDisconnectButton_Click(object sender, RoutedEventArgs e)
    {
        if (_onSelfDisconnectAsync is null) return;
        SelfDisconnectButton.IsEnabled = false;
        RecheckButton.IsEnabled = false;
        ShowFeedback("Sending remote sign-out to your other workstation(s)...");
        try
        {
            var (success, msg) = await _onSelfDisconnectAsync();
            if (success)
            {
                CloseAllowed();
            }
            else
            {
                ShowFeedback(msg);
            }
        }
        catch (Exception ex)
        {
            ShowFeedback($"Failed to disconnect other session: {ex.Message}");
        }
        finally
        {
            SelfDisconnectButton.IsEnabled = true;
            RecheckButton.IsEnabled = true;
        }
    }

    private void ShowFeedback(string text)
    {
        ActionFeedback.Text = text;
        ActionFeedback.Visibility = Visibility.Visible;
    }

    private void Window_PreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (!_canDismiss)
        {
            if (e.Key == Key.System && e.SystemKey == Key.F4)
            {
                e.Handled = true;
            }
            else if (e.Key == Key.Escape)
            {
                e.Handled = true;
            }
        }
    }

    private void Window_Closing(object? sender, CancelEventArgs e)
    {
        if (!_allowClose && !_canDismiss)
        {
            e.Cancel = true;
        }
    }
}
