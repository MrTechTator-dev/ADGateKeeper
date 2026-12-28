using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using ADGateKeeper.Installer.Common;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Config;
using MessageBox = System.Windows.MessageBox;

namespace ADGateKeeper.Agent.Installer;

public partial class MainWindow : Window
{
    private int _step = 1;
    private readonly bool _startedInUninstallMode;
    private string? _pendingSelfDeleteDir;

    public MainWindow(bool startInUninstallMode = false)
    {
        InitializeComponent();
        _startedInUninstallMode = startInUninstallMode;

        var existing = SetupEngine.GetInstalledLocation(AgentInstallerLogic.ProductKey);
        if (!string.IsNullOrWhiteSpace(existing))
        {
            TxtInstallDir.Text = existing;
            ExistingInstallBanner.Visibility = Visibility.Visible;
        }

        // Pre-populate from existing agent config if upgrading
        if (File.Exists(AgentConfig.DefaultConfigPath))
        {
            var cfg = AgentConfig.Load();
            TxtServerUrl.Text = cfg.ServerUrl;
            TxtApiKey.Text = cfg.ApiKey;
            ChkAllowSelfSigned.IsChecked = cfg.AllowSelfSignedTls;
            ChkSimulation.IsChecked = cfg.SimulationMode;
            CmbFailMode.SelectedIndex = cfg.FailMode == FailMode.FailClosed ? 1 : 0;
        }

        if (startInUninstallMode)
        {
            Loaded += (_, _) => Dispatcher.BeginInvoke(
                System.Windows.Threading.DispatcherPriority.ApplicationIdle,
                new Action(PromptAndRunUninstall));
        }
    }

    private void SetStep(int step)
    {
        _step = step;
        Page1.Visibility = step == 1 ? Visibility.Visible : Visibility.Collapsed;
        Page2.Visibility = step == 2 ? Visibility.Visible : Visibility.Collapsed;
        Page3.Visibility = step == 3 ? Visibility.Visible : Visibility.Collapsed;
        Page4.Visibility = step == 4 ? Visibility.Visible : Visibility.Collapsed;

        HighlightStep(StepInd1, step == 1);
        HighlightStep(StepInd2, step == 2);
        HighlightStep(StepInd3, step == 3);
        HighlightStep(StepInd4, step == 4);

        BtnBack.Visibility = step == 2 ? Visibility.Visible : Visibility.Collapsed;
        BtnCancel.Visibility = step < 3 ? Visibility.Visible : Visibility.Collapsed;
        BtnNext.IsEnabled = step != 3;
        BtnNext.Content = step switch
        {
            1 => "Next →",
            2 => "Install Agent",
            3 => "Installing...",
            _ => "Finish"
        };
    }

    private static void HighlightStep(Border b, bool active)
    {
        b.Background = active
            ? new SolidColorBrush(System.Windows.Media.Color.FromRgb(29, 53, 87))
            : System.Windows.Media.Brushes.Transparent;
        if (b.Child is TextBlock tb)
        {
            tb.Foreground = active
                ? new SolidColorBrush(System.Windows.Media.Color.FromRgb(147, 197, 253))
                : new SolidColorBrush(System.Windows.Media.Color.FromRgb(148, 163, 184));
            tb.FontWeight = active ? FontWeights.SemiBold : FontWeights.Normal;
        }
    }

    private void BrowseInstallDir_Click(object sender, RoutedEventArgs e)
    {
        using var dlg = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "Select ADGateKeeper Agent Installation Directory",
            SelectedPath = TxtInstallDir.Text
        };
        if (dlg.ShowDialog() == System.Windows.Forms.DialogResult.OK)
            TxtInstallDir.Text = dlg.SelectedPath;
    }

    private async void BtnTestConn_Click(object sender, RoutedEventArgs e)
    {
        BtnTestConn.IsEnabled = false;
        TxtConnResult.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(148, 163, 184));
        TxtConnResult.Text = "Testing connection...";
        try
        {
            var (ok, msg) = await SetupEngine.TestServerConnectionAsync(
                TxtServerUrl.Text.Trim(),
                TxtApiKey.Text.Trim(),
                ChkAllowSelfSigned.IsChecked == true);

            TxtConnResult.Foreground = ok
                ? new SolidColorBrush(System.Windows.Media.Color.FromRgb(52, 211, 153))
                : new SolidColorBrush(System.Windows.Media.Color.FromRgb(252, 165, 165));
            TxtConnResult.Text = (ok ? "✓ " : "✗ ") + msg;
        }
        finally
        {
            BtnTestConn.IsEnabled = true;
        }
    }

    private void BtnBack_Click(object sender, RoutedEventArgs e)
    {
        if (_step == 2) SetStep(1);
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e) => Close();

    private async void BtnNext_Click(object sender, RoutedEventArgs e)
    {
        if (_step == 1)
        {
            if (string.IsNullOrWhiteSpace(TxtInstallDir.Text))
            {
                MessageBox.Show("Installation Directory is required.", "Validation", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            SetStep(2);
            return;
        }

        if (_step == 2)
        {
            Step2Error.Visibility = Visibility.Collapsed;
            if (string.IsNullOrWhiteSpace(TxtServerUrl.Text))
            {
                ShowStep2Error("Central Server URL is required.");
                return;
            }
            if (string.IsNullOrWhiteSpace(TxtApiKey.Text))
            {
                ShowStep2Error("Agent API Key is required (copy it from the Central Server setup or Command Center → Keys & Security).");
                return;
            }

            var failTag = (CmbFailMode.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "FailOpen";
            var opts = new AgentInstallOptions
            {
                InstallDir = TxtInstallDir.Text.Trim(),
                ServerUrl = TxtServerUrl.Text.Trim(),
                ApiKey = TxtApiKey.Text.Trim(),
                FailMode = Enum.TryParse<FailMode>(failTag, out var fm) ? fm : FailMode.FailOpen,
                AllowSelfSignedTls = ChkAllowSelfSigned.IsChecked == true,
                SimulationMode = ChkSimulation.IsChecked == true,
                RegisterStartupApp = ChkStartup.IsChecked == true,
                InstallWatchdogService = ChkWatchdog.IsChecked == true,
                HardenConfigAcl = ChkAcl.IsChecked == true,
                StartAgentImmediately = ChkStartNow.IsChecked == true
            };

            SetStep(3);
            LogBox.Clear();
            try
            {
                await Task.Run(() => AgentInstallerLogic.InstallAsync(opts, (pct, msg) =>
                {
                    Dispatcher.Invoke(() =>
                    {
                        ProgressBar.Value = pct;
                        LogBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {msg}{Environment.NewLine}");
                        LogBox.ScrollToEnd();
                    });
                }));

                SumServer.Text = opts.ServerUrl;
                SumProtections.Text =
                    $"• Boot-Time SYSTEM Watchdog Service: {(opts.InstallWatchdogService ? "Installed & Non-Stoppable (Auto-Recovery + Mutual Watchdog)" : "Disabled")}\n" +
                    $"• Binary & Folder Protection: {(opts.InstallWatchdogService && opts.HardenConfigAcl ? "Single-File Binaries + Active Kernel File Locks + Read-Only User ACLs" : "Standard ACLs")}\n" +
                    $"• Offline Fail Mode: {opts.FailMode}\n" +
                    $"• Enforcement: {(opts.SimulationMode ? "Safe Simulation Mode (No OS Sign-Out)" : "Active Enforcement + Kiosk Block Lockdown")}";
                SummaryBox.Visibility = Visibility.Visible;
                SetStep(4);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Installation failed:\n\n{ex.Message}", "ADGateKeeper Agent Setup Error", MessageBoxButton.OK, MessageBoxImage.Error);
                SetStep(2);
            }
            return;
        }

        if (_step == 4)
        {
            Close();
        }
    }

    private void StartUninstall_Click(object sender, RoutedEventArgs e) => PromptAndRunUninstall();

    private async void PromptAndRunUninstall()
    {
        var confirm = MessageBox.Show(
            "Are you sure you want to uninstall ADGateKeeper Endpoint Agent from this computer?",
            "Uninstall ADGateKeeper Agent",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes)
        {
            if (_startedInUninstallMode) Close();
            return;
        }

        var installDir = TxtInstallDir.Text.Trim();
        InstallTitle.Text = "Uninstalling ADGateKeeper Endpoint Agent...";
        SetStep(3);
        LogBox.Clear();
        try
        {
            _pendingSelfDeleteDir = await Task.Run(() => AgentInstallerLogic.UninstallAsync(installDir, removeConfig: true, (pct, msg) =>
            {
                Dispatcher.Invoke(() =>
                {
                    ProgressBar.Value = pct;
                    LogBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {msg}{Environment.NewLine}");
                    LogBox.ScrollToEnd();
                });
            }, scheduleSelfDeleteNow: false));

            CompleteTitle.Text = "Uninstallation Complete";
            CompleteSubtitle.Text = "ADGateKeeper Endpoint Agent and Watchdog Service have been removed.";
            SummaryBox.Visibility = Visibility.Collapsed;
            SetStep(4);
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Uninstall failed:\n\n{ex.Message}", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            Close();
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        base.OnClosed(e);
        if (!string.IsNullOrWhiteSpace(_pendingSelfDeleteDir) && Directory.Exists(_pendingSelfDeleteDir))
        {
            SetupEngine.ScheduleSelfDeleteDirectory(_pendingSelfDeleteDir);
        }
    }

    private void ShowStep2Error(string msg)
    {
        Step2Error.Text = msg;
        Step2Error.Visibility = Visibility.Visible;
    }
}
