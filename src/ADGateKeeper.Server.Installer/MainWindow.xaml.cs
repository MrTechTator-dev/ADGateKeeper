using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using ADGateKeeper.Installer.Common;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Security;
using MessageBox = System.Windows.MessageBox;

namespace ADGateKeeper.Server.Installer;

public partial class MainWindow : Window
{
    private int _step = 1;
    private bool _isUninstalling;
    private readonly bool _startedInUninstallMode;
    private string? _pendingSelfDeleteDir;
    private int _installedPort = 5443;

    public MainWindow(bool startInUninstallMode = false)
    {
        InitializeComponent();
        _startedInUninstallMode = startInUninstallMode;

        TxtDbPath.Text = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "ADGateKeeper", "Server", "adgatekeeper.db");
        TxtApiKey.Text = CryptoHelpers.GenerateApiKey();
        TxtAdminPass.Password = "Admin@12345!";

        var existing = SetupEngine.GetInstalledLocation(ServerInstallerLogic.ProductKey);
        if (!string.IsNullOrWhiteSpace(existing))
        {
            TxtInstallDir.Text = existing;
            ExistingInstallBanner.Visibility = Visibility.Visible;
            TryLoadExistingServerConfig();
        }

        if (startInUninstallMode)
        {
            Loaded += (_, _) => Dispatcher.BeginInvoke(
                System.Windows.Threading.DispatcherPriority.ApplicationIdle,
                new Action(PromptAndRunUninstall));
        }
    }

    private void TryLoadExistingServerConfig()
    {
        try
        {
            var cfgPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "ADGateKeeper", "Server", "appsettings.production.json");
            if (!File.Exists(cfgPath)) return;

            using var doc = JsonDocument.Parse(File.ReadAllText(cfgPath));
            var root = doc.RootElement;
            if (root.TryGetProperty("Database", out var dbObj) && dbObj.TryGetProperty("Path", out var dbPath) && !string.IsNullOrWhiteSpace(dbPath.GetString()))
                TxtDbPath.Text = dbPath.GetString()!;
            if (root.TryGetProperty("Server", out var srvObj) && srvObj.TryGetProperty("Urls", out var urls))
            {
                var u = urls.GetString() ?? "";
                var colon = u.LastIndexOf(':');
                if (colon > 0 && int.TryParse(u[(colon + 1)..], out var port))
                    TxtPort.Text = port.ToString();
            }
            if (root.TryGetProperty("Bootstrap", out var bs))
            {
                if (bs.TryGetProperty("ServerDisplayName", out var sn) && !string.IsNullOrWhiteSpace(sn.GetString()))
                    TxtServerName.Text = sn.GetString()!;
                if (bs.TryGetProperty("InitialApiKey", out var ak) && !string.IsNullOrWhiteSpace(ak.GetString()))
                    TxtApiKey.Text = ak.GetString()!;
                if (bs.TryGetProperty("DefaultMaxSessions", out var ms) && ms.TryGetInt32(out var msVal))
                    TxtMaxSessions.Text = msVal.ToString();
            }
        }
        catch { }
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
            2 => "Install Server",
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
            Description = "Select ADGateKeeper Central Server Installation Directory",
            SelectedPath = TxtInstallDir.Text
        };
        if (dlg.ShowDialog() == System.Windows.Forms.DialogResult.OK)
            TxtInstallDir.Text = dlg.SelectedPath;
    }

    private void CopyApiKey_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            System.Windows.Clipboard.SetText(TxtApiKey.Text);
            MessageBox.Show("Agent API Key copied to clipboard.", "ADGateKeeper Setup", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Could not access clipboard ({ex.Message}). Please select and copy the key manually.", "Clipboard Busy", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void RegenApiKey_Click(object sender, RoutedEventArgs e)
    {
        TxtApiKey.Text = CryptoHelpers.GenerateApiKey();
    }

    private void BtnBack_Click(object sender, RoutedEventArgs e)
    {
        if (_step == 2) SetStep(1);
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        Close();
    }

    private async void BtnNext_Click(object sender, RoutedEventArgs e)
    {
        if (_step == 1)
        {
            if (string.IsNullOrWhiteSpace(TxtInstallDir.Text) || string.IsNullOrWhiteSpace(TxtDbPath.Text))
            {
                MessageBox.Show("Installation Directory and Database Path are required.", "Validation", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            SetStep(2);
            return;
        }

        if (_step == 2)
        {
            Step2Error.Visibility = Visibility.Collapsed;
            if (string.IsNullOrWhiteSpace(TxtAdminUser.Text))
            {
                ShowStep2Error("Administrator username is required.");
                return;
            }
            if (!int.TryParse(TxtPort.Text.Trim(), out var port) || port < 1 || port > 65535)
            {
                ShowStep2Error("Please enter a valid TCP port (1–65535).");
                return;
            }
            if (TxtAdminPass.Password.Length < 8)
            {
                ShowStep2Error("Administrator password must be at least 8 characters.");
                return;
            }
            if (string.IsNullOrWhiteSpace(TxtApiKey.Text))
            {
                ShowStep2Error("Agent API Key is required.");
                return;
            }

            _installedPort = port;
            var modeTag = (CmbMode.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "Enforce";
            var opts = new ServerInstallOptions
            {
                InstallDir = TxtInstallDir.Text.Trim(),
                DatabasePath = TxtDbPath.Text.Trim(),
                Port = port,
                ServerDisplayName = TxtServerName.Text.Trim(),
                AdminUsername = TxtAdminUser.Text.Trim(),
                AdminPassword = TxtAdminPass.Password,
                InitialApiKey = TxtApiKey.Text.Trim(),
                DefaultMaxSessions = int.TryParse(TxtMaxSessions.Text.Trim(), out var maxS) ? Math.Max(1, maxS) : 1,
                EnforcementMode = Enum.TryParse<EnforcementMode>(modeTag, out var em) ? em : EnforcementMode.Enforce,
                InstallWindowsService = ChkService.IsChecked == true,
                InstallTrayMonitor = ChkTrayMonitor.IsChecked == true,
                LaunchTrayImmediately = ChkTrayMonitor.IsChecked == true,
                AddFirewallRule = ChkFirewall.IsChecked == true,
                CreateShortcuts = ChkShortcuts.IsChecked == true
            };

            SetStep(3);
            LogBox.Clear();
            try
            {
                await Task.Run(() => ServerInstallerLogic.InstallAsync(opts, (pct, msg) =>
                {
                    Dispatcher.Invoke(() =>
                    {
                        ProgressBar.Value = pct;
                        LogBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {msg}{Environment.NewLine}");
                        LogBox.ScrollToEnd();
                    });
                }));

                SumUrl.Text = $"http://localhost:{opts.Port}";
                SumAdmin.Text = $"Username: {opts.AdminUsername}";
                SumApiKey.Text = opts.InitialApiKey;
                SummaryBox.Visibility = Visibility.Visible;
                ChkOpenDashboard.Visibility = Visibility.Visible;
                SetStep(4);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Installation failed:\n\n{ex.Message}", "ADGateKeeper Setup Error", MessageBoxButton.OK, MessageBoxImage.Error);
                SetStep(2);
            }
            return;
        }

        if (_step == 4)
        {
            if (!_isUninstalling && ChkOpenDashboard.IsChecked == true)
            {
                try
                {
                    Process.Start(new ProcessStartInfo($"http://localhost:{_installedPort}") { UseShellExecute = true });
                }
                catch { }
            }
            Close();
        }
    }

    private void StartUninstall_Click(object sender, RoutedEventArgs e)
    {
        PromptAndRunUninstall();
    }

    private async void PromptAndRunUninstall()
    {
        var confirm = MessageBox.Show(
            "Are you sure you want to uninstall ADGateKeeper Central Server?",
            "Uninstall ADGateKeeper Server",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes)
        {
            if (_startedInUninstallMode) Close();
            return;
        }

        var wipe = MessageBox.Show(
            "Do you also want to delete the central database and audit logs?\n\nClick 'No' to keep your database for future reinstallation.",
            "Remove Database?",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question) == MessageBoxResult.Yes;

        var installDir = TxtInstallDir.Text.Trim();
        _isUninstalling = true;
        InstallTitle.Text = "Uninstalling ADGateKeeper Central Server...";
        SetStep(3);
        LogBox.Clear();

        try
        {
            _pendingSelfDeleteDir = await Task.Run(() => ServerInstallerLogic.UninstallAsync(installDir, wipe, (pct, msg) =>
            {
                Dispatcher.Invoke(() =>
                {
                    ProgressBar.Value = pct;
                    LogBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {msg}{Environment.NewLine}");
                    LogBox.ScrollToEnd();
                });
            }, scheduleSelfDeleteNow: false));

            CompleteTitle.Text = "Uninstallation Complete";
            CompleteSubtitle.Text = "ADGateKeeper Central Server has been cleanly removed from this computer.";
            SummaryBox.Visibility = Visibility.Collapsed;
            ChkOpenDashboard.Visibility = Visibility.Collapsed;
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
