using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using ADGateKeeper.Agent.Services;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Config;
using MessageBox = System.Windows.MessageBox;

namespace ADGateKeeper.Agent.UI;

public partial class ConfigureConnectionWindow : Window
{
    private readonly AgentConfig _config;
    private readonly string? _configPath;

    public ConfigureConnectionWindow(string? configPath = null)
    {
        InitializeComponent();
        _configPath = configPath;
        _config = AgentConfig.Load(configPath);

        TxtServerUrl.Text = _config.ServerUrl;
        TxtApiKey.Text = _config.ApiKey;
        CmbFailMode.SelectedIndex = _config.FailMode == FailMode.FailClosed ? 1 : 0;
        ChkSelfSigned.IsChecked = _config.AllowSelfSignedTls;
        ChkSimulation.IsChecked = _config.SimulationMode;
    }

    private async void BtnTest_Click(object sender, RoutedEventArgs e)
    {
        BtnTest.IsEnabled = false;
        TxtTestStatus.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(148, 163, 184));
        TxtTestStatus.Text = "Testing connection...";
        try
        {
            var (ok, msg) = await AgentConfigUpdater.TestConnectionAsync(
                TxtServerUrl.Text.Trim(),
                TxtApiKey.Text.Trim(),
                ChkSelfSigned.IsChecked == true);

            TxtTestStatus.Foreground = ok
                ? new SolidColorBrush(System.Windows.Media.Color.FromRgb(52, 211, 153))
                : new SolidColorBrush(System.Windows.Media.Color.FromRgb(252, 165, 165));
            TxtTestStatus.Text = (ok ? "✓ " : "✗ ") + msg;
        }
        finally
        {
            BtnTest.IsEnabled = true;
        }
    }

    private async void BtnSave_Click(object sender, RoutedEventArgs e)
    {
        var serverUrl = TxtServerUrl.Text.Trim();
        var apiKey = TxtApiKey.Text.Trim();

        if (string.IsNullOrWhiteSpace(serverUrl))
        {
            ShowFeedback("Central Server URL is required.", isError: true);
            return;
        }
        if (string.IsNullOrWhiteSpace(apiKey))
        {
            ShowFeedback("Agent API Key is required.", isError: true);
            return;
        }

        BtnSave.IsEnabled = false;
        BtnTest.IsEnabled = false;
        ShowFeedback("Saving configuration, locking permissions, and restarting Watchdog Service...", isError: false);

        try
        {
            var failTag = (CmbFailMode.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "FailOpen";
            _config.ServerUrl = serverUrl;
            _config.ApiKey = apiKey;
            _config.FailMode = Enum.TryParse<FailMode>(failTag, out var fm) ? fm : FailMode.FailOpen;
            _config.AllowSelfSignedTls = ChkSelfSigned.IsChecked == true;
            _config.SimulationMode = ChkSimulation.IsChecked == true;

            var (ok, msg) = await AgentConfigUpdater.SaveAndApplyAsync(_config, _configPath);
            if (!ok)
            {
                ShowFeedback(msg, isError: true);
                return;
            }

            MessageBox.Show(msg, "ADGateKeeper Agent Updated", MessageBoxButton.OK, MessageBoxImage.Information);
            DialogResult = true;
            Close();
        }
        catch (Exception ex)
        {
            ShowFeedback($"Failed to apply configuration: {ex.Message}", isError: true);
        }
        finally
        {
            BtnSave.IsEnabled = true;
            BtnTest.IsEnabled = true;
        }
    }

    private void ShowFeedback(string text, bool isError)
    {
        TxtSaveFeedback.Text = text;
        TxtSaveFeedback.Foreground = isError
            ? new SolidColorBrush(System.Windows.Media.Color.FromRgb(252, 165, 165))
            : new SolidColorBrush(System.Windows.Media.Color.FromRgb(147, 197, 253));
        TxtSaveFeedback.Visibility = Visibility.Visible;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e) => Close();
}
