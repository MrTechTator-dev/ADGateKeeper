using System.Text.Json;

namespace ADGateKeeper.Shared.Config;

public sealed class AgentConfig
{
    public string ServerUrl { get; set; } = "http://localhost:5443";
    public string ApiKey { get; set; } = string.Empty;
    public FailMode FailMode { get; set; } = FailMode.FailOpen;
    public int HeartbeatIntervalSeconds { get; set; } = 30;
    public int RequestTimeoutSeconds { get; set; } = 10;
    public bool AllowSelfSignedTls { get; set; } = false;
    public bool SimulationMode { get; set; } = false;
    public bool EnableWatchdogService { get; set; } = true;
    public bool ShowTrayNotifications { get; set; } = true;
    public string LogDirectory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "ADGateKeeper", "Agent", "Logs");

    public static string DefaultConfigPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "ADGateKeeper", "Agent", "agent-config.json");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public static AgentConfig Load(string? path = null)
    {
        var target = string.IsNullOrWhiteSpace(path) ? DefaultConfigPath : path;
        if (!File.Exists(target))
        {
            var localFallback = Path.Combine(AppContext.BaseDirectory, "agent-config.json");
            if (File.Exists(localFallback))
                target = localFallback;
            else
                return new AgentConfig();
        }

        try
        {
            var json = File.ReadAllText(target);
            return JsonSerializer.Deserialize<AgentConfig>(json, JsonOptions) ?? new AgentConfig();
        }
        catch
        {
            return new AgentConfig();
        }
    }

    public void Save(string? path = null)
    {
        var target = string.IsNullOrWhiteSpace(path) ? DefaultConfigPath : path;
        var dir = Path.GetDirectoryName(target);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);
        File.WriteAllText(target, JsonSerializer.Serialize(this, JsonOptions));
    }
}
