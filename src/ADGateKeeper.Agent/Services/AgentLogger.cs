using System.IO;
using System.Text;

namespace ADGateKeeper.Agent.Services;

public sealed class AgentLogger
{
    private readonly string _logDir;
    private readonly object _sync = new();

    public AgentLogger(string? configuredDir = null)
    {
        var candidate = string.IsNullOrWhiteSpace(configuredDir)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ADGateKeeper", "Agent", "Logs")
            : configuredDir;

        if (!TryEnsureWritable(candidate))
        {
            candidate = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ADGateKeeper", "Agent", "Logs");
            TryEnsureWritable(candidate);
        }
        _logDir = candidate;
    }

    public void Info(string message) => Write("INFO", message);
    public void Warn(string message) => Write("WARN", message);
    public void Error(string message, Exception? ex = null) =>
        Write("ERROR", ex is null ? message : $"{message} | {ex.GetType().Name}: {ex.Message}");

    private void Write(string level, string message)
    {
        try
        {
            var file = Path.Combine(_logDir, $"agent-{DateTime.Now:yyyyMMdd}.log");
            var line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} [{level}] {message}{Environment.NewLine}";
            lock (_sync)
            {
                File.AppendAllText(file, line, Encoding.UTF8);
            }
        }
        catch
        {
            // Never crash agent due to logging failure
        }
    }

    private static bool TryEnsureWritable(string dir)
    {
        try
        {
            Directory.CreateDirectory(dir);
            var probe = Path.Combine(dir, ".write-probe");
            File.WriteAllText(probe, "ok");
            File.Delete(probe);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
