using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using ADGateKeeper.Shared.Config;
using ADGateKeeper.Shared.Contracts;
using ADGateKeeper.Shared.Security;

namespace ADGateKeeper.Agent.Services;

public static class AgentConfigUpdater
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static bool LaunchElevatedConfigure()
    {
        var exe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe))
            return false;

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = exe,
                Arguments = "--configure",
                Verb = "runas",
                UseShellExecute = true
            });
            return true;
        }
        catch
        {
            // User declined UAC prompt
            return false;
        }
    }

    public static async Task<(bool Ok, string Message)> TestConnectionAsync(string serverUrl, string apiKey, bool allowSelfSigned)
    {
        try
        {
            var handler = new HttpClientHandler();
            if (allowSelfSigned)
                handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;

            var u = serverUrl.Trim();
            if (!u.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                !u.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                u = "http://" + u;

            using var client = new HttpClient(handler)
            {
                BaseAddress = new Uri(u.TrimEnd('/') + "/"),
                Timeout = TimeSpan.FromSeconds(6)
            };
            if (!string.IsNullOrWhiteSpace(apiKey))
                client.DefaultRequestHeaders.Add("X-Api-Key", apiKey.Trim());

            using var resp = await client.GetAsync("api/v1/agent/ping");
            if (resp.StatusCode == System.Net.HttpStatusCode.Unauthorized)
                return (false, "Reached server, but this API Key was rejected (HTTP 401).");

            resp.EnsureSuccessStatusCode();
            var data = await resp.Content.ReadFromJsonAsync<AgentPingResponse>(JsonOpts);
            if (data is null)
                return (false, "Unexpected response from server.");

            return (true, $"Connected to '{data.ServerName}' v{data.ServerVersion} (Mode: {data.EnforcementMode})");
        }
        catch (Exception ex)
        {
            return (false, $"Connection failed: {ex.Message}");
        }
    }

    public static async Task<(bool Ok, string Message)> SaveAndApplyAsync(AgentConfig updated, string? configPath = null)
    {
        if (!IsAdministrator())
            return (false, "Administrator privileges are required to update endpoint agent configuration.");

        var targetPath = string.IsNullOrWhiteSpace(configPath) ? AgentConfig.DefaultConfigPath : configPath;
        var isDefaultPath = Path.GetFullPath(targetPath)
            .Equals(Path.GetFullPath(AgentConfig.DefaultConfigPath), StringComparison.OrdinalIgnoreCase);

        // Preferred path when hardened SYSTEM Watchdog Service is running (config file is kernel-locked):
        // send validated config over authenticated Admin Pipe so SYSTEM Watchdog atomically unlocks, writes, re-locks & reloads.
        if (isDefaultPath)
        {
            try
            {
                var json = JsonSerializer.Serialize(updated, new JsonSerializerOptions { WriteIndented = true });
                var b64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(json));
                var (writeOk, writeResp) = await ProcessHardening.SendWatchdogAdminCommandAsync($"WRITE_CONFIG:{b64}", timeoutMs: 4000);
                if (writeOk)
                {
                    return (true, $"Configuration securely saved to {targetPath} via SYSTEM Watchdog Service and hot-reloaded.");
                }
            }
            catch { }
        }

        // Fallback for standalone mode, custom --config paths, or legacy pre-v1.3 Watchdog versions
        updated.Save(targetPath);

        // Apply native .NET NTFS ACL hardening (SYSTEM + Administrators Full, Users Read-Only; zero external subprocesses)
        try
        {
            var fi = new FileInfo(targetPath);
            var sec = fi.GetAccessControl();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.AccessControlType.Allow));
            sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.AccessControlType.Allow));
            sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                System.Security.AccessControl.FileSystemRights.ReadAndExecute,
                System.Security.AccessControl.AccessControlType.Allow));
            fi.SetAccessControl(sec);
        }
        catch { }

        var serviceNote = string.Empty;
        try
        {
            var (pipeOk, _) = await ProcessHardening.SendWatchdogAdminCommandAsync("RELOAD_CONFIG", timeoutMs: 3000);
            serviceNote = pipeOk
                ? " Watchdog Service hot-reloaded new settings and active Agent notified."
                : " Active Agent notified to hot-reload.";
        }
        catch { }

        return (true, $"Configuration saved to {targetPath}.{serviceNote}");
    }
}
