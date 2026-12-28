using System.Diagnostics;
using System.IO.Compression;
using System.Net.Http;
using System.Net.Http.Json;
using System.Reflection;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Serialization;
using ADGateKeeper.Shared.Contracts;
using ADGateKeeper.Shared.Security;
using Microsoft.Win32;

namespace ADGateKeeper.Installer.Common;

public static class SetupEngine
{
    private const string RunRegistryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string UninstallRegistryBase = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public static Dictionary<string, string> ParseArgs(string[] args)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < args.Length; i++)
        {
            var raw = args[i].Trim();
            if (string.IsNullOrEmpty(raw)) continue;

            var normalized = raw.TrimStart('/', '-');
            var eq = normalized.IndexOf('=');
            if (eq > 0)
            {
                var k = normalized[..eq].Trim();
                var v = normalized[(eq + 1)..].Trim().Trim('"');
                map[k] = v;
            }
            else
            {
                // Flag or key followed by value
                if (i + 1 < args.Length && !args[i + 1].StartsWith('/') && !args[i + 1].StartsWith('-'))
                {
                    map[normalized] = args[++i].Trim('"');
                }
                else
                {
                    map[normalized] = "true";
                }
            }
        }
        return map;
    }

    public static bool HasFlag(Dictionary<string, string> args, params string[] keys)
    {
        foreach (var k in keys)
        {
            if (args.TryGetValue(k, out var val) &&
                (val.Equals("true", StringComparison.OrdinalIgnoreCase) || val == "1" || val.Equals("yes", StringComparison.OrdinalIgnoreCase)))
                return true;
        }
        return false;
    }

    public static string? GetArg(Dictionary<string, string> args, params string[] keys)
    {
        foreach (var k in keys)
        {
            if (args.TryGetValue(k, out var val) && !string.IsNullOrWhiteSpace(val))
                return val;
        }
        return null;
    }

    public static async Task ExtractEmbeddedPayloadAsync(
        Assembly assembly,
        string resourceName,
        string fallbackZipFileName,
        string targetDir,
        Action<string> log)
    {
        Directory.CreateDirectory(targetDir);
        using var stream = assembly.GetManifestResourceStream(resourceName);
        if (stream is not null)
        {
            log($"Extracting embedded package ({stream.Length / 1024:N0} KB) to {targetDir}...");
            var tempZip = Path.Combine(Path.GetTempPath(), $"adgk-payload-{Guid.NewGuid():N}.zip");
            try
            {
                await using (var fs = File.Create(tempZip))
                {
                    await stream.CopyToAsync(fs);
                }
                ZipFile.ExtractToDirectory(tempZip, targetDir, overwriteFiles: true);
            }
            finally
            {
                try { File.Delete(tempZip); } catch { }
            }
            log("Payload extraction complete.");
            return;
        }

        // Development fallback: check adjacent payload zip
        var adjacentZip = Path.Combine(AppContext.BaseDirectory, fallbackZipFileName);
        if (File.Exists(adjacentZip))
        {
            log($"Extracting package from {adjacentZip}...");
            ZipFile.ExtractToDirectory(adjacentZip, targetDir, overwriteFiles: true);
            log("Payload extraction complete.");
            return;
        }

        throw new FileNotFoundException(
            $"Embedded payload '{resourceName}' was not found inside the installer. Rebuild using build.ps1 to bundle payloads.");
    }

    public static void KillProcesses(string processName, Action<string> log)
    {
        try
        {
            var procs = Process.GetProcessesByName(processName);
            foreach (var p in procs)
            {
                try
                {
                    log($"Stopping running process {processName} (PID {p.Id})...");
                    p.Kill(entireProcessTree: true);
                    p.WaitForExit(5000);
                }
                catch (Exception ex)
                {
                    log($"Warning stopping {processName}: {ex.Message}");
                }
                finally
                {
                    p.Dispose();
                }
            }
        }
        catch { }
    }

    public static bool ServiceExists(string serviceName)
    {
        try
        {
            return ServiceController.GetServices().Any(s => s.ServiceName.Equals(serviceName, StringComparison.OrdinalIgnoreCase));
        }
        catch
        {
            return false;
        }
    }

    public static async Task StopAndDeleteServiceAsync(string serviceName, Action<string> log)
    {
        if (!ServiceExists(serviceName))
            return;

        try
        {
            using var sc = new ServiceController(serviceName);
            if (sc.Status != ServiceControllerStatus.Stopped && sc.Status != ServiceControllerStatus.StopPending)
            {
                log($"Stopping Windows Service '{serviceName}'...");
                sc.Stop();
            }
            sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
        }
        catch (Exception ex)
        {
            log($"Warning stopping service '{serviceName}': {ex.Message}");
        }

        log($"Removing Windows Service registration '{serviceName}'...");
        var delRc = await RunProcessAsync("sc.exe", $"delete \"{serviceName}\"", log, ignoreFailure: true);

        if (delRc == 5)
        {
            log($"Service '{serviceName}' is protected by SYSTEM-only SDDL; invoking authorized SYSTEM unlock...");
            await UnlockServiceViaSystemTaskAsync(serviceName, log);
        }

        // Wait until Windows SCM finishes removing the deleted service to avoid ERROR_SERVICE_MARKED_FOR_DELETE (1072)
        for (var i = 0; i < 16; i++)
        {
            await Task.Delay(500);
            if (!ServiceExists(serviceName))
                break;
        }
    }

    /// <summary>
    /// Runs a transient 1-second one-shot NT AUTHORITY\SYSTEM task (only creatable by elevated Administrators)
    /// to unlock a stopped/stuck SYSTEM-hardened service and restore Maintenance SDDL &amp; NTFS ACLs cleanly.
    /// </summary>
    public static async Task UnlockServiceViaSystemTaskAsync(
        string serviceName,
        Action<string> log,
        string? installDir = null,
        string? dataDir = null)
    {
        const string tempTaskName = @"\ADGateKeeper\MaintenanceUnlock";
        var marker = ProcessHardening.MaintenanceMarkerPath;
        var markerDir = Path.GetDirectoryName(marker) ?? string.Empty;

        var tempScript = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "Temp",
            $"adgk-unlock-{Guid.NewGuid():N}.ps1");

        var sb = new System.Text.StringBuilder();
        sb.AppendLine("$ErrorActionPreference = 'SilentlyContinue'");
        if (!string.IsNullOrWhiteSpace(markerDir))
            sb.AppendLine($"New-Item -ItemType Directory -Path '{EscapePs(markerDir)}' -Force | Out-Null");
        sb.AppendLine($"Set-Content -Path '{EscapePs(marker)}' -Value 'maintenance' -Force");
        sb.AppendLine($"sc.exe sdset \"{serviceName}\" \"{ProcessHardening.MaintenanceServiceSddl}\" | Out-Null");
        sb.AppendLine($"sc.exe config \"{serviceName}\" start= demand | Out-Null");
        sb.AppendLine($"Stop-Service -Name '{EscapePs(serviceName)}' -Force");
        sb.AppendLine("Get-Process -Name ADGateKeeper.Agent,ADGateKeeper.AgentService | Stop-Process -Force");
        sb.AppendLine($"sc.exe delete \"{serviceName}\" | Out-Null");
        if (!string.IsNullOrWhiteSpace(installDir))
            sb.AppendLine($"icacls.exe \"{installDir.TrimEnd('\\')}\" /grant \"*S-1-5-18:(OI)(CI)(F)\" \"*S-1-5-32-544:(OI)(CI)(F)\" /T /C /Q | Out-Null");
        if (!string.IsNullOrWhiteSpace(dataDir))
            sb.AppendLine($"icacls.exe \"{dataDir.TrimEnd('\\')}\" /grant \"*S-1-5-18:(OI)(CI)(F)\" \"*S-1-5-32-544:(OI)(CI)(F)\" /T /C /Q | Out-Null");

        // Keep /TR strictly under Windows schtasks.exe 261-character limit by executing a short temp .ps1 file
        var taskCmd = $"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \\\"{tempScript}\\\"";

        try
        {
            var tempDir = Path.GetDirectoryName(tempScript);
            if (!string.IsNullOrEmpty(tempDir)) Directory.CreateDirectory(tempDir);
            await File.WriteAllTextAsync(tempScript, sb.ToString(), System.Text.Encoding.UTF8);

            log($"Executing authorized SYSTEM maintenance unlock for '{serviceName}'...");
            // /SC ONSTART requires zero locale-specific date/time args and can be triggered immediately via /Run
            var createRc = await RunProcessAsync("schtasks.exe",
                $"/Create /F /RU SYSTEM /RL HIGHEST /SC ONSTART /TN \"{tempTaskName}\" /TR \"{taskCmd}\"",
                log, ignoreFailure: false);
            if (createRc != 0)
                log($"Warning: Maintenance unlock task creation returned exit code {createRc}.");

            await RunProcessAsync("schtasks.exe",
                $"/Run /TN \"{tempTaskName}\"",
                log, ignoreFailure: true);

            for (var i = 0; i < 20; i++)
            {
                await Task.Delay(500);
                if (!ServiceExists(serviceName))
                {
                    log($"SYSTEM unlock removed previous '{serviceName}' registration.");
                    break;
                }
                // Also test if SDDL was unlocked so Admin can manage it
                var probeRc = await RunProcessAsync("sc.exe", $"sdset \"{serviceName}\" \"{ProcessHardening.MaintenanceServiceSddl}\"", log, ignoreFailure: true);
                if (probeRc == 0)
                {
                    log($"SYSTEM unlock restored maintenance permissions on '{serviceName}'.");
                    break;
                }
            }
        }
        finally
        {
            await RunProcessAsync("schtasks.exe", $"/Delete /F /TN \"{tempTaskName}\"", log, ignoreFailure: true);
            try { if (File.Exists(tempScript)) File.Delete(tempScript); } catch { }
        }
    }

    public static async Task PrepareProtectedServiceForMaintenanceAsync(
        string serviceName,
        Action<string> log,
        string? installDir = null,
        string? dataDir = null)
    {
        var unlockedViaPipe = false;
        if (ServiceExists(serviceName))
        {
            log($"Sending authenticated maintenance unlock to '{serviceName}'...");
            var (ok, resp) = await ProcessHardening.SendWatchdogAdminCommandAsync("UNLOCK_AND_STOP", timeoutMs: 6000);
            if (ok)
            {
                unlockedViaPipe = true;
                log($"Service '{serviceName}' released file locks, restored maintenance ACLs, and acknowledged stop ({resp}); waiting for exit...");
                for (var i = 0; i < 20; i++)
                {
                    await Task.Delay(400);
                    try
                    {
                        using var sc = new ServiceController(serviceName);
                        if (sc.Status == ServiceControllerStatus.Stopped)
                            break;
                    }
                    catch { break; }
                }
            }
            else
            {
                // Service may already be stopped or from an earlier hardened version — try direct Admin sdset first
                var sdRc = await RunProcessAsync("sc.exe", $"sdset \"{serviceName}\" \"{ProcessHardening.MaintenanceServiceSddl}\"", log, ignoreFailure: true);
                if (sdRc != 0)
                {
                    // Hardened SYSTEM-only SDDL blocks Admin sdset when service isn't running — unlock cleanly via one-shot SYSTEM task!
                    await UnlockServiceViaSystemTaskAsync(serviceName, log, installDir, dataDir);
                }
            }
        }

        // Cold-maintenance fallback: ensure Administrator write/delete ACLs are restored on locked directories
        if (!unlockedViaPipe)
        {
            if (!string.IsNullOrWhiteSpace(installDir) && Directory.Exists(installDir))
            {
                log($"Restoring maintenance NTFS permissions on {installDir}...");
                await Task.Run(() => FileSystemLockGuard.RestoreMaintenanceDirectoryAcl(installDir));
            }
            if (!string.IsNullOrWhiteSpace(dataDir) && Directory.Exists(dataDir))
            {
                log($"Restoring maintenance NTFS permissions on {dataDir}...");
                await Task.Run(() => FileSystemLockGuard.RestoreMaintenanceDirectoryAcl(dataDir));
            }
        }

        try
        {
            var markerDir = Path.GetDirectoryName(ProcessHardening.MaintenanceMarkerPath);
            if (!string.IsNullOrEmpty(markerDir)) Directory.CreateDirectory(markerDir);
            await File.WriteAllTextAsync(ProcessHardening.MaintenanceMarkerPath, DateTime.UtcNow.ToString("O"));
        }
        catch { }
    }

    public static async Task LockDownAgentDirectoriesAsync(string installDir, string dataDir, Action<string> log)
    {
        if (Directory.Exists(installDir))
        {
            log($"Hardening NTFS permissions on {installDir} (SYSTEM = Full Control, Admins & Users = Read-Only)...");
            await Task.Run(() => FileSystemLockGuard.ApplySystemOnlyDirectoryAcl(installDir));
        }

        if (Directory.Exists(dataDir))
        {
            log($"Hardening NTFS permissions on {dataDir} (SYSTEM = Full Control, Admins & Users = Read-Only)...");
            await Task.Run(() => FileSystemLockGuard.ApplySystemOnlyDirectoryAcl(dataDir));
        }
    }

    public static void ClearMaintenanceMarker()
    {
        try
        {
            if (File.Exists(ProcessHardening.MaintenanceMarkerPath))
                File.Delete(ProcessHardening.MaintenanceMarkerPath);
        }
        catch { }
    }

    public static async Task InstallWatchdogGuardianTaskAsync(string serviceName, Action<string> log)
    {
        log($"Registering SYSTEM Guardian Scheduled Task '{ProcessHardening.GuardianTaskName}' (auto-revives watchdog if killed)...");
        var marker = ProcessHardening.MaintenanceMarkerPath;
        var guardianDir = Path.GetDirectoryName(marker) ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ADGateKeeper", "Agent");
        Directory.CreateDirectory(guardianDir);

        // Write short script file inside SYSTEM-protected ProgramData dir to stay well under schtasks /TR 261-char limit
        var guardianScriptPath = Path.Combine(guardianDir, "guardian.ps1");
        var psScript =
            $"if (!(Test-Path '{EscapePs(marker)}')) {{\r\n" +
            $"  sc.exe config \"{serviceName}\" start= auto | Out-Null\r\n" +
            $"  $s = Get-Service -Name '{EscapePs(serviceName)}' -ErrorAction SilentlyContinue\r\n" +
            $"  if ($s -and $s.Status -ne 'Running') {{ Start-Service -Name '{EscapePs(serviceName)}' -ErrorAction SilentlyContinue }}\r\n" +
            $"}}\r\n";
        await File.WriteAllTextAsync(guardianScriptPath, psScript, System.Text.Encoding.UTF8);

        var taskCmd = $"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \\\"{guardianScriptPath}\\\"";

        var rc = await RunProcessAsync("schtasks.exe",
            $"/Create /F /RU SYSTEM /RL HIGHEST /SC MINUTE /MO 1 /TN \"{ProcessHardening.GuardianTaskName}\" /TR \"{taskCmd}\"",
            log, ignoreFailure: false);
        if (rc != 0)
            log($"Warning: Guardian task creation returned exit code {rc}.");
    }

    public static async Task RemoveWatchdogGuardianTaskAsync(Action<string> log)
    {
        await RunProcessAsync("schtasks.exe",
            $"/Delete /F /TN \"{ProcessHardening.GuardianTaskName}\"",
            log, ignoreFailure: true);
    }

    public static async Task InstallAndStartServiceAsync(
        string serviceName,
        string displayName,
        string description,
        string executablePath,
        Action<string> log,
        bool tamperHardened = false)
    {
        await StopAndDeleteServiceAsync(serviceName, log);

        if (ServiceExists(serviceName))
        {
            log($"Service '{serviceName}' still registered; updating existing registration in-place...");
            var cfgArgs = $"config \"{serviceName}\" binPath= \"\\\"{executablePath}\\\"\" start= auto DisplayName= \"{displayName}\"";
            var cfgRc = await RunProcessAsync("sc.exe", cfgArgs, log);
            if (cfgRc == 1072)
                throw new InvalidOperationException($"Windows Service '{serviceName}' is marked for deletion by another tool. Close Services (services.msc) or Task Manager, then click Install again.");
            if (cfgRc != 0)
                throw new InvalidOperationException($"Failed to update existing Windows Service '{serviceName}' (sc.exe exit code {cfgRc}).");
        }
        else
        {
            log($"Registering Windows Service '{serviceName}'...");
            var createArgs = $"create \"{serviceName}\" binPath= \"\\\"{executablePath}\\\"\" start= auto DisplayName= \"{displayName}\"";
            var rc = await RunProcessAsync("sc.exe", createArgs, log);
            if (rc != 0)
                throw new InvalidOperationException($"Failed to create Windows Service '{serviceName}' (sc.exe exit code {rc}).");
        }

        await RunProcessAsync("sc.exe", $"description \"{serviceName}\" \"{description}\"", log, ignoreFailure: true);

        if (tamperHardened)
        {
            // 1-second infinite SCM restart + trigger on all non-zero exits / Task Manager terminations
            await RunProcessAsync("sc.exe", $"failure \"{serviceName}\" reset= 0 actions= restart/1000/restart/1000/restart/1000", log, ignoreFailure: true);
            await RunProcessAsync("sc.exe", $"failureflag \"{serviceName}\" 1", log, ignoreFailure: true);
        }
        else
        {
            await RunProcessAsync("sc.exe", $"failure \"{serviceName}\" reset= 86400 actions= restart/5000/restart/15000/restart/30000", log, ignoreFailure: true);
        }

        // Start service first while Admin still has start rights, THEN apply SYSTEM-only tamper-hardened SDDL
        log($"Starting Windows Service '{serviceName}'...");
        using (var sc = new ServiceController(serviceName))
        {
            sc.Start();
            sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
        }
        log($"Windows Service '{serviceName}' is running.");

        var sddl = tamperHardened ? ProcessHardening.HardenedServiceSddl : ProcessHardening.MaintenanceServiceSddl;
        log($"Applying {(tamperHardened ? "SYSTEM-only tamper-hardened" : "standard hardened")} security descriptor to '{serviceName}'...");
        var sdRc = await RunProcessAsync("sc.exe", $"sdset \"{serviceName}\" \"{sddl}\"", log, ignoreFailure: false);
        if (sdRc != 0)
            log($"Warning: sc.exe sdset returned exit code {sdRc}.");
    }

    public static async Task ConfigureInboundFirewallRuleAsync(string ruleName, int port, Action<string> log)
    {
        await RemoveFirewallRuleAsync(ruleName, log);
        log($"Adding Windows Firewall inbound TCP rule '{ruleName}' on port {port}...");
        await RunProcessAsync("netsh.exe",
            $"advfirewall firewall add rule name=\"{ruleName}\" dir=in action=allow protocol=TCP localport={port}",
            log, ignoreFailure: true);
    }

    public static async Task RemoveFirewallRuleAsync(string ruleName, Action<string> log)
    {
        await RunProcessAsync("netsh.exe",
            $"advfirewall firewall delete rule name=\"{ruleName}\"",
            log, ignoreFailure: true);
    }

    public static void SetAllUsersStartupApp(string valueName, string commandLine, Action<string> log)
    {
        log($"Registering all-users Windows Startup entry '{valueName}' in HKLM\\...\\Run...");
        using var key = Registry.LocalMachine.OpenSubKey(RunRegistryPath, writable: true)
            ?? throw new InvalidOperationException("Unable to open HKLM Run registry key.");
        key.SetValue(valueName, commandLine, RegistryValueKind.String);
    }

    public static void RemoveAllUsersStartupApp(string valueName, Action<string> log)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(RunRegistryPath, writable: true);
            if (key?.GetValue(valueName) is not null)
            {
                key.DeleteValue(valueName, throwOnMissingValue: false);
                log($"Removed startup entry '{valueName}'.");
            }
        }
        catch (Exception ex)
        {
            log($"Warning removing startup entry: {ex.Message}");
        }
    }

    public static void CopySelfAsUninstallerAndRegister(
        string productKeyName,
        string displayName,
        string installDir,
        string version,
        Action<string> log)
    {
        var currentExe = Environment.ProcessPath;
        var uninstallExe = Path.Combine(installDir, "Uninstall.exe");

        if (!string.IsNullOrWhiteSpace(currentExe) &&
            File.Exists(currentExe) &&
            !Path.GetFullPath(currentExe).Equals(Path.GetFullPath(uninstallExe), StringComparison.OrdinalIgnoreCase))
        {
            File.Copy(currentExe, uninstallExe, overwrite: true);
        }

        var regPath = $@"{UninstallRegistryBase}\{productKeyName}";
        using var key = Registry.LocalMachine.CreateSubKey(regPath, writable: true);
        key.SetValue("DisplayName", displayName);
        key.SetValue("DisplayVersion", version);
        key.SetValue("Publisher", "ADGateKeeper");
        key.SetValue("InstallLocation", installDir);
        key.SetValue("UninstallString", $"\"{uninstallExe}\" /uninstall");
        key.SetValue("QuietUninstallString", $"\"{uninstallExe}\" /uninstall /silent");
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        log($"Registered '{displayName}' in Windows Apps & Features (Add/Remove Programs).");
    }

    public static string? GetInstalledLocation(string productKeyName)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"{UninstallRegistryBase}\{productKeyName}");
            return key?.GetValue("InstallLocation") as string;
        }
        catch
        {
            return null;
        }
    }

    public static void RemoveUninstallRegistration(string productKeyName, Action<string> log)
    {
        try
        {
            Registry.LocalMachine.DeleteSubKeyTree($@"{UninstallRegistryBase}\{productKeyName}", throwOnMissingSubKey: false);
            log($"Removed Apps & Features entry '{productKeyName}'.");
        }
        catch (Exception ex)
        {
            log($"Warning removing uninstall registry key: {ex.Message}");
        }
    }

    public static async Task LockDownConfigAclAsync(string filePath, Action<string> log)
    {
        if (!File.Exists(filePath)) return;
        log($"Hardening NTFS permissions on {filePath} (Users = Read-Only, SYSTEM/Admins = Full)...");
        await RunProcessAsync("icacls.exe",
            $"\"{filePath}\" /inheritance:r /grant:r \"*S-1-5-18:(F)\" \"*S-1-5-32-544:(F)\" \"*S-1-5-32-545:(R)\"",
            log, ignoreFailure: true);
    }

    public static async Task CreateStartMenuShortcutAsync(
        string folderName,
        string shortcutName,
        string targetPath,
        string arguments,
        string description,
        Action<string> log)
    {
        try
        {
            var startMenu = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
                folderName);
            Directory.CreateDirectory(startMenu);
            var lnkPath = Path.Combine(startMenu, shortcutName + ".lnk");

            var script =
                $"$ws = New-Object -ComObject WScript.Shell; " +
                $"$s = $ws.CreateShortcut('{EscapePs(lnkPath)}'); " +
                $"$s.TargetPath = '{EscapePs(targetPath)}'; " +
                $"$s.Arguments = '{EscapePs(arguments)}'; " +
                $"$s.Description = '{EscapePs(description)}'; " +
                $"$s.Save();";

            await RunProcessAsync("powershell.exe", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{script}\"", log, ignoreFailure: true);
        }
        catch (Exception ex)
        {
            log($"Warning creating shortcut '{shortcutName}': {ex.Message}");
        }
    }

    public static void CreateUrlShortcut(
        string folderName,
        string shortcutName,
        string url,
        Action<string> log)
    {
        try
        {
            var startMenu = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
                folderName);
            Directory.CreateDirectory(startMenu);
            var urlPath = Path.Combine(startMenu, shortcutName + ".url");
            File.WriteAllText(urlPath, $"[InternetShortcut]{Environment.NewLine}URL={url}{Environment.NewLine}");
            log($"Created Start Menu web shortcut '{shortcutName}.url'.");
        }
        catch (Exception ex)
        {
            log($"Warning creating URL shortcut '{shortcutName}': {ex.Message}");
        }
    }

    public static void RemoveStartMenuFolder(string folderName, Action<string> log)
    {
        try
        {
            var startMenu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), folderName);
            if (Directory.Exists(startMenu))
            {
                Directory.Delete(startMenu, recursive: true);
                log($"Removed Start Menu folder '{folderName}'.");
            }
        }
        catch { }
    }

    public static void CleanUnlockedFiles(string targetDir, Action<string> log)
    {
        if (!Directory.Exists(targetDir)) return;
        var currentExe = Environment.ProcessPath is string p ? Path.GetFullPath(p) : string.Empty;

        foreach (var file in Directory.GetFiles(targetDir, "*", SearchOption.AllDirectories))
        {
            try
            {
                if (!string.IsNullOrEmpty(currentExe) &&
                    Path.GetFullPath(file).Equals(currentExe, StringComparison.OrdinalIgnoreCase))
                    continue;
                File.Delete(file);
            }
            catch { }
        }

        foreach (var dir in Directory.GetDirectories(targetDir, "*", SearchOption.AllDirectories).OrderByDescending(d => d.Length))
        {
            try
            {
                if (!Directory.EnumerateFileSystemEntries(dir).Any())
                    Directory.Delete(dir, false);
            }
            catch { }
        }
        log($"Cleaned installed application files in {targetDir}.");
    }

    public static void ScheduleSelfDeleteDirectory(string targetDir)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c for /L %i in (1,1,6) do (ping 127.0.0.1 -n 2 > nul & rmdir /s /q \"{targetDir}\" 2>nul & if not exist \"{targetDir}\" exit /b 0)",
                CreateNoWindow = true,
                UseShellExecute = false
            });
        }
        catch { }
    }

    public static async Task<(bool Ok, string Message)> TestServerConnectionAsync(string serverUrl, string apiKey, bool allowSelfSigned)
    {
        try
        {
            var handler = new HttpClientHandler();
            if (allowSelfSigned)
                handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;

            var u = serverUrl.Trim();
            if (!u.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !u.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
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
                return (false, "Connected to server, but the Agent API Key was rejected (HTTP 401).");

            resp.EnsureSuccessStatusCode();
            var data = await resp.Content.ReadFromJsonAsync<AgentPingResponse>(JsonOpts);
            if (data is null)
                return (false, "Unexpected response from server.");

            return (true, $"Connected to '{data.ServerName}' v{data.ServerVersion} — Mode: {data.EnforcementMode}, Default Limit: {data.DefaultMaxSessions}");
        }
        catch (Exception ex)
        {
            return (false, $"Connection failed: {ex.Message}");
        }
    }

    public static async Task<int> RunProcessAsync(string fileName, string arguments, Action<string> log, bool ignoreFailure = false)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start {fileName}");
        var stdoutTask = proc.StandardOutput.ReadToEndAsync();
        var stderrTask = proc.StandardError.ReadToEndAsync();
        await Task.WhenAll(stdoutTask, stderrTask);
        await proc.WaitForExitAsync();
        var stdout = stdoutTask.Result;
        var stderr = stderrTask.Result;

        if (!ignoreFailure && proc.ExitCode != 0)
        {
            if (!string.IsNullOrWhiteSpace(stdout)) log(stdout.Trim());
            if (!string.IsNullOrWhiteSpace(stderr)) log(stderr.Trim());
        }

        return proc.ExitCode;
    }

    private static string EscapePs(string input) => input.Replace("'", "''");
}
