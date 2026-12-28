using System.Diagnostics;
using System.IO.Compression;
using System.Net.Http;
using System.Net.Http.Json;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ADGateKeeper.Shared.Contracts;
using ADGateKeeper.Shared.Security;
using Microsoft.Win32;

namespace ADGateKeeper.Installer.Common;

public static class SetupEngine
{
    public const string PublisherName = "MrTechTator-dev";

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
            log($"Note while stopping service '{serviceName}': {ex.Message}");
        }

        log($"Removing Windows Service registration '{serviceName}'...");
        await RunProcessAsync("sc.exe", $"delete \"{serviceName}\"", log, ignoreFailure: true);

        for (var i = 0; i < 16; i++)
        {
            await Task.Delay(500);
            if (!ServiceExists(serviceName))
                break;
        }
    }

    public static async Task PrepareProtectedServiceForMaintenanceAsync(
        string serviceName,
        Action<string> log,
        string? installDir = null,
        string? dataDir = null)
    {
        if (ServiceExists(serviceName))
        {
            log($"Sending graceful maintenance stop to '{serviceName}'...");
            var (ok, resp) = await ProcessHardening.SendWatchdogAdminCommandAsync("UNLOCK_AND_STOP", timeoutMs: 5000);
            if (ok)
            {
                log($"Service '{serviceName}' released file handles and acknowledged stop ({resp}); waiting for exit...");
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
        }

        try
        {
            var markerDir = Path.GetDirectoryName(ProcessHardening.MaintenanceMarkerPath);
            if (!string.IsNullOrEmpty(markerDir)) Directory.CreateDirectory(markerDir);
            await File.WriteAllTextAsync(ProcessHardening.MaintenanceMarkerPath, DateTime.UtcNow.ToString("O"));
        }
        catch { }
    }

    public static Task LockDownAgentDirectoriesAsync(string installDir, string dataDir, Action<string> log)
    {
        return Task.Run(() =>
        {
            if (Directory.Exists(installDir))
            {
                log($"Applying native NTFS permissions on {installDir} (SYSTEM & Admins = Full, Standard Users = Read-Only)...");
                ApplyStandardDirectoryAcl(installDir);
            }

            if (Directory.Exists(dataDir))
            {
                log($"Applying native NTFS permissions on {dataDir} (SYSTEM & Admins = Full, Standard Users = Read-Only)...");
                ApplyStandardDirectoryAcl(dataDir);
            }
        });
    }

    public static Task LockDownConfigAclAsync(string filePath, Action<string> log)
    {
        return Task.Run(() =>
        {
            if (!File.Exists(filePath)) return;
            log($"Applying native NTFS permissions on {filePath} (Users = Read-Only, SYSTEM & Admins = Full)...");
            ApplyStandardFileAcl(filePath);
        });
    }

    private static void ApplyStandardDirectoryAcl(string dirPath)
    {
        try
        {
            var di = new DirectoryInfo(dirPath);
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            di.SetAccessControl(sec);
        }
        catch { }
    }

    private static void ApplyStandardFileAcl(string filePath)
    {
        try
        {
            var fi = new FileInfo(filePath);
            var sec = new FileSecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute,
                AccessControlType.Allow));
            fi.SetAccessControl(sec);
        }
        catch { }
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
            log($"Service '{serviceName}' still registered; updating configuration in-place...");
            var cfgArgs = $"config \"{serviceName}\" binPath= \"\\\"{executablePath}\\\"\" start= auto DisplayName= \"{displayName}\"";
            var cfgRc = await RunProcessAsync("sc.exe", cfgArgs, log);
            if (cfgRc == 1072)
                throw new InvalidOperationException($"Windows Service '{serviceName}' is pending deletion. Close Services (services.msc) or reboot, then run Setup again.");
            if (cfgRc != 0)
                throw new InvalidOperationException($"Failed to update Windows Service '{serviceName}' (sc.exe exit code {cfgRc}).");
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
            await RunProcessAsync("sc.exe", $"failure \"{serviceName}\" reset= 0 actions= restart/1000/restart/1000/restart/1000", log, ignoreFailure: true);
            await RunProcessAsync("sc.exe", $"failureflag \"{serviceName}\" 1", log, ignoreFailure: true);
        }
        else
        {
            await RunProcessAsync("sc.exe", $"failure \"{serviceName}\" reset= 86400 actions= restart/5000/restart/15000/restart/30000", log, ignoreFailure: true);
        }

        log($"Starting Windows Service '{serviceName}'...");
        using (var sc = new ServiceController(serviceName))
        {
            if (sc.Status != ServiceControllerStatus.Running && sc.Status != ServiceControllerStatus.StartPending)
                sc.Start();
            sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
        }
        log($"Windows Service '{serviceName}' is running.");

        log($"Applying standard user read-only service descriptor to '{serviceName}'...");
        var sdRc = await RunProcessAsync("sc.exe", $"sdset \"{serviceName}\" \"{ProcessHardening.HardenedServiceSddl}\"", log, ignoreFailure: true);
        if (sdRc != 0)
            log($"Note: sc.exe sdset returned exit code {sdRc}.");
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
        key.SetValue("Publisher", PublisherName);
        key.SetValue("URLInfoAbout", "https://github.com/MrTechTator-dev/ADGateKeeper");
        key.SetValue("InstallLocation", installDir);
        key.SetValue("UninstallString", $"\"{uninstallExe}\" /uninstall");
        key.SetValue("QuietUninstallString", $"\"{uninstallExe}\" /uninstall /silent");
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        log($"Registered '{displayName}' (Publisher: {PublisherName}) in Windows Apps & Features.");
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

    /// <summary>
    /// Creates a standard Windows .lnk Start Menu shortcut using native COM IShellLinkW (no external scripts).
    /// </summary>
    public static Task CreateStartMenuShortcutAsync(
        string folderName,
        string shortcutName,
        string targetPath,
        string arguments,
        string description,
        Action<string> log)
    {
        return Task.Run(() =>
        {
            try
            {
                var startMenu = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
                    folderName);
                Directory.CreateDirectory(startMenu);
                var lnkPath = Path.Combine(startMenu, shortcutName + ".lnk");

                CreateNativeShellShortcut(lnkPath, targetPath, arguments, description, Path.GetDirectoryName(targetPath) ?? string.Empty);
                log($"Created Start Menu shortcut '{shortcutName}'.");
            }
            catch (Exception ex)
            {
                log($"Warning creating shortcut '{shortcutName}': {ex.Message}");
            }
        });
    }

    private static void CreateNativeShellShortcut(string lnkPath, string targetPath, string arguments, string description, string workingDirectory)
    {
        var link = (IShellLinkW)new ShellLink();
        try
        {
            link.SetPath(targetPath);
            if (!string.IsNullOrWhiteSpace(arguments))
                link.SetArguments(arguments);
            if (!string.IsNullOrWhiteSpace(description))
                link.SetDescription(description);
            if (!string.IsNullOrWhiteSpace(workingDirectory))
                link.SetWorkingDirectory(workingDirectory);

            var file = (IPersistFile)link;
            file.Save(lnkPath, false);
        }
        finally
        {
            Marshal.FinalReleaseComObject(link);
        }
    }

    [ComImport]
    [Guid("00021401-0000-0000-C000-000000000046")]
    private class ShellLink
    {
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("000214F9-0000-0000-C000-000000000046")]
    private interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
        void GetIDList(out IntPtr ppidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
        void GetHotkey(out ushort pwHotkey);
        void SetHotkey(ushort wHotkey);
        void GetShowCmd(out int piShowCmd);
        void SetShowCmd(int iShowCmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
        void Resolve(IntPtr hwnd, uint fFlags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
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
}
