using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Windows.Forms;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Security;

namespace ADGateKeeper.Agent.Services;

public sealed class LocalIdentitySnapshot
{
    public string Username { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public string UserSid { get; init; } = string.Empty;
    public List<string> Groups { get; init; } = new();
    public string MachineName { get; init; } = string.Empty;
    public string IpAddress { get; init; } = string.Empty;
    public string OsVersion { get; init; } = string.Empty;
    public int WindowsSessionId { get; init; }
    public SessionType SessionType { get; init; }
}

public static class WindowsSessionHelper
{
    private const uint EwxLogoff = 0x00000000;
    private const uint EwxForceIfHung = 0x00000010;
    private const uint ShutdownReasonMajorOther = 0x00000000;
    private const int WtsUserName = 5;
    private const int WtsDomainName = 7;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool ExitWindowsEx(uint uFlags, uint dwReason);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSLogoffSession(IntPtr hServer, int sessionId, bool bWait);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSQuerySessionInformation(
        IntPtr hServer,
        int sessionId,
        int wtsInfoClass,
        out IntPtr ppBuffer,
        out int pBytesReturned);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pMemory);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    public static LocalIdentitySnapshot CaptureIdentity(
        string? overrideUser = null,
        string? overrideMachine = null,
        List<string>? overrideGroups = null)
    {
        var sessionId = Process.GetCurrentProcess().SessionId;
        string username = string.Empty;
        string sid = string.Empty;
        var groups = new List<string>();

        if (!string.IsNullOrWhiteSpace(overrideUser))
        {
            username = overrideUser.Trim();
            if (overrideGroups is not null) groups.AddRange(overrideGroups);
        }
        else if (ProcessHardening.IsRunningAsSystem() && sessionId > 0)
        {
            // When launched as NT AUTHORITY\SYSTEM inside the user's interactive session, query the real logged-in user's token
            // so we obtain their authentic AD DOMAIN\user name, SID, and full AD Security Group membership.
            if (!TryCaptureInteractiveSessionIdentity(sessionId, out username, out sid, out groups))
            {
                // Fallback to WTS session string query if token isn't ready yet
                var wtsUser = QueryWtsString(sessionId, WtsUserName);
                var wtsDomain = QueryWtsString(sessionId, WtsDomainName);
                username = string.IsNullOrWhiteSpace(wtsDomain) ? wtsUser : $@"{wtsDomain}\{wtsUser}";
            }
        }
        else
        {
            using var identity = WindowsIdentity.GetCurrent();
            ExtractFromWindowsIdentity(identity, out username, out sid, out groups);
        }

        var machine = string.IsNullOrWhiteSpace(overrideMachine)
            ? Environment.MachineName
            : overrideMachine.Trim().ToUpperInvariant();

        var sessionType = SystemInformation.TerminalServerSession ? SessionType.Rdp : SessionType.Console;

        return new LocalIdentitySnapshot
        {
            Username = username,
            DisplayName = username,
            UserSid = sid,
            Groups = groups.Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            MachineName = machine,
            IpAddress = GetPrimaryIpv4Address(),
            OsVersion = $"Windows {Environment.OSVersion.Version}",
            WindowsSessionId = sessionId,
            SessionType = sessionType
        };
    }

    private static bool TryCaptureInteractiveSessionIdentity(
        int sessionId,
        out string username,
        out string sid,
        out List<string> groups)
    {
        username = string.Empty;
        sid = string.Empty;
        groups = new List<string>();

        for (var attempt = 0; attempt < 6; attempt++)
        {
            if (WTSQueryUserToken((uint)sessionId, out var hUserToken) && hUserToken != IntPtr.Zero)
            {
                try
                {
                    using var identity = new WindowsIdentity(hUserToken);
                    ExtractFromWindowsIdentity(identity, out username, out sid, out groups);
                    if (!string.IsNullOrWhiteSpace(username))
                        return true;
                }
                catch
                {
                }
                finally
                {
                    CloseHandle(hUserToken);
                }
            }
            Thread.Sleep(250);
        }

        return false;
    }

    private static void ExtractFromWindowsIdentity(
        WindowsIdentity identity,
        out string username,
        out string sid,
        out List<string> groups)
    {
        username = identity.Name;
        sid = identity.User?.Value ?? string.Empty;
        groups = new List<string>();

        if (identity.Groups is null) return;

        foreach (var grp in identity.Groups)
        {
            try
            {
                var nt = grp.Translate(typeof(NTAccount));
                if (!string.IsNullOrWhiteSpace(nt.Value))
                    groups.Add(nt.Value);
            }
            catch
            {
                // Unresolvable well-known or offline SID
            }
        }
    }

    private static string QueryWtsString(int sessionId, int infoClass)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, sessionId, infoClass, out var buffer, out var bytes) || buffer == IntPtr.Zero)
            return string.Empty;
        try
        {
            return bytes > 1 ? Marshal.PtrToStringUni(buffer)?.TrimEnd('\0') ?? string.Empty : string.Empty;
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    public static string GetPrimaryIpv4Address()
    {
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;

                var props = ni.GetIPProperties();
                if (props.GatewayAddresses.Count == 0) continue;

                foreach (var ua in props.UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ua.Address))
                        return ua.Address.ToString();
                }
            }

            foreach (var ip in Dns.GetHostAddresses(Dns.GetHostName()))
            {
                if (ip.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ip))
                    return ip.ToString();
            }
        }
        catch
        {
        }
        return "127.0.0.1";
    }

    public static bool IsWatchdogServiceRunning()
    {
        try
        {
            var procs = Process.GetProcessesByName("ADGateKeeper.AgentService");
            return procs.Length > 0;
        }
        catch
        {
            return false;
        }
    }

    public static void ExecuteWindowsLogoff(bool simulationMode, AgentLogger logger)
    {
        if (simulationMode)
        {
            logger.Warn("SIMULATION MODE: Suppressed real Windows sign-out (WTSLogoffSession / ExitWindowsEx).");
            return;
        }

        var sessionId = Process.GetCurrentProcess().SessionId;
        logger.Warn($"Executing forced Windows session logoff for Session #{sessionId}...");

        try
        {
            if (WTSLogoffSession(IntPtr.Zero, sessionId, false))
            {
                logger.Info($"WTSLogoffSession(Session #{sessionId}) succeeded.");
                return;
            }
        }
        catch (Exception ex)
        {
            logger.Error("WTSLogoffSession failed, falling back to ExitWindowsEx.", ex);
        }

        try
        {
            if (ExitWindowsEx(EwxLogoff | EwxForceIfHung, ShutdownReasonMajorOther))
            {
                logger.Info("ExitWindowsEx(EWX_LOGOFF) succeeded.");
                return;
            }
        }
        catch (Exception ex)
        {
            logger.Error("ExitWindowsEx failed, falling back to shutdown.exe /l /f.", ex);
        }

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "shutdown.exe",
                Arguments = "/l /f",
                CreateNoWindow = true,
                UseShellExecute = false
            });
        }
        catch (Exception ex)
        {
            logger.Error("Fallback shutdown.exe /l /f failed.", ex);
        }
    }
}
