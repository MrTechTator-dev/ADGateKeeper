using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Windows.Forms;
using ADGateKeeper.Shared;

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
    private const int WtsCurrentSession = -1;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool ExitWindowsEx(uint uFlags, uint dwReason);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSLogoffSession(IntPtr hServer, int sessionId, bool bWait);

    public static LocalIdentitySnapshot CaptureIdentity(
        string? overrideUser = null,
        string? overrideMachine = null,
        List<string>? overrideGroups = null)
    {
        string username;
        string sid = string.Empty;
        var groups = new List<string>();

        if (!string.IsNullOrWhiteSpace(overrideUser))
        {
            username = overrideUser.Trim();
            if (overrideGroups is not null) groups.AddRange(overrideGroups);
        }
        else
        {
            using var identity = WindowsIdentity.GetCurrent();
            username = identity.Name;
            sid = identity.User?.Value ?? string.Empty;

            if (identity.Groups is not null)
            {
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
        }

        var machine = string.IsNullOrWhiteSpace(overrideMachine)
            ? Environment.MachineName
            : overrideMachine.Trim().ToUpperInvariant();

        var sessionId = Process.GetCurrentProcess().SessionId;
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

        logger.Warn("Executing forced Windows session logoff...");

        try
        {
            if (WTSLogoffSession(IntPtr.Zero, WtsCurrentSession, false))
            {
                logger.Info("WTSLogoffSession succeeded.");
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
