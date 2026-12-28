using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;

namespace ADGateKeeper.Shared.Security;

/// <summary>
/// Hardens process and Windows Service DACLs so standard users (and non-installer admin stop commands)
/// cannot terminate, suspend, stop, or tamper with ADGateKeeper processes or services.
/// </summary>
public static class ProcessHardening
{
    /// <summary>
    /// Canonical protected Process DACL:
    /// - NT AUTHORITY\SYSTEM (SY): GENERIC_ALL (full control for Watchdog &amp; SCM management)
    /// - BUILTIN\Administrators (BA): SYNCHRONIZE | PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION (0x101400) ONLY — NO PROCESS_TERMINATE
    /// - Standard / Interactive Users: ZERO access (ERROR_ACCESS_DENIED)
    /// </summary>
    public const string ProtectedSystemAdminSddl = "D:P(A;;GA;;;SY)(A;;0x101400;;;BA)";

    /// <summary>
    /// Hardened Windows Service SDDL:
    /// - NT AUTHORITY\SYSTEM (SY): Full control
    /// - BUILTIN\Administrators (BA), Interactive Users (IU), Service Accounts (SU): Read-only status query (NO Stop/Pause/Delete/Modify)
    /// Only ADGateKeeper's elevated Setup/Uninstaller can unlock via the authenticated Admin Named Pipe.
    /// </summary>
    public const string HardenedServiceSddl =
        "D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

    /// <summary>
    /// Maintenance Service SDDL restored strictly during authorized ADGateKeeper Setup/Uninstall operations.
    /// </summary>
    public const string MaintenanceServiceSddl =
        "D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

    public const string WatchdogAdminPipeName = "ADGateKeeper.Watchdog.Admin";
    public const string GuardianTaskName = @"\ADGateKeeper\WatchdogGuardian";

    public static string MaintenanceMarkerPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "ADGateKeeper", "Agent", ".maintenance");

    private const uint SddlRevision1 = 1;
    private const int SeKernelObject = 6;
    private const uint DaclSecurityInformation = 0x00000004;
    private const uint ProtectedDaclSecurityInformation = 0x80000000;
    private const uint TokenQuery = 0x0008;
    private const int TokenUserInfoClass = 1;
    private const int WinLocalSystemSid = 22;
    private const int WinBuiltinAdministratorsSid = 26;

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(
        IntPtr tokenHandle,
        int tokenInformationClass,
        IntPtr tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CreateWellKnownSid(
        int wellKnownSidType,
        IntPtr domainSid,
        byte[] pSid,
        ref uint cbSid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool EqualSid(IntPtr pSid1, byte[] pSid2);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CheckTokenMembership(IntPtr tokenHandle, byte[] sidToCheck, out bool isMember);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string stringSecurityDescriptor,
        uint stringSdRevision,
        out IntPtr securityDescriptor,
        out uint securityDescriptorSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorDacl(
        IntPtr pSecurityDescriptor,
        out bool bDaclPresent,
        out IntPtr pDacl,
        out bool bDaclDefaulted);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint SetSecurityInfo(
        IntPtr handle,
        int objectType,
        uint securityInfo,
        IntPtr psidOwner,
        IntPtr psidGroup,
        IntPtr pDacl,
        IntPtr pSacl);

    public static bool IsRunningAsSystem()
    {
        if (!OperatingSystem.IsWindows()) return false;
        return IsProcessOwnedBySystem(GetCurrentProcess());
    }

    public static bool IsProcessOwnedBySystem(IntPtr processHandle)
    {
        if (!OperatingSystem.IsWindows() || processHandle == IntPtr.Zero) return false;
        var hToken = IntPtr.Zero;
        var buffer = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(processHandle, TokenQuery, out hToken))
                return false;

            GetTokenInformation(hToken, TokenUserInfoClass, IntPtr.Zero, 0, out var len);
            if (len == 0) return false;

            buffer = Marshal.AllocHGlobal((int)len);
            if (!GetTokenInformation(hToken, TokenUserInfoClass, buffer, len, out _))
                return false;

            var userSidPtr = Marshal.ReadIntPtr(buffer);
            var systemSid = new byte[68];
            uint sidLen = (uint)systemSid.Length;
            if (!CreateWellKnownSid(WinLocalSystemSid, IntPtr.Zero, systemSid, ref sidLen))
                return false;

            return EqualSid(userSidPtr, systemSid);
        }
        catch
        {
            return false;
        }
        finally
        {
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            if (hToken != IntPtr.Zero) CloseHandle(hToken);
        }
    }

    public static bool IsRunningAsAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            var adminSid = new byte[68];
            uint sidLen = (uint)adminSid.Length;
            if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, IntPtr.Zero, adminSid, ref sidLen))
                return false;

            return CheckTokenMembership(IntPtr.Zero, adminSid, out var isMember) && isMember;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Applies a protected DACL to the current process restricting full control strictly to SYSTEM
    /// (denying termination/tampering to standard users and regular admin handles).
    /// Only applied when already running as SYSTEM or Administrator.
    /// </summary>
    public static bool HardenCurrentProcessDacl(out int win32Error)
    {
        win32Error = 0;
        if (!OperatingSystem.IsWindows()) return false;
        if (!IsRunningAsSystem() && !IsRunningAsAdministrator()) return false;

        var pSd = IntPtr.Zero;
        try
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptor(
                    ProtectedSystemAdminSddl,
                    SddlRevision1,
                    out pSd,
                    out _))
            {
                win32Error = Marshal.GetLastWin32Error();
                return false;
            }

            if (!GetSecurityDescriptorDacl(pSd, out var daclPresent, out var pDacl, out _) || !daclPresent)
            {
                win32Error = Marshal.GetLastWin32Error();
                return false;
            }

            var status = SetSecurityInfo(
                GetCurrentProcess(),
                SeKernelObject,
                DaclSecurityInformation | ProtectedDaclSecurityInformation,
                IntPtr.Zero,
                IntPtr.Zero,
                pDacl,
                IntPtr.Zero);

            win32Error = (int)status;
            return status == 0;
        }
        catch
        {
            win32Error = Marshal.GetLastWin32Error();
            return false;
        }
        finally
        {
            if (pSd != IntPtr.Zero) LocalFree(pSd);
        }
    }

    /// <summary>
    /// Allocates a native SECURITY_DESCRIPTOR for CreateProcessAsUser SECURITY_ATTRIBUTES.
    /// Caller must free with FreeSecurityDescriptor.
    /// </summary>
    public static bool TryCreateProtectedSecurityDescriptor(out IntPtr pSd)
    {
        pSd = IntPtr.Zero;
        if (!OperatingSystem.IsWindows()) return false;
        return ConvertStringSecurityDescriptorToSecurityDescriptor(
            ProtectedSystemAdminSddl,
            SddlRevision1,
            out pSd,
            out _);
    }

    public static void FreeSecurityDescriptor(IntPtr pSd)
    {
        if (pSd != IntPtr.Zero && OperatingSystem.IsWindows())
            LocalFree(pSd);
    }

    /// <summary>
    /// Sends an authenticated administrative control command to the running SYSTEM Watchdog Service
    /// (e.g. "UNLOCK_AND_STOP" for Setup/Uninstall, or "RELOAD_CONFIG" after API key rotation).
    /// Only elevated Administrators and SYSTEM can connect to this pipe.
    /// </summary>
    public static async Task<(bool Ok, string Response)> SendWatchdogAdminCommandAsync(string command, int timeoutMs = 4000)
    {
        if (!OperatingSystem.IsWindows()) return (false, "Not Windows");
        try
        {
            await using var pipe = new NamedPipeClientStream(".", WatchdogAdminPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(timeoutMs);
            var payload = Encoding.UTF8.GetBytes(command + "\n");
            await pipe.WriteAsync(payload);
            await pipe.FlushAsync();

            using var reader = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);
            using var cts = new CancellationTokenSource(timeoutMs);
            var line = await reader.ReadLineAsync(cts.Token);
            return (line is not null && line.StartsWith("OK", StringComparison.OrdinalIgnoreCase), line ?? string.Empty);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }
}
