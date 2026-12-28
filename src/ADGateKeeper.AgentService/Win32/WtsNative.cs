using System.Diagnostics;
using System.Runtime.InteropServices;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Contracts;
using ADGateKeeper.Shared.Security;

namespace ADGateKeeper.AgentService.Win32;

public static class WtsNative
{
    private enum WtsInfoClass
    {
        WTSUserName = 5,
        WTSDomainName = 7,
        WTSClientProtocolType = 16
    }

    private enum WtsConnectStateClass
    {
        WTSActive = 0,
        WTSConnected = 1,
        WTSConnectQuery = 2,
        WTSShadow = 3,
        WTSDisconnected = 4,
        WTSIdle = 5,
        WTSListen = 6,
        WTSReset = 7,
        WTSDown = 8,
        WTSInit = 9
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WtsSessionInfo
    {
        public int SessionId;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string WinStationName;
        public WtsConnectStateClass State;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public bool bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSEnumerateSessions(
        IntPtr hServer,
        int reserved,
        int version,
        out IntPtr ppSessionInfo,
        out int pCount);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pMemory);

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSQuerySessionInformation(
        IntPtr hServer,
        int sessionId,
        WtsInfoClass wtsInfoClass,
        out IntPtr ppBuffer,
        out int pBytesReturned);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSLogoffSession(IntPtr hServer, int sessionId, bool bWait);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(
        IntPtr hExistingToken,
        uint dwDesiredAccess,
        IntPtr lpTokenAttributes,
        int impersonationLevel,
        int tokenType,
        out IntPtr phNewToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetTokenInformation(
        IntPtr tokenHandle,
        int tokenInformationClass,
        ref uint tokenInformation,
        uint tokenInformationLength);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, bool bInherit);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessAsUser(
        IntPtr hToken,
        string? lpApplicationName,
        string lpCommandLine,
        ref SecurityAttributes lpProcessAttributes,
        ref SecurityAttributes lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref StartupInfo lpStartupInfo,
        out ProcessInformation lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    private const uint TokenDuplicate = 0x0002;
    private const uint TokenQuery = 0x0008;
    private const uint TokenAssignPrimary = 0x0001;
    private const uint TokenAdjustDefault = 0x0080;
    private const uint TokenAdjustSessionId = 0x0100;
    private const uint MaximumAllowed = 0x02000000;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;
    private const int TokenSessionIdClass = 12;
    private const uint CreateUnicodeEnvironment = 0x00000400;
    private const uint NormalPriorityClass = 0x00000020;

    public static List<WatchdogSessionInfo> EnumerateUserSessions()
    {
        var results = new List<WatchdogSessionInfo>();
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var pSessions, out var count))
            return results;

        try
        {
            var structSize = Marshal.SizeOf<WtsSessionInfo>();
            for (var i = 0; i < count; i++)
            {
                var info = Marshal.PtrToStructure<WtsSessionInfo>(pSessions + i * structSize);
                if (info.SessionId <= 0) continue; // Skip Session 0 (Services)
                if (info.State is not (WtsConnectStateClass.WTSActive or WtsConnectStateClass.WTSDisconnected or WtsConnectStateClass.WTSConnected))
                    continue;

                var user = QuerySessionString(info.SessionId, WtsInfoClass.WTSUserName);
                if (string.IsNullOrWhiteSpace(user)) continue;

                var domain = QuerySessionString(info.SessionId, WtsInfoClass.WTSDomainName);
                var fullName = string.IsNullOrWhiteSpace(domain) ? user : $@"{domain}\{user}";
                var protocol = QuerySessionUShort(info.SessionId, WtsInfoClass.WTSClientProtocolType);

                results.Add(new WatchdogSessionInfo
                {
                    WindowsSessionId = info.SessionId,
                    Username = fullName,
                    Status = info.State == WtsConnectStateClass.WTSDisconnected ? SessionStatus.Disconnected : SessionStatus.Active,
                    SessionType = protocol == 2 ? SessionType.Rdp : SessionType.Console
                });
            }
        }
        finally
        {
            WTSFreeMemory(pSessions);
        }

        return results;
    }

    /// <summary>
    /// Verifies that an authentic, SYSTEM-owned ADGateKeeper.Agent.exe from the trusted installation directory
    /// is actively running inside the specified Windows interactive session (prevents user spoofing).
    /// </summary>
    public static bool IsProtectedAgentRunningInSession(int sessionId, string expectedExePath)
    {
        var fullExpected = Path.GetFullPath(expectedExePath);
        try
        {
            foreach (var p in Process.GetProcessesByName("ADGateKeeper.Agent"))
            {
                try
                {
                    if (p.SessionId != sessionId) continue;

                    string? exePath = null;
                    try { exePath = p.MainModule?.FileName; } catch { }
                    if (string.IsNullOrWhiteSpace(exePath) ||
                        !Path.GetFullPath(exePath).Equals(fullExpected, StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (ProcessHardening.IsProcessOwnedBySystem(p.Handle))
                        return true;
                }
                catch
                {
                }
                finally
                {
                    p.Dispose();
                }
            }
        }
        catch
        {
        }
        return false;
    }

    /// <summary>
    /// Launches ADGateKeeper.Agent.exe inside the target interactive user session under the NT AUTHORITY\SYSTEM
    /// security context with a protected DACL (SYSTEM + Administrators only), preventing standard users from
    /// terminating the process or process tree via Task Manager or taskkill.
    /// </summary>
    public static (bool Ok, int Win32Error, int LaunchedPid) LaunchProtectedSystemAgentInSession(int sessionId, string agentExePath)
    {
        if (!File.Exists(agentExePath))
            return (false, 2, 0); // ERROR_FILE_NOT_FOUND

        // Confirm interactive user session token is ready before spawning onto winsta0\default
        if (!WTSQueryUserToken((uint)sessionId, out var probeUserToken))
            return (false, Marshal.GetLastWin32Error(), 0);
        CloseHandle(probeUserToken);

        // Ensure SYSTEM-writable single-file native extraction directory exists before launching WPF Agent
        var runtimeExtractDir = FileSystemLockGuard.AgentRuntimeExtractDir;
        try { Directory.CreateDirectory(runtimeExtractDir); } catch { }

        var selfToken = IntPtr.Zero;
        var primarySystemToken = IntPtr.Zero;
        var rawEnvBlock = IntPtr.Zero;
        var customEnvPtr = IntPtr.Zero;
        var pSd = IntPtr.Zero;

        try
        {
            if (!OpenProcessToken(
                    GetCurrentProcess(),
                    TokenDuplicate | TokenQuery | TokenAssignPrimary | TokenAdjustSessionId | TokenAdjustDefault,
                    out selfToken))
                return (false, Marshal.GetLastWin32Error(), 0);

            if (!DuplicateTokenEx(
                    selfToken,
                    MaximumAllowed,
                    IntPtr.Zero,
                    SecurityImpersonation,
                    TokenPrimary,
                    out primarySystemToken))
                return (false, Marshal.GetLastWin32Error(), 0);

            var targetSession = (uint)sessionId;
            if (!SetTokenInformation(primarySystemToken, TokenSessionIdClass, ref targetSession, sizeof(uint)))
                return (false, Marshal.GetLastWin32Error(), 0);

            // Build Unicode environment block from SYSTEM defaults + explicit DOTNET_BUNDLE_EXTRACT_BASE_DIR / TEMP / TMP
            // so single-file WPF native extraction never fails when systemprofile\AppData\Local\Temp is missing.
            Dictionary<string, string> envMap;
            if (CreateEnvironmentBlock(out rawEnvBlock, primarySystemToken, false) && rawEnvBlock != IntPtr.Zero)
            {
                envMap = FileSystemLockGuard.ParseUnicodeEnvironmentBlock(rawEnvBlock);
            }
            else
            {
                envMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (System.Collections.DictionaryEntry de in Environment.GetEnvironmentVariables())
                {
                    if (de.Key is string k && de.Value is string v)
                        envMap[k] = v;
                }
            }

            envMap["DOTNET_BUNDLE_EXTRACT_BASE_DIR"] = runtimeExtractDir;
            envMap["TEMP"] = runtimeExtractDir;
            envMap["TMP"] = runtimeExtractDir;

            var envBytes = FileSystemLockGuard.BuildUnicodeEnvironmentBlock(envMap);
            customEnvPtr = Marshal.AllocHGlobal(envBytes.Length);
            Marshal.Copy(envBytes, 0, customEnvPtr, envBytes.Length);

            ProcessHardening.TryCreateProtectedSecurityDescriptor(out pSd);
            var procAttr = new SecurityAttributes
            {
                nLength = Marshal.SizeOf<SecurityAttributes>(),
                lpSecurityDescriptor = pSd,
                bInheritHandle = false
            };
            var threadAttr = new SecurityAttributes
            {
                nLength = Marshal.SizeOf<SecurityAttributes>(),
                lpSecurityDescriptor = pSd,
                bInheritHandle = false
            };

            var si = new StartupInfo
            {
                cb = Marshal.SizeOf<StartupInfo>(),
                lpDesktop = @"winsta0\default"
            };

            var workDir = Path.GetDirectoryName(agentExePath);
            var ok = CreateProcessAsUser(
                primarySystemToken,
                agentExePath,
                $"\"{agentExePath}\"",
                ref procAttr,
                ref threadAttr,
                false,
                NormalPriorityClass | CreateUnicodeEnvironment,
                customEnvPtr,
                workDir,
                ref si,
                out var pi);

            var err = ok ? 0 : Marshal.GetLastWin32Error();
            var pid = ok ? pi.dwProcessId : 0;
            if (ok)
            {
                if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
                if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            }
            return (ok, err, pid);
        }
        finally
        {
            ProcessHardening.FreeSecurityDescriptor(pSd);
            if (customEnvPtr != IntPtr.Zero) Marshal.FreeHGlobal(customEnvPtr);
            if (rawEnvBlock != IntPtr.Zero) DestroyEnvironmentBlock(rawEnvBlock);
            if (primarySystemToken != IntPtr.Zero) CloseHandle(primarySystemToken);
            if (selfToken != IntPtr.Zero) CloseHandle(selfToken);
        }
    }

    public static bool ForceLogoffSession(int sessionId)
    {
        return WTSLogoffSession(IntPtr.Zero, sessionId, false);
    }

    private static string QuerySessionString(int sessionId, WtsInfoClass infoClass)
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

    private static ushort QuerySessionUShort(int sessionId, WtsInfoClass infoClass)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, sessionId, infoClass, out var buffer, out var bytes) || buffer == IntPtr.Zero)
            return 0;
        try
        {
            return bytes >= 2 ? (ushort)Marshal.ReadInt16(buffer) : (ushort)0;
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }
}
