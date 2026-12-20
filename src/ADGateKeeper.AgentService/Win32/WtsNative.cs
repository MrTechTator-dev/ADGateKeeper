using System.Diagnostics;
using System.Runtime.InteropServices;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Contracts;

namespace ADGateKeeper.AgentService.Win32;

public static class WtsNative
{
    private const int WtsCurrentServerHandle = 0;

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

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(
        IntPtr hExistingToken,
        uint dwDesiredAccess,
        IntPtr lpTokenAttributes,
        int impersonationLevel,
        int tokenType,
        out IntPtr phNewToken);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, bool bInherit);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessAsUser(
        IntPtr hToken,
        string? lpApplicationName,
        string lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref StartupInfo lpStartupInfo,
        out ProcessInformation lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    private const uint TokenAllAccess = 0xF01FF;
    private const int SecurityIdentification = 1;
    private const int TokenPrimary = 1;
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

    public static bool IsAgentRunningInSession(int sessionId)
    {
        try
        {
            foreach (var p in Process.GetProcessesByName("ADGateKeeper.Agent"))
            {
                try
                {
                    if (p.SessionId == sessionId)
                        return true;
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

    public static (bool Ok, int Win32Error) LaunchAgentInUserSession(int sessionId, string agentExePath)
    {
        if (!File.Exists(agentExePath))
            return (false, 2); // ERROR_FILE_NOT_FOUND

        var userToken = IntPtr.Zero;
        var primaryToken = IntPtr.Zero;
        var envBlock = IntPtr.Zero;

        try
        {
            if (!WTSQueryUserToken((uint)sessionId, out userToken))
                return (false, Marshal.GetLastWin32Error());

            if (!DuplicateTokenEx(userToken, TokenAllAccess, IntPtr.Zero, SecurityIdentification, TokenPrimary, out primaryToken))
                return (false, Marshal.GetLastWin32Error());

            CreateEnvironmentBlock(out envBlock, primaryToken, false);

            var si = new StartupInfo
            {
                cb = Marshal.SizeOf<StartupInfo>(),
                lpDesktop = @"winsta0\default"
            };

            var workDir = Path.GetDirectoryName(agentExePath);
            var ok = CreateProcessAsUser(
                primaryToken,
                agentExePath,
                $"\"{agentExePath}\"",
                IntPtr.Zero,
                IntPtr.Zero,
                false,
                NormalPriorityClass | (envBlock != IntPtr.Zero ? CreateUnicodeEnvironment : 0),
                envBlock,
                workDir,
                ref si,
                out var pi);

            var err = ok ? 0 : Marshal.GetLastWin32Error();
            if (ok)
            {
                if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
                if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            }
            return (ok, err);
        }
        finally
        {
            if (envBlock != IntPtr.Zero) DestroyEnvironmentBlock(envBlock);
            if (primaryToken != IntPtr.Zero) CloseHandle(primaryToken);
            if (userToken != IntPtr.Zero) CloseHandle(userToken);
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
