using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace ADGateKeeper.Agent.Services;

/// <summary>
/// Prompts for Windows Administrator credentials via the native CredUI dialog and verifies
/// both authentication (LogonUser) and BUILTIN\Administrators membership (including UAC split tokens).
/// Prevents non-admin desktop users from accessing configuration when the Agent runs as SYSTEM.
/// </summary>
public static class AdminAuthPrompt
{
    private const uint CredUiWinGeneric = 0x1;
    private const uint ErrorSuccess = 0;
    private const uint ErrorCancelled = 1223;
    private const int Logon32LogonInteractive = 2;
    private const int Logon32LogonNetwork = 3;
    private const int Logon32ProviderDefault = 0;
    private const int TokenLinkedToken = 19;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CredUiInfo
    {
        public int cbSize;
        public IntPtr hwndParent;
        public string? pszMessageText;
        public string? pszCaptionText;
        public IntPtr hbmBanner;
    }

    [DllImport("credui.dll", CharSet = CharSet.Unicode)]
    private static extern uint CredUIPromptForWindowsCredentials(
        ref CredUiInfo pUiInfo,
        int dwAuthError,
        ref uint pulAuthPackage,
        IntPtr pvInAuthBuffer,
        uint ulInAuthBufferSize,
        out IntPtr ppvOutAuthBuffer,
        out uint pulOutAuthBufferSize,
        ref bool pfSave,
        uint dwFlags);

    [DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredUnPackAuthenticationBuffer(
        uint dwFlags,
        IntPtr pAuthBuffer,
        uint cbAuthBuffer,
        StringBuilder pszUserName,
        ref uint pcchMaxUserName,
        StringBuilder pszDomainName,
        ref uint pcchMaxDomainName,
        StringBuilder pszPassword,
        ref uint pcchMaxPassword);

    [DllImport("ole32.dll")]
    private static extern void CoTaskMemFree(IntPtr pv);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LogonUser(
        string lpszUsername,
        string? lpszDomain,
        string lpszPassword,
        int dwLogonType,
        int dwLogonProvider,
        out IntPtr phToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(
        IntPtr tokenHandle,
        int tokenInformationClass,
        IntPtr tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    public static bool PromptAndVerifyAdministrator(IntPtr ownerHwnd, out string verifiedAdmin, out string errorMessage)
    {
        verifiedAdmin = string.Empty;
        errorMessage = string.Empty;

        var uiInfo = new CredUiInfo
        {
            cbSize = Marshal.SizeOf<CredUiInfo>(),
            hwndParent = ownerHwnd,
            pszCaptionText = "ADGateKeeper Administrator Verification",
            pszMessageText = "Enter local or domain Administrator credentials to modify Server URL and Agent API Key."
        };

        uint authPackage = 0;
        var save = false;
        var outBuf = IntPtr.Zero;
        uint outBufSize = 0;

        try
        {
            var rc = CredUIPromptForWindowsCredentials(
                ref uiInfo,
                0,
                ref authPackage,
                IntPtr.Zero,
                0,
                out outBuf,
                out outBufSize,
                ref save,
                CredUiWinGeneric);

            if (rc == ErrorCancelled)
            {
                errorMessage = "Cancelled.";
                return false;
            }
            if (rc != ErrorSuccess || outBuf == IntPtr.Zero)
            {
                errorMessage = $"Credential prompt failed (code {rc}).";
                return false;
            }

            uint userCap = 256, domCap = 256, passCap = 256;
            var userSb = new StringBuilder((int)userCap);
            var domSb = new StringBuilder((int)domCap);
            var passSb = new StringBuilder((int)passCap);

            if (!CredUnPackAuthenticationBuffer(
                    0,
                    outBuf,
                    outBufSize,
                    userSb,
                    ref userCap,
                    domSb,
                    ref domCap,
                    passSb,
                    ref passCap))
            {
                errorMessage = "Unable to unpack entered credentials.";
                return false;
            }

            var rawUser = userSb.ToString().Trim();
            var domain = domSb.ToString().Trim();
            var password = passSb.ToString();
            passSb.Clear();

            // Support DOMAIN\user or user@domain syntax entered in the username box
            if (string.IsNullOrEmpty(domain) && rawUser.Contains('\\'))
            {
                var parts = rawUser.Split('\\', 2);
                domain = parts[0];
                rawUser = parts[1];
            }
            if (string.IsNullOrEmpty(domain) && !rawUser.Contains('@'))
            {
                domain = ".";
            }

            var hToken = IntPtr.Zero;
            try
            {
                var loggedOn = LogonUser(rawUser, domain, password, Logon32LogonInteractive, Logon32ProviderDefault, out hToken);
                if (!loggedOn)
                {
                    loggedOn = LogonUser(rawUser, domain, password, Logon32LogonNetwork, Logon32ProviderDefault, out hToken);
                }

                if (!loggedOn || hToken == IntPtr.Zero)
                {
                    errorMessage = "Invalid username or password.";
                    return false;
                }

                if (!IsTokenAdministrator(hToken))
                {
                    errorMessage = "Access denied: the entered account does not have Administrator privileges on this computer.";
                    return false;
                }

                verifiedAdmin = string.IsNullOrEmpty(domain) || domain == "." ? rawUser : $@"{domain}\{rawUser}";
                return true;
            }
            finally
            {
                if (hToken != IntPtr.Zero) CloseHandle(hToken);
            }
        }
        finally
        {
            if (outBuf != IntPtr.Zero)
            {
                // Wipe credential buffer before freeing
                if (outBufSize > 0)
                    Marshal.Copy(new byte[outBufSize], 0, outBuf, (int)outBufSize);
                CoTaskMemFree(outBuf);
            }
        }
    }

    private static bool IsTokenAdministrator(IntPtr hToken)
    {
        try
        {
            using (var id = new WindowsIdentity(hToken))
            {
                if (new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
                    return true;
            }

            // Handle UAC split-token accounts: check the linked elevated token for BUILTIN\Administrators
            var linkedSize = (uint)IntPtr.Size;
            var linkedBuf = Marshal.AllocHGlobal((int)linkedSize);
            try
            {
                if (GetTokenInformation(hToken, TokenLinkedToken, linkedBuf, linkedSize, out _))
                {
                    var hLinked = Marshal.ReadIntPtr(linkedBuf);
                    if (hLinked != IntPtr.Zero)
                    {
                        try
                        {
                            using var linkedId = new WindowsIdentity(hLinked);
                            if (new WindowsPrincipal(linkedId).IsInRole(WindowsBuiltInRole.Administrator))
                                return true;
                        }
                        finally
                        {
                            CloseHandle(hLinked);
                        }
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(linkedBuf);
            }
        }
        catch
        {
        }
        return false;
    }
}
