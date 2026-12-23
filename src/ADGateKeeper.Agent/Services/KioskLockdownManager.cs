using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Forms;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using ADGateKeeper.Shared.Security;
using Microsoft.Win32;

namespace ADGateKeeper.Agent.Services;

/// <summary>
/// Enforces kiosk-grade desktop lockdown while an enforced ADGateKeeper BlockWindow is active:
/// - Global WH_KEYBOARD_LL hook blocking Win, Win+Tab, Win+Ctrl+Arrows/D (virtual desktops),
///   Start Menu (Win / Ctrl+Esc), Alt+Tab, Alt+Esc, Ctrl+Shift+Esc (Task Manager), and Alt+F4.
/// - Multi-monitor full-screen opaque blackout overlays covering every attached display.
/// - Disables &amp; hides primary/secondary Windows Taskbars while blocked.
/// - Neutralizes the Ctrl+Alt+Del SAS screen by temporarily setting DisableTaskMgr,
///   DisableLockWorkstation, and DisableChangePassword in HKU\&lt;UserSID&gt;\...\Policies\System
///   with crash-safe backup &amp; clean restoration.
/// - Periodic 250ms topmost/focus re-assertion &amp; Taskmgr termination guard.
/// </summary>
public sealed class KioskLockdownManager : IDisposable
{
    private const int WhKeyboardLl = 13;
    private const int WmKeyDown = 0x0100;
    private const int WmSysKeyDown = 0x0104;
    private const int WmKeyUp = 0x0101;
    private const int WmSysKeyUp = 0x0105;
    private const uint LlkhfAltDown = 0x20;
    private const int VkControl = 0x11;
    private const int VkShift = 0x10;
    private const int SwHide = 0;
    private const int SwShow = 5;
    private static readonly IntPtr HwndTopMost = new(-1);
    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpShowWindow = 0x0040;

    private const string PolicySystemSubKey = @"Software\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string PolicyBackupSubKey = @"Software\ADGateKeeper\PolicyBackup";
    private const string AbsentSentinel = "__ADGK_ABSENT__";
    private static readonly string[] ManagedPolicyValues =
    {
        "DisableTaskMgr",
        "DisableLockWorkstation",
        "DisableChangePassword"
    };

    private delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);
    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct KbdLlHookStruct
    {
        public uint vkCode;
        public uint scanCode;
        public uint flags;
        public uint time;
        public UIntPtr dwExtraInfo;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr SetWindowsHookEx(int idHook, LowLevelKeyboardProc lpfn, IntPtr hMod, uint dwThreadId);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool UnhookWindowsHookEx(IntPtr hhk);

    [DllImport("user32.dll")]
    private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern short GetAsyncKeyState(int vKey);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr GetModuleHandle(string? lpModuleName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindWindow(string? lpClassName, string? lpWindowName);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool EnableWindow(IntPtr hWnd, bool bEnable);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int x, int y, int cx, int cy, uint uFlags);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    private readonly AgentLogger _logger;
    private readonly List<Window> _secondaryCovers = new();
    private readonly List<IntPtr> _hiddenTaskbars = new();
    private LowLevelKeyboardProc? _hookDelegate;
    private IntPtr _hookHandle = IntPtr.Zero;
    private DispatcherTimer? _guardTimer;
    private Window? _primaryWindow;
    private string _lockedUserSid = string.Empty;
    private int _lockedSessionId;
    private bool _policyApplied;
    private bool _active;

    public KioskLockdownManager(AgentLogger logger)
    {
        _logger = logger;
    }

    public void Activate(Window primaryBlockWindow, string userSid, int sessionId)
    {
        if (_active) return;
        _active = true;
        _primaryWindow = primaryBlockWindow;
        _lockedUserSid = userSid ?? string.Empty;
        _lockedSessionId = sessionId;

        _logger.Info($"Activating kiosk desktop lockdown for Session #{sessionId} (SID={_lockedUserSid}).");

        // 1. Install global WH_KEYBOARD_LL hook (blocks Start Menu, Virtual Desktops, Alt+Tab, Ctrl+Shift+Esc, Alt+F4)
        InstallKeyboardHook();

        // 2. Cover all displays and disable/hide Windows Taskbars across monitors
        CoverAllMonitors(primaryBlockWindow);
        HideAndDisableTaskbars();

        // 3. Neutralize Ctrl+Alt+Del Task Manager / Lock / Change Password via HKU\<SID>\...\Policies\System
        ApplySasPolicyLockdown(_lockedUserSid);

        // 4. Immediately close any open Task Manager in the blocked session
        TerminateBlockedSessionTaskManager(sessionId);

        // 5. Continuous 250ms guard re-asserting Topmost + Focus + blocking Task Manager
        _guardTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        _guardTimer.Tick += GuardTimer_Tick;
        _guardTimer.Start();
    }

    public void Deactivate()
    {
        if (!_active) return;
        _active = false;
        _logger.Info("Deactivating kiosk desktop lockdown and restoring user desktop state...");

        try { _guardTimer?.Stop(); } catch { }
        _guardTimer = null;

        RemoveKeyboardHook();
        CloseSecondaryCovers();
        RestoreTaskbars();

        if (_policyApplied)
        {
            RestorePolicyFromBackup(_lockedUserSid, _logger);
            _policyApplied = false;
        }

        _primaryWindow = null;
    }

    public void Dispose()
    {
        Deactivate();
    }

    private void InstallKeyboardHook()
    {
        try
        {
            _hookDelegate = HookCallback;
            using var curProc = Process.GetCurrentProcess();
            using var curMod = curProc.MainModule;
            var hMod = GetModuleHandle(curMod?.ModuleName);
            _hookHandle = SetWindowsHookEx(WhKeyboardLl, _hookDelegate, hMod, 0);
            if (_hookHandle == IntPtr.Zero)
            {
                _logger.Warn($"SetWindowsHookEx(WH_KEYBOARD_LL) failed (Win32 error {Marshal.GetLastWin32Error()}).");
            }
        }
        catch (Exception ex)
        {
            _logger.Warn($"Failed to install low-level keyboard hook: {ex.Message}");
        }
    }

    private void RemoveKeyboardHook()
    {
        if (_hookHandle != IntPtr.Zero)
        {
            try { UnhookWindowsHookEx(_hookHandle); } catch { }
            _hookHandle = IntPtr.Zero;
        }
        _hookDelegate = null;
    }

    private IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        if (nCode >= 0)
        {
            var msg = wParam.ToInt32();
            if (msg is WmKeyDown or WmSysKeyDown or WmKeyUp or WmSysKeyUp)
            {
                var info = Marshal.PtrToStructure<KbdLlHookStruct>(lParam);
                var altDown = (info.flags & LlkhfAltDown) != 0;
                var ctrlDown = (GetAsyncKeyState(VkControl) & 0x8000) != 0;
                var shiftDown = (GetAsyncKeyState(VkShift) & 0x8000) != 0;

                if (KioskKeyFilter.ShouldBlockKey((int)info.vkCode, altDown, ctrlDown, shiftDown))
                {
                    return (IntPtr)1;
                }
            }
        }
        return CallNextHookEx(_hookHandle, nCode, wParam, lParam);
    }

    private void CoverAllMonitors(Window primaryBlockWindow)
    {
        try
        {
            var dpiScaleX = 1.0;
            var dpiScaleY = 1.0;
            var source = PresentationSource.FromVisual(primaryBlockWindow);
            if (source?.CompositionTarget is not null)
            {
                dpiScaleX = source.CompositionTarget.TransformToDevice.M11;
                dpiScaleY = source.CompositionTarget.TransformToDevice.M22;
            }

            var primaryScreen = Screen.PrimaryScreen;
            if (primaryScreen is not null)
            {
                primaryBlockWindow.WindowState = WindowState.Normal;
                primaryBlockWindow.Left = primaryScreen.Bounds.Left / dpiScaleX;
                primaryBlockWindow.Top = primaryScreen.Bounds.Top / dpiScaleY;
                primaryBlockWindow.Width = primaryScreen.Bounds.Width / dpiScaleX;
                primaryBlockWindow.Height = primaryScreen.Bounds.Height / dpiScaleY;
            }

            foreach (var screen in Screen.AllScreens)
            {
                if (screen.Primary) continue;
                var cover = new Window
                {
                    Title = "ADGateKeeper Security Overlay",
                    WindowStyle = WindowStyle.None,
                    ResizeMode = ResizeMode.NoResize,
                    Topmost = true,
                    ShowInTaskbar = false,
                    ShowActivated = false,
                    Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(5, 10, 20)),
                    Left = screen.Bounds.Left / dpiScaleX,
                    Top = screen.Bounds.Top / dpiScaleY,
                    Width = screen.Bounds.Width / dpiScaleX,
                    Height = screen.Bounds.Height / dpiScaleY
                };
                cover.Closing += (_, e) => { if (_active) e.Cancel = true; };
                cover.Show();
                _secondaryCovers.Add(cover);
            }
        }
        catch (Exception ex)
        {
            _logger.Warn($"Multi-monitor cover setup warning: {ex.Message}");
        }
    }

    private void CloseSecondaryCovers()
    {
        foreach (var cover in _secondaryCovers)
        {
            try { cover.Close(); } catch { }
        }
        _secondaryCovers.Clear();
    }

    private void HideAndDisableTaskbars()
    {
        try
        {
            _hiddenTaskbars.Clear();
            var primaryTray = FindWindow("Shell_TrayWnd", null);
            if (primaryTray != IntPtr.Zero)
            {
                EnableWindow(primaryTray, false);
                ShowWindow(primaryTray, SwHide);
                _hiddenTaskbars.Add(primaryTray);
            }

            EnumWindows((hwnd, _) =>
            {
                var sb = new StringBuilder(64);
                if (GetClassName(hwnd, sb, sb.Capacity) > 0 &&
                    sb.ToString().Equals("Shell_SecondaryTrayWnd", StringComparison.OrdinalIgnoreCase))
                {
                    EnableWindow(hwnd, false);
                    ShowWindow(hwnd, SwHide);
                    _hiddenTaskbars.Add(hwnd);
                }
                return true;
            }, IntPtr.Zero);
        }
        catch (Exception ex)
        {
            _logger.Warn($"Taskbar lockout warning: {ex.Message}");
        }
    }

    private void RestoreTaskbars()
    {
        foreach (var hwnd in _hiddenTaskbars)
        {
            try
            {
                ShowWindow(hwnd, SwShow);
                EnableWindow(hwnd, true);
            }
            catch { }
        }
        _hiddenTaskbars.Clear();
    }

    private void GuardTimer_Tick(object? sender, EventArgs e)
    {
        if (!_active || _primaryWindow is null) return;
        try
        {
            foreach (var cover in _secondaryCovers)
            {
                var ch = new WindowInteropHelper(cover).Handle;
                if (ch != IntPtr.Zero)
                    SetWindowPos(ch, HwndTopMost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpShowWindow);
            }

            var hwnd = new WindowInteropHelper(_primaryWindow).Handle;
            if (hwnd != IntPtr.Zero)
            {
                SetWindowPos(hwnd, HwndTopMost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpShowWindow);
                SetForegroundWindow(hwnd);
            }

            TerminateBlockedSessionTaskManager(_lockedSessionId);
        }
        catch
        {
        }
    }

    private static void TerminateBlockedSessionTaskManager(int sessionId)
    {
        try
        {
            foreach (var procName in new[] { "Taskmgr", "procexp", "procexp64", "ProcessHacker" })
            {
                foreach (var p in Process.GetProcessesByName(procName))
                {
                    try
                    {
                        if (p.SessionId == sessionId)
                            p.Kill(entireProcessTree: true);
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
            }
        }
        catch
        {
        }
    }

    private void ApplySasPolicyLockdown(string userSid)
    {
        try
        {
            using var userRoot = OpenUserRegistryRoot(userSid);
            if (userRoot is null) return;

            // Only create backup if not already backed up (prevents clobbering original values after an unexpected crash)
            using (var existingBackup = userRoot.OpenSubKey(PolicyBackupSubKey, writable: false))
            {
                if (existingBackup is null)
                {
                    using var sysRead = userRoot.OpenSubKey(PolicySystemSubKey, writable: false);
                    using var backupKey = userRoot.CreateSubKey(PolicyBackupSubKey, writable: true);
                    if (backupKey is not null)
                    {
                        foreach (var valName in ManagedPolicyValues)
                        {
                            var existing = sysRead?.GetValue(valName);
                            if (existing is null)
                                backupKey.SetValue(valName, AbsentSentinel, RegistryValueKind.String);
                            else
                                backupKey.SetValue(valName, Convert.ToInt32(existing), RegistryValueKind.DWord);
                        }
                    }
                }
            }

            using var sysWrite = userRoot.CreateSubKey(PolicySystemSubKey, writable: true);
            if (sysWrite is not null)
            {
                foreach (var valName in ManagedPolicyValues)
                {
                    sysWrite.SetValue(valName, 1, RegistryValueKind.DWord);
                }
                _policyApplied = true;
            }
        }
        catch (Exception ex)
        {
            _logger.Warn($"Could not apply SAS Ctrl+Alt+Del policy lockdown: {ex.Message}");
        }
    }

    /// <summary>
    /// Restores any prior Windows Policies\System settings backed up before an enforced block screen
    /// (called on clean unblock/exit and at Agent startup for crash recovery).
    /// </summary>
    public static void RestorePolicyFromBackup(string userSid, AgentLogger logger)
    {
        try
        {
            using var userRoot = OpenUserRegistryRoot(userSid);
            if (userRoot is null) return;

            using var backupKey = userRoot.OpenSubKey(PolicyBackupSubKey, writable: false);
            if (backupKey is null) return;

            using (var sysWrite = userRoot.CreateSubKey(PolicySystemSubKey, writable: true))
            {
                if (sysWrite is not null)
                {
                    foreach (var valName in ManagedPolicyValues)
                    {
                        var saved = backupKey.GetValue(valName);
                        if (saved is string s && s == AbsentSentinel)
                        {
                            sysWrite.DeleteValue(valName, throwOnMissingValue: false);
                        }
                        else if (saved is not null)
                        {
                            sysWrite.SetValue(valName, Convert.ToInt32(saved), RegistryValueKind.DWord);
                        }
                    }
                }
            }

            userRoot.DeleteSubKeyTree(PolicyBackupSubKey, throwOnMissingSubKey: false);
            logger.Info("Restored user Windows SAS/Task Manager policy values from backup.");
        }
        catch (Exception ex)
        {
            logger.Warn($"Could not restore SAS policy backup: {ex.Message}");
        }
    }

    private static RegistryKey? OpenUserRegistryRoot(string userSid)
    {
        if (!string.IsNullOrWhiteSpace(userSid))
        {
            try
            {
                var hku = Registry.Users.OpenSubKey(userSid, writable: true);
                if (hku is not null) return hku;
            }
            catch { }
        }

        if (!ProcessHardening.IsRunningAsSystem())
        {
            try { return Registry.CurrentUser.OpenSubKey(string.Empty, writable: true); } catch { }
        }

        return null;
    }
}
