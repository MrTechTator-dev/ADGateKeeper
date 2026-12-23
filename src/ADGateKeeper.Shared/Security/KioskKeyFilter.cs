namespace ADGateKeeper.Shared.Security;

/// <summary>
/// Pure key-filtering decision rules for the ADGateKeeper enforced block screen.
/// Blocks Start Menu, Virtual Desktop switching/creation, Alt+Tab, Task Manager, and window-close hotkeys.
/// </summary>
public static class KioskKeyFilter
{
    public const int VkTab = 0x09;
    public const int VkEscape = 0x1B;
    public const int VkSpace = 0x20;
    public const int VkDelete = 0x2E;
    public const int VkLWin = 0x5B;
    public const int VkRWin = 0x5C;
    public const int VkApps = 0x5D;
    public const int VkF4 = 0x73;

    public static bool ShouldBlockKey(int vkCode, bool altDown, bool ctrlDown, bool shiftDown)
    {
        // Block Left/Right Windows keys and Apps key completely:
        // prevents Start Menu, Win+Tab (Task View / Virtual Desktops), Win+Ctrl+D / Win+Ctrl+Left/Right
        // (Create/Switch Virtual Desktops), Win+R, Win+X, Win+D, Win+E, Win+L, etc.
        if (vkCode is VkLWin or VkRWin or VkApps)
            return true;

        // Block Alt+Tab, Alt+Shift+Tab, Ctrl+Alt+Tab, Ctrl+Tab
        if (vkCode == VkTab && (altDown || ctrlDown))
            return true;

        // Block Escape, Alt+Esc, Ctrl+Esc (Start Menu), and Ctrl+Shift+Esc (Task Manager)
        if (vkCode == VkEscape)
            return true;

        // Block Alt+F4 (close window)
        if (vkCode == VkF4 && altDown)
            return true;

        // Block Alt+Space (window system menu)
        if (vkCode == VkSpace && altDown)
            return true;

        // Block synthetic/RDP Ctrl+Alt+Del (physical SAS is neutralized via HKU Policies\System)
        if (vkCode == VkDelete && ctrlDown && altDown)
            return true;

        return false;
    }
}
