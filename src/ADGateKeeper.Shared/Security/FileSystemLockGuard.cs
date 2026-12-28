using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace ADGateKeeper.Shared.Security;

/// <summary>
/// Holds kernel-level NTFS read-shared handles (FileShare.Read ONLY — no FileShare.Write, no FileShare.Delete)
/// on critical binaries, config files, and protected directories. While active, the Windows NTFS driver blocks
/// deleting, renaming, moving, or overwriting any locked file or directory with ERROR_SHARING_VIOLATION —
/// even against elevated Local Administrators — until disposed during authorized Setup/Uninstall maintenance.
/// </summary>
public sealed class FileSystemLockGuard : IDisposable
{
    private const uint FileListDirectory = 0x00000001;
    private const uint Synchronize = 0x00100000;
    private const uint FileShareRead = 0x00000001;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    private readonly object _sync = new();
    private readonly Dictionary<string, FileStream> _fileLocks = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, SafeFileHandle> _dirLocks = new(StringComparer.OrdinalIgnoreCase);
    private bool _disposed;

    public int LockedFileCount
    {
        get { lock (_sync) return _fileLocks.Count; }
    }

    public int LockedDirectoryCount
    {
        get { lock (_sync) return _dirLocks.Count; }
    }

    /// <summary>
    /// Locks a single file against deletion, renaming, and modification (FileShare.Read only).
    /// Multiple readers and Windows executable image loading remain fully permitted.
    /// </summary>
    public bool LockFile(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath)) return false;
        var fullPath = Path.GetFullPath(filePath);

        lock (_sync)
        {
            if (_disposed) return false;
            if (_fileLocks.ContainsKey(fullPath)) return true;
            if (!File.Exists(fullPath)) return false;

            try
            {
                var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                _fileLocks[fullPath] = fs;
                return true;
            }
            catch
            {
                return false;
            }
        }
    }

    /// <summary>
    /// Locks a directory handle without FILE_SHARE_DELETE so the directory itself cannot be renamed or deleted,
    /// and locks every file currently inside it against deletion, renaming, or modification.
    /// </summary>
    public int LockDirectoryAndAllFiles(string directoryPath, bool includeSubdirectories = true)
    {
        if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
            return 0;

        var fullDir = Path.GetFullPath(directoryPath);
        LockDirectoryHandle(fullDir);

        var count = 0;
        try
        {
            var option = includeSubdirectories ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly;
            foreach (var file in Directory.EnumerateFiles(fullDir, "*", option))
            {
                if (LockFile(file)) count++;
            }

            if (includeSubdirectories)
            {
                foreach (var subDir in Directory.EnumerateDirectories(fullDir, "*", SearchOption.AllDirectories))
                {
                    LockDirectoryHandle(subDir);
                }
            }
        }
        catch
        {
        }

        return count;
    }

    /// <summary>
    /// Releases the lock on a specific file (e.g. so SYSTEM Watchdog can atomically write an authorized config update).
    /// </summary>
    public void UnlockFile(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath)) return;
        var fullPath = Path.GetFullPath(filePath);
        lock (_sync)
        {
            if (_fileLocks.Remove(fullPath, out var fs))
            {
                try { fs.Dispose(); } catch { }
            }
        }
    }

    /// <summary>
    /// Releases all held file and directory locks immediately (used during authorized Setup/Uninstall maintenance).
    /// </summary>
    public void ReleaseAll()
    {
        lock (_sync)
        {
            foreach (var fs in _fileLocks.Values)
            {
                try { fs.Dispose(); } catch { }
            }
            _fileLocks.Clear();

            foreach (var h in _dirLocks.Values)
            {
                try { h.Dispose(); } catch { }
            }
            _dirLocks.Clear();
        }
    }

    private void LockDirectoryHandle(string fullDirPath)
    {
        if (!OperatingSystem.IsWindows()) return;
        lock (_sync)
        {
            if (_disposed || _dirLocks.ContainsKey(fullDirPath)) return;
            try
            {
                var handle = CreateFileW(
                    fullDirPath,
                    FileListDirectory | Synchronize,
                    FileShareRead,
                    IntPtr.Zero,
                    OpenExisting,
                    FileFlagBackupSemantics,
                    IntPtr.Zero);

                if (!handle.IsInvalid)
                    _dirLocks[fullDirPath] = handle;
                else
                    handle.Dispose();
            }
            catch
            {
            }
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
        }
        ReleaseAll();
    }

    /// <summary>
    /// Hardens NTFS ACLs on a directory tree so ONLY NT AUTHORITY\SYSTEM has Full Control,
    /// while Administrators and Standard Users receive Read &amp; Execute ONLY (no Delete, Write, or Modify).
    /// </summary>
    public static bool ApplySystemOnlyDirectoryAcl(string directoryPath)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
            return false;

        var trimmed = directoryPath.TrimEnd('\\');
        // Transfer ownership to SYSTEM and apply protected SYSTEM-only write/delete DACL recursively
        RunHidden("icacls.exe", $"\"{trimmed}\" /setowner \"*S-1-5-18\" /T /C /Q");
        var rc = RunHidden("icacls.exe",
            $"\"{trimmed}\" /inheritance:r /grant:r \"*S-1-5-18:(OI)(CI)(F)\" \"*S-1-5-32-544:(OI)(CI)(RX)\" \"*S-1-5-32-545:(OI)(CI)(RX)\" /T /C /Q");
        return rc == 0;
    }

    /// <summary>
    /// Restores BUILTIN\Administrators Full Control on a protected directory tree strictly during
    /// authorized ADGateKeeper Setup/Upgrade/Uninstall maintenance.
    /// </summary>
    public static bool RestoreMaintenanceDirectoryAcl(string directoryPath)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
            return false;

        var trimmed = directoryPath.TrimEnd('\\');
        RunHidden("takeown.exe", $"/F \"{trimmed}\" /A /R /D Y");
        var rc = RunHidden("icacls.exe",
            $"\"{trimmed}\" /grant \"*S-1-5-18:(OI)(CI)(F)\" \"*S-1-5-32-544:(OI)(CI)(F)\" /T /C /Q");
        return rc == 0;
    }

    private static int RunHidden(string fileName, string arguments)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            });
            if (p is null) return -1;
            p.StandardOutput.ReadToEnd();
            p.StandardError.ReadToEnd();
            p.WaitForExit(15000);
            return p.ExitCode;
        }
        catch
        {
            return -1;
        }
    }
}
