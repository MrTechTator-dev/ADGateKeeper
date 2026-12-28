using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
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

    /// <summary>
    /// Dedicated SYSTEM-owned directory used for .NET single-file native library extraction
    /// (DOTNET_BUNDLE_EXTRACT_BASE_DIR) so SYSTEM-launched WPF Agents never fail when
    /// systemprofile\AppData\Local\Temp is absent on fresh Windows 10/11 installations.
    /// </summary>
    public static string AgentRuntimeExtractDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "ADGateKeeper", "Agent", ".runtime");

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

    /// <summary>
    /// Parses a Win32 Unicode environment block (double-null-terminated UTF-16LE Key=Value pairs).
    /// </summary>
    public static Dictionary<string, string> ParseUnicodeEnvironmentBlock(IntPtr envBlock)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (envBlock == IntPtr.Zero) return map;

        var offset = 0;
        while (true)
        {
            var entry = Marshal.PtrToStringUni(envBlock + offset);
            if (string.IsNullOrEmpty(entry)) break;

            var eq = entry.IndexOf('=');
            if (eq > 0)
            {
                map[entry[..eq]] = entry[(eq + 1)..];
            }

            offset += (entry.Length + 1) * sizeof(char);
        }

        return map;
    }

    /// <summary>
    /// Builds a sorted Win32 Unicode environment block (UTF-16LE bytes, Key=Value\0...\0\0)
    /// suitable for CreateProcessAsUser with CREATE_UNICODE_ENVIRONMENT.
    /// </summary>
    public static byte[] BuildUnicodeEnvironmentBlock(IDictionary<string, string> env)
    {
        var sb = new StringBuilder();
        foreach (var kv in env.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(kv.Key)) continue;
            sb.Append(kv.Key).Append('=').Append(kv.Value ?? string.Empty).Append('\0');
        }
        sb.Append('\0');
        return Encoding.Unicode.GetBytes(sb.ToString());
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
                CreateNoWindow = true
            });
            if (p is null) return -1;
            p.WaitForExit(15000);
            return p.HasExited ? p.ExitCode : -1;
        }
        catch
        {
            return -1;
        }
    }
}
