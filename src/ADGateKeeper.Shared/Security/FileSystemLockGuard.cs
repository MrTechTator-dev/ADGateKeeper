using System.Runtime.InteropServices;
using System.Text;

namespace ADGateKeeper.Shared.Security;

/// <summary>
/// Pure managed .NET file handle lock guard (FileAccess.Read + FileShare.Read ONLY — omitting FileShare.Write
/// and FileShare.Delete). While active, Windows NTFS blocks deleting, renaming, moving, or overwriting any locked
/// binary/config file and refuses deleting or renaming the containing directory — with zero external subprocesses.
/// </summary>
public sealed class FileSystemLockGuard : IDisposable
{
    private readonly object _sync = new();
    private readonly Dictionary<string, FileStream> _fileLocks = new(StringComparer.OrdinalIgnoreCase);
    private bool _disposed;

    /// <summary>
    /// Dedicated directory used for .NET single-file native WPF library extraction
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
    /// Locks every file inside the target directory against deletion, renaming, and modification.
    /// Holding open read-shared handles inside the directory also causes Windows NTFS to block
    /// deleting or moving the directory itself.
    /// </summary>
    public int LockDirectoryAndAllFiles(string directoryPath, bool includeSubdirectories = true)
    {
        if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
            return 0;

        var fullDir = Path.GetFullPath(directoryPath);
        var count = 0;
        try
        {
            var option = includeSubdirectories ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly;
            foreach (var file in Directory.EnumerateFiles(fullDir, "*", option))
            {
                if (LockFile(file)) count++;
            }
        }
        catch
        {
        }

        return count;
    }

    /// <summary>
    /// Releases the lock on a specific file (e.g. so Watchdog can atomically write an authorized config update).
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
    /// Releases all held file locks immediately (used during authorized Setup/Uninstall maintenance).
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
}
