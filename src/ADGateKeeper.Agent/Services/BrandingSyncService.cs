using System.IO;
using System.Text.Json;
using System.Windows.Media.Imaging;
using ADGateKeeper.Shared.Contracts;

namespace ADGateKeeper.Agent.Services;

/// <summary>
/// Synchronizes and caches the Central Server's custom organization logo &amp; name locally
/// so the Endpoint Agent StatusWindow and BlockWindow render the organization's branding
/// immediately at logon and stay updated across logo changes.
/// </summary>
public sealed class BrandingSyncService
{
    private sealed class CachedBrandMeta
    {
        public string OrganizationName { get; set; } = "ADGateKeeper";
        public string LogoVersion { get; set; } = "default";
    }

    private readonly string _cacheDir;
    private readonly string _logoPath;
    private readonly string _metaPath;
    private readonly AgentLogger _logger;
    private readonly SemaphoreSlim _syncLock = new(1, 1);

    public string OrganizationName { get; private set; } = "ADGateKeeper";
    public string LogoVersion { get; private set; } = "default";
    public BitmapImage? CurrentLogo { get; private set; }

    public BrandingSyncService(AgentLogger logger, string? cacheDir = null)
    {
        _logger = logger;
        _cacheDir = string.IsNullOrWhiteSpace(cacheDir)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ADGateKeeper", "Agent")
            : cacheDir;
        _logoPath = Path.Combine(_cacheDir, "brand-logo.png");
        _metaPath = Path.Combine(_cacheDir, "brand-meta.json");
        LoadFromDisk();
    }

    private void LoadFromDisk()
    {
        try
        {
            if (File.Exists(_metaPath))
            {
                var meta = JsonSerializer.Deserialize<CachedBrandMeta>(File.ReadAllText(_metaPath));
                if (meta is not null)
                {
                    OrganizationName = string.IsNullOrWhiteSpace(meta.OrganizationName) ? "ADGateKeeper" : meta.OrganizationName;
                    LogoVersion = string.IsNullOrWhiteSpace(meta.LogoVersion) ? "default" : meta.LogoVersion;
                }
            }

            if (File.Exists(_logoPath))
            {
                CurrentLogo = DecodeBytesToFrozenBitmap(File.ReadAllBytes(_logoPath));
            }
            else
            {
                CurrentLogo = null;
            }
        }
        catch (Exception ex)
        {
            _logger.Warn($"Could not load cached organization logo: {ex.Message}");
        }
    }

    public async Task<bool> SyncIfChangedAsync(
        ServerApiClient? api,
        string? remoteLogoVersion,
        string? remoteOrgName,
        CancellationToken ct = default)
    {
        if (api is null) return false;
        var targetVersion = string.IsNullOrWhiteSpace(remoteLogoVersion) ? "default" : remoteLogoVersion.Trim();
        var targetOrg = string.IsNullOrWhiteSpace(remoteOrgName) ? OrganizationName : remoteOrgName.Trim();

        if (string.Equals(targetVersion, LogoVersion, StringComparison.Ordinal) &&
            string.Equals(targetOrg, OrganizationName, StringComparison.Ordinal) &&
            (targetVersion == "default" || CurrentLogo is not null))
        {
            return false;
        }

        await _syncLock.WaitAsync(ct);
        try
        {
            var branding = await api.GetBrandingAsync(ct);
            if (branding is null) return false;

            ApplyAndCache(branding);
            return true;
        }
        catch (Exception ex)
        {
            _logger.Warn($"Organization branding sync failed: {ex.Message}");
            return false;
        }
        finally
        {
            _syncLock.Release();
        }
    }

    private void ApplyAndCache(BrandingDto dto)
    {
        OrganizationName = string.IsNullOrWhiteSpace(dto.OrganizationName) ? "ADGateKeeper" : dto.OrganizationName.Trim();
        LogoVersion = string.IsNullOrWhiteSpace(dto.LogoVersion) ? "default" : dto.LogoVersion.Trim();

        byte[]? imgBytes = null;
        if (!string.IsNullOrWhiteSpace(dto.LogoDataUrl))
        {
            var comma = dto.LogoDataUrl.IndexOf(',');
            if (comma > 0)
            {
                try { imgBytes = Convert.FromBase64String(dto.LogoDataUrl[(comma + 1)..]); }
                catch { imgBytes = null; }
            }
        }

        CurrentLogo = imgBytes is { Length: > 16 } ? DecodeBytesToFrozenBitmap(imgBytes) : null;

        try
        {
            Directory.CreateDirectory(_cacheDir);
            if (imgBytes is { Length: > 16 })
                File.WriteAllBytes(_logoPath, imgBytes);
            else if (File.Exists(_logoPath))
                File.Delete(_logoPath);

            var metaJson = JsonSerializer.Serialize(new CachedBrandMeta
            {
                OrganizationName = OrganizationName,
                LogoVersion = LogoVersion
            });
            File.WriteAllText(_metaPath, metaJson);
        }
        catch (Exception ex)
        {
            _logger.Warn($"Could not cache organization branding locally: {ex.Message}");
        }
    }

    public static BitmapImage? DecodeBytesToFrozenBitmap(byte[] bytes)
    {
        try
        {
            using var ms = new MemoryStream(bytes);
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.StreamSource = ms;
            bmp.EndInit();
            bmp.Freeze();
            return bmp;
        }
        catch
        {
            return null;
        }
    }
}
