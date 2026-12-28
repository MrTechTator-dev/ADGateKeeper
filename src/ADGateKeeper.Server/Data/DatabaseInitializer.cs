using System.Text.Json;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Contracts;
using ADGateKeeper.Shared.Security;
using Microsoft.EntityFrameworkCore;

namespace ADGateKeeper.Server.Data;

public sealed class BootstrapResult
{
    public string JwtSigningSecret { get; set; } = string.Empty;
    public string? GeneratedInitialApiKey { get; set; }
    public bool CreatedDefaultAdmin { get; set; }
    public string DefaultAdminUsername { get; set; } = "admin";
}

public static class DatabaseInitializer
{
    public static async Task<BootstrapResult> InitializeAsync(
        GateKeeperDbContext db,
        IConfiguration config,
        ILogger logger,
        CancellationToken ct = default)
    {
        var result = new BootstrapResult();

        await db.Database.EnsureCreatedAsync(ct);

        // Configure SQLite WAL mode and apply idempotent schema migrations for existing DBs
        if (db.Database.IsSqlite())
        {
            await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL;", ct);
            await db.Database.ExecuteSqlRawAsync("PRAGMA synchronous=NORMAL;", ct);
            await db.Database.ExecuteSqlRawAsync("PRAGMA busy_timeout=5000;", ct);
            await ApplySqliteColumnMigrationsAsync(db, logger, ct);
        }

        // 1. Seed ServerSettings
        var settings = await db.Settings.FirstOrDefaultAsync(x => x.Id == 1, ct);
        if (settings is null)
        {
            var defaultMax = config.GetValue("Bootstrap:DefaultMaxSessions", 1);
            var modeStr = config["Bootstrap:EnforcementMode"];
            var mode = Enum.TryParse<EnforcementMode>(modeStr, true, out var parsedMode)
                ? parsedMode
                : EnforcementMode.Enforce;

            settings = new ServerSettingsEntity
            {
                Id = 1,
                ServerDisplayName = config["Bootstrap:ServerDisplayName"] ?? "ADGateKeeper Central Server",
                JwtSigningSecret = CryptoHelpers.GenerateSecret(48),
                DefaultMaxConcurrentSessions = Math.Max(1, defaultMax),
                EnforcementMode = mode,
                DefaultFailMode = FailMode.FailOpen,
                GracePeriodSeconds = config.GetValue("Bootstrap:GracePeriodSeconds", 15),
                HeartbeatIntervalSeconds = config.GetValue("Bootstrap:HeartbeatIntervalSeconds", 30),
                StaleSessionTimeoutSeconds = config.GetValue("Bootstrap:StaleSessionTimeoutSeconds", 90),
                AgentOfflineTimeoutSeconds = config.GetValue("Bootstrap:AgentOfflineTimeoutSeconds", 35),
                AllowAdminApiKeyReveal = false,
                CountLockedSessions = true,
                CountDisconnectedSessions = true,
                AllowSelfDisconnect = false,
                UpdatedAtUtc = DateTime.UtcNow
            };
            db.Settings.Add(settings);
            await db.SaveChangesAsync(ct);
        }
        else if (string.IsNullOrWhiteSpace(settings.JwtSigningSecret))
        {
            settings.JwtSigningSecret = CryptoHelpers.GenerateSecret(48);
            await db.SaveChangesAsync(ct);
        }
        result.JwtSigningSecret = settings.JwtSigningSecret;

        // 2. Seed default AdminUser
        if (!await db.AdminUsers.AnyAsync(ct))
        {
            var adminUser = (config["Bootstrap:AdminUsername"] ?? "admin").Trim().ToLowerInvariant();
            var configuredPass = config["Bootstrap:AdminPassword"];
            var isDefaultPass = string.IsNullOrWhiteSpace(configuredPass);
            var adminPass = isDefaultPass ? "Admin@12345!" : configuredPass!;

            db.AdminUsers.Add(new AdminUser
            {
                Username = adminUser,
                DisplayName = "System Administrator",
                PasswordHash = CryptoHelpers.HashPassword(adminPass),
                Role = "SuperAdmin",
                PermissionsJson = JsonSerializer.Serialize(AdminPermissionsDto.ForRole("SuperAdmin")),
                IsEnabled = true,
                MustChangePassword = isDefaultPass,
                CreatedAtUtc = DateTime.UtcNow
            });
            await db.SaveChangesAsync(ct);

            result.CreatedDefaultAdmin = true;
            result.DefaultAdminUsername = adminUser;
            if (isDefaultPass)
            {
                logger.LogWarning("Seeded default admin account '{User}' with default password. Change it after first sign-in!", adminUser);
            }
        }

        // 3. Seed default Policy Rules (Domain Admins exemption so IT admins don't lock themselves out)
        if (!await db.PolicyRules.AnyAsync(ct))
        {
            db.PolicyRules.AddRange(
                new PolicyRule
                {
                    Name = "Domain Admins Exemption",
                    Scope = PolicyScope.Group,
                    Target = "Domain Admins",
                    MaxConcurrentSessions = 99,
                    IsExempt = true,
                    Priority = 10,
                    IsEnabled = true,
                    Description = "Allows Active Directory Domain Administrators unlimited concurrent sessions for administrative tasks."
                },
                new PolicyRule
                {
                    Name = "IT Helpdesk Multi-Session",
                    Scope = PolicyScope.Group,
                    Target = "IT-Support",
                    MaxConcurrentSessions = 3,
                    IsExempt = false,
                    Priority = 20,
                    GracePeriodSeconds = 20,
                    AllowSelfDisconnect = true,
                    IsEnabled = true,
                    Description = "Allows IT Support staff up to 3 concurrent workstation sessions."
                }
            );
            await db.SaveChangesAsync(ct);
        }

        // 4. Seed initial Agent API Key
        if (!await db.ApiKeys.AnyAsync(ct))
        {
            var configuredKey = config["Bootstrap:InitialApiKey"];
            var rawKey = string.IsNullOrWhiteSpace(configuredKey)
                ? CryptoHelpers.GenerateApiKey()
                : configuredKey.Trim();

            db.ApiKeys.Add(new ApiKeyRecord
            {
                Name = "Default Endpoint Agent Key",
                KeyPrefix = CryptoHelpers.GetKeyPrefix(rawKey),
                KeyHash = CryptoHelpers.HashApiKey(rawKey),
                EncryptedKey = CryptoHelpers.EncryptSecret(result.JwtSigningSecret, rawKey),
                IsRevoked = false,
                CreatedAtUtc = DateTime.UtcNow
            });
            await db.SaveChangesAsync(ct);

            result.GeneratedInitialApiKey = rawKey;
            logger.LogInformation("Initialized default Agent API Key ({Prefix}).", CryptoHelpers.GetKeyPrefix(rawKey));
        }
        else
        {
            // Backfill encrypted initial key if matching configured Bootstrap:InitialApiKey on upgrade
            var configuredKey = config["Bootstrap:InitialApiKey"]?.Trim();
            if (!string.IsNullOrWhiteSpace(configuredKey))
            {
                var hash = CryptoHelpers.HashApiKey(configuredKey);
                var existingKey = await db.ApiKeys.FirstOrDefaultAsync(k => k.KeyHash == hash && string.IsNullOrEmpty(k.EncryptedKey), ct);
                if (existingKey is not null)
                {
                    existingKey.EncryptedKey = CryptoHelpers.EncryptSecret(result.JwtSigningSecret, configuredKey);
                    await db.SaveChangesAsync(ct);
                }
            }
        }

        return result;
    }

    private static async Task ApplySqliteColumnMigrationsAsync(GateKeeperDbContext db, ILogger logger, CancellationToken ct)
    {
        var migrations = new (string Table, string Column, string Definition)[]
        {
            ("Agents", "IsOnline", "INTEGER NOT NULL DEFAULT 1"),
            ("Agents", "ConnectionState", "TEXT NOT NULL DEFAULT 'Online'"),
            ("Agents", "DisconnectedAtUtc", "TEXT NULL"),
            ("AdminUsers", "PermissionsJson", "TEXT NOT NULL DEFAULT ''"),
            ("ApiKeys", "EncryptedKey", "TEXT NOT NULL DEFAULT ''"),
            ("Settings", "AgentOfflineTimeoutSeconds", "INTEGER NOT NULL DEFAULT 35"),
            ("Settings", "AllowAdminApiKeyReveal", "INTEGER NOT NULL DEFAULT 0"),
            ("Settings", "OrganizationName", "TEXT NOT NULL DEFAULT 'ADGateKeeper'"),
            ("Settings", "BrandLogoPreset", "TEXT NOT NULL DEFAULT 'shield'"),
            ("Settings", "BrandLogoDataUrl", "TEXT NOT NULL DEFAULT ''"),
            ("Settings", "BrandLogoVersion", "TEXT NOT NULL DEFAULT 'default'")
        };

        var conn = db.Database.GetDbConnection();
        var shouldClose = conn.State != System.Data.ConnectionState.Open;
        if (shouldClose) await conn.OpenAsync(ct);
        try
        {
            foreach (var (table, col, def) in migrations)
            {
                var existingCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                await using (var cmd = conn.CreateCommand())
                {
                    cmd.CommandText = $"PRAGMA table_info(\"{table}\");";
                    await using var reader = await cmd.ExecuteReaderAsync(ct);
                    while (await reader.ReadAsync(ct))
                    {
                        existingCols.Add(reader.GetString(1));
                    }
                }

                if (existingCols.Count > 0 && !existingCols.Contains(col))
                {
                    await using var alter = conn.CreateCommand();
                    alter.CommandText = $"ALTER TABLE \"{table}\" ADD COLUMN \"{col}\" {def};";
                    await alter.ExecuteNonQueryAsync(ct);
                    logger.LogInformation("Applied SQLite schema migration: {Table}.{Column}", table, col);
                }
            }
        }
        finally
        {
            if (shouldClose) await conn.CloseAsync();
        }
    }
}
