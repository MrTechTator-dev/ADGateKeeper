using System.Text.Json;
using ADGateKeeper.Server.Data;
using ADGateKeeper.Shared.Contracts;
using ADGateKeeper.Shared.Security;
using Microsoft.EntityFrameworkCore;

namespace ADGateKeeper.Server.Services;

public sealed class AuthenticatedAdminContext
{
    public Guid UserId { get; init; }
    public string Username { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public string Role { get; init; } = "None";
    public bool MustChangePassword { get; init; }
    public AdminPermissionsDto Permissions { get; init; } = new();
}

public sealed class AuthService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private string _jwtSecret = string.Empty;

    public AuthService(IServiceScopeFactory scopeFactory)
    {
        _scopeFactory = scopeFactory;
    }

    public void SetJwtSecret(string secret)
    {
        _jwtSecret = secret;
    }

    public string EncryptApiKey(string plaintext) => CryptoHelpers.EncryptSecret(_jwtSecret, plaintext);
    public string? DecryptApiKey(string? encrypted) => CryptoHelpers.DecryptSecret(_jwtSecret, encrypted);

    public static AdminPermissionsDto ResolvePermissions(AdminUser user)
    {
        if (user.Role.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase))
            return AdminPermissionsDto.ForRole("SuperAdmin");

        if (!string.IsNullOrWhiteSpace(user.PermissionsJson))
        {
            try
            {
                var parsed = JsonSerializer.Deserialize<AdminPermissionsDto>(user.PermissionsJson);
                if (parsed is not null) return parsed;
            }
            catch { }
        }
        return AdminPermissionsDto.ForRole(user.Role);
    }

    public string IssueAdminToken(AdminUser user, out DateTime expiresAtUtc)
    {
        return CryptoHelpers.CreateJwt(_jwtSecret, user.Username, user.Role, user.DisplayName, TimeSpan.FromHours(12), out expiresAtUtc);
    }

    public async Task<AuthenticatedAdminContext?> ValidateAdminTokenAsync(HttpContext context, CancellationToken ct = default)
    {
        string? token = null;
        var authHeader = context.Request.Headers.Authorization.ToString();
        if (!string.IsNullOrWhiteSpace(authHeader) && authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            token = authHeader["Bearer ".Length..].Trim();
        }
        else if (context.Request.Query.TryGetValue("token", out var queryToken))
        {
            token = queryToken.ToString();
        }

        if (string.IsNullOrWhiteSpace(token))
            return null;

        var payload = CryptoHelpers.ValidateJwt(_jwtSecret, token);
        if (payload is null)
            return null;

        // Always verify live enabled status and live granular permissions from DB
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
        var user = await db.AdminUsers.AsNoTracking().FirstOrDefaultAsync(u => u.Username == payload.Sub && u.IsEnabled, ct);
        if (user is null)
            return null;

        return new AuthenticatedAdminContext
        {
            UserId = user.Id,
            Username = user.Username,
            DisplayName = user.DisplayName,
            Role = user.Role,
            MustChangePassword = user.MustChangePassword,
            Permissions = ResolvePermissions(user)
        };
    }

    public async Task<bool> ValidateApiKeyAsync(HttpContext context, CancellationToken ct = default)
    {
        string? rawKey = context.Request.Headers["X-Api-Key"].FirstOrDefault();
        if (string.IsNullOrWhiteSpace(rawKey) && context.Request.Query.TryGetValue("apiKey", out var qKey))
        {
            rawKey = qKey.ToString();
        }

        if (string.IsNullOrWhiteSpace(rawKey))
            return false;

        var hash = CryptoHelpers.HashApiKey(rawKey);
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
        var record = await db.ApiKeys.FirstOrDefaultAsync(k => k.KeyHash == hash && !k.IsRevoked, ct);
        if (record is null)
            return false;

        if (record.LastUsedAtUtc is null || (DateTime.UtcNow - record.LastUsedAtUtc.Value).TotalSeconds > 60)
        {
            record.LastUsedAtUtc = DateTime.UtcNow;
            await db.SaveChangesAsync(ct);
        }

        return true;
    }
}
