using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ADGateKeeper.Server.Data;
using ADGateKeeper.Server.Services;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Contracts;
using ADGateKeeper.Shared.Security;
using Microsoft.EntityFrameworkCore;

namespace ADGateKeeper.Server.Endpoints;

public static class AdminEndpoints
{
    private static readonly JsonSerializerOptions SseJsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public static void MapAdminEndpoints(this WebApplication app)
    {
        // Public admin login
        app.MapPost("/api/v1/admin/auth/login", async (AdminLoginRequest req, GateKeeperDbContext db, AuthService auth, HttpContext ctx, CancellationToken ct) =>
        {
            var username = (req.Username ?? string.Empty).Trim().ToLowerInvariant();
            var user = await db.AdminUsers.FirstOrDefaultAsync(u => u.Username == username && u.IsEnabled, ct);
            var remoteIp = ctx.Connection.RemoteIpAddress?.ToString() ?? string.Empty;

            if (user is null || !CryptoHelpers.VerifyPassword(req.Password ?? string.Empty, user.PasswordHash))
            {
                db.AuditLogs.Add(new AuditLogEntry
                {
                    TimestampUtc = DateTime.UtcNow,
                    EventType = AuditEventType.AdminLoginFailed,
                    Severity = AuditSeverity.Warning,
                    Username = username,
                    IpAddress = remoteIp,
                    Actor = username,
                    Details = "Failed admin dashboard login attempt."
                });
                await db.SaveChangesAsync(ct);
                return Results.Json(new { error = "Invalid username or password." }, statusCode: StatusCodes.Status401Unauthorized);
            }

            user.LastLoginAtUtc = DateTime.UtcNow;
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.AdminLogin,
                Severity = AuditSeverity.Info,
                Username = user.Username,
                IpAddress = remoteIp,
                Actor = user.Username,
                Details = "Administrator signed into Command Center."
            });
            await db.SaveChangesAsync(ct);

            var token = auth.IssueAdminToken(user, out var exp);
            return Results.Ok(new AdminLoginResponse
            {
                Token = token,
                ExpiresAtUtc = exp,
                Username = user.Username,
                DisplayName = user.DisplayName,
                Role = user.Role,
                MustChangePassword = user.MustChangePassword,
                Permissions = AuthService.ResolvePermissions(user)
            });
        });

        var admin = app.MapGroup("/api/v1/admin").RequireAdminJwt();

        admin.MapGet("/auth/me", (HttpContext ctx) =>
        {
            var me = ctx.GetAdminUser();
            return Results.Ok(new
            {
                username = me.Username,
                displayName = me.DisplayName,
                role = me.Role,
                mustChangePassword = me.MustChangePassword,
                permissions = me.Permissions
            });
        });

        admin.MapPost("/auth/change-password", async (ChangePasswordRequest req, GateKeeperDbContext db, HttpContext ctx, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.NewPassword) || req.NewPassword.Length < 8)
                return Results.BadRequest(new { error = "New password must be at least 8 characters long." });

            var me = ctx.GetAdminUser();
            var user = await db.AdminUsers.FirstOrDefaultAsync(u => u.Username == me.Username, ct);
            if (user is null) return Results.Unauthorized();

            if (!CryptoHelpers.VerifyPassword(req.CurrentPassword ?? string.Empty, user.PasswordHash))
                return Results.BadRequest(new { error = "Current password is incorrect." });

            user.PasswordHash = CryptoHelpers.HashPassword(req.NewPassword);
            user.MustChangePassword = false;
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.AdminPasswordChanged,
                Severity = AuditSeverity.Info,
                Username = user.Username,
                Actor = user.Username,
                Details = "Administrator updated their password."
            });
            await db.SaveChangesAsync(ct);
            return Results.Ok(new { ok = true });
        });

        // Overview & Live KPIs
        admin.MapGet("/overview", async (GateKeeperDbContext db, CancellationToken ct) =>
        {
            var now = DateTime.UtcNow;
            var since24h = now.AddHours(-24);
            var settings = await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Id == 1, ct) ?? new ServerSettingsEntity();
            var agentOfflineCutoff = now.AddSeconds(-Math.Clamp(settings.AgentOfflineTimeoutSeconds, 15, 300));

            var liveStatuses = new[] { SessionStatus.Active, SessionStatus.Locked, SessionStatus.Disconnected, SessionStatus.PendingLogoff };
            var activeSessions = await db.Sessions.AsNoTracking()
                .Where(s => liveStatuses.Contains(s.Status))
                .OrderByDescending(s => s.LoggedInAtUtc)
                .ToListAsync(ct);

            var agents = await db.Agents.AsNoTracking().ToListAsync(ct);
            var recentLogs24h = await db.AuditLogs.AsNoTracking()
                .Where(a => a.TimestampUtc >= since24h)
                .ToListAsync(ct);

            var policyCount = await db.PolicyRules.CountAsync(r => r.IsEnabled, ct);

            // Build 12-hour activity buckets
            var hourly = new List<HourlyActivityDto>();
            for (var i = 11; i >= 0; i--)
            {
                var bucketStart = new DateTime(now.Year, now.Month, now.Day, now.Hour, 0, 0, DateTimeKind.Utc).AddHours(-i);
                var bucketEnd = bucketStart.AddHours(1);
                hourly.Add(new HourlyActivityDto
                {
                    HourLabel = bucketStart.ToLocalTime().ToString("HH:00"),
                    Allowed = recentLogs24h.Count(a => a.TimestampUtc >= bucketStart && a.TimestampUtc < bucketEnd && a.EventType == AuditEventType.LoginAllowed),
                    Blocked = recentLogs24h.Count(a => a.TimestampUtc >= bucketStart && a.TimestampUtc < bucketEnd && (a.EventType == AuditEventType.LoginBlocked || a.EventType == AuditEventType.LoginWarned))
                });
            }

            var recentAlertRows = await db.AuditLogs.AsNoTracking()
                .Where(a => a.Severity != AuditSeverity.Info || a.EventType == AuditEventType.LoginBlocked || a.EventType == AuditEventType.ForceLogoffRequested || a.EventType == AuditEventType.AgentDisconnected)
                .OrderByDescending(a => a.TimestampUtc)
                .Take(12)
                .ToListAsync(ct);
            var recentAlerts = recentAlertRows.Select(ToAuditDto).ToList();

            return Results.Ok(new DashboardOverviewDto
            {
                ActiveSessionsCount = activeSessions.Count,
                LockedSessionsCount = activeSessions.Count(s => s.Status == SessionStatus.Locked),
                UniqueActiveUsersCount = activeSessions.Select(s => s.NormalizedUsername).Distinct().Count(),
                OnlineAgentsCount = agents.Count(a => a.IsOnline && a.LastSeenUtc >= agentOfflineCutoff),
                TotalAgentsCount = agents.Count,
                BlockedLoginsLast24h = recentLogs24h.Count(a => a.EventType == AuditEventType.LoginBlocked),
                AllowedLoginsLast24h = recentLogs24h.Count(a => a.EventType == AuditEventType.LoginAllowed),
                PolicyRulesCount = policyCount,
                EnforcementMode = settings.EnforcementMode,
                DefaultMaxSessions = settings.DefaultMaxConcurrentSessions,
                HourlyActivity = hourly,
                RecentActiveSessions = activeSessions.Take(15).Select(ToSessionDto).ToList(),
                RecentAlerts = recentAlerts
            });
        });

        // SSE Live Dashboard Stream
        admin.MapGet("/events", async (RealtimeEventBus bus, HttpContext ctx) =>
        {
            ctx.Response.Headers.ContentType = "text/event-stream";
            ctx.Response.Headers.CacheControl = "no-cache";
            ctx.Response.Headers["X-Accel-Buffering"] = "no";

            var (subId, reader) = bus.SubscribeDashboard();
            try
            {
                await ctx.Response.WriteAsync("event: connected\ndata: {\"ok\":true}\n\n", ctx.RequestAborted);
                await ctx.Response.Body.FlushAsync(ctx.RequestAborted);

                while (!ctx.RequestAborted.IsCancellationRequested)
                {
                    using var keepaliveCts = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted);
                    keepaliveCts.CancelAfter(TimeSpan.FromSeconds(25));
                    try
                    {
                        if (await reader.WaitToReadAsync(keepaliveCts.Token))
                        {
                            while (reader.TryRead(out var evt))
                            {
                                var json = JsonSerializer.Serialize(evt, SseJsonOptions);
                                await ctx.Response.WriteAsync($"event: update\ndata: {json}\n\n", ctx.RequestAborted);
                                await ctx.Response.Body.FlushAsync(ctx.RequestAborted);
                            }
                        }
                    }
                    catch (OperationCanceledException) when (!ctx.RequestAborted.IsCancellationRequested)
                    {
                        await ctx.Response.WriteAsync(": keepalive\n\n", ctx.RequestAborted);
                        await ctx.Response.Body.FlushAsync(ctx.RequestAborted);
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                bus.UnsubscribeDashboard(subId);
            }
        });

        // Sessions
        admin.MapGet("/sessions", async (bool? activeOnly, string? search, GateKeeperDbContext db, CancellationToken ct) =>
        {
            var query = db.Sessions.AsNoTracking().AsQueryable();
            if (activeOnly != false)
            {
                var liveStatuses = new[] { SessionStatus.Active, SessionStatus.Locked, SessionStatus.Disconnected, SessionStatus.PendingLogoff };
                query = query.Where(s => liveStatuses.Contains(s.Status));
            }
            if (!string.IsNullOrWhiteSpace(search))
            {
                var q = search.Trim().ToLowerInvariant();
                query = query.Where(s => s.NormalizedUsername.Contains(q) || s.MachineName.ToLower().Contains(q) || s.IpAddress.Contains(q));
            }

            var items = await query.OrderByDescending(s => s.LoggedInAtUtc).Take(300).ToListAsync(ct);
            return Results.Ok(items.Select(ToSessionDto).ToList());
        });

        admin.MapPost("/sessions/{id:guid}/force-logoff", async (Guid id, ForceLogoffRequest? req, SessionEnforcementService svc, HttpContext ctx, CancellationToken ct) =>
        {
            var actor = ctx.GetAdminUser().Username;
            var reason = req?.Reason ?? "Terminated by IT Administrator";
            var grace = req?.GraceSeconds ?? 10;
            var ok = await svc.ForceLogoffSessionAsync(id, reason, grace, actor, ct);
            return ok ? Results.Ok(new { ok = true }) : Results.NotFound(new { error = "Session not found." });
        }).RequirePermission(p => p.CanManageSessions, "Manage Sessions");

        admin.MapPost("/sessions/{id:guid}/clear", async (Guid id, SessionEnforcementService svc, HttpContext ctx, CancellationToken ct) =>
        {
            var actor = ctx.GetAdminUser().Username;
            var ok = await svc.ForceClearSessionAsync(id, actor, ct);
            return ok ? Results.Ok(new { ok = true }) : Results.NotFound(new { error = "Session not found." });
        }).RequirePermission(p => p.CanManageSessions, "Manage Sessions");

        admin.MapPost("/sessions/simulate", async (SimulateCheckInRequest req, SessionEnforcementService svc, HttpContext ctx, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrWhiteSpace(req.MachineName))
                return Results.BadRequest(new { error = "Username and MachineName are required." });

            if (req.CommitSession && !ctx.GetAdminUser().Permissions.CanManageSessions)
            {
                return Results.Json(new { error = "Forbidden. Missing required permission: Manage Sessions." }, statusCode: StatusCodes.Status403Forbidden);
            }

            var resp = await svc.CheckInAsync(new CheckInRequest
            {
                Username = req.Username,
                DisplayName = req.Username,
                MachineName = req.MachineName,
                IpAddress = string.IsNullOrWhiteSpace(req.IpAddress) ? "10.0.0.99" : req.IpAddress,
                OsVersion = "Windows 11 Enterprise (Simulated)",
                WindowsSessionId = 1,
                SessionType = SessionType.Console,
                Groups = req.Groups ?? new List<string>(),
                AgentVersion = $"{ProductVersion.Current}-sim",
                IsSimulation = !req.CommitSession
            }, ct);

            return Results.Ok(resp);
        });

        // Policy Rules
        admin.MapGet("/policies", async (GateKeeperDbContext db, CancellationToken ct) =>
        {
            var rules = await db.PolicyRules.AsNoTracking()
                .OrderBy(r => r.Priority).ThenBy(r => r.Name)
                .ToListAsync(ct);
            return Results.Ok(rules.Select(ToPolicyDto).ToList());
        });

        admin.MapPost("/policies", async (UpsertPolicyRuleRequest req, GateKeeperDbContext db, RealtimeEventBus bus, HttpContext ctx, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.Target))
                return Results.BadRequest(new { error = "Policy Name and Target are required." });
            if (req.Scope == PolicyScope.Global)
                return Results.BadRequest(new { error = "Scope must be User, Group, or Machine. Use Global Settings for the default policy." });

            var rule = new PolicyRule
            {
                Id = Guid.NewGuid(),
                Name = req.Name.Trim(),
                Scope = req.Scope,
                Target = req.Target.Trim(),
                MaxConcurrentSessions = Math.Clamp(req.MaxConcurrentSessions, 1, 100),
                IsExempt = req.IsExempt,
                Priority = req.Priority,
                GracePeriodSeconds = req.GracePeriodSeconds.HasValue ? Math.Clamp(req.GracePeriodSeconds.Value, 0, 300) : null,
                AllowSelfDisconnect = req.AllowSelfDisconnect,
                IsEnabled = req.IsEnabled,
                Description = req.Description?.Trim() ?? string.Empty,
                CreatedAtUtc = DateTime.UtcNow,
                UpdatedAtUtc = DateTime.UtcNow
            };
            db.PolicyRules.Add(rule);
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.PolicyCreated,
                Severity = AuditSeverity.Info,
                Actor = ctx.GetAdminUser().Username,
                Details = $"Created policy '{rule.Name}' ({rule.Scope}: {rule.Target}, {(rule.IsExempt ? "Exempt" : $"Max={rule.MaxConcurrentSessions}")})."
            });
            await db.SaveChangesAsync(ct);
            bus.PublishDashboardEvent("policy_changed", ToPolicyDto(rule));
            return Results.Ok(ToPolicyDto(rule));
        }).RequirePermission(p => p.CanManagePolicies, "Manage Policies");

        admin.MapPut("/policies/{id:guid}", async (Guid id, UpsertPolicyRuleRequest req, GateKeeperDbContext db, RealtimeEventBus bus, HttpContext ctx, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.Target))
                return Results.BadRequest(new { error = "Policy Name and Target are required." });
            if (req.Scope == PolicyScope.Global)
                return Results.BadRequest(new { error = "Scope must be User, Group, or Machine." });

            var rule = await db.PolicyRules.FirstOrDefaultAsync(r => r.Id == id, ct);
            if (rule is null) return Results.NotFound(new { error = "Policy rule not found." });

            rule.Name = req.Name.Trim();
            rule.Scope = req.Scope;
            rule.Target = req.Target.Trim();
            rule.MaxConcurrentSessions = Math.Clamp(req.MaxConcurrentSessions, 1, 100);
            rule.IsExempt = req.IsExempt;
            rule.Priority = req.Priority;
            rule.GracePeriodSeconds = req.GracePeriodSeconds.HasValue ? Math.Clamp(req.GracePeriodSeconds.Value, 0, 300) : null;
            rule.AllowSelfDisconnect = req.AllowSelfDisconnect;
            rule.IsEnabled = req.IsEnabled;
            rule.Description = req.Description?.Trim() ?? string.Empty;
            rule.UpdatedAtUtc = DateTime.UtcNow;

            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.PolicyUpdated,
                Severity = AuditSeverity.Info,
                Actor = ctx.GetAdminUser().Username,
                Details = $"Updated policy '{rule.Name}' ({rule.Scope}: {rule.Target}, Enabled={rule.IsEnabled})."
            });
            await db.SaveChangesAsync(ct);
            bus.PublishDashboardEvent("policy_changed", ToPolicyDto(rule));
            return Results.Ok(ToPolicyDto(rule));
        }).RequirePermission(p => p.CanManagePolicies, "Manage Policies");

        admin.MapDelete("/policies/{id:guid}", async (Guid id, GateKeeperDbContext db, RealtimeEventBus bus, HttpContext ctx, CancellationToken ct) =>
        {
            var rule = await db.PolicyRules.FirstOrDefaultAsync(r => r.Id == id, ct);
            if (rule is null) return Results.NotFound(new { error = "Policy rule not found." });

            db.PolicyRules.Remove(rule);
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.PolicyDeleted,
                Severity = AuditSeverity.Warning,
                Actor = ctx.GetAdminUser().Username,
                Details = $"Deleted policy '{rule.Name}' ({rule.Scope}: {rule.Target})."
            });
            await db.SaveChangesAsync(ct);
            bus.PublishDashboardEvent("policy_changed", new { deletedId = id });
            return Results.Ok(new { ok = true });
        }).RequirePermission(p => p.CanManagePolicies, "Manage Policies");

        // Global Settings
        admin.MapGet("/settings", async (GateKeeperDbContext db, CancellationToken ct) =>
        {
            var s = await db.Settings.AsNoTracking().FirstOrDefaultAsync(x => x.Id == 1, ct) ?? new ServerSettingsEntity();
            return Results.Ok(ToSettingsDto(s));
        });

        admin.MapPut("/settings", async (GlobalSettingsDto req, GateKeeperDbContext db, RealtimeEventBus bus, HttpContext ctx, CancellationToken ct) =>
        {
            var s = await db.Settings.FirstOrDefaultAsync(x => x.Id == 1, ct);
            if (s is null)
            {
                s = new ServerSettingsEntity { Id = 1, JwtSigningSecret = CryptoHelpers.GenerateSecret(48) };
                db.Settings.Add(s);
            }

            s.ServerDisplayName = string.IsNullOrWhiteSpace(req.ServerDisplayName) ? "ADGateKeeper Central Server" : req.ServerDisplayName.Trim();
            s.DefaultMaxConcurrentSessions = Math.Clamp(req.DefaultMaxConcurrentSessions, 1, 100);
            s.EnforcementMode = req.EnforcementMode;
            s.DefaultFailMode = req.DefaultFailMode;
            s.GracePeriodSeconds = Math.Clamp(req.GracePeriodSeconds, 0, 300);
            s.HeartbeatIntervalSeconds = Math.Clamp(req.HeartbeatIntervalSeconds, 10, 300);
            s.StaleSessionTimeoutSeconds = Math.Clamp(req.StaleSessionTimeoutSeconds, 30, 3600);
            s.AgentOfflineTimeoutSeconds = Math.Clamp(req.AgentOfflineTimeoutSeconds, 15, 300);
            if (ctx.GetAdminUser().Permissions.IsFullPrivilege)
            {
                s.AllowAdminApiKeyReveal = req.AllowAdminApiKeyReveal;
            }
            s.CountLockedSessions = req.CountLockedSessions;
            s.CountDisconnectedSessions = req.CountDisconnectedSessions;
            s.AllowSelfDisconnect = req.AllowSelfDisconnect;
            s.GroupPolicyUseMostPermissive = req.GroupPolicyUseMostPermissive;
            s.WarningTitle = req.WarningTitle?.Trim() ?? string.Empty;
            s.WarningMessage = req.WarningMessage?.Trim() ?? string.Empty;
            s.HelpdeskContact = req.HelpdeskContact?.Trim() ?? string.Empty;
            s.AuditRetentionDays = Math.Clamp(req.AuditRetentionDays, 7, 3650);
            s.AdDomainName = req.AdDomainName?.Trim() ?? string.Empty;
            s.LdapServer = req.LdapServer?.Trim() ?? string.Empty;
            s.UpdatedAtUtc = DateTime.UtcNow;

            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.SettingsUpdated,
                Severity = AuditSeverity.Warning,
                Actor = ctx.GetAdminUser().Username,
                Details = $"Updated global settings: Mode={s.EnforcementMode}, DefaultMax={s.DefaultMaxConcurrentSessions}, Grace={s.GracePeriodSeconds}s, StaleTimeout={s.StaleSessionTimeoutSeconds}s, AgentOfflineTimeout={s.AgentOfflineTimeoutSeconds}s, ApiKeyReveal={s.AllowAdminApiKeyReveal}."
            });
            await db.SaveChangesAsync(ct);
            bus.PublishDashboardEvent("policy_changed", new { globalSettingsUpdated = true });
            return Results.Ok(ToSettingsDto(s));
        }).RequirePermission(p => p.CanManagePolicies, "Manage Policies & Settings");

        // Organization Branding & Custom Logo (synced to Web Dashboard, Login, ServerTray, and Endpoint Agents)
        admin.MapPost("/branding", async (UpdateBrandingRequest req, GateKeeperDbContext db, RealtimeEventBus bus, HttpContext ctx, CancellationToken ct) =>
        {
            var s = await db.Settings.FirstOrDefaultAsync(x => x.Id == 1, ct);
            if (s is null)
            {
                s = new ServerSettingsEntity { Id = 1, JwtSigningSecret = CryptoHelpers.GenerateSecret(48) };
                db.Settings.Add(s);
            }

            var allowedPresets = new[] { "shield", "building", "lock", "globe", "hexagon", "key", "custom" };
            var preset = allowedPresets.FirstOrDefault(p => p.Equals(req.LogoPreset?.Trim(), StringComparison.OrdinalIgnoreCase)) ?? "shield";
            var orgName = string.IsNullOrWhiteSpace(req.OrganizationName) ? "ADGateKeeper" : req.OrganizationName.Trim();
            if (orgName.Length > 64) orgName = orgName[..64];

            var dataUrl = (req.LogoDataUrl ?? string.Empty).Trim();
            if (preset == "shield" && string.IsNullOrEmpty(dataUrl))
            {
                dataUrl = string.Empty;
            }
            else if (!string.IsNullOrEmpty(dataUrl))
            {
                if (dataUrl.Length > 720_000)
                    return Results.BadRequest(new { error = "Logo image is too large. Please upload an image under 512 KB." });

                var validPrefix = dataUrl.StartsWith("data:image/png;base64,", StringComparison.OrdinalIgnoreCase) ||
                                  dataUrl.StartsWith("data:image/jpeg;base64,", StringComparison.OrdinalIgnoreCase);
                if (!validPrefix)
                    return Results.BadRequest(new { error = "Logo must be encoded as a PNG or JPEG data URL." });

                var comma = dataUrl.IndexOf(',');
                try
                {
                    var bytes = Convert.FromBase64String(dataUrl[(comma + 1)..]);
                    if (bytes.Length < 16)
                        return Results.BadRequest(new { error = "Uploaded logo data is empty or invalid." });
                }
                catch
                {
                    return Results.BadRequest(new { error = "Invalid base64 image payload." });
                }
            }

            var versionHash = (preset == "shield" && string.IsNullOrEmpty(dataUrl) && orgName == "ADGateKeeper")
                ? "default"
                : CryptoHelpers.HashApiKey($"{orgName}|{preset}|{dataUrl}")[..12];

            s.OrganizationName = orgName;
            s.BrandLogoPreset = preset;
            s.BrandLogoDataUrl = dataUrl;
            s.BrandLogoVersion = versionHash;
            s.UpdatedAtUtc = DateTime.UtcNow;

            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.SettingsUpdated,
                Severity = AuditSeverity.Info,
                Actor = ctx.GetAdminUser().Username,
                Details = $"Updated organization branding: Name='{s.OrganizationName}', LogoPreset='{s.BrandLogoPreset}', Version='{s.BrandLogoVersion}'."
            });
            await db.SaveChangesAsync(ct);

            var dto = new BrandingDto
            {
                OrganizationName = s.OrganizationName,
                ServerDisplayName = s.ServerDisplayName,
                LogoPreset = s.BrandLogoPreset,
                LogoDataUrl = s.BrandLogoDataUrl,
                LogoVersion = s.BrandLogoVersion
            };
            bus.PublishDashboardEvent("branding_changed", dto);
            return Results.Ok(dto);
        }).RequirePermission(p => p.CanManagePolicies, "Manage Organization Branding");

        // Managed Endpoint Agents
        admin.MapGet("/agents", async (GateKeeperDbContext db, CancellationToken ct) =>
        {
            var now = DateTime.UtcNow;
            var settings = await db.Settings.AsNoTracking().FirstOrDefaultAsync(x => x.Id == 1, ct) ?? new ServerSettingsEntity();
            var onlineCutoff = now.AddSeconds(-Math.Clamp(settings.AgentOfflineTimeoutSeconds, 15, 300));
            var liveStatuses = new[] { SessionStatus.Active, SessionStatus.Locked, SessionStatus.Disconnected, SessionStatus.PendingLogoff };

            var agents = await db.Agents.AsNoTracking().OrderByDescending(a => a.LastSeenUtc).ToListAsync(ct);
            var activeSessions = await db.Sessions.AsNoTracking()
                .Where(s => liveStatuses.Contains(s.Status))
                .ToListAsync(ct);

            var result = agents.Select(a =>
            {
                var nodeSessions = activeSessions.Where(s => s.MachineName.Equals(a.MachineName, StringComparison.OrdinalIgnoreCase)).ToList();
                var isOnline = a.IsOnline && a.LastSeenUtc >= onlineCutoff;
                var connState = isOnline
                    ? "Online"
                    : (!string.IsNullOrWhiteSpace(a.ConnectionState) && a.ConnectionState != "Online"
                        ? a.ConnectionState
                        : "Network Disconnected");

                return new AgentNodeDto
                {
                    Id = a.Id,
                    MachineName = a.MachineName,
                    IpAddress = a.IpAddress,
                    OsVersion = a.OsVersion,
                    AgentVersion = a.AgentVersion,
                    IsOnline = isOnline,
                    ConnectionState = connState,
                    DisconnectedAtUtc = isOnline ? null : (a.DisconnectedAtUtc ?? a.LastSeenUtc),
                    ServiceHealthy = isOnline && a.ServiceHealthy,
                    ActiveSessionsCount = nodeSessions.Count,
                    CurrentUsers = string.Join(", ", nodeSessions.Select(s => s.Username).Distinct()),
                    FirstSeenUtc = a.FirstSeenUtc,
                    LastSeenUtc = a.LastSeenUtc
                };
            }).ToList();

            return Results.Ok(result);
        });

        admin.MapPost("/agents/message", async (SendMessageRequest req, GateKeeperDbContext db, RealtimeEventBus bus, HttpContext ctx, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.MachineName) || string.IsNullOrWhiteSpace(req.Message))
                return Results.BadRequest(new { error = "MachineName and Message are required." });

            var normMachine = IdentityNormalizer.NormalizeMachine(req.MachineName);
            var cmd = new AgentCommand
            {
                Id = Guid.NewGuid(),
                MachineName = normMachine,
                TargetSessionId = req.SessionId,
                CommandType = AgentCommandType.ShowMessage,
                Status = AgentCommandStatus.Pending,
                Payload = req.Message.Trim(),
                IssuedBy = ctx.GetAdminUser().Username,
                CreatedAtUtc = DateTime.UtcNow
            };
            db.Commands.Add(cmd);
            await db.SaveChangesAsync(ct);
            bus.PushCommandToAgent(normMachine, SessionEnforcementService.ToCommandDto(cmd));
            return Results.Ok(new { ok = true, commandId = cmd.Id });
        }).RequirePermission(p => p.CanManageSessions, "Manage Sessions");

        admin.MapDelete("/agents/{id:guid}", async (Guid id, GateKeeperDbContext db, RealtimeEventBus bus, HttpContext ctx, CancellationToken ct) =>
        {
            var agent = await db.Agents.FirstOrDefaultAsync(a => a.Id == id, ct);
            if (agent is null) return Results.NotFound();
            db.Agents.Remove(agent);
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.SettingsUpdated,
                Severity = AuditSeverity.Info,
                MachineName = agent.MachineName,
                Actor = ctx.GetAdminUser().Username,
                Details = $"Removed endpoint record '{agent.MachineName}' from inventory."
            });
            await db.SaveChangesAsync(ct);
            bus.PublishDashboardEvent("agent_updated", new { deletedId = id });
            return Results.Ok(new { ok = true });
        }).RequirePermission(p => p.CanManageAgents, "Manage Endpoints");

        // Audit Logs & CSV Export
        admin.MapGet("/audit", async (string? eventType, string? severity, string? search, int? limit, GateKeeperDbContext db, CancellationToken ct) =>
        {
            var query = BuildAuditQuery(db, eventType, severity, search);
            var take = Math.Clamp(limit ?? 150, 1, 1000);
            var rows = await query.OrderByDescending(a => a.TimestampUtc).Take(take).ToListAsync(ct);
            return Results.Ok(rows.Select(ToAuditDto).ToList());
        });

        admin.MapGet("/audit/export", async (string? eventType, string? severity, string? search, GateKeeperDbContext db, CancellationToken ct) =>
        {
            var query = BuildAuditQuery(db, eventType, severity, search);
            var rows = await query.OrderByDescending(a => a.TimestampUtc).Take(5000).ToListAsync(ct);

            var sb = new StringBuilder();
            sb.AppendLine("TimestampUtc,EventType,Severity,Username,MachineName,IpAddress,Actor,Details");
            foreach (var r in rows)
            {
                sb.AppendLine(string.Join(",",
                    CsvEscape(r.TimestampUtc.ToString("O")),
                    CsvEscape(r.EventType.ToString()),
                    CsvEscape(r.Severity.ToString()),
                    CsvEscape(r.Username),
                    CsvEscape(r.MachineName),
                    CsvEscape(r.IpAddress),
                    CsvEscape(r.Actor),
                    CsvEscape(r.Details)));
            }

            var bytes = Encoding.UTF8.GetBytes(sb.ToString());
            return Results.File(bytes, "text/csv", $"adgatekeeper-audit-{DateTime.UtcNow:yyyyMMdd-HHmmss}.csv");
        }).RequirePermission(p => p.CanExportAudit, "Export Audit Logs");

        // API Keys Management
        admin.MapGet("/apikeys", async (GateKeeperDbContext db, CancellationToken ct) =>
        {
            var keys = await db.ApiKeys.AsNoTracking().OrderByDescending(k => k.CreatedAtUtc).ToListAsync(ct);
            return Results.Ok(keys.Select(k => new ApiKeyDto
            {
                Id = k.Id,
                Name = k.Name,
                KeyPrefix = k.KeyPrefix,
                IsRevoked = k.IsRevoked,
                CanReveal = !k.IsRevoked && !string.IsNullOrWhiteSpace(k.EncryptedKey),
                CreatedAtUtc = k.CreatedAtUtc,
                LastUsedAtUtc = k.LastUsedAtUtc
            }).ToList());
        });

        admin.MapPost("/apikeys", async (CreateApiKeyRequest req, GateKeeperDbContext db, AuthService auth, HttpContext ctx, CancellationToken ct) =>
        {
            var name = string.IsNullOrWhiteSpace(req.Name) ? $"Endpoint Key {DateTime.UtcNow:yyyy-MM-dd}" : req.Name.Trim();
            var rawKey = CryptoHelpers.GenerateApiKey();
            var rec = new ApiKeyRecord
            {
                Id = Guid.NewGuid(),
                Name = name,
                KeyPrefix = CryptoHelpers.GetKeyPrefix(rawKey),
                KeyHash = CryptoHelpers.HashApiKey(rawKey),
                EncryptedKey = auth.EncryptApiKey(rawKey),
                IsRevoked = false,
                CreatedAtUtc = DateTime.UtcNow
            };
            db.ApiKeys.Add(rec);
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.ApiKeyCreated,
                Severity = AuditSeverity.Warning,
                Actor = ctx.GetAdminUser().Username,
                Details = $"Created new Agent API Key '{rec.Name}' ({rec.KeyPrefix})."
            });
            await db.SaveChangesAsync(ct);

            return Results.Ok(new CreateApiKeyResponse
            {
                Id = rec.Id,
                Name = rec.Name,
                PlaintextKey = rawKey,
                KeyPrefix = rec.KeyPrefix,
                CreatedAtUtc = rec.CreatedAtUtc
            });
        }).RequirePermission(p => p.CanManageApiKeys, "Manage API Keys");

        admin.MapPost("/apikeys/{id:guid}/revoke", async (Guid id, GateKeeperDbContext db, HttpContext ctx, CancellationToken ct) =>
        {
            var rec = await db.ApiKeys.FirstOrDefaultAsync(k => k.Id == id, ct);
            if (rec is null) return Results.NotFound();

            rec.IsRevoked = true;
            rec.EncryptedKey = string.Empty;
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.ApiKeyRevoked,
                Severity = AuditSeverity.Warning,
                Actor = ctx.GetAdminUser().Username,
                Details = $"Revoked Agent API Key '{rec.Name}' ({rec.KeyPrefix})."
            });
            await db.SaveChangesAsync(ct);
            return Results.Ok(new { ok = true });
        }).RequirePermission(p => p.CanManageApiKeys, "Manage API Keys");

        admin.MapPost("/apikeys/reveal-toggle", async (JsonElement body, GateKeeperDbContext db, HttpContext ctx, CancellationToken ct) =>
        {
            var enabled = body.TryGetProperty("enabled", out var prop) && prop.GetBoolean();
            var s = await db.Settings.FirstOrDefaultAsync(x => x.Id == 1, ct);
            if (s is null) return Results.NotFound();

            s.AllowAdminApiKeyReveal = enabled;
            s.UpdatedAtUtc = DateTime.UtcNow;
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.SettingsUpdated,
                Severity = AuditSeverity.Warning,
                Actor = ctx.GetAdminUser().Username,
                Details = $"{(enabled ? "Enabled" : "Disabled")} dashboard API key view/copy option for full-privilege admins."
            });
            await db.SaveChangesAsync(ct);
            return Results.Ok(new { allowAdminApiKeyReveal = s.AllowAdminApiKeyReveal });
        }).RequirePermission(p => p.IsFullPrivilege, "Full Administrator Privilege");

        admin.MapGet("/apikeys/{id:guid}/reveal", async (Guid id, GateKeeperDbContext db, AuthService auth, HttpContext ctx, CancellationToken ct) =>
        {
            var settings = await db.Settings.AsNoTracking().FirstOrDefaultAsync(x => x.Id == 1, ct);
            if (settings is null || !settings.AllowAdminApiKeyReveal)
                return Results.Json(new { error = "API key viewing/copying is currently disabled. Enable the toggle in Keys & Security first." }, statusCode: StatusCodes.Status403Forbidden);

            var rec = await db.ApiKeys.AsNoTracking().FirstOrDefaultAsync(k => k.Id == id, ct);
            if (rec is null) return Results.NotFound(new { error = "API key not found." });
            if (rec.IsRevoked) return Results.BadRequest(new { error = "Cannot reveal a revoked API key." });

            var plain = auth.DecryptApiKey(rec.EncryptedKey);
            if (string.IsNullOrWhiteSpace(plain))
                return Results.BadRequest(new { error = "This legacy key was created before reveal support was added. Generate a new key to enable view/copy." });

            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.ApiKeyRevealed,
                Severity = AuditSeverity.Warning,
                Actor = ctx.GetAdminUser().Username,
                Details = $"Full-privilege admin '{ctx.GetAdminUser().Username}' viewed/copied API key '{rec.Name}' ({rec.KeyPrefix})."
            });
            await db.SaveChangesAsync(ct);

            return Results.Ok(new RevealApiKeyResponse
            {
                Id = rec.Id,
                Name = rec.Name,
                PlaintextKey = plain
            });
        }).RequirePermission(p => p.IsFullPrivilege && p.CanViewApiKeys, "Full Admin Privilege (View API Keys)");

        // Admin Users Management (Granular Permissions)
        admin.MapGet("/users", async (GateKeeperDbContext db, CancellationToken ct) =>
        {
            var users = await db.AdminUsers.AsNoTracking().OrderBy(u => u.Username).ToListAsync(ct);
            return Results.Ok(users.Select(ToAdminUserDto).ToList());
        });

        admin.MapPost("/users", async (CreateAdminUserRequest req, GateKeeperDbContext db, HttpContext ctx, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrWhiteSpace(req.Password) || req.Password.Length < 8)
                return Results.BadRequest(new { error = "Username and password (min 8 chars) are required." });

            var uname = req.Username.Trim().ToLowerInvariant();
            if (await db.AdminUsers.AnyAsync(u => u.Username == uname, ct))
                return Results.Conflict(new { error = "Username already exists." });

            var validRoles = new[] { "SuperAdmin", "Operator", "Auditor", "Custom" };
            var role = validRoles.FirstOrDefault(r => r.Equals(req.Role?.Trim(), StringComparison.OrdinalIgnoreCase)) ?? "Operator";
            var perms = role.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase)
                ? AdminPermissionsDto.ForRole("SuperAdmin")
                : (req.Permissions ?? AdminPermissionsDto.ForRole(role));

            var u = new AdminUser
            {
                Id = Guid.NewGuid(),
                Username = uname,
                DisplayName = string.IsNullOrWhiteSpace(req.DisplayName) ? uname : req.DisplayName.Trim(),
                PasswordHash = CryptoHelpers.HashPassword(req.Password),
                Role = role,
                PermissionsJson = JsonSerializer.Serialize(perms),
                IsEnabled = req.IsEnabled,
                CreatedAtUtc = DateTime.UtcNow
            };
            db.AdminUsers.Add(u);
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.AdminUserCreated,
                Severity = AuditSeverity.Warning,
                Username = u.Username,
                Actor = ctx.GetAdminUser().Username,
                Details = $"Created admin account '{u.Username}' (Role={u.Role}, Enabled={u.IsEnabled})."
            });
            await db.SaveChangesAsync(ct);
            return Results.Ok(ToAdminUserDto(u));
        }).RequirePermission(p => p.CanManageUsers, "Manage Admin Users");

        admin.MapPut("/users/{id:guid}", async (Guid id, UpdateAdminUserRequest req, GateKeeperDbContext db, HttpContext ctx, CancellationToken ct) =>
        {
            var me = ctx.GetAdminUser();
            var target = await db.AdminUsers.FirstOrDefaultAsync(u => u.Id == id, ct);
            if (target is null) return Results.NotFound(new { error = "Admin user not found." });

            var validRoles = new[] { "SuperAdmin", "Operator", "Auditor", "Custom" };
            var newRole = validRoles.FirstOrDefault(r => r.Equals(req.Role?.Trim(), StringComparison.OrdinalIgnoreCase)) ?? target.Role;
            var isSelf = target.Username.Equals(me.Username, StringComparison.OrdinalIgnoreCase);

            if (isSelf && !req.IsEnabled)
                return Results.BadRequest(new { error = "You cannot disable your own active administrator account." });

            var wasSuper = target.Role.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase) && target.IsEnabled;
            var willBeSuper = newRole.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase) && req.IsEnabled;
            if (wasSuper && !willBeSuper)
            {
                var superCount = await db.AdminUsers.CountAsync(u => u.IsEnabled && u.Role == "SuperAdmin", ct);
                if (superCount <= 1)
                    return Results.BadRequest(new { error = "Cannot demote or disable the last enabled SuperAdmin account." });
            }

            if (!string.IsNullOrWhiteSpace(req.NewPassword))
            {
                if (req.NewPassword.Length < 8)
                    return Results.BadRequest(new { error = "Reset password must be at least 8 characters." });
                target.PasswordHash = CryptoHelpers.HashPassword(req.NewPassword);
                target.MustChangePassword = false;
            }

            target.DisplayName = string.IsNullOrWhiteSpace(req.DisplayName) ? target.Username : req.DisplayName.Trim();
            target.Role = newRole;
            target.IsEnabled = req.IsEnabled;
            var perms = newRole.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase)
                ? AdminPermissionsDto.ForRole("SuperAdmin")
                : (req.Permissions ?? AdminPermissionsDto.ForRole(newRole));
            target.PermissionsJson = JsonSerializer.Serialize(perms);

            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.AdminUserUpdated,
                Severity = AuditSeverity.Warning,
                Username = target.Username,
                Actor = me.Username,
                Details = $"Updated admin account '{target.Username}' (Role={target.Role}, Enabled={target.IsEnabled})."
            });
            await db.SaveChangesAsync(ct);
            return Results.Ok(ToAdminUserDto(target));
        }).RequirePermission(p => p.CanManageUsers, "Manage Admin Users");

        admin.MapDelete("/users/{id:guid}", async (Guid id, GateKeeperDbContext db, HttpContext ctx, CancellationToken ct) =>
        {
            var me = ctx.GetAdminUser();
            var target = await db.AdminUsers.FirstOrDefaultAsync(u => u.Id == id, ct);
            if (target is null) return Results.NotFound(new { error = "Admin user not found." });

            if (target.Username.Equals(me.Username, StringComparison.OrdinalIgnoreCase))
                return Results.BadRequest(new { error = "You cannot delete your own active administrator account." });

            if (target.Role.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase))
            {
                var superCount = await db.AdminUsers.CountAsync(u => u.IsEnabled && u.Role == "SuperAdmin", ct);
                if (superCount <= 1)
                    return Results.BadRequest(new { error = "Cannot delete the last enabled SuperAdmin account." });
            }

            db.AdminUsers.Remove(target);
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                EventType = AuditEventType.AdminUserDeleted,
                Severity = AuditSeverity.Warning,
                Username = target.Username,
                Actor = me.Username,
                Details = $"Deleted admin account '{target.Username}' ({target.Role})."
            });
            await db.SaveChangesAsync(ct);
            return Results.Ok(new { ok = true });
        }).RequirePermission(p => p.CanManageUsers, "Manage Admin Users");
    }

    private static IQueryable<AuditLogEntry> BuildAuditQuery(GateKeeperDbContext db, string? eventType, string? severity, string? search)
    {
        var query = db.AuditLogs.AsNoTracking().AsQueryable();
        if (!string.IsNullOrWhiteSpace(eventType) && Enum.TryParse<AuditEventType>(eventType, true, out var parsedType))
            query = query.Where(a => a.EventType == parsedType);
        if (!string.IsNullOrWhiteSpace(severity) && Enum.TryParse<AuditSeverity>(severity, true, out var parsedSev))
            query = query.Where(a => a.Severity == parsedSev);
        if (!string.IsNullOrWhiteSpace(search))
        {
            var q = search.Trim().ToLowerInvariant();
            query = query.Where(a =>
                a.Username.ToLower().Contains(q) ||
                a.MachineName.ToLower().Contains(q) ||
                a.Details.ToLower().Contains(q) ||
                a.Actor.ToLower().Contains(q));
        }
        return query;
    }

    private static string CsvEscape(string? val)
    {
        var s = val ?? string.Empty;
        if (s.Length > 0 && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@'))
            s = "'" + s;
        return $"\"{s.Replace("\"", "\"\"")}\"";
    }

    private static SessionDetailDto ToSessionDto(UserSession s) => new()
    {
        Id = s.Id,
        Username = s.Username,
        DisplayName = s.DisplayName,
        UserSid = s.UserSid,
        MachineName = s.MachineName,
        IpAddress = s.IpAddress,
        OsVersion = s.OsVersion,
        WindowsSessionId = s.WindowsSessionId,
        SessionType = s.SessionType,
        Status = s.Status,
        AgentVersion = s.AgentVersion,
        MatchedPolicyName = s.MatchedPolicyName,
        LoggedInAtUtc = s.LoggedInAtUtc,
        LastHeartbeatAtUtc = s.LastHeartbeatAtUtc,
        SignedOutAtUtc = s.SignedOutAtUtc,
        TerminationReason = s.TerminationReason
    };

    private static PolicyRuleDto ToPolicyDto(PolicyRule r) => new()
    {
        Id = r.Id,
        Name = r.Name,
        Scope = r.Scope,
        Target = r.Target,
        MaxConcurrentSessions = r.MaxConcurrentSessions,
        IsExempt = r.IsExempt,
        Priority = r.Priority,
        GracePeriodSeconds = r.GracePeriodSeconds,
        AllowSelfDisconnect = r.AllowSelfDisconnect,
        IsEnabled = r.IsEnabled,
        Description = r.Description,
        UpdatedAtUtc = r.UpdatedAtUtc
    };

    private static GlobalSettingsDto ToSettingsDto(ServerSettingsEntity s) => new()
    {
        ServerDisplayName = s.ServerDisplayName,
        DefaultMaxConcurrentSessions = s.DefaultMaxConcurrentSessions,
        EnforcementMode = s.EnforcementMode,
        DefaultFailMode = s.DefaultFailMode,
        GracePeriodSeconds = s.GracePeriodSeconds,
        HeartbeatIntervalSeconds = s.HeartbeatIntervalSeconds,
        StaleSessionTimeoutSeconds = s.StaleSessionTimeoutSeconds,
        AgentOfflineTimeoutSeconds = s.AgentOfflineTimeoutSeconds,
        AllowAdminApiKeyReveal = s.AllowAdminApiKeyReveal,
        CountLockedSessions = s.CountLockedSessions,
        CountDisconnectedSessions = s.CountDisconnectedSessions,
        AllowSelfDisconnect = s.AllowSelfDisconnect,
        GroupPolicyUseMostPermissive = s.GroupPolicyUseMostPermissive,
        WarningTitle = s.WarningTitle,
        WarningMessage = s.WarningMessage,
        HelpdeskContact = s.HelpdeskContact,
        AuditRetentionDays = s.AuditRetentionDays,
        AdDomainName = s.AdDomainName,
        LdapServer = s.LdapServer
    };

    private static AdminUserDto ToAdminUserDto(AdminUser u) => new()
    {
        Id = u.Id,
        Username = u.Username,
        DisplayName = u.DisplayName,
        Role = u.Role,
        IsEnabled = u.IsEnabled,
        Permissions = AuthService.ResolvePermissions(u),
        CreatedAtUtc = u.CreatedAtUtc,
        LastLoginAtUtc = u.LastLoginAtUtc
    };

    private static AuditLogDto ToAuditDto(AuditLogEntry a) => new()
    {
        Id = a.Id,
        TimestampUtc = a.TimestampUtc,
        EventType = a.EventType,
        Severity = a.Severity,
        Username = a.Username,
        MachineName = a.MachineName,
        IpAddress = a.IpAddress,
        Actor = a.Actor,
        Details = a.Details
    };
}
