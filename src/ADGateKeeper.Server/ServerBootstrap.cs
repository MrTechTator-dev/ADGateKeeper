using System.Net;
using System.Text.Json.Serialization;
using ADGateKeeper.Server.Data;
using ADGateKeeper.Server.Endpoints;
using ADGateKeeper.Server.Services;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Contracts;
using Microsoft.EntityFrameworkCore;

namespace ADGateKeeper.Server;

public static class ServerBootstrap
{
    public static async Task<(WebApplication App, BootstrapResult Bootstrap)> CreateAsync(
        string[] args,
        Dictionary<string, string?>? configOverrides = null,
        bool enableWindowsService = true,
        bool enableBackgroundWorkers = true)
    {
        var baseWwwRoot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
        var cwdWwwRoot = Path.Combine(Directory.GetCurrentDirectory(), "wwwroot");
        var resolvedWwwRoot = Directory.Exists(baseWwwRoot) ? baseWwwRoot : cwdWwwRoot;

        var options = new WebApplicationOptions
        {
            Args = args,
            ContentRootPath = AppContext.BaseDirectory,
            WebRootPath = resolvedWwwRoot
        };

        var builder = WebApplication.CreateBuilder(options);

        // Also load ProgramData server config if present, while preserving CLI args precedence
        var programDataConfig = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "ADGateKeeper", "Server", "appsettings.production.json");
        if (File.Exists(programDataConfig))
        {
            builder.Configuration.AddJsonFile(programDataConfig, optional: true, reloadOnChange: true);
        }

        if (args.Length > 0)
        {
            builder.Configuration.AddCommandLine(args);
        }

        if (configOverrides is not null)
        {
            builder.Configuration.AddInMemoryCollection(configOverrides);
        }

        if (enableWindowsService)
        {
            builder.Host.UseWindowsService(svc => svc.ServiceName = "ADGateKeeperServer");
        }

        var dbPath = builder.Configuration["Database:Path"];
        if (string.IsNullOrWhiteSpace(dbPath))
        {
            var defaultDataDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "ADGateKeeper", "Server");
            dbPath = Path.Combine(defaultDataDir, "adgatekeeper.db");
        }

        var dbDir = Path.GetDirectoryName(Path.GetFullPath(dbPath));
        if (!string.IsNullOrEmpty(dbDir))
            Directory.CreateDirectory(dbDir);

        var connStr = $"Data Source={dbPath};Cache=Shared;Mode=ReadWriteCreate";

        builder.Services.AddDbContext<GateKeeperDbContext>(opts => opts.UseSqlite(connStr));
        builder.Services.AddSingleton<RealtimeEventBus>();
        builder.Services.AddSingleton<AuthService>();
        builder.Services.AddSingleton<SessionEnforcementService>();

        if (enableBackgroundWorkers)
        {
            builder.Services.AddHostedService<StaleSessionReaperWorker>();
        }

        builder.Services.ConfigureHttpJsonOptions(o =>
        {
            o.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
        });

        var listenUrl = builder.Configuration["Server:Urls"] ?? builder.Configuration["Urls"] ?? "http://0.0.0.0:5443";
        builder.WebHost.UseUrls(listenUrl);

        var app = builder.Build();

        // Initialize database and bootstrap credentials/secrets
        BootstrapResult bootstrap;
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
            var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("ADGateKeeper.Bootstrap");
            bootstrap = await DatabaseInitializer.InitializeAsync(db, app.Configuration, logger);

            var authService = app.Services.GetRequiredService<AuthService>();
            authService.SetJwtSecret(bootstrap.JwtSigningSecret);

            // Persist initial generated API key info to ProgramData/db directory for first-time admins
            if (!string.IsNullOrWhiteSpace(bootstrap.GeneratedInitialApiKey) && !string.IsNullOrEmpty(dbDir))
            {
                try
                {
                    var keyNotePath = Path.Combine(dbDir, "initial-setup-info.txt");
                    var note = $"""
                        ADGateKeeper Central Server — Initial Setup Information
                        Generated: {DateTime.UtcNow:O}
                        Database : {dbPath}
                        Admin    : {bootstrap.DefaultAdminUsername}
                        Agent API Key: {bootstrap.GeneratedInitialApiKey}

                        Use the Agent API Key above when installing ADGateKeeper Agent on Windows endpoints.
                        You may delete this file after saving the key in your password vault.
                        """;
                    await File.WriteAllTextAsync(keyNotePath, note);
                }
                catch
                {
                    // Non-fatal
                }
            }
        }

        // Structured JSON errors for API calls so the dashboard always displays clear messages
        app.Use(async (ctx, next) =>
        {
            try
            {
                await next();
            }
            catch (Exception ex) when (ctx.Request.Path.StartsWithSegments("/api") && !ctx.Response.HasStarted)
            {
                var log = ctx.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("ADGateKeeper.ApiError");
                log.LogError(ex, "Unhandled API error on {Method} {Path}", ctx.Request.Method, ctx.Request.Path);
                ctx.Response.StatusCode = StatusCodes.Status500InternalServerError;
                await ctx.Response.WriteAsJsonAsync(new { error = ex.Message });
            }
        });

        // Static Admin Dashboard SPA (disable stale browser caching across upgrades)
        app.UseDefaultFiles();
        app.UseStaticFiles(new StaticFileOptions
        {
            OnPrepareResponse = ctx =>
            {
                ctx.Context.Response.Headers.CacheControl = "no-cache, no-store, must-revalidate";
                ctx.Context.Response.Headers.Pragma = "no-cache";
                ctx.Context.Response.Headers.Expires = "0";
            }
        });

        var serverStartedAtUtc = DateTime.UtcNow;

        // Public organization branding endpoint (used by Web Login, Dashboard, ServerTray, and Endpoint Agents)
        app.MapGet("/api/v1/branding", async (GateKeeperDbContext db, CancellationToken ct) =>
        {
            var s = await db.Settings.AsNoTracking().FirstOrDefaultAsync(x => x.Id == 1, ct) ?? new ServerSettingsEntity();
            return Results.Ok(new BrandingDto
            {
                OrganizationName = string.IsNullOrWhiteSpace(s.OrganizationName) ? "ADGateKeeper" : s.OrganizationName,
                ServerDisplayName = string.IsNullOrWhiteSpace(s.ServerDisplayName) ? "ADGateKeeper Central Server" : s.ServerDisplayName,
                LogoPreset = string.IsNullOrWhiteSpace(s.BrandLogoPreset) ? "shield" : s.BrandLogoPreset,
                LogoDataUrl = s.BrandLogoDataUrl ?? string.Empty,
                LogoVersion = string.IsNullOrWhiteSpace(s.BrandLogoVersion) ? "default" : s.BrandLogoVersion
            });
        });

        // Public health endpoint
        app.MapGet("/health", async (GateKeeperDbContext db, CancellationToken ct) =>
        {
            var canConnect = await db.Database.CanConnectAsync(ct);
            return Results.Ok(new
            {
                status = canConnect ? "healthy" : "degraded",
                service = "ADGateKeeper.Server",
                version = ProductVersion.Current,
                timeUtc = DateTime.UtcNow
            });
        });

        // Loopback-only detailed status endpoint for the local ADGateKeeper Server Tray Desktop Widget
        app.MapGet("/health/details", async (GateKeeperDbContext db, HttpContext ctx, CancellationToken ct) =>
        {
            var remoteIp = ctx.Connection.RemoteIpAddress;
            if (remoteIp is null || !IPAddress.IsLoopback(remoteIp))
                return Results.StatusCode(StatusCodes.Status403Forbidden);

            var now = DateTime.UtcNow;
            var settings = await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Id == 1, ct) ?? new ServerSettingsEntity();
            var offlineCutoff = now.AddSeconds(-Math.Clamp(settings.AgentOfflineTimeoutSeconds, 15, 300));
            var liveStatuses = new[] { SessionStatus.Active, SessionStatus.Locked, SessionStatus.Disconnected, SessionStatus.PendingLogoff };

            var activeCount = await db.Sessions.CountAsync(s => liveStatuses.Contains(s.Status), ct);
            var agents = await db.Agents.AsNoTracking().ToListAsync(ct);
            var onlineAgents = agents.Count(a => a.IsOnline && a.LastSeenUtc >= offlineCutoff);
            var blocked24h = await db.AuditLogs.CountAsync(a => a.TimestampUtc >= now.AddHours(-24) && a.EventType == AuditEventType.LoginBlocked, ct);

            return Results.Ok(new ServerLocalStatusDto
            {
                Status = "healthy",
                ServerName = settings.ServerDisplayName,
                Version = ProductVersion.Current,
                EnforcementMode = settings.EnforcementMode,
                DefaultMaxSessions = settings.DefaultMaxConcurrentSessions,
                ActiveSessionsCount = activeCount,
                OnlineAgentsCount = onlineAgents,
                OfflineAgentsCount = Math.Max(0, agents.Count - onlineAgents),
                BlockedLast24h = blocked24h,
                DatabasePath = dbPath,
                OrganizationName = string.IsNullOrWhiteSpace(settings.OrganizationName) ? "ADGateKeeper" : settings.OrganizationName,
                BrandLogoVersion = string.IsNullOrWhiteSpace(settings.BrandLogoVersion) ? "default" : settings.BrandLogoVersion,
                StartedAtUtc = serverStartedAtUtc,
                TimeUtc = now
            });
        });

        app.MapAgentEndpoints();
        app.MapAdminEndpoints();

        // SPA fallback for client routes
        app.MapFallbackToFile("index.html");

        return (app, bootstrap);
    }
}
