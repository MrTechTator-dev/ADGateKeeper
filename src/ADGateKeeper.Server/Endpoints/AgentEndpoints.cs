using System.Text.Json;
using System.Text.Json.Serialization;
using ADGateKeeper.Server.Data;
using ADGateKeeper.Server.Services;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Contracts;
using Microsoft.EntityFrameworkCore;

namespace ADGateKeeper.Server.Endpoints;

public static class AgentEndpoints
{
    private static readonly JsonSerializerOptions SseJsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public static void MapAgentEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api/v1").RequireAgentApiKey();

        api.MapGet("/agent/ping", async (GateKeeperDbContext db, CancellationToken ct) =>
        {
            var settings = await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Id == 1, ct)
                           ?? new ServerSettingsEntity();
            return Results.Ok(new AgentPingResponse
            {
                Ok = true,
                ServerName = settings.ServerDisplayName,
                ServerVersion = ProductVersion.Current,
                ServerTimeUtc = DateTime.UtcNow,
                EnforcementMode = settings.EnforcementMode,
                DefaultMaxSessions = settings.DefaultMaxConcurrentSessions,
                OrganizationName = string.IsNullOrWhiteSpace(settings.OrganizationName) ? "ADGateKeeper" : settings.OrganizationName,
                BrandLogoVersion = string.IsNullOrWhiteSpace(settings.BrandLogoVersion) ? "default" : settings.BrandLogoVersion
            });
        });

        api.MapPost("/sessions/check-in", async (CheckInRequest req, SessionEnforcementService svc, HttpContext ctx, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrWhiteSpace(req.MachineName))
                return Results.BadRequest(new { error = "Username and MachineName are required." });

            if (string.IsNullOrWhiteSpace(req.IpAddress))
                req.IpAddress = ctx.Connection.RemoteIpAddress?.ToString() ?? string.Empty;

            var resp = await svc.CheckInAsync(req, ct);
            return Results.Ok(resp);
        });

        api.MapPost("/sessions/heartbeat", async (HeartbeatRequest req, SessionEnforcementService svc, HttpContext ctx, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.IpAddress))
                req.IpAddress = ctx.Connection.RemoteIpAddress?.ToString() ?? string.Empty;

            var resp = await svc.HeartbeatAsync(req, ct);
            return Results.Ok(resp);
        });

        api.MapPost("/sessions/check-out", async (CheckOutRequest req, SessionEnforcementService svc, CancellationToken ct) =>
        {
            var ok = await svc.CheckOutAsync(req, ct);
            return Results.Ok(new { ok });
        });

        api.MapPost("/sessions/self-disconnect", async (SelfDisconnectRequest req, SessionEnforcementService svc, CancellationToken ct) =>
        {
            var resp = await svc.SelfDisconnectAsync(req, ct);
            return resp.Success ? Results.Ok(resp) : Results.BadRequest(resp);
        });

        api.MapPost("/agent/shutdown", async (MachineShutdownRequest req, SessionEnforcementService svc, CancellationToken ct) =>
        {
            var closed = await svc.HandleMachineShutdownAsync(req, ct);
            return Results.Ok(new { closed });
        });

        api.MapPost("/agent/watchdog-sync", async (WatchdogSyncRequest req, SessionEnforcementService svc, HttpContext ctx, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.IpAddress))
                req.IpAddress = ctx.Connection.RemoteIpAddress?.ToString() ?? string.Empty;

            var resp = await svc.HandleWatchdogSyncAsync(req, ct);
            return Results.Ok(resp);
        });

        api.MapPost("/agent/commands/ack", async (CommandAckRequest req, SessionEnforcementService svc, CancellationToken ct) =>
        {
            var ok = await svc.AcknowledgeCommandAsync(req, ct);
            return Results.Ok(new { ok });
        });

        // Server-Sent Events push channel for instant remote commands & disconnect detection
        api.MapGet("/agent/events", async (string machineName, RealtimeEventBus bus, SessionEnforcementService svc, HttpContext ctx) =>
        {
            if (string.IsNullOrWhiteSpace(machineName))
            {
                ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                return;
            }

            ctx.Response.Headers.ContentType = "text/event-stream";
            ctx.Response.Headers.CacheControl = "no-cache";
            ctx.Response.Headers["X-Accel-Buffering"] = "no";

            var (subId, reader) = bus.SubscribeAgent(machineName);
            var networkError = false;
            try
            {
                await ctx.Response.WriteAsync(": connected\n\n", ctx.RequestAborted);
                await ctx.Response.Body.FlushAsync(ctx.RequestAborted);

                while (!ctx.RequestAborted.IsCancellationRequested)
                {
                    using var keepaliveCts = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted);
                    keepaliveCts.CancelAfter(TimeSpan.FromSeconds(10));
                    try
                    {
                        if (await reader.WaitToReadAsync(keepaliveCts.Token))
                        {
                            while (reader.TryRead(out var cmd))
                            {
                                var json = JsonSerializer.Serialize(cmd, SseJsonOptions);
                                await ctx.Response.WriteAsync($"event: command\ndata: {json}\n\n", ctx.RequestAborted);
                                await ctx.Response.Body.FlushAsync(ctx.RequestAborted);
                            }
                        }
                    }
                    catch (OperationCanceledException) when (!ctx.RequestAborted.IsCancellationRequested)
                    {
                        using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted);
                        writeCts.CancelAfter(TimeSpan.FromSeconds(5));
                        await ctx.Response.WriteAsync(": keepalive\n\n", writeCts.Token);
                        await ctx.Response.Body.FlushAsync(writeCts.Token);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Request aborted or write timed out on dead network link
                networkError = !ctx.RequestAborted.IsCancellationRequested;
            }
            catch
            {
                networkError = true;
            }
            finally
            {
                bus.UnsubscribeAgent(machineName, subId);
                try
                {
                    await svc.HandleAgentStreamDroppedAsync(machineName, networkError, CancellationToken.None);
                }
                catch { }
            }
        });
    }
}
