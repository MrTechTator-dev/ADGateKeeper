using ADGateKeeper.Server.Data;
using Microsoft.EntityFrameworkCore;

namespace ADGateKeeper.Server.Services;

public sealed class StaleSessionReaperWorker : BackgroundService
{
    private readonly SessionEnforcementService _enforcement;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<StaleSessionReaperWorker> _logger;
    private DateTime _lastAuditPruneUtc = DateTime.MinValue;

    public StaleSessionReaperWorker(
        SessionEnforcementService enforcement,
        IServiceScopeFactory scopeFactory,
        ILogger<StaleSessionReaperWorker> logger)
    {
        _enforcement = enforcement;
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await _enforcement.ExpireStaleSessionsAsync(stoppingToken);

                if (DateTime.UtcNow - _lastAuditPruneUtc > TimeSpan.FromHours(1))
                {
                    await PruneOldAuditLogsAsync(stoppingToken);
                    _lastAuditPruneUtc = DateTime.UtcNow;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in StaleSessionReaperWorker loop.");
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task PruneOldAuditLogsAsync(CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
        var settings = await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Id == 1, ct);
        var retentionDays = Math.Max(7, settings?.AuditRetentionDays ?? 90);
        var cutoff = DateTime.UtcNow.AddDays(-retentionDays);

        var oldEntries = await db.AuditLogs
            .Where(a => a.TimestampUtc < cutoff)
            .OrderBy(a => a.Id)
            .Take(500)
            .ToListAsync(ct);
        if (oldEntries.Count > 0)
        {
            db.AuditLogs.RemoveRange(oldEntries);
            await db.SaveChangesAsync(ct);
        }
    }
}
