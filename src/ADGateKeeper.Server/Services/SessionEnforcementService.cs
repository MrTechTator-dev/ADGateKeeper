using System.Collections.Concurrent;
using System.Text.Json;
using ADGateKeeper.Server.Data;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Contracts;
using ADGateKeeper.Shared.Security;
using Microsoft.EntityFrameworkCore;

namespace ADGateKeeper.Server.Services;

public sealed class SessionEnforcementService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly RealtimeEventBus _eventBus;
    private readonly ILogger<SessionEnforcementService> _logger;

    // Per-user lock prevents race conditions when the same user logs into two PCs simultaneously
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> UserLocks = new(StringComparer.OrdinalIgnoreCase);

    public SessionEnforcementService(
        IServiceScopeFactory scopeFactory,
        RealtimeEventBus eventBus,
        ILogger<SessionEnforcementService> logger)
    {
        _scopeFactory = scopeFactory;
        _eventBus = eventBus;
        _logger = logger;
    }

    public async Task<CheckInResponse> CheckInAsync(CheckInRequest req, CancellationToken ct = default)
    {
        var normUser = IdentityNormalizer.NormalizeUsername(req.Username);
        var normMachine = IdentityNormalizer.NormalizeMachine(req.MachineName);
        if (string.IsNullOrWhiteSpace(normUser))
            throw new ArgumentException("Username is required.", nameof(req));
        if (string.IsNullOrWhiteSpace(normMachine))
            throw new ArgumentException("MachineName is required.", nameof(req));

        var userLock = UserLocks.GetOrAdd(normUser, _ => new SemaphoreSlim(1, 1));
        await userLock.WaitAsync(ct);
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
            var now = DateTime.UtcNow;

            var settings = await GetSettingsAsync(db, ct);
            var rules = await db.PolicyRules.AsNoTracking().ToListAsync(ct);

            // Register/update agent inventory (skip if pure simulation)
            var agentStateChanged = false;
            if (!req.IsSimulation)
            {
                agentStateChanged = await UpsertAgentNodeAsync(db, normMachine, req.IpAddress, req.OsVersion, req.AgentVersion, req.ServiceHealthy, now, ct);
            }

            // Expire stale sessions for this user first so crashed PCs never block valid logins
            var staleCutoff = now.AddSeconds(-Math.Max(30, settings.StaleSessionTimeoutSeconds));
            var liveStatuses = new[] { SessionStatus.Active, SessionStatus.Locked, SessionStatus.Disconnected, SessionStatus.PendingLogoff };

            var userLiveSessions = await db.Sessions
                .Where(s => s.NormalizedUsername == normUser && liveStatuses.Contains(s.Status))
                .ToListAsync(ct);

            foreach (var stale in userLiveSessions.Where(s => s.LastHeartbeatAtUtc < staleCutoff))
            {
                stale.Status = SessionStatus.Expired;
                stale.SignedOutAtUtc = now;
                stale.TerminationReason = "Heartbeat timeout (expired on check-in)";
                db.AuditLogs.Add(new AuditLogEntry
                {
                    TimestampUtc = now,
                    EventType = AuditEventType.SessionExpired,
                    Severity = AuditSeverity.Warning,
                    Username = stale.Username,
                    MachineName = stale.MachineName,
                    IpAddress = stale.IpAddress,
                    Actor = "System",
                    Details = $"Stale session on {stale.MachineName} expired after {settings.StaleSessionTimeoutSeconds}s without heartbeat."
                });
            }

            var currentActive = userLiveSessions
                .Where(s => s.Status is SessionStatus.Active or SessionStatus.Locked or SessionStatus.Disconnected)
                .ToList();

            var policy = PolicyEvaluator.Evaluate(settings, rules, normUser, req.Groups ?? new List<string>(), normMachine);

            // Check if this exact machine + Windows session is already checked in (idempotent re-check / agent restart)
            var existingSameSession = currentActive.FirstOrDefault(s =>
                s.MachineName.Equals(normMachine, StringComparison.OrdinalIgnoreCase) &&
                s.WindowsSessionId == req.WindowsSessionId);

            if (existingSameSession is not null)
            {
                existingSameSession.LastHeartbeatAtUtc = now;
                existingSameSession.Status = SessionStatus.Active;
                existingSameSession.IpAddress = string.IsNullOrWhiteSpace(req.IpAddress) ? existingSameSession.IpAddress : req.IpAddress;
                existingSameSession.OsVersion = string.IsNullOrWhiteSpace(req.OsVersion) ? existingSameSession.OsVersion : req.OsVersion;
                existingSameSession.AgentVersion = req.AgentVersion;
                existingSameSession.MatchedPolicyName = policy.PolicyName;
                await db.SaveChangesAsync(ct);

                _eventBus.PublishDashboardEvent("session_updated", ToSummary(existingSameSession));

                return BuildResponse(
                    CheckInDecision.Allow,
                    existingSameSession.Id,
                    policy,
                    settings,
                    currentActive.Where(s => s.Id != existingSameSession.Id).Select(ToSummary).ToList(),
                    currentActive.Count,
                    "Existing active session refreshed.");
            }

            // Count concurrent sessions that count toward policy limit
            var countedSessions = currentActive.Where(s =>
                s.Status == SessionStatus.Active ||
                (s.Status == SessionStatus.Locked && policy.CountLockedSessions) ||
                (s.Status == SessionStatus.Disconnected && policy.CountDisconnectedSessions)
            ).ToList();

            var exceedsLimit = !policy.IsExempt &&
                               policy.EnforcementMode != EnforcementMode.Disabled &&
                               countedSessions.Count >= policy.MaxConcurrentSessions;

            if (!exceedsLimit)
            {
                Guid? newSessionId = null;
                if (!req.IsSimulation)
                {
                    var session = new UserSession
                    {
                        Id = Guid.NewGuid(),
                        Username = req.Username.Trim(),
                        NormalizedUsername = normUser,
                        DisplayName = string.IsNullOrWhiteSpace(req.DisplayName) ? req.Username.Trim() : req.DisplayName.Trim(),
                        UserSid = req.UserSid ?? string.Empty,
                        MachineName = normMachine,
                        IpAddress = req.IpAddress ?? string.Empty,
                        OsVersion = req.OsVersion ?? string.Empty,
                        WindowsSessionId = req.WindowsSessionId,
                        SessionType = req.SessionType,
                        Status = SessionStatus.Active,
                        AgentVersion = req.AgentVersion ?? ProductVersion.Current,
                        MatchedPolicyName = policy.PolicyName,
                        LoggedInAtUtc = now,
                        LastHeartbeatAtUtc = now
                    };
                    db.Sessions.Add(session);
                    newSessionId = session.Id;

                    db.AuditLogs.Add(new AuditLogEntry
                    {
                        TimestampUtc = now,
                        EventType = AuditEventType.LoginAllowed,
                        Severity = AuditSeverity.Info,
                        Username = session.Username,
                        MachineName = normMachine,
                        IpAddress = session.IpAddress,
                        Actor = "Agent",
                        Details = policy.IsExempt
                            ? $"Login allowed (exempt via policy '{policy.PolicyName}')."
                            : $"Login allowed ({countedSessions.Count + 1}/{policy.MaxConcurrentSessions}) via policy '{policy.PolicyName}'."
                    });

                    await db.SaveChangesAsync(ct);
                    _eventBus.PublishDashboardEvent("session_checkin", ToSummary(session));
                    if (agentStateChanged)
                        _eventBus.PublishDashboardEvent("agent_updated", new { machineName = normMachine, isOnline = true, connectionState = "Online" });
                }
                else
                {
                    await db.SaveChangesAsync(ct);
                }

                return BuildResponse(
                    CheckInDecision.Allow,
                    newSessionId,
                    policy,
                    settings,
                    countedSessions.Select(ToSummary).ToList(),
                    countedSessions.Count + 1,
                    policy.IsExempt
                        ? $"Allowed: exempt by policy '{policy.PolicyName}'."
                        : $"Allowed ({countedSessions.Count + 1} of {policy.MaxConcurrentSessions}).");
            }

            // Limit exceeded! Check Enforce vs WarnOnly
            var isWarnOnly = policy.EnforcementMode == EnforcementMode.WarnOnly;
            var decision = isWarnOnly ? CheckInDecision.WarnOnly : CheckInDecision.Deny;
            Guid? warnSessionId = null;

            if (!req.IsSimulation)
            {
                if (isWarnOnly)
                {
                    var warnSession = new UserSession
                    {
                        Id = Guid.NewGuid(),
                        Username = req.Username.Trim(),
                        NormalizedUsername = normUser,
                        DisplayName = string.IsNullOrWhiteSpace(req.DisplayName) ? req.Username.Trim() : req.DisplayName.Trim(),
                        UserSid = req.UserSid ?? string.Empty,
                        MachineName = normMachine,
                        IpAddress = req.IpAddress ?? string.Empty,
                        OsVersion = req.OsVersion ?? string.Empty,
                        WindowsSessionId = req.WindowsSessionId,
                        SessionType = req.SessionType,
                        Status = SessionStatus.Active,
                        AgentVersion = req.AgentVersion ?? ProductVersion.Current,
                        MatchedPolicyName = policy.PolicyName + " (WarnOnly)",
                        LoggedInAtUtc = now,
                        LastHeartbeatAtUtc = now
                    };
                    db.Sessions.Add(warnSession);
                    warnSessionId = warnSession.Id;
                }

                var otherMachines = string.Join(", ", countedSessions.Select(s => s.MachineName).Distinct());
                db.AuditLogs.Add(new AuditLogEntry
                {
                    TimestampUtc = now,
                    EventType = isWarnOnly ? AuditEventType.LoginWarned : AuditEventType.LoginBlocked,
                    Severity = isWarnOnly ? AuditSeverity.Warning : AuditSeverity.Critical,
                    Username = req.Username.Trim(),
                    MachineName = normMachine,
                    IpAddress = req.IpAddress ?? string.Empty,
                    Actor = "EnforcementEngine",
                    Details = $"{(isWarnOnly ? "WARNED" : "BLOCKED")} login on {normMachine}: active limit ({countedSessions.Count}/{policy.MaxConcurrentSessions}) reached under '{policy.PolicyName}'. Active on: {otherMachines}."
                });

                await db.SaveChangesAsync(ct);

                _eventBus.PublishDashboardEvent(isWarnOnly ? "session_warned" : "session_blocked", new
                {
                    username = req.Username.Trim(),
                    machineName = normMachine,
                    ipAddress = req.IpAddress,
                    policy = policy.PolicyName,
                    activeCount = countedSessions.Count,
                    limit = policy.MaxConcurrentSessions,
                    otherMachines
                });

                _logger.LogWarning(
                    "{Action} concurrent login for {User} on {Machine} ({Count}/{Limit} via {Policy}). Existing: {Others}",
                    isWarnOnly ? "WARNED" : "BLOCKED", req.Username, normMachine, countedSessions.Count, policy.MaxConcurrentSessions, policy.PolicyName, otherMachines);
            }
            else
            {
                await db.SaveChangesAsync(ct);
            }

            return BuildResponse(
                decision,
                warnSessionId,
                policy,
                settings,
                countedSessions.Select(ToSummary).ToList(),
                countedSessions.Count,
                $"Concurrent session limit ({policy.MaxConcurrentSessions}) reached under policy '{policy.PolicyName}'.");
        }
        finally
        {
            userLock.Release();
        }
    }

    public async Task<HeartbeatResponse> HeartbeatAsync(HeartbeatRequest req, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
        var now = DateTime.UtcNow;
        var normMachine = IdentityNormalizer.NormalizeMachine(req.MachineName);
        var normUser = IdentityNormalizer.NormalizeUsername(req.Username);

        var settings = await GetSettingsAsync(db, ct);

        var agentStateChanged = false;
        if (!string.IsNullOrEmpty(normMachine))
        {
            agentStateChanged = await UpsertAgentNodeAsync(db, normMachine, req.IpAddress, req.OsVersion, req.AgentVersion, req.ServiceHealthy, now, ct);
        }

        UserSession? session = null;
        if (req.SessionId.HasValue)
        {
            session = await db.Sessions.FirstOrDefaultAsync(s => s.Id == req.SessionId.Value, ct);
        }
        if (session is null && !string.IsNullOrEmpty(normUser) && !string.IsNullOrEmpty(normMachine))
        {
            session = await db.Sessions
                .Where(s => s.NormalizedUsername == normUser &&
                            s.MachineName == normMachine &&
                            s.WindowsSessionId == req.WindowsSessionId &&
                            (s.Status == SessionStatus.Active || s.Status == SessionStatus.Locked || s.Status == SessionStatus.Disconnected || s.Status == SessionStatus.PendingLogoff))
                .OrderByDescending(s => s.LoggedInAtUtc)
                .FirstOrDefaultAsync(ct);
        }

        var response = new HeartbeatResponse
        {
            HeartbeatIntervalSeconds = Math.Max(10, settings.HeartbeatIntervalSeconds),
            EnforcementMode = settings.EnforcementMode,
            OrganizationName = string.IsNullOrWhiteSpace(settings.OrganizationName) ? "ADGateKeeper" : settings.OrganizationName,
            BrandLogoVersion = string.IsNullOrWhiteSpace(settings.BrandLogoVersion) ? "default" : settings.BrandLogoVersion
        };

        if (session is null)
        {
            response.SessionValid = false;
        }
        else if (session.Status is SessionStatus.PendingLogoff or SessionStatus.Revoked)
        {
            session.LastHeartbeatAtUtc = now;
            response.SessionValid = false;
            response.ShouldLogoff = true;
            response.LogoffReason = string.IsNullOrWhiteSpace(session.TerminationReason)
                ? "Session terminated by administrator."
                : session.TerminationReason;
            response.LogoffGraceSeconds = 10;
        }
        else if (session.Status is SessionStatus.SignedOut or SessionStatus.Expired)
        {
            response.SessionValid = false;
        }
        else
        {
            var previousStatus = session.Status;
            session.LastHeartbeatAtUtc = now;
            if (req.SessionStatus is SessionStatus.Active or SessionStatus.Locked or SessionStatus.Disconnected)
            {
                session.Status = req.SessionStatus;
            }
            if (!string.IsNullOrWhiteSpace(req.IpAddress))
                session.IpAddress = req.IpAddress;

            if (previousStatus != session.Status)
            {
                db.AuditLogs.Add(new AuditLogEntry
                {
                    TimestampUtc = now,
                    EventType = AuditEventType.SessionStateChanged,
                    Severity = AuditSeverity.Info,
                    Username = session.Username,
                    MachineName = session.MachineName,
                    IpAddress = session.IpAddress,
                    Actor = "Agent",
                    Details = $"Session state changed from {previousStatus} to {session.Status}."
                });
                _eventBus.PublishDashboardEvent("session_updated", ToSummary(session));
            }
            response.SessionValid = true;
        }

        // Deliver pending commands targeting this machine / session
        if (!string.IsNullOrEmpty(normMachine))
        {
            var pending = await db.Commands
                .Where(c => c.MachineName == normMachine &&
                            c.Status == AgentCommandStatus.Pending &&
                            (c.TargetSessionId == null || (session != null && c.TargetSessionId == session.Id)))
                .OrderBy(c => c.CreatedAtUtc)
                .ToListAsync(ct);

            foreach (var cmd in pending)
            {
                cmd.Status = AgentCommandStatus.Delivered;
                cmd.DeliveredAtUtc = now;
                response.PendingCommands.Add(ToCommandDto(cmd));
                if (cmd.CommandType == AgentCommandType.ForceLogoff)
                {
                    var (parsedReason, parsedGrace) = ParseForceLogoffPayload(cmd.Payload, response.LogoffReason, response.LogoffGraceSeconds);
                    response.ShouldLogoff = true;
                    response.LogoffReason = parsedReason;
                    response.LogoffGraceSeconds = parsedGrace;
                }
            }
        }

        await db.SaveChangesAsync(ct);
        if (agentStateChanged)
            _eventBus.PublishDashboardEvent("agent_updated", new { machineName = normMachine, isOnline = true, connectionState = "Online" });
        return response;
    }

    public async Task<bool> CheckOutAsync(CheckOutRequest req, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
        var now = DateTime.UtcNow;
        var normMachine = IdentityNormalizer.NormalizeMachine(req.MachineName);
        var normUser = IdentityNormalizer.NormalizeUsername(req.Username);

        UserSession? session = null;
        if (req.SessionId.HasValue)
        {
            session = await db.Sessions.FirstOrDefaultAsync(s => s.Id == req.SessionId.Value, ct);
        }
        if (session is null && !string.IsNullOrEmpty(normUser) && !string.IsNullOrEmpty(normMachine))
        {
            session = await db.Sessions
                .Where(s => s.NormalizedUsername == normUser &&
                            s.MachineName == normMachine &&
                            s.WindowsSessionId == req.WindowsSessionId &&
                            (s.Status == SessionStatus.Active || s.Status == SessionStatus.Locked || s.Status == SessionStatus.Disconnected || s.Status == SessionStatus.PendingLogoff))
                .OrderByDescending(s => s.LoggedInAtUtc)
                .FirstOrDefaultAsync(ct);
        }

        if (session is null)
            return false;

        if (session.Status is SessionStatus.SignedOut or SessionStatus.Expired)
            return true;

        var wasPendingForce = session.Status == SessionStatus.PendingLogoff;
        session.Status = wasPendingForce ? SessionStatus.Revoked : SessionStatus.SignedOut;
        session.SignedOutAtUtc = now;
        session.LastHeartbeatAtUtc = now;
        if (!string.IsNullOrWhiteSpace(req.Reason))
            session.TerminationReason = req.Reason;

        db.AuditLogs.Add(new AuditLogEntry
        {
            TimestampUtc = now,
            EventType = wasPendingForce ? AuditEventType.ForceLogoffExecuted : AuditEventType.SessionEnded,
            Severity = AuditSeverity.Info,
            Username = session.Username,
            MachineName = session.MachineName,
            IpAddress = session.IpAddress,
            Actor = "Agent",
            Details = $"Session closed on {session.MachineName}: {session.TerminationReason}"
        });

        await db.SaveChangesAsync(ct);
        _eventBus.PublishDashboardEvent("session_checkout", ToSummary(session));
        return true;
    }

    public async Task<SelfDisconnectResponse> SelfDisconnectAsync(SelfDisconnectRequest req, CancellationToken ct = default)
    {
        var normUser = IdentityNormalizer.NormalizeUsername(req.Username);
        var normMachine = IdentityNormalizer.NormalizeMachine(req.RequestingMachineName);
        if (string.IsNullOrWhiteSpace(normUser))
            return new SelfDisconnectResponse { Success = false, Message = "Username is required." };

        var userLock = UserLocks.GetOrAdd(normUser, _ => new SemaphoreSlim(1, 1));
        await userLock.WaitAsync(ct);
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
            var now = DateTime.UtcNow;

            var settings = await GetSettingsAsync(db, ct);
            var rules = await db.PolicyRules.AsNoTracking().ToListAsync(ct);
            var policy = PolicyEvaluator.Evaluate(settings, rules, normUser, req.Groups ?? new List<string>(), normMachine);

            if (!policy.AllowSelfDisconnect)
            {
                return new SelfDisconnectResponse
                {
                    Success = false,
                    Message = "Organization policy does not permit self-disconnecting other workstation sessions."
                };
            }

            var liveStatuses = new[] { SessionStatus.Active, SessionStatus.Locked, SessionStatus.Disconnected };
            var query = db.Sessions.Where(s => s.NormalizedUsername == normUser && liveStatuses.Contains(s.Status));
            if (req.TargetSessionIds.Count > 0)
            {
                query = query.Where(s => req.TargetSessionIds.Contains(s.Id));
            }

            var targets = await query.ToListAsync(ct);
            if (targets.Count == 0)
            {
                return new SelfDisconnectResponse { Success = true, RevokedCount = 0, Message = "No active remote sessions found." };
            }

            foreach (var session in targets)
            {
                session.Status = SessionStatus.Revoked;
                session.SignedOutAtUtc = now;
                session.TerminationReason = $"User initiated self-disconnect from {normMachine}";

                var cmd = new AgentCommand
                {
                    Id = Guid.NewGuid(),
                    MachineName = session.MachineName,
                    TargetSessionId = session.Id,
                    TargetWindowsSessionId = session.WindowsSessionId,
                    CommandType = AgentCommandType.ForceLogoff,
                    Status = AgentCommandStatus.Pending,
                    Payload = JsonSerializer.Serialize(new
                    {
                        reason = $"You signed in on {normMachine} and chose to close this session.",
                        graceSeconds = 8
                    }),
                    IssuedBy = req.Username,
                    CreatedAtUtc = now
                };
                db.Commands.Add(cmd);

                db.AuditLogs.Add(new AuditLogEntry
                {
                    TimestampUtc = now,
                    EventType = AuditEventType.SelfDisconnectUsed,
                    Severity = AuditSeverity.Warning,
                    Username = session.Username,
                    MachineName = session.MachineName,
                    IpAddress = session.IpAddress,
                    Actor = req.Username,
                    Details = $"User disconnected session on {session.MachineName} to sign in on {normMachine}."
                });

                _eventBus.PushCommandToAgent(session.MachineName, ToCommandDto(cmd));
            }

            await db.SaveChangesAsync(ct);
            _eventBus.PublishDashboardEvent("session_checkout", new { username = req.Username, count = targets.Count });

            return new SelfDisconnectResponse
            {
                Success = true,
                RevokedCount = targets.Count,
                Message = $"Sent remote sign-out to {targets.Count} workstation(s)."
            };
        }
        finally
        {
            userLock.Release();
        }
    }

    public async Task<bool> ForceLogoffSessionAsync(Guid sessionId, string reason, int graceSeconds, string adminActor, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
        var now = DateTime.UtcNow;

        var session = await db.Sessions.FirstOrDefaultAsync(s => s.Id == sessionId, ct);
        if (session is null) return false;

        session.Status = SessionStatus.PendingLogoff;
        session.TerminationReason = string.IsNullOrWhiteSpace(reason) ? "Force sign-out initiated by IT Administrator" : reason;

        var cmd = new AgentCommand
        {
            Id = Guid.NewGuid(),
            MachineName = session.MachineName,
            TargetSessionId = session.Id,
            TargetWindowsSessionId = session.WindowsSessionId,
            CommandType = AgentCommandType.ForceLogoff,
            Status = AgentCommandStatus.Pending,
            Payload = JsonSerializer.Serialize(new { reason = session.TerminationReason, graceSeconds = Math.Clamp(graceSeconds, 0, 120) }),
            IssuedBy = adminActor,
            CreatedAtUtc = now
        };
        db.Commands.Add(cmd);

        db.AuditLogs.Add(new AuditLogEntry
        {
            TimestampUtc = now,
            EventType = AuditEventType.ForceLogoffRequested,
            Severity = AuditSeverity.Warning,
            Username = session.Username,
            MachineName = session.MachineName,
            IpAddress = session.IpAddress,
            Actor = adminActor,
            Details = $"Admin '{adminActor}' requested force sign-out for {session.Username} on {session.MachineName}: {session.TerminationReason}"
        });

        await db.SaveChangesAsync(ct);

        _eventBus.PushCommandToAgent(session.MachineName, ToCommandDto(cmd));
        _eventBus.PublishDashboardEvent("session_updated", ToSummary(session));
        return true;
    }

    public async Task<bool> ForceClearSessionAsync(Guid sessionId, string adminActor, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
        var now = DateTime.UtcNow;

        var session = await db.Sessions.FirstOrDefaultAsync(s => s.Id == sessionId, ct);
        if (session is null) return false;

        session.Status = SessionStatus.Revoked;
        session.SignedOutAtUtc = now;
        session.TerminationReason = $"Administratively cleared by {adminActor}";

        db.AuditLogs.Add(new AuditLogEntry
        {
            TimestampUtc = now,
            EventType = AuditEventType.ForceLogoffExecuted,
            Severity = AuditSeverity.Warning,
            Username = session.Username,
            MachineName = session.MachineName,
            IpAddress = session.IpAddress,
            Actor = adminActor,
            Details = $"Session manually cleared by '{adminActor}' to release concurrency slot."
        });

        await db.SaveChangesAsync(ct);
        _eventBus.PublishDashboardEvent("session_checkout", ToSummary(session));
        return true;
    }

    public async Task<int> HandleMachineShutdownAsync(MachineShutdownRequest req, CancellationToken ct = default)
    {
        var normMachine = IdentityNormalizer.NormalizeMachine(req.MachineName);
        if (string.IsNullOrWhiteSpace(normMachine)) return 0;

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
        var now = DateTime.UtcNow;
        var liveStatuses = new[] { SessionStatus.Active, SessionStatus.Locked, SessionStatus.Disconnected, SessionStatus.PendingLogoff };

        var sessions = await db.Sessions
            .Where(s => s.MachineName == normMachine && liveStatuses.Contains(s.Status))
            .ToListAsync(ct);

        foreach (var s in sessions)
        {
            s.Status = SessionStatus.SignedOut;
            s.SignedOutAtUtc = now;
            s.TerminationReason = string.IsNullOrWhiteSpace(req.Reason) ? "Workstation shut down" : req.Reason;
        }

        var node = await db.Agents.FirstOrDefaultAsync(a => a.MachineName == normMachine, ct);
        if (node is not null)
        {
            node.IsOnline = false;
            node.ConnectionState = "Offline";
            node.DisconnectedAtUtc = now;
            node.ServiceHealthy = false;
        }

        if (sessions.Count > 0 || node is not null)
        {
            if (sessions.Count > 0)
            {
                db.AuditLogs.Add(new AuditLogEntry
                {
                    TimestampUtc = now,
                    EventType = AuditEventType.MachineShutdown,
                    Severity = AuditSeverity.Info,
                    Username = string.Join(", ", sessions.Select(s => s.Username).Distinct()),
                    MachineName = normMachine,
                    Actor = "AgentService",
                    Details = $"Workstation {normMachine} shut down; closed {sessions.Count} active session(s)."
                });
            }
            await db.SaveChangesAsync(ct);
            _eventBus.PublishDashboardEvent("session_checkout", new { machineName = normMachine, count = sessions.Count });
            _eventBus.PublishDashboardEvent("agent_updated", new { machineName = normMachine, isOnline = false, connectionState = "Offline" });
        }

        return sessions.Count;
    }

    public async Task HandleAgentStreamDroppedAsync(string machineName, bool dueToNetworkError, CancellationToken ct = default)
    {
        var normMachine = IdentityNormalizer.NormalizeMachine(machineName);
        if (string.IsNullOrWhiteSpace(normMachine)) return;
        if (_eventBus.IsAgentStreamConnected(normMachine)) return;

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
        var node = await db.Agents.FirstOrDefaultAsync(a => a.MachineName == normMachine, ct);
        if (node is null || !node.IsOnline) return;

        var now = DateTime.UtcNow;
        // Only mark immediately if it failed due to network error or hasn't reported in the last 12s
        if (dueToNetworkError || (now - node.LastSeenUtc).TotalSeconds >= 12)
        {
            node.IsOnline = false;
            node.ConnectionState = "Network Disconnected";
            node.DisconnectedAtUtc = now;
            node.ServiceHealthy = false;
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = now,
                EventType = AuditEventType.AgentDisconnected,
                Severity = AuditSeverity.Warning,
                MachineName = normMachine,
                IpAddress = node.IpAddress,
                Actor = "ConnectionMonitor",
                Details = $"Endpoint {normMachine} lost live network connection to Central Server."
            });
            await db.SaveChangesAsync(ct);
            _eventBus.PublishDashboardEvent("agent_disconnected", new { machineName = normMachine, connectionState = node.ConnectionState });
        }
    }

    public async Task<WatchdogSyncResponse> HandleWatchdogSyncAsync(WatchdogSyncRequest req, CancellationToken ct = default)
    {
        var normMachine = IdentityNormalizer.NormalizeMachine(req.MachineName);
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
        var now = DateTime.UtcNow;

        var settings = await GetSettingsAsync(db, ct);

        var agentStateChanged = false;
        if (!string.IsNullOrWhiteSpace(normMachine))
        {
            agentStateChanged = await UpsertAgentNodeAsync(db, normMachine, req.IpAddress, req.OsVersion, req.ServiceVersion, true, now, ct);
        }

        var localIds = req.LocalSessions.Select(x => x.WindowsSessionId).ToHashSet();
        var liveStatuses = new[] { SessionStatus.Active, SessionStatus.Locked, SessionStatus.Disconnected, SessionStatus.PendingLogoff };

        var machineSessions = await db.Sessions
            .Where(s => s.MachineName == normMachine && liveStatuses.Contains(s.Status))
            .ToListAsync(ct);

        var toLogoff = new List<int>();
        var changed = false;

        foreach (var dbSession in machineSessions)
        {
            if (!localIds.Contains(dbSession.WindowsSessionId))
            {
                // The Windows session no longer exists on the endpoint -> clean it up immediately
                dbSession.Status = SessionStatus.SignedOut;
                dbSession.SignedOutAtUtc = now;
                dbSession.TerminationReason = "Detected closed by endpoint watchdog service";
                changed = true;
            }
            else if (dbSession.Status == SessionStatus.PendingLogoff)
            {
                // If pending logoff for > 25 seconds, instruct SYSTEM watchdog service to enforce WTSLogoffSession
                if ((now - dbSession.LastHeartbeatAtUtc).TotalSeconds > 25 ||
                    await db.Commands.AnyAsync(c => c.TargetSessionId == dbSession.Id &&
                                                    c.CommandType == AgentCommandType.ForceLogoff &&
                                                    c.CreatedAtUtc < now.AddSeconds(-20), ct))
                {
                    toLogoff.Add(dbSession.WindowsSessionId);
                }
            }
            else
            {
                var local = req.LocalSessions.First(x => x.WindowsSessionId == dbSession.WindowsSessionId);
                dbSession.LastHeartbeatAtUtc = now;
                // WTS reports locked sessions as WTSActive — never overwrite Locked back to Active from Watchdog
                if (local.Status == SessionStatus.Disconnected)
                    dbSession.Status = SessionStatus.Disconnected;
                else if (local.Status == SessionStatus.Active && dbSession.Status == SessionStatus.Disconnected)
                    dbSession.Status = SessionStatus.Active;
            }
        }

        // Also enforce SYSTEM logoff for recently revoked sessions (e.g. self-disconnect or admin clear)
        // that are still open on the endpoint (covers users who killed the desktop agent)
        var recentRevokedCutoff = now.AddMinutes(-5);
        var recentlyRevoked = await db.Sessions.AsNoTracking()
            .Where(s => s.MachineName == normMachine &&
                        s.Status == SessionStatus.Revoked &&
                        s.SignedOutAtUtc != null &&
                        s.SignedOutAtUtc >= recentRevokedCutoff)
            .ToListAsync(ct);

        foreach (var rev in recentlyRevoked)
        {
            if (localIds.Contains(rev.WindowsSessionId) &&
                !machineSessions.Any(m => m.WindowsSessionId == rev.WindowsSessionId && m.Status is SessionStatus.Active or SessionStatus.Locked or SessionStatus.Disconnected))
            {
                toLogoff.Add(rev.WindowsSessionId);
            }
        }

        await db.SaveChangesAsync(ct);
        if (changed)
            _eventBus.PublishDashboardEvent("session_checkout", new { machineName = normMachine });
        if (agentStateChanged)
            _eventBus.PublishDashboardEvent("agent_updated", new { machineName = normMachine, isOnline = true, connectionState = "Online" });

        return new WatchdogSyncResponse
        {
            WindowsSessionIdsToLogoff = toLogoff.Distinct().ToList(),
            EnforcementMode = settings.EnforcementMode,
            SyncIntervalSeconds = 12
        };
    }

    public async Task<bool> AcknowledgeCommandAsync(CommandAckRequest req, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
        var cmd = await db.Commands.FirstOrDefaultAsync(c => c.Id == req.CommandId, ct);
        if (cmd is null) return false;

        cmd.Status = req.Success ? AgentCommandStatus.Executed : AgentCommandStatus.Failed;
        cmd.ExecutedAtUtc = DateTime.UtcNow;
        cmd.ExecutionNotes = req.Notes ?? string.Empty;
        await db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<int> ExpireStaleSessionsAsync(CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
        var now = DateTime.UtcNow;

        var settings = await GetSettingsAsync(db, ct);
        var cutoff = now.AddSeconds(-Math.Max(30, settings.StaleSessionTimeoutSeconds));
        var liveStatuses = new[] { SessionStatus.Active, SessionStatus.Locked, SessionStatus.Disconnected, SessionStatus.PendingLogoff };

        var staleSessions = await db.Sessions
            .Where(s => liveStatuses.Contains(s.Status) && s.LastHeartbeatAtUtc < cutoff)
            .ToListAsync(ct);

        foreach (var s in staleSessions)
        {
            s.Status = SessionStatus.Expired;
            s.SignedOutAtUtc = now;
            s.TerminationReason = $"Heartbeat timeout ({settings.StaleSessionTimeoutSeconds}s)";
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = now,
                EventType = AuditEventType.SessionExpired,
                Severity = AuditSeverity.Warning,
                Username = s.Username,
                MachineName = s.MachineName,
                IpAddress = s.IpAddress,
                Actor = "StaleReaper",
                Details = $"Session on {s.MachineName} expired after missing heartbeats for >{settings.StaleSessionTimeoutSeconds}s."
            });
        }

        // Detect agents whose network link dropped / stopped reporting
        var agentTimeoutSecs = Math.Clamp(settings.AgentOfflineTimeoutSeconds, 15, 300);
        var agentCutoff = now.AddSeconds(-agentTimeoutSecs);
        var newlyOfflineAgents = await db.Agents
            .Where(a => a.IsOnline && a.LastSeenUtc < agentCutoff)
            .ToListAsync(ct);

        foreach (var ag in newlyOfflineAgents)
        {
            ag.IsOnline = false;
            ag.ConnectionState = "Network Disconnected";
            ag.DisconnectedAtUtc = now;
            ag.ServiceHealthy = false;
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = now,
                EventType = AuditEventType.AgentDisconnected,
                Severity = AuditSeverity.Warning,
                MachineName = ag.MachineName,
                IpAddress = ag.IpAddress,
                Actor = "ConnectionMonitor",
                Details = $"Endpoint {ag.MachineName} marked Network Disconnected (no heartbeat/sync for >{agentTimeoutSecs}s)."
            });
        }

        // Expire old undelivered commands
        var oldCmds = await db.Commands
            .Where(c => (c.Status == AgentCommandStatus.Pending || c.Status == AgentCommandStatus.Delivered) &&
                        c.CreatedAtUtc < now.AddHours(-1))
            .ToListAsync(ct);
        foreach (var c in oldCmds)
        {
            c.Status = AgentCommandStatus.Expired;
        }

        if (staleSessions.Count > 0 || newlyOfflineAgents.Count > 0 || oldCmds.Count > 0)
        {
            await db.SaveChangesAsync(ct);
        }

        if (staleSessions.Count > 0)
        {
            _logger.LogInformation("Reaped {Count} stale session(s).", staleSessions.Count);
            _eventBus.PublishDashboardEvent("session_expired", new { count = staleSessions.Count });
        }

        foreach (var ag in newlyOfflineAgents)
        {
            _logger.LogWarning("Endpoint {Machine} transitioned to Network Disconnected.", ag.MachineName);
            _eventBus.PublishDashboardEvent("agent_disconnected", new { machineName = ag.MachineName, connectionState = ag.ConnectionState });
        }

        return staleSessions.Count;
    }

    private static async Task<bool> UpsertAgentNodeAsync(
        GateKeeperDbContext db,
        string normMachine,
        string? ipAddress,
        string? osVersion,
        string? agentVersion,
        bool serviceHealthy,
        DateTime now,
        CancellationToken ct)
    {
        var node = await db.Agents.FirstOrDefaultAsync(a => a.MachineName == normMachine, ct);
        if (node is null)
        {
            node = new AgentNode
            {
                Id = Guid.NewGuid(),
                MachineName = normMachine,
                IpAddress = ipAddress ?? string.Empty,
                OsVersion = osVersion ?? string.Empty,
                AgentVersion = string.IsNullOrWhiteSpace(agentVersion) ? ProductVersion.Current : agentVersion,
                IsOnline = true,
                ConnectionState = "Online",
                DisconnectedAtUtc = null,
                ServiceHealthy = serviceHealthy,
                FirstSeenUtc = now,
                LastSeenUtc = now
            };
            db.Agents.Add(node);
            db.AuditLogs.Add(new AuditLogEntry
            {
                TimestampUtc = now,
                EventType = AuditEventType.AgentRegistered,
                Severity = AuditSeverity.Info,
                MachineName = normMachine,
                IpAddress = ipAddress ?? string.Empty,
                Actor = "Agent",
                Details = $"New endpoint agent registered: {normMachine} ({osVersion})."
            });
            return true;
        }
        else
        {
            var wasOffline = !node.IsOnline;
            if (!string.IsNullOrWhiteSpace(ipAddress)) node.IpAddress = ipAddress;
            if (!string.IsNullOrWhiteSpace(osVersion)) node.OsVersion = osVersion;
            if (!string.IsNullOrWhiteSpace(agentVersion)) node.AgentVersion = agentVersion;
            node.IsOnline = true;
            node.ConnectionState = "Online";
            node.DisconnectedAtUtc = null;
            node.ServiceHealthy = serviceHealthy;
            node.LastSeenUtc = now;

            if (wasOffline)
            {
                db.AuditLogs.Add(new AuditLogEntry
                {
                    TimestampUtc = now,
                    EventType = AuditEventType.AgentReconnected,
                    Severity = AuditSeverity.Info,
                    MachineName = normMachine,
                    IpAddress = node.IpAddress,
                    Actor = "ConnectionMonitor",
                    Details = $"Endpoint {normMachine} reconnected to Central Server."
                });
                return true;
            }
            return false;
        }
    }

    private static async Task<ServerSettingsEntity> GetSettingsAsync(GateKeeperDbContext db, CancellationToken ct)
    {
        return await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Id == 1, ct)
               ?? new ServerSettingsEntity();
    }

    private static CheckInResponse BuildResponse(
        CheckInDecision decision,
        Guid? sessionId,
        ResolvedPolicy policy,
        ServerSettingsEntity settings,
        List<SessionSummaryDto> existingSessions,
        int currentCount,
        string reason)
    {
        return new CheckInResponse
        {
            Decision = decision,
            SessionId = sessionId,
            MaxAllowedSessions = policy.IsExempt ? 0 : policy.MaxConcurrentSessions,
            CurrentActiveCount = currentCount,
            ExistingSessions = existingSessions,
            MatchedPolicyName = policy.PolicyName,
            GracePeriodSeconds = policy.GracePeriodSeconds,
            EnforcementMode = policy.EnforcementMode,
            AllowSelfDisconnect = policy.AllowSelfDisconnect,
            WarningTitle = settings.WarningTitle,
            WarningMessage = settings.WarningMessage,
            HelpdeskContact = settings.HelpdeskContact,
            HeartbeatIntervalSeconds = Math.Max(10, settings.HeartbeatIntervalSeconds),
            OrganizationName = string.IsNullOrWhiteSpace(settings.OrganizationName) ? "ADGateKeeper" : settings.OrganizationName,
            BrandLogoVersion = string.IsNullOrWhiteSpace(settings.BrandLogoVersion) ? "default" : settings.BrandLogoVersion,
            Reason = reason
        };
    }

    private static (string Reason, int GraceSeconds) ParseForceLogoffPayload(string? payload, string defaultReason, int defaultGrace)
    {
        var reason = string.IsNullOrWhiteSpace(defaultReason) ? "Remote sign-out requested." : defaultReason;
        var grace = defaultGrace > 0 ? defaultGrace : 10;

        if (string.IsNullOrWhiteSpace(payload))
            return (reason, grace);

        try
        {
            using var doc = JsonDocument.Parse(payload);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                if (doc.RootElement.TryGetProperty("reason", out var r) && !string.IsNullOrWhiteSpace(r.GetString()))
                    reason = r.GetString()!;
                if (doc.RootElement.TryGetProperty("graceSeconds", out var g) && g.TryGetInt32(out var gs))
                    grace = Math.Clamp(gs, 0, 120);
                return (reason, grace);
            }
        }
        catch
        {
            // Plain text fallback
        }

        return (payload, grace);
    }

    public static SessionSummaryDto ToSummary(UserSession s) => new()
    {
        Id = s.Id,
        Username = s.Username,
        DisplayName = s.DisplayName,
        MachineName = s.MachineName,
        IpAddress = s.IpAddress,
        WindowsSessionId = s.WindowsSessionId,
        SessionType = s.SessionType,
        Status = s.Status,
        LoggedInAtUtc = s.LoggedInAtUtc,
        LastHeartbeatAtUtc = s.LastHeartbeatAtUtc
    };

    public static AgentCommandDto ToCommandDto(AgentCommand c) => new()
    {
        Id = c.Id,
        CommandType = c.CommandType,
        Payload = c.Payload,
        TargetSessionId = c.TargetSessionId,
        TargetWindowsSessionId = c.TargetWindowsSessionId,
        IssuedBy = c.IssuedBy,
        CreatedAtUtc = c.CreatedAtUtc
    };
}
