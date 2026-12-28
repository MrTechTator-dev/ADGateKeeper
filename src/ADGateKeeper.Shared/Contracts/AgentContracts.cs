namespace ADGateKeeper.Shared.Contracts;

public sealed class CheckInRequest
{
    public string Username { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string UserSid { get; set; } = string.Empty;
    public List<string> Groups { get; set; } = new();
    public string MachineName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string OsVersion { get; set; } = string.Empty;
    public int WindowsSessionId { get; set; }
    public SessionType SessionType { get; set; } = SessionType.Console;
    public string AgentVersion { get; set; } = ProductVersion.Current;
    public bool ServiceHealthy { get; set; }
    public bool IsSimulation { get; set; }
}

public sealed class CheckInResponse
{
    public CheckInDecision Decision { get; set; }
    public Guid? SessionId { get; set; }
    public int MaxAllowedSessions { get; set; }
    public int CurrentActiveCount { get; set; }
    public List<SessionSummaryDto> ExistingSessions { get; set; } = new();
    public string MatchedPolicyName { get; set; } = "Global Default";
    public int GracePeriodSeconds { get; set; } = 15;
    public EnforcementMode EnforcementMode { get; set; } = EnforcementMode.Enforce;
    public bool AllowSelfDisconnect { get; set; }
    public string WarningTitle { get; set; } = "Concurrent Login Limit Reached";
    public string WarningMessage { get; set; } = string.Empty;
    public string HelpdeskContact { get; set; } = string.Empty;
    public int HeartbeatIntervalSeconds { get; set; } = 30;
    public string OrganizationName { get; set; } = "ADGateKeeper";
    public string BrandLogoVersion { get; set; } = "default";
    public string Reason { get; set; } = string.Empty;
}

public sealed class HeartbeatRequest
{
    public Guid? SessionId { get; set; }
    public string Username { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string OsVersion { get; set; } = string.Empty;
    public int WindowsSessionId { get; set; }
    public SessionStatus SessionStatus { get; set; } = SessionStatus.Active;
    public string AgentVersion { get; set; } = ProductVersion.Current;
    public bool ServiceHealthy { get; set; } = true;
}

public sealed class HeartbeatResponse
{
    public bool SessionValid { get; set; } = true;
    public bool ShouldLogoff { get; set; }
    public string LogoffReason { get; set; } = string.Empty;
    public int LogoffGraceSeconds { get; set; } = 10;
    public int HeartbeatIntervalSeconds { get; set; } = 30;
    public EnforcementMode EnforcementMode { get; set; } = EnforcementMode.Enforce;
    public string OrganizationName { get; set; } = "ADGateKeeper";
    public string BrandLogoVersion { get; set; } = "default";
    public List<AgentCommandDto> PendingCommands { get; set; } = new();
}

public sealed class CheckOutRequest
{
    public Guid? SessionId { get; set; }
    public string Username { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public int WindowsSessionId { get; set; }
    public string Reason { get; set; } = "User signed out";
}

public sealed class SelfDisconnectRequest
{
    public string Username { get; set; } = string.Empty;
    public string RequestingMachineName { get; set; } = string.Empty;
    public List<string> Groups { get; set; } = new();
    public List<Guid> TargetSessionIds { get; set; } = new();
}

public sealed class SelfDisconnectResponse
{
    public bool Success { get; set; }
    public int RevokedCount { get; set; }
    public string Message { get; set; } = string.Empty;
}

public sealed class MachineShutdownRequest
{
    public string MachineName { get; set; } = string.Empty;
    public string Reason { get; set; } = "Workstation shutting down";
}

public sealed class CommandAckRequest
{
    public Guid CommandId { get; set; }
    public bool Success { get; set; }
    public string Notes { get; set; } = string.Empty;
}

public sealed class AgentPingResponse
{
    public bool Ok { get; set; } = true;
    public string ServerName { get; set; } = "ADGateKeeper Central Server";
    public string ServerVersion { get; set; } = ProductVersion.Current;
    public DateTime ServerTimeUtc { get; set; } = DateTime.UtcNow;
    public EnforcementMode EnforcementMode { get; set; } = EnforcementMode.Enforce;
    public int DefaultMaxSessions { get; set; } = 1;
    public string OrganizationName { get; set; } = "ADGateKeeper";
    public string BrandLogoVersion { get; set; } = "default";
}

public sealed class SessionSummaryDto
{
    public Guid Id { get; set; }
    public string Username { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public int WindowsSessionId { get; set; }
    public SessionType SessionType { get; set; }
    public SessionStatus Status { get; set; }
    public DateTime LoggedInAtUtc { get; set; }
    public DateTime LastHeartbeatAtUtc { get; set; }
}

public sealed class AgentCommandDto
{
    public Guid Id { get; set; }
    public AgentCommandType CommandType { get; set; }
    public string Payload { get; set; } = string.Empty;
    public Guid? TargetSessionId { get; set; }
    public int? TargetWindowsSessionId { get; set; }
    public string IssuedBy { get; set; } = string.Empty;
    public DateTime CreatedAtUtc { get; set; }
}

public sealed class WatchdogSyncRequest
{
    public string MachineName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string OsVersion { get; set; } = string.Empty;
    public string ServiceVersion { get; set; } = ProductVersion.Current;
    public List<WatchdogSessionInfo> LocalSessions { get; set; } = new();
}

public sealed class WatchdogSessionInfo
{
    public int WindowsSessionId { get; set; }
    public string Username { get; set; } = string.Empty;
    public SessionStatus Status { get; set; }
    public SessionType SessionType { get; set; }
}

public sealed class WatchdogSyncResponse
{
    public List<int> WindowsSessionIdsToLogoff { get; set; } = new();
    public EnforcementMode EnforcementMode { get; set; }
    public int SyncIntervalSeconds { get; set; } = 20;
}
