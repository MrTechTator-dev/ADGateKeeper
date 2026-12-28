using ADGateKeeper.Shared;

namespace ADGateKeeper.Server.Data;

public sealed class UserSession
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Username { get; set; } = string.Empty;
    public string NormalizedUsername { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string UserSid { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string OsVersion { get; set; } = string.Empty;
    public int WindowsSessionId { get; set; }
    public SessionType SessionType { get; set; } = SessionType.Console;
    public SessionStatus Status { get; set; } = SessionStatus.Active;
    public string AgentVersion { get; set; } = ProductVersion.Current;
    public string MatchedPolicyName { get; set; } = "Global Default";
    public DateTime LoggedInAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastHeartbeatAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? SignedOutAtUtc { get; set; }
    public string TerminationReason { get; set; } = string.Empty;
}

public sealed class PolicyRule
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public PolicyScope Scope { get; set; } = PolicyScope.User;
    public string Target { get; set; } = string.Empty;
    public int MaxConcurrentSessions { get; set; } = 1;
    public bool IsExempt { get; set; }
    public int Priority { get; set; } = 100;
    public int? GracePeriodSeconds { get; set; }
    public bool? AllowSelfDisconnect { get; set; }
    public bool IsEnabled { get; set; } = true;
    public string Description { get; set; } = string.Empty;
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class AgentNode
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string MachineName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string OsVersion { get; set; } = string.Empty;
    public string AgentVersion { get; set; } = ProductVersion.Current;
    public bool IsOnline { get; set; } = true;
    public string ConnectionState { get; set; } = "Online";
    public DateTime? DisconnectedAtUtc { get; set; }
    public bool ServiceHealthy { get; set; } = true;
    public DateTime FirstSeenUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastSeenUtc { get; set; } = DateTime.UtcNow;
}

public sealed class AgentCommand
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string MachineName { get; set; } = string.Empty;
    public Guid? TargetSessionId { get; set; }
    public int? TargetWindowsSessionId { get; set; }
    public AgentCommandType CommandType { get; set; }
    public AgentCommandStatus Status { get; set; } = AgentCommandStatus.Pending;
    public string Payload { get; set; } = string.Empty;
    public string IssuedBy { get; set; } = "System";
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? DeliveredAtUtc { get; set; }
    public DateTime? ExecutedAtUtc { get; set; }
    public string ExecutionNotes { get; set; } = string.Empty;
}

public sealed class AuditLogEntry
{
    public long Id { get; set; }
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public AuditEventType EventType { get; set; }
    public AuditSeverity Severity { get; set; } = AuditSeverity.Info;
    public string Username { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string Actor { get; set; } = "System";
    public string Details { get; set; } = string.Empty;
}

public sealed class AdminUser
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Username { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string Role { get; set; } = "SuperAdmin";
    public string PermissionsJson { get; set; } = string.Empty;
    public bool IsEnabled { get; set; } = true;
    public bool MustChangePassword { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? LastLoginAtUtc { get; set; }
}

public sealed class ApiKeyRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string KeyPrefix { get; set; } = string.Empty;
    public string KeyHash { get; set; } = string.Empty;
    public string EncryptedKey { get; set; } = string.Empty;
    public bool IsRevoked { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? LastUsedAtUtc { get; set; }
}

public sealed class ServerSettingsEntity
{
    public int Id { get; set; } = 1;
    public string ServerDisplayName { get; set; } = "ADGateKeeper Central Server";
    public string OrganizationName { get; set; } = "ADGateKeeper";
    public string BrandLogoPreset { get; set; } = "shield";
    public string BrandLogoDataUrl { get; set; } = string.Empty;
    public string BrandLogoVersion { get; set; } = "default";
    public string JwtSigningSecret { get; set; } = string.Empty;
    public int DefaultMaxConcurrentSessions { get; set; } = 1;
    public EnforcementMode EnforcementMode { get; set; } = EnforcementMode.Enforce;
    public FailMode DefaultFailMode { get; set; } = FailMode.FailOpen;
    public int GracePeriodSeconds { get; set; } = 15;
    public int HeartbeatIntervalSeconds { get; set; } = 30;
    public int StaleSessionTimeoutSeconds { get; set; } = 90;
    public int AgentOfflineTimeoutSeconds { get; set; } = 35;
    public bool AllowAdminApiKeyReveal { get; set; } = false;
    public bool CountLockedSessions { get; set; } = true;
    public bool CountDisconnectedSessions { get; set; } = true;
    public bool AllowSelfDisconnect { get; set; } = false;
    public bool GroupPolicyUseMostPermissive { get; set; } = true;
    public string WarningTitle { get; set; } = "Concurrent Login Limit Reached";
    public string WarningMessage { get; set; } = "Your account is already signed in on another workstation. Security policy restricts concurrent Windows sessions. Please sign out of your other computer before signing in here.";
    public string HelpdeskContact { get; set; } = "IT Helpdesk — helpdesk@company.local | Ext. 4000";
    public int AuditRetentionDays { get; set; } = 90;
    public string AdDomainName { get; set; } = string.Empty;
    public string LdapServer { get; set; } = string.Empty;
    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;
}
