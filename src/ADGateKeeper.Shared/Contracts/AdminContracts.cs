namespace ADGateKeeper.Shared.Contracts;

public sealed class AdminLoginRequest
{
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
}

public sealed class AdminPermissionsDto
{
    public bool CanManageSessions { get; set; }
    public bool CanManagePolicies { get; set; }
    public bool CanManageAgents { get; set; }
    public bool CanManageApiKeys { get; set; }
    public bool CanViewApiKeys { get; set; }
    public bool CanManageUsers { get; set; }
    public bool CanExportAudit { get; set; }

    public static AdminPermissionsDto ForRole(string? role)
    {
        var r = (role ?? string.Empty).Trim();
        if (r.Equals("SuperAdmin", StringComparison.OrdinalIgnoreCase))
        {
            return new AdminPermissionsDto
            {
                CanManageSessions = true,
                CanManagePolicies = true,
                CanManageAgents = true,
                CanManageApiKeys = true,
                CanViewApiKeys = true,
                CanManageUsers = true,
                CanExportAudit = true
            };
        }
        if (r.Equals("Operator", StringComparison.OrdinalIgnoreCase))
        {
            return new AdminPermissionsDto
            {
                CanManageSessions = true,
                CanExportAudit = true
            };
        }
        // Auditor (default read-only)
        return new AdminPermissionsDto
        {
            CanExportAudit = true
        };
    }

    public bool IsFullPrivilege =>
        CanManageSessions && CanManagePolicies && CanManageAgents &&
        CanManageApiKeys && CanViewApiKeys && CanManageUsers && CanExportAudit;
}

public sealed class AdminLoginResponse
{
    public string Token { get; set; } = string.Empty;
    public DateTime ExpiresAtUtc { get; set; }
    public string Username { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Role { get; set; } = "SuperAdmin";
    public bool MustChangePassword { get; set; }
    public AdminPermissionsDto Permissions { get; set; } = new();
}

public sealed class ChangePasswordRequest
{
    public string CurrentPassword { get; set; } = string.Empty;
    public string NewPassword { get; set; } = string.Empty;
}

public sealed class CreateAdminUserRequest
{
    public string Username { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public string Role { get; set; } = "Operator";
    public bool IsEnabled { get; set; } = true;
    public AdminPermissionsDto? Permissions { get; set; }
}

public sealed class UpdateAdminUserRequest
{
    public string DisplayName { get; set; } = string.Empty;
    public string Role { get; set; } = "Operator";
    public bool IsEnabled { get; set; } = true;
    public string? NewPassword { get; set; }
    public AdminPermissionsDto? Permissions { get; set; }
}

public sealed class AdminUserDto
{
    public Guid Id { get; set; }
    public string Username { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Role { get; set; } = string.Empty;
    public bool IsEnabled { get; set; }
    public AdminPermissionsDto Permissions { get; set; } = new();
    public DateTime CreatedAtUtc { get; set; }
    public DateTime? LastLoginAtUtc { get; set; }
}

public sealed class DashboardOverviewDto
{
    public int ActiveSessionsCount { get; set; }
    public int LockedSessionsCount { get; set; }
    public int UniqueActiveUsersCount { get; set; }
    public int OnlineAgentsCount { get; set; }
    public int TotalAgentsCount { get; set; }
    public int BlockedLoginsLast24h { get; set; }
    public int AllowedLoginsLast24h { get; set; }
    public int PolicyRulesCount { get; set; }
    public EnforcementMode EnforcementMode { get; set; }
    public int DefaultMaxSessions { get; set; }
    public List<HourlyActivityDto> HourlyActivity { get; set; } = new();
    public List<SessionDetailDto> RecentActiveSessions { get; set; } = new();
    public List<AuditLogDto> RecentAlerts { get; set; } = new();
}

public sealed class HourlyActivityDto
{
    public string HourLabel { get; set; } = string.Empty;
    public int Allowed { get; set; }
    public int Blocked { get; set; }
}

public sealed class SessionDetailDto
{
    public Guid Id { get; set; }
    public string Username { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string UserSid { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string OsVersion { get; set; } = string.Empty;
    public int WindowsSessionId { get; set; }
    public SessionType SessionType { get; set; }
    public SessionStatus Status { get; set; }
    public string AgentVersion { get; set; } = string.Empty;
    public string MatchedPolicyName { get; set; } = string.Empty;
    public DateTime LoggedInAtUtc { get; set; }
    public DateTime LastHeartbeatAtUtc { get; set; }
    public DateTime? SignedOutAtUtc { get; set; }
    public string TerminationReason { get; set; } = string.Empty;
}

public sealed class PolicyRuleDto
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public PolicyScope Scope { get; set; }
    public string Target { get; set; } = string.Empty;
    public int MaxConcurrentSessions { get; set; } = 1;
    public bool IsExempt { get; set; }
    public int Priority { get; set; } = 100;
    public int? GracePeriodSeconds { get; set; }
    public bool? AllowSelfDisconnect { get; set; }
    public bool IsEnabled { get; set; } = true;
    public string Description { get; set; } = string.Empty;
    public DateTime UpdatedAtUtc { get; set; }
}

public sealed class UpsertPolicyRuleRequest
{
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
}

public sealed class GlobalSettingsDto
{
    public string ServerDisplayName { get; set; } = "ADGateKeeper Central Server";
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
    public string WarningMessage { get; set; } = "Your account is already signed in on another workstation. Organization security policy limits concurrent Windows sessions. Please sign out of your other computer first.";
    public string HelpdeskContact { get; set; } = "IT Helpdesk — helpdesk@company.local | Ext. 4000";
    public int AuditRetentionDays { get; set; } = 90;
    public string AdDomainName { get; set; } = string.Empty;
    public string LdapServer { get; set; } = string.Empty;
}

public sealed class AgentNodeDto
{
    public Guid Id { get; set; }
    public string MachineName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string OsVersion { get; set; } = string.Empty;
    public string AgentVersion { get; set; } = string.Empty;
    public bool IsOnline { get; set; }
    public string ConnectionState { get; set; } = "Online";
    public DateTime? DisconnectedAtUtc { get; set; }
    public bool ServiceHealthy { get; set; }
    public string CurrentUsers { get; set; } = string.Empty;
    public int ActiveSessionsCount { get; set; }
    public DateTime FirstSeenUtc { get; set; }
    public DateTime LastSeenUtc { get; set; }
}

public sealed class AuditLogDto
{
    public long Id { get; set; }
    public DateTime TimestampUtc { get; set; }
    public AuditEventType EventType { get; set; }
    public AuditSeverity Severity { get; set; }
    public string Username { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string Actor { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
}

public sealed class ApiKeyDto
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string KeyPrefix { get; set; } = string.Empty;
    public bool IsRevoked { get; set; }
    public bool CanReveal { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public DateTime? LastUsedAtUtc { get; set; }
}

public sealed class RevealApiKeyResponse
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string PlaintextKey { get; set; } = string.Empty;
}

public sealed class ServerLocalStatusDto
{
    public string Status { get; set; } = "healthy";
    public string ServerName { get; set; } = "ADGateKeeper Central Server";
    public string Version { get; set; } = ProductVersion.Current;
    public EnforcementMode EnforcementMode { get; set; }
    public int DefaultMaxSessions { get; set; }
    public int ActiveSessionsCount { get; set; }
    public int OnlineAgentsCount { get; set; }
    public int OfflineAgentsCount { get; set; }
    public int BlockedLast24h { get; set; }
    public string DatabasePath { get; set; } = string.Empty;
    public string OrganizationName { get; set; } = "ADGateKeeper";
    public string BrandLogoVersion { get; set; } = "default";
    public DateTime StartedAtUtc { get; set; }
    public DateTime TimeUtc { get; set; }
}

public sealed class BrandingDto
{
    public string OrganizationName { get; set; } = "ADGateKeeper";
    public string ServerDisplayName { get; set; } = "ADGateKeeper Central Server";
    public string LogoPreset { get; set; } = "shield";
    public string LogoDataUrl { get; set; } = string.Empty;
    public string LogoVersion { get; set; } = "default";
}

public sealed class UpdateBrandingRequest
{
    public string? OrganizationName { get; set; }
    public string? LogoPreset { get; set; }
    public string? LogoDataUrl { get; set; }
}

public sealed class CreateApiKeyRequest
{
    public string Name { get; set; } = string.Empty;
}

public sealed class CreateApiKeyResponse
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string PlaintextKey { get; set; } = string.Empty;
    public string KeyPrefix { get; set; } = string.Empty;
    public DateTime CreatedAtUtc { get; set; }
}

public sealed class ForceLogoffRequest
{
    public string Reason { get; set; } = "Terminated by IT Administrator";
    public int GraceSeconds { get; set; } = 10;
}

public sealed class SendMessageRequest
{
    public string MachineName { get; set; } = string.Empty;
    public Guid? SessionId { get; set; }
    public string Message { get; set; } = string.Empty;
}

public sealed class SimulateCheckInRequest
{
    public string Username { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = "10.0.0.99";
    public List<string> Groups { get; set; } = new();
    public bool CommitSession { get; set; } = false;
}

public sealed class RealtimeEventDto
{
    public string EventName { get; set; } = string.Empty;
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public object? Data { get; set; }
}
