using System.Text.Json.Serialization;

namespace ADGateKeeper.Shared;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum SessionStatus
{
    Active = 0,
    Locked = 1,
    Disconnected = 2,
    PendingLogoff = 3,
    SignedOut = 4,
    Revoked = 5,
    Expired = 6
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum SessionType
{
    Unknown = 0,
    Console = 1,
    Rdp = 2
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum CheckInDecision
{
    Allow = 0,
    Deny = 1,
    WarnOnly = 2
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum EnforcementMode
{
    Enforce = 0,
    WarnOnly = 1,
    Disabled = 2
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum FailMode
{
    FailOpen = 0,
    FailClosed = 1
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum PolicyScope
{
    Global = 0,
    Group = 1,
    User = 2,
    Machine = 3
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum AgentCommandType
{
    ForceLogoff = 0,
    ShowMessage = 1,
    RefreshPolicy = 2
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum AgentCommandStatus
{
    Pending = 0,
    Delivered = 1,
    Executed = 2,
    Expired = 3,
    Failed = 4
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum AuditEventType
{
    LoginAllowed = 0,
    LoginBlocked = 1,
    LoginWarned = 2,
    SessionEnded = 3,
    SessionStateChanged = 4,
    SessionExpired = 5,
    ForceLogoffRequested = 6,
    ForceLogoffExecuted = 7,
    SelfDisconnectUsed = 8,
    PolicyCreated = 9,
    PolicyUpdated = 10,
    PolicyDeleted = 11,
    SettingsUpdated = 12,
    AgentRegistered = 13,
    ApiKeyCreated = 14,
    ApiKeyRevoked = 15,
    AdminLogin = 16,
    AdminLoginFailed = 17,
    AdminPasswordChanged = 18,
    MachineShutdown = 19,
    AgentDisconnected = 20,
    AgentReconnected = 21,
    ApiKeyRevealed = 22,
    AdminUserCreated = 23,
    AdminUserUpdated = 24,
    AdminUserDeleted = 25
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum AuditSeverity
{
    Info = 0,
    Warning = 1,
    Critical = 2
}
