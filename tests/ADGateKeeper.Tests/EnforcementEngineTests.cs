using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using ADGateKeeper.Server;
using ADGateKeeper.Server.Data;
using ADGateKeeper.Server.Services;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Contracts;
using ADGateKeeper.Shared.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace ADGateKeeper.Tests;

public sealed class TestServerFixture : IAsyncDisposable
{
    public WebApplication App { get; }
    public string BaseUrl { get; }
    public string ApiKey { get; }
    public string DbPath { get; }
    public HttpClient AgentClient { get; }
    public HttpClient AdminClient { get; }

    public static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private TestServerFixture(WebApplication app, string baseUrl, string apiKey, string dbPath)
    {
        App = app;
        BaseUrl = baseUrl;
        ApiKey = apiKey;
        DbPath = dbPath;

        AgentClient = new HttpClient { BaseAddress = new Uri(baseUrl + "/") };
        AgentClient.DefaultRequestHeaders.Add("X-Api-Key", apiKey);

        AdminClient = new HttpClient { BaseAddress = new Uri(baseUrl + "/") };
    }

    public static async Task<TestServerFixture> StartAsync(int defaultMaxSessions = 1, EnforcementMode mode = EnforcementMode.Enforce)
    {
        var port = GetFreeTcpPort();
        var baseUrl = $"http://127.0.0.1:{port}";
        var dbPath = Path.Combine(Path.GetTempPath(), $"adgk-test-{Guid.NewGuid():N}.db");
        var apiKey = "adgk_test_" + Guid.NewGuid().ToString("N");

        var overrides = new Dictionary<string, string?>
        {
            ["Server:Urls"] = baseUrl,
            ["Database:Path"] = dbPath,
            ["Bootstrap:AdminUsername"] = "admin",
            ["Bootstrap:AdminPassword"] = "TestAdmin#2026!",
            ["Bootstrap:InitialApiKey"] = apiKey,
            ["Bootstrap:DefaultMaxSessions"] = defaultMaxSessions.ToString(),
            ["Bootstrap:EnforcementMode"] = mode.ToString(),
            ["Bootstrap:StaleSessionTimeoutSeconds"] = "60"
        };

        var (app, _) = await ServerBootstrap.CreateAsync(
            Array.Empty<string>(),
            configOverrides: overrides,
            enableWindowsService: false,
            enableBackgroundWorkers: false);

        await app.StartAsync();

        var fixture = new TestServerFixture(app, baseUrl, apiKey, dbPath);
        await fixture.AuthenticateAdminAsync();
        return fixture;
    }

    private async Task AuthenticateAdminAsync()
    {
        var resp = await AdminClient.PostAsJsonAsync("api/v1/admin/auth/login", new AdminLoginRequest
        {
            Username = "admin",
            Password = "TestAdmin#2026!"
        }, JsonOpts);
        resp.EnsureSuccessStatusCode();
        var login = await resp.Content.ReadFromJsonAsync<AdminLoginResponse>(JsonOpts);
        AdminClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);
    }

    private static int GetFreeTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    public async ValueTask DisposeAsync()
    {
        AgentClient.Dispose();
        AdminClient.Dispose();
        await App.StopAsync();
        await App.DisposeAsync();
        try { if (File.Exists(DbPath)) File.Delete(DbPath); } catch { }
        try { if (File.Exists(DbPath + "-wal")) File.Delete(DbPath + "-wal"); } catch { }
        try { if (File.Exists(DbPath + "-shm")) File.Delete(DbPath + "-shm"); } catch { }
    }
}

public class EnforcementEngineTests
{
    [Fact]
    public async Task SingleLimit_AllowsFirstLogin_BlocksSecondPC_AllowsAfterCheckout()
    {
        await using var srv = await TestServerFixture.StartAsync(defaultMaxSessions: 1);

        // 1. Login on PC-01 -> Allowed
        var r1 = await CheckIn(srv, @"CORP\alice", "WKSTN-01", "10.0.1.10");
        Assert.Equal(CheckInDecision.Allow, r1.Decision);
        Assert.NotNull(r1.SessionId);

        // 2. Login on PC-02 while PC-01 active -> Denied, reports WKSTN-01
        var r2 = await CheckIn(srv, @"CORP\alice", "WKSTN-02", "10.0.1.20");
        Assert.Equal(CheckInDecision.Deny, r2.Decision);
        Assert.Null(r2.SessionId);
        Assert.Single(r2.ExistingSessions);
        Assert.Equal("WKSTN-01", r2.ExistingSessions[0].MachineName);

        // 3. Idempotent re-check on WKSTN-01 -> Still Allowed
        var r1Again = await CheckIn(srv, @"CORP\alice", "WKSTN-01", "10.0.1.10");
        Assert.Equal(CheckInDecision.Allow, r1Again.Decision);
        Assert.Equal(r1.SessionId, r1Again.SessionId);

        // 4. Sign out from WKSTN-01
        var checkoutResp = await srv.AgentClient.PostAsJsonAsync("api/v1/sessions/check-out", new CheckOutRequest
        {
            SessionId = r1.SessionId,
            Username = @"CORP\alice",
            MachineName = "WKSTN-01",
            WindowsSessionId = 1,
            Reason = "User logged off"
        }, TestServerFixture.JsonOpts);
        checkoutResp.EnsureSuccessStatusCode();

        // 5. Login on PC-02 now -> Allowed!
        var r3 = await CheckIn(srv, @"CORP\alice", "WKSTN-02", "10.0.1.20");
        Assert.Equal(CheckInDecision.Allow, r3.Decision);
        Assert.NotNull(r3.SessionId);
    }

    [Fact]
    public async Task ConcurrentSimultaneousLogins_StrictlyEnforcesLimitWithoutRaceCondition()
    {
        await using var srv = await TestServerFixture.StartAsync(defaultMaxSessions: 1);

        var tasks = Enumerable.Range(1, 10)
            .Select(i => CheckIn(srv, @"CORP\raceuser", $"PC-{i:D2}", $"10.0.2.{i}"))
            .ToArray();

        var results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(r => r.Decision == CheckInDecision.Allow));
        Assert.Equal(9, results.Count(r => r.Decision == CheckInDecision.Deny));
    }

    [Fact]
    public async Task PolicyHierarchy_RespectsMachineExemption_UserOverride_And_GroupRules()
    {
        await using var srv = await TestServerFixture.StartAsync(defaultMaxSessions: 1);

        // Add User rule: CORP\vip -> Max 2
        var addUserRule = await srv.AdminClient.PostAsJsonAsync("api/v1/admin/policies", new UpsertPolicyRuleRequest
        {
            Name = "VIP Two Devices",
            Scope = PolicyScope.User,
            Target = @"CORP\vip",
            MaxConcurrentSessions = 2,
            Priority = 30,
            IsEnabled = true
        }, TestServerFixture.JsonOpts);
        addUserRule.EnsureSuccessStatusCode();

        // Add Machine exemption: RDS-* -> Exempt
        var addMachineRule = await srv.AdminClient.PostAsJsonAsync("api/v1/admin/policies", new UpsertPolicyRuleRequest
        {
            Name = "Terminal Servers Exempt",
            Scope = PolicyScope.Machine,
            Target = "RDS-*",
            IsExempt = true,
            Priority = 5,
            IsEnabled = true
        }, TestServerFixture.JsonOpts);
        addMachineRule.EnsureSuccessStatusCode();

        // VIP can log into 2 PCs, blocked on 3rd, but allowed on RDS-01 (Machine exempt!)
        Assert.Equal(CheckInDecision.Allow, (await CheckIn(srv, @"CORP\vip", "PC-A")).Decision);
        Assert.Equal(CheckInDecision.Allow, (await CheckIn(srv, @"CORP\vip", "PC-B")).Decision);
        Assert.Equal(CheckInDecision.Deny, (await CheckIn(srv, @"CORP\vip", "PC-C")).Decision);
        Assert.Equal(CheckInDecision.Allow, (await CheckIn(srv, @"CORP\vip", "RDS-01")).Decision);

        // Seeded Domain Admins group is exempt -> unlimited PCs
        Assert.Equal(CheckInDecision.Allow, (await CheckIn(srv, @"CORP\da1", "PC-1", groups: new[] { @"CORP\Domain Admins" })).Decision);
        Assert.Equal(CheckInDecision.Allow, (await CheckIn(srv, @"CORP\da1", "PC-2", groups: new[] { @"CORP\Domain Admins" })).Decision);
        Assert.Equal(CheckInDecision.Allow, (await CheckIn(srv, @"CORP\da1", "PC-3", groups: new[] { @"CORP\Domain Admins" })).Decision);
    }

    [Fact]
    public async Task StaleSessionReaper_AutomaticallyReleasesCrashedWorkstationSlot()
    {
        await using var srv = await TestServerFixture.StartAsync(defaultMaxSessions: 1);

        var r1 = await CheckIn(srv, @"CORP\crashuser", "OLD-PC");
        Assert.Equal(CheckInDecision.Allow, r1.Decision);

        // Simulate OLD-PC losing power 5 minutes ago
        using (var scope = srv.App.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
            var sess = await db.Sessions.FirstAsync(s => s.Id == r1.SessionId);
            sess.LastHeartbeatAtUtc = DateTime.UtcNow.AddMinutes(-5);
            await db.SaveChangesAsync();
        }

        var reaper = srv.App.Services.GetRequiredService<SessionEnforcementService>();
        var reaped = await reaper.ExpireStaleSessionsAsync();
        Assert.Equal(1, reaped);

        // Now NEW-PC should immediately be allowed!
        var r2 = await CheckIn(srv, @"CORP\crashuser", "NEW-PC");
        Assert.Equal(CheckInDecision.Allow, r2.Decision);
    }

    [Fact]
    public async Task SelfDisconnectAndAdminForceLogoff_DeliverCommandsToEndpoint()
    {
        await using var srv = await TestServerFixture.StartAsync(defaultMaxSessions: 1);

        // Enable self-disconnect globally
        var settings = await srv.AdminClient.GetFromJsonAsync<GlobalSettingsDto>("api/v1/admin/settings", TestServerFixture.JsonOpts);
        settings!.AllowSelfDisconnect = true;
        var putResp = await srv.AdminClient.PutAsJsonAsync("api/v1/admin/settings", settings, TestServerFixture.JsonOpts);
        putResp.EnsureSuccessStatusCode();

        // User signs into PC-1
        var r1 = await CheckIn(srv, @"CORP\bob", "PC-1");
        Assert.Equal(CheckInDecision.Allow, r1.Decision);

        // Blocked on PC-2, with AllowSelfDisconnect == true
        var r2 = await CheckIn(srv, @"CORP\bob", "PC-2");
        Assert.Equal(CheckInDecision.Deny, r2.Decision);
        Assert.True(r2.AllowSelfDisconnect);

        // User invokes Self-Disconnect from PC-2
        var sdResp = await srv.AgentClient.PostAsJsonAsync("api/v1/sessions/self-disconnect", new SelfDisconnectRequest
        {
            Username = @"CORP\bob",
            RequestingMachineName = "PC-2",
            TargetSessionIds = new List<Guid> { r1.SessionId!.Value }
        }, TestServerFixture.JsonOpts);
        sdResp.EnsureSuccessStatusCode();

        // PC-1's next heartbeat must receive ShouldLogoff = true and ForceLogoff command
        var hbResp = await srv.AgentClient.PostAsJsonAsync("api/v1/sessions/heartbeat", new HeartbeatRequest
        {
            SessionId = r1.SessionId,
            Username = @"CORP\bob",
            MachineName = "PC-1",
            WindowsSessionId = 1
        }, TestServerFixture.JsonOpts);
        var hb = await hbResp.Content.ReadFromJsonAsync<HeartbeatResponse>(TestServerFixture.JsonOpts);
        Assert.True(hb!.ShouldLogoff);
        Assert.Contains(hb.PendingCommands, c => c.CommandType == AgentCommandType.ForceLogoff);

        // PC-2 can now check in cleanly
        var r3 = await CheckIn(srv, @"CORP\bob", "PC-2");
        Assert.Equal(CheckInDecision.Allow, r3.Decision);

        // Admin triggers Force Logoff on PC-2
        var flResp = await srv.AdminClient.PostAsJsonAsync($"api/v1/admin/sessions/{r3.SessionId}/force-logoff",
            new ForceLogoffRequest { Reason = "Security incident", GraceSeconds = 5 }, TestServerFixture.JsonOpts);
        flResp.EnsureSuccessStatusCode();

        var hb2Resp = await srv.AgentClient.PostAsJsonAsync("api/v1/sessions/heartbeat", new HeartbeatRequest
        {
            SessionId = r3.SessionId,
            Username = @"CORP\bob",
            MachineName = "PC-2",
            WindowsSessionId = 1
        }, TestServerFixture.JsonOpts);
        var hb2 = await hb2Resp.Content.ReadFromJsonAsync<HeartbeatResponse>(TestServerFixture.JsonOpts);
        Assert.True(hb2!.ShouldLogoff);
    }

    [Fact]
    public async Task Security_RejectsInvalidApiKeyAndUnauthorizedAdminRequests()
    {
        await using var srv = await TestServerFixture.StartAsync();

        using var badAgent = new HttpClient { BaseAddress = new Uri(srv.BaseUrl + "/") };
        badAgent.DefaultRequestHeaders.Add("X-Api-Key", "adgk_invalid_key");
        var ping = await badAgent.GetAsync("api/v1/agent/ping");
        Assert.Equal(HttpStatusCode.Unauthorized, ping.StatusCode);

        using var unauthAdmin = new HttpClient { BaseAddress = new Uri(srv.BaseUrl + "/") };
        var overview = await unauthAdmin.GetAsync("api/v1/admin/overview");
        Assert.Equal(HttpStatusCode.Unauthorized, overview.StatusCode);
    }

    [Fact]
    public async Task LockedSessionExclusion_AllowsSecondPCWhenCountLockedDisabled()
    {
        await using var srv = await TestServerFixture.StartAsync(defaultMaxSessions: 1);

        // Disable CountLockedSessions
        var settings = await srv.AdminClient.GetFromJsonAsync<GlobalSettingsDto>("api/v1/admin/settings", TestServerFixture.JsonOpts);
        settings!.CountLockedSessions = false;
        await srv.AdminClient.PutAsJsonAsync("api/v1/admin/settings", settings, TestServerFixture.JsonOpts);

        var r1 = await CheckIn(srv, @"CORP\carol", "DESK-01");
        Assert.Equal(CheckInDecision.Allow, r1.Decision);

        // Carol locks DESK-01
        await srv.AgentClient.PostAsJsonAsync("api/v1/sessions/heartbeat", new HeartbeatRequest
        {
            SessionId = r1.SessionId,
            Username = @"CORP\carol",
            MachineName = "DESK-01",
            WindowsSessionId = 1,
            SessionStatus = SessionStatus.Locked
        }, TestServerFixture.JsonOpts);

        // Carol signs into CONF-ROOM-01 -> Allowed because locked sessions are excluded
        var r2 = await CheckIn(srv, @"CORP\carol", "CONF-ROOM-01");
        Assert.Equal(CheckInDecision.Allow, r2.Decision);
    }

    [Fact]
    public async Task GroupPolicySelfDisconnect_HonorsUserAdGroupsWhenGlobalDisabled()
    {
        await using var srv = await TestServerFixture.StartAsync(defaultMaxSessions: 1);

        // Global AllowSelfDisconnect is false by default; seeded "IT-Support" allows 3 sessions + AllowSelfDisconnect = true.
        // Add a custom group rule with Max=1 and AllowSelfDisconnect=true
        var addRule = await srv.AdminClient.PostAsJsonAsync("api/v1/admin/policies", new UpsertPolicyRuleRequest
        {
            Name = "Roaming Nurses Self-Kick",
            Scope = PolicyScope.Group,
            Target = "Nurses",
            MaxConcurrentSessions = 1,
            Priority = 15,
            AllowSelfDisconnect = true,
            IsEnabled = true
        }, TestServerFixture.JsonOpts);
        addRule.EnsureSuccessStatusCode();

        var groups = new[] { @"CORP\Nurses" };
        var r1 = await CheckIn(srv, @"CORP\nurse1", "CART-01", groups: groups);
        Assert.Equal(CheckInDecision.Allow, r1.Decision);

        var r2 = await CheckIn(srv, @"CORP\nurse1", "CART-02", groups: groups);
        Assert.Equal(CheckInDecision.Deny, r2.Decision);
        Assert.True(r2.AllowSelfDisconnect);

        // Self-disconnect MUST succeed when user's AD groups are supplied
        var sdResp = await srv.AgentClient.PostAsJsonAsync("api/v1/sessions/self-disconnect", new SelfDisconnectRequest
        {
            Username = @"CORP\nurse1",
            RequestingMachineName = "CART-02",
            Groups = groups.ToList(),
            TargetSessionIds = new List<Guid> { r1.SessionId!.Value }
        }, TestServerFixture.JsonOpts);
        sdResp.EnsureSuccessStatusCode();
        var sd = await sdResp.Content.ReadFromJsonAsync<SelfDisconnectResponse>(TestServerFixture.JsonOpts);
        Assert.True(sd!.Success);
        Assert.Equal(1, sd.RevokedCount);
    }

    [Fact]
    public async Task ForceLogoffHeartbeat_ParsesCleanReasonAndGraceSecondsInsteadOfRawJson()
    {
        await using var srv = await TestServerFixture.StartAsync(defaultMaxSessions: 1);

        var r1 = await CheckIn(srv, @"CORP\dave", "DESK-09");
        Assert.Equal(CheckInDecision.Allow, r1.Decision);

        var fl = await srv.AdminClient.PostAsJsonAsync($"api/v1/admin/sessions/{r1.SessionId}/force-logoff",
            new ForceLogoffRequest { Reason = "Scheduled maintenance", GraceSeconds = 5 }, TestServerFixture.JsonOpts);
        fl.EnsureSuccessStatusCode();

        var hbResp = await srv.AgentClient.PostAsJsonAsync("api/v1/sessions/heartbeat", new HeartbeatRequest
        {
            SessionId = r1.SessionId,
            Username = @"CORP\dave",
            MachineName = "DESK-09",
            WindowsSessionId = 1
        }, TestServerFixture.JsonOpts);
        var hb = await hbResp.Content.ReadFromJsonAsync<HeartbeatResponse>(TestServerFixture.JsonOpts);

        Assert.True(hb!.ShouldLogoff);
        Assert.Equal("Scheduled maintenance", hb.LogoffReason);
        Assert.Equal(5, hb.LogoffGraceSeconds);
    }

    [Fact]
    public async Task AdminRbac_EnforcesSuperAdminOperatorAndAuditorPermissions()
    {
        await using var srv = await TestServerFixture.StartAsync(defaultMaxSessions: 1);

        // Create Operator and Auditor accounts as SuperAdmin
        var opCreate = await srv.AdminClient.PostAsJsonAsync("api/v1/admin/users", new CreateAdminUserRequest
        {
            Username = "helpdesk1",
            DisplayName = "Helpdesk Operator",
            Password = "Operator#2026!",
            Role = "Operator"
        }, TestServerFixture.JsonOpts);
        opCreate.EnsureSuccessStatusCode();
        var opUser = await opCreate.Content.ReadFromJsonAsync<AdminUserDto>(TestServerFixture.JsonOpts);

        var audCreate = await srv.AdminClient.PostAsJsonAsync("api/v1/admin/users", new CreateAdminUserRequest
        {
            Username = "auditor1",
            DisplayName = "Compliance Auditor",
            Password = "Auditor#2026!",
            Role = "Auditor"
        }, TestServerFixture.JsonOpts);
        audCreate.EnsureSuccessStatusCode();

        var s1 = await CheckIn(srv, @"CORP\emp1", "PC-100");

        // Authenticate as Auditor
        using var audClient = await CreateAuthenticatedAdminClient(srv.BaseUrl, "auditor1", "Auditor#2026!");
        Assert.Equal(HttpStatusCode.OK, (await audClient.GetAsync("api/v1/admin/overview")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await audClient.PostAsJsonAsync($"api/v1/admin/sessions/{s1.SessionId}/clear", new { }, TestServerFixture.JsonOpts)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await audClient.PostAsJsonAsync("api/v1/admin/apikeys", new CreateApiKeyRequest { Name = "Unauthorized" }, TestServerFixture.JsonOpts)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await audClient.PostAsJsonAsync("api/v1/admin/sessions/simulate", new SimulateCheckInRequest
        {
            Username = @"CORP\sim", MachineName = "SIM-1", CommitSession = true
        }, TestServerFixture.JsonOpts)).StatusCode);
        // Dry-run simulate IS allowed for Auditor
        Assert.Equal(HttpStatusCode.OK, (await audClient.PostAsJsonAsync("api/v1/admin/sessions/simulate", new SimulateCheckInRequest
        {
            Username = @"CORP\sim", MachineName = "SIM-1", CommitSession = false
        }, TestServerFixture.JsonOpts)).StatusCode);

        // Authenticate as Operator -> can clear session, CANNOT create API key or policy
        using var opClient = await CreateAuthenticatedAdminClient(srv.BaseUrl, "helpdesk1", "Operator#2026!");
        Assert.Equal(HttpStatusCode.Forbidden, (await opClient.PostAsJsonAsync("api/v1/admin/apikeys", new CreateApiKeyRequest { Name = "Blocked" }, TestServerFixture.JsonOpts)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await opClient.PostAsJsonAsync($"api/v1/admin/sessions/{s1.SessionId}/clear", new { }, TestServerFixture.JsonOpts)).StatusCode);

        // SuperAdmin can delete Operator user
        Assert.Equal(HttpStatusCode.OK, (await srv.AdminClient.DeleteAsync($"api/v1/admin/users/{opUser!.Id}")).StatusCode);
    }

    [Fact]
    public async Task WatchdogSync_PreservesLockedState_And_CommandsLogoffForRevokedSessions()
    {
        await using var srv = await TestServerFixture.StartAsync(defaultMaxSessions: 1);

        var r1 = await CheckIn(srv, @"CORP\eve", "WKSTN-LOCK");
        Assert.Equal(CheckInDecision.Allow, r1.Decision);

        // Desktop Agent reports Locked
        await srv.AgentClient.PostAsJsonAsync("api/v1/sessions/heartbeat", new HeartbeatRequest
        {
            SessionId = r1.SessionId,
            Username = @"CORP\eve",
            MachineName = "WKSTN-LOCK",
            WindowsSessionId = 1,
            SessionStatus = SessionStatus.Locked
        }, TestServerFixture.JsonOpts);

        // Watchdog service reports WTSActive (since WTS doesn't distinguish Locked)
        var wdResp1 = await srv.AgentClient.PostAsJsonAsync("api/v1/agent/watchdog-sync", new WatchdogSyncRequest
        {
            MachineName = "WKSTN-LOCK",
            LocalSessions = new List<WatchdogSessionInfo>
            {
                new() { WindowsSessionId = 1, Username = @"CORP\eve", Status = SessionStatus.Active, SessionType = SessionType.Console }
            }
        }, TestServerFixture.JsonOpts);
        wdResp1.EnsureSuccessStatusCode();

        // Session MUST remain Locked in DB!
        var sessions = await srv.AdminClient.GetFromJsonAsync<List<SessionDetailDto>>("api/v1/admin/sessions?activeOnly=true", TestServerFixture.JsonOpts);
        Assert.Equal(SessionStatus.Locked, sessions!.Single(s => s.Id == r1.SessionId).Status);

        // Now admin clears/revokes the session while user is still logged in on WKSTN-LOCK
        await srv.AdminClient.PostAsync($"api/v1/admin/sessions/{r1.SessionId}/clear", null);

        // Watchdog sync sees local Windows session #1 still exists for recently revoked session -> instructs SYSTEM logoff!
        var wdResp2 = await srv.AgentClient.PostAsJsonAsync("api/v1/agent/watchdog-sync", new WatchdogSyncRequest
        {
            MachineName = "WKSTN-LOCK",
            LocalSessions = new List<WatchdogSessionInfo>
            {
                new() { WindowsSessionId = 1, Username = @"CORP\eve", Status = SessionStatus.Active, SessionType = SessionType.Console }
            }
        }, TestServerFixture.JsonOpts);
        var wd2 = await wdResp2.Content.ReadFromJsonAsync<WatchdogSyncResponse>(TestServerFixture.JsonOpts);
        Assert.Contains(1, wd2!.WindowsSessionIdsToLogoff);
    }

    [Fact]
    public async Task PolicyValidation_RejectsGlobalScopeAndEmptyFieldsOnPut()
    {
        await using var srv = await TestServerFixture.StartAsync();

        var badScope = await srv.AdminClient.PostAsJsonAsync("api/v1/admin/policies", new UpsertPolicyRuleRequest
        {
            Name = "Invalid Global",
            Scope = PolicyScope.Global,
            Target = "*"
        }, TestServerFixture.JsonOpts);
        Assert.Equal(HttpStatusCode.BadRequest, badScope.StatusCode);

        var created = await srv.AdminClient.PostAsJsonAsync("api/v1/admin/policies", new UpsertPolicyRuleRequest
        {
            Name = "Valid Rule",
            Scope = PolicyScope.User,
            Target = @"CORP\tester",
            MaxConcurrentSessions = 2
        }, TestServerFixture.JsonOpts);
        created.EnsureSuccessStatusCode();
        var dto = await created.Content.ReadFromJsonAsync<PolicyRuleDto>(TestServerFixture.JsonOpts);

        var badUpdate = await srv.AdminClient.PutAsJsonAsync($"api/v1/admin/policies/{dto!.Id}", new UpsertPolicyRuleRequest
        {
            Name = "   ",
            Scope = PolicyScope.User,
            Target = ""
        }, TestServerFixture.JsonOpts);
        Assert.Equal(HttpStatusCode.BadRequest, badUpdate.StatusCode);
    }

    [Fact]
    public async Task AgentNetworkDisconnect_AutomaticallyMarksEndpointDisconnectedAndReconnected()
    {
        await using var srv = await TestServerFixture.StartAsync(defaultMaxSessions: 1);

        var r1 = await CheckIn(srv, @"CORP\netuser", "TESTPC2", "10.10.10.12");
        Assert.Equal(CheckInDecision.Allow, r1.Decision);

        // Simulate virtual cable unplugged for > 35 seconds (AgentOfflineTimeoutSeconds default)
        using (var scope = srv.App.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<GateKeeperDbContext>();
            var node = await db.Agents.FirstAsync(a => a.MachineName == "TESTPC2");
            node.LastSeenUtc = DateTime.UtcNow.AddSeconds(-45);
            await db.SaveChangesAsync();
        }

        var reaper = srv.App.Services.GetRequiredService<SessionEnforcementService>();
        await reaper.ExpireStaleSessionsAsync();

        var agentsAfterDrop = await srv.AdminClient.GetFromJsonAsync<List<AgentNodeDto>>("api/v1/admin/agents", TestServerFixture.JsonOpts);
        var testpc2 = agentsAfterDrop!.Single(a => a.MachineName == "TESTPC2");
        Assert.False(testpc2.IsOnline);
        Assert.Equal("Network Disconnected", testpc2.ConnectionState);
        Assert.False(testpc2.ServiceHealthy);

        // Plug virtual cable back in -> watchdog syncs -> flips immediately back to Online & Healthy!
        var wdResp = await srv.AgentClient.PostAsJsonAsync("api/v1/agent/watchdog-sync", new WatchdogSyncRequest
        {
            MachineName = "TESTPC2",
            IpAddress = "10.10.10.12",
            LocalSessions = new List<WatchdogSessionInfo>
            {
                new() { WindowsSessionId = 1, Username = @"CORP\netuser", Status = SessionStatus.Active, SessionType = SessionType.Console }
            }
        }, TestServerFixture.JsonOpts);
        wdResp.EnsureSuccessStatusCode();

        var agentsAfterReconnect = await srv.AdminClient.GetFromJsonAsync<List<AgentNodeDto>>("api/v1/admin/agents", TestServerFixture.JsonOpts);
        var restored = agentsAfterReconnect!.Single(a => a.MachineName == "TESTPC2");
        Assert.True(restored.IsOnline);
        Assert.Equal("Online", restored.ConnectionState);
        Assert.True(restored.ServiceHealthy);

        var audit = await srv.AdminClient.GetFromJsonAsync<List<AuditLogDto>>("api/v1/admin/audit?limit=50", TestServerFixture.JsonOpts);
        Assert.Contains(audit!, a => a.EventType == AuditEventType.AgentDisconnected && a.MachineName == "TESTPC2");
        Assert.Contains(audit!, a => a.EventType == AuditEventType.AgentReconnected && a.MachineName == "TESTPC2");
    }

    [Fact]
    public async Task GranularAdminPermissions_EnforcesCustomSubsetsAndImmediateDisable()
    {
        await using var srv = await TestServerFixture.StartAsync(defaultMaxSessions: 1);

        var s1 = await CheckIn(srv, @"CORP\u1", "PC-A");

        // Create Custom admin who can ONLY manage policies (not sessions, not keys, not users)
        var createResp = await srv.AdminClient.PostAsJsonAsync("api/v1/admin/users", new CreateAdminUserRequest
        {
            Username = "policymgr",
            DisplayName = "Policy Manager",
            Password = "Policy#2026!",
            Role = "Custom",
            IsEnabled = true,
            Permissions = new AdminPermissionsDto
            {
                CanManagePolicies = true,
                CanManageSessions = false,
                CanManageAgents = false,
                CanManageApiKeys = false,
                CanViewApiKeys = false,
                CanManageUsers = false,
                CanExportAudit = false
            }
        }, TestServerFixture.JsonOpts);
        createResp.EnsureSuccessStatusCode();
        var pm = await createResp.Content.ReadFromJsonAsync<AdminUserDto>(TestServerFixture.JsonOpts);
        Assert.True(pm!.Permissions.CanManagePolicies);
        Assert.False(pm.Permissions.CanManageSessions);

        using var pmClient = await CreateAuthenticatedAdminClient(srv.BaseUrl, "policymgr", "Policy#2026!");

        // Allowed: Create policy
        var polResp = await pmClient.PostAsJsonAsync("api/v1/admin/policies", new UpsertPolicyRuleRequest
        {
            Name = "Custom Role Policy",
            Scope = PolicyScope.User,
            Target = @"CORP\u1",
            MaxConcurrentSessions = 2
        }, TestServerFixture.JsonOpts);
        Assert.Equal(HttpStatusCode.OK, polResp.StatusCode);

        // Forbidden: Clear session & Export CSV
        Assert.Equal(HttpStatusCode.Forbidden, (await pmClient.PostAsync($"api/v1/admin/sessions/{s1.SessionId}/clear", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await pmClient.GetAsync("api/v1/admin/audit/export")).StatusCode);

        // SuperAdmin edits user to DISABLE account -> existing JWT must be rejected immediately with 401!
        var disableResp = await srv.AdminClient.PutAsJsonAsync($"api/v1/admin/users/{pm.Id}", new UpdateAdminUserRequest
        {
            DisplayName = "Policy Manager (Disabled)",
            Role = "Custom",
            IsEnabled = false,
            Permissions = pm.Permissions
        }, TestServerFixture.JsonOpts);
        disableResp.EnsureSuccessStatusCode();

        Assert.Equal(HttpStatusCode.Unauthorized, (await pmClient.GetAsync("api/v1/admin/overview")).StatusCode);
    }

    [Fact]
    public async Task ApiKeyRevealToggle_EnforcesFullPrivilegeAndAuditLogging()
    {
        await using var srv = await TestServerFixture.StartAsync();

        // Create a fresh API key
        var keyResp = await srv.AdminClient.PostAsJsonAsync("api/v1/admin/apikeys", new CreateApiKeyRequest { Name = "Reveal Test Key" }, TestServerFixture.JsonOpts);
        keyResp.EnsureSuccessStatusCode();
        var created = await keyResp.Content.ReadFromJsonAsync<CreateApiKeyResponse>(TestServerFixture.JsonOpts);

        // 1. Toggle is OFF by default -> reveal must return 403 Forbidden
        var blockedOff = await srv.AdminClient.GetAsync($"api/v1/admin/apikeys/{created!.Id}/reveal");
        Assert.Equal(HttpStatusCode.Forbidden, blockedOff.StatusCode);

        // 2. SuperAdmin turns reveal toggle ON
        var toggleOn = await srv.AdminClient.PostAsJsonAsync("api/v1/admin/apikeys/reveal-toggle", new { enabled = true }, TestServerFixture.JsonOpts);
        toggleOn.EnsureSuccessStatusCode();

        // 3. SuperAdmin (full privilege) can now reveal & gets exact matching plaintext key!
        var revealResp = await srv.AdminClient.GetAsync($"api/v1/admin/apikeys/{created.Id}/reveal");
        revealResp.EnsureSuccessStatusCode();
        var revealed = await revealResp.Content.ReadFromJsonAsync<RevealApiKeyResponse>(TestServerFixture.JsonOpts);
        Assert.Equal(created.PlaintextKey, revealed!.PlaintextKey);

        // 4. Non-full-privilege user cannot reveal even when toggle is ON!
        await srv.AdminClient.PostAsJsonAsync("api/v1/admin/users", new CreateAdminUserRequest
        {
            Username = "op_noview",
            Password = "Operator#2026!",
            Role = "Operator",
            IsEnabled = true
        }, TestServerFixture.JsonOpts);
        using var opClient = await CreateAuthenticatedAdminClient(srv.BaseUrl, "op_noview", "Operator#2026!");
        Assert.Equal(HttpStatusCode.Forbidden, (await opClient.GetAsync($"api/v1/admin/apikeys/{created.Id}/reveal")).StatusCode);

        // 5. Audit log recorded ApiKeyRevealed
        var audit = await srv.AdminClient.GetFromJsonAsync<List<AuditLogDto>>("api/v1/admin/audit?eventType=ApiKeyRevealed", TestServerFixture.JsonOpts);
        Assert.NotEmpty(audit!);
    }

    [Fact]
    public async Task LocalHealthDetails_ReturnsLiveMetricsForServerTrayWidget()
    {
        await using var srv = await TestServerFixture.StartAsync(defaultMaxSessions: 2);
        await CheckIn(srv, @"CORP\traytest", "PC-TRAY-01");

        using var anon = new HttpClient { BaseAddress = new Uri(srv.BaseUrl + "/") };
        var details = await anon.GetFromJsonAsync<ServerLocalStatusDto>("health/details", TestServerFixture.JsonOpts);
        Assert.NotNull(details);
        Assert.Equal("healthy", details!.Status);
        Assert.Equal(1, details.ActiveSessionsCount);
        Assert.Equal(1, details.OnlineAgentsCount);
        Assert.Equal(2, details.DefaultMaxSessions);

        // Also verify SQLite DateTime values serialize with explicit UTC trailing 'Z'
        var rawAgentsJson = await srv.AdminClient.GetStringAsync("api/v1/admin/agents");
        Assert.Contains("Z\"", rawAgentsJson);
        Assert.Equal(ProductVersion.Current, details.Version);
    }

    [Fact]
    public void KioskKeyFilter_BlocksShellDesktopSwitchingAndTaskManagerShortcuts()
    {
        // Start Menu & Virtual Desktop keys (Win, Win+Tab, Win+Ctrl+Arrows/D)
        Assert.True(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkLWin, false, false, false));
        Assert.True(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkRWin, false, false, false));
        Assert.True(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkApps, false, false, false));

        // Alt+Tab, Ctrl+Alt+Tab, Ctrl+Tab
        Assert.True(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkTab, altDown: true, ctrlDown: false, shiftDown: false));
        Assert.True(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkTab, altDown: true, ctrlDown: false, shiftDown: true));
        Assert.True(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkTab, altDown: false, ctrlDown: true, shiftDown: false));

        // Task Manager (Ctrl+Shift+Esc), Start Menu (Ctrl+Esc), Alt+Esc, Esc
        Assert.True(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkEscape, altDown: false, ctrlDown: true, shiftDown: true));
        Assert.True(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkEscape, altDown: false, ctrlDown: true, shiftDown: false));
        Assert.True(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkEscape, altDown: true, ctrlDown: false, shiftDown: false));
        Assert.True(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkEscape, altDown: false, ctrlDown: false, shiftDown: false));

        // Window close / system menu (Alt+F4, Alt+Space) & synthetic Ctrl+Alt+Del
        Assert.True(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkF4, altDown: true, ctrlDown: false, shiftDown: false));
        Assert.True(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkSpace, altDown: true, ctrlDown: false, shiftDown: false));
        Assert.True(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkDelete, altDown: true, ctrlDown: true, shiftDown: false));

        // Regular non-shell keys remain allowed (e.g. Tab alone, Space alone, F4 alone, letter keys)
        Assert.False(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkTab, altDown: false, ctrlDown: false, shiftDown: false));
        Assert.False(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkSpace, altDown: false, ctrlDown: false, shiftDown: false));
        Assert.False(KioskKeyFilter.ShouldBlockKey(KioskKeyFilter.VkF4, altDown: false, ctrlDown: false, shiftDown: false));
        Assert.False(KioskKeyFilter.ShouldBlockKey(0x41 /* 'A' */, altDown: false, ctrlDown: false, shiftDown: false));
    }

    [Fact]
    public void ProcessHardening_HasProtectedSystemAdminSddlAndValidVersion()
    {
        Assert.Equal("1.3.2", ProductVersion.Current);
        Assert.Equal("D:P(A;;GA;;;SY)(A;;0x101400;;;BA)", ProcessHardening.ProtectedSystemAdminSddl);
        Assert.Contains(";;;SY)", ProcessHardening.HardenedServiceSddl);
        Assert.Contains("CCLCSWLOCRRC;;;BA)", ProcessHardening.HardenedServiceSddl);
        Assert.DoesNotContain("WP;;;BA", ProcessHardening.HardenedServiceSddl);
        Assert.DoesNotContain("WP;;;IU", ProcessHardening.HardenedServiceSddl);
        Assert.Contains("WP", ProcessHardening.MaintenanceServiceSddl);

        if (OperatingSystem.IsWindows())
        {
            Assert.True(ProcessHardening.TryCreateProtectedSecurityDescriptor(out var pSd));
            Assert.NotEqual(IntPtr.Zero, pSd);
            ProcessHardening.FreeSecurityDescriptor(pSd);
        }
    }

    [Fact]
    public async Task OrganizationBranding_PersistsCustomLogoAndSyncsVersionToAgents()
    {
        await using var srv = await TestServerFixture.StartAsync();

        // 1. Default public branding loads without authentication
        using var anon = new HttpClient { BaseAddress = new Uri(srv.BaseUrl + "/") };
        var initial = await anon.GetFromJsonAsync<BrandingDto>("api/v1/branding", TestServerFixture.JsonOpts);
        Assert.NotNull(initial);
        Assert.Equal("ADGateKeeper", initial!.OrganizationName);
        Assert.Equal("default", initial.LogoVersion);

        // 2. Reject invalid MIME data URL
        var badResp = await srv.AdminClient.PostAsJsonAsync("api/v1/admin/branding", new UpdateBrandingRequest
        {
            OrganizationName = "Bad Corp",
            LogoPreset = "custom",
            LogoDataUrl = "data:text/html;base64,PHNjcmlwdD4="
        }, TestServerFixture.JsonOpts);
        Assert.Equal(HttpStatusCode.BadRequest, badResp.StatusCode);

        // 3. Upload valid PNG data URL -> persisted, version hash updated, propagated to CheckIn & Heartbeat
        var validPngB64 = Convert.ToBase64String(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1 });
        var updateResp = await srv.AdminClient.PostAsJsonAsync("api/v1/admin/branding", new UpdateBrandingRequest
        {
            OrganizationName = "Contoso Security",
            LogoPreset = "custom",
            LogoDataUrl = "data:image/png;base64," + validPngB64
        }, TestServerFixture.JsonOpts);
        updateResp.EnsureSuccessStatusCode();
        var saved = await updateResp.Content.ReadFromJsonAsync<BrandingDto>(TestServerFixture.JsonOpts);
        Assert.Equal("Contoso Security", saved!.OrganizationName);
        Assert.Equal("custom", saved.LogoPreset);
        Assert.NotEqual("default", saved.LogoVersion);

        // 4. Endpoint check-in receives updated BrandLogoVersion & OrganizationName
        var checkIn = await CheckIn(srv, @"CORP\branduser", "PC-BRAND-01");
        Assert.Equal(saved.LogoVersion, checkIn.BrandLogoVersion);
        Assert.Equal("Contoso Security", checkIn.OrganizationName);

        // 5. Public branding endpoint returns the saved PNG
        var fetched = await anon.GetFromJsonAsync<BrandingDto>("api/v1/branding", TestServerFixture.JsonOpts);
        Assert.Equal(saved.LogoDataUrl, fetched!.LogoDataUrl);
        Assert.Equal(saved.LogoVersion, fetched.LogoVersion);
    }

    [Fact]
    public void FileSystemLockGuard_BlocksDeleteRenameOverwriteAndDirectoryMoveUntilReleased()
    {
        if (!OperatingSystem.IsWindows()) return;

        var tempDir = Path.Combine(Path.GetTempPath(), $"adgk-locktest-{Guid.NewGuid():N}");
        var movedDir = tempDir + "-moved";
        Directory.CreateDirectory(tempDir);
        var binFile = Path.Combine(tempDir, "ADGateKeeper.Agent.exe");
        var cfgFile = Path.Combine(tempDir, "agent-config.json");
        File.WriteAllText(binFile, "binary-payload");
        File.WriteAllText(cfgFile, "{\"serverUrl\":\"http://localhost:5443\"}");

        try
        {
            using (var guard = new FileSystemLockGuard())
            {
                var lockedCount = guard.LockDirectoryAndAllFiles(tempDir);
                Assert.Equal(2, lockedCount);
                Assert.Equal(1, guard.LockedDirectoryCount);

                // Concurrent reads MUST still succeed (so Windows can execute binaries & Agent can read config)
                Assert.Contains("localhost:5443", File.ReadAllText(cfgFile));

                // Delete, overwrite, file rename, and parent directory rename MUST ALL be blocked by NTFS kernel
                Assert.ThrowsAny<IOException>(() => File.Delete(binFile));
                Assert.ThrowsAny<IOException>(() => File.WriteAllText(cfgFile, "tampered"));
                Assert.ThrowsAny<IOException>(() => File.Move(binFile, binFile + ".bak"));
                Assert.ThrowsAny<IOException>(() => Directory.Move(tempDir, movedDir));

                // Selective file unlock allows atomic authorized update, then re-lock blocks writes again
                guard.UnlockFile(cfgFile);
                File.WriteAllText(cfgFile, "{\"serverUrl\":\"http://10.0.0.10:5443\"}");
                Assert.True(guard.LockFile(cfgFile));
                Assert.ThrowsAny<IOException>(() => File.Delete(cfgFile));
            }

            // Once guard is disposed (during official Setup/Uninstall), files & directory delete cleanly
            File.Delete(binFile);
            File.Delete(cfgFile);
            Directory.Delete(tempDir, recursive: true);
            Assert.False(Directory.Exists(tempDir));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
            if (Directory.Exists(movedDir)) Directory.Delete(movedDir, recursive: true);
        }
    }

    [Fact]
    public void UnicodeEnvironmentBlock_RoundTripsSortedAndInjectsDotnetExtractDir()
    {
        var input = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["TEMP"] = @"C:\ProgramData\ADGateKeeper\Agent\.runtime",
            ["SystemRoot"] = @"C:\Windows",
            ["DOTNET_BUNDLE_EXTRACT_BASE_DIR"] = @"C:\ProgramData\ADGateKeeper\Agent\.runtime",
            ["TMP"] = @"C:\ProgramData\ADGateKeeper\Agent\.runtime"
        };

        var bytes = FileSystemLockGuard.BuildUnicodeEnvironmentBlock(input);
        Assert.True(bytes.Length >= 4);
        // Must end with UTF-16LE double null terminator (\0\0)
        Assert.Equal(0, bytes[^1]);
        Assert.Equal(0, bytes[^2]);
        Assert.Equal(0, bytes[^3]);
        Assert.Equal(0, bytes[^4]);

        var ptr = System.Runtime.InteropServices.Marshal.AllocHGlobal(bytes.Length);
        try
        {
            System.Runtime.InteropServices.Marshal.Copy(bytes, 0, ptr, bytes.Length);
            var parsed = FileSystemLockGuard.ParseUnicodeEnvironmentBlock(ptr);
            Assert.Equal(4, parsed.Count);
            Assert.Equal(@"C:\ProgramData\ADGateKeeper\Agent\.runtime", parsed["DOTNET_BUNDLE_EXTRACT_BASE_DIR"]);
            Assert.Equal(@"C:\ProgramData\ADGateKeeper\Agent\.runtime", parsed["TEMP"]);
            Assert.Equal(@"C:\ProgramData\ADGateKeeper\Agent\.runtime", parsed["TMP"]);
            Assert.Equal(@"C:\Windows", parsed["SystemRoot"]);
        }
        finally
        {
            System.Runtime.InteropServices.Marshal.FreeHGlobal(ptr);
        }
    }

    private static async Task<HttpClient> CreateAuthenticatedAdminClient(string baseUrl, string username, string password)
    {
        var client = new HttpClient { BaseAddress = new Uri(baseUrl + "/") };
        var resp = await client.PostAsJsonAsync("api/v1/admin/auth/login", new AdminLoginRequest
        {
            Username = username,
            Password = password
        }, TestServerFixture.JsonOpts);
        resp.EnsureSuccessStatusCode();
        var login = await resp.Content.ReadFromJsonAsync<AdminLoginResponse>(TestServerFixture.JsonOpts);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);
        return client;
    }

    private static async Task<CheckInResponse> CheckIn(
        TestServerFixture srv,
        string user,
        string machine,
        string ip = "10.0.0.10",
        string[]? groups = null)
    {
        var resp = await srv.AgentClient.PostAsJsonAsync("api/v1/sessions/check-in", new CheckInRequest
        {
            Username = user,
            DisplayName = user,
            MachineName = machine,
            IpAddress = ip,
            OsVersion = "Windows 11",
            WindowsSessionId = 1,
            SessionType = SessionType.Console,
            Groups = groups?.ToList() ?? new List<string>()
        }, TestServerFixture.JsonOpts);

        resp.EnsureSuccessStatusCode();
        return (await resp.Content.ReadFromJsonAsync<CheckInResponse>(TestServerFixture.JsonOpts))!;
    }
}
