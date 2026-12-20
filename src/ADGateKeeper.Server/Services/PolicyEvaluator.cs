using ADGateKeeper.Server.Data;
using ADGateKeeper.Shared;
using ADGateKeeper.Shared.Security;

namespace ADGateKeeper.Server.Services;

public sealed class ResolvedPolicy
{
    public string PolicyName { get; init; } = "Global Default";
    public bool IsExempt { get; init; }
    public int MaxConcurrentSessions { get; init; } = 1;
    public int GracePeriodSeconds { get; init; } = 15;
    public bool AllowSelfDisconnect { get; init; }
    public EnforcementMode EnforcementMode { get; init; } = EnforcementMode.Enforce;
    public bool CountLockedSessions { get; init; } = true;
    public bool CountDisconnectedSessions { get; init; } = true;
}

public static class PolicyEvaluator
{
    public static ResolvedPolicy Evaluate(
        ServerSettingsEntity settings,
        IReadOnlyList<PolicyRule> allRules,
        string normalizedUsername,
        IReadOnlyList<string> userGroups,
        string machineName)
    {
        var enabled = allRules.Where(r => r.IsEnabled).OrderBy(r => r.Priority).ThenBy(r => r.Name).ToList();

        // 1. Machine rules (highest precedence — e.g. exempted jump boxes or terminal servers)
        var machineRule = enabled
            .Where(r => r.Scope == PolicyScope.Machine && IdentityNormalizer.MachineMatchesTarget(machineName, r.Target))
            .FirstOrDefault();
        if (machineRule is not null)
            return FromRule(machineRule, settings);

        // 2. Specific User rules
        var userRule = enabled
            .Where(r => r.Scope == PolicyScope.User && IdentityNormalizer.UserMatchesTarget(normalizedUsername, r.Target))
            .FirstOrDefault();
        if (userRule is not null)
            return FromRule(userRule, settings);

        // 3. Active Directory Group rules
        if (userGroups.Count > 0)
        {
            var matchingGroups = enabled
                .Where(r => r.Scope == PolicyScope.Group && IdentityNormalizer.GroupMatchesTarget(userGroups, r.Target))
                .ToList();

            if (matchingGroups.Count > 0)
            {
                PolicyRule chosen;
                if (settings.GroupPolicyUseMostPermissive)
                {
                    // Exempt wins immediately; otherwise highest MaxConcurrentSessions
                    chosen = matchingGroups
                        .OrderByDescending(r => r.IsExempt)
                        .ThenByDescending(r => r.MaxConcurrentSessions)
                        .ThenBy(r => r.Priority)
                        .First();
                }
                else
                {
                    // Strict priority ordering
                    chosen = matchingGroups.First();
                }
                return FromRule(chosen, settings);
            }
        }

        // 4. Global Default Policy
        return new ResolvedPolicy
        {
            PolicyName = "Global Default",
            IsExempt = false,
            MaxConcurrentSessions = Math.Max(1, settings.DefaultMaxConcurrentSessions),
            GracePeriodSeconds = Math.Max(0, settings.GracePeriodSeconds),
            AllowSelfDisconnect = settings.AllowSelfDisconnect,
            EnforcementMode = settings.EnforcementMode,
            CountLockedSessions = settings.CountLockedSessions,
            CountDisconnectedSessions = settings.CountDisconnectedSessions
        };
    }

    private static ResolvedPolicy FromRule(PolicyRule rule, ServerSettingsEntity settings)
    {
        return new ResolvedPolicy
        {
            PolicyName = rule.Name,
            IsExempt = rule.IsExempt,
            MaxConcurrentSessions = rule.IsExempt ? int.MaxValue : Math.Max(1, rule.MaxConcurrentSessions),
            GracePeriodSeconds = Math.Max(0, rule.GracePeriodSeconds ?? settings.GracePeriodSeconds),
            AllowSelfDisconnect = rule.AllowSelfDisconnect ?? settings.AllowSelfDisconnect,
            EnforcementMode = settings.EnforcementMode,
            CountLockedSessions = settings.CountLockedSessions,
            CountDisconnectedSessions = settings.CountDisconnectedSessions
        };
    }
}
