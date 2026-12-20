namespace ADGateKeeper.Shared.Security;

public static class IdentityNormalizer
{
    public static string NormalizeUsername(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        var s = raw.Trim();
        // Convert UPN (user@domain.local) or DOMAIN\user consistently to lowercase
        return s.ToLowerInvariant();
    }

    public static string ExtractShortUsername(string? raw)
    {
        var norm = NormalizeUsername(raw);
        if (string.IsNullOrEmpty(norm)) return string.Empty;

        var slashIdx = norm.LastIndexOf('\\');
        if (slashIdx >= 0 && slashIdx < norm.Length - 1)
            return norm[(slashIdx + 1)..];

        var atIdx = norm.IndexOf('@');
        if (atIdx > 0)
            return norm[..atIdx];

        return norm;
    }

    public static string NormalizeMachine(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        var s = raw.Trim().ToUpperInvariant();
        var dotIdx = s.IndexOf('.');
        return dotIdx > 0 ? s[..dotIdx] : s;
    }

    public static string NormalizeGroup(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        return raw.Trim().ToLowerInvariant();
    }

    public static bool UserMatchesTarget(string normalizedUsername, string ruleTarget)
    {
        var target = NormalizeUsername(ruleTarget);
        if (string.IsNullOrEmpty(target) || string.IsNullOrEmpty(normalizedUsername))
            return false;

        if (normalizedUsername == target)
            return true;

        // If rule target omits domain (e.g. "jdoe"), match short username of "CORP\jdoe"
        if (!target.Contains('\\') && !target.Contains('@'))
            return ExtractShortUsername(normalizedUsername) == target;

        return false;
    }

    public static bool GroupMatchesTarget(IEnumerable<string> userGroups, string ruleTarget)
    {
        var target = NormalizeGroup(ruleTarget);
        if (string.IsNullOrEmpty(target)) return false;

        foreach (var g in userGroups)
        {
            var norm = NormalizeGroup(g);
            if (norm == target) return true;
            if (!target.Contains('\\') && ExtractShortUsername(norm) == target)
                return true;
        }
        return false;
    }

    public static bool MachineMatchesTarget(string machineName, string ruleTarget)
    {
        var normMachine = NormalizeMachine(machineName);
        var normTarget = NormalizeMachine(ruleTarget);
        if (string.IsNullOrEmpty(normMachine) || string.IsNullOrEmpty(normTarget))
            return false;

        if (normTarget.EndsWith('*'))
        {
            var prefix = normTarget[..^1];
            return normMachine.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        }

        return normMachine.Equals(normTarget, StringComparison.OrdinalIgnoreCase);
    }
}
